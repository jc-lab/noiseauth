// Copyright 2026 JC-Lab
// SPDX-License-Identifier: Apache-2.0

package httpsig

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/jc-lab/noiseauth"
)

// DefaultKeyInfo is the HKDF info string DeriveKey uses when given "".
// Applications should pass their own, versioned info string.
const DefaultKeyInfo = "noiseauth/rfc9421-hmac-sha256/v1"

// KeySize is the length of a derived hmac-sha256 key.
const KeySize = 32

// DeriveKey derives the RFC 9421 hmac-sha256 key from a completed handshake.
// Both sides compute it independently; it is never transmitted.
func DeriveKey(res *noiseauth.Result, info string) ([]byte, error) {
	if res == nil {
		return nil, errors.New("httpsig: nil handshake result")
	}
	if info == "" {
		info = DefaultKeyInfo
	}
	return res.DeriveKey(info, KeySize)
}

// Key is a signing key looked up by keyid.
type Key struct {
	Secret []byte
	// Data is opaque to this package (e.g. the application's session
	// record). Handlers get it back via FromContext.
	Data any
}

// KeyStore looks up the key for a keyid (the session id). It returns
// (nil, nil) when the keyid is unknown or no longer valid; the request is then
// rejected with 401. Session lifetime is entirely the store's business.
type KeyStore interface {
	LookupKey(ctx context.Context, keyID string) (*Key, error)
}

// KeyStoreFunc adapts a function to KeyStore.
type KeyStoreFunc func(ctx context.Context, keyID string) (*Key, error)

func (f KeyStoreFunc) LookupKey(ctx context.Context, keyID string) (*Key, error) {
	return f(ctx, keyID)
}

// NonceStore enforces single use of request nonces.
type NonceStore interface {
	// UseNonce records (keyID, nonce) until expiresAt. It returns false if
	// the pair was already recorded (a replay). It must be atomic.
	UseNonce(ctx context.Context, keyID, nonce string, expiresAt time.Time) (fresh bool, err error)
}

// MemoryNonceStore is an in-process NonceStore. Expired entries are dropped
// lazily, at most once a minute. It is not shared between processes.
type MemoryNonceStore struct {
	mu        sync.Mutex
	m         map[nonceKey]time.Time
	lastPurge time.Time
	now       func() time.Time
}

type nonceKey struct{ keyID, nonce string }

func NewMemoryNonceStore() *MemoryNonceStore {
	return &MemoryNonceStore{m: make(map[nonceKey]time.Time), now: time.Now}
}

func (s *MemoryNonceStore) UseNonce(_ context.Context, keyID, nonce string, expiresAt time.Time) (bool, error) {
	now := s.now()
	k := nonceKey{keyID, nonce}
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Sub(s.lastPurge) >= time.Minute {
		s.purgeLocked(now)
	}
	if exp, ok := s.m[k]; ok && now.Before(exp) {
		return false, nil
	}
	s.m[k] = expiresAt
	return true, nil
}

// Forget drops every nonce of keyID (e.g. when its session ends).
func (s *MemoryNonceStore) Forget(keyID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.m {
		if k.keyID == keyID {
			delete(s.m, k)
		}
	}
}

func (s *MemoryNonceStore) purgeLocked(now time.Time) {
	for k, exp := range s.m {
		if !now.Before(exp) {
			delete(s.m, k)
		}
	}
	s.lastPurge = now
}
