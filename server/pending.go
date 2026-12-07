// Copyright 2026 JC-Lab
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

// PendingHandshake is one handshake between the first and second round trip.
type PendingHandshake struct {
	ID string
	// Source is the rate-limit unit of the requester (see Config.Source).
	Source    string
	ExpiresAt time.Time
	// State is noiseauth.Pending in binary form. It contains an ephemeral
	// private key: keep it secret and delete it once taken or expired.
	State []byte
}

// PendingStore keeps pending handshakes. Implementations may be backed by
// anything (memory, SQL, a key-value store); State is opaque bytes.
type PendingStore interface {
	// Put stores p. It returns ErrSourceFull or ErrPendingFull (possibly
	// wrapped) when the store refuses more pending handshakes for p.Source
	// or in total; how (and whether) limits are enforced is up to the
	// implementation.
	Put(ctx context.Context, p PendingHandshake, now time.Time) error
	// Take atomically removes and returns the handshake for id, so each one
	// can be completed at most once. It returns (nil, nil) if id is unknown
	// or expired at now.
	Take(ctx context.Context, id string, now time.Time) (*PendingHandshake, error)
}

var (
	// ErrPendingFull: the store is full. The server answers 503.
	ErrPendingFull = errors.New("too many pending handshakes")
	// ErrSourceFull: the source has too many pending handshakes. The server
	// answers 429 with Retry-After.
	ErrSourceFull = errors.New("too many pending handshakes from this source")
)

// Default limits of MemoryPendingStore.
const (
	DefaultMaxPending          = 4096
	DefaultMaxPendingPerSource = 16
)

// MemoryPendingStore is an in-process PendingStore with a global and a
// per-source cap. Pending handshakes are lost on restart (clients simply start
// over) and are not shared between processes; use a shared store when
// requests for one handshake may reach different instances.
type MemoryPendingStore struct {
	mu     sync.Mutex
	max    int
	maxSrc int
	m      map[string]PendingHandshake
	perSrc map[string]int
}

// NewMemoryPendingStore returns a store holding at most max handshakes, and
// at most maxPerSource per source. Non-positive values use the defaults.
func NewMemoryPendingStore(max, maxPerSource int) *MemoryPendingStore {
	if max <= 0 {
		max = DefaultMaxPending
	}
	if maxPerSource <= 0 {
		maxPerSource = DefaultMaxPendingPerSource
	}
	return &MemoryPendingStore{max: max, maxSrc: maxPerSource, m: make(map[string]PendingHandshake), perSrc: make(map[string]int)}
}

func (s *MemoryPendingStore) Put(_ context.Context, p PendingHandshake, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.m[p.ID]; dup {
		return errors.New("duplicate pending handshake id")
	}
	if s.perSrc[p.Source] >= s.maxSrc || len(s.m) >= s.max {
		s.purgeLocked(now)
		if s.perSrc[p.Source] >= s.maxSrc {
			return ErrSourceFull
		}
		if len(s.m) >= s.max {
			return ErrPendingFull
		}
	}
	s.m[p.ID] = p
	s.perSrc[p.Source]++
	return nil
}

func (s *MemoryPendingStore) Take(_ context.Context, id string, now time.Time) (*PendingHandshake, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.m[id]
	if !ok {
		return nil, nil
	}
	s.removeLocked(p)
	if !now.Before(p.ExpiresAt) {
		return nil, nil
	}
	return &p, nil
}

// Purge drops expired handshakes. Put purges by itself when a limit is hit,
// so calling Purge is optional; it only releases memory sooner.
func (s *MemoryPendingStore) Purge(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.purgeLocked(now)
}

// Len returns the number of stored (possibly expired) handshakes.
func (s *MemoryPendingStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

func (s *MemoryPendingStore) purgeLocked(now time.Time) {
	for _, p := range s.m {
		if !now.Before(p.ExpiresAt) {
			s.removeLocked(p)
		}
	}
}

func (s *MemoryPendingStore) removeLocked(p PendingHandshake) {
	delete(s.m, p.ID)
	if n := s.perSrc[p.Source] - 1; n > 0 {
		s.perSrc[p.Source] = n
	} else {
		delete(s.perSrc, p.Source)
	}
}

// SourceKey maps a RemoteAddr to the unit per-source limits count: the IPv4
// address, or the /64 prefix for IPv6 (a single host usually owns a whole
// /64, so counting individual v6 addresses would be trivial to evade).
func SourceKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	pfx, _ := addr.WithZone("").Prefix(64)
	return pfx.String()
}
