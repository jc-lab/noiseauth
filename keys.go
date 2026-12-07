// Copyright 2026 JC-Lab
// SPDX-License-Identifier: Apache-2.0

package noiseauth

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/flynn/noise"
)

// KeySize is the length of an X25519 public or private key.
const KeySize = 32

// Keypair is a static (long-term) X25519 key pair.
type Keypair = noise.DHKey

// GenerateKeypair returns a new random X25519 key pair.
func GenerateKeypair() (Keypair, error) {
	return noise.DH25519.GenerateKeypair(rand.Reader)
}

// KeypairFromPrivate rebuilds a key pair from its 32-byte private key.
func KeypairFromPrivate(priv []byte) (Keypair, error) {
	if len(priv) != KeySize {
		return Keypair{}, fmt.Errorf("x25519 private key must be %d bytes, got %d", KeySize, len(priv))
	}
	// DH25519.GenerateKeypair with a reader that yields exactly priv performs
	// the basepoint multiplication for us.
	return noise.DH25519.GenerateKeypair(newFixedReader(priv))
}

// EncodeKey encodes a key as standard base64 (44 characters for 32 bytes).
func EncodeKey(k []byte) string { return base64.StdEncoding.EncodeToString(k) }

// DecodeKey decodes a standard base64 key and checks that it is 32 bytes.
// Surrounding whitespace is ignored.
func DecodeKey(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	if len(b) != KeySize {
		return nil, fmt.Errorf("x25519 key must be %d bytes, got %d", KeySize, len(b))
	}
	return b, nil
}

// LoadOrCreateKeyFile reads a base64 private key from path, generating and
// writing a new one (mode 0600, parent directories 0700) if the file does not
// exist.
func LoadOrCreateKeyFile(path string) (kp Keypair, created bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		kp, err = GenerateKeypair()
		if err != nil {
			return kp, false, err
		}
		if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return kp, false, err
		}
		if err = os.WriteFile(path, []byte(EncodeKey(kp.Private)+"\n"), 0o600); err != nil {
			return kp, false, err
		}
		return kp, true, nil
	}
	if err != nil {
		return kp, false, err
	}
	priv, err := DecodeKey(string(data))
	if err != nil {
		return kp, false, fmt.Errorf("%s: %w", path, err)
	}
	kp, err = KeypairFromPrivate(priv)
	return kp, false, err
}

// fixedReader yields a fixed byte string once, then fails. It is used to feed
// a known private key into noise's key generation.
type fixedReader struct{ b []byte }

func newFixedReader(b []byte) io.Reader {
	return &fixedReader{b: append([]byte(nil), b...)}
}

func (r *fixedReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, errors.New("noiseauth: fixed key reader exhausted")
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}
