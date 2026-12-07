// Copyright 2026 JC-Lab
// SPDX-License-Identifier: Apache-2.0

// Package noiseauth authenticates a client to a server with a Noise
// Noise_XX1_25519_ChaChaPoly_SHA256 handshake (a deferred variant of XX)
// carried over two request/response round trips:
//
//	round trip 1  initiator -> responder : msg1 = e
//	              responder -> initiator : msg2 = e, ee, s        (payload: NewSession)
//	round trip 2  initiator -> responder : msg3 = es, s, se       (payload: application data)
//
// The initiator's static key and its msg3 payload travel encrypted, and "se"
// proves the initiator owns that key before the responder sees it. Both sides
// end with the same Result, from which shared keys can be derived (see
// Result.DeriveKey).
//
// This package is transport agnostic. Subpackages add an HTTP server
// (noiseauth/server), an HTTP client (noiseauth/client) and an optional RFC
// 9421 request-signing profile keyed by the handshake (noiseauth/httpsig).
// Which peer keys are accepted is decided by a callback (Config.VerifyPeer).
// Session lifetime (heartbeats, expiry, logout) is left to the application.
//
// Between msg2 and msg3 the responder keeps a Pending value. It can be
// serialized (Pending.MarshalBinary), so it may live in any store, not only
// in process memory.
package noiseauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/flynn/noise"
	"golang.org/x/crypto/hkdf"
)

// DefaultPrologue is used when Config.Prologue is empty. Applications should
// set their own prologue so that peers of different protocols (or versions)
// fail the handshake instead of interoperating by accident.
var DefaultPrologue = []byte("noiseauth/XX1/v1")

// HeaderSessionID is the HTTP header that carries NewSession.SessionID on the
// second round trip (used by noiseauth/server and noiseauth/client).
const HeaderSessionID = "Session-Id"

// PatternXX1 is the deferred XX pattern from the Noise specification
// (section 18): the responder's "es" moves to the initiator's final message.
var PatternXX1 = noise.HandshakePattern{
	Name: "XX1",
	Messages: [][]noise.MessagePattern{
		{noise.MessagePatternE},
		{noise.MessagePatternE, noise.MessagePatternDHEE, noise.MessagePatternS},
		{noise.MessagePatternDHES, noise.MessagePatternS, noise.MessagePatternDHSE},
	},
}

var cipherSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)

// Config is shared by both roles.
type Config struct {
	// Static is this side's long-term key pair.
	Static Keypair
	// Prologue binds both sides to an application protocol and version. It
	// must be identical on both sides. Empty means DefaultPrologue.
	Prologue []byte
	// VerifyPeer, if set, is called with the peer's static public key as
	// soon as the handshake reveals it; a non-nil error aborts the handshake
	// with an error wrapping ErrPeerRejected.
	//
	// The initiator calls it while reading msg2, before it builds msg3, so
	// its own static key and msg3 payload are never sent to a rejected
	// responder. If nil, the initiator accepts any responder key.
	//
	// The responder calls it while reading msg3, after "se" has proven the
	// key. If nil, the responder accepts any initiator key at this layer and
	// the application must authorize Result.PeerStatic itself.
	VerifyPeer func(peerStatic []byte) error
}

// ErrPeerRejected is wrapped by handshake errors caused by Config.VerifyPeer.
var ErrPeerRejected = errors.New("noiseauth: peer static key rejected")

func (c *Config) verifyPeer(hs *noise.HandshakeState) error {
	if c.VerifyPeer == nil {
		return nil
	}
	if err := c.VerifyPeer(append([]byte(nil), hs.PeerStatic()...)); err != nil {
		return &peerRejectedError{err}
	}
	return nil
}

// peerRejectedError matches ErrPeerRejected and unwraps to the VerifyPeer
// error. (fmt.Errorf with two %w needs Go 1.20.)
type peerRejectedError struct{ err error }

func (e *peerRejectedError) Error() string        { return ErrPeerRejected.Error() + ": " + e.err.Error() }
func (e *peerRejectedError) Unwrap() error        { return e.err }
func (e *peerRejectedError) Is(target error) bool { return target == ErrPeerRejected }

func (c *Config) prologue() []byte {
	if len(c.Prologue) == 0 {
		return DefaultPrologue
	}
	return c.Prologue
}

func (c *Config) newState(initiator bool, rng io.Reader) (*noise.HandshakeState, error) {
	if len(c.Static.Private) != KeySize || len(c.Static.Public) != KeySize {
		return nil, errors.New("noiseauth: static key pair not set")
	}
	if rng == nil {
		rng = rand.Reader
	}
	return noise.NewHandshakeState(noise.Config{
		CipherSuite:   cipherSuite,
		Random:        rng,
		Pattern:       PatternXX1,
		Initiator:     initiator,
		Prologue:      c.prologue(),
		StaticKeypair: c.Static,
	})
}

// NewSession is the msg2 payload (encrypted under the ee key).
type NewSession struct {
	// SessionID identifies the pending handshake; the initiator echoes it on
	// the second round trip. Applications may keep using it as their own
	// session id after the handshake.
	SessionID string `json:"session_id"`
	// ConfirmBeforeMs (Unix milliseconds) is when the responder drops the
	// pending handshake if msg3 has not arrived.
	ConfirmBeforeMs int64 `json:"confirm_before"`
}

// Result is what a completed handshake yields on either side.
type Result struct {
	// PeerStatic is the other side's static public key, already accepted by
	// Config.VerifyPeer if one was set.
	PeerStatic []byte
	// HandshakeHash is the Noise handshake hash (channel binding value).
	HandshakeHash []byte
	// Send and Recv are the Noise transport cipher states from this side's
	// point of view, for applications that want to encrypt with them
	// directly. They are not safe for concurrent use.
	Send, Recv *noise.CipherState

	ikm []byte // k_c2s || k_s2c, captured before any use of Send/Recv
}

// DeriveKey derives size bytes of key material bound to this handshake:
//
//	HKDF-SHA256(ikm = k_c2s || k_s2c, salt = handshake hash, info)
//
// Both sides obtain the same value. In XX1 the transport keys depend on ee,
// es and se, i.e. on both static and both ephemeral private keys. Use a
// distinct info string for every purpose.
func (r *Result) DeriveKey(info string, size int) ([]byte, error) {
	if len(r.ikm) == 0 {
		return nil, errors.New("noiseauth: empty result")
	}
	out := make([]byte, size)
	if _, err := io.ReadFull(hkdf.New(sha256.New, r.ikm, r.HandshakeHash, []byte(info)), out); err != nil {
		return nil, err
	}
	return out, nil
}

func newResult(hs *noise.HandshakeState, c2s, s2c *noise.CipherState, initiator bool) (*Result, error) {
	if c2s == nil || s2c == nil {
		return nil, errors.New("noise handshake not complete after msg3")
	}
	k1, k2 := c2s.UnsafeKey(), s2c.UnsafeKey()
	r := &Result{
		PeerStatic:    append([]byte(nil), hs.PeerStatic()...),
		HandshakeHash: append([]byte(nil), hs.ChannelBinding()...),
		ikm:           append(k1[:], k2[:]...),
	}
	if initiator {
		r.Send, r.Recv = c2s, s2c
	} else {
		r.Send, r.Recv = s2c, c2s
	}
	return r, nil
}

// ---- initiator (client) ----

// Initiator runs the client side of one handshake. It is not safe for
// concurrent use and cannot be reused.
type Initiator struct {
	cfg        Config
	hs         *noise.HandshakeState
	sessionNew *NewSession
}

func NewInitiator(cfg Config) (*Initiator, error) {
	hs, err := cfg.newState(true, nil)
	if err != nil {
		return nil, err
	}
	return &Initiator{cfg: cfg, hs: hs}, nil
}

// Start builds msg1.
func (c *Initiator) Start() ([]byte, error) {
	msg, _, _, err := c.hs.WriteMessage(nil, nil)
	return msg, err
}

// ReadNew consumes msg2 and checks the responder's static key with
// Config.VerifyPeer.
func (c *Initiator) ReadNew(msg2 []byte) (*NewSession, error) {
	payload, _, _, err := c.hs.ReadMessage(nil, msg2)
	if err != nil {
		return nil, fmt.Errorf("noise read msg2: %w", err)
	}
	if err := c.cfg.verifyPeer(c.hs); err != nil {
		return nil, err
	}
	var ns NewSession
	if err := json.Unmarshal(payload, &ns); err != nil {
		return nil, fmt.Errorf("decode new-session payload: %w", err)
	}
	if ns.SessionID == "" {
		return nil, errors.New("new-session payload has no session_id")
	}
	c.sessionNew = &ns
	return &ns, nil
}

// Confirm builds msg3 carrying payload (encrypted; application-defined, may
// be empty) and completes the handshake.
func (c *Initiator) Confirm(payload []byte) ([]byte, *Result, error) {
	if c.sessionNew == nil {
		return nil, nil, errors.New("Confirm before ReadNew")
	}
	msg, c2s, s2c, err := c.hs.WriteMessage(nil, payload)
	if err != nil {
		return nil, nil, fmt.Errorf("noise write msg3: %w", err)
	}
	res, err := newResult(c.hs, c2s, s2c, true)
	if err != nil {
		return nil, nil, err
	}
	return msg, res, nil
}

// ---- responder (server) ----

// Pending is the responder's state between msg2 and msg3.
//
// It does not hold a live noise.HandshakeState (which cannot be serialized).
// Instead it records msg1, the msg2 payload and the responder's ephemeral
// private key; Finish replays msg1/msg2 deterministically to rebuild the
// state. The ephemeral private key makes a Pending (and its MarshalBinary
// form) SECRET: store it like a session key, and delete it once used or
// expired.
type Pending struct {
	ephemeral []byte
	msg1      []byte
	payload   []byte // exact msg2 plaintext payload
}

// Accept consumes msg1 and builds msg2 carrying ns (encrypted).
func Accept(cfg Config, msg1 []byte, ns NewSession) (*Pending, []byte, error) {
	if ns.SessionID == "" {
		return nil, nil, errors.New("noiseauth: empty session id")
	}
	payload, err := json.Marshal(ns)
	if err != nil {
		return nil, nil, err
	}
	eph := make([]byte, KeySize)
	if _, err := rand.Read(eph); err != nil {
		return nil, nil, err
	}
	p := &Pending{ephemeral: eph, msg1: append([]byte(nil), msg1...), payload: payload}
	_, msg2, err := p.replay(cfg)
	if err != nil {
		return nil, nil, err
	}
	return p, msg2, nil
}

// replay runs msg1 and msg2 through a fresh responder state. Given the same
// ephemeral key the result (and msg2) is identical every time.
func (p *Pending) replay(cfg Config) (*noise.HandshakeState, []byte, error) {
	hs, err := cfg.newState(false, newFixedReader(p.ephemeral))
	if err != nil {
		return nil, nil, err
	}
	if _, _, _, err := hs.ReadMessage(nil, p.msg1); err != nil {
		return nil, nil, fmt.Errorf("noise read msg1: %w", err)
	}
	msg2, _, _, err := hs.WriteMessage(nil, p.payload)
	if err != nil {
		return nil, nil, fmt.Errorf("noise write msg2: %w", err)
	}
	return hs, msg2, nil
}

// Finish consumes msg3 and returns its payload and the handshake result. cfg
// must match the one given to Accept. Result.PeerStatic is proven by "se"
// and checked with cfg.VerifyPeer; without VerifyPeer the caller MUST decide
// whether that key is allowed.
func (p *Pending) Finish(cfg Config, msg3 []byte) ([]byte, *Result, error) {
	hs, _, err := p.replay(cfg)
	if err != nil {
		return nil, nil, err
	}
	payload, c2s, s2c, err := hs.ReadMessage(nil, msg3)
	if err != nil {
		return nil, nil, fmt.Errorf("noise read msg3: %w", err)
	}
	if err := cfg.verifyPeer(hs); err != nil {
		return nil, nil, err
	}
	res, err := newResult(hs, c2s, s2c, false)
	if err != nil {
		return nil, nil, err
	}
	return payload, res, nil
}

const pendingVersion = 1

// MarshalBinary encodes p. The output contains the responder's ephemeral
// private key; see Pending.
func (p *Pending) MarshalBinary() ([]byte, error) {
	b := make([]byte, 0, 1+KeySize+binary.MaxVarintLen64+len(p.msg1)+len(p.payload))
	b = append(b, pendingVersion)
	b = append(b, p.ephemeral...)
	b = binary.AppendUvarint(b, uint64(len(p.msg1)))
	b = append(b, p.msg1...)
	b = append(b, p.payload...)
	return b, nil
}

// UnmarshalBinary decodes the output of MarshalBinary.
func (p *Pending) UnmarshalBinary(b []byte) error {
	if len(b) < 1+KeySize || b[0] != pendingVersion {
		return errors.New("noiseauth: invalid pending handshake encoding")
	}
	eph := b[1 : 1+KeySize]
	rest := b[1+KeySize:]
	n, k := binary.Uvarint(rest)
	if k <= 0 || n > uint64(len(rest)-k) {
		return errors.New("noiseauth: invalid pending handshake encoding")
	}
	rest = rest[k:]
	p.ephemeral = append([]byte(nil), eph...)
	p.msg1 = append([]byte(nil), rest[:n]...)
	p.payload = append([]byte(nil), rest[n:]...)
	return nil
}
