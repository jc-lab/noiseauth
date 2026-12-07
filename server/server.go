// Copyright 2026 JC-Lab
// SPDX-License-Identifier: Apache-2.0

// Package server serves the two HTTP round trips of a noiseauth handshake:
//
//	HandleNew      body msg1 -> body msg2 (application/octet-stream)
//	HandleConfirm  header Session-Id, body msg3 -> Config.OnConfirm writes the response
//
// Mount them on any paths, e.g.
//
//	mux.HandleFunc("POST /api/session/new", srv.HandleNew)
//	mux.HandleFunc("POST /api/session/confirm", srv.HandleConfirm)
//
// The server only runs the handshake. Deciding whether the client's static
// key is allowed, creating a session, and answering the confirm request are
// the job of Config.OnConfirm.
package server

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/jc-lab/noiseauth"
)

// Defaults for Config.
const (
	DefaultConfirmTimeout = time.Minute
	DefaultMaxMessageSize = 4 << 10
)

// Confirmed is a completed handshake, handed to Config.OnConfirm.
type Confirmed struct {
	SessionID string
	// PeerStatic is the client's static public key, proven by the handshake
	// and accepted by Noise.VerifyPeer. Without VerifyPeer it is NOT yet
	// authorized: OnConfirm must decide.
	PeerStatic []byte
	// Payload is the msg3 payload (application-defined, sent encrypted).
	Payload []byte
	Result  *noiseauth.Result
}

// Error is a failed request. Message is safe to show to the client; Cause is
// for logs.
type Error struct {
	Status    int
	Message   string
	Cause     error
	SessionID string
}

func (e *Error) Error() string {
	if e.Cause != nil {
		return e.Message + ": " + e.Cause.Error()
	}
	return e.Message
}

func (e *Error) Unwrap() error { return e.Cause }

type Config struct {
	// Noise holds the server static key, the protocol prologue and,
	// optionally, VerifyPeer to accept or reject client static keys. A
	// rejection answers 403 (and runs OnAbort).
	Noise noiseauth.Config

	// Pending stores handshakes between the two round trips. Default:
	// NewMemoryPendingStore(0, 0).
	Pending PendingStore
	// ConfirmTimeout is how long a pending handshake waits for msg3.
	ConfirmTimeout time.Duration
	// MaxMessageSize caps msg1/msg3 request bodies.
	MaxMessageSize int64
	// NewID returns a fresh, unguessable session id. Default: 18 random
	// bytes, base64url.
	NewID func() (string, error)
	// Source maps a request to its per-source limit unit. Default:
	// SourceKey(r.RemoteAddr). Behind a reverse proxy, derive it from a
	// trusted forwarding header instead.
	Source func(r *http.Request) string

	// OnNew, if set, runs after msg2 is built and the pending handshake is
	// stored, before msg2 is sent. Returning an error aborts the handshake;
	// a *Error controls the response, anything else answers 500.
	OnNew func(r *http.Request, sessionID string, confirmBefore time.Time) error
	// OnConfirm (required) handles a completed handshake and writes the
	// response. If Noise.VerifyPeer is nil it must check c.PeerStatic
	// against the application's allow-list. When using noiseauth/httpsig, sign the response with
	// httpsig.SignConfirmResponse so the client can tell that the server
	// finished the same handshake.
	OnConfirm func(w http.ResponseWriter, r *http.Request, c *Confirmed)
	// OnAbort, if set, is told when a pending handshake was taken from the
	// store but failed to complete (bad msg3 or a key rejected by
	// Noise.VerifyPeer), so the application can drop state it created in
	// OnNew.
	OnAbort func(r *http.Request, sessionID string, err error)
	// OnError writes error responses. Default: WriteError.
	OnError func(w http.ResponseWriter, r *http.Request, e *Error)

	// Now returns the current time. Default: time.Now.
	Now func() time.Time
}

type Server struct {
	cfg Config
}

func New(cfg Config) (*Server, error) {
	if len(cfg.Noise.Static.Private) != noiseauth.KeySize {
		return nil, errors.New("noiseauth/server: Noise.Static not set")
	}
	if cfg.OnConfirm == nil {
		return nil, errors.New("noiseauth/server: OnConfirm is required")
	}
	if cfg.Pending == nil {
		cfg.Pending = NewMemoryPendingStore(0, 0)
	}
	if cfg.ConfirmTimeout <= 0 {
		cfg.ConfirmTimeout = DefaultConfirmTimeout
	}
	if cfg.MaxMessageSize <= 0 {
		cfg.MaxMessageSize = DefaultMaxMessageSize
	}
	if cfg.NewID == nil {
		cfg.NewID = RandomID
	}
	if cfg.Source == nil {
		cfg.Source = func(r *http.Request) string { return SourceKey(r.RemoteAddr) }
	}
	if cfg.OnError == nil {
		cfg.OnError = func(w http.ResponseWriter, _ *http.Request, e *Error) { WriteError(w, e) }
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Server{cfg: cfg}, nil
}

// HandleNew consumes msg1 and answers msg2. The client is still anonymous.
func (s *Server) HandleNew(w http.ResponseWriter, r *http.Request) {
	msg1, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.MaxMessageSize))
	if err != nil {
		s.fail(w, r, &Error{Status: http.StatusBadRequest, Message: "bad request body", Cause: err})
		return
	}
	sid, err := s.cfg.NewID()
	if err != nil {
		s.fail(w, r, &Error{Status: http.StatusInternalServerError, Message: "internal error", Cause: err})
		return
	}
	now := s.cfg.Now()
	confirmBefore := now.Add(s.cfg.ConfirmTimeout)
	pending, msg2, err := noiseauth.Accept(s.cfg.Noise, msg1, noiseauth.NewSession{
		SessionID: sid, ConfirmBeforeMs: confirmBefore.UnixMilli(),
	})
	if err != nil {
		s.fail(w, r, &Error{Status: http.StatusBadRequest, Message: "invalid handshake message", Cause: err})
		return
	}
	state, err := pending.MarshalBinary()
	if err != nil {
		s.fail(w, r, &Error{Status: http.StatusInternalServerError, Message: "internal error", Cause: err})
		return
	}
	err = s.cfg.Pending.Put(r.Context(), PendingHandshake{
		ID: sid, Source: s.cfg.Source(r), ExpiresAt: confirmBefore, State: state,
	}, now)
	switch {
	case errors.Is(err, ErrSourceFull):
		w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(s.cfg.ConfirmTimeout)))
		s.fail(w, r, &Error{Status: http.StatusTooManyRequests, Message: "too many pending handshakes from this address, retry later", Cause: err})
		return
	case errors.Is(err, ErrPendingFull):
		s.fail(w, r, &Error{Status: http.StatusServiceUnavailable, Message: "too many pending handshakes, retry later", Cause: err})
		return
	case err != nil:
		s.fail(w, r, &Error{Status: http.StatusInternalServerError, Message: "internal error", Cause: err})
		return
	}
	if s.cfg.OnNew != nil {
		if err := s.cfg.OnNew(r, sid, confirmBefore); err != nil {
			_, _ = s.cfg.Pending.Take(r.Context(), sid, now)
			var e *Error
			if !errors.As(err, &e) {
				e = &Error{Status: http.StatusInternalServerError, Message: "internal error", Cause: err}
			}
			e.SessionID = sid
			s.fail(w, r, e)
			return
		}
	}

	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(msg2)
}

// HandleConfirm consumes msg3 for the pending handshake named by the
// Session-Id header. Each pending handshake can be tried once: it is removed
// from the store whatever the outcome. On success OnConfirm writes the
// response.
func (s *Server) HandleConfirm(w http.ResponseWriter, r *http.Request) {
	sid := r.Header.Get(noiseauth.HeaderSessionID)
	msg3, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.MaxMessageSize))
	if err != nil {
		s.fail(w, r, &Error{Status: http.StatusBadRequest, Message: "bad request body", Cause: err, SessionID: sid})
		return
	}
	if sid == "" {
		s.fail(w, r, &Error{Status: http.StatusBadRequest, Message: "missing " + noiseauth.HeaderSessionID + " header"})
		return
	}
	p, err := s.cfg.Pending.Take(r.Context(), sid, s.cfg.Now())
	if err != nil {
		s.fail(w, r, &Error{Status: http.StatusInternalServerError, Message: "internal error", Cause: err, SessionID: sid})
		return
	}
	if p == nil {
		s.fail(w, r, &Error{Status: http.StatusNotFound, Message: "unknown or expired pending session", SessionID: sid})
		return
	}

	payload, res, err := finish(s.cfg.Noise, p.State, msg3)
	if err != nil {
		if s.cfg.OnAbort != nil {
			s.cfg.OnAbort(r, sid, err)
		}
		if errors.Is(err, noiseauth.ErrPeerRejected) {
			s.fail(w, r, &Error{Status: http.StatusForbidden, Message: "client not allowed", Cause: err, SessionID: sid})
			return
		}
		s.fail(w, r, &Error{Status: http.StatusBadRequest, Message: "invalid handshake message", Cause: err, SessionID: sid})
		return
	}
	s.cfg.OnConfirm(w, r, &Confirmed{SessionID: sid, PeerStatic: res.PeerStatic, Payload: payload, Result: res})
}

func finish(cfg noiseauth.Config, state, msg3 []byte) ([]byte, *noiseauth.Result, error) {
	var p noiseauth.Pending
	if err := p.UnmarshalBinary(state); err != nil {
		return nil, nil, fmt.Errorf("pending state: %w", err)
	}
	return p.Finish(cfg, msg3)
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, e *Error) {
	var mbe *http.MaxBytesError
	if errors.As(e.Cause, &mbe) {
		e.Status, e.Message = http.StatusRequestEntityTooLarge, "request body too large"
	}
	s.cfg.OnError(w, r, e)
}

// WriteError writes e as an unsigned JSON body {"error": e.Message}.
func WriteError(w http.ResponseWriter, e *Error) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": e.Message})
}

func retryAfterSeconds(d time.Duration) int {
	if n := int(d / time.Second); n > 1 {
		return n
	}
	return 1
}

// RandomID returns 18 random bytes as base64url (24 characters).
func RandomID() (string, error) {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
