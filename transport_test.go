// Copyright 2026 JC-Lab
// SPDX-License-Identifier: Apache-2.0

package noiseauth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"testing"

	"github.com/jc-lab/noiseauth"
	"github.com/jc-lab/noiseauth/client"
	"github.com/jc-lab/noiseauth/server"
)

// frame is a toy message protocol (one JSON object per message over a
// stream), standing in for an application's own WebSocket protocol.
type frame struct {
	Op        string `json:"op,omitempty"` // "new" | "confirm" in requests
	SessionID string `json:"sid,omitempty"`
	Msg       []byte `json:"msg,omitempty"`
	Status    int    `json:"status,omitempty"` // errors only
	Error     string `json:"error,omitempty"`
}

type frameError struct {
	Status  int
	Message string
}

func (e *frameError) Error() string { return fmt.Sprintf("%d: %s", e.Status, e.Message) }

// frameTransport is the client side: a client.Transport over one connection.
type frameTransport struct {
	enc *json.Encoder
	dec *json.Decoder
}

func (t *frameTransport) roundTrip(req frame) ([]byte, error) {
	if err := t.enc.Encode(req); err != nil {
		return nil, err
	}
	var resp frame
	if err := t.dec.Decode(&resp); err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, &frameError{Status: resp.Status, Message: resp.Error}
	}
	return resp.Msg, nil
}

func (t *frameTransport) New(_ context.Context, msg1 []byte) ([]byte, error) {
	return t.roundTrip(frame{Op: "new", Msg: msg1})
}

func (t *frameTransport) Confirm(_ context.Context, sid string, msg3 []byte) ([]byte, error) {
	return t.roundTrip(frame{Op: "confirm", SessionID: sid, Msg: msg3})
}

// serveFrames is the server side: it answers frames with a.srv.Begin and
// a.srv.Confirm, applying the same allow-list and session table as the HTTP
// app.
func (a *app) serveFrames(conn net.Conn, source string) {
	ctx := context.Background()
	enc, dec := json.NewEncoder(conn), json.NewDecoder(conn)
	fail := func(err error) {
		var e *server.Error
		if !errors.As(err, &e) {
			e = &server.Error{Status: http.StatusInternalServerError, Message: "internal error"}
		}
		_ = enc.Encode(frame{Status: e.Status, Error: e.Message})
	}
	for {
		var req frame
		if err := dec.Decode(&req); err != nil {
			return
		}
		switch req.Op {
		case "new":
			st, err := a.srv.Begin(ctx, source, req.Msg)
			if err != nil {
				fail(err)
				continue
			}
			_ = enc.Encode(frame{Msg: st.Msg2})
		case "confirm":
			c, err := a.srv.Confirm(ctx, req.SessionID, req.Msg)
			if err != nil {
				fail(err)
				continue
			}
			a.mu.Lock()
			ok := a.allowed[noiseauth.EncodeKey(c.PeerStatic)]
			a.mu.Unlock()
			if !ok {
				fail(&server.Error{Status: http.StatusForbidden, Message: "client not allowed"})
				continue
			}
			key, err := c.Result.DeriveKey(keyInfo, 32)
			if err != nil {
				fail(err)
				continue
			}
			a.mu.Lock()
			a.sessions[c.SessionID] = key
			a.mu.Unlock()
			body, _ := json.Marshal(map[string]string{"session_id": c.SessionID})
			_ = enc.Encode(frame{Msg: body})
		default:
			fail(&server.Error{Status: http.StatusBadRequest, Message: "unknown op"})
		}
	}
}

func (a *app) dialFrames(t *testing.T) *frameTransport {
	t.Helper()
	cc, sc := net.Pipe()
	t.Cleanup(func() { cc.Close(); sc.Close() })
	go a.serveFrames(sc, "pipe")
	return &frameTransport{enc: json.NewEncoder(cc), dec: json.NewDecoder(cc)}
}

func wantStatus(t *testing.T, err error, status int) {
	t.Helper()
	var fe *frameError
	if !errors.As(err, &fe) || fe.Status != status {
		t.Fatalf("want status %d, got %v", status, err)
	}
}

func TestCustomTransportHandshake(t *testing.T) {
	a := newApp(t, nil)
	ckp, _ := noiseauth.GenerateKeypair()
	a.allow(ckp)

	c := &client.Client{Noise: noiseauth.Config{Static: ckp, Prologue: prologue}, Transport: a.dialFrames(t)}
	sess, err := c.Handshake(context.Background(), payload("h"))
	if err != nil {
		t.Fatal(err)
	}
	if sess.ConfirmRequest != nil || sess.ConfirmResponse != nil {
		t.Fatal("no HTTP exchange expected")
	}
	var got map[string]string
	if err := json.Unmarshal(sess.ConfirmBody, &got); err != nil || got["session_id"] != sess.ID {
		t.Fatalf("confirm body: %s %v", sess.ConfirmBody, err)
	}
	clientKey, _ := sess.Result.DeriveKey(keyInfo, 32)
	a.mu.Lock()
	serverKey := a.sessions[sess.ID]
	a.mu.Unlock()
	if !bytes.Equal(clientKey, serverKey) {
		t.Fatal("derived keys differ")
	}

	stranger, _ := noiseauth.GenerateKeypair()
	c = &client.Client{Noise: noiseauth.Config{Static: stranger, Prologue: prologue}, Transport: a.dialFrames(t)}
	_, err = c.Handshake(context.Background(), payload("h"))
	wantStatus(t, err, http.StatusForbidden)
}

func TestCustomTransportConfirmOnce(t *testing.T) {
	a := newApp(t, func(c *server.Config) {
		c.OnAbort = func(*http.Request, string, error) { t.Error("OnAbort is HTTP-only") }
	})
	ckp, _ := noiseauth.GenerateKeypair()
	a.allow(ckp)
	tr := a.dialFrames(t)
	ctx := context.Background()

	begin := func() (*noiseauth.Initiator, string) {
		hs, _ := noiseauth.NewInitiator(noiseauth.Config{Static: ckp, Prologue: prologue})
		msg1, _ := hs.Start()
		msg2, err := tr.New(ctx, msg1)
		if err != nil {
			t.Fatal(err)
		}
		ns, err := hs.ReadNew(msg2)
		if err != nil {
			t.Fatal(err)
		}
		return hs, ns.SessionID
	}

	// Tampered msg3 consumes the pending handshake.
	hs, sid := begin()
	msg3, _, _ := hs.Confirm(payload("h"))
	good := append([]byte(nil), msg3...)
	msg3[len(msg3)-1] ^= 1
	_, err := tr.Confirm(ctx, sid, msg3)
	wantStatus(t, err, http.StatusBadRequest)
	_, err = tr.Confirm(ctx, sid, good)
	wantStatus(t, err, http.StatusNotFound)

	// A successful confirm cannot be repeated.
	hs, sid = begin()
	msg3, _, _ = hs.Confirm(payload("h"))
	if _, err := tr.Confirm(ctx, sid, msg3); err != nil {
		t.Fatal(err)
	}
	_, err = tr.Confirm(ctx, sid, msg3)
	wantStatus(t, err, http.StatusNotFound)
	_, err = tr.Confirm(ctx, "", msg3)
	wantStatus(t, err, http.StatusBadRequest)

	// Oversized messages.
	_, err = tr.New(ctx, make([]byte, server.DefaultMaxMessageSize+1))
	wantStatus(t, err, http.StatusRequestEntityTooLarge)
}

func TestBeginLimitAndCancel(t *testing.T) {
	a := newApp(t, func(c *server.Config) { c.Pending = server.NewMemoryPendingStore(100, 1) })
	ckp, _ := noiseauth.GenerateKeypair()
	ctx := context.Background()
	msg1 := func() []byte {
		hs, _ := noiseauth.NewInitiator(noiseauth.Config{Static: ckp, Prologue: prologue})
		m, _ := hs.Start()
		return m
	}

	st, err := a.srv.Begin(ctx, "src", msg1())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.srv.Begin(ctx, "src", msg1()); !errors.Is(err, server.ErrSourceFull) {
		t.Fatalf("want ErrSourceFull, got %v", err)
	}
	if err := a.srv.Cancel(ctx, st.SessionID); err != nil {
		t.Fatal(err)
	}
	if _, err := a.srv.Begin(ctx, "src", msg1()); err != nil {
		t.Fatalf("Cancel must free the slot: %v", err)
	}
	if _, err := a.srv.Confirm(ctx, st.SessionID, nil); err == nil {
		t.Fatal("cancelled handshake must not confirm")
	}
}
