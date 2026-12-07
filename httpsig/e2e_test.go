// Copyright 2026 JC-Lab
// SPDX-License-Identifier: Apache-2.0

package httpsig_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jc-lab/noiseauth"
	"github.com/jc-lab/noiseauth/client"
	"github.com/jc-lab/noiseauth/httpsig"
	"github.com/jc-lab/noiseauth/server"
)

var prologue = []byte("noiseauth-test/v1")

const keyInfo = "noiseauth-test/hmac/v1"

// app: handshake with a signed confirm response, an in-memory session table
// and one signed endpoint.
type app struct {
	ts      *httptest.Server
	serverK noiseauth.Keypair

	mu       sync.Mutex
	sessions map[string][]byte // session id -> hmac key
}

func newApp(t *testing.T) *app {
	t.Helper()
	skp, _ := noiseauth.GenerateKeypair()
	a := &app{serverK: skp, sessions: map[string][]byte{}}
	srv, err := server.New(server.Config{
		Noise:     noiseauth.Config{Static: skp, Prologue: prologue},
		OnConfirm: a.onConfirm,
	})
	if err != nil {
		t.Fatal(err)
	}
	v := &httpsig.Verifier{
		Keys: httpsig.KeyStoreFunc(func(_ context.Context, id string) (*httpsig.Key, error) {
			a.mu.Lock()
			defer a.mu.Unlock()
			if k := a.sessions[id]; k != nil {
				return &httpsig.Key{Secret: k, Data: "session:" + id}, nil
			}
			return nil, nil
		}),
		Nonces: httpsig.NewMemoryNonceStore(),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /session/new", srv.HandleNew)
	mux.HandleFunc("POST /session/confirm", srv.HandleConfirm)
	mux.Handle("POST /echo", v.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := httpsig.FromContext(r.Context())
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"data": req.Key.Data.(string), "echo": string(body)})
	})))
	a.ts = httptest.NewServer(mux)
	t.Cleanup(a.ts.Close)
	return a
}

func (a *app) onConfirm(w http.ResponseWriter, r *http.Request, c *server.Confirmed) {
	key, err := httpsig.DeriveKey(c.Result, keyInfo)
	if err != nil {
		server.WriteError(w, &server.Error{Status: 500, Message: "internal error"})
		return
	}
	a.mu.Lock()
	a.sessions[c.SessionID] = key
	a.mu.Unlock()
	body, _ := json.Marshal(map[string]string{"session_id": c.SessionID, "hello": string(c.Payload)})
	w.Header().Set("Content-Type", "application/json")
	if err := httpsig.SignConfirmResponse(w.Header(), 200, body, c.SessionID, key); err != nil {
		server.WriteError(w, &server.Error{Status: 500, Message: "internal error"})
		return
	}
	w.WriteHeader(200)
	_, _ = w.Write(body)
}

// handshake runs a handshake whose confirm response must carry a valid
// signature.
func (a *app) handshake(t *testing.T) *client.Session {
	t.Helper()
	ckp, _ := noiseauth.GenerateKeypair()
	c := &client.Client{
		Noise:      noiseauth.Config{Static: ckp, Prologue: prologue},
		NewURL:     a.ts.URL + "/session/new",
		ConfirmURL: a.ts.URL + "/session/confirm",
		VerifyConfirm: func(s *client.Session) error {
			key, err := httpsig.DeriveKey(s.Result, keyInfo)
			if err != nil {
				return err
			}
			return httpsig.VerifyConfirmResponse(s.ConfirmResponse, s.ConfirmRequest, s.ConfirmBody, s.ID, key, time.Minute)
		},
	}
	sess, err := c.Handshake(context.Background(), []byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

// recorder keeps the last request it sent, so tests can replay it.
type recorder struct {
	last *http.Request
	body []byte
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r.body, _ = io.ReadAll(req.Body)
	r.last = req.Clone(req.Context())
	req.Body = io.NopCloser(bytes.NewReader(r.body))
	return http.DefaultTransport.RoundTrip(req)
}

func TestHandshakeAndSignedRequests(t *testing.T) {
	a := newApp(t)
	sess := a.handshake(t)

	key, _ := httpsig.DeriveKey(sess.Result, keyInfo)
	rec := &recorder{}
	hc := &http.Client{Transport: &httpsig.Transport{KeyID: sess.ID, Key: key, Base: rec}}
	resp, err := hc.Post(a.ts.URL+"/echo", "text/plain", strings.NewReader("hi"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var got map[string]string
	if err := json.Unmarshal(body, &got); err != nil || got["echo"] != "hi" || got["data"] != "session:"+sess.ID {
		t.Fatalf("echo: %s %v", body, err)
	}

	// Replaying the exact signed request is rejected (nonce already used).
	replay := rec.last.Clone(context.Background())
	replay.Body = io.NopCloser(bytes.NewReader(rec.body))
	rr, err := http.DefaultTransport.RoundTrip(replay)
	if err != nil {
		t.Fatal(err)
	}
	rb, _ := io.ReadAll(rr.Body)
	rr.Body.Close()
	if rr.StatusCode != 401 || !strings.Contains(string(rb), "replayed nonce") || rr.Header.Get("WWW-Authenticate") != "Signature" {
		t.Fatalf("replay: %d %s", rr.StatusCode, rb)
	}

	// A dropped session yields ErrUnauthorized.
	a.mu.Lock()
	delete(a.sessions, sess.ID)
	a.mu.Unlock()
	if _, err := hc.Post(a.ts.URL+"/echo", "text/plain", strings.NewReader("x")); !errors.Is(err, httpsig.ErrUnauthorized) {
		t.Fatalf("dropped session: %v", err)
	}
}

func TestResponseFromWrongKeyRejected(t *testing.T) {
	a := newApp(t)
	sess := a.handshake(t)
	// The server signs with the real key; a client holding another key must
	// not accept the response (its request is also rejected → 401).
	bad := bytes.Repeat([]byte{1}, 32)
	hc := &http.Client{Transport: &httpsig.Transport{KeyID: sess.ID, Key: bad}}
	if _, err := hc.Post(a.ts.URL+"/echo", "text/plain", strings.NewReader("x")); !errors.Is(err, httpsig.ErrUnauthorized) {
		t.Fatalf("wrong key: %v", err)
	}
}
