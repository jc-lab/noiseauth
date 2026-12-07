// Copyright 2026 JC-Lab
// SPDX-License-Identifier: Apache-2.0

package noiseauth_test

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
	"sync/atomic"
	"testing"
	"time"

	"github.com/jc-lab/noiseauth"
	"github.com/jc-lab/noiseauth/client"
	"github.com/jc-lab/noiseauth/httpsig"
	"github.com/jc-lab/noiseauth/server"
)

var prologue = []byte("noiseauth-test/v1")

const keyInfo = "noiseauth-test/hmac/v1"

// app is a minimal application on top of noiseauth: an allow-list, an
// in-memory session table and one signed endpoint.
type app struct {
	t       *testing.T
	ts      *httptest.Server
	srv     *server.Server
	serverK noiseauth.Keypair
	nonces  *httpsig.MemoryNonceStore

	mu       sync.Mutex
	allowed  map[string]bool
	sessions map[string][]byte // session id -> hmac key
	aborted  atomic.Int32
}

type hello struct {
	Hostname string `json:"hostname"`
}

func newApp(t *testing.T, mutate func(*server.Config)) *app {
	t.Helper()
	skp, _ := noiseauth.GenerateKeypair()
	a := &app{t: t, serverK: skp, nonces: httpsig.NewMemoryNonceStore(), allowed: map[string]bool{}, sessions: map[string][]byte{}}
	cfg := server.Config{
		Noise:     noiseauth.Config{Static: skp, Prologue: prologue},
		OnConfirm: a.onConfirm,
		OnAbort:   func(*http.Request, string, error) { a.aborted.Add(1) },
	}
	if mutate != nil {
		mutate(&cfg)
	}
	srv, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.srv = srv
	v := &httpsig.Verifier{
		Keys: httpsig.KeyStoreFunc(func(_ context.Context, id string) (*httpsig.Key, error) {
			a.mu.Lock()
			defer a.mu.Unlock()
			if k := a.sessions[id]; k != nil {
				return &httpsig.Key{Secret: k, Data: "session:" + id}, nil
			}
			return nil, nil
		}),
		Nonces: a.nonces,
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
	var h hello
	if err := json.Unmarshal(c.Payload, &h); err != nil {
		server.WriteError(w, &server.Error{Status: 400, Message: "bad hello"})
		return
	}
	a.mu.Lock()
	ok := a.allowed[noiseauth.EncodeKey(c.PeerStatic)]
	a.mu.Unlock()
	if !ok {
		server.WriteError(w, &server.Error{Status: http.StatusForbidden, Message: "client not allowed"})
		return
	}
	key, err := httpsig.DeriveKey(c.Result, keyInfo)
	if err != nil {
		server.WriteError(w, &server.Error{Status: 500, Message: "internal error"})
		return
	}
	a.mu.Lock()
	a.sessions[c.SessionID] = key
	a.mu.Unlock()
	body, _ := json.Marshal(map[string]string{"session_id": c.SessionID, "hostname": h.Hostname})
	w.Header().Set("Content-Type", "application/json")
	if err := httpsig.SignConfirmResponse(w.Header(), 200, body, c.SessionID, key); err != nil {
		server.WriteError(w, &server.Error{Status: 500, Message: "internal error"})
		return
	}
	w.WriteHeader(200)
	_, _ = w.Write(body)
}

func (a *app) client(kp noiseauth.Keypair, verify bool) *client.Client {
	c := &client.Client{
		Noise:      noiseauth.Config{Static: kp, Prologue: prologue},
		NewURL:     a.ts.URL + "/session/new",
		ConfirmURL: a.ts.URL + "/session/confirm",
	}
	if verify {
		c.VerifyConfirm = func(s *client.Session) error {
			key, err := httpsig.DeriveKey(s.Result, keyInfo)
			if err != nil {
				return err
			}
			return httpsig.VerifyConfirmResponse(s.ConfirmResponse, s.ConfirmRequest, s.ConfirmBody, s.ID, key, time.Minute)
		}
	}
	return c
}

func (a *app) allow(kp noiseauth.Keypair) {
	a.mu.Lock()
	a.allowed[noiseauth.EncodeKey(kp.Public)] = true
	a.mu.Unlock()
}

func payload(host string) []byte {
	b, _ := json.Marshal(hello{Hostname: host})
	return b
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
	a := newApp(t, nil)
	ckp, _ := noiseauth.GenerateKeypair()
	a.allow(ckp)

	sess, err := a.client(ckp, true).Handshake(context.Background(), payload("host-1"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sess.Result.PeerStatic, a.serverK.Public) {
		t.Fatal("server static key")
	}
	if !strings.Contains(string(sess.ConfirmBody), `"hostname":"host-1"`) {
		t.Fatalf("confirm body: %s", sess.ConfirmBody)
	}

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
	a := newApp(t, nil)
	ckp, _ := noiseauth.GenerateKeypair()
	a.allow(ckp)
	sess, err := a.client(ckp, true).Handshake(context.Background(), payload("h"))
	if err != nil {
		t.Fatal(err)
	}
	// The server signs with the real key; a client holding another key must
	// not accept the response (its request is also rejected → 401).
	bad := bytes.Repeat([]byte{1}, 32)
	hc := &http.Client{Transport: &httpsig.Transport{KeyID: sess.ID, Key: bad}}
	if _, err := hc.Post(a.ts.URL+"/echo", "text/plain", strings.NewReader("x")); !errors.Is(err, httpsig.ErrUnauthorized) {
		t.Fatalf("wrong key: %v", err)
	}
}

func TestNotAllowedClient(t *testing.T) {
	a := newApp(t, nil)
	ckp, _ := noiseauth.GenerateKeypair()
	_, err := a.client(ckp, true).Handshake(context.Background(), payload("h"))
	var se *client.StatusError
	if !errors.As(err, &se) || se.StatusCode != http.StatusForbidden {
		t.Fatalf("want 403, got %v", err)
	}
}

func TestConfirmOnceAndAbort(t *testing.T) {
	a := newApp(t, nil)
	ckp, _ := noiseauth.GenerateKeypair()
	a.allow(ckp)
	cfg := noiseauth.Config{Static: ckp, Prologue: prologue}

	post := func(path, sid string, body []byte) (int, []byte) {
		req, _ := http.NewRequest("POST", a.ts.URL+path, bytes.NewReader(body))
		if sid != "" {
			req.Header.Set(noiseauth.HeaderSessionID, sid)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	begin := func() (*noiseauth.Initiator, string) {
		hs, _ := noiseauth.NewInitiator(cfg)
		msg1, _ := hs.Start()
		code, msg2 := post("/session/new", "", msg1)
		if code != 200 {
			t.Fatalf("/new: %d %s", code, msg2)
		}
		ns, err := hs.ReadNew(msg2)
		if err != nil {
			t.Fatal(err)
		}
		return hs, ns.SessionID
	}

	// Tampered msg3: 400, OnAbort runs, and the handshake is gone.
	hs, sid := begin()
	msg3, _, _ := hs.Confirm(payload("h"))
	good := append([]byte(nil), msg3...)
	msg3[len(msg3)-1] ^= 1
	if code, _ := post("/session/confirm", sid, msg3); code != 400 || a.aborted.Load() != 1 {
		t.Fatalf("tampered: %d aborted=%d", code, a.aborted.Load())
	}
	if code, _ := post("/session/confirm", sid, good); code != 404 {
		t.Fatalf("after failed confirm: %d", code)
	}

	// A successful confirm cannot be repeated.
	hs, sid = begin()
	msg3, _, _ = hs.Confirm(payload("h"))
	if code, b := post("/session/confirm", sid, msg3); code != 200 {
		t.Fatalf("confirm: %d %s", code, b)
	}
	if code, _ := post("/session/confirm", sid, msg3); code != 404 {
		t.Fatalf("second confirm: %d", code)
	}
	if code, _ := post("/session/confirm", "", msg3); code != 400 {
		t.Fatalf("missing header: %d", code)
	}
}

func TestPendingLimitAndExpiry(t *testing.T) {
	var now atomic.Pointer[time.Time]
	t0 := time.Now()
	now.Store(&t0)
	a := newApp(t, func(c *server.Config) {
		c.Pending = server.NewMemoryPendingStore(100, 2)
		c.Now = func() time.Time { return *now.Load() }
	})
	ckp, _ := noiseauth.GenerateKeypair()
	a.allow(ckp)
	newOnly := func() int {
		hs, _ := noiseauth.NewInitiator(noiseauth.Config{Static: ckp, Prologue: prologue})
		msg1, _ := hs.Start()
		resp, err := http.Post(a.ts.URL+"/session/new", "application/octet-stream", bytes.NewReader(msg1))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == 429 && resp.Header.Get("Retry-After") != "60" {
			t.Fatalf("Retry-After=%q", resp.Header.Get("Retry-After"))
		}
		return resp.StatusCode
	}
	if newOnly() != 200 || newOnly() != 200 || newOnly() != 429 {
		t.Fatal("per-source limit")
	}
	later := t0.Add(61 * time.Second)
	now.Store(&later)
	if newOnly() != 200 {
		t.Fatal("expired handshakes must free their slots")
	}
}

// Noise only: no httpsig at all. The application uses the handshake result
// directly.
func TestNoiseOnly(t *testing.T) {
	skp, _ := noiseauth.GenerateKeypair()
	var serverKey []byte
	srv, err := server.New(server.Config{
		Noise: noiseauth.Config{Static: skp},
		OnConfirm: func(w http.ResponseWriter, r *http.Request, c *server.Confirmed) {
			serverKey, _ = c.Result.DeriveKey("app/key", 32)
			w.WriteHeader(http.StatusOK)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /n", srv.HandleNew)
	mux.HandleFunc("POST /c", srv.HandleConfirm)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	ckp, _ := noiseauth.GenerateKeypair()
	c := &client.Client{Noise: noiseauth.Config{Static: ckp}, NewURL: ts.URL + "/n", ConfirmURL: ts.URL + "/c"}
	sess, err := c.Handshake(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	clientKey, _ := sess.Result.DeriveKey("app/key", 32)
	if len(clientKey) != 32 || !bytes.Equal(clientKey, serverKey) {
		t.Fatal("derived keys differ")
	}
}

func TestClientPinsServerKey(t *testing.T) {
	var confirms atomic.Int32
	a := newApp(t, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /session/new", a.srv.HandleNew)
	mux.HandleFunc("POST /session/confirm", func(w http.ResponseWriter, r *http.Request) {
		confirms.Add(1)
		a.srv.HandleConfirm(w, r)
	})
	a.ts.Config.Handler = mux
	ckp, _ := noiseauth.GenerateKeypair()
	a.allow(ckp)

	pin := func(want []byte) func([]byte) error {
		return func(got []byte) error {
			if !bytes.Equal(got, want) {
				return errors.New("server key does not match pin")
			}
			return nil
		}
	}
	c := a.client(ckp, true)
	other, _ := noiseauth.GenerateKeypair()
	c.Noise.VerifyPeer = pin(other.Public)
	if _, err := c.Handshake(context.Background(), payload("h")); !errors.Is(err, noiseauth.ErrPeerRejected) {
		t.Fatalf("wrong pin: %v", err)
	}
	if confirms.Load() != 0 {
		t.Fatal("msg3 must not be sent to a rejected server")
	}
	c.Noise.VerifyPeer = pin(a.serverK.Public)
	if _, err := c.Handshake(context.Background(), payload("h")); err != nil {
		t.Fatalf("right pin: %v", err)
	}
}

func TestServerVerifyPeer(t *testing.T) {
	allowedKey, _ := noiseauth.GenerateKeypair()
	a := newApp(t, func(c *server.Config) {
		c.Noise.VerifyPeer = func(k []byte) error {
			if !bytes.Equal(k, allowedKey.Public) {
				return errors.New("not on the list")
			}
			return nil
		}
	})
	a.allow(allowedKey)
	stranger, _ := noiseauth.GenerateKeypair()
	a.allow(stranger) // OnConfirm would accept it, VerifyPeer must not
	_, err := a.client(stranger, true).Handshake(context.Background(), payload("h"))
	var se *client.StatusError
	if !errors.As(err, &se) || se.StatusCode != http.StatusForbidden || a.aborted.Load() != 1 {
		t.Fatalf("want 403 + abort, got %v aborted=%d", err, a.aborted.Load())
	}
	if _, err := a.client(allowedKey, true).Handshake(context.Background(), payload("h")); err != nil {
		t.Fatal(err)
	}
}
