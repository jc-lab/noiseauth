// Copyright 2026 JC-Lab
// SPDX-License-Identifier: Apache-2.0

package httpsig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"
)

// Defaults for Verifier.
const (
	DefaultMaxSkew     = 5 * time.Minute
	DefaultMaxBodySize = 1 << 20
)

// Error is a rejected request. Message is safe to show to the client; Cause
// is for logs.
type Error struct {
	Status  int
	Message string
	Cause   error
}

func (e *Error) Error() string {
	if e.Cause != nil {
		return e.Message + ": " + e.Cause.Error()
	}
	return e.Message
}

func (e *Error) Unwrap() error { return e.Cause }

// Request is an authenticated request, available to handlers wrapped by
// Verifier.Wrap via FromContext.
type Request struct {
	KeyID string
	Key   *Key
	// Signature is the verified request signature (needed to sign a
	// response by hand).
	Signature *Incoming
}

type ctxKey struct{}

// FromContext returns the authenticated request, or nil outside Wrap.
func FromContext(ctx context.Context) *Request {
	r, _ := ctx.Value(ctxKey{}).(*Request)
	return r
}

// Verifier authenticates RFC 9421 signed requests and signs the responses.
type Verifier struct {
	Keys   KeyStore   // required
	Nonces NonceStore // required: the profile mandates replay protection
	// MaxSkew is the accepted distance between the signature's created
	// time and now. Default: DefaultMaxSkew.
	MaxSkew time.Duration
	// MaxBodySize caps request bodies in Wrap. Default: DefaultMaxBodySize.
	MaxBodySize int64
	// OnError writes rejections (unsigned). Default: WriteError, which also
	// sets "WWW-Authenticate: Signature" on 401.
	OnError func(w http.ResponseWriter, r *http.Request, req *Request, e *Error)
	// Now returns the current time. Default: time.Now.
	Now func() time.Time
}

func (v *Verifier) maxSkew() time.Duration {
	if v.MaxSkew > 0 {
		return v.MaxSkew
	}
	return DefaultMaxSkew
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// Authenticate verifies r, whose body has been read into body, and consumes
// its nonce. On failure the returned *Request is non-nil when the key was
// found (useful for logging), and the error is an *Error.
func (v *Verifier) Authenticate(r *http.Request, body []byte) (*Request, error) {
	if v.Keys == nil || v.Nonces == nil {
		return nil, &Error{Status: http.StatusInternalServerError, Message: "internal error", Cause: errors.New("httpsig: Verifier.Keys and Verifier.Nonces are required")}
	}
	in, err := ParseRequest(r)
	if err != nil {
		return nil, &Error{Status: http.StatusUnauthorized, Message: "missing or malformed signature", Cause: err}
	}
	key, err := v.Keys.LookupKey(r.Context(), in.KeyID)
	if err != nil {
		return nil, &Error{Status: http.StatusInternalServerError, Message: "internal error", Cause: err}
	}
	if key == nil || len(key.Secret) == 0 {
		return nil, &Error{Status: http.StatusUnauthorized, Message: "unknown or expired session"}
	}
	req := &Request{KeyID: in.KeyID, Key: key, Signature: in}
	skew := v.maxSkew()
	if err := in.Verify(r, body, key.Secret, skew); err != nil {
		return req, &Error{Status: http.StatusUnauthorized, Message: "invalid signature", Cause: err}
	}
	// Replay check only after the signature verified, so unauthenticated
	// requests never write nonce state. created is within ±skew of now, so
	// remembering the nonce until now+2*skew outlives its acceptance window.
	fresh, err := v.Nonces.UseNonce(r.Context(), in.KeyID, in.Nonce, v.now().Add(2*skew))
	if err != nil {
		return req, &Error{Status: http.StatusInternalServerError, Message: "internal error", Cause: err}
	}
	if !fresh {
		return req, &Error{Status: http.StatusUnauthorized, Message: "replayed nonce"}
	}
	return req, nil
}

// Wrap authenticates each request before h runs and signs h's response with
// the same key. h finds the authenticated request with FromContext and can
// read the body from r.Body as usual. The response is buffered in memory.
// Rejected requests get an unsigned answer from OnError.
func (v *Verifier) Wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := v.MaxBodySize
		if limit <= 0 {
			limit = DefaultMaxBodySize
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			e := &Error{Status: http.StatusBadRequest, Message: "bad request body", Cause: err}
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				e.Status, e.Message = http.StatusRequestEntityTooLarge, "request body too large"
			}
			v.fail(w, r, nil, e)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		req, err := v.Authenticate(r, body)
		if err != nil {
			var e *Error
			if !errors.As(err, &e) {
				e = &Error{Status: http.StatusInternalServerError, Message: "internal error", Cause: err}
			}
			v.fail(w, r, req, e)
			return
		}

		bw := &bufferedWriter{header: w.Header()}
		r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, req))
		h.ServeHTTP(bw, r)
		if bw.status == 0 {
			bw.status = http.StatusOK
		}
		hdr := w.Header()
		if hdr.Get("Content-Type") == "" {
			// net/http would sniff it after signing; fix it now so it is
			// covered.
			hdr.Set("Content-Type", http.DetectContentType(bw.body.Bytes()))
		}
		if err := req.Signature.SignResponse(hdr, bw.status, bw.body.Bytes(), r, req.Key.Secret); err != nil {
			for _, k := range []string{"Content-Digest", "Signature-Input", "Signature"} {
				hdr.Del(k)
			}
			v.fail(w, r, req, &Error{Status: http.StatusInternalServerError, Message: "internal error", Cause: err})
			return
		}
		hdr.Set("Content-Length", strconv.Itoa(bw.body.Len()))
		w.WriteHeader(bw.status)
		_, _ = w.Write(bw.body.Bytes())
	})
}

func (v *Verifier) fail(w http.ResponseWriter, r *http.Request, req *Request, e *Error) {
	if v.OnError != nil {
		v.OnError(w, r, req, e)
		return
	}
	WriteError(w, e)
}

// WriteError writes e as an unsigned JSON body {"error": e.Message}, with
// "WWW-Authenticate: Signature" on 401.
func WriteError(w http.ResponseWriter, e *Error) {
	h := w.Header()
	for _, k := range []string{"Content-Digest", "Signature-Input", "Signature", "Content-Length"} {
		h.Del(k)
	}
	if e.Status == http.StatusUnauthorized {
		h.Set("WWW-Authenticate", "Signature")
	}
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": e.Message})
}

// bufferedWriter collects a handler's response so it can be signed. Headers
// go straight to the real writer's header map (nothing is sent before Wrap
// writes).
type bufferedWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (b *bufferedWriter) Header() http.Header { return b.header }

func (b *bufferedWriter) WriteHeader(code int) {
	if b.status == 0 {
		b.status = code
	}
}

func (b *bufferedWriter) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	return b.body.Write(p)
}
