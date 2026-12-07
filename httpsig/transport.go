// Copyright 2026 JC-Lab
// SPDX-License-Identifier: Apache-2.0

package httpsig

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// DefaultMaxResponseSize caps response bodies read by Transport.
const DefaultMaxResponseSize = 4 << 20

// ErrUnauthorized: the server rejected the request signature (HTTP 401). The
// session is unknown or expired on the server; run a new handshake.
var ErrUnauthorized = errors.New("httpsig: request rejected by server (401)")

// Transport signs each request with KeyID/Key and verifies the signature of
// each response. A verified response is returned with its body buffered. A
// 401 (which the server does not sign) yields an error wrapping
// ErrUnauthorized; any other response that fails verification is an error.
//
// A Transport is bound to one session; create a new one after a new
// handshake.
type Transport struct {
	KeyID string
	Key   []byte
	// Base performs the requests. Default: http.DefaultTransport.
	Base http.RoundTripper
	// MaxSkew bounds the response signature's created time. Default:
	// DefaultMaxSkew.
	MaxSkew time.Duration
	// MaxResponseSize caps response bodies. Default: DefaultMaxResponseSize.
	MaxResponseSize int64
}

func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil && req.Body != http.NoBody {
		var err error
		body, err = io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return nil, err
		}
	}
	// RoundTrippers must not modify the caller's request.
	out := req.Clone(req.Context())
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	out.ContentLength = int64(len(body))
	if err := SignRequest(out, body, t.KeyID, t.Key); err != nil {
		return nil, err
	}

	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	limit := t.MaxResponseSize
	if limit <= 0 {
		limit = DefaultMaxResponseSize
	}
	rbody, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(rbody)) > limit {
		return nil, fmt.Errorf("httpsig: response body exceeds %d bytes", limit)
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, fmt.Errorf("%w: %s", ErrUnauthorized, strings.TrimSpace(string(rbody)))
	}
	skew := t.MaxSkew
	if skew <= 0 {
		skew = DefaultMaxSkew
	}
	if err := VerifyResponse(resp, out, rbody, t.KeyID, t.Key, skew); err != nil {
		return nil, fmt.Errorf("httpsig: response verification failed (HTTP %d): %w", resp.StatusCode, err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(rbody))
	resp.ContentLength = int64(len(rbody))
	resp.Request = req
	return resp, nil
}
