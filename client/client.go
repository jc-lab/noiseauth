// Copyright 2026 JC-Lab
// SPDX-License-Identifier: Apache-2.0

// Package client runs the client side of a noiseauth handshake over HTTP
// (see noiseauth/server), or over any other protocol through Transport. It returns the handshake result; what the
// application does with it (sign requests with noiseauth/httpsig, keep a
// session alive, ...) is up to the caller.
package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/jc-lab/noiseauth"
)

// DefaultMaxResponseSize caps handshake response bodies.
const DefaultMaxResponseSize = 64 << 10

type Client struct {
	// Noise holds the client static key, the protocol prologue and,
	// optionally, VerifyPeer to check the server's static key. VerifyPeer
	// runs before msg3 is sent, so a rejected server never learns the
	// client's identity or msg3 payload. Without it any server key is
	// accepted.
	Noise noiseauth.Config
	// NewURL and ConfirmURL are the absolute URLs of the server's
	// HandleNew and HandleConfirm. Unused when Transport is set.
	NewURL, ConfirmURL string
	// HTTP is the client used for both round trips. Default:
	// http.DefaultClient. Unused when Transport is set.
	HTTP *http.Client
	// MaxResponseSize caps response bodies. Default: DefaultMaxResponseSize.
	// Unused when Transport is set.
	MaxResponseSize int64
	// Transport, if set, carries the handshake instead of HTTP POSTs to
	// NewURL and ConfirmURL.
	Transport Transport
	// VerifyConfirm, if set, checks the confirm response before Handshake
	// returns (e.g. its RFC 9421 signature, see noiseauth/httpsig). A
	// non-nil error fails the handshake.
	VerifyConfirm func(s *Session) error
}

// Session is a completed handshake.
type Session struct {
	ID            string
	ConfirmBefore time.Time
	Result        *noiseauth.Result

	// The confirm exchange (body already read into ConfirmBody), for
	// VerifyConfirm and for decoding the application's response. With a
	// custom Transport, ConfirmBody is what Transport.Confirm returned and
	// ConfirmRequest / ConfirmResponse are nil.
	ConfirmRequest  *http.Request
	ConfirmResponse *http.Response
	ConfirmBody     []byte
}

// StatusError is a non-200 answer to a handshake request.
type StatusError struct {
	URL        string
	StatusCode int
	Header     http.Header
	Body       []byte
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s: HTTP %d: %s", e.URL, e.StatusCode, strings.TrimSpace(string(e.Body)))
}

// Transport carries the two round trips of a handshake over a protocol of
// the application's choosing (a WebSocket protocol, gRPC, raw TCP, ...). The
// server side of such a protocol calls server.Server.Begin and Confirm.
// Implementations should cap the size of what they receive.
type Transport interface {
	// New delivers msg1 and returns the server's msg2.
	New(ctx context.Context, msg1 []byte) (msg2 []byte, err error)
	// Confirm delivers msg3 for sessionID and returns the server's answer
	// (application-defined; it becomes Session.ConfirmBody).
	Confirm(ctx context.Context, sessionID string, msg3 []byte) (response []byte, err error)
}

// Handshake runs both round trips. payload is sent encrypted in msg3
// (application-defined; may be nil).
func (c *Client) Handshake(ctx context.Context, payload []byte) (*Session, error) {
	var (
		newFn     func(ctx context.Context, msg1 []byte) ([]byte, error)
		confirmFn func(ctx context.Context, s *Session, msg3 []byte) error
	)
	if c.Transport != nil {
		newFn = c.Transport.New
		confirmFn = func(ctx context.Context, s *Session, msg3 []byte) error {
			body, err := c.Transport.Confirm(ctx, s.ID, msg3)
			s.ConfirmBody = body
			return err
		}
	} else {
		if c.NewURL == "" || c.ConfirmURL == "" {
			return nil, errors.New("noiseauth/client: NewURL and ConfirmURL (or Transport) are required")
		}
		newFn = func(ctx context.Context, msg1 []byte) ([]byte, error) {
			_, _, msg2, err := c.post(ctx, c.NewURL, msg1, "")
			return msg2, err
		}
		confirmFn = func(ctx context.Context, s *Session, msg3 []byte) (err error) {
			s.ConfirmRequest, s.ConfirmResponse, s.ConfirmBody, err = c.post(ctx, c.ConfirmURL, msg3, s.ID)
			return err
		}
	}

	hs, err := noiseauth.NewInitiator(c.Noise)
	if err != nil {
		return nil, err
	}
	msg1, err := hs.Start()
	if err != nil {
		return nil, err
	}
	msg2, err := newFn(ctx, msg1)
	if err != nil {
		return nil, err
	}
	ns, err := hs.ReadNew(msg2)
	if err != nil {
		return nil, err
	}
	msg3, res, err := hs.Confirm(payload)
	if err != nil {
		return nil, err
	}
	s := &Session{
		ID:            ns.SessionID,
		ConfirmBefore: time.UnixMilli(ns.ConfirmBeforeMs),
		Result:        res,
	}
	if err := confirmFn(ctx, s, msg3); err != nil {
		return nil, err
	}
	if c.VerifyConfirm != nil {
		if err := c.VerifyConfirm(s); err != nil {
			return nil, fmt.Errorf("confirm response verification failed: %w", err)
		}
	}
	return s, nil
}

func (c *Client) post(ctx context.Context, url string, body []byte, sessionID string) (*http.Request, *http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if sessionID != "" {
		req.Header.Set(noiseauth.HeaderSessionID, sessionID)
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, nil, nil, err
	}
	defer resp.Body.Close()
	limit := c.MaxResponseSize
	if limit <= 0 {
		limit = DefaultMaxResponseSize
	}
	rb, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, nil, nil, err
	}
	if int64(len(rb)) > limit {
		return nil, nil, nil, fmt.Errorf("%s: response body exceeds %d bytes", url, limit)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, nil, &StatusError{URL: url, StatusCode: resp.StatusCode, Header: resp.Header, Body: rb}
	}
	return req, resp, rb, nil
}
