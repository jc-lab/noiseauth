// Copyright 2026 JC-Lab
// SPDX-License-Identifier: Apache-2.0

package httpsig

import (
	"bytes"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

var key = bytes.Repeat([]byte{7}, 32)

// serverView turns a client request into what the server handler sees.
func serverView(req *http.Request, body []byte) *http.Request {
	srv, _ := http.NewRequest(req.Method, req.URL.RequestURI(), bytes.NewReader(body))
	srv.Host = req.URL.Host
	srv.Header = req.Header.Clone()
	return srv
}

func signed(t *testing.T, body []byte) *http.Request {
	t.Helper()
	req, _ := http.NewRequest("POST", "http://api.test:8080/api/hello?x=1", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if err := SignRequest(req, body, "sess-1", key); err != nil {
		t.Fatal(err)
	}
	return req
}

func TestRequestRoundTrip(t *testing.T) {
	body := []byte(`{"m":1}`)
	req := signed(t, body)
	srv := serverView(req, body)

	in, err := ParseRequest(srv)
	if err != nil {
		t.Fatal(err)
	}
	if in.Label != Label || in.KeyID != "sess-1" || in.Nonce == "" {
		t.Fatalf("parsed: %+v", in)
	}
	if err := in.Verify(srv, body, key, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := in.Verify(srv, []byte(`{"m":2}`), key, time.Minute); err == nil {
		t.Fatal("body tamper must fail")
	}
	if err := in.Verify(srv, body, bytes.Repeat([]byte{8}, 32), time.Minute); err == nil {
		t.Fatal("wrong key must fail")
	}
	srv.URL.RawQuery = "x=2"
	if err := in.Verify(srv, body, key, time.Minute); err == nil {
		t.Fatal("query tamper must fail")
	}
}

func TestRequiredComponents(t *testing.T) {
	// A request signed over fewer components than the profile requires
	// (here: no content-digest coverage) must be rejected.
	body := []byte("{}")
	req, _ := http.NewRequest("POST", "http://api.test/api/hello", bytes.NewReader(body))
	if err := setContentDigest(req.Header, body); err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Signature-Input", `sig1=("@method" "@path" "@query");created=`+strconv.FormatInt(time.Now().Unix(), 10)+`;nonce="n";alg="hmac-sha256";keyid="s"`)
	req.Header.Set("Signature", "sig1=:AAAA:")
	in, err := ParseRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := in.Verify(req, body, key, time.Minute); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatalf("want missing-required-fields error, got %v", err)
	}
}

func TestResponseBoundToRequest(t *testing.T) {
	body := []byte(`{}`)
	req := signed(t, body)
	srv := serverView(req, body)
	in, err := ParseRequest(srv)
	if err != nil {
		t.Fatal(err)
	}
	respBody := []byte(`{"ok":true}` + "\n")
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	if err := in.SignResponse(h, 200, respBody, srv, key); err != nil {
		t.Fatal(err)
	}
	res := &http.Response{StatusCode: 200, Header: h, Body: io.NopCloser(bytes.NewReader(respBody))}

	if err := VerifyResponse(res, req, respBody, "sess-1", key, time.Minute); err != nil {
		t.Fatalf("verify response: %v", err)
	}
	if err := VerifyResponse(res, req, []byte(`{"ok":false}`), "sess-1", key, time.Minute); err == nil {
		t.Fatal("response body tamper must fail")
	}
	res.StatusCode = 500
	if err := VerifyResponse(res, req, respBody, "sess-1", key, time.Minute); err == nil {
		t.Fatal("status tamper must fail")
	}
	res.StatusCode = 200
	// The same response presented as the answer to a different request
	// (different request signature) must fail.
	other := signed(t, body)
	if err := VerifyResponse(res, other, respBody, "sess-1", key, time.Minute); err == nil {
		t.Fatal("response must be bound to its request")
	}
}
