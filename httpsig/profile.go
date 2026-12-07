// Copyright 2026 JC-Lab
// SPDX-License-Identifier: Apache-2.0

// Package httpsig is an optional RFC 9421 (HTTP Message Signatures) profile
// keyed by a noiseauth handshake, built on github.com/yaronf/httpsign:
//
//   - alg="hmac-sha256", keyid=<session id>, label "sig1"; the key is derived
//     from the handshake (DeriveKey) and never transmitted
//   - requests MUST cover @method @path @query content-digest (RFC 9530) and
//     carry created (±skew) and nonce (single use, enforced by a NonceStore)
//   - responses cover @status content-type content-digest and the request's
//     own signature ("signature";req;key="sig1", RFC 9421 §2.4), which binds
//     each response to the exact request it answers
//   - the confirm response of the handshake is signed with the new key, so
//     the client learns that the server completed the same handshake
//
// Server side: Verifier (middleware) with a KeyStore and a NonceStore.
// Client side: Transport (http.RoundTripper).
package httpsig

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/yaronf/httpsign"
)

const (
	Label = "sig1"
	Alg   = "hmac-sha256"

	headerContentDigest = "Content-Digest"
	maxNonceLen         = 128
)

var acceptedDigests = []string{httpsign.DigestSha256, httpsign.DigestSha512}

// clientRequestFields is what clients sign. @authority and content-type are
// covered by clients but not required by the server, so a Host-rewriting
// proxy can be used.
func clientRequestFields() httpsign.Fields {
	return httpsign.Headers("@method", "@authority", "@path", "@query", "content-type", "content-digest")
}

func requiredRequestFields() httpsign.Fields {
	return httpsign.Headers("@method", "@path", "@query", "content-digest")
}

func responseFields(reqLabel string) httpsign.Fields {
	f := httpsign.Headers("@status", "content-type", "content-digest")
	f.AddDictHeaderExt("signature", reqLabel, false, true, false)
	return f
}

func setContentDigest(h http.Header, body []byte) error {
	rc := io.NopCloser(bytes.NewReader(body))
	v, err := httpsign.GenerateContentDigestHeader(&rc, []string{httpsign.DigestSha256})
	if err != nil {
		return err
	}
	h.Set(headerContentDigest, v)
	return nil
}

func verifyContentDigest(h http.Header, body []byte) error {
	rc := io.NopCloser(bytes.NewReader(body))
	return httpsign.ValidateContentDigestHeader(h.Values(headerContentDigest), &rc, acceptedDigests)
}

func newNonce() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func verifyConfig(keyID string, maxSkew time.Duration) *httpsign.VerifyConfig {
	return httpsign.NewVerifyConfig().
		SetKeyID(keyID).
		SetAllowedAlgs([]string{Alg}).
		SetNotOlderThan(maxSkew).
		SetNotNewerThan(maxSkew)
}

// ---- client side ----

// SignRequest sets Content-Digest, Signature-Input and Signature on req.
// body must be the exact bytes req will send. A Content-Type header, if any,
// must be set before signing.
func SignRequest(req *http.Request, body []byte, keyID string, key []byte) error {
	if err := setContentDigest(req.Header, body); err != nil {
		return err
	}
	nonce, err := newNonce()
	if err != nil {
		return err
	}
	signer, err := httpsign.NewHMACSHA256Signer(key,
		httpsign.NewSignConfig().SetKeyID(keyID).SetNonce(nonce), clientRequestFields())
	if err != nil {
		return err
	}
	in, sig, err := httpsign.SignRequest(Label, *signer, req)
	if err != nil {
		return err
	}
	req.Header.Set("Signature-Input", in)
	req.Header.Set("Signature", sig)
	return nil
}

// VerifyResponse checks the server's signature on res (which must answer
// req, signed by SignRequest) and the body digest.
func VerifyResponse(res *http.Response, req *http.Request, body []byte, keyID string, key []byte, maxSkew time.Duration) error {
	verifier, err := httpsign.NewHMACSHA256Verifier(key, verifyConfig(keyID, maxSkew), responseFields(Label))
	if err != nil {
		return err
	}
	if err := httpsign.VerifyResponse(Label, *verifier, res, req); err != nil {
		return err
	}
	return verifyContentDigest(res.Header, body)
}

// ---- server side ----

// Incoming is a parsed but NOT yet verified request signature.
type Incoming struct {
	Label string
	KeyID string // untrusted until Verify succeeds
	Nonce string
}

var ErrNoSignature = errors.New("no signature with keyid")

// ParseRequest extracts the first signature that carries a keyid, so the
// caller can look the key up before verifying.
func ParseRequest(req *http.Request) (*Incoming, error) {
	names, err := httpsign.RequestSignatureNames(req, false)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		d, err := httpsign.RequestDetails(name, req)
		if err != nil {
			return nil, err
		}
		if d.KeyID == nil || *d.KeyID == "" {
			continue
		}
		in := &Incoming{Label: name, KeyID: *d.KeyID}
		if d.Nonce != nil {
			in.Nonce = *d.Nonce
		}
		return in, nil
	}
	return nil, ErrNoSignature
}

// Verify checks the request signature (coverage, alg, keyid, created window)
// and the body digest. Replay protection (nonce uniqueness) is the caller's
// job and should run only after Verify succeeds, so unauthenticated requests
// cannot write nonce state. Verifier does both.
func (in *Incoming) Verify(req *http.Request, body []byte, key []byte, maxSkew time.Duration) error {
	if in.Nonce == "" {
		return errors.New("nonce parameter required")
	}
	if len(in.Nonce) > maxNonceLen {
		return errors.New("nonce too long")
	}
	verifier, err := httpsign.NewHMACSHA256Verifier(key, verifyConfig(in.KeyID, maxSkew), requiredRequestFields())
	if err != nil {
		return err
	}
	if err := httpsign.VerifyRequest(in.Label, *verifier, req); err != nil {
		return fmt.Errorf("signature: %w", err)
	}
	if err := verifyContentDigest(req.Header, body); err != nil {
		return fmt.Errorf("content-digest: %w", err)
	}
	return nil
}

// SignResponse adds Content-Digest and the response signature to h for a
// response with the given status and body, answering req (whose signature is
// in). h must already carry Content-Type.
func (in *Incoming) SignResponse(h http.Header, status int, body []byte, req *http.Request, key []byte) error {
	if err := setContentDigest(h, body); err != nil {
		return err
	}
	signer, err := httpsign.NewHMACSHA256Signer(key,
		httpsign.NewSignConfig().SetKeyID(in.KeyID), responseFields(in.Label))
	if err != nil {
		return err
	}
	res := &http.Response{StatusCode: status, Header: h, Body: http.NoBody}
	sigIn, sig, err := httpsign.SignResponse(Label, *signer, res, req)
	if err != nil {
		return err
	}
	h.Set("Signature-Input", sigIn)
	h.Set("Signature", sig)
	return nil
}

// ---- confirm response ----
//
// The handshake's confirm request is not itself RFC 9421 signed (the key only
// exists once msg3 is processed), so its response cannot cover a request
// signature. It is signed with the freshly derived key, which is unique to
// this handshake; a valid signature proves the server completed this exact
// handshake.

func confirmResponseFields() httpsign.Fields {
	return httpsign.Headers("@status", "content-type", "content-digest")
}

// SignConfirmResponse adds Content-Digest and the response signature to h
// (which must already carry Content-Type).
func SignConfirmResponse(h http.Header, status int, body []byte, keyID string, key []byte) error {
	if err := setContentDigest(h, body); err != nil {
		return err
	}
	signer, err := httpsign.NewHMACSHA256Signer(key,
		httpsign.NewSignConfig().SetKeyID(keyID), confirmResponseFields())
	if err != nil {
		return err
	}
	res := &http.Response{StatusCode: status, Header: h, Body: http.NoBody}
	sigIn, sig, err := httpsign.SignResponse(Label, *signer, res, nil)
	if err != nil {
		return err
	}
	h.Set("Signature-Input", sigIn)
	h.Set("Signature", sig)
	return nil
}

// VerifyConfirmResponse checks the server's signature on a confirm response.
func VerifyConfirmResponse(res *http.Response, req *http.Request, body []byte, keyID string, key []byte, maxSkew time.Duration) error {
	verifier, err := httpsign.NewHMACSHA256Verifier(key, verifyConfig(keyID, maxSkew), confirmResponseFields())
	if err != nil {
		return err
	}
	if err := httpsign.VerifyResponse(Label, *verifier, res, req); err != nil {
		return err
	}
	return verifyContentDigest(res.Header, body)
}
