# noiseauth

Client authentication over HTTP with a Noise `XX1_25519_ChaChaPoly_SHA256` handshake (two round trips),
with optional RFC 9421 request signing keyed by the handshake.

Two Go modules:

| Module | Packages | Go | Dependencies |
|---|---|---|---|
| `github.com/jc-lab/noiseauth` | `noiseauth` (XX1 handshake core, transport agnostic; key helpers), `server` (`HandleNew` / `HandleConfirm`, transport-agnostic `Begin` / `Confirm`, `PendingStore`), `client` (HTTP or custom `Transport`) | 1.19 | `flynn/noise`, `x/crypto` |
| `github.com/jc-lab/noiseauth/httpsig` (optional) | `httpsig`: RFC 9421 hmac-sha256 profile, `Verifier` middleware, signing `Transport`, `KeyStore` / `NonceStore` | 1.27 | core, `yaronf/httpsign` |

`httpsig` is a separate module because `yaronf/httpsign` requires Go 1.27; Noise-only users do not pull it in.

Out of scope: session lifetime (heartbeat, expiry, logout) and storage backends. Storage is behind
interfaces; only in-memory implementations are included.

## Protocol

| Round trip | Request body | Response body |
|---|---|---|
| 1 (`HandleNew`) | msg1 `-> e` | msg2 `<- e, ee, s`, payload `{"session_id","confirm_before"}` |
| 2 (`HandleConfirm`, header `Session-Id`) | msg3 `-> es, s, se`, payload application-defined | written by `OnConfirm` |

- `Config.Prologue` must match on both sides; use a versioned, application-specific value.
- `Config.VerifyPeer(peerStatic) error` accepts or rejects the peer's static key:
  - client: runs on msg2, before msg3 is built. A rejected server never receives the client's static key or msg3 payload. Without it, any server key is accepted.
  - server: runs on msg3, after `se` has proven the key. A rejection answers 403 and calls `OnAbort`. Without it, `OnConfirm` must authorize `Confirmed.PeerStatic`.
  - Rejections wrap `noiseauth.ErrPeerRejected`.
- `Result.DeriveKey(info, n)` = `HKDF-SHA256(k_c2s‖k_s2c, salt = handshake hash, info)`. The transport
  `CipherState`s are exposed as `Result.Send` / `Result.Recv`.

### Pending handshakes

`noise.HandshakeState` cannot be serialized. Instead, `noiseauth.Pending` records msg1, the msg2 payload and
the responder's ephemeral private key, and `Finish` replays them deterministically. `server.PendingStore`
therefore stores opaque bytes and can be backed by anything. Instances sharing a store need no sticky routing.

- `State` contains an ephemeral **private key**: keep it secret and delete it once taken or expired.
- `Take` must be atomic (e.g. `DELETE ... RETURNING`): each handshake gets one attempt, whatever the outcome.
- `Put` returns `ErrSourceFull` (→ 429 with `Retry-After`) or `ErrPendingFull` (→ 503) to refuse.
  `MemoryPendingStore` defaults to 4096 in total and 16 per source (IPv4 address or IPv6 /64).

## Server

```go
srv, err := server.New(server.Config{
	Noise: noiseauth.Config{
		Static:     serverKey,
		Prologue:   []byte("myapp/session/v1"),
		VerifyPeer: func(k []byte) error { /* optional allow-list check */ return nil },
	},
	Pending: server.NewMemoryPendingStore(0, 0), // or your own PendingStore
	OnConfirm: func(w http.ResponseWriter, r *http.Request, c *server.Confirmed) {
		// c.SessionID, c.PeerStatic, c.Payload (msg3 payload), c.Result
		// create the session and write the response
	},
	// optional: OnNew, OnAbort, OnError, Source (per-source limit key behind a proxy), ConfirmTimeout
})
mux.HandleFunc("POST /api/session/new", srv.HandleNew)
mux.HandleFunc("POST /api/session/confirm", srv.HandleConfirm)
```

`VerifyPeer` takes no context. Allow-list checks that need I/O or the request belong in `OnConfirm`.

## Client

```go
c := &client.Client{
	Noise: noiseauth.Config{
		Static:   clientKey,
		Prologue: []byte("myapp/session/v1"),
		VerifyPeer: func(k []byte) error {
			if !bytes.Equal(k, pinnedServerKey) {
				return errors.New("unexpected server key")
			}
			return nil
		},
	},
	NewURL:     base + "/api/session/new",
	ConfirmURL: base + "/api/session/confirm",
}
sess, err := c.Handshake(ctx, msg3Payload) // sess.ID, sess.Result, sess.ConfirmBody
```

## Custom transports (WebSocket, gRPC, ...)

The handshake is three opaque messages; any request/response protocol can carry them. The server's
`Begin` / `Confirm` do what `HandleNew` / `HandleConfirm` do, minus HTTP, and share the same `PendingStore`
and limits. The HTTP handlers are built on them.

```go
// server: inside your own protocol's message handler
st, err := srv.Begin(ctx, source, msg1)     // reply with st.Msg2
c, err := srv.Confirm(ctx, sessionID, msg3) // authorize c.PeerStatic, derive keys, reply
srv.Cancel(ctx, st.SessionID)               // if you fail after Begin (e.g. msg2 not delivered)
```

- Errors are `*server.Error`. `Status` keeps the HTTP code as a classification (400, 403, 404, 413, 429,
  503, 500) and `Message` is safe to send to the client. `errors.Is` works for `ErrSourceFull`, `ErrPendingFull`
  and `noiseauth.ErrPeerRejected`.
- `OnNew`, `OnConfirm`, `OnAbort`, `OnError` and `Source` take `*http.Request` and are used only by the HTTP
  handlers. With `Begin` / `Confirm`, do that work around the calls. `Confirm` removes the pending handshake
  whatever the outcome, so on error you can drop anything you created for that session id.

```go
// client: implement client.Transport over your connection
type Transport interface {
	New(ctx context.Context, msg1 []byte) (msg2 []byte, err error)
	Confirm(ctx context.Context, sessionID string, msg3 []byte) (response []byte, err error)
}

c := &client.Client{Noise: cfg, Transport: myWSTransport}
sess, err := c.Handshake(ctx, msg3Payload) // sess.ConfirmBody = Transport.Confirm's response
```

`transport_test.go` runs the whole handshake over a toy framed protocol on `net.Pipe`.

## httpsig

- `alg="hmac-sha256"`, `keyid=<session id>`, label `sig1`, key = `httpsig.DeriveKey(result, info)`.
- Requests must cover `"@method" "@path" "@query" "content-digest"` (RFC 9530) and carry `created` (±5 min)
  and a single-use `nonce`. The nonce is recorded only after the signature verifies.
- Responses cover `"@status" "content-type" "content-digest" "signature";req;key="sig1"`, which binds each
  response to its request. 401 responses are unsigned.
- The confirm response is signed with the new key (`SignConfirmResponse`); clients check it with
  `VerifyConfirmResponse` in `client.Client.VerifyConfirm`.

```go
// server, in OnConfirm
key, _ := httpsig.DeriveKey(c.Result, "myapp/rfc9421-hmac-sha256/v1")
w.Header().Set("Content-Type", "application/json")
_ = httpsig.SignConfirmResponse(w.Header(), 200, body, c.SessionID, key)

// server, signed endpoints
v := &httpsig.Verifier{Keys: keyStore, Nonces: nonceStore}
mux.Handle("POST /api/hello", v.Wrap(handler)) // httpsig.FromContext(r.Context()).Key.Data in handler

// client
hc := &http.Client{Transport: &httpsig.Transport{KeyID: sess.ID, Key: key}}
// errors.Is(err, httpsig.ErrUnauthorized): handshake again
```

`KeyStore.LookupKey` returning `(nil, nil)` means unknown or expired (401). Put the application's session
record in `Key.Data` to get it back in the handler without a second lookup.

## Keys

`GenerateKeypair`, `KeypairFromPrivate`, `EncodeKey` / `DecodeKey` (standard base64, 44 chars),
`LoadOrCreateKeyFile` (created with mode 0600 if missing).

## Development

```sh
go test -race ./...                   # core
(cd httpsig && go test -race ./...)   # httpsig, built against ../ via a replace directive
```

CI also runs the core tests on Go 1.19, the minimum in `go.mod`.

Releases are tagged per module: `vX.Y.Z` for the core and `httpsig/vX.Y.Z` for httpsig. Tag the core
first, then point `httpsig/go.mod`'s `require github.com/jc-lab/noiseauth` at that tag. Core `v0.0.1` still
contained the `httpsig` package, so the httpsig module must require a later core version.


Source files carry an SPDX / Apache-2.0 header, checked in CI by
[skywalking-eyes](https://github.com/apache/skywalking-eyes) (config: `.licenserc.yaml`). To add missing headers:

```sh
go install github.com/apache/skywalking-eyes/cmd/license-eye@v0.9.0
license-eye header fix
```

## License

Copyright 2026 JC-Lab

Licensed under the [Apache License, Version 2.0](LICENSE).
