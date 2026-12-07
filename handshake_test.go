// Copyright 2026 JC-Lab
// SPDX-License-Identifier: Apache-2.0

package noiseauth

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"
)

func cfgs(t *testing.T) (Config, Config) {
	t.Helper()
	ckp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	skp, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return Config{Static: ckp, Prologue: []byte("test/v1")}, Config{Static: skp, Prologue: []byte("test/v1")}
}

// run performs a full handshake. If roundTrip is set, the responder's pending
// state goes through MarshalBinary/UnmarshalBinary between msg2 and msg3.
func run(t *testing.T, cc, sc Config, payload []byte, roundTrip bool) ([]byte, *Result, *Result, []byte, []byte) {
	t.Helper()
	c, err := NewInitiator(cc)
	if err != nil {
		t.Fatal(err)
	}
	msg1, err := c.Start()
	if err != nil {
		t.Fatal(err)
	}
	p, msg2, err := Accept(sc, msg1, NewSession{SessionID: "sid-1", ConfirmBeforeMs: 42})
	if err != nil {
		t.Fatal(err)
	}
	if roundTrip {
		b, _ := p.MarshalBinary()
		p = &Pending{}
		if err := p.UnmarshalBinary(b); err != nil {
			t.Fatal(err)
		}
	}
	ns, err := c.ReadNew(msg2)
	if err != nil {
		t.Fatal(err)
	}
	if ns.SessionID != "sid-1" || ns.ConfirmBeforeMs != 42 {
		t.Fatalf("new-session payload: %+v", ns)
	}
	msg3, cres, err := c.Confirm(payload)
	if err != nil {
		t.Fatal(err)
	}
	got, sres, err := p.Finish(sc, msg3)
	if err != nil {
		t.Fatal(err)
	}
	return got, cres, sres, msg2, msg3
}

func TestHandshakeXX1(t *testing.T) {
	for _, rt := range []bool{false, true} {
		cc, sc := cfgs(t)
		payload, cres, sres, msg2, msg3 := run(t, cc, sc, []byte(`{"hostname":"host-abc"}`), rt)

		if string(payload) != `{"hostname":"host-abc"}` {
			t.Fatalf("payload: %q", payload)
		}
		if !bytes.Equal(sres.PeerStatic, cc.Static.Public) || !bytes.Equal(cres.PeerStatic, sc.Static.Public) {
			t.Fatal("peer static keys wrong")
		}
		if !bytes.Equal(cres.HandshakeHash, sres.HandshakeHash) {
			t.Fatal("handshake hashes differ")
		}
		k1, _ := cres.DeriveKey("info", 32)
		k2, _ := sres.DeriveKey("info", 32)
		k3, _ := sres.DeriveKey("other", 32)
		if len(k1) != 32 || !bytes.Equal(k1, k2) || bytes.Equal(k1, k3) {
			t.Fatal("derived keys wrong")
		}
		// Transport cipher states pair up.
		ct, _ := cres.Send.Encrypt(nil, nil, []byte("ping"))
		if pt, err := sres.Recv.Decrypt(nil, nil, ct); err != nil || string(pt) != "ping" {
			t.Fatalf("c->s transport: %q %v", pt, err)
		}
		ct, _ = sres.Send.Encrypt(nil, nil, []byte("pong"))
		if pt, err := cres.Recv.Decrypt(nil, nil, ct); err != nil || string(pt) != "pong" {
			t.Fatalf("s->c transport: %q %v", pt, err)
		}
		// Using the cipher states does not change derived keys.
		if k4, _ := cres.DeriveKey("info", 32); !bytes.Equal(k1, k4) {
			t.Fatal("DeriveKey changed after transport use")
		}
		// Payloads and static keys must not appear in plaintext on the wire.
		for _, leak := range [][]byte{[]byte("sid-1"), []byte("host-abc"), cc.Static.Public, sc.Static.Public} {
			if bytes.Contains(msg2, leak) || bytes.Contains(msg3, leak) {
				t.Fatalf("plaintext leak of %q", leak)
			}
		}
	}
}

func TestPrologueMismatchFails(t *testing.T) {
	cc, sc := cfgs(t)
	c, _ := NewInitiator(cc)
	msg1, _ := c.Start()
	sc.Prologue = []byte("other/v1")
	_, msg2, err := Accept(sc, msg1, NewSession{SessionID: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReadNew(msg2); err == nil {
		t.Fatal("prologue mismatch must fail")
	}
}

func TestTamperedMsg3Fails(t *testing.T) {
	cc, sc := cfgs(t)
	c, _ := NewInitiator(cc)
	msg1, _ := c.Start()
	p, msg2, err := Accept(sc, msg1, NewSession{SessionID: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ReadNew(msg2); err != nil {
		t.Fatal(err)
	}
	msg3, _, _ := c.Confirm(nil)
	msg3[len(msg3)-1] ^= 1
	if _, _, err := p.Finish(sc, msg3); err == nil {
		t.Fatal("tampered msg3 must fail")
	}
}

// msg3 from a different handshake (other server ephemeral) must not finish
// this one.
func TestCrossHandshakeMsg3Fails(t *testing.T) {
	cc, sc := cfgs(t)
	c1, _ := NewInitiator(cc)
	m1, _ := c1.Start()
	p1, _, _ := Accept(sc, m1, NewSession{SessionID: "a"})

	c2, _ := NewInitiator(cc)
	m1b, _ := c2.Start()
	_, m2b, _ := Accept(sc, m1b, NewSession{SessionID: "b"})
	if _, err := c2.ReadNew(m2b); err != nil {
		t.Fatal(err)
	}
	m3b, _, _ := c2.Confirm(nil)
	if _, _, err := p1.Finish(sc, m3b); err == nil {
		t.Fatal("msg3 of another handshake must fail")
	}
}

func TestPendingUnmarshalRejectsGarbage(t *testing.T) {
	var p Pending
	for _, b := range [][]byte{nil, {1}, append([]byte{2}, make([]byte, 40)...), append(append([]byte{1}, make([]byte, 32)...), 0xff, 0x01)} {
		if err := p.UnmarshalBinary(b); err == nil {
			t.Fatalf("accepted %x", b)
		}
	}
}

func TestLoadOrCreateKeyFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "k.key")
	kp1, created, err := LoadOrCreateKeyFile(p)
	if err != nil || !created {
		t.Fatalf("create: %v %v", created, err)
	}
	kp2, created, err := LoadOrCreateKeyFile(p)
	if err != nil || created {
		t.Fatalf("load: %v %v", created, err)
	}
	if !bytes.Equal(kp1.Public, kp2.Public) || !bytes.Equal(kp1.Private, kp2.Private) {
		t.Fatal("reloaded key differs")
	}
}

func TestVerifyPeer(t *testing.T) {
	reject := func([]byte) error { return errors.New("no") }
	var seen [][]byte
	record := func(k []byte) error { seen = append(seen, k); return nil }

	// Initiator rejects the responder key while reading msg2.
	cc, sc := cfgs(t)
	cc.VerifyPeer = reject
	c, _ := NewInitiator(cc)
	msg1, _ := c.Start()
	_, msg2, _ := Accept(sc, msg1, NewSession{SessionID: "x"})
	if _, err := c.ReadNew(msg2); !errors.Is(err, ErrPeerRejected) {
		t.Fatalf("initiator: %v", err)
	}
	if _, _, err := c.Confirm(nil); err == nil {
		t.Fatal("Confirm after rejected msg2 must fail")
	}

	// Responder rejects the initiator key while reading msg3.
	cc, sc = cfgs(t)
	sc.VerifyPeer = reject
	c, _ = NewInitiator(cc)
	msg1, _ = c.Start()
	p, msg2, _ := Accept(sc, msg1, NewSession{SessionID: "x"})
	_, _ = c.ReadNew(msg2)
	msg3, _, _ := c.Confirm(nil)
	if _, _, err := p.Finish(sc, msg3); !errors.Is(err, ErrPeerRejected) {
		t.Fatalf("responder: %v", err)
	}

	// Both sides see the other's static key.
	cc, sc = cfgs(t)
	cc.VerifyPeer, sc.VerifyPeer = record, record
	run(t, cc, sc, nil, true)
	if len(seen) != 2 || !bytes.Equal(seen[0], sc.Static.Public) || !bytes.Equal(seen[1], cc.Static.Public) {
		t.Fatalf("seen: %x", seen)
	}
}
