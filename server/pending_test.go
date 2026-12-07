// Copyright 2026 JC-Lab
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSourceKey(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7:5555":           "203.0.113.7",
		"[::ffff:203.0.113.7]:5555":  "203.0.113.7",
		"[2001:db8:1:2:aaaa::1]:443": "2001:db8:1:2::/64",
		"[2001:db8:1:2:bbbb::9]:443": "2001:db8:1:2::/64",
		"[fe80::1%eth0]:443":         "fe80::/64",
		"not-an-addr":                "not-an-addr",
	} {
		if got := SourceKey(in); got != want {
			t.Errorf("SourceKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMemoryPendingStoreLimits(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	exp := now.Add(time.Minute)
	p := NewMemoryPendingStore(5, 2)
	put := func(id, src string, exp, now time.Time) error {
		return p.Put(ctx, PendingHandshake{ID: id, Source: src, ExpiresAt: exp, State: []byte(id)}, now)
	}

	if put("a1", "A", exp, now) != nil || put("a2", "A", exp, now) != nil {
		t.Fatal("first two for A must fit")
	}
	if err := put("a3", "A", exp, now); !errors.Is(err, ErrSourceFull) {
		t.Fatalf("third for A: %v", err)
	}
	// Other sources are unaffected.
	if put("b1", "B", exp, now) != nil || put("b2", "B", exp, now) != nil {
		t.Fatal("B must not be limited by A")
	}
	// Take returns the entry once and frees a slot for that source.
	if got, _ := p.Take(ctx, "a1", now); got == nil || string(got.State) != "a1" {
		t.Fatalf("take a1: %+v", got)
	}
	if got, _ := p.Take(ctx, "a1", now); got != nil {
		t.Fatal("a1 taken twice")
	}
	if put("a3", "A", exp, now) != nil {
		t.Fatal("A slot after take")
	}
	// Global cap still applies (5 entries: a2 a3 b1 b2 c1).
	if put("c1", "C", exp, now) != nil {
		t.Fatal("c1")
	}
	if err := put("d1", "D", exp, now); !errors.Is(err, ErrPendingFull) {
		t.Fatalf("global full: %v", err)
	}
	// Expired entries are not returned and free both counters.
	if got, _ := p.Take(ctx, "b1", exp); got != nil {
		t.Fatal("expired entry returned")
	}
	if put("a4", "A", exp.Add(time.Minute), exp) != nil {
		t.Fatal("A after expiry")
	}
	if p.Len() != 1 || len(p.perSrc) != 1 || p.perSrc["A"] != 1 {
		t.Fatalf("counters after purge: len=%d perSrc=%v", p.Len(), p.perSrc)
	}
}
