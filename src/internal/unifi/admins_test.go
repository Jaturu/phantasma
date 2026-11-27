// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package unifi

import (
	"context"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/jaturu/phantasma/src/internal/testutil"
)

func TestSessionExpiryRelogs(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	pw := "prov-pw"
	a := NewAdmins(f.Srv.URL, "console.example.test", "provisioner", NewClient(),
		func(context.Context) (string, error) { return pw, nil })
	ctx := context.Background()
	if _, err := a.List(ctx); err != nil {
		t.Fatal(err)
	}
	f.ExpireOnce = true
	if _, err := a.List(ctx); err != nil || f.Logins != 2 {
		t.Fatalf("expected one relogin: %v, %d logins", err, f.Logins)
	}
	pw = "wrong"
	a.token = ""
	if _, err := a.List(ctx); err == nil {
		t.Fatal("expected login failure with a wrong provisioner password")
	}
	if err := a.Login(ctx); err == nil {
		t.Fatal("Login accepted a wrong password")
	}
}

func TestPinnedClient(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	sum := sha256.Sum256(f.Srv.Certificate().Raw)
	login := func(pin []byte) error {
		return NewAdmins(f.Srv.URL, "console.example.test", "provisioner", NewPinnedClient(pin),
			func(context.Context) (string, error) { return "prov-pw", nil }).Login(context.Background())
	}
	if err := login(sum[:]); err != nil {
		t.Fatalf("matching pin refused: %v", err)
	}
	if err := login(make([]byte, 32)); err == nil {
		t.Fatal("wrong pin accepted")
	}
}

func TestListReadsEveryPage(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	for i := range 5 {
		id := fmt.Sprintf("extra-%d", i)
		f.Users[id] = &testutil.FakeAccount{ID: id, Username: id, Role: "net", Active: true}
	}
	a := NewAdmins(f.Srv.URL, "console.example.test", "provisioner", NewClient(),
		func(context.Context) (string, error) { return "prov-pw", nil })
	ctx := context.Background()
	defer func(n int) { pageSize = n }(pageSize)
	for _, size := range []int{3, 4, 8, 1000} { // 8 accounts: uneven, exact and single pages
		pageSize = size
		if got, err := a.List(ctx); err != nil || len(got) != 8 {
			t.Fatalf("page size %d: %d accounts, %v", size, len(got), err)
		}
	}
	pageSize = 8
	f.IgnorePaging = true // a server that repeats the list must not loop or duplicate
	if got, err := a.List(ctx); err != nil || len(got) != 8 {
		t.Fatalf("ignored paging: %d accounts, %v", len(got), err)
	}
	f.IgnorePaging = false
	pageSize = 1
	for i := range maxPages {
		id := fmt.Sprintf("many-%d", i)
		f.Users[id] = &testutil.FakeAccount{ID: id, Username: id, Role: "net", Active: true}
	}
	if _, err := a.List(ctx); err == nil {
		t.Fatal("an endless list must be an error, not a short result")
	}
}
