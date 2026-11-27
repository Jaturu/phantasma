// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package unifi

import (
	"context"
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
