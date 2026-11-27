// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package server

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/jaturu/phantasma/src/internal/provision"
	"github.com/jaturu/phantasma/src/internal/secrets"
	"github.com/jaturu/phantasma/src/internal/testutil"
	"github.com/jaturu/phantasma/src/internal/unifi"
)

// bindingHarness provisions accounts with an admin and a viewer rule and binds them.
func bindingHarness(t *testing.T) (*harness, *testutil.FakeUniFi, *testutil.MemStore, string) {
	t.Helper()
	h := newHarness(t, http.StatusOK)
	f := testutil.NewFakeUniFi(t)
	store := testutil.NewMemStore(map[string]string{"provisioner": "prov-pw"})
	admins := unifi.NewAdmins(f.Srv.URL, "console.example.test", "provisioner", unifi.NewClient(),
		func(ctx context.Context) (string, error) { return store.Password(ctx, "provisioner") })
	rules := []provision.Rule{
		{Group: "unifi-admins", Role: "Network Admin", UniFiGroups: []string{"Network Team"}},
		{Group: "unifi-viewers", Role: "Network Viewer"},
	}
	binds := secrets.NewBindings(testutil.NewMemStore(map[string]string{}), store)
	h.s.prov = provision.New(provision.Config{Enabled: true, Rules: rules, Prefix: "sso-", AdminUser: "provisioner",
		Interval: time.Minute, SuperMode: "deny"}, store, binds, admins, nil, nil, testutil.FakeDir{})
	h.s.passwords, h.s.bindings = store, h.s.prov.Bindings()
	h.s.cfg.Accounts, h.s.cfg.Group, h.s.cfg.Upstream = map[string]string{}, "", f.Srv.URL
	return h, f, store, provision.UsernameFor("sso-", "alice@example.test")
}

func (h *harness) signIn(t *testing.T) int {
	t.Helper()
	c, state := h.begin(t)
	return h.finish(t, c, state).Code
}

func (h *harness) boundTo(user string) string {
	sub, _ := h.s.bindings.Subject(context.Background(), user)
	return sub
}

// A subject refused by the binding must not change the bound account first.
func TestRefusedSubjectLeavesAccountAlone(t *testing.T) {
	h, f, _, user := bindingHarness(t)
	if h.signIn(t) != http.StatusFound || h.boundTo(user) != "u1" {
		t.Fatal("first sign-in should create and bind the account")
	}
	h.withClaim("sub", "someone-else")
	h.withClaim("groups", []string{"unifi-viewers"})
	if code := h.signIn(t); code != http.StatusForbidden {
		t.Fatalf("another subject got %d", code)
	}
	if role := f.ByName(user).Role; role != "net" || !f.InGroup("Network Team", user) {
		t.Fatalf("refused sign-in changed the account: role=%s, in Network Team=%v", role, f.InGroup("Network Team", user))
	}
}

// Losing both the password and the binding must not let another subject take the account.
func TestLostStoreDoesNotRebind(t *testing.T) {
	h, f, store, user := bindingHarness(t)
	if h.signIn(t) != http.StatusFound {
		t.Fatal("first sign-in failed")
	}
	pw := f.ByName(user).Password
	delete(store.M, user)
	_ = h.s.bindings.Remove(context.Background(), user)
	h.withClaim("sub", "someone-else")
	if code := h.signIn(t); code == http.StatusFound || h.boundTo(user) == "someone-else" {
		t.Fatalf("another subject got %d and binding %q", code, h.boundTo(user))
	}
	if f.ByName(user).Password != pw {
		t.Fatal("the refused sign-in reset the account's password")
	}
}

// An address that only matches after Unicode case mapping is a different person.
func TestUnicodeLookalikeEmailRefused(t *testing.T) {
	for _, email := range []string{"alİce@example.test", "Kate@example.test"} {
		h := newHarness(t, http.StatusOK)
		h.s.cfg.Accounts["kate@example.test"] = "alice"
		h.withClaim("email", email)
		if code := h.signIn(t); code != http.StatusForbidden {
			t.Fatalf("%q signed in with %d", email, code)
		}
	}
}
