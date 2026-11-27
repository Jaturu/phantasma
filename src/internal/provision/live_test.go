// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

//go:build live

package provision

import (
	"context"
	"os"
	"testing"

	"github.com/jaturu/phantasma/src/internal/secrets"
	"github.com/jaturu/phantasma/src/internal/testutil"
	"github.com/jaturu/phantasma/src/internal/unifi"
)

func liveAdmins(base, user string, store *testutil.MemStore) *unifi.Admins {
	return unifi.NewAdmins(base, "unifi.test", user, unifi.NewClient(),
		func(ctx context.Context) (string, error) { return store.Password(ctx, user) })
}

// TestLiveProvisioning runs against a real, disposable UniFi OS Server.
// It needs LIVE_UNIFI_URL, LIVE_PROVISIONER_PASSWORD and "Network Admin" and "Network Viewer" roles.
func TestLiveProvisioning(t *testing.T) {
	base, pw := os.Getenv("LIVE_UNIFI_URL"), os.Getenv("LIVE_PROVISIONER_PASSWORD")
	if base == "" || pw == "" {
		t.Skip("LIVE_UNIFI_URL and LIVE_PROVISIONER_PASSWORD not set")
	}
	store := testutil.NewMemStore(map[string]string{"provisioner": pw})
	rules := []Rule{{Group: "admins", Role: "Network Admin", UniFiGroups: []string{"SSO Network Team"}},
		{Group: "viewers", Role: "Network Viewer"}}
	p := New(Config{Rules: rules, Prefix: "sso-", AdminUser: "provisioner"}, store, liveBindings(), liveAdmins(base, "provisioner", store), nil, nil,
		testutil.FakeDir{Groups: map[string][]string{"admins": {}, "viewers": {"keep@example.com"}}})
	ctx := context.Background()
	keep, err := p.Ensure(ctx, "keep@example.com", "Keep Me", "sub-1", &rules[0])
	if err != nil {
		t.Fatal(err)
	}
	gone, err := p.Ensure(ctx, "gone@example.com", "Gone Soon", "sub-1", &rules[0])
	if err != nil {
		t.Fatal(err)
	}

	login := func(user string) bool {
		if err := liveAdmins(base, user, store).Login(ctx); err != nil {
			t.Log(err)
			return false
		}
		return true
	}
	for _, u := range []string{keep, gone} {
		if !login(u) {
			t.Fatalf("%s cannot log in", u)
		}
	}

	delete(store.M, keep) // lost password is reset through the API
	if _, err := p.Ensure(ctx, "keep@example.com", "Keep Me", "sub-1", &rules[0]); err != nil || !login(keep) {
		t.Fatalf("password reset failed: %v", err)
	}

	if err := p.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	admins, _ := p.admins.List(ctx)
	for _, a := range admins {
		if a.Username == gone {
			t.Fatal("departed account still present")
		}
		if a.Username == keep && (len(a.Roles) == 0 || a.Roles[0].Name != "Network Viewer") {
			t.Fatalf("role not moved to Network Viewer: %+v", a.Roles)
		}
	}
	if !login(keep) {
		t.Fatal("kept account broken by reconcile")
	}
	t.Logf("created %s and %s, reset one password, moved %s to Network Viewer, removed %s", keep, gone, keep, gone)
}

// TestLiveSuperAdmin also needs LIVE_OWNER_PASSWORD for the owner account "owner".
func TestLiveSuperAdmin(t *testing.T) {
	base, pw, opw := os.Getenv("LIVE_UNIFI_URL"), os.Getenv("LIVE_PROVISIONER_PASSWORD"), os.Getenv("LIVE_OWNER_PASSWORD")
	if base == "" || pw == "" || opw == "" {
		t.Skip("LIVE_UNIFI_URL, LIVE_PROVISIONER_PASSWORD and LIVE_OWNER_PASSWORD not set")
	}
	store := testutil.NewMemStore(map[string]string{"provisioner": pw, "owner": opw})
	rules := []Rule{{Group: "supers", Role: "Super Admin"}, {Group: "admins", Role: "Network Admin"}}
	p := New(Config{Rules: rules, Prefix: "sso-", AdminUser: "provisioner", OwnerUser: "owner", SuperMode: "owner"},
		store, liveBindings(), liveAdmins(base, "provisioner", store), liveAdmins(base, "owner", store), nil,
		testutil.FakeDir{Groups: map[string][]string{"supers": {}, "admins": {"someone@example.com"}}})
	ctx := context.Background()
	boss, err := p.Ensure(ctx, "boss@example.com", "Boss", "sub-1", &rules[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Ensure(ctx, "boss@example.com", "Boss", "sub-1", &rules[1]); err != nil {
		t.Fatalf("demote: %v", err)
	}
	if _, err := p.Ensure(ctx, "boss@example.com", "Boss", "sub-1", &rules[0]); err != nil {
		t.Fatalf("promote: %v", err)
	}
	if err := p.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	admins, _ := p.admins.List(ctx)
	for _, a := range admins {
		if a.Username == boss {
			t.Fatal("departed Super Admin still present")
		}
	}
	t.Logf("created Super Admin %s, demoted, promoted, removed", boss)
}

func liveBindings() *secrets.Bindings {
	return secrets.NewBindings(testutil.NewMemStore(map[string]string{}), nil)
}
