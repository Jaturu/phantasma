// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package provision

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jaturu/phantasma/src/internal/directory"
	"github.com/jaturu/phantasma/src/internal/secrets"
	"github.com/jaturu/phantasma/src/internal/testutil"
	"github.com/jaturu/phantasma/src/internal/unifi"
)

type fakeDir = testutil.FakeDir

var testRules = []Rule{
	{Group: "unifi-superadmins", Role: "Super Admin"},
	{Group: "unifi-admins", Role: "Network Admin", UniFiGroups: []string{"Network Team"}},
	{Group: "unifi-viewers", Role: "Network Viewer", UniFiGroups: []string{"Viewers"}},
}

func newTestProvisioner(t *testing.T, f *testutil.FakeUniFi, dir directory.Directory, withOwner bool) (*Provisioner, *testutil.MemStore) {
	t.Helper()
	store := testutil.NewMemStore(map[string]string{"provisioner": "prov-pw", "owner": "owner-pw"})
	client := func(user string) *unifi.Admins {
		return unifi.NewAdmins(f.Srv.URL, "console.example.test", user, unifi.NewClient(),
			func(ctx context.Context) (string, error) { return store.Password(ctx, user) })
	}
	p := New(Config{Enabled: true, Rules: testRules, Prefix: "sso-", AdminUser: "provisioner", Interval: time.Minute, SuperMode: "deny"},
		store, client("provisioner"), nil, nil, dir)
	if withOwner {
		p.owner, p.cfg.OwnerUser, p.cfg.SuperMode = client("owner"), "owner", "owner"
	}
	return p, store
}

func rule(group string) *Rule { return RuleFor(testRules, []string{group}) }

func TestUsernameFor(t *testing.T) {
	a := UsernameFor("sso-", "Alice.Smith+x@Example.com")
	if a != UsernameFor("sso-", "alice.smith+x@example.com") || !strings.HasPrefix(a, "sso-alice.smithx-") || !unifi.ValidUsername.MatchString(a) {
		t.Fatalf("unexpected username %q", a)
	}
	if UsernameFor("sso-", "alice@a.test") == UsernameFor("sso-", "alice@b.test") {
		t.Fatal("same local part in different domains must not collide")
	}
	if long := UsernameFor("sso-", strings.Repeat("x", 200)+"@a.test"); len(long) > 64 || !unifi.ValidUsername.MatchString(long) {
		t.Fatalf("long username not bounded: %d", len(long))
	}
}

func TestRuleFor(t *testing.T) {
	if r := RuleFor(testRules, []string{"unifi-viewers", "unifi-admins"}); r == nil || r.Role != "Network Admin" {
		t.Fatalf("earlier rule should win, got %+v", r)
	}
	if RuleFor(testRules, []string{"staff"}) != nil {
		t.Fatal("unmapped group matched")
	}
	p, _ := newTestProvisioner(t, testutil.NewFakeUniFi(t), nil, false)
	if p.HasDirectory() || p.RuleFor([]string{"unifi-admins"}) != &p.cfg.Rules[1] {
		t.Fatal("method forms disagree with the configuration")
	}
}

func TestParseRoleMap(t *testing.T) {
	good := `{"rules":[{"group":"a","role":"Network Admin","unifiGroups":["Team"]},{"group":"b","role":"Super Admin"}]}`
	if rules, err := ParseRoleMap([]byte(good)); err != nil || len(rules) != 2 || rules[0].UniFiGroups[0] != "Team" {
		t.Fatalf("got %v, %v", rules, err)
	}
	for _, bad := range []string{`{}`, `{"rules":[{"group":"a"}]}`, `{"rules":[{"group":"a","role":"x"},{"group":"a","role":"y"}]}`,
		`{"rules":[{"group":"a","role":"x","typo":1}]}`, `not json`} {
		if _, err := ParseRoleMap([]byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestEnsureCreatesOnce(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	p, store := newTestProvisioner(t, f, fakeDir{}, false)
	ctx := context.Background()
	user, err := p.Ensure(ctx, "alice@example.com", "Alice", rule("unifi-admins"))
	if err != nil {
		t.Fatal(err)
	}
	acct := f.ByName(user)
	if acct == nil || acct.Role != "net" || acct.Password == "" || store.M[user] != acct.Password {
		t.Fatalf("account not created as expected: %+v", acct)
	}
	if !f.InGroup("Network Team", user) {
		t.Fatal("not added to the mapped UniFi group, which should have been created")
	}
	n := len(f.Users)
	if again, err := p.Ensure(ctx, "alice@example.com", "Alice", rule("unifi-admins")); err != nil || again != user || len(f.Users) != n {
		t.Fatalf("second ensure created another account: %v", err)
	}

	delete(store.M, user) // password lost: ensure resets it
	if _, err := p.Ensure(ctx, "alice@example.com", "Alice", rule("unifi-admins")); err != nil || store.M[user] != f.ByName(user).Password {
		t.Fatalf("password not reset: %v", err)
	}
}

func TestEnsureChangesRoleAndGroups(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	p, _ := newTestProvisioner(t, f, fakeDir{}, false)
	ctx := context.Background()
	user, _ := p.Ensure(ctx, "alice@example.com", "Alice", rule("unifi-admins"))
	if _, err := p.Ensure(ctx, "alice@example.com", "Alice", rule("unifi-viewers")); err != nil {
		t.Fatal(err)
	}
	if f.ByName(user).Role != "view" || f.InGroup("Network Team", user) || !f.InGroup("Viewers", user) {
		t.Fatalf("role or groups not moved: role=%s", f.ByName(user).Role)
	}
}

func TestSuperAdminNeedsOwner(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	ctx := context.Background()
	p, store := newTestProvisioner(t, f, fakeDir{}, false)
	if _, err := p.Ensure(ctx, "boss@example.com", "Boss", rule("unifi-superadmins")); err == nil || !strings.Contains(err.Error(), "SUPER_ADMIN_MODE") {
		t.Fatalf("expected a clear owner error, got %v", err)
	}
	if len(store.M) != 2 {
		t.Fatalf("stored password left behind: %v", store.M)
	}
	// With the owner credential, Super Admins can be created, demoted and removed.
	p, _ = newTestProvisioner(t, f, fakeDir{Groups: map[string][]string{"unifi-superadmins": {}, "unifi-admins": {"other@example.com"}, "unifi-viewers": {}}}, true)
	user, err := p.Ensure(ctx, "boss@example.com", "Boss", rule("unifi-superadmins"))
	if err != nil || f.ByName(user).Role != "super" {
		t.Fatalf("Super Admin not created: %v", err)
	}
	if _, err := p.Ensure(ctx, "boss@example.com", "Boss", rule("unifi-admins")); err != nil || f.ByName(user).Role != "net" {
		t.Fatalf("Super Admin not demoted: %v", err)
	}
	_, _ = p.Ensure(ctx, "boss@example.com", "Boss", rule("unifi-superadmins"))
	if err := p.reconcile(ctx); err != nil || f.ByName(user) != nil {
		t.Fatalf("departed Super Admin not removed: %v", err)
	}
}

func TestEnsureFailuresCleanUp(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	p, store := newTestProvisioner(t, f, fakeDir{}, false)
	f.FailCreate = true
	if _, err := p.Ensure(context.Background(), "bob@example.com", "", rule("unifi-admins")); err == nil {
		t.Fatal("expected create to fail")
	}
	if len(store.M) != 2 {
		t.Fatalf("stored password left behind: %v", store.M)
	}
	f.FailCreate = false
	if _, err := p.Ensure(context.Background(), "bob@example.com", "", &Rule{Group: "x", Role: "No Such Role"}); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected a missing role error, got %v", err)
	}
}

func TestReconcile(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	ctx := context.Background()
	dir := fakeDir{Groups: map[string][]string{
		"unifi-superadmins": {}, "unifi-admins": {"alice@example.com"}, "unifi-viewers": {"carol@example.com"}}}
	p, store := newTestProvisioner(t, f, dir, false)
	alice, _ := p.Ensure(ctx, "alice@example.com", "Alice", rule("unifi-admins"))
	bob, _ := p.Ensure(ctx, "bob@example.com", "Bob", rule("unifi-admins"))
	carol, _ := p.Ensure(ctx, "carol@example.com", "Carol", rule("unifi-admins")) // since moved to viewers

	if err := p.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if f.ByName(bob) != nil || store.M[bob] != "" {
		t.Fatal("departed person's account or password was kept")
	}
	if f.ByName(carol).Role != "view" || !f.InGroup("Viewers", carol) || f.InGroup("Network Team", carol) {
		t.Fatal("moved person's role or groups not updated")
	}
	for _, keep := range []string{alice, "owner", "jdoe", "provisioner"} {
		if f.ByName(keep) == nil {
			t.Fatalf("%s was removed", keep)
		}
	}

	p.dir = fakeDir{Groups: map[string][]string{"unifi-superadmins": {}, "unifi-admins": {}, "unifi-viewers": {}}}
	if err := p.reconcile(ctx); err == nil || f.ByName(alice) == nil {
		t.Fatal("all-empty groups must not remove anyone")
	}
	p.dir = fakeDir{Groups: map[string][]string{"unifi-admins": {"alice@example.com"}}} // superadmins group missing
	if err := p.reconcile(ctx); err == nil || f.ByName(carol) == nil {
		t.Fatal("a missing group must not remove anyone")
	}
	p.dir = fakeDir{Err: fmt.Errorf("authentik down")}
	if err := p.reconcile(ctx); err == nil || f.ByName(alice) == nil {
		t.Fatal("a directory error must not remove anyone")
	}
}

func TestReconcileReportsSuperAdminWithoutOwner(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	ctx := context.Background()
	f.Users["boss"] = &testutil.FakeAccount{ID: "boss", Username: UsernameFor("sso-", "boss@example.com"), Role: "super", Active: true}
	p, _ := newTestProvisioner(t, f, fakeDir{Groups: map[string][]string{
		"unifi-superadmins": {}, "unifi-admins": {"alice@example.com"}, "unifi-viewers": {}}}, false)
	if err := p.reconcile(ctx); err == nil || f.ByName(f.Users["boss"].Username) == nil {
		t.Fatal("expected a reported failure and the Super Admin left in place")
	}
}

func TestLoopReconcilesAndStops(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	p, _ := newTestProvisioner(t, f, fakeDir{Groups: map[string][]string{
		"unifi-superadmins": {}, "unifi-admins": {"alice@example.com"}, "unifi-viewers": {}}}, false)
	bob, _ := p.Ensure(context.Background(), "bob@example.com", "Bob", rule("unifi-admins"))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for f.ByName(bob) != nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if f.ByName(bob) != nil {
		t.Fatal("loop did not reconcile on start")
	}
}

// errStore fails every read with an error that is not "missing".
type errStore struct{ *testutil.MemStore }

func (errStore) Password(context.Context, string) (string, error) {
	return "", errors.New("store unreachable")
}

func TestPasswordRepair(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	p, store := newTestProvisioner(t, f, fakeDir{}, false)
	ctx := context.Background()
	bob, _ := p.Ensure(ctx, "bob@example.com", "Bob", rule("unifi-admins"))
	orig := f.ByName(bob).Password

	// An unreachable store is not a lost password: nothing is reset.
	p.store = errStore{store}
	if _, err := p.Ensure(ctx, "bob@example.com", "Bob", rule("unifi-admins")); err == nil || f.ByName(bob).Password != orig {
		t.Fatalf("store error must not reset the password: %v", err)
	}
	p.store = store

	// UniFi refuses the new password: nothing is stored, so the next sign-in repairs again.
	delete(store.M, bob)
	f.FailSetPassword = true
	if _, err := p.Ensure(ctx, "bob@example.com", "Bob", rule("unifi-admins")); err == nil || store.M[bob] != "" {
		t.Fatalf("a failed reset must not leave a stored password: %v", err)
	}
	f.FailSetPassword = false
	if _, err := p.Ensure(ctx, "bob@example.com", "Bob", rule("unifi-admins")); err != nil || store.M[bob] == "" || store.M[bob] != f.ByName(bob).Password {
		t.Fatalf("repair should leave store and UniFi in step: %v", err)
	}
}

func TestBindingsFollowAccounts(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	ctx := context.Background()
	dir := fakeDir{Groups: map[string][]string{"unifi-superadmins": {}, "unifi-admins": {"alice@example.com"}, "unifi-viewers": {}}}
	p, store := newTestProvisioner(t, f, dir, false)
	bob, _ := p.Ensure(ctx, "bob@example.com", "Bob", rule("unifi-admins"))
	store.M[bob+secrets.SubSuffix] = "bob-sub"
	if err := p.reconcile(ctx); err != nil || store.M[bob+secrets.SubSuffix] != "" {
		t.Fatalf("binding should go with the removed account: %v", err)
	}
	store.M[bob+secrets.SubSuffix] = "stale"
	if _, err := p.Ensure(ctx, "bob@example.com", "Bob", rule("unifi-admins")); err != nil || store.M[bob+secrets.SubSuffix] != "" {
		t.Fatalf("a new account should start unbound: %v", err)
	}
}

// A person who signs in after reconcile read the directory is not removed by that run.
func TestReconcileSparesFreshSignIns(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	ctx := context.Background()
	dir := fakeDir{Groups: map[string][]string{"unifi-superadmins": {}, "unifi-admins": {"alice@example.com"}, "unifi-viewers": {}}}
	p, _ := newTestProvisioner(t, f, dir, false)
	started := time.Now()
	dave, _ := p.Ensure(ctx, "dave@example.com", "Dave", rule("unifi-admins")) // joined after the read
	acct := unifi.Account{ID: f.ByName(dave).ID, Username: dave}
	if ok, err := p.reconcileOne(ctx, acct, nil, nil, started); !ok || err != nil || f.ByName(dave) == nil {
		t.Fatalf("fresh sign-in was removed: %v", err)
	}
	if err := p.reconcile(ctx); err != nil || f.ByName(dave) != nil { // a later run sees the directory again
		t.Fatalf("a later run should remove someone the directory does not list: %v", err)
	}
}

// One run removes at most MaxRemovals accounts, and later runs take the rest.
func TestReconcileRemovesInBatches(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	ctx := context.Background()
	dir := fakeDir{Groups: map[string][]string{"unifi-superadmins": {}, "unifi-admins": {"alice@example.com"}, "unifi-viewers": {}}}
	p, _ := newTestProvisioner(t, f, dir, false)
	p.cfg.MaxRemovals = 2
	managed := func() (n int) {
		for _, name := range []string{"0", "1", "2", "3", "4"} {
			if f.ByName(UsernameFor("sso-", "gone"+name+"@example.com")) != nil {
				n++
			}
		}
		return n
	}
	for i := range 5 {
		if _, err := p.Ensure(ctx, fmt.Sprintf("gone%d@example.com", i), "", rule("unifi-admins")); err != nil {
			t.Fatal(err)
		}
	}
	for _, left := range []int{3, 1, 0, 0} {
		if err := p.reconcile(ctx); err != nil || managed() != left {
			t.Fatalf("expected %d accounts left, got %d: %v", left, managed(), err)
		}
	}
}
