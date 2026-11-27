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
		store, secrets.NewBindings(testutil.NewMemStore(map[string]string{}), store), client("provisioner"), nil, nil, dir)
	if withOwner {
		p.owner, p.cfg.OwnerUser, p.cfg.SuperMode = client("owner"), "owner", "owner"
	}
	return p, store
}

// boundTo returns the subject user is bound to, or "" when unbound.
func boundTo(p *Provisioner, user string) string {
	sub, _ := p.binds.Subject(context.Background(), user)
	return sub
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
	for _, prefix := range []string{"sso-", strings.Repeat("p", 20)} {
		if long := UsernameFor(prefix, strings.Repeat("x", 200)+"@a.test"); len(long) > 64 || !unifi.ValidUsername.MatchString(long) {
			t.Fatalf("long username not bounded: %d", len(long))
		}
	}
	if hash := a[strings.LastIndex(a, "-")+1:]; len(hash) != 16 {
		t.Fatalf("username should carry 64 hash bits, got %q", hash)
	}
	if legacyUsernameFor("sso-", "alice@example.test") != "sso-alice-69b114" {
		t.Fatal("the earlier username form changed, existing accounts would be orphaned")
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
	user, err := p.Ensure(ctx, "alice@example.com", "Alice", "sub-1", rule("unifi-admins"))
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
	if again, err := p.Ensure(ctx, "alice@example.com", "Alice", "sub-1", rule("unifi-admins")); err != nil || again != user || len(f.Users) != n {
		t.Fatalf("second ensure created another account: %v", err)
	}

	delete(store.M, user) // password lost: ensure resets it
	if _, err := p.Ensure(ctx, "alice@example.com", "Alice", "sub-1", rule("unifi-admins")); err != nil || store.M[user] != f.ByName(user).Password {
		t.Fatalf("password not reset: %v", err)
	}
}

func TestEnsureChangesRoleAndGroups(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	p, _ := newTestProvisioner(t, f, fakeDir{}, false)
	ctx := context.Background()
	user, _ := p.Ensure(ctx, "alice@example.com", "Alice", "sub-1", rule("unifi-admins"))
	if _, err := p.Ensure(ctx, "alice@example.com", "Alice", "sub-1", rule("unifi-viewers")); err != nil {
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
	if _, err := p.Ensure(ctx, "boss@example.com", "Boss", "sub-1", rule("unifi-superadmins")); err == nil || !strings.Contains(err.Error(), "SUPER_ADMIN_MODE") {
		t.Fatalf("expected a clear owner error, got %v", err)
	}
	if len(store.M) != 2 {
		t.Fatalf("stored password left behind: %v", store.M)
	}
	// With the owner credential, Super Admins can be created, demoted and removed.
	p, _ = newTestProvisioner(t, f, fakeDir{Groups: map[string][]string{"unifi-superadmins": {}, "unifi-admins": {"other@example.com"}, "unifi-viewers": {}}}, true)
	user, err := p.Ensure(ctx, "boss@example.com", "Boss", "sub-1", rule("unifi-superadmins"))
	if err != nil || f.ByName(user).Role != "super" {
		t.Fatalf("Super Admin not created: %v", err)
	}
	if _, err := p.Ensure(ctx, "boss@example.com", "Boss", "sub-1", rule("unifi-admins")); err != nil || f.ByName(user).Role != "net" {
		t.Fatalf("Super Admin not demoted: %v", err)
	}
	_, _ = p.Ensure(ctx, "boss@example.com", "Boss", "sub-1", rule("unifi-superadmins"))
	if err := p.reconcile(ctx); err != nil || f.ByName(user) != nil {
		t.Fatalf("departed Super Admin not removed: %v", err)
	}
}

func TestEnsureFailuresCleanUp(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	p, store := newTestProvisioner(t, f, fakeDir{}, false)
	f.FailCreate = true
	if _, err := p.Ensure(context.Background(), "bob@example.com", "", "sub-1", rule("unifi-admins")); err == nil {
		t.Fatal("expected create to fail")
	}
	if len(store.M) != 2 {
		t.Fatalf("stored password left behind: %v", store.M)
	}
	f.FailCreate = false
	if _, err := p.Ensure(context.Background(), "bob@example.com", "", "sub-1", &Rule{Group: "x", Role: "No Such Role"}); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected a missing role error, got %v", err)
	}
}

func TestReconcile(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	ctx := context.Background()
	dir := fakeDir{Groups: map[string][]string{
		"unifi-superadmins": {}, "unifi-admins": {"alice@example.com"}, "unifi-viewers": {"carol@example.com"}}}
	p, store := newTestProvisioner(t, f, dir, false)
	alice, _ := p.Ensure(ctx, "alice@example.com", "Alice", "sub-1", rule("unifi-admins"))
	bob, _ := p.Ensure(ctx, "bob@example.com", "Bob", "sub-1", rule("unifi-admins"))
	carol, _ := p.Ensure(ctx, "carol@example.com", "Carol", "sub-1", rule("unifi-admins")) // since moved to viewers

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
	bob, _ := p.Ensure(context.Background(), "bob@example.com", "Bob", "sub-1", rule("unifi-admins"))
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
	bob, _ := p.Ensure(ctx, "bob@example.com", "Bob", "sub-1", rule("unifi-admins"))
	orig := f.ByName(bob).Password

	// An unreachable store is not a lost password: nothing is reset.
	p.store = errStore{store}
	if _, err := p.Ensure(ctx, "bob@example.com", "Bob", "sub-1", rule("unifi-admins")); err == nil || f.ByName(bob).Password != orig {
		t.Fatalf("store error must not reset the password: %v", err)
	}
	p.store = store

	// UniFi refuses the new password: nothing is stored, so the next sign-in repairs again.
	delete(store.M, bob)
	f.FailSetPassword = true
	if _, err := p.Ensure(ctx, "bob@example.com", "Bob", "sub-1", rule("unifi-admins")); err == nil || store.M[bob] != "" {
		t.Fatalf("a failed reset must not leave a stored password: %v", err)
	}
	f.FailSetPassword = false
	if _, err := p.Ensure(ctx, "bob@example.com", "Bob", "sub-1", rule("unifi-admins")); err != nil || store.M[bob] == "" || store.M[bob] != f.ByName(bob).Password {
		t.Fatalf("repair should leave store and UniFi in step: %v", err)
	}
}

func TestBindingsFollowAccounts(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	ctx := context.Background()
	dir := fakeDir{Groups: map[string][]string{"unifi-superadmins": {}, "unifi-admins": {"alice@example.com"}, "unifi-viewers": {}}}
	p, store := newTestProvisioner(t, f, dir, false)
	bob, _ := p.Ensure(ctx, "bob@example.com", "Bob", "sub-1", rule("unifi-admins"))
	if boundTo(p, bob) != "sub-1" {
		t.Fatalf("a new account should be bound to its first subject: %v", store.M)
	}
	if err := p.reconcile(ctx); err != nil || boundTo(p, bob) != "" {
		t.Fatalf("binding should go with the removed account: %v", err)
	}
	_ = p.binds.Bind(ctx, bob, "stale")
	if _, err := p.Ensure(ctx, "bob@example.com", "Bob", "sub-1", rule("unifi-admins")); err != nil || boundTo(p, bob) != "sub-1" {
		t.Fatalf("a new account should not keep an earlier binding: %v", err)
	}
}

// A subject the account is not bound to is refused before anything is changed.
func TestEnsureRefusesOtherSubject(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	p, store := newTestProvisioner(t, f, fakeDir{}, false)
	ctx := context.Background()
	user, _ := p.Ensure(ctx, "alice@example.com", "Alice", "sub-1", rule("unifi-admins"))
	pw := f.ByName(user).Password
	check := func(when string) {
		t.Helper()
		if a := f.ByName(user); a.Role != "net" || a.Password != pw || !f.InGroup("Network Team", user) || f.InGroup("Viewers", user) {
			t.Fatalf("%s: a refused subject changed the account: role=%s", when, a.Role)
		}
	}
	if _, err := p.Ensure(ctx, "alice@example.com", "Alice", "sub-2", rule("unifi-viewers")); !errors.Is(err, secrets.ErrBoundElsewhere) {
		t.Fatalf("got %v", err)
	}
	check("other subject")
	delete(store.M, user) // even with the password lost, the binding still decides
	if _, err := p.Ensure(ctx, "alice@example.com", "Alice", "sub-2", rule("unifi-viewers")); !errors.Is(err, secrets.ErrBoundElsewhere) {
		t.Fatalf("got %v", err)
	}
	check("password lost")
	if _, err := p.Ensure(ctx, "alice@example.com", "Alice", "", rule("unifi-admins")); err == nil {
		t.Fatal("a token without a subject must be refused")
	}
}

// A person who signs in after reconcile read the directory is not removed by that run.
func TestReconcileSparesFreshSignIns(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	ctx := context.Background()
	dir := fakeDir{Groups: map[string][]string{"unifi-superadmins": {}, "unifi-admins": {"alice@example.com"}, "unifi-viewers": {}}}
	p, _ := newTestProvisioner(t, f, dir, false)
	started := time.Now()
	dave, _ := p.Ensure(ctx, "dave@example.com", "Dave", "sub-1", rule("unifi-admins")) // joined after the read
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
		if _, err := p.Ensure(ctx, fmt.Sprintf("gone%d@example.com", i), "", "sub-1", rule("unifi-admins")); err != nil {
			t.Fatal(err)
		}
	}
	for _, left := range []int{3, 1, 0, 0} {
		if err := p.reconcile(ctx); err != nil || managed() != left {
			t.Fatalf("expected %d accounts left, got %d: %v", left, managed(), err)
		}
	}
}

// When the store lost both password and binding, repair would hand the account to whoever
// signs in first, so it waits for an operator.
func TestLostStoreNeedsOperator(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	p, store := newTestProvisioner(t, f, fakeDir{}, false)
	ctx := context.Background()
	user, _ := p.Ensure(ctx, "alice@example.com", "Alice", "sub-1", rule("unifi-admins"))
	pw := f.ByName(user).Password
	delete(store.M, user)
	_ = p.binds.Remove(ctx, user)
	for _, sub := range []string{"sub-2", "sub-1"} {
		if _, err := p.Ensure(ctx, "alice@example.com", "Alice", sub, rule("unifi-viewers")); !errors.Is(err, ErrUnbound) {
			t.Fatalf("%s: got %v", sub, err)
		}
	}
	if a := f.ByName(user); a.Password != pw || a.Role != "net" || len(store.M) != 2 {
		t.Fatalf("a refused repair changed the account or the store: %v", store.M)
	}
	p.cfg.AllowRebind = true
	if _, err := p.Ensure(ctx, "alice@example.com", "Alice", "sub-1", rule("unifi-admins")); err != nil ||
		store.M[user] != f.ByName(user).Password || boundTo(p, user) != "sub-1" {
		t.Fatalf("an allowed repair should reset and bind: %v", err)
	}
}

// An account made under the earlier, shorter username form keeps its name and is not removed.
func TestLegacyUsernameKept(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	ctx := context.Background()
	dir := fakeDir{Groups: map[string][]string{"unifi-superadmins": {}, "unifi-admins": {"alice@example.com"}, "unifi-viewers": {}}}
	p, store := newTestProvisioner(t, f, dir, false)
	old := legacyUsernameFor("sso-", "alice@example.com")
	f.Users["old"] = &testutil.FakeAccount{ID: "old", Username: old, Role: "view", Password: "old-pw", Active: true}
	store.M[old], store.M[old+secrets.SubSuffix] = "old-pw", "sub-1"
	n := len(f.Users)
	user, err := p.Ensure(ctx, "alice@example.com", "Alice", "sub-1", rule("unifi-admins"))
	if err != nil || user != old || len(f.Users) != n || f.ByName(old).Role != "net" {
		t.Fatalf("existing account not reused: %q, %v", user, err)
	}
	if _, err := p.Ensure(ctx, "alice@example.com", "Alice", "sub-2", rule("unifi-admins")); !errors.Is(err, secrets.ErrBoundElsewhere) {
		t.Fatalf("binding of the existing account ignored: %v", err)
	}
	if err := p.reconcile(ctx); err != nil || f.ByName(old) == nil {
		t.Fatalf("reconcile removed a current member's account: %v", err)
	}
	if _, kept := store.M[old+secrets.SubSuffix]; kept || boundTo(p, old) != "sub-1" {
		t.Fatal("the earlier binding should have moved out of the password store")
	}
}

// Resetting the password store leaves the bindings in force: the bound person is repaired
// and nobody else gets the account.
func TestBindingsSurvivePasswordLoss(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	p, store := newTestProvisioner(t, f, fakeDir{}, false)
	ctx := context.Background()
	user, _ := p.Ensure(ctx, "alice@example.com", "Alice", "sub-1", rule("unifi-admins"))
	for k := range store.M {
		if k != "provisioner" && k != "owner" {
			delete(store.M, k)
		}
	}
	if _, err := p.Ensure(ctx, "alice@example.com", "Alice", "sub-2", rule("unifi-admins")); !errors.Is(err, secrets.ErrBoundElsewhere) {
		t.Fatalf("another subject after a password reset: %v", err)
	}
	if _, err := p.Ensure(ctx, "alice@example.com", "Alice", "sub-1", rule("unifi-admins")); err != nil || store.M[user] != f.ByName(user).Password {
		t.Fatalf("the bound subject should be repaired: %v", err)
	}
}
