// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

// Package provision creates UniFi accounts on first sign-in, keeps their role and
// UniFi groups matching the identity provider, and removes them when people leave.
package provision

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jaturu/phantasma/src/internal/directory"
	"github.com/jaturu/phantasma/src/internal/secrets"
	"github.com/jaturu/phantasma/src/internal/unifi"
)

// Provisioner manages the UniFi accounts whose usernames start with the configured prefix.
type Provisioner struct {
	cfg    Config
	admins *unifi.Admins // the provisioning Super Admin
	owner  *unifi.Admins // set only with SUPER_ADMIN_MODE=owner
	notify *Notifier     // set only with SUPER_ADMIN_MODE=notify
	store  secrets.Store
	binds  *secrets.Bindings
	dir    directory.Directory
	mu     sync.Mutex
	// ensured holds when each account last passed a sign-in, guarded by mu. Reconcile
	// leaves alone accounts seen after it read the directory.
	ensured map[string]time.Time
}

// New returns a Provisioner. owner, notify and dir may be nil.
func New(cfg Config, store secrets.Store, binds *secrets.Bindings, admins, owner *unifi.Admins, notify *Notifier, dir directory.Directory) *Provisioner {
	return &Provisioner{cfg: cfg, store: store, binds: binds, admins: admins, owner: owner, notify: notify, dir: dir,
		ensured: map[string]time.Time{}}
}

// Bindings returns the account bindings, which also cover hand-made accounts.
func (p *Provisioner) Bindings() *secrets.Bindings { return p.binds }

// HasDirectory reports whether departed people can be found and removed.
func (p *Provisioner) HasDirectory() bool { return p.dir != nil }

// RuleFor returns the rule that applies to a person in groups, or nil.
func (p *Provisioner) RuleFor(groups []string) *Rule { return RuleFor(p.cfg.Rules, groups) }

// UsernameFor derives a stable UniFi username from an email address: the local part and
// 64 bits of a hash of the whole address, so finding two addresses with one name is not practical.
func UsernameFor(prefix, email string) string { return usernameFor(prefix, email, 8) }

// legacyUsernameFor is the earlier form with 24 hash bits. Accounts made under it keep it.
func legacyUsernameFor(prefix, email string) string { return usernameFor(prefix, email, 3) }

func usernameFor(prefix, email string, hashBytes int) string {
	local, _, _ := strings.Cut(email, "@")
	room := min(40, 64-len(prefix)-1-2*hashBytes) // UniFi usernames here are at most 64 long
	var b strings.Builder
	for _, r := range strings.ToLower(local) {
		if b.Len() >= room {
			break
		}
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		}
	}
	sum := sha256.Sum256([]byte(strings.ToLower(email)))
	return prefix + b.String() + "-" + hex.EncodeToString(sum[:hashBytes])
}

func newPassword() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// clientFor picks the account allowed to act. Only the owner may touch Super Admins, so
// depending on SUPER_ADMIN_MODE such changes use the owner, ask a person, or are refused.
func (p *Provisioner) clientFor(ctx context.Context, involvesSuper bool, a ownerAction) (*unifi.Admins, error) {
	switch {
	case !involvesSuper:
		return p.admins, nil
	case p.cfg.SuperMode == "owner" && p.owner != nil:
		return p.owner, nil
	case p.cfg.SuperMode == "notify" && p.notify != nil:
		p.notify.notify(ctx, a)
		return nil, ErrNeedsOwner
	default:
		return nil, fmt.Errorf("%w: set SUPER_ADMIN_MODE to owner or notify to handle %s", ErrNeedsOwner, a.Username)
	}
}

func (p *Provisioner) notifying() bool { return p.cfg.SuperMode == "notify" && p.notify != nil }

func (p *Provisioner) resolveRole(ctx context.Context, name string) (unifi.Role, error) {
	roles, err := p.admins.Roles(ctx)
	if err != nil {
		return unifi.Role{}, err
	}
	r, ok := unifi.FindRole(roles, name)
	if !ok {
		return unifi.Role{}, fmt.Errorf("UniFi role %q not found, create it under Admins & Users first", name)
	}
	return r, nil
}

// ErrUnbound means an existing account has neither a stored password nor a binding, so
// repairing it would hand it to whoever signs in first.
var ErrUnbound = errors.New("account lost its password and identity binding")

// Ensure returns the UniFi username for email with the account matching rule. An account
// bound to another OIDC subject is refused before anything about it is changed.
func (p *Provisioner) Ensure(ctx context.Context, email, displayName, sub string, rule *Rule) (string, error) {
	if sub == "" {
		return "", errors.New("ID token has no subject")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	user := UsernameFor(p.cfg.Prefix, email)
	role, err := p.resolveRole(ctx, rule.Role)
	if err != nil {
		return "", err
	}
	admins, err := p.admins.List(ctx)
	if err != nil {
		return "", err
	}
	find := func(name string) *unifi.Account {
		for i := range admins {
			if admins[i].Username == name {
				return &admins[i]
			}
		}
		return nil
	}
	acct := find(user)
	if old := find(legacyUsernameFor(p.cfg.Prefix, email)); acct == nil && old != nil {
		acct, user = old, old.Username
	}

	bound := false
	if acct != nil {
		switch owner, err := p.binds.Subject(ctx, user); {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return "", err
		case owner != sub:
			return "", secrets.ErrBoundElsewhere
		default:
			bound = true
		}
	}

	if acct == nil {
		createAs := role
		if role.Super() && p.notifying() {
			// Create with the fallback role, then ask a person to promote it.
			if createAs, err = p.resolveRole(ctx, rule.FallbackRole); err != nil {
				return "", err
			}
		}
		client, err := p.clientFor(ctx, createAs.Super(), ownerAction{Action: "create", Username: user, Email: email, Role: role.Name})
		if err != nil {
			return "", err
		}
		pw := newPassword()
		if err := p.store.SetPassword(ctx, user, pw); err != nil {
			return "", err
		}
		// A binding left by an earlier holder of the name must not outlive a failed create.
		if err := p.binds.Remove(ctx, user); err != nil {
			return "", err
		}
		if displayName == "" {
			displayName = email
		}
		id, err := client.Create(ctx, user, displayName, pw, createAs.ID)
		if err != nil {
			_ = p.store.RemovePassword(ctx, user)
			return "", err
		}
		slog.Info("created UniFi account", "email", email, "user", user, "role", createAs.Name)
		acct = &unifi.Account{ID: id, Username: user, Roles: []unifi.Role{createAs}}
		if err := p.binds.Bind(ctx, user, sub); err != nil {
			return "", err
		}
		if err := p.syncRole(ctx, *acct, role, email); err != nil {
			return "", err
		}
	} else {
		_, err := p.store.Password(ctx, user)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", err // store trouble is not a lost password
		}
		if err != nil {
			if !bound && !p.cfg.AllowRebind {
				// The store was lost, so nothing shows whose account this is.
				return "", fmt.Errorf("%w: %s", ErrUnbound, user)
			}
			// Account exists but its password was lost: reset it. UniFi first, so a
			// failure leaves the entry missing and the next sign-in repairs again.
			client, err := p.clientFor(ctx, acct.Super(), ownerAction{Action: "reset_password", Username: user, Email: email})
			if err != nil {
				return "", err
			}
			pw := newPassword()
			if err := client.SetPassword(ctx, acct.ID, pw); err != nil {
				return "", err
			}
			if err := p.store.SetPassword(ctx, user, pw); err != nil {
				return "", err
			}
			slog.Info("reset password for managed account", "user", user)
		}
		if !bound {
			if err := p.binds.Bind(ctx, user, sub); err != nil {
				return "", err
			}
		}
		if err := p.syncRole(ctx, *acct, role, email); err != nil {
			return "", err
		}
	}
	if err := p.syncGroups(ctx, *acct, rule); err != nil {
		return "", err
	}
	p.ensured[user] = time.Now()
	return user, nil
}

func (p *Provisioner) syncRole(ctx context.Context, acct unifi.Account, want unifi.Role, email string) error {
	if acct.RoleID() == want.ID {
		return nil
	}
	action := "promote"
	if acct.Super() {
		action = "demote"
	}
	client, err := p.clientFor(ctx, acct.Super() || want.Super(), ownerAction{Action: action, Username: acct.Username, Email: email, Role: want.Name})
	if errors.Is(err, ErrNeedsOwner) && p.notifying() {
		return nil // a person has been asked, keep the current role meanwhile
	}
	if err != nil {
		return err
	}
	if err := client.SetRole(ctx, acct.ID, want.ID); err != nil {
		return err
	}
	slog.Info("changed UniFi role", "user", acct.Username, "role", want.Name)
	return nil
}

// syncGroups adds the account to the rule's UniFi groups and removes it from the
// other groups named anywhere in the role map. Groups not in the map are left alone.
func (p *Provisioner) syncGroups(ctx context.Context, acct unifi.Account, rule *Rule) error {
	managed := map[string]bool{}
	for _, r := range p.cfg.Rules {
		for _, g := range r.UniFiGroups {
			managed[g] = true
		}
	}
	if len(managed) == 0 {
		return nil
	}
	// Reads run as the provisioner. Writes to a Super Admin may need the owner.
	var client *unifi.Admins
	writer := func() (*unifi.Admins, error) {
		if client != nil {
			return client, nil
		}
		c, err := p.clientFor(ctx, acct.Super(), ownerAction{Action: "update_groups", Username: acct.Username})
		client = c
		return c, err
	}
	existing, err := p.admins.Groups(ctx)
	if err != nil {
		return err
	}
	ids := map[string]string{}
	for _, g := range existing {
		ids[g.Name] = g.ID
	}
	for name := range managed {
		want := rule != nil && slices.Contains(rule.UniFiGroups, name)
		id, ok := ids[name]
		if !ok {
			if !want {
				continue
			}
			if id, err = p.admins.CreateGroup(ctx, name); err != nil {
				return err
			}
			slog.Info("created UniFi group", "group", name)
		}
		members, err := p.admins.GroupMembers(ctx, id)
		if err != nil {
			return err
		}
		if want == members[acct.ID] {
			continue
		}
		c, err := writer()
		if errors.Is(err, ErrNeedsOwner) && p.notifying() {
			return nil
		}
		if err != nil {
			return err
		}
		if want {
			err = c.AddToGroup(ctx, id, acct.ID)
		} else {
			err = c.RemoveFromGroup(ctx, id, acct.ID)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// desired returns, per managed username, the rule that applies now.
func (p *Provisioner) desired(ctx context.Context) (map[string]*Rule, error) {
	out := map[string]*Rule{}
	total := 0
	for i := range p.cfg.Rules {
		rule := &p.cfg.Rules[i]
		members, err := p.dir.Members(ctx, rule.Group)
		if err != nil {
			return nil, err
		}
		total += len(members)
		for email := range members {
			for _, user := range []string{UsernameFor(p.cfg.Prefix, email), legacyUsernameFor(p.cfg.Prefix, email)} {
				if _, taken := out[user]; !taken { // earlier rules win
					out[user] = rule
				}
			}
		}
	}
	if total == 0 {
		// Every group empty is far more likely a wrong token than everyone leaving.
		return nil, errors.New("every mapped group is empty, skipping changes")
	}
	return out, nil
}

// reconcile removes managed accounts of people who left and fixes roles and groups.
func (p *Provisioner) reconcile(ctx context.Context) error {
	started := time.Now()
	want, err := p.desired(ctx)
	if err != nil {
		return err
	}
	roles, err := p.admins.Roles(ctx)
	if err != nil {
		return err
	}
	admins, err := p.admins.List(ctx)
	if err != nil {
		return err
	}
	var failed, removals, held int
	for _, a := range admins {
		if !strings.HasPrefix(a.Username, p.cfg.Prefix) || a.Username == p.cfg.AdminUser || a.Username == p.cfg.OwnerUser {
			continue
		}
		if want[a.Username] == nil {
			if p.cfg.MaxRemovals > 0 && removals >= p.cfg.MaxRemovals {
				held++
				continue
			}
			removals++
		}
		ok, err := p.reconcileOne(ctx, a, want[a.Username], roles, started)
		if err != nil {
			return err
		}
		if !ok {
			failed++
		}
	}
	if held > 0 {
		slog.Warn("removal limit reached, the rest wait for the next run", "limit", p.cfg.MaxRemovals, "waiting", held)
	}
	if failed > 0 {
		return fmt.Errorf("%d account changes failed", failed)
	}
	return nil
}

// reconcileOne brings one managed account in step and reports whether that worked. It holds
// the lock for this account only, so sign-ins are not kept waiting behind a whole run.
func (p *Provisioner) reconcileOne(ctx context.Context, a unifi.Account, rule *Rule, roles []unifi.Role, started time.Time) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ensured[a.Username].After(started) {
		return true, nil // signed in after the directory was read: the next run decides
	}
	if rule == nil {
		if err := p.removeAccount(ctx, a); err != nil {
			slog.Error("removing UniFi account failed", "user", a.Username, "err", err)
			return false, nil
		}
		delete(p.ensured, a.Username)
		return true, nil
	}
	role, found := unifi.FindRole(roles, rule.Role)
	if !found {
		return false, fmt.Errorf("UniFi role %q not found", rule.Role)
	}
	if err := p.syncRole(ctx, a, role, ""); err != nil {
		slog.Error("changing UniFi role failed", "user", a.Username, "err", err)
		return false, nil
	}
	if !(a.Super() != role.Super() && p.notifying()) { // owner change pending: keep what UniFi has
		a.Roles = []unifi.Role{role}
	}
	if err := p.syncGroups(ctx, a, rule); err != nil {
		slog.Error("syncing UniFi groups failed", "user", a.Username, "err", err)
		return false, nil
	}
	return true, nil
}

func (p *Provisioner) removeAccount(ctx context.Context, a unifi.Account) error {
	client, err := p.clientFor(ctx, a.Super(), ownerAction{Action: "remove", Username: a.Username})
	if errors.Is(err, ErrNeedsOwner) && p.notifying() {
		return nil
	}
	if err != nil {
		return err
	}
	if err := client.Remove(ctx, a.ID); err != nil {
		return err
	}
	if err := errors.Join(p.store.RemovePassword(ctx, a.Username), p.binds.Remove(ctx, a.Username)); err != nil {
		slog.Warn("removing stored entry failed", "user", a.Username, "err", err)
	}
	slog.Info("removed UniFi account", "user", a.Username)
	return nil
}

// Run reconciles at once and then every interval until ctx ends.
func (p *Provisioner) Run(ctx context.Context) {
	t := time.NewTicker(p.cfg.Interval)
	defer t.Stop()
	for {
		if err := p.reconcile(ctx); err != nil {
			slog.Error("reconcile failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
