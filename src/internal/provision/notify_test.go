// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package provision

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jaturu/phantasma/src/internal/testutil"
)

// webhookRecorder collects notification bodies.
type webhookRecorder struct {
	mu   sync.Mutex
	got  []map[string]any
	srv  *httptest.Server
	fail bool
}

func newWebhook(t *testing.T) *webhookRecorder {
	t.Helper()
	w := &webhookRecorder{}
	w.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.fail {
			rw.WriteHeader(http.StatusInternalServerError)
			return
		}
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		w.got = append(w.got, m)
	}))
	t.Cleanup(w.srv.Close)
	return w
}

func (w *webhookRecorder) actions() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for _, m := range w.got {
		out = append(out, fmt.Sprint(m["action"]))
	}
	return out
}

func TestNotifyMode(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	hook := newWebhook(t)
	ctx := context.Background()
	rules := []Rule{{Group: "unifi-superadmins", Role: "Super Admin", FallbackRole: "Network Admin"}, {Group: "unifi-admins", Role: "Network Admin"}}
	p, store := newTestProvisioner(t, f, fakeDir{Groups: map[string][]string{"unifi-superadmins": {"boss@example.com"}, "unifi-admins": {"other@example.com"}}}, false)
	p.cfg.Rules, p.cfg.SuperMode = rules, "notify"
	p.notify = NewNotifier(hook.srv.URL, hook.srv.Client())

	// Created with the fallback role, and a person is asked to promote it.
	boss, err := p.Ensure(ctx, "boss@example.com", "Boss", "sub-1", &rules[0])
	if err != nil || f.ByName(boss).Role != "net" {
		t.Fatalf("expected a Network Admin account pending promotion: %v", err)
	}
	if _, err := p.Ensure(ctx, "boss@example.com", "Boss", "sub-1", &rules[0]); err != nil {
		t.Fatal(err)
	}
	if got := hook.actions(); len(got) != 1 || got[0] != "promote" {
		t.Fatalf("expected one promote notification, got %v", got)
	}
	if text, _ := hook.got[0]["text"].(string); !strings.Contains(text, boss) || hook.got[0]["content"] != text {
		t.Fatalf("notification text should name the account: %v", hook.got[0])
	}

	// After a person promotes it, nothing more is asked.
	f.ByName(boss).Role = "super"
	if _, err := p.Ensure(ctx, "boss@example.com", "Boss", "sub-1", &rules[0]); err != nil || len(hook.actions()) != 1 {
		t.Fatalf("no notification expected once promoted: %v, %v", err, hook.actions())
	}

	// Moved to a lower group: demotion is requested, sign-in keeps working meanwhile.
	if _, err := p.Ensure(ctx, "boss@example.com", "Boss", "sub-1", &rules[1]); err != nil {
		t.Fatalf("sign-in should continue while demotion is pending: %v", err)
	}

	// Left every group: removal is requested and does not count as a failed reconcile.
	p.dir = fakeDir{Groups: map[string][]string{"unifi-superadmins": {}, "unifi-admins": {"other@example.com"}}}
	if err := p.reconcile(ctx); err != nil {
		t.Fatalf("pending owner actions should not fail the reconcile: %v", err)
	}
	if got := hook.actions(); strings.Join(got, ",") != "promote,demote,remove" || f.ByName(boss) == nil {
		t.Fatalf("got %v", got)
	}

	// A lost Super Admin password cannot be reset without the owner: sign-in is refused.
	delete(store.M, boss)
	if _, err := p.Ensure(ctx, "boss@example.com", "Boss", "sub-1", &rules[0]); !errors.Is(err, ErrNeedsOwner) {
		t.Fatalf("expected ErrNeedsOwner, got %v", err)
	}
}

func TestNotifierDedupAndRetry(t *testing.T) {
	hook := newWebhook(t)
	n := NewNotifier(hook.srv.URL, hook.srv.Client())
	now := time.Now()
	n.now = func() time.Time { return now }
	a := ownerAction{Action: "remove", Username: "sso-x"}
	n.notify(context.Background(), a)
	n.notify(context.Background(), a)
	if len(hook.actions()) != 1 {
		t.Fatal("duplicate within a day")
	}
	now = now.Add(25 * time.Hour)
	n.notify(context.Background(), a)
	if len(hook.actions()) != 2 {
		t.Fatal("not resent after a day")
	}
	hook.fail = true
	b := ownerAction{Action: "create", Username: "sso-y", Role: "Super Admin"}
	n.notify(context.Background(), b)
	hook.fail = false
	n.notify(context.Background(), b) // a failed send is retried at once
	if len(hook.actions()) != 3 {
		t.Fatalf("failed notification not retried: %v", hook.actions())
	}
	NewNotifier("", nil).notify(context.Background(), a) // no webhook: logged only
	for _, act := range []string{"create", "promote", "demote", "remove", "reset_password", "update_groups"} {
		msg := ownerAction{Action: act, Username: "sso-z", Email: "z@example.com", Role: "Super Admin"}.String()
		if !strings.Contains(msg, "sso-z (z@example.com)") {
			t.Fatalf("%s: %q", act, msg)
		}
	}
}

// An account waiting for promotion is still a plain admin, so reconcile syncs its groups.
func TestPendingPromotionKeepsGroupsInStep(t *testing.T) {
	f := testutil.NewFakeUniFi(t)
	hook := newWebhook(t)
	ctx := context.Background()
	rules := []Rule{{Group: "unifi-superadmins", Role: "Super Admin", FallbackRole: "Network Admin", UniFiGroups: []string{"Bosses"}},
		{Group: "unifi-admins", Role: "Network Admin", UniFiGroups: []string{"Staff"}}}
	p, _ := newTestProvisioner(t, f, fakeDir{}, false)
	p.cfg.Rules, p.cfg.SuperMode = rules, "notify"
	p.notify = NewNotifier(hook.srv.URL, hook.srv.Client())
	boss, _ := p.Ensure(ctx, "boss@example.com", "Boss", "sub-1", &rules[1])
	p.dir = fakeDir{Groups: map[string][]string{"unifi-superadmins": {"boss@example.com"}, "unifi-admins": {}}}
	if err := p.reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if !f.InGroup("Bosses", boss) || f.InGroup("Staff", boss) || strings.Join(hook.actions(), ",") != "promote" {
		t.Fatalf("groups not synced or extra requests: %v", hook.actions())
	}
}

func TestNotifierKeepsWebhookURLOutOfLog(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	defer slog.SetDefault(old)
	for _, u := range []string{"https://127.0.0.1:1/services/SECRETTOKEN", "https://bad host/SECRETTOKEN"} {
		NewNotifier(u, &http.Client{Timeout: time.Second}).notify(context.Background(), ownerAction{Action: "promote", Username: "sso-x"})
	}
	if strings.Contains(buf.String(), "SECRETTOKEN") || strings.Count(buf.String(), "notification failed") != 2 {
		t.Fatalf("log: %s", buf.String())
	}
}
