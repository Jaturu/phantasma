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
	"net/url"
	"sync"
	"time"
)

// ErrNeedsOwner marks an action only the UniFi owner may do while SUPER_ADMIN_MODE is not owner.
var ErrNeedsOwner = errors.New("this change needs the UniFi owner account")

// ownerAction describes a Super Admin change for a person to carry out.
type ownerAction struct {
	Action   string `json:"action"` // create, promote, demote, remove, reset_password, update_groups
	Username string `json:"username"`
	Email    string `json:"email,omitempty"`
	Role     string `json:"role,omitempty"`
}

func (a ownerAction) String() string {
	who := a.Username
	if a.Email != "" {
		who += " (" + a.Email + ")"
	}
	switch a.Action {
	case "promote":
		return fmt.Sprintf("Change the role of UniFi account %s to %s.", who, a.Role)
	case "demote":
		return fmt.Sprintf("Change the role of UniFi Super Admin %s to %s.", who, a.Role)
	case "remove":
		return fmt.Sprintf("Deactivate and delete UniFi Super Admin %s.", who)
	case "reset_password":
		return fmt.Sprintf("UniFi Super Admin %s has no stored password. Delete the account so it can be recreated at the next sign-in.", who)
	case "update_groups":
		return fmt.Sprintf("Update the UniFi groups of Super Admin %s to match the role map.", who)
	default:
		return fmt.Sprintf("Create UniFi account %s with role %s.", who, a.Role)
	}
}

// Notifier sends owner actions to a webhook, at most once a day per action.
type Notifier struct {
	url    string // NOTIFY_WEBHOOK_URL, optional: without it actions are only logged
	client *http.Client
	every  time.Duration
	now    func() time.Time

	mu   sync.Mutex
	sent map[string]time.Time
}

// NewNotifier returns a Notifier for url, which may be empty.
func NewNotifier(webhook string, client *http.Client) *Notifier {
	return &Notifier{url: webhook, client: client, every: 24 * time.Hour, now: time.Now, sent: map[string]time.Time{}}
}

func (n *Notifier) notify(ctx context.Context, a ownerAction) {
	key := a.Action + "|" + a.Username + "|" + a.Role
	n.mu.Lock()
	if last, ok := n.sent[key]; ok && n.now().Sub(last) < n.every {
		n.mu.Unlock()
		return
	}
	n.sent[key] = n.now()
	n.mu.Unlock()

	msg := "phantasma needs an administrator: " + a.String()
	slog.Warn("owner action needed", "action", a.Action, "user", a.Username, "email", a.Email, "role", a.Role)
	if n.url == "" {
		return
	}
	// text suits Slack and Mattermost, content suits Discord, the rest is for scripts.
	body, _ := json.Marshal(map[string]any{"text": msg, "content": msg, "event": "phantasma.owner_action_needed",
		"action": a.Action, "username": a.Username, "email": a.Email, "role": a.Role})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.url, bytes.NewReader(body))
	if err != nil {
		slog.Error("notification failed", "err", "NOTIFY_WEBHOOK_URL cannot be used")
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the webhook URL is a secret, keep it out of the log
		}
		slog.Error("notification failed", "err", err)
		n.forget(key)
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		slog.Error("notification refused", "status", resp.StatusCode)
		n.forget(key)
	}
}

func (n *Notifier) forget(key string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.sent, key)
}
