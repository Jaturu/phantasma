// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

// Package unifi talks to a UniFi OS console: its login and its undocumented users API.
package unifi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// ValidUsername is what this service accepts as a UniFi username. Usernames become
// file names when passwords are stored as files.
var ValidUsername = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// NewClient skips verification: UniFi serves a self-signed cert on an in-cluster address.
func NewClient() *http.Client {
	return &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// NewPinnedClient accepts only the certificate whose SHA-256 fingerprint is pin.
func NewPinnedClient(pin []byte) *http.Client {
	c := NewClient()
	c.Transport = &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // replaced by the pin check below
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("UniFi sent no certificate")
			}
			if sum := sha256.Sum256(cs.PeerCertificates[0].Raw); !bytes.Equal(sum[:], pin) {
				return errors.New("UniFi certificate does not match UNIFI_CERT_SHA256")
			}
			return nil
		},
	}}
	return c
}

// errSession means the session expired and a fresh login may help.
var errSession = errors.New("unifi session rejected")

const superAdminKey = "super_administrator"

// maxReply caps a UniFi reply, so a bad peer cannot exhaust memory.
const maxReply = 16 << 20

// pageSize and maxPages bound list calls. pageSize is a variable for tests.
var pageSize = 1000

const maxPages = 100

// Role is a UniFi admin role.
type Role struct {
	ID        string `json:"unique_id"`
	Name      string `json:"name"`
	SystemKey string `json:"system_key"`
}

// Super reports whether the role is Super Admin.
func (r Role) Super() bool { return r.SystemKey == superAdminKey }

// Account is a UniFi admin account.
type Account struct {
	ID       string `json:"unique_id"`
	Username string `json:"username"`
	Status   string `json:"status"`
	Roles    []Role `json:"roles"`
}

// RoleID returns the ID of the account's role, or "" when it has none.
func (a Account) RoleID() string {
	if len(a.Roles) == 0 {
		return ""
	}
	return a.Roles[0].ID
}

// Super reports whether the account is a Super Admin.
func (a Account) Super() bool { return len(a.Roles) > 0 && a.Roles[0].Super() }

// Group is a UniFi user group.
type Group struct {
	ID   string `json:"unique_id"`
	Name string `json:"name"`
}

// Admins manages local admins through UniFi OS's users API, signed in as one admin.
// The API is undocumented. It was verified on UniFi OS Server 5.1.42.
type Admins struct {
	base, host string
	username   string
	password   func(ctx context.Context) (string, error)
	client     *http.Client

	mu          sync.Mutex
	token, csrf string
}

// NewAdmins returns a users-API client that signs in to base as username. Requests
// carry host as their Host header. password is called at each login.
func NewAdmins(base, host, username string, client *http.Client, password func(ctx context.Context) (string, error)) *Admins {
	return &Admins{base: base, host: host, username: username, client: client, password: password}
}

// Login signs in and keeps the session for later calls.
func (u *Admins) Login(ctx context.Context) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.login(ctx)
}

func (u *Admins) login(ctx context.Context) error {
	pw, err := u.password(ctx)
	if err != nil {
		return fmt.Errorf("password for %s: %w", u.username, err)
	}
	body, _ := json.Marshal(map[string]any{"username": u.username, "password": pw})
	resp, err := u.send(ctx, http.MethodPost, "/api/auth/login", "", "", body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s login refused with status %d", u.username, resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == "TOKEN" {
			u.token = c.Value
		}
	}
	// The login response carries the CSRF token for this session.
	u.csrf = resp.Header.Get("X-Updated-Csrf-Token")
	if u.csrf == "" {
		u.csrf = resp.Header.Get("X-Csrf-Token")
	}
	if u.token == "" || u.csrf == "" {
		return fmt.Errorf("%s login returned no session", u.username)
	}
	return nil
}

func (u *Admins) send(ctx context.Context, method, path, token, csrf string, body []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, u.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Host = u.host
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.AddCookie(&http.Cookie{Name: "TOKEN", Value: token})
		req.Header.Set("X-Csrf-Token", csrf)
	}
	return u.client.Do(req)
}

// call runs one users-API request, logging in first or again when needed.
func (u *Admins) call(ctx context.Context, method, path string, in, out any) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	var body []byte
	if in != nil {
		body, _ = json.Marshal(in)
	}
	for attempt := 0; attempt < 2; attempt++ {
		if u.token == "" {
			if err := u.login(ctx); err != nil {
				return err
			}
		}
		err := u.once(ctx, method, path, body, out)
		if !errors.Is(err, errSession) {
			return err
		}
		u.token = ""
	}
	return errSession
}

func (u *Admins) once(ctx context.Context, method, path string, body []byte, out any) error {
	resp, err := u.send(ctx, method, "/proxy/users/api"+path, u.token, u.csrf, body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return errSession
	}
	var env struct {
		CodeS string          `json:"codeS"`
		Data  json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxReply)).Decode(&env); err != nil {
		return fmt.Errorf("%s %s: status %d, unreadable body", method, path, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK || env.CodeS != "SUCCESS" {
		return fmt.Errorf("%s %s as %s: status %d, %s", method, path, u.username, resp.StatusCode, env.CodeS)
	}
	if out != nil {
		return json.Unmarshal(env.Data, out)
	}
	return nil
}

// Roles lists the console's admin roles.
func (u *Admins) Roles(ctx context.Context) ([]Role, error) {
	var out []Role
	return out, u.call(ctx, http.MethodGet, "/v2/custom_roles", nil, &out)
}

// List lists the console's admin accounts.
func (u *Admins) List(ctx context.Context) ([]Account, error) {
	return u.pages(ctx, "/v2/users/admin/uos")
}

// pages reads a paged list to its end. An incomplete list is an error, never a short result.
func (u *Admins) pages(ctx context.Context, path string) ([]Account, error) {
	var all []Account
	seen := map[string]bool{}
	for page := 1; page <= maxPages; page++ {
		var out []Account
		if err := u.call(ctx, http.MethodGet, fmt.Sprintf("%s?page_num=%d&page_size=%d", path, page, pageSize), nil, &out); err != nil {
			return nil, err
		}
		fresh := 0
		for _, a := range out {
			if !seen[a.ID] {
				seen[a.ID] = true
				all = append(all, a)
				fresh++
			}
		}
		if len(out) < pageSize || fresh == 0 { // last page, or paging is ignored
			return all, nil
		}
	}
	return nil, fmt.Errorf("GET %s: more than %d pages", path, maxPages)
}

// Create adds a local-only admin and returns its ID.
func (u *Admins) Create(ctx context.Context, username, displayName, password, roleID string) (string, error) {
	in := map[string]any{"username": username, "first_name": displayName, "last_name": "(SSO)",
		"password": password, "only_local_account": true, "role_id": roleID}
	var out Account
	if err := u.call(ctx, http.MethodPost, "/v2/user", in, &out); err != nil {
		return "", err
	}
	return out.ID, nil
}

// SetPassword replaces an admin's password.
func (u *Admins) SetPassword(ctx context.Context, id, password string) error {
	return u.call(ctx, http.MethodPut, "/v2/user/"+url.PathEscape(id), map[string]any{"password": password}, nil)
}

// SetRole changes an admin's role.
func (u *Admins) SetRole(ctx context.Context, id, roleID string) error {
	return u.call(ctx, http.MethodPut, "/v2/user/"+url.PathEscape(id)+"/role", map[string]any{"role_id": roleID}, nil)
}

// Remove deactivates and then deletes, since UniFi refuses to delete an active admin.
func (u *Admins) Remove(ctx context.Context, id string) error {
	if err := u.call(ctx, http.MethodPut, "/v2/user/"+url.PathEscape(id)+"/deactivate", nil, nil); err != nil {
		return err
	}
	return u.call(ctx, http.MethodDelete, "/v2/user/"+url.PathEscape(id), nil, nil)
}

// Groups lists the console's user groups.
func (u *Admins) Groups(ctx context.Context) ([]Group, error) {
	var out []Group
	return out, u.call(ctx, http.MethodGet, "/v2/user_groups", nil, &out)
}

// CreateGroup adds a top-level user group and returns its ID.
func (u *Admins) CreateGroup(ctx context.Context, name string) (string, error) {
	var out Group
	if err := u.call(ctx, http.MethodPost, "/v2/user_group", map[string]string{"name": name, "up_id": ""}, &out); err != nil {
		return "", err
	}
	return out.ID, nil
}

// GroupMembers returns the IDs of a group's members.
func (u *Admins) GroupMembers(ctx context.Context, groupID string) (map[string]bool, error) {
	out, err := u.pages(ctx, "/v2/user_group/"+url.PathEscape(groupID)+"/users")
	if err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for _, a := range out {
		ids[a.ID] = true
	}
	return ids, nil
}

// AddToGroup adds an admin to a group.
func (u *Admins) AddToGroup(ctx context.Context, groupID, userID string) error {
	return u.call(ctx, http.MethodPost, "/v2/user_group/"+url.PathEscape(groupID)+"/user_ids", []string{userID}, nil)
}

// RemoveFromGroup takes an admin out of a group.
func (u *Admins) RemoveFromGroup(ctx context.Context, groupID, userID string) error {
	return u.call(ctx, http.MethodPost, "/v2/user_group/"+url.PathEscape(groupID)+"/user_ids/delete", []string{userID}, nil)
}

// FindRole returns the role with the given name, ignoring case.
func FindRole(roles []Role, name string) (Role, bool) {
	for _, r := range roles {
		if strings.EqualFold(r.Name, name) {
			return r, true
		}
	}
	return Role{}, false
}
