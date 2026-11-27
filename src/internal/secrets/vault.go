// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package secrets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// VaultConfig says where passwords live in Vault and how to log in.
type VaultConfig struct {
	Addr      string // VAULT_ADDR
	Role      string // VAULT_ROLE: Kubernetes auth role
	AuthMount string // VAULT_AUTH_MOUNT, default kubernetes
	KVMount   string // VAULT_KV_MOUNT, default secret (KV v2)
	Prefix    string // VAULT_PATH_PREFIX, default phantasma
	JWTFile   string // VAULT_JWT_FILE: projected service account token
}

// Vault reads KV v2 entries <KVMount>/<Prefix>/<user>, field "password".
type Vault struct {
	cfg    VaultConfig
	client *http.Client
	now    func() time.Time

	mu     sync.Mutex
	token  string
	expiry time.Time
}

// NewVault returns a Vault store that logs in with Kubernetes auth.
// Redirects are not followed, since Go would resend the token and body to the new address.
func NewVault(cfg VaultConfig, client *http.Client) *Vault {
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Vault{cfg: cfg, client: &c, now: time.Now}
}

// Password reads the password for user.
func (v *Vault) Password(ctx context.Context, user string) (string, error) {
	tok, err := v.currentToken(ctx)
	if err != nil {
		return "", err
	}
	pw, status, err := v.read(ctx, tok, user)
	if status == http.StatusForbidden {
		// Token revoked or expired early: log in once more and retry.
		v.forget(tok)
		if tok, err = v.currentToken(ctx); err != nil {
			return "", err
		}
		pw, _, err = v.read(ctx, tok, user)
	}
	return pw, err
}

func (v *Vault) currentToken(ctx context.Context) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.token != "" && v.now().Before(v.expiry) {
		return v.token, nil
	}
	jwt, err := os.ReadFile(v.cfg.JWTFile)
	if err != nil {
		return "", fmt.Errorf("reading VAULT_JWT_FILE: %w", err)
	}
	body, _ := json.Marshal(map[string]string{"role": v.cfg.Role, "jwt": strings.TrimSpace(string(jwt))})
	var out struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
		} `json:"auth"`
	}
	path := "/v1/auth/" + url.PathEscape(v.cfg.AuthMount) + "/login"
	if status, err := v.do(ctx, http.MethodPost, path, "", body, &out); err != nil {
		return "", fmt.Errorf("vault login (status %d): %w", status, err)
	}
	if out.Auth.ClientToken == "" {
		return "", errors.New("vault login returned no token")
	}
	// Log in again 30 seconds before the token would expire.
	ttl := time.Duration(out.Auth.LeaseDuration)*time.Second - 30*time.Second
	v.token, v.expiry = out.Auth.ClientToken, v.now().Add(max(ttl, 0))
	return v.token, nil
}

func (v *Vault) forget(tok string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.token == tok {
		v.token = ""
	}
}

func (v *Vault) read(ctx context.Context, tok, user string) (string, int, error) {
	var out struct {
		Data struct {
			Data map[string]any `json:"data"`
		} `json:"data"`
	}
	path := "/v1/" + url.PathEscape(v.cfg.KVMount) + "/data/" + v.cfg.Prefix + "/" + url.PathEscape(user)
	status, err := v.do(ctx, http.MethodGet, path, tok, nil, &out)
	if status == http.StatusNotFound {
		return "", status, fmt.Errorf("vault entry for %s: %w", user, fs.ErrNotExist)
	}
	if err != nil {
		return "", status, fmt.Errorf("vault read for %s (status %d): %w", user, status, err)
	}
	pw, _ := out.Data.Data["password"].(string)
	if pw == "" {
		return "", status, fmt.Errorf("vault entry for %s has no password field", user)
	}
	return pw, status, nil
}

// SetPassword writes a new version of the entry for user.
func (v *Vault) SetPassword(ctx context.Context, user, password string) error {
	body, _ := json.Marshal(map[string]any{"data": map[string]string{"password": password}})
	return v.write(ctx, http.MethodPost, "/data/", user, body)
}

// RemovePassword deletes the entry for user with all its versions.
func (v *Vault) RemovePassword(ctx context.Context, user string) error {
	return v.write(ctx, http.MethodDelete, "/metadata/", user, nil)
}

func (v *Vault) write(ctx context.Context, method, kind, user string, body []byte) error {
	tok, err := v.currentToken(ctx)
	if err != nil {
		return err
	}
	path := "/v1/" + url.PathEscape(v.cfg.KVMount) + kind + v.cfg.Prefix + "/" + url.PathEscape(user)
	var ignored json.RawMessage
	status, err := v.do(ctx, method, path, tok, body, &ignored)
	if status == http.StatusNoContent {
		return nil
	}
	if err != nil {
		return fmt.Errorf("vault %s for %s (status %d): %w", strings.ToLower(method), user, status, err)
	}
	return nil
}

// do sends one Vault API request. Error bodies are never included, so secrets cannot leak into logs.
func (v *Vault) do(ctx context.Context, method, path, tok string, body []byte, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, method, v.cfg.Addr+path, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("X-Vault-Token", tok)
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, errors.New("unexpected response")
	}
	return resp.StatusCode, json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}
