// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

// Package directory lists the members of identity-provider groups, so accounts of
// people who leave can be removed.
package directory

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

// Directory lists the lower-case emails of a group's active members.
// A group that does not exist must be an error, never an empty result.
type Directory interface {
	Members(ctx context.Context, group string) (map[string]bool, error)
}

// Config selects and configures a Directory.
type Config struct {
	Kind             string // DIRECTORY: authentik, keycloak, http, file or none
	URL              string // DIRECTORY_URL
	TokenFile        string // DIRECTORY_TOKEN_FILE: bearer token, authentik and http
	Realm            string // DIRECTORY_REALM: keycloak
	ClientID         string // DIRECTORY_CLIENT_ID: keycloak service account
	ClientSecretFile string // DIRECTORY_CLIENT_SECRET_FILE: keycloak
	File             string // DIRECTORY_FILE: file
}

// New returns the Directory cfg selects, or nil for none. Redirects are not followed,
// so a token or client secret only ever goes to the configured address.
func New(cfg Config, base *http.Client) Directory {
	var client *http.Client
	if base != nil {
		c := *base
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client = &c
	}
	switch cfg.Kind {
	case "authentik":
		return authentik{api: cfg.URL, tokenFile: cfg.TokenFile, client: client}
	case "keycloak":
		return keycloak{base: cfg.URL, realm: cfg.Realm, clientID: cfg.ClientID, secretFile: cfg.ClientSecretFile, client: client}
	case "http":
		return httpDir{url: cfg.URL, tokenFile: cfg.TokenFile, client: client}
	case "file":
		return fileDir{path: cfg.File}
	}
	return nil
}

// maxReply caps a directory reply, and maxPages a paged listing.
const (
	maxReply = 16 << 20
	maxPages = 1000
)

func readToken(file string) (string, error) {
	if file == "" {
		return "", nil
	}
	b, err := os.ReadFile(file)
	return strings.TrimSpace(string(b)), err
}

// getJSON sends a GET with an optional bearer token and decodes a JSON reply.
func getJSON(ctx context.Context, client *http.Client, rawURL, token string, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, fmt.Errorf("GET %s: status %d", strings.SplitN(rawURL, "?", 2)[0], resp.StatusCode)
	}
	return resp.StatusCode, json.NewDecoder(io.LimitReader(resp.Body, maxReply)).Decode(out)
}

// NormalizeEmail trims and lowercases an address. Only ASCII is accepted, because Unicode
// case mapping turns some distinct addresses into the same one.
func NormalizeEmail(email string) (string, bool) {
	email = strings.TrimSpace(email)
	for i := 0; i < len(email); i++ {
		if email[i] <= ' ' || email[i] >= 0x7f {
			return "", false
		}
	}
	return strings.ToLower(email), true
}

func addEmail(out map[string]bool, email string) {
	if e, ok := NormalizeEmail(email); ok && e != "" {
		out[e] = true
	}
}
