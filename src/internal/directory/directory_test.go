// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package directory

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jaturu/phantasma/src/internal/testutil"
)

var write = testutil.WriteFile

func TestAuthentikGroup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ak-token" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path == "/api/v3/core/groups/" {
			var res []map[string]string
			if r.URL.Query().Get("name") == "unifi-admins" {
				res = append(res, map[string]string{"name": "unifi-admins"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": res})
			return
		}
		next, email := 2, "Alice@Example.com"
		if r.URL.Query().Get("page") == "2" {
			next, email = 0, "bob@example.com"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"pagination": map[string]int{"next": next},
			"results": []map[string]string{{"email": email}, {"email": ""}}})
	}))
	defer srv.Close()
	g := authentik{api: srv.URL, tokenFile: write(t, t.TempDir(), "t", []byte("ak-token\n")), client: srv.Client()}
	got, err := g.Members(context.Background(), "unifi-admins")
	if err != nil || len(got) != 2 || !got["alice@example.com"] || !got["bob@example.com"] {
		t.Fatalf("got %v, %v", got, err)
	}
	if _, err := g.Members(context.Background(), "unifi-admns"); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("a misspelled group must be an error, got %v", err)
	}
	g.tokenFile = write(t, t.TempDir(), "t", []byte("wrong"))
	if _, err := g.Members(context.Background(), "unifi-admins"); err == nil {
		t.Fatal("expected an error with a bad token")
	}
}

func TestKeycloakDirectory(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/realms/main/protocol/openid-connect/token":
			_ = r.ParseForm()
			if r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("client_id") != "phantasma" || r.Form.Get("client_secret") != "kc-secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "kc-token"})
		case r.Header.Get("Authorization") != "Bearer kc-token":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/admin/realms/main/groups":
			var out []map[string]string
			if r.URL.Query().Get("search") == "unifi-admins" {
				out = append(out, map[string]string{"id": "g1", "name": "unifi-admins"})
			}
			_ = json.NewEncoder(w).Encode(out)
		case r.URL.Path == "/admin/realms/main/groups/g1/members":
			var users []map[string]any
			if r.URL.Query().Get("first") == "0" {
				for i := 0; i < 100; i++ { // a full page, so a second page is requested
					users = append(users, map[string]any{"email": "", "enabled": true})
				}
				users[0] = map[string]any{"email": "Alice@Example.com", "enabled": true}
				users[1] = map[string]any{"email": "off@example.com", "enabled": false}
			} else {
				users = []map[string]any{{"email": "bob@example.com", "enabled": true}}
			}
			_ = json.NewEncoder(w).Encode(users)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	k := keycloak{base: srv.URL, realm: "main", clientID: "phantasma",
		secretFile: write(t, t.TempDir(), "s", []byte("kc-secret\n")), client: srv.Client()}
	got, err := k.Members(context.Background(), "unifi-admins")
	if err != nil || len(got) != 2 || !got["alice@example.com"] || !got["bob@example.com"] {
		t.Fatalf("got %v, %v", got, err)
	}
	if _, err := k.Members(context.Background(), "unifi-admns"); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("a misspelled group must be an error, got %v", err)
	}
	k.secretFile = write(t, t.TempDir(), "s", []byte("wrong"))
	if _, err := k.Members(context.Background(), "unifi-admins"); err == nil {
		t.Fatal("expected a token error")
	}
}

func TestHTTPDirectory(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer dir-token" || r.URL.Query().Get("source") != "idp" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Query().Get("group") {
		case "unifi-admins":
			_ = json.NewEncoder(w).Encode(map[string]any{"members": []string{"Alice@Example.com", " "}})
		case "empty":
			_ = json.NewEncoder(w).Encode(map[string]any{"members": []string{}})
		case "broken":
			_ = json.NewEncoder(w).Encode(map[string]any{"users": []string{}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	h := httpDir{url: srv.URL + "/members?source=idp", tokenFile: write(t, t.TempDir(), "t", []byte("dir-token")), client: srv.Client()}
	ctx := context.Background()
	if got, err := h.Members(ctx, "unifi-admins"); err != nil || len(got) != 1 || !got["alice@example.com"] {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := h.Members(ctx, "empty"); err != nil || len(got) != 0 {
		t.Fatalf("an existing empty group is not an error: %v, %v", got, err)
	}
	for _, g := range []string{"missing", "broken"} {
		if _, err := h.Members(ctx, g); err == nil {
			t.Fatalf("%s: expected an error", g)
		}
	}
	h.tokenFile = ""
	if _, err := h.Members(ctx, "unifi-admins"); err == nil {
		t.Fatal("expected a refusal without the token")
	}
}

func TestFileDirectory(t *testing.T) {
	f := fileDir{path: write(t, t.TempDir(), "groups.json", []byte(`{"groups":{"unifi-admins":["Alice@Example.com"],"empty":[]}}`))}
	ctx := context.Background()
	if got, err := f.Members(ctx, "unifi-admins"); err != nil || !got["alice@example.com"] {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := f.Members(ctx, "empty"); err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v", got, err)
	}
	if _, err := f.Members(ctx, "missing"); err == nil {
		t.Fatal("a missing group must be an error")
	}
	if _, err := (fileDir{path: write(t, t.TempDir(), "bad.json", []byte("{"))}).Members(ctx, "x"); err == nil {
		t.Fatal("bad JSON must be an error")
	}
	if _, err := (fileDir{path: "/nope"}).Members(ctx, "x"); err == nil {
		t.Fatal("a missing file must be an error")
	}
}

func TestNewDirectory(t *testing.T) {
	for _, kind := range []string{"authentik", "keycloak", "http", "file"} {
		d := New(Config{Kind: kind}, http.DefaultClient)
		ok := false
		switch d.(type) {
		case authentik:
			ok = kind == "authentik"
		case keycloak:
			ok = kind == "keycloak"
		case httpDir:
			ok = kind == "http"
		case fileDir:
			ok = kind == "file"
		}
		if !ok {
			t.Fatalf("%s: got %T", kind, d)
		}
	}
	if New(Config{Kind: "none"}, nil) != nil {
		t.Fatal("none must disable the directory")
	}
}

// A directory whose paging never ends must be an error, so nobody is removed on a partial list.
func TestAuthentikPagingIsBounded(t *testing.T) {
	next := func(page int) int { return page } // repeats its own page number
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v3/core/groups/" {
			_ = json.NewEncoder(w).Encode(map[string]any{"results": []map[string]string{{"name": "g"}}})
			return
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		_ = json.NewEncoder(w).Encode(map[string]any{"pagination": map[string]int{"next": next(page)},
			"results": []map[string]string{{"email": "a@example.com"}}})
	}))
	defer srv.Close()
	g := authentik{api: srv.URL, client: srv.Client()}
	if _, err := g.Members(context.Background(), "g"); err == nil || !strings.Contains(err.Error(), "does not advance") {
		t.Fatalf("repeated page: %v", err)
	}
	next = func(page int) int { return page + 1 } // never reaches the end
	if _, err := g.Members(context.Background(), "g"); err == nil || !strings.Contains(err.Error(), "pages") {
		t.Fatalf("endless pages: %v", err)
	}
}

// A redirect is not followed, so the Keycloak client secret is not resent elsewhere.
func TestDirectoryDoesNotFollowRedirects(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked.Store(true) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	secret := write(t, t.TempDir(), "s", []byte("kc-secret"))
	for _, cfg := range []Config{
		{Kind: "keycloak", URL: srv.URL, Realm: "main", ClientID: "phantasma", ClientSecretFile: secret},
		{Kind: "authentik", URL: srv.URL, TokenFile: secret},
		{Kind: "http", URL: srv.URL, TokenFile: secret},
	} {
		if _, err := New(cfg, srv.Client()).Members(context.Background(), "unifi-admins"); err == nil {
			t.Fatalf("%s: a redirected request should fail", cfg.Kind)
		}
	}
	if leaked.Load() {
		t.Fatal("a request followed a redirect to another host")
	}
}

func TestNormalizeEmail(t *testing.T) {
	if e, ok := NormalizeEmail(" Alice@Example.test "); !ok || e != "alice@example.test" {
		t.Fatalf("got %q, %v", e, ok)
	}
	// U+0130 and the Kelvin sign lowercase to ASCII letters, and a space or control splits nothing safely.
	for _, bad := range []string{"al\u0130ce@example.test", "\u212aate@example.test", "a b@example.test", "a\x00@example.test"} {
		if e, ok := NormalizeEmail(bad); ok {
			t.Fatalf("accepted %q as %q", bad, e)
		}
	}
	out := map[string]bool{}
	addEmail(out, "al\u0130ce@example.test")
	addEmail(out, "")
	if len(out) != 0 {
		t.Fatalf("directory kept %v", out)
	}
}
