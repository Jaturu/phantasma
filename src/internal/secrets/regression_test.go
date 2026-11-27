// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package secrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jaturu/phantasma/src/internal/testutil"
)

// A redirect from Vault must not carry the token or a password to another host.
func TestVaultRedirectKeepsTokenHome(t *testing.T) {
	var leaked bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = r.Header.Get("X-Vault-Token") != "" || r.ContentLength > 0
		_, _ = w.Write([]byte(`{}`))
	}))
	defer other.Close()
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/kubernetes/login" {
			_, _ = w.Write([]byte(`{"auth":{"client_token":"tok","lease_duration":600}}`))
			return
		}
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer vault.Close()
	jwt := testutil.WriteFile(t, t.TempDir(), "jwt", []byte("sa-jwt"))
	v := NewVault(VaultConfig{Addr: vault.URL, Role: "phantasma", AuthMount: "kubernetes", KVMount: "secret",
		Prefix: "phantasma", JWTFile: jwt}, &http.Client{})
	_ = v.SetPassword(context.Background(), "alice", "new-password")
	if leaked {
		t.Fatal("the Vault token or password followed a redirect to another host")
	}
}
