// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package testutil

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// FakeVault serves Kubernetes auth login for role "phantasma" with JWT "sa-jwt",
// and KV v2 under secret/phantasma.
type FakeVault struct {
	Srv      *httptest.Server
	Logins   atomic.Int32
	Revoked  atomic.Bool // when set, the current token gets 403 once
	Lease    int
	Entries  map[string]map[string]any
	BadLogin bool
}

// NewFakeVault starts a FakeVault holding "alice" with password "pw-alice", and
// "empty" without a password field.
func NewFakeVault(t *testing.T) *FakeVault {
	t.Helper()
	f := &FakeVault{Lease: 3600, Entries: map[string]map[string]any{
		"alice": {"password": "pw-alice"},
		"empty": {"other": "x"},
	}}
	const data, meta = "/v1/secret/data/phantasma/", "/v1/secret/metadata/phantasma/"
	f.Srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/kubernetes/login":
			var in struct{ Role, JWT string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			if f.BadLogin || in.Role != "phantasma" || in.JWT != "sa-jwt" {
				http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
				return
			}
			n := f.Logins.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{
				"client_token": "tok-" + string(rune('0'+n)), "lease_duration": f.Lease}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, data):
			if r.Header.Get("X-Vault-Token") == "" || f.Revoked.CompareAndSwap(true, false) {
				http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
				return
			}
			e, ok := f.Entries[strings.TrimPrefix(r.URL.Path, data)]
			if !ok {
				http.Error(w, `{"errors":[]}`, http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": e}})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, data):
			var in struct {
				Data map[string]any `json:"data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			f.Entries[strings.TrimPrefix(r.URL.Path, data)] = in.Data
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"version": 1}})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, meta):
			delete(f.Entries, strings.TrimPrefix(r.URL.Path, meta))
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.Srv.Close)
	return f
}
