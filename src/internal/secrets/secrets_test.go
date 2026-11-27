// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package secrets

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jaturu/phantasma/src/internal/testutil"
)

func vaultFor(t *testing.T, f *testutil.FakeVault) *Vault {
	t.Helper()
	jwt := testutil.WriteFile(t, t.TempDir(), "token", []byte("sa-jwt\n"))
	return NewVault(VaultConfig{Addr: f.Srv.URL, Role: "phantasma", AuthMount: "kubernetes",
		KVMount: "secret", Prefix: "phantasma", JWTFile: jwt}, f.Srv.Client())
}

func TestVaultPasswords(t *testing.T) {
	f := testutil.NewFakeVault(t)
	v := vaultFor(t, f)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if pw, err := v.Password(ctx, "alice"); err != nil || pw != "pw-alice" {
			t.Fatalf("read %d: %q, %v", i, pw, err)
		}
	}
	if n := f.Logins.Load(); n != 1 {
		t.Fatalf("token not reused: %d logins", n)
	}

	f.Revoked.Store(true) // token revoked server side: one 403, then a fresh login
	if pw, err := v.Password(ctx, "alice"); err != nil || pw != "pw-alice" {
		t.Fatalf("after revoke: %q, %v", pw, err)
	}
	if n := f.Logins.Load(); n != 2 {
		t.Fatalf("expected a second login, got %d", n)
	}

	v.now = func() time.Time { return time.Now().Add(2 * time.Hour) } // token expired locally
	if _, err := v.Password(ctx, "alice"); err != nil || f.Logins.Load() != 3 {
		t.Fatalf("expired token not renewed: %v, %d logins", err, f.Logins.Load())
	}
}

func TestVaultPasswordErrors(t *testing.T) {
	ctx := context.Background()
	f := testutil.NewFakeVault(t)
	v := vaultFor(t, f)
	for _, user := range []string{"missing", "empty"} {
		if _, err := v.Password(ctx, user); err == nil {
			t.Fatalf("%s: expected an error", user)
		}
	}

	f.BadLogin = true
	if _, err := vaultFor(t, f).Password(ctx, "alice"); err == nil || !strings.Contains(err.Error(), "login") {
		t.Fatalf("bad login: %v", err)
	}

	noJWT := vaultFor(t, f)
	noJWT.cfg.JWTFile = filepath.Join(t.TempDir(), "nope")
	if _, err := noJWT.Password(ctx, "alice"); err == nil {
		t.Fatal("expected an error without a service account token")
	}

	down := vaultFor(t, f)
	down.cfg.Addr = "https://127.0.0.1:1"
	if _, err := down.Password(ctx, "alice"); err == nil {
		t.Fatal("expected an error when Vault is down")
	}
}

func TestVaultErrorsHideBodies(t *testing.T) {
	f := testutil.NewFakeVault(t)
	f.BadLogin = true
	_, err := vaultFor(t, f).Password(context.Background(), "alice")
	if err == nil || strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("error should not echo the Vault response body: %v", err)
	}
}

func TestShortLeaseStillWorks(t *testing.T) {
	f := testutil.NewFakeVault(t)
	f.Lease = 10 // shorter than the 30 second margin
	v := vaultFor(t, f)
	for i := 0; i < 2; i++ {
		if _, err := v.Password(context.Background(), "alice"); err != nil {
			t.Fatal(err)
		}
	}
	if f.Logins.Load() != 2 {
		t.Fatalf("a token inside the margin should not be reused, got %d logins", f.Logins.Load())
	}
}

func TestVaultWrites(t *testing.T) {
	v := vaultFor(t, testutil.NewFakeVault(t))
	ctx := context.Background()
	if err := v.SetPassword(ctx, "carol", "pw-carol"); err != nil {
		t.Fatal(err)
	}
	if pw, err := v.Password(ctx, "carol"); err != nil || pw != "pw-carol" {
		t.Fatalf("read back: %q, %v", pw, err)
	}
	if err := v.RemovePassword(ctx, "carol"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Password(ctx, "carol"); err == nil {
		t.Fatal("removed entry still readable")
	}
}

func TestFilePasswordsWritable(t *testing.T) {
	dir := t.TempDir()
	f := Files{Dir: dir}
	ctx := context.Background()
	if err := f.Writable(); err != nil {
		t.Fatal(err)
	}
	if err := f.SetPassword(ctx, "alice", "pw-1"); err != nil {
		t.Fatal(err)
	}
	if err := f.SetPassword(ctx, "alice", "pw-2"); err != nil {
		t.Fatal(err)
	}
	if pw, err := f.Password(ctx, "alice"); err != nil || pw != "pw-2" {
		t.Fatalf("got %q, %v", pw, err)
	}
	if st, _ := os.Stat(filepath.Join(dir, "alice")); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
	if err := f.RemovePassword(ctx, "alice"); err != nil || f.RemovePassword(ctx, "alice") != nil {
		t.Fatal("remove should succeed, also when already gone")
	}
	if (Files{Dir: "/nonexistent"}).Writable() == nil {
		t.Fatal("a missing directory is not writable")
	}
	if (Files{Dir: "/nonexistent"}).SetPassword(ctx, "x", "y") == nil {
		t.Fatal("expected a write error")
	}
}

func TestKubeSecretPasswords(t *testing.T) {
	data := map[string]string{"alice": base64.StdEncoding.EncodeToString([]byte("pw-alice\n"))}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sa-token" || r.URL.Path != "/api/v1/namespaces/unifi/secrets/phantasma-passwords" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPatch {
			if r.Header.Get("Content-Type") != "application/merge-patch+json" {
				w.WriteHeader(http.StatusUnsupportedMediaType)
				return
			}
			var in struct{ Data map[string]*string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			for k, v := range in.Data {
				if v == nil {
					delete(data, k)
				} else {
					data[k] = *v
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
	defer srv.Close()
	k := &KubeSecret{apiServer: srv.URL, namespace: "unifi", name: "phantasma-passwords",
		tokenFile: testutil.WriteFile(t, t.TempDir(), "token", []byte("sa-token")), client: srv.Client()}
	ctx := context.Background()
	if pw, err := k.Password(ctx, "alice"); err != nil || pw != "pw-alice" {
		t.Fatalf("read: %q, %v", pw, err)
	}
	if err := k.SetPassword(ctx, "bob", "pw-bob"); err != nil {
		t.Fatal(err)
	}
	if pw, _ := k.Password(ctx, "bob"); pw != "pw-bob" {
		t.Fatalf("written password not readable: %q", pw)
	}
	if err := k.RemovePassword(ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Password(ctx, "bob"); err == nil {
		t.Fatal("removed key still readable")
	}
	k.tokenFile = testutil.WriteFile(t, t.TempDir(), "token", []byte("wrong"))
	if _, err := k.Password(ctx, "alice"); err == nil {
		t.Fatal("expected an error with a bad token")
	}
	if err := k.SetPassword(ctx, "alice", "x"); err == nil {
		t.Fatal("expected a write error with a bad token")
	}
}

// A redirect from Vault is not followed, so the token and body stay with VAULT_ADDR.
func TestVaultDoesNotFollowRedirects(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked.Store(true) }))
	defer other.Close()
	f := testutil.NewFakeVault(t)
	inner := f.Srv.Config.Handler
	f.Srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/data/") {
			http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
			return
		}
		inner.ServeHTTP(w, r)
	})
	v := vaultFor(t, f)
	if _, err := v.Password(context.Background(), "alice"); err == nil {
		t.Fatal("a redirected read should fail")
	}
	if err := v.SetPassword(context.Background(), "alice", "new-password"); err == nil {
		t.Fatal("a redirected write should fail")
	}
	if leaked.Load() {
		t.Fatal("the request followed a redirect to another host")
	}
}

func TestBindings(t *testing.T) {
	ctx := context.Background()
	store := testutil.NewMemStore(map[string]string{})
	passwords := testutil.NewMemStore(map[string]string{"alice": "pw", "alice.sub": "sub-1", "bob.sub": "sub-b"})
	b := NewBindings(store, passwords)
	if _, err := b.Subject(ctx, "carol"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unbound account: %v", err)
	}
	// An entry from the password store moves over on first use and still decides.
	if err := b.Check(ctx, "alice", "sub-2"); !errors.Is(err, ErrBoundElsewhere) {
		t.Fatalf("earlier binding ignored: %v", err)
	}
	if store.M["alice"] != "sub-1" || passwords.M["alice.sub"] != "" || passwords.M["alice"] != "pw" {
		t.Fatalf("earlier binding not moved: %v %v", store.M, passwords.M)
	}
	if err := b.Check(ctx, "alice", "sub-1"); err != nil {
		t.Fatal(err)
	}
	if err := b.Check(ctx, "carol", "sub-c"); err != nil || store.M["carol"] != "sub-c" || len(passwords.M) != 2 {
		t.Fatalf("first use should bind in the binding store only: %v", err)
	}
	if err := b.Remove(ctx, "bob"); err != nil || passwords.M["bob.sub"] != "" {
		t.Fatalf("remove should clear the earlier entry too: %v", err)
	}
	if err := b.Remove(ctx, "carol"); err != nil || store.M["carol"] != "" {
		t.Fatalf("remove: %v", err)
	}

	// Trouble reading or writing either store never counts as unbound.
	passwords.M["dave.sub"] = "sub-d"
	if err := NewBindings(store, brokenStore{passwords, true, false}).Check(ctx, "dave", "x"); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("unreadable earlier store: %v", err)
	}
	if err := NewBindings(brokenStore{store, false, true}, passwords).Check(ctx, "dave", "sub-d"); err == nil || passwords.M["dave.sub"] == "" {
		t.Fatalf("a failed move must keep the earlier entry: %v", err)
	}
	if err := NewBindings(store, brokenStore{passwords, false, true}).Remove(ctx, "dave"); err == nil {
		t.Fatal("expected the remove error")
	}
	if err := NewBindings(brokenStore{store, true, false}, nil).Check(ctx, "dave", "x"); err == nil {
		t.Fatal("an unreadable binding store must not bind")
	}
}

// brokenStore fails reads, writes or both.
type brokenStore struct {
	*testutil.MemStore
	read, write bool
}

func (s brokenStore) Password(ctx context.Context, u string) (string, error) {
	if s.read {
		return "", errors.New("store unreachable")
	}
	return s.MemStore.Password(ctx, u)
}

func (s brokenStore) SetPassword(ctx context.Context, u, pw string) error {
	if s.write {
		return errors.New("store read-only")
	}
	return s.MemStore.SetPassword(ctx, u, pw)
}

func (s brokenStore) RemovePassword(ctx context.Context, u string) error {
	if s.write {
		return errors.New("store read-only")
	}
	return s.MemStore.RemovePassword(ctx, u)
}
