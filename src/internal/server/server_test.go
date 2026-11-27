// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/jaturu/phantasma/src/internal/config"
	"github.com/jaturu/phantasma/src/internal/provision"
	"github.com/jaturu/phantasma/src/internal/secrets"
	"github.com/jaturu/phantasma/src/internal/testutil"
	"github.com/jaturu/phantasma/src/internal/unifi"
)

const (
	testClientID = "client-1"
	testSecret   = "client-secret"
	testCode     = "good-code"
)

// fakeOIDC is a minimal provider: discovery, JWKS and a token endpoint.
type fakeOIDC struct {
	srv       *httptest.Server
	key       *rsa.PrivateKey
	signer    *rsa.PrivateKey // key actually used to sign; differs in the bad-signature test
	claims    func(nonce string) map[string]any
	challenge string // PKCE challenge the next exchange must match
	nonce     string
	failToken bool
}

func newFakeOIDC(t *testing.T) *fakeOIDC {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeOIDC{key: key, signer: key}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	iss := f.srv.URL + "/application/o/phantasma/"
	f.claims = func(nonce string) map[string]any {
		now := time.Now().Unix()
		return map[string]any{"iss": iss, "aud": testClientID, "sub": "u1", "iat": now, "exp": now + 3600,
			"nonce": nonce, "email": "Alice@Example.test", "email_verified": true, "groups": []string{"unifi-admins"}}
	}
	mux.HandleFunc("/application/o/phantasma/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": iss, "authorization_endpoint": f.srv.URL + "/authorize", "token_endpoint": f.srv.URL + "/token",
			"jwks_uri": f.srv.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		pub := f.key.PublicKey
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k1",
			"n": b64(pub.N.Bytes()), "e": b64(big.NewInt(int64(pub.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		id, sec, _ := r.BasicAuth()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if f.failToken || id != testClientID || sec != testSecret || r.Form.Get("code") != testCode || b64(sum[:]) != f.challenge {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer",
			"id_token": f.sign(t, f.claims(f.nonce))})
	})
	return f
}

func (f *fakeOIDC) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	p, _ := json.Marshal(claims)
	in := b64(h) + "." + b64(p)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.signer, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64(sig)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// fakeUniFi answers /api/auth/login like UniFi OS does.
func fakeUniFi(t *testing.T, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Username, Password string
			RememberMe         bool
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path != "/api/auth/login" || r.Host != "console.example.test" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if status != http.StatusOK || body.Username != "alice" || body.Password != "pw-alice" || !body.RememberMe {
			if status == http.StatusOK {
				status = http.StatusForbidden
			}
			w.WriteHeader(status)
			return
		}
		w.Header().Add("Set-Cookie", "TOKEN=session-jwt; path=/; samesite=none; secure; httponly")
		w.Header().Add("Set-Cookie", "other=ignored; path=/")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv
}

type harness struct {
	s    *Server
	oidc *fakeOIDC
}

func newHarness(t *testing.T, unifiStatus int) *harness {
	t.Helper()
	f := newFakeOIDC(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "alice"), []byte("pw-alice\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	u := fakeUniFi(t, unifiStatus)
	cfg := &config.Config{
		ExternalURL: "https://console.example.test", Upstream: u.URL, Host: "console.example.test",
		Issuer: f.srv.URL + "/application/o/phantasma/", ClientID: testClientID, ClientSecret: testSecret, Scopes: []string{"openid", "email", "profile"},
		EmailClaim: "email", NameClaim: "name", GroupsClaim: "groups",
		RequireVerifiedEmail: true,
		Group:                "unifi-admins", Accounts: map[string]string{"alice@example.test": "alice"}, SecretsDir: dir,
	}
	s, err := New(oidc.ClientContext(context.Background(), f.srv.Client()), cfg, unifi.NewClient(), secrets.Files{Dir: dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return &harness{s: s, oidc: f}
}

// begin runs /sso/ and returns the flow cookie plus the state sent to the provider.
func (h *harness) begin(t *testing.T) (*http.Cookie, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sso/", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("start: got %d", rec.Code)
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	q := loc.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("redirect_uri") != "https://console.example.test/sso/callback" {
		t.Fatalf("authorize URL missing PKCE or redirect: %s", loc)
	}
	h.oidc.challenge, h.oidc.nonce = q.Get("code_challenge"), q.Get("nonce")
	return rec.Result().Cookies()[0], q.Get("state")
}

func (h *harness) finish(t *testing.T, cookie *http.Cookie, state string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/sso/callback?code="+testCode+"&state="+url.QueryEscape(state), nil)
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	h.s.Handler().ServeHTTP(rec, req)
	return rec
}

func (h *harness) withClaim(k string, v any) {
	orig := h.oidc.claims
	h.oidc.claims = func(n string) map[string]any { c := orig(n); c[k] = v; return c }
}

// provisioner returns a deny-mode provisioner against a FakeUniFi with one rule.
func provisioner(f *testutil.FakeUniFi, store *testutil.MemStore, rule provision.Rule) *provision.Provisioner {
	admins := unifi.NewAdmins(f.Srv.URL, "console.example.test", "provisioner", unifi.NewClient(),
		func(ctx context.Context) (string, error) { return store.Password(ctx, "provisioner") })
	cfg := provision.Config{Enabled: true, Rules: []provision.Rule{rule}, Prefix: "sso-", AdminUser: "provisioner",
		Interval: time.Minute, SuperMode: "deny"}
	binds := secrets.NewBindings(testutil.NewMemStore(map[string]string{}), store)
	return provision.New(cfg, store, binds, admins, nil, nil, testutil.FakeDir{})
}

func TestSignInSuccess(t *testing.T) {
	h := newHarness(t, http.StatusOK)
	c, state := h.begin(t)
	rec := h.finish(t, c, state)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Fatalf("got %d to %q: %s", rec.Code, rec.Header().Get("Location"), rec.Body)
	}
	var token, other, cleared bool
	for _, sc := range rec.Header().Values("Set-Cookie") {
		token = token || strings.HasPrefix(sc, "TOKEN=session-jwt")
		other = other || strings.HasPrefix(sc, "other=")
		cleared = cleared || (strings.HasPrefix(sc, flowCookie+"=") && strings.Contains(sc, "Max-Age=0"))
	}
	if !token || other || !cleared {
		t.Fatalf("cookies: TOKEN=%v other=%v flowCleared=%v", token, other, cleared)
	}
}

func TestCallbackRejects(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(h *harness, c **http.Cookie, state *string)
		want   int
	}{
		{"missing flow cookie", func(_ *harness, c **http.Cookie, _ *string) { *c = nil }, http.StatusBadRequest},
		{"state mismatch", func(_ *harness, _ **http.Cookie, s *string) { *s = "other" }, http.StatusBadRequest},
		{"code exchange fails", func(h *harness, _ **http.Cookie, _ *string) { h.oidc.failToken = true }, http.StatusForbidden},
		{"wrong PKCE verifier", func(h *harness, _ **http.Cookie, _ *string) { h.oidc.challenge = "x" }, http.StatusForbidden},
		{"wrong nonce", func(h *harness, _ **http.Cookie, _ *string) { h.oidc.nonce = "other" }, http.StatusForbidden},
		{"wrong audience", func(h *harness, _ **http.Cookie, _ *string) { h.withClaim("aud", "someone-else") }, http.StatusForbidden},
		{"wrong issuer", func(h *harness, _ **http.Cookie, _ *string) { h.withClaim("iss", "https://evil.test/") }, http.StatusForbidden},
		{"expired token", func(h *harness, _ **http.Cookie, _ *string) { h.withClaim("exp", time.Now().Add(-time.Hour).Unix()) }, http.StatusForbidden},
		{"bad signature", func(h *harness, _ **http.Cookie, _ *string) { h.oidc.signer, _ = rsa.GenerateKey(rand.Reader, 2048) }, http.StatusForbidden},
		{"not in group", func(h *harness, _ **http.Cookie, _ *string) { h.withClaim("groups", []string{"staff"}) }, http.StatusForbidden},
		{"unicode email", func(h *harness, _ **http.Cookie, _ *string) { h.withClaim("email", "al\u0130ce@example.test") }, http.StatusForbidden},
		{"verified flag for another claim", func(h *harness, _ **http.Cookie, _ *string) {
			h.s.cfg.EmailClaim = "upn"
			h.withClaim("upn", "alice@example.test")
		}, http.StatusForbidden},
		{"unmapped email", func(h *harness, _ **http.Cookie, _ *string) { h.withClaim("email", "bob@example.test") }, http.StatusForbidden},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, http.StatusOK)
			c, state := h.begin(t)
			tc.mutate(h, &c, &state)
			if rec := h.finish(t, c, state); rec.Code != tc.want {
				t.Fatalf("got %d, want %d: %s", rec.Code, tc.want, rec.Body)
			}
		})
	}
}

func TestFlowCookieSingleUse(t *testing.T) {
	h := newHarness(t, http.StatusOK)
	c, state := h.begin(t)
	if rec := h.finish(t, c, state); rec.Code != http.StatusFound {
		t.Fatalf("first use: %d", rec.Code)
	}
	rec := h.finish(t, nil, state) // browser dropped the cookie as instructed
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("second use: %d", rec.Code)
	}
}

func TestUniFiFailures(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusTooManyRequests} {
		h := newHarness(t, status)
		c, state := h.begin(t)
		if rec := h.finish(t, c, state); rec.Code != http.StatusBadGateway || rec.Header().Get("Location") != "" {
			t.Fatalf("UniFi %d: got %d", status, rec.Code)
		}
	}
	h := newHarness(t, http.StatusOK)
	h.s.cfg.Upstream = "https://127.0.0.1:1"
	c, state := h.begin(t)
	if rec := h.finish(t, c, state); rec.Code != http.StatusBadGateway {
		t.Fatalf("UniFi down: got %d", rec.Code)
	}
}

func TestMissingPasswordFile(t *testing.T) {
	h := newHarness(t, http.StatusOK)
	h.s.passwords = secrets.Files{Dir: t.TempDir()}
	c, state := h.begin(t)
	if rec := h.finish(t, c, state); rec.Code != http.StatusInternalServerError {
		t.Fatalf("got %d", rec.Code)
	}
}

func TestSignInWithVault(t *testing.T) {
	h := newHarness(t, http.StatusOK)
	f := testutil.NewFakeVault(t)
	jwt := testutil.WriteFile(t, t.TempDir(), "token", []byte("sa-jwt\n"))
	h.s.passwords = secrets.NewVault(secrets.VaultConfig{Addr: f.Srv.URL, Role: "phantasma", AuthMount: "kubernetes",
		KVMount: "secret", Prefix: "phantasma", JWTFile: jwt}, f.Srv.Client())
	c, state := h.begin(t)
	if rec := h.finish(t, c, state); rec.Code != http.StatusFound {
		t.Fatalf("got %d: %s", rec.Code, rec.Body)
	}
}

func TestSignInProvisionsAccount(t *testing.T) {
	h := newHarness(t, http.StatusOK)
	f := testutil.NewFakeUniFi(t)
	store := testutil.NewMemStore(map[string]string{"provisioner": "prov-pw"})
	h.s.prov = provisioner(f, store, provision.Rule{Group: "unifi-admins", Role: "Network Admin"})
	h.s.passwords = store                  // one store, as in run()
	h.s.cfg.Accounts = map[string]string{} // not hand-mapped
	h.s.cfg.Upstream = f.Srv.URL
	c, state := h.begin(t)
	rec := h.finish(t, c, state)
	if rec.Code != http.StatusFound {
		t.Fatalf("got %d: %s", rec.Code, rec.Body)
	}
	if f.ByName(provision.UsernameFor("sso-", "alice@example.test")) == nil {
		t.Fatal("account was not created on first sign-in")
	}
	if !strings.Contains(strings.Join(rec.Header().Values("Set-Cookie"), ";"), "TOKEN=session-sso-alice-") {
		t.Fatal("did not pass the new account's session")
	}

	h.s.cfg.Group = "" // a person in no mapped group gets no account
	h.s.prov = provisioner(f, store, provision.Rule{Group: "nobody-group", Role: "Network Admin"})
	h.withClaim("email", "dave@example.test")
	c, state = h.begin(t)
	if rec := h.finish(t, c, state); rec.Code != http.StatusForbidden {
		t.Fatalf("unmapped person got %d", rec.Code)
	}
}

func TestSignInWaitsOnOwner(t *testing.T) {
	h := newHarness(t, http.StatusOK)
	f := testutil.NewFakeUniFi(t)
	store := testutil.NewMemStore(map[string]string{"provisioner": "prov-pw"})
	h.s.prov = provisioner(f, store, provision.Rule{Group: "unifi-admins", Role: "Super Admin"})
	h.s.passwords = store
	h.s.cfg.Accounts = map[string]string{}
	h.s.cfg.Upstream = f.Srv.URL
	c, state := h.begin(t)
	rec := h.finish(t, c, state)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "UniFi owner") {
		t.Fatalf("got %d: %s", rec.Code, rec.Body)
	}
}

func TestProvisioningFailure(t *testing.T) {
	h := newHarness(t, http.StatusOK)
	f := testutil.NewFakeUniFi(t)
	store := testutil.NewMemStore(map[string]string{"provisioner": "prov-pw"})
	h.s.prov = provisioner(f, store, provision.Rule{Group: "unifi-admins", Role: "No Such Role"})
	h.s.cfg.Accounts = map[string]string{}
	c, state := h.begin(t)
	if rec := h.finish(t, c, state); rec.Code != http.StatusBadGateway {
		t.Fatalf("got %d: %s", rec.Code, rec.Body)
	}
}

func TestReadClaims(t *testing.T) {
	cfg := &config.Config{EmailClaim: "upn", NameClaim: "display", GroupsClaim: "roles"}
	c := readClaims(map[string]any{"upn": "a@x", "display": "A", "roles": []any{"g1", 7, "g2"}}, cfg)
	if c.Email != "a@x" || c.Name != "A" || strings.Join(c.Groups, ",") != "g1,g2" {
		t.Fatalf("got %+v", c)
	}
	if c := readClaims(map[string]any{"roles": "only"}, cfg); len(c.Groups) != 1 || c.Groups[0] != "only" {
		t.Fatalf("single string group: %+v", c)
	}
	if c := readClaims(map[string]any{}, cfg); c.Email != "" || len(c.Groups) != 0 {
		t.Fatalf("empty claims: %+v", c)
	}
}

func TestUnverifiedEmailRejected(t *testing.T) {
	for name, v := range map[string]any{"false": false, "missing": nil, "string false": "false"} {
		h := newHarness(t, http.StatusOK)
		h.withClaim("email_verified", v)
		c, state := h.begin(t)
		if rec := h.finish(t, c, state); rec.Code != http.StatusForbidden {
			t.Fatalf("%s: got %d", name, rec.Code)
		}
	}
	h := newHarness(t, http.StatusOK)
	h.withClaim("email_verified", "true") // some providers send a string
	c, state := h.begin(t)
	if rec := h.finish(t, c, state); rec.Code != http.StatusFound {
		t.Fatalf("string true: got %d", rec.Code)
	}
	h = newHarness(t, http.StatusOK)
	h.s.cfg.RequireVerifiedEmail = false
	h.withClaim("email_verified", false)
	c, state = h.begin(t)
	if rec := h.finish(t, c, state); rec.Code != http.StatusFound {
		t.Fatalf("opt-out: got %d", rec.Code)
	}
}

// With a role map and no REQUIRED_GROUP, a hand-made account still needs a mapped group.
func TestHandMadeAccountNeedsMappedGroup(t *testing.T) {
	h := newHarness(t, http.StatusOK)
	f := testutil.NewFakeUniFi(t)
	store := testutil.NewMemStore(map[string]string{"provisioner": "prov-pw"})
	h.s.prov = provisioner(f, store, provision.Rule{Group: "unifi-admins", Role: "Network Admin"})
	h.s.cfg.Group = ""
	c, state := h.begin(t)
	if rec := h.finish(t, c, state); rec.Code != http.StatusFound {
		t.Fatalf("member with a hand-made account: got %d", rec.Code)
	}
	h.withClaim("groups", []string{})
	c, state = h.begin(t)
	if rec := h.finish(t, c, state); rec.Code != http.StatusForbidden {
		t.Fatalf("no group: got %d", rec.Code)
	}
}

// With a writable store, an account belongs to the first OIDC subject that uses it.
func TestAccountBoundToSubject(t *testing.T) {
	h := newHarness(t, http.StatusOK)
	f := testutil.NewFakeUniFi(t)
	store := testutil.NewMemStore(map[string]string{"provisioner": "prov-pw"})
	h.s.prov = provisioner(f, store, provision.Rule{Group: "unifi-admins", Role: "Network Admin"})
	h.s.passwords, h.s.bindings = store, h.s.prov.Bindings()
	h.s.cfg.Accounts = map[string]string{}
	h.s.cfg.Upstream = f.Srv.URL
	user := provision.UsernameFor("sso-", "alice@example.test")
	bound := func() string { sub, _ := h.s.bindings.Subject(context.Background(), user); return sub }
	signIn := func() int {
		c, state := h.begin(t)
		return h.finish(t, c, state).Code
	}
	if signIn() != http.StatusFound || bound() != "u1" {
		t.Fatalf("first sign-in should bind the account: %v", store.M)
	}
	if signIn() != http.StatusFound {
		t.Fatal("same subject refused")
	}
	h.withClaim("sub", "someone-else")
	if signIn() != http.StatusForbidden {
		t.Fatal("another subject with the same email got the account")
	}
	h.withClaim("sub", "u1")
	h.s.bindings = secrets.NewBindings(failingStore{store}, nil)
	if signIn() != http.StatusInternalServerError {
		t.Fatal("an unreadable binding must not let the sign-in through")
	}
	h.s.bindings = h.s.prov.Bindings()
	h.withClaim("sub", "someone-else")
	delete(store.M, user) // store lost: nobody is given the account without an operator
	_ = h.s.bindings.Remove(context.Background(), user)
	if signIn() != http.StatusForbidden || store.M[user] != "" {
		t.Fatal("an account that lost password and binding was handed out")
	}
}

type failingStore struct{ *testutil.MemStore }

func (failingStore) Password(context.Context, string) (string, error) {
	return "", errors.New("store unreachable")
}

func TestFlowCookieIsHostBound(t *testing.T) {
	h := newHarness(t, http.StatusOK)
	rec := httptest.NewRecorder()
	h.s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sso/", nil))
	c := rec.Result().Cookies()[0]
	if !strings.HasPrefix(c.Name, "__Host-") || c.Path != "/" || !c.Secure || !c.HttpOnly || c.Domain != "" {
		t.Fatalf("flow cookie: %+v", c)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("sign-in responses must not be cached")
	}
}
