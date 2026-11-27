// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package config

import (
	"crypto/x509"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jaturu/phantasma/src/internal/secrets"
	"github.com/jaturu/phantasma/src/internal/testutil"
)

var write = testutil.WriteFile

func validEnv(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	ca := testutil.NewCA(t)
	crt, key := ca.Issue(t, "phantasma.test", x509.ExtKeyUsageServerAuth)
	return map[string]string{
		"EXTERNAL_URL":            "https://console.example.test/",
		"UNIFI_URL":               "https://unifi.example.test",
		"UNIFI_CERT_SHA256":       strings.Repeat("ab", 32),
		"UNIFI_HOST":              "console.example.test",
		"OIDC_ISSUER":             "https://auth.example.test/application/o/phantasma/",
		"OIDC_CLIENT_ID":          "client-1",
		"OIDC_CLIENT_SECRET_FILE": write(t, dir, "secret", []byte("s3cret\n")),
		"REQUIRED_GROUP":          "unifi-admins",
		"GATEWAY_CERT_NAME":       "gateway.example.test",
		"ACCOUNTS_FILE":           write(t, dir, "accounts.json", []byte(`{"alice@example.test":"alice"}`)),
		"PASSWORDS_DIR":           dir,
		"ROOT_CA_FILE":            write(t, dir, "ca.crt", ca.PEM),
		"CLIENT_CA_FILE":          write(t, dir, "client-ca.crt", ca.PEM),
		"TLS_CERT_FILE":           write(t, dir, "tls.crt", crt),
		"TLS_KEY_FILE":            write(t, dir, "tls.key", key),
	}
}

func load(e map[string]string) (*Config, error) { return Load(func(k string) string { return e[k] }) }

// provisionEnv is a valid provisioning setup with a Kubernetes Secret and authentik.
func provisionEnv(t *testing.T) map[string]string {
	e := validEnv(t)
	delete(e, "ACCOUNTS_FILE")
	delete(e, "PASSWORDS_DIR")
	e["PASSWORD_SOURCE"] = "kubernetes"
	e["PROVISION"] = "true"
	e["PROVISIONER_USERNAME"] = "provisioner"
	e["DIRECTORY"] = "authentik"
	e["DIRECTORY_URL"] = "https://auth.example.test"
	e["DIRECTORY_TOKEN_FILE"] = "/run/ak-token"
	return e
}

func TestLoadConfig(t *testing.T) {
	c, err := load(validEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	if c.ExternalURL != "https://console.example.test" || c.ClientSecret != "s3cret" ||
		c.Accounts["alice@example.test"] != "alice" || c.ListenAddr != ":8443" || c.HealthAddr != ":8081" {
		t.Fatalf("unexpected config: %+v", c)
	}

	e := validEnv(t)
	e["ALLOW_INSECURE_HTTP"], e["OIDC_ISSUER"] = "true", "http://auth.example.test/"
	e["OIDC_REQUIRE_VERIFIED_EMAIL"] = "no"
	e["UNIFI_CERT_SHA256"] = strings.Repeat("AB:", 31) + "ab"
	if c, err = load(e); err != nil || c.RequireVerifiedEmail || len(c.UniFiCertSHA256) != 32 {
		t.Fatalf("optional settings: %+v, %v", c, err)
	}
	delete(e, "CLIENT_CA_FILE")
	if _, err = load(e); err == nil || !strings.Contains(err.Error(), "CLIENT_CA_FILE") {
		t.Fatalf("CLIENT_CA_FILE must not default to ROOT_CA_FILE: %v", err)
	}
	e["CLIENT_CA_FILE"] = e["TLS_CERT_FILE"]
	if c, err = load(e); err != nil || c.ClientCAFile != e["TLS_CERT_FILE"] {
		t.Fatalf("client CA: %v", err)
	}
	if c, _ = load(validEnv(t)); !c.RequireVerifiedEmail || c.UniFiSkipVerify {
		t.Fatal("verified email and the UniFi pin should be required by default")
	}
	e = validEnv(t)
	delete(e, "UNIFI_CERT_SHA256")
	e["UNIFI_INSECURE_SKIP_VERIFY"] = "true"
	if c, err = load(e); err != nil || !c.UniFiSkipVerify || c.UniFiCertSHA256 != nil {
		t.Fatalf("explicit opt-out of the pin: %v", err)
	}

	dir := t.TempDir()
	tests := map[string]func(map[string]string){
		"http external url":  func(e map[string]string) { e["EXTERNAL_URL"] = "http://console.example.test" },
		"empty secret":       func(e map[string]string) { e["OIDC_CLIENT_SECRET_FILE"] = write(t, dir, "empty", nil) },
		"missing secret":     func(e map[string]string) { e["OIDC_CLIENT_SECRET_FILE"] = filepath.Join(dir, "nope") },
		"missing accounts":   func(e map[string]string) { e["ACCOUNTS_FILE"] = filepath.Join(dir, "nope") },
		"bad accounts":       func(e map[string]string) { e["ACCOUNTS_FILE"] = write(t, dir, "bad.json", []byte(`{"a@x":"../x"}`)) },
		"missing ca":         func(e map[string]string) { e["ROOT_CA_FILE"] = filepath.Join(dir, "nope") },
		"missing client ca":  func(e map[string]string) { e["CLIENT_CA_FILE"] = filepath.Join(dir, "nope") },
		"http issuer":        func(e map[string]string) { e["OIDC_ISSUER"] = "http://auth.example.test/" },
		"bad insecure flag":  func(e map[string]string) { e["ALLOW_INSECURE_HTTP"] = "maybe" },
		"bad verified flag":  func(e map[string]string) { e["OIDC_REQUIRE_VERIFIED_EMAIL"] = "maybe" },
		"http unifi url":     func(e map[string]string) { e["UNIFI_URL"] = "http://unifi.example.test" },
		"no pin, no opt-out": func(e map[string]string) { delete(e, "UNIFI_CERT_SHA256") },
		"pin and opt-out":    func(e map[string]string) { e["UNIFI_INSECURE_SKIP_VERIFY"] = "true" },
		"bad skip flag":      func(e map[string]string) { e["UNIFI_INSECURE_SKIP_VERIFY"] = "maybe" },
		"short unifi pin":    func(e map[string]string) { e["UNIFI_CERT_SHA256"] = "abcd" },
		"bad unifi pin":      func(e map[string]string) { e["UNIFI_CERT_SHA256"] = strings.Repeat("zz", 32) },
		"unicode account key": func(e map[string]string) {
			e["ACCOUNTS_FILE"] = write(t, dir, "u.json", []byte(`{"al\u0130ce@example.test":"alice"}`))
		},
		"verified flag, other claim": func(e map[string]string) { e["OIDC_EMAIL_CLAIM"] = "upn" },
		"empty account key":          func(e map[string]string) { e["ACCOUNTS_FILE"] = write(t, dir, "k.json", []byte(`{" ":"alice"}`)) },
		"binding-key name":           func(e map[string]string) { e["ACCOUNTS_FILE"] = write(t, dir, "s.json", []byte(`{"a@x":"alice.sub"}`)) },
		"dot-dot username":           func(e map[string]string) { e["ACCOUNTS_FILE"] = write(t, dir, "d.json", []byte(`{"a@x":".."}`)) },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			e := validEnv(t)
			mutate(e)
			if _, err := load(e); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestLoadConfigMissing(t *testing.T) {
	_, err := Load(func(string) string { return "" })
	if err == nil || !strings.Contains(err.Error(), "EXTERNAL_URL") {
		t.Fatalf("got %v", err)
	}
}

func TestParseAccounts(t *testing.T) {
	got, err := parseAccounts([]byte(`{" Alice@Example.test ":"alice"}`))
	if err != nil || got["alice@example.test"] != "alice" {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{`{"a@x":"../etc/passwd"}`, `{"a@x":""}`, `{"a@x":"a/b"}`, `[]`,
		`{"Alice@example.test":"alice","alice@example.test":"mallory"}`} {
		if _, err := parseAccounts([]byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestLoadConfigGenericSettings(t *testing.T) {
	e := validEnv(t)
	e["OIDC_SCOPES"] = "openid email profile groups"
	e["OIDC_GROUPS_CLAIM"] = "roles"
	e["OIDC_EMAIL_CLAIM"], e["OIDC_REQUIRE_VERIFIED_EMAIL"] = "upn", "false"
	c, err := load(e)
	if err != nil || len(c.Scopes) != 4 || c.GroupsClaim != "roles" || c.EmailClaim != "upn" || c.NameClaim != "name" {
		t.Fatalf("got %+v, %v", c, err)
	}
	cases := map[string]map[string]string{
		"keycloak": {"DIRECTORY": "keycloak", "DIRECTORY_URL": "https://kc.example.test", "DIRECTORY_REALM": "main",
			"DIRECTORY_CLIENT_ID": "phantasma", "DIRECTORY_CLIENT_SECRET_FILE": "/run/kc"},
		"http": {"DIRECTORY": "http", "DIRECTORY_URL": "https://dir.example.test/members"},
		"file": {"DIRECTORY": "file", "DIRECTORY_FILE": "/run/groups.json"},
		"none": {"DIRECTORY": "none"},
	}
	for name, extra := range cases {
		e := validEnv(t)
		delete(e, "PASSWORDS_DIR")
		e["PASSWORD_SOURCE"], e["PROVISION"], e["PROVISIONER_USERNAME"] = "kubernetes", "true", "provisioner"
		for k, v := range extra {
			e[k] = v
		}
		c, err := load(e)
		if err != nil || c.Directory.Kind != name {
			t.Fatalf("%s: %v", name, err)
		}
	}
	e = validEnv(t)
	delete(e, "PASSWORDS_DIR")
	e["PASSWORD_SOURCE"], e["PROVISION"], e["PROVISIONER_USERNAME"], e["DIRECTORY"] = "kubernetes", "true", "provisioner", "keycloak"
	e["DIRECTORY_URL"] = "https://kc.example.test"
	if _, err := load(e); err == nil || !strings.Contains(err.Error(), "DIRECTORY_REALM") {
		t.Fatalf("keycloak without realm: %v", err)
	}
}

func TestLoadConfigVault(t *testing.T) {
	env := validEnv(t)
	env["PASSWORD_SOURCE"] = "vault"
	delete(env, "PASSWORDS_DIR")
	env["VAULT_ADDR"] = "https://vault.example.test:8200/"
	env["VAULT_ROLE"] = "phantasma"
	c, err := load(env)
	if err != nil {
		t.Fatal(err)
	}
	want := secrets.VaultConfig{Addr: "https://vault.example.test:8200", Role: "phantasma", AuthMount: "kubernetes",
		KVMount: "secret", Prefix: "phantasma", JWTFile: "/var/run/secrets/vault/token"}
	if c.Vault != want || c.Source != "vault" {
		t.Fatalf("got %+v", c.Vault)
	}

	for name, mutate := range map[string]func(map[string]string){
		"http vault addr": func(e map[string]string) { e["VAULT_ADDR"] = "http://vault.example.test" },
		"missing role":    func(e map[string]string) { delete(e, "VAULT_ROLE") },
		"unknown source":  func(e map[string]string) { e["PASSWORD_SOURCE"] = "ldap" },
	} {
		e := map[string]string{}
		for k, v := range env {
			e[k] = v
		}
		mutate(e)
		if _, err := load(e); err == nil {
			t.Fatalf("%s: expected an error", name)
		}
	}
}

func TestLoadConfigProvision(t *testing.T) {
	c, err := load(provisionEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	p := c.Provision
	if !p.Enabled || len(p.Rules) != 1 || p.Rules[0].Group != "unifi-admins" || p.Rules[0].Role != "Network Admin" ||
		p.Prefix != "sso-" || p.Interval != 5*time.Minute || p.MaxRemovals != 100 || c.Directory.URL != "https://auth.example.test" || c.Directory.Kind != "authentik" ||
		c.PasswordsSecret != "phantasma-passwords" || c.BindingsSecret != "phantasma-bindings" || p.ProvisionKey != "provisioner" || p.OwnerUser != "" || p.AllowRebind {
		t.Fatalf("unexpected provision config: %+v", p)
	}

	e := provisionEnv(t)
	delete(e, "REQUIRED_GROUP")
	e["ROLE_MAP_FILE"] = write(t, t.TempDir(), "roles.json", []byte(`{"rules":[{"group":"unifi-superadmins","role":"Super Admin"},{"group":"unifi-admins","role":"Network Admin"}]}`))
	e["OWNER_USERNAME"] = "owner"
	if c, err = load(e); err != nil || len(c.Provision.Rules) != 2 ||
		c.Provision.OwnerUser != "owner" || c.Provision.OwnerKey != "owner" || c.Group != "" {
		t.Fatalf("role map config: %+v, %v", c, err)
	}

	for name, mutate := range map[string]func(map[string]string){
		"read-only files dir": func(e map[string]string) {
			e["PASSWORD_SOURCE"], e["PASSWORDS_DIR"], e["BINDINGS_DIR"] = "files", "/nonexistent", t.TempDir()
		},
		"read-only bindings dir": func(e map[string]string) {
			e["PASSWORD_SOURCE"], e["PASSWORDS_DIR"], e["BINDINGS_DIR"] = "files", t.TempDir(), "/nonexistent"
		},
		"no bindings dir": func(e map[string]string) { e["PASSWORD_SOURCE"], e["PASSWORDS_DIR"] = "files", t.TempDir() },
		"bindings in the passwords dir": func(e map[string]string) {
			d := t.TempDir()
			e["PASSWORD_SOURCE"], e["PASSWORDS_DIR"], e["BINDINGS_DIR"] = "files", d, d+"/"
		},
		"bindings in the passwords secret": func(e map[string]string) { e["BINDINGS_SECRET"] = "phantasma-passwords" },
		"bindings under the passwords path": func(e map[string]string) {
			e["PASSWORD_SOURCE"], e["VAULT_ADDR"], e["VAULT_ROLE"] = "vault", "https://vault.example.test", "phantasma"
			e["VAULT_BINDINGS_PREFIX"] = "/phantasma/"
		},
		"bad flag":        func(e map[string]string) { e["PROVISION"] = "maybe" },
		"short interval":  func(e map[string]string) { e["RECONCILE_INTERVAL"] = "10s" },
		"zero removals":   func(e map[string]string) { e["RECONCILE_MAX_REMOVALS"] = "0" },
		"bad rebind flag": func(e map[string]string) { e["PROVISION_ALLOW_REBIND"] = "maybe" },
		"bad removals":    func(e map[string]string) { e["RECONCILE_MAX_REMOVALS"] = "many" },
		"bad prefix":      func(e map[string]string) { e["PROVISION_PREFIX"] = "sso/" },
		"long prefix":     func(e map[string]string) { e["PROVISION_PREFIX"] = strings.Repeat("s", 21) },
		"short prefix":    func(e map[string]string) { e["PROVISION_PREFIX"] = "s-" },
		"http directory":  func(e map[string]string) { e["DIRECTORY_URL"] = "http://auth.example.test" },
		"account is provisioner": func(e map[string]string) {
			e["ACCOUNTS_FILE"] = write(t, t.TempDir(), "a.json", []byte(`{"a@example.test":"provisioner"}`))
		},
		"account has prefix": func(e map[string]string) {
			e["ACCOUNTS_FILE"] = write(t, t.TempDir(), "a.json", []byte(`{"a@example.test":"sso-byhand"}`))
		},
		"account is owner": func(e map[string]string) {
			e["OWNER_USERNAME"] = "owner"
			e["ACCOUNTS_FILE"] = write(t, t.TempDir(), "a.json", []byte(`{"a@example.test":"owner"}`))
		},
		"account is provisioner key": func(e map[string]string) {
			e["PROVISIONER_PASSWORD_KEY"] = "prov-key"
			e["ACCOUNTS_FILE"] = write(t, t.TempDir(), "a.json", []byte(`{"a@example.test":"prov-key"}`))
		},
		"account is owner key": func(e map[string]string) {
			e["OWNER_USERNAME"], e["OWNER_PASSWORD_KEY"] = "owner", "owner-key"
			e["ACCOUNTS_FILE"] = write(t, t.TempDir(), "a.json", []byte(`{"a@example.test":"owner-key"}`))
		},
		"provisioner key is a path": func(e map[string]string) { e["PROVISIONER_PASSWORD_KEY"] = "../provisioner" },
		"owner key is a path": func(e map[string]string) {
			e["OWNER_USERNAME"], e["OWNER_PASSWORD_KEY"] = "owner", "../owner"
		},
		"provisioner prefixed": func(e map[string]string) { e["PROVISIONER_USERNAME"] = "sso-bot" },
		"owner prefixed":       func(e map[string]string) { e["OWNER_USERNAME"] = "sso-owner" },
		"directory email with another claim": func(e map[string]string) {
			e["OIDC_EMAIL_CLAIM"], e["OIDC_REQUIRE_VERIFIED_EMAIL"] = "upn", "false"
		},
		"no api token":      func(e map[string]string) { delete(e, "DIRECTORY_TOKEN_FILE") },
		"no directory":      func(e map[string]string) { delete(e, "DIRECTORY") },
		"unknown directory": func(e map[string]string) { e["DIRECTORY"] = "ldap" },
		"bad directory url": func(e map[string]string) { e["DIRECTORY_URL"] = "ftp://x" },
		"no group or map":   func(e map[string]string) { delete(e, "REQUIRED_GROUP") },
		"missing role map":  func(e map[string]string) { e["ROLE_MAP_FILE"] = "/nope.json" },
		"bad role map": func(e map[string]string) {
			e["ROLE_MAP_FILE"] = write(t, t.TempDir(), "r.json", []byte(`{"rules":[]}`))
		},
	} {
		e := provisionEnv(t)
		mutate(e)
		if _, err := load(e); err == nil {
			t.Fatalf("%s: expected an error", name)
		}
	}
	e = provisionEnv(t)
	e["PROVISION_ALLOW_REBIND"] = "true"
	e["ALLOW_INSECURE_HTTP"], e["DIRECTORY_URL"] = "true", "http://auth.example.test"
	e["ACCOUNTS_FILE"] = write(t, t.TempDir(), "a.json", []byte(`{"a@example.test":"byhand"}`))
	if c, err = load(e); err != nil || c.Accounts["a@example.test"] != "byhand" || !c.Provision.AllowRebind {
		t.Fatalf("hand-made account beside provisioning: %v", err)
	}
	e = provisionEnv(t)
	e["PASSWORD_SOURCE"], e["PASSWORDS_DIR"], e["BINDINGS_DIR"] = "files", t.TempDir(), t.TempDir()
	if c, err = load(e); err != nil || c.BindingsDir != e["BINDINGS_DIR"] {
		t.Fatalf("files with a bindings directory: %v", err)
	}
	e = provisionEnv(t)
	e["PASSWORD_SOURCE"], e["VAULT_ADDR"], e["VAULT_ROLE"] = "vault", "https://vault.example.test", "phantasma"
	if c, err = load(e); err != nil || c.BindingsVaultPrefix != "phantasma-bindings" {
		t.Fatalf("vault with the default bindings path: %v", err)
	}
	e = provisionEnv(t)
	e["PROVISION"] = "false"
	if _, err := load(e); err == nil {
		t.Fatal("without provisioning ACCOUNTS_FILE should be required")
	}
}

func TestLoadConfigSuperAdminMode(t *testing.T) {
	e := provisionEnv(t)
	if c, err := load(e); err != nil || c.Provision.SuperMode != "deny" {
		t.Fatalf("default mode: %v", err)
	}
	e["OWNER_USERNAME"] = "owner"
	if c, err := load(e); err != nil || c.Provision.SuperMode != "owner" {
		t.Fatalf("owner default: %v", err)
	}
	e = provisionEnv(t)
	e["SUPER_ADMIN_MODE"] = "notify"
	e["NOTIFY_WEBHOOK_URL"] = "https://hooks.example.test/x"
	e["ROLE_MAP_FILE"] = write(t, t.TempDir(), "r.json", []byte(`{"rules":[{"group":"s","role":"Super Admin","fallbackRole":"Network Admin"}]}`))
	if c, err := load(e); err != nil || c.Provision.SuperMode != "notify" || c.Provision.Webhook == "" {
		t.Fatalf("notify mode: %v", err)
	}
	for name, mutate := range map[string]func(map[string]string){
		"owner mode without owner": func(e map[string]string) { e["SUPER_ADMIN_MODE"] = "owner" },
		"notify with owner":        func(e map[string]string) { e["SUPER_ADMIN_MODE"] = "notify"; e["OWNER_USERNAME"] = "owner" },
		"unknown mode":             func(e map[string]string) { e["SUPER_ADMIN_MODE"] = "maybe" },
		"http webhook": func(e map[string]string) {
			e["SUPER_ADMIN_MODE"] = "notify"
			e["NOTIFY_WEBHOOK_URL"] = "http://hooks.example.test/x"
		},
		"bad webhook": func(e map[string]string) {
			e["SUPER_ADMIN_MODE"] = "notify"
			e["NOTIFY_WEBHOOK_URL"] = "ftp://x"
		},
		"notify without fallback": func(e map[string]string) {
			e["SUPER_ADMIN_MODE"] = "notify"
			e["ROLE_MAP_FILE"] = write(t, t.TempDir(), "r.json", []byte(`{"rules":[{"group":"s","role":"super admin"}]}`))
		},
	} {
		e := provisionEnv(t)
		mutate(e)
		if _, err := load(e); err == nil {
			t.Fatalf("%s: expected an error", name)
		}
	}
}
