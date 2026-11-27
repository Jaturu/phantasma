// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

// Package config reads and checks phantasma's settings from the environment.
package config

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jaturu/phantasma/src/internal/directory"
	"github.com/jaturu/phantasma/src/internal/provision"
	"github.com/jaturu/phantasma/src/internal/secrets"
	"github.com/jaturu/phantasma/src/internal/unifi"
)

// Config holds every setting. Each field names the variable it comes from.
type Config struct {
	ExternalURL  string   // EXTERNAL_URL: public console URL, no trailing slash
	Upstream     string   // UNIFI_URL: in-cluster UniFi web UI
	Host         string   // UNIFI_HOST: Host header sent to UniFi
	Issuer       string   // OIDC_ISSUER
	ClientID     string   // OIDC_CLIENT_ID
	ClientSecret string   // OIDC_CLIENT_SECRET_FILE
	Scopes       []string // OIDC_SCOPES
	EmailClaim   string   // OIDC_EMAIL_CLAIM
	NameClaim    string   // OIDC_NAME_CLAIM
	GroupsClaim  string   // OIDC_GROUPS_CLAIM
	Group        string   // REQUIRED_GROUP
	// OIDC_REQUIRE_VERIFIED_EMAIL: default true, the token must carry email_verified=true
	RequireVerifiedEmail bool
	UniFiCertSHA256      []byte              // UNIFI_CERT_SHA256: optional pin of UniFi's certificate
	GatewayName          string              // GATEWAY_CERT_NAME
	Accounts             map[string]string   // ACCOUNTS_FILE: email -> UniFi username
	Source               string              // PASSWORD_SOURCE: files (default), kubernetes or vault
	SecretsDir           string              // PASSWORDS_DIR: one file per UniFi username
	PasswordsSecret      string              // PASSWORDS_SECRET, for PASSWORD_SOURCE=kubernetes
	Vault                secrets.VaultConfig // VAULT_*: used when PASSWORD_SOURCE=vault
	Provision            provision.Config    // PROVISION and friends
	Directory            directory.Config    // DIRECTORY and DIRECTORY_*
	CAFile               string              // ROOT_CA_FILE
	ClientCAFile         string              // CLIENT_CA_FILE: CA for gateway client certificates, default ROOT_CA_FILE
	CertFile             string              // TLS_CERT_FILE
	KeyFile              string              // TLS_KEY_FILE
	ListenAddr           string              // LISTEN_ADDR, default :8443
	HealthAddr           string              // HEALTH_ADDR, default :8081
}

// Load reads the settings through getenv and checks them.
func Load(getenv func(string) string) (*Config, error) {
	var missing []string
	req := func(k string) string {
		v := strings.TrimSpace(getenv(k))
		if v == "" {
			missing = append(missing, k)
		}
		return v
	}
	opt := func(k, def string) string {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return v
		}
		return def
	}
	c := &Config{
		ExternalURL:  strings.TrimSuffix(req("EXTERNAL_URL"), "/"),
		Upstream:     strings.TrimSuffix(req("UNIFI_URL"), "/"),
		Host:         req("UNIFI_HOST"),
		Issuer:       req("OIDC_ISSUER"),
		ClientID:     req("OIDC_CLIENT_ID"),
		Scopes:       strings.Fields(opt("OIDC_SCOPES", "openid email profile")),
		EmailClaim:   opt("OIDC_EMAIL_CLAIM", "email"),
		NameClaim:    opt("OIDC_NAME_CLAIM", "name"),
		GroupsClaim:  opt("OIDC_GROUPS_CLAIM", "groups"),
		Group:        opt("REQUIRED_GROUP", ""),
		GatewayName:  req("GATEWAY_CERT_NAME"),
		Source:       strings.ToLower(opt("PASSWORD_SOURCE", "files")),
		CAFile:       req("ROOT_CA_FILE"),
		ClientCAFile: opt("CLIENT_CA_FILE", strings.TrimSpace(getenv("ROOT_CA_FILE"))),
		CertFile:     req("TLS_CERT_FILE"),
		KeyFile:      req("TLS_KEY_FILE"),
		ListenAddr:   opt("LISTEN_ADDR", ":8443"),
		HealthAddr:   opt("HEALTH_ADDR", ":8081"),
	}
	insecure, err := flag(opt, "ALLOW_INSECURE_HTTP", false)
	if err != nil {
		return nil, err
	}
	if c.RequireVerifiedEmail, err = flag(opt, "OIDC_REQUIRE_VERIFIED_EMAIL", true); err != nil {
		return nil, err
	}
	if pin := strings.ReplaceAll(opt("UNIFI_CERT_SHA256", ""), ":", ""); pin != "" {
		if c.UniFiCertSHA256, err = hex.DecodeString(pin); err != nil || len(c.UniFiCertSHA256) != 32 {
			return nil, errors.New("UNIFI_CERT_SHA256 must be 64 hex characters")
		}
	}
	secretFile := req("OIDC_CLIENT_SECRET_FILE")
	accountsFile := opt("ACCOUNTS_FILE", "")
	switch c.Source {
	case "files":
		c.SecretsDir = req("PASSWORDS_DIR")
	case "kubernetes":
		c.PasswordsSecret = opt("PASSWORDS_SECRET", "phantasma-passwords")
	case "vault":
		c.Vault = secrets.VaultConfig{
			Addr:      strings.TrimSuffix(req("VAULT_ADDR"), "/"),
			Role:      req("VAULT_ROLE"),
			AuthMount: opt("VAULT_AUTH_MOUNT", "kubernetes"),
			KVMount:   opt("VAULT_KV_MOUNT", "secret"),
			Prefix:    strings.Trim(opt("VAULT_PATH_PREFIX", "phantasma"), "/"),
			JWTFile:   opt("VAULT_JWT_FILE", "/var/run/secrets/vault/token"),
		}
	default:
		return nil, fmt.Errorf("PASSWORD_SOURCE must be files, kubernetes or vault, got %q", c.Source)
	}
	if err := loadProvision(c, getenv, req, opt, insecure); err != nil {
		return nil, err
	}
	if accountsFile == "" && !c.Provision.Enabled {
		missing = append(missing, "ACCOUNTS_FILE")
	}
	if c.Group == "" && !c.Provision.Enabled {
		missing = append(missing, "REQUIRED_GROUP")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("missing required settings: %s", strings.Join(missing, ", "))
	}
	if !strings.HasPrefix(c.ExternalURL, "https://") {
		return nil, errors.New("EXTERNAL_URL must start with https://")
	}
	if !insecure && !strings.HasPrefix(c.Issuer, "https://") {
		return nil, errors.New("OIDC_ISSUER must start with https://, or set ALLOW_INSECURE_HTTP=true for testing")
	}
	if c.Source == "vault" && !strings.HasPrefix(c.Vault.Addr, "https://") {
		return nil, errors.New("VAULT_ADDR must start with https://")
	}

	secret, err := os.ReadFile(secretFile)
	if err != nil {
		return nil, fmt.Errorf("reading OIDC_CLIENT_SECRET_FILE: %w", err)
	}
	c.ClientSecret = strings.TrimSpace(string(secret))
	if c.ClientSecret == "" {
		return nil, errors.New("OIDC_CLIENT_SECRET_FILE is empty")
	}

	c.Accounts = map[string]string{}
	if accountsFile != "" {
		raw, err := os.ReadFile(accountsFile)
		if err != nil {
			return nil, fmt.Errorf("reading ACCOUNTS_FILE: %w", err)
		}
		if c.Accounts, err = parseAccounts(raw); err != nil {
			return nil, err
		}
	}
	if p := c.Provision; p.Enabled {
		for email, user := range c.Accounts {
			if user == p.AdminUser || strings.HasPrefix(user, p.Prefix) {
				return nil, fmt.Errorf("account for %q must not be the provisioner or start with PROVISION_PREFIX", email)
			}
		}
	}
	for _, f := range []string{c.CAFile, c.ClientCAFile, c.CertFile, c.KeyFile} {
		if _, err := os.Stat(f); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// flag reads a true/false setting.
func flag(opt func(string, string) string, key string, def bool) (bool, error) {
	switch strings.ToLower(opt(key, "")) {
	case "":
		return def, nil
	case "true", "1", "yes":
		return true, nil
	case "false", "0", "no":
		return false, nil
	}
	return false, fmt.Errorf("%s must be true or false", key)
}

func loadProvision(c *Config, getenv func(string) string, req func(string) string, opt func(string, string) string, insecure bool) error {
	switch strings.ToLower(opt("PROVISION", "false")) {
	case "false", "0", "no":
		return nil
	case "true", "1", "yes":
	default:
		return errors.New("PROVISION must be true or false")
	}
	if c.Source == "files" && c.SecretsDir != "" {
		if err := (secrets.Files{Dir: c.SecretsDir}).Writable(); err != nil {
			return err
		}
	}
	interval, err := time.ParseDuration(opt("RECONCILE_INTERVAL", "5m"))
	if err != nil || interval < time.Minute {
		return errors.New("RECONCILE_INTERVAL must be a duration of at least 1m")
	}
	maxRemovals, err := strconv.Atoi(opt("RECONCILE_MAX_REMOVALS", "100"))
	if err != nil || maxRemovals < 1 {
		return errors.New("RECONCILE_MAX_REMOVALS must be a whole number of at least 1")
	}
	var rules []provision.Rule
	if f := opt("ROLE_MAP_FILE", ""); f != "" {
		raw, err := os.ReadFile(f)
		if err != nil {
			return fmt.Errorf("reading ROLE_MAP_FILE: %w", err)
		}
		if rules, err = provision.ParseRoleMap(raw); err != nil {
			return err
		}
	} else {
		rules = []provision.Rule{{Group: req("REQUIRED_GROUP"), Role: opt("PROVISION_ROLE", "Network Admin")}}
	}
	dir, err := loadDirectory(req, opt, insecure)
	if err != nil {
		return err
	}
	owner := opt("OWNER_USERNAME", "")
	defMode := "deny"
	if owner != "" {
		defMode = "owner"
	}
	mode := strings.ToLower(opt("SUPER_ADMIN_MODE", defMode))
	webhook := opt("NOTIFY_WEBHOOK_URL", "")
	switch mode {
	case "owner":
		if owner == "" {
			return errors.New("SUPER_ADMIN_MODE=owner needs OWNER_USERNAME")
		}
	case "notify":
		if owner != "" {
			return errors.New("SUPER_ADMIN_MODE=notify does not use OWNER_USERNAME, remove it or choose owner")
		}
		for _, r := range rules {
			if strings.EqualFold(r.Role, "Super Admin") && r.FallbackRole == "" {
				return fmt.Errorf("rule for %q needs a fallbackRole with SUPER_ADMIN_MODE=notify", r.Group)
			}
		}
		if webhook != "" && !validURL(webhook, insecure) {
			return errors.New("NOTIFY_WEBHOOK_URL must be an https URL")
		}
	case "deny":
	default:
		return errors.New("SUPER_ADMIN_MODE must be owner, notify or deny")
	}
	c.Directory = dir
	c.Provision = provision.Config{
		Enabled:      true,
		Rules:        rules,
		OwnerUser:    owner,
		OwnerKey:     opt("OWNER_PASSWORD_KEY", owner),
		SuperMode:    mode,
		Webhook:      webhook,
		Prefix:       opt("PROVISION_PREFIX", "sso-"),
		AdminUser:    req("PROVISIONER_USERNAME"),
		Interval:     interval,
		MaxRemovals:  maxRemovals,
		ProvisionKey: opt("PROVISIONER_PASSWORD_KEY", strings.TrimSpace(getenv("PROVISIONER_USERNAME"))),
	}
	p := c.Provision
	if !unifi.ValidUsername.MatchString(p.Prefix+"x") || len(p.Prefix) < 3 {
		return errors.New("PROVISION_PREFIX needs at least 3 characters from letters, digits, '.', '_' and '-'")
	}
	if strings.HasPrefix(p.AdminUser, p.Prefix) || (owner != "" && strings.HasPrefix(owner, p.Prefix)) {
		return errors.New("PROVISIONER_USERNAME and OWNER_USERNAME must not start with PROVISION_PREFIX")
	}
	return nil
}

// validURL accepts https URLs, and http ones only with ALLOW_INSECURE_HTTP.
func validURL(raw string, insecure bool) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Host != "" && (u.Scheme == "https" || (insecure && u.Scheme == "http"))
}

func loadDirectory(req func(string) string, opt func(string, string) string, insecure bool) (directory.Config, error) {
	d := directory.Config{Kind: strings.ToLower(req("DIRECTORY"))}
	switch d.Kind {
	case "authentik":
		d.URL, d.TokenFile = req("DIRECTORY_URL"), req("DIRECTORY_TOKEN_FILE")
	case "keycloak":
		d.URL, d.Realm = req("DIRECTORY_URL"), req("DIRECTORY_REALM")
		d.ClientID, d.ClientSecretFile = req("DIRECTORY_CLIENT_ID"), req("DIRECTORY_CLIENT_SECRET_FILE")
	case "http":
		d.URL, d.TokenFile = req("DIRECTORY_URL"), opt("DIRECTORY_TOKEN_FILE", "")
	case "file":
		d.File = req("DIRECTORY_FILE")
	case "none", "":
	default:
		return d, errors.New("DIRECTORY must be authentik, keycloak, http, file or none")
	}
	d.URL = strings.TrimSuffix(d.URL, "/")
	if d.URL != "" && !validURL(d.URL, insecure) {
		return d, errors.New("DIRECTORY_URL must be an https URL")
	}
	return d, nil
}

func parseAccounts(raw []byte) (map[string]string, error) {
	var in map[string]string
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("ACCOUNTS_FILE is not a JSON object of email to username: %w", err)
	}
	out := make(map[string]string, len(in))
	for email, user := range in {
		if !unifi.ValidUsername.MatchString(user) || user == "." || user == ".." || strings.HasSuffix(user, secrets.SubSuffix) {
			return nil, fmt.Errorf("account for %q has an invalid UniFi username", email)
		}
		key := strings.ToLower(strings.TrimSpace(email))
		if !strings.Contains(key, "@") {
			return nil, fmt.Errorf("ACCOUNTS_FILE key %q is not an email address", email)
		}
		out[key] = user
	}
	return out, nil
}
