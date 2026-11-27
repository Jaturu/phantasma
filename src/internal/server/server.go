// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

// Package server runs the sign-in flow: OIDC with the identity provider, then a
// UniFi login whose session cookie is handed to the browser.
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/jaturu/phantasma/src/internal/config"
	"github.com/jaturu/phantasma/src/internal/directory"
	"github.com/jaturu/phantasma/src/internal/provision"
	"github.com/jaturu/phantasma/src/internal/secrets"
)

// The __Host- prefix stops other hosts under the same domain from planting this cookie.
// It requires Secure and Path=/.
const flowCookie = "__Host-phantasma_flow"

// Server handles /sso/ and /sso/callback.
type Server struct {
	cfg       *config.Config
	oidcCtx   context.Context // carries the HTTP client used for the OIDC provider
	oauth     *oauth2.Config
	verifier  *oidc.IDTokenVerifier
	unifi     *http.Client
	passwords secrets.Source
	prov      *provision.Provisioner // nil unless PROVISION=true
	bindings  *secrets.Bindings      // nil without provisioning, which brings the writable store
	bindMu    sync.Mutex
}

// New discovers the OIDC provider through the client in oidcCtx. prov may be nil.
func New(oidcCtx context.Context, cfg *config.Config, unifi *http.Client, passwords secrets.Source, prov *provision.Provisioner) (*Server, error) {
	provider, err := oidc.NewProvider(oidcCtx, cfg.Issuer)
	if err != nil {
		return nil, err
	}
	var bindings *secrets.Bindings
	if prov != nil {
		bindings = prov.Bindings()
	}
	return &Server{
		bindings: bindings,
		cfg:      cfg,
		oidcCtx:  oidcCtx,
		oauth: &oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  cfg.ExternalURL + "/sso/callback",
			Scopes:       cfg.Scopes,
		},
		verifier:  provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		unifi:     unifi,
		passwords: passwords,
		prov:      prov,
	}, nil
}

// Handler serves the sign-in routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /sso/{$}", s.start)
	mux.HandleFunc("GET /sso/callback", s.callback)
	return mux
}

// start sends the browser to the provider with fresh state, nonce and PKCE verifier.
func (s *Server) start(w http.ResponseWriter, r *http.Request) {
	state, nonce, pkce := rand.Text(), rand.Text(), oauth2.GenerateVerifier()
	w.Header().Set("Cache-Control", "no-store")
	http.SetCookie(w, &http.Cookie{Name: flowCookie, Value: state + "." + nonce + "." + pkce,
		Path: "/", MaxAge: 300, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, s.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(pkce)), http.StatusFound)
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	var parts []string
	if c, err := r.Cookie(flowCookie); err == nil {
		parts = strings.Split(c.Value, ".")
	}
	w.Header().Set("Cache-Control", "no-store")
	http.SetCookie(w, &http.Cookie{Name: flowCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: true})
	if len(parts) != 3 || r.URL.Query().Get("state") != parts[0] {
		http.Error(w, "sign-in expired, start again at /sso/", http.StatusBadRequest)
		return
	}

	tok, err := s.oauth.Exchange(s.oidcCtx, r.URL.Query().Get("code"), oauth2.VerifierOption(parts[2]))
	if err != nil {
		slog.Warn("code exchange failed", "err", err)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	rawID, _ := tok.Extra("id_token").(string)
	idt, err := s.verifier.Verify(s.oidcCtx, rawID) // signature, issuer, audience, expiry
	if err != nil || idt.Nonce != parts[1] {
		slog.Warn("rejected ID token", "err", err, "nonce_ok", err == nil && idt.Nonce == parts[1])
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var raw map[string]any
	if err := idt.Claims(&raw); err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	claims := readClaims(raw, s.cfg)
	if s.cfg.RequireVerifiedEmail && !claims.Verified {
		slog.Warn("email claim is not verified", "sub", idt.Subject)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if s.cfg.Group != "" && !slices.Contains(claims.Groups, s.cfg.Group) {
		slog.Warn("user not in required group", "sub", idt.Subject)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var rule *provision.Rule
	if s.prov != nil {
		rule = s.prov.RuleFor(claims.Groups)
	}
	if s.cfg.Group == "" && rule == nil { // hand-made accounts need a mapped group too
		slog.Warn("user in no mapped group", "sub", idt.Subject)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	email, ok := directory.NormalizeEmail(claims.Email)
	if !ok {
		slog.Warn("email claim has characters outside ASCII", "sub", idt.Subject)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.unifiLogin(w, r, email, claims.Name, idt.Subject, rule)
}

// checkBinding ties the UniFi account to the first OIDC subject that uses it.
func (s *Server) checkBinding(ctx context.Context, user, sub string) error {
	if s.bindings == nil {
		return nil
	}
	s.bindMu.Lock()
	defer s.bindMu.Unlock()
	return s.bindings.Check(ctx, user, sub)
}

func (s *Server) unifiLogin(w http.ResponseWriter, r *http.Request, email, name, sub string, rule *provision.Rule) {
	user, ok := s.cfg.Accounts[email] // hand-made accounts take precedence
	switch {
	case ok:
	case s.prov != nil && rule != nil && email != "":
		var err error
		user, err = s.prov.Ensure(r.Context(), email, name, sub, rule)
		if errors.Is(err, secrets.ErrBoundElsewhere) {
			slog.Warn("account is bound to another identity", "email", email, "sub", sub)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		} else if errors.Is(err, provision.ErrUnbound) {
			slog.Error("account needs an administrator: delete it in UniFi or set PROVISION_ALLOW_REBIND", "email", email, "sub", sub, "err", err)
			http.Error(w, "Your UniFi account has to be restored by an administrator before you can sign in.", http.StatusForbidden)
			return
		} else if errors.Is(err, provision.ErrNeedsOwner) {
			slog.Warn("sign-in waits on the UniFi owner", "email", email, "err", err)
			http.Error(w, "Your UniFi account needs a change only the UniFi owner can make. "+
				"An administrator has to complete it before you can sign in.", http.StatusForbidden)
			return
		} else if err != nil {
			slog.Error("provisioning failed", "email", email, "err", err)
			http.Error(w, "could not prepare a UniFi account", http.StatusBadGateway)
			return
		}
	default:
		slog.Warn("no UniFi account mapped", "email", email)
		http.Error(w, "no UniFi account for this user", http.StatusForbidden)
		return
	}
	if err := s.checkBinding(r.Context(), user, sub); errors.Is(err, secrets.ErrBoundElsewhere) {
		slog.Warn("account is bound to another identity", "email", email, "user", user, "sub", sub)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	} else if err != nil {
		slog.Error("identity binding unavailable", "user", user, "err", err)
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	pw, err := s.passwords.Password(r.Context(), user)
	if err != nil {
		slog.Error("stored password unavailable", "user", user, "source", s.cfg.Source, "err", err)
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	body, _ := json.Marshal(map[string]any{
		"username": user, "password": pw, "rememberMe": true,
	})
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, s.cfg.Upstream+"/api/auth/login", bytes.NewReader(body))
	if err != nil {
		http.Error(w, "server error", http.StatusInternalServerError)
		return
	}
	req.Host = s.cfg.Host
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.unifi.Do(req)
	if err != nil {
		slog.Error("UniFi unreachable", "user", user, "err", err)
		http.Error(w, "UniFi unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	var tokens []string
	for _, sc := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(sc, "TOKEN=") {
			tokens = append(tokens, sc)
		}
	}
	if resp.StatusCode != http.StatusOK || len(tokens) == 0 {
		// 429 means UniFi locked this account after repeated bad passwords.
		slog.Warn("UniFi refused login", "user", user, "status", resp.StatusCode)
		http.Error(w, "UniFi login failed", http.StatusBadGateway)
		return
	}
	for _, sc := range tokens {
		w.Header().Add("Set-Cookie", sc)
	}
	slog.Info("signed in", "email", email, "user", user)
	http.Redirect(w, r, "/", http.StatusFound) // fixed target, no open redirect
}

type userClaims struct {
	Email, Name string
	Verified    bool // email_verified, as a boolean or the string "true"
	Groups      []string
}

// readClaims takes email, name and groups from the configured claim names.
// Groups may be a list or a single string, as providers differ.
func readClaims(raw map[string]any, cfg *config.Config) userClaims {
	str := func(k string) string { v, _ := raw[k].(string); return v }
	c := userClaims{Email: str(cfg.EmailClaim), Name: str(cfg.NameClaim)}
	// email_verified describes the email claim only, so it does not vouch for another one.
	c.Verified = cfg.EmailClaim == "email" && (raw["email_verified"] == true || raw["email_verified"] == "true")
	switch g := raw[cfg.GroupsClaim].(type) {
	case []any:
		for _, v := range g {
			if s, ok := v.(string); ok {
				c.Groups = append(c.Groups, s)
			}
		}
	case string:
		c.Groups = []string{g}
	}
	return c
}
