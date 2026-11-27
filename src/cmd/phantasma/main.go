// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

// Command phantasma signs people in to a UniFi OS console through an OIDC provider.
package main

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/jaturu/phantasma/src/internal/config"
	"github.com/jaturu/phantasma/src/internal/directory"
	"github.com/jaturu/phantasma/src/internal/provision"
	"github.com/jaturu/phantasma/src/internal/secrets"
	"github.com/jaturu/phantasma/src/internal/server"
	"github.com/jaturu/phantasma/src/internal/unifi"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	if err := run(); err != nil {
		slog.Error("exiting", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	roots, err := server.LoadPool(cfg.CAFile)
	if err != nil {
		return err
	}
	idpHTTP := &http.Client{Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}
	var passwords secrets.Source
	switch cfg.Source {
	case "vault":
		passwords = secrets.NewVault(cfg.Vault, idpHTTP) // same root CA as the OIDC provider
	case "kubernetes":
		if passwords, err = secrets.NewKubeSecret(cfg.PasswordsSecret); err != nil {
			return err
		}
	default:
		passwords = secrets.Files{Dir: cfg.SecretsDir}
	}
	slog.Info("password source", "source", cfg.Source, "provisioning", cfg.Provision.Enabled)
	prov := newProvisioner(cfg, passwords, idpHTTP)
	s, err := server.New(oidc.ClientContext(context.Background(), idpHTTP), cfg, unifi.NewClient(), passwords, prov)
	if err != nil {
		return err
	}
	if prov != nil {
		if prov.HasDirectory() {
			go prov.Run(context.Background())
		} else {
			slog.Warn("DIRECTORY=none: accounts of people who leave are not removed automatically")
		}
	}

	go func() {
		health := &http.Server{Addr: cfg.HealthAddr, ReadHeaderTimeout: 5 * time.Second,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })}
		slog.Error("health listener stopped", "err", health.ListenAndServe())
	}()

	reloader := server.NewCertReloader(cfg.CertFile, cfg.KeyFile)
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         server.TLSConfig(roots, cfg.GatewayName, reloader.Get),
	}
	slog.Info("listening", "addr", cfg.ListenAddr)
	return srv.ListenAndServeTLS("", "")
}

// newProvisioner returns nil unless PROVISION=true.
func newProvisioner(cfg *config.Config, passwords secrets.Source, idpHTTP *http.Client) *provision.Provisioner {
	pc := cfg.Provision
	if !pc.Enabled {
		return nil
	}
	store := passwords.(secrets.Store) // config only allows writable sources here
	admin := func(user, key string) *unifi.Admins {
		return unifi.NewAdmins(cfg.Upstream, cfg.Host, user, unifi.NewClient(),
			func(ctx context.Context) (string, error) { return store.Password(ctx, key) })
	}
	var owner *unifi.Admins
	if pc.OwnerUser != "" && pc.SuperMode == "owner" {
		owner = admin(pc.OwnerUser, pc.OwnerKey)
	}
	var notifier *provision.Notifier
	if pc.SuperMode == "notify" {
		notifier = provision.NewNotifier(pc.Webhook, idpHTTP)
	}
	return provision.New(pc, store, admin(pc.AdminUser, pc.ProvisionKey), owner, notifier,
		directory.New(cfg.Directory, idpHTTP))
}
