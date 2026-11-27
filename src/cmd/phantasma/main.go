// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

// Command phantasma signs people in to a UniFi OS console through an OIDC provider.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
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
	unifiClient := unifi.NewClient
	if pin := cfg.UniFiCertSHA256; pin != nil {
		unifiClient = func() *http.Client { return unifi.NewPinnedClient(pin) }
	} else {
		slog.Warn("UNIFI_INSECURE_SKIP_VERIFY=true: UniFi's certificate is not checked")
	}
	publicRoots, err := server.LoadPublicPool(cfg.CAFile)
	if err != nil {
		return err
	}
	hookHTTP := &http.Client{Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: publicRoots, MinVersion: tls.VersionTLS12}}}
	prov, err := newProvisioner(cfg, passwords, idpHTTP, hookHTTP, unifiClient)
	if err != nil {
		return err
	}
	s, err := server.New(oidc.ClientContext(context.Background(), idpHTTP), cfg, unifiClient(), passwords, prov)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if prov != nil {
		if prov.HasDirectory() {
			go prov.Run(ctx)
		} else {
			slog.Warn("DIRECTORY=none: accounts of people who leave are not removed automatically")
		}
	}

	go func() {
		health := &http.Server{Addr: cfg.HealthAddr, ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: time.Minute,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })}
		slog.Error("health listener stopped", "err", health.ListenAndServe())
	}()

	clientRoots, err := server.LoadPool(cfg.ClientCAFile)
	if err != nil {
		return err
	}
	reloader := server.NewCertReloader(cfg.CertFile, cfg.KeyFile)
	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      2 * time.Minute, // a first sign-in makes several UniFi calls
		IdleTimeout:       2 * time.Minute,
		TLSConfig:         server.TLSConfig(clientRoots, cfg.GatewayName, reloader.Get),
	}
	slog.Info("listening", "addr", cfg.ListenAddr)
	failed := make(chan error, 1)
	go func() { failed <- srv.ListenAndServeTLS("", "") }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	slog.Info("shutting down")
	grace, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return srv.Shutdown(grace) // lets sign-ins in flight finish
}

// newProvisioner returns nil unless PROVISION=true.
func newProvisioner(cfg *config.Config, passwords secrets.Source, idpHTTP, hookHTTP *http.Client, unifiClient func() *http.Client) (*provision.Provisioner, error) {
	pc := cfg.Provision
	if !pc.Enabled {
		return nil, nil
	}
	store, ok := passwords.(secrets.Store)
	if !ok {
		return nil, errors.New("PROVISION needs a writable password store")
	}
	admin := func(user, key string) *unifi.Admins {
		return unifi.NewAdmins(cfg.Upstream, cfg.Host, user, unifiClient(),
			func(ctx context.Context) (string, error) { return store.Password(ctx, key) })
	}
	var owner *unifi.Admins
	if pc.OwnerUser != "" && pc.SuperMode == "owner" {
		owner = admin(pc.OwnerUser, pc.OwnerKey)
	}
	var notifier *provision.Notifier
	if pc.SuperMode == "notify" {
		notifier = provision.NewNotifier(pc.Webhook, hookHTTP)
	}
	var binds secrets.Store
	switch cfg.Source {
	case "vault":
		vc := cfg.Vault
		vc.Prefix = cfg.BindingsVaultPrefix
		binds = secrets.NewVault(vc, idpHTTP)
	case "kubernetes":
		ks, err := secrets.NewKubeSecret(cfg.BindingsSecret)
		if err != nil {
			return nil, err
		}
		binds = ks
	default:
		binds = secrets.Files{Dir: cfg.BindingsDir}
	}
	return provision.New(pc, store, secrets.NewBindings(binds, store), admin(pc.AdminUser, pc.ProvisionKey), owner, notifier,
		directory.New(cfg.Directory, idpHTTP)), nil
}
