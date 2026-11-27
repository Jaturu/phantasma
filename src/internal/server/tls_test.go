// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package server

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jaturu/phantasma/src/internal/testutil"
)

var write = testutil.WriteFile

func TestLoadPool(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadPool(write(t, dir, "ca.crt", testutil.NewCA(t).PEM)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPool(write(t, dir, "junk", []byte("junk"))); err == nil {
		t.Fatal("accepted a file with no certificates")
	}
	if _, err := LoadPool(filepath.Join(dir, "nope")); err == nil {
		t.Fatal("accepted a missing file")
	}
}

func TestCertReloader(t *testing.T) {
	dir := t.TempDir()
	ca := testutil.NewCA(t)
	crt1, key1 := ca.Issue(t, "one.test", x509.ExtKeyUsageServerAuth)
	r := NewCertReloader(write(t, dir, "tls.crt", crt1), write(t, dir, "tls.key", key1))
	got, err := r.Get(nil)
	if err != nil || got.Leaf.DNSNames[0] != "one.test" {
		t.Fatalf("first load: %v", err)
	}

	crt2, key2 := ca.Issue(t, "two.test", x509.ExtKeyUsageServerAuth)
	write(t, dir, "tls.crt", crt2)
	write(t, dir, "tls.key", key2)
	later := time.Now().Add(time.Minute)
	_ = os.Chtimes(r.certFile, later, later)
	if got, _ = r.Get(nil); got.Leaf.DNSNames[0] != "two.test" {
		t.Fatal("did not pick up the renewed certificate")
	}

	write(t, dir, "tls.key", []byte("half written"))
	later = later.Add(time.Minute)
	_ = os.Chtimes(r.certFile, later, later)
	if got, err = r.Get(nil); err != nil || got.Leaf.DNSNames[0] != "two.test" {
		t.Fatal("did not keep the last good pair during rotation")
	}

	if _, err := NewCertReloader(filepath.Join(dir, "nope"), "").Get(nil); err == nil {
		t.Fatal("accepted a missing certificate")
	}
}

// TestServerTLS runs a real TLS listener and checks which client certificates get through.
func TestServerTLS(t *testing.T) {
	dir := t.TempDir()
	ca := testutil.NewCA(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)
	srvCrt, srvKey := ca.Issue(t, "phantasma.test", x509.ExtKeyUsageServerAuth)
	reloader := NewCertReloader(write(t, dir, "s.crt", srvCrt), write(t, dir, "s.key", srvKey))

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = TLSConfig(roots, "gateway.example.test", reloader.Get)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	client := func(certPEM, keyPEM []byte) *http.Client {
		cfg := &tls.Config{RootCAs: roots, ServerName: "phantasma.test"}
		if certPEM != nil {
			pair, err := tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Certificates = []tls.Certificate{pair}
		}
		return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
	}
	gwCrt, gwKey := ca.Issue(t, "gateway.example.test", x509.ExtKeyUsageClientAuth)
	otherCrt, otherKey := ca.Issue(t, "other.example.test", x509.ExtKeyUsageClientAuth)
	foreignCrt, foreignKey := testutil.NewCA(t).Issue(t, "gateway.example.test", x509.ExtKeyUsageClientAuth)

	if resp, err := client(gwCrt, gwKey).Get(srv.URL); err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("gateway cert refused: %v", err)
	}
	for name, c := range map[string]*http.Client{
		"no client cert":         client(nil, nil),
		"same CA, other name":    client(otherCrt, otherKey),
		"gateway name, other CA": client(foreignCrt, foreignKey),
	} {
		if resp, err := c.Get(srv.URL); err == nil {
			resp.Body.Close()
			t.Fatalf("%s: request was accepted", name)
		}
	}
}

func TestCheckGateway(t *testing.T) {
	chain := func(names ...string) [][]*x509.Certificate {
		return [][]*x509.Certificate{{{DNSNames: names}}}
	}
	if err := checkGateway(chain("gateway.example.test"), "gateway.example.test"); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][][]*x509.Certificate{nil, chain(), chain("other.example.test")} {
		if checkGateway(c, "gateway.example.test") == nil {
			t.Fatal("accepted a certificate without the gateway name")
		}
	}
}

func TestLoadPublicPool(t *testing.T) {
	dir := t.TempDir()
	ca := testutil.NewCA(t)
	pool, err := LoadPublicPool(write(t, dir, "ca.crt", ca.PEM))
	if err != nil {
		t.Fatal(err)
	}
	crt, _ := ca.Issue(t, "hook.example.test", x509.ExtKeyUsageServerAuth)
	block, _ := pem.Decode(crt)
	leaf, _ := x509.ParseCertificate(block.Bytes)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "hook.example.test"}); err != nil {
		t.Fatalf("private CA missing from the public pool: %v", err)
	}
	if _, err := LoadPublicPool(filepath.Join(dir, "nope")); err == nil {
		t.Fatal("accepted a missing file")
	}
}
