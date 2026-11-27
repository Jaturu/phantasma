// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

// Package testutil holds stand-ins shared by the tests of several packages.
package testutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// WriteFile writes data to dir/name and returns the path.
func WriteFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// CA is a throwaway certificate authority.
type CA struct {
	Cert *x509.Certificate
	key  *ecdsa.PrivateKey
	PEM  []byte
}

// NewCA creates a CA valid for one hour either side of now.
func NewCA(t *testing.T) *CA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &CA{Cert: cert, key: key, PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// Issue returns PEM cert and key for a leaf with the given DNS name and usage.
func (ca *CA) Issue(t *testing.T, name string, usage x509.ExtKeyUsage) ([]byte, []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
}

// MemStore is an in-memory password store.
type MemStore struct {
	mu sync.Mutex
	M  map[string]string
}

// NewMemStore returns a store holding the given passwords.
func NewMemStore(m map[string]string) *MemStore { return &MemStore{M: m} }

// Password returns the stored password for u.
func (s *MemStore) Password(_ context.Context, u string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if pw, ok := s.M[u]; ok {
		return pw, nil
	}
	return "", fmt.Errorf("no password for %s: %w", u, fs.ErrNotExist)
}

// SetPassword stores pw for u.
func (s *MemStore) SetPassword(_ context.Context, u, pw string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.M[u] = pw
	return nil
}

// RemovePassword forgets u.
func (s *MemStore) RemovePassword(_ context.Context, u string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.M, u)
	return nil
}

// FakeDir maps group name to member emails. A missing group is an error, like authentik.
type FakeDir struct {
	Groups map[string][]string
	Err    error
}

// Members returns the emails of group.
func (d FakeDir) Members(_ context.Context, group string) (map[string]bool, error) {
	if d.Err != nil {
		return nil, d.Err
	}
	emails, ok := d.Groups[group]
	if !ok {
		return nil, fmt.Errorf("group %q does not exist", group)
	}
	out := map[string]bool{}
	for _, e := range emails {
		out[e] = true
	}
	return out, nil
}
