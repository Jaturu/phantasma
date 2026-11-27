// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package server

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// LoadPool reads a PEM bundle of CA certificates.
func LoadPool(file string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no certificates found in %s", file)
	}
	return pool, nil
}

// LoadPublicPool returns the system roots plus the CAs in file, for public endpoints.
func LoadPublicPool(file string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	pool.AppendCertsFromPEM(pem)
	return pool, nil
}

// CertReloader serves the newest cert and key, so renewals need no restart.
type CertReloader struct {
	certFile, keyFile string
	mu                sync.Mutex
	cert              *tls.Certificate
	mod               time.Time
}

// NewCertReloader serves the pair in certFile and keyFile.
func NewCertReloader(certFile, keyFile string) *CertReloader {
	return &CertReloader{certFile: certFile, keyFile: keyFile}
}

// Get suits tls.Config.GetCertificate.
func (c *CertReloader) Get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	st, err := os.Stat(c.certFile)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cert == nil || st.ModTime().After(c.mod) {
		cert, err := tls.LoadX509KeyPair(c.certFile, c.keyFile)
		if err != nil {
			if c.cert != nil {
				return c.cert, nil // keep serving the last good pair mid-rotation
			}
			return nil, err
		}
		c.cert, c.mod = &cert, st.ModTime()
	}
	return c.cert, nil
}

// TLSConfig requires a client cert from the CA that also carries the gateway's DNS name.
func TLSConfig(roots *x509.CertPool, gatewayName string, getCert func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12, // Envoy upstreams default to TLS 1.2 max
		ClientAuth:     tls.RequireAndVerifyClientCert,
		ClientCAs:      roots,
		GetCertificate: getCert,
		// VerifyConnection also runs on resumed sessions.
		VerifyConnection: func(cs tls.ConnectionState) error {
			return checkGateway(cs.VerifiedChains, gatewayName)
		},
	}
}

func checkGateway(chains [][]*x509.Certificate, gatewayName string) error {
	for _, chain := range chains {
		if len(chain) > 0 {
			for _, n := range chain[0].DNSNames {
				if n == gatewayName {
					return nil
				}
			}
		}
	}
	return errors.New("client certificate is not the gateway's")
}
