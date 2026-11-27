// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package secrets

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// KubeSecret keeps one key per username in a Secret, through the Kubernetes API.
// Reads go to the API too, so a new password is usable at once.
type KubeSecret struct {
	apiServer, namespace, name string
	tokenFile                  string
	client                     *http.Client
}

const saDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// NewKubeSecret uses the Secret name in the pod's own namespace, with the pod's
// service account.
func NewKubeSecret(name string) (*KubeSecret, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("PASSWORD_SOURCE=kubernetes needs to run inside a cluster")
	}
	ns, err := os.ReadFile(saDir + "/namespace")
	if err != nil {
		return nil, fmt.Errorf("service account not mounted: %w", err)
	}
	ca, err := os.ReadFile(saDir + "/ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	return &KubeSecret{
		apiServer: "https://" + net.JoinHostPort(host, port),
		namespace: strings.TrimSpace(string(ns)),
		name:      name,
		tokenFile: saDir + "/token",
		client: &http.Client{Timeout: 10 * time.Second,
			Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

func (k *KubeSecret) url() string {
	return k.apiServer + "/api/v1/namespaces/" + k.namespace + "/secrets/" + k.name
}

func (k *KubeSecret) do(ctx context.Context, method, contentType string, body []byte) (*http.Response, error) {
	tok, err := os.ReadFile(k.tokenFile) // reread: kubelet rotates it
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, k.url(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return k.client.Do(req)
}

// Password reads the key for user from the Secret.
func (k *KubeSecret) Password(ctx context.Context, user string) (string, error) {
	resp, err := k.do(ctx, http.MethodGet, "", nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("reading Secret %s: status %d", k.name, resp.StatusCode)
	}
	var s struct {
		Data map[string]string `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&s); err != nil {
		return "", err
	}
	enc, ok := s.Data[user]
	if !ok {
		return "", fmt.Errorf("no key %q in Secret %s: %w", user, k.name, fs.ErrNotExist)
	}
	pw, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(pw), "\r\n"), nil
}

func (k *KubeSecret) patch(ctx context.Context, user string, value any) error {
	body, _ := json.Marshal(map[string]any{"data": map[string]any{user: value}})
	resp, err := k.do(ctx, http.MethodPatch, "application/merge-patch+json", body)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("updating Secret %s: status %d", k.name, resp.StatusCode)
	}
	return nil
}

// SetPassword sets the key for user.
func (k *KubeSecret) SetPassword(ctx context.Context, user, password string) error {
	return k.patch(ctx, user, base64.StdEncoding.EncodeToString([]byte(password)))
}

// RemovePassword deletes the key for user.
func (k *KubeSecret) RemovePassword(ctx context.Context, user string) error {
	return k.patch(ctx, user, nil) // merge patch null deletes the key
}
