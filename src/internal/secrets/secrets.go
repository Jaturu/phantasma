// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

// Package secrets stores the UniFi passwords that phantasma signs in with: as files,
// in a Kubernetes Secret, or in Vault.
package secrets

import "context"

// Source returns the stored UniFi password for a username.
type Source interface {
	Password(ctx context.Context, user string) (string, error)
}

// Store is a Source that provisioning can also write to.
type Store interface {
	Source
	SetPassword(ctx context.Context, user, password string) error
	RemovePassword(ctx context.Context, user string) error
}
