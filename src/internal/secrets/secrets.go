// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

// Package secrets stores the UniFi passwords that phantasma signs in with: as files,
// in a Kubernetes Secret, or in Vault.
package secrets

import (
	"context"
	"errors"
	"io/fs"
)

// Source returns the stored UniFi password for a username. A missing entry is an
// error wrapping fs.ErrNotExist, so callers can tell it from an unreachable store.
type Source interface {
	Password(ctx context.Context, user string) (string, error)
}

// Store is a Source that provisioning can also write to.
type Store interface {
	Source
	SetPassword(ctx context.Context, user, password string) error
	RemovePassword(ctx context.Context, user string) error
}

// SubSuffix is appended to a username to form the key that holds the OIDC subject
// the account is bound to.
const SubSuffix = ".sub"

// ErrBoundElsewhere means the account is bound to a different OIDC subject.
var ErrBoundElsewhere = errors.New("account is bound to another identity")

// CheckBinding binds user to sub on first use and refuses any other subject afterwards.
func CheckBinding(ctx context.Context, store Store, user, sub string) error {
	bound, err := store.Password(ctx, user+SubSuffix)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return store.SetPassword(ctx, user+SubSuffix, sub)
	case err != nil:
		return err
	case bound != sub:
		return ErrBoundElsewhere
	}
	return nil
}
