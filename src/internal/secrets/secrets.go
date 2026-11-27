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

// SubSuffix marks the keys under which earlier versions kept bindings in the password
// store, as <username>.sub.
const SubSuffix = ".sub"

// ErrBoundElsewhere means the account is bound to a different OIDC subject.
var ErrBoundElsewhere = errors.New("account is bound to another identity")

// Bindings records which OIDC subject each UniFi account belongs to. It has its own
// store, so losing or resetting the passwords does not release the accounts.
type Bindings struct {
	store  Store
	legacy Store // password store holding entries from earlier versions, may be nil
}

// NewBindings keeps bindings in store. Entries found in legacy are moved over on first use.
func NewBindings(store, legacy Store) *Bindings { return &Bindings{store: store, legacy: legacy} }

// Subject returns the subject user is bound to, or an error wrapping fs.ErrNotExist.
func (b *Bindings) Subject(ctx context.Context, user string) (string, error) {
	sub, err := b.store.Password(ctx, user)
	if !errors.Is(err, fs.ErrNotExist) || b.legacy == nil {
		return sub, err
	}
	old, lerr := b.legacy.Password(ctx, user+SubSuffix)
	if lerr != nil {
		return "", lerr // missing in both, or the old store cannot be read
	}
	if err := b.store.SetPassword(ctx, user, old); err != nil {
		return "", err
	}
	return old, b.legacy.RemovePassword(ctx, user+SubSuffix)
}

// Bind ties user to sub.
func (b *Bindings) Bind(ctx context.Context, user, sub string) error {
	return b.store.SetPassword(ctx, user, sub)
}

// Remove forgets the binding of user, in both stores.
func (b *Bindings) Remove(ctx context.Context, user string) error {
	if b.legacy != nil {
		if err := b.legacy.RemovePassword(ctx, user+SubSuffix); err != nil {
			return err
		}
	}
	return b.store.RemovePassword(ctx, user)
}

// Check binds user to sub on first use and refuses any other subject afterwards.
func (b *Bindings) Check(ctx context.Context, user, sub string) error {
	bound, err := b.Subject(ctx, user)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return b.Bind(ctx, user, sub)
	case err != nil:
		return err
	case bound != sub:
		return ErrBoundElsewhere
	}
	return nil
}
