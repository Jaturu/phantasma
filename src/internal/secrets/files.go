// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package secrets

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Files keeps one file per username in Dir. It is read-only when mounted from a
// Kubernetes Secret, and writable on a plain volume, for example under Docker Compose.
type Files struct{ Dir string }

// Password reads the file for user.
func (f Files) Password(_ context.Context, user string) (string, error) {
	pw, err := os.ReadFile(filepath.Join(f.Dir, user))
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(pw), "\r\n"), nil
}

// SetPassword replaces the file for user atomically, so readers never see half a password.
func (f Files) SetPassword(_ context.Context, user, password string) error {
	tmp, err := os.CreateTemp(f.Dir, ".tmp-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(password); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(f.Dir, user))
}

// RemovePassword deletes the file for user. A missing file is not an error.
func (f Files) RemovePassword(_ context.Context, user string) error {
	err := os.Remove(filepath.Join(f.Dir, user))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Writable reports whether provisioning can store passwords in this directory.
func (f Files) Writable() error {
	tmp, err := os.CreateTemp(f.Dir, ".probe-")
	if err != nil {
		return fmt.Errorf("PASSWORDS_DIR is not writable, as with a mounted Secret. Use a writable volume, kubernetes or vault: %w", err)
	}
	tmp.Close()
	return os.Remove(tmp.Name())
}
