// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package provision

import (
	"strings"
	"testing"
)

// The hash suffix must be long enough that nobody can pick an address that lands on someone else's name.
func TestUsernameSuffixResistsCollisions(t *testing.T) {
	for _, email := range []string{"alice@example.test", strings.Repeat("x", 200) + "@example.test"} {
		name := UsernameFor("sso-", email)
		suffix := name[strings.LastIndex(name, "-")+1:]
		if len(suffix) < 16 {
			t.Fatalf("%s: %d hex characters (%d bits) of hash", name, len(suffix), 4*len(suffix))
		}
	}
	// alice@x4093870.test collides with alice@example.test at 24 bits.
	if UsernameFor("sso-", "alice@x4093870.test") == UsernameFor("sso-", "alice@example.test") {
		t.Fatal("known 24-bit collision still maps two people to one account")
	}
}
