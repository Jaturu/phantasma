// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package config

import "testing"

// Two keys that normalize to one email must be refused, not resolved by map order.
func TestDuplicateAccountKeysRefused(t *testing.T) {
	if _, err := parseAccounts([]byte(`{"Alice@example.test":"alice","alice@example.test":"mallory"}`)); err == nil {
		t.Fatal("accepted two entries for the same email")
	}
}

// Directories that list the email attribute cannot match another sign-in claim, so reconcile would remove everyone.
func TestCustomEmailClaimNeedsMatchingDirectory(t *testing.T) {
	for _, dir := range []string{"authentik", "keycloak"} {
		e := provisionEnv(t)
		e["OIDC_EMAIL_CLAIM"], e["OIDC_REQUIRE_VERIFIED_EMAIL"] = "upn", "false"
		if dir == "keycloak" {
			e["DIRECTORY"], e["DIRECTORY_REALM"], e["DIRECTORY_CLIENT_ID"], e["DIRECTORY_CLIENT_SECRET_FILE"] = "keycloak", "main", "phantasma", "/run/kc"
		}
		if _, err := load(e); err == nil {
			t.Fatalf("DIRECTORY=%s accepted OIDC_EMAIL_CLAIM=upn", dir)
		}
	}
}
