// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package provision

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Rule maps one identity-provider group to a UniFi role and UniFi user groups.
type Rule struct {
	Group       string   `json:"group"`
	Role        string   `json:"role"`
	UniFiGroups []string `json:"unifiGroups,omitempty"`
	// FallbackRole is used with SUPER_ADMIN_MODE=notify: the account is created with it
	// and a person is asked to promote it to Role.
	FallbackRole string `json:"fallbackRole,omitempty"`
}

// Config holds the provisioning settings.
type Config struct {
	Enabled      bool          // PROVISION
	Rules        []Rule        // ROLE_MAP_FILE, or one rule from REQUIRED_GROUP and PROVISION_ROLE
	Prefix       string        // PROVISION_PREFIX: marks accounts this service owns
	AdminUser    string        // PROVISIONER_USERNAME
	ProvisionKey string        // PROVISIONER_PASSWORD_KEY
	OwnerUser    string        // OWNER_USERNAME: optional, needed only for Super Admin rules
	OwnerKey     string        // OWNER_PASSWORD_KEY
	SuperMode    string        // SUPER_ADMIN_MODE: owner, notify or deny
	Webhook      string        // NOTIFY_WEBHOOK_URL
	Interval     time.Duration // RECONCILE_INTERVAL
	MaxRemovals  int           // RECONCILE_MAX_REMOVALS: accounts one run may remove, 0 for no limit
	AllowRebind  bool          // PROVISION_ALLOW_REBIND: repair accounts that lost password and binding
}

// RuleFor returns the first rule whose group the person is in, in file order.
func RuleFor(rules []Rule, groups []string) *Rule {
	for i := range rules {
		if slices.Contains(groups, rules[i].Group) {
			return &rules[i]
		}
	}
	return nil
}

// ParseRoleMap reads a ROLE_MAP_FILE.
func ParseRoleMap(raw []byte) ([]Rule, error) {
	var m struct {
		Rules []Rule `json:"rules"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("ROLE_MAP_FILE: %w", err)
	}
	if len(m.Rules) == 0 {
		return nil, errors.New("ROLE_MAP_FILE has no rules")
	}
	seen := map[string]bool{}
	for _, r := range m.Rules {
		if r.Group == "" || r.Role == "" {
			return nil, errors.New("every ROLE_MAP_FILE rule needs a group and a role")
		}
		if seen[r.Group] {
			return nil, fmt.Errorf("group %q appears twice in ROLE_MAP_FILE", r.Group)
		}
		seen[r.Group] = true
	}
	return m.Rules, nil
}
