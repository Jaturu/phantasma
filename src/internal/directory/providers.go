// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package directory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// authentik uses authentik's API with a token that can view users and groups.
type authentik struct {
	api, tokenFile string
	client         *http.Client
}

func (a authentik) Members(ctx context.Context, group string) (map[string]bool, error) {
	tok, err := readToken(a.tokenFile)
	if err != nil {
		return nil, err
	}
	var groups struct {
		Results []struct{ Name string } `json:"results"`
	}
	if _, err := getJSON(ctx, a.client, a.api+"/api/v3/core/groups/?name="+url.QueryEscape(group), tok, &groups); err != nil {
		return nil, err
	}
	if len(groups.Results) == 0 {
		return nil, fmt.Errorf("group %q does not exist", group)
	}
	out := map[string]bool{}
	for page, n := 1, 0; page > 0; n++ {
		if n >= maxPages {
			return nil, fmt.Errorf("group %q: more than %d pages", group, maxPages)
		}
		var res struct {
			Pagination struct {
				Next int `json:"next"`
			} `json:"pagination"`
			Results []struct {
				Email string `json:"email"`
			} `json:"results"`
		}
		q := fmt.Sprintf("%s/api/v3/core/users/?is_active=true&page_size=100&page=%d&groups_by_name=%s", a.api, page, url.QueryEscape(group))
		if _, err := getJSON(ctx, a.client, q, tok, &res); err != nil {
			return nil, err
		}
		for _, r := range res.Results {
			addEmail(out, r.Email)
		}
		next := res.Pagination.Next
		if next != 0 && next <= page {
			return nil, fmt.Errorf("group %q: paging does not advance", group)
		}
		page = next
	}
	return out, nil
}

// keycloak uses Keycloak's admin API through a client with service-account roles
// view-users and query-groups.
type keycloak struct {
	base, realm, clientID, secretFile string
	client                            *http.Client
}

func (k keycloak) token(ctx context.Context) (string, error) {
	secret, err := readToken(k.secretFile)
	if err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {k.clientID}, "client_secret": {secret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		k.base+"/realms/"+url.PathEscape(k.realm)+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := k.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, maxReply)).Decode(&out) != nil || out.AccessToken == "" {
		return "", fmt.Errorf("keycloak token request: status %d", resp.StatusCode)
	}
	return out.AccessToken, nil
}

func (k keycloak) Members(ctx context.Context, group string) (map[string]bool, error) {
	tok, err := k.token(ctx)
	if err != nil {
		return nil, err
	}
	admin := k.base + "/admin/realms/" + url.PathEscape(k.realm)
	var groups []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if _, err := getJSON(ctx, k.client, admin+"/groups?exact=true&search="+url.QueryEscape(group), tok, &groups); err != nil {
		return nil, err
	}
	id := ""
	for _, g := range groups {
		if g.Name == group {
			id = g.ID
		}
	}
	if id == "" {
		return nil, fmt.Errorf("group %q does not exist", group)
	}
	out := map[string]bool{}
	const page = 100
	for first := 0; ; first += page {
		if first >= maxPages*page {
			return nil, fmt.Errorf("group %q: more than %d pages", group, maxPages)
		}
		var users []struct {
			Email   string `json:"email"`
			Enabled bool   `json:"enabled"`
		}
		q := fmt.Sprintf("%s/groups/%s/members?first=%d&max=%d", admin, url.PathEscape(id), first, page)
		if _, err := getJSON(ctx, k.client, q, tok, &users); err != nil {
			return nil, err
		}
		for _, u := range users {
			if u.Enabled {
				addEmail(out, u.Email)
			}
		}
		if len(users) < page {
			return out, nil
		}
	}
}

// httpDir calls DIRECTORY_URL?group=<name>, which answers
// {"members": ["a@example.com", ...]} or 404 when the group does not exist.
type httpDir struct {
	url, tokenFile string
	client         *http.Client
}

func (h httpDir) Members(ctx context.Context, group string) (map[string]bool, error) {
	tok, err := readToken(h.tokenFile)
	if err != nil {
		return nil, err
	}
	sep := "?"
	if strings.Contains(h.url, "?") {
		sep = "&"
	}
	var res struct {
		Members *[]string `json:"members"`
	}
	status, err := getJSON(ctx, h.client, h.url+sep+"group="+url.QueryEscape(group), tok, &res)
	if status == http.StatusNotFound {
		return nil, fmt.Errorf("group %q does not exist", group)
	}
	if err != nil {
		return nil, err
	}
	if res.Members == nil {
		return nil, errors.New(`directory reply has no "members" list`)
	}
	out := map[string]bool{}
	for _, e := range *res.Members {
		addEmail(out, e)
	}
	return out, nil
}

// fileDir reads {"groups": {"name": ["a@example.com"]}} on every call,
// so any job that writes the file can keep it current.
type fileDir struct{ path string }

func (f fileDir) Members(_ context.Context, group string) (map[string]bool, error) {
	raw, err := os.ReadFile(f.path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Groups map[string][]string `json:"groups"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("DIRECTORY_FILE: %w", err)
	}
	emails, ok := doc.Groups[group]
	if !ok {
		return nil, fmt.Errorf("group %q does not exist", group)
	}
	out := map[string]bool{}
	for _, e := range emails {
		addEmail(out, e)
	}
	return out, nil
}
