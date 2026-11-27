// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jaturu

package testutil

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// FakeUniFi mimics UniFi OS's login and users API, including who may touch Super Admins.
// Its owner is "owner" with password "owner-pw", its provisioning Super Admin is
// "provisioner" with "prov-pw", and "jdoe" is a hand-made Network Admin.
type FakeUniFi struct {
	Srv             *httptest.Server
	mu              sync.Mutex
	Users           map[string]*FakeAccount // by id
	groups          map[string]*fakeGroup   // by id
	Logins          int
	ExpireOnce      bool // next users-API call answers 401
	FailCreate      bool
	FailSetPassword bool
	IgnorePaging    bool // answer every page with the whole list
	nextID          int
}

// FakeAccount is one admin of a FakeUniFi. Role holds a role ID: super, net or view.
type FakeAccount struct {
	ID, Username, Password, Role string
	Active                       bool
}

type fakeGroup struct {
	name    string
	members map[string]bool
}

var fakeRoles = []map[string]string{
	{"unique_id": "owner-role", "name": "Owner", "system_key": "owner"},
	{"unique_id": "super", "name": "Super Admin", "system_key": "super_administrator"},
	{"unique_id": "net", "name": "Network Admin"},
	{"unique_id": "view", "name": "Network Viewer"},
}

// NewFakeUniFi starts a FakeUniFi that stops when the test ends.
func NewFakeUniFi(t *testing.T) *FakeUniFi {
	t.Helper()
	f := &FakeUniFi{Users: map[string]*FakeAccount{}, groups: map[string]*fakeGroup{}}
	f.Users["owner"] = &FakeAccount{ID: "owner", Username: "owner", Password: "owner-pw", Role: "owner-role", Active: true}
	f.Users["prov"] = &FakeAccount{ID: "prov", Username: "provisioner", Password: "prov-pw", Role: "super", Active: true}
	f.Users["manual"] = &FakeAccount{ID: "manual", Username: "jdoe", Role: "net", Active: true}
	f.Srv = httptest.NewTLSServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Srv.Close)
	return f
}

func (f *FakeUniFi) reply(w http.ResponseWriter, codeS string, data any) {
	_ = json.NewEncoder(w).Encode(map[string]any{"codeS": codeS, "data": data})
}

func roleObj(id string) map[string]string {
	for _, r := range fakeRoles {
		if r["unique_id"] == id {
			return r
		}
	}
	return nil
}

func (f *FakeUniFi) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/api/auth/login" {
		var in struct{ Username, Password string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		for _, u := range f.Users {
			if u.Username == in.Username && u.Password == in.Password && u.Active {
				f.Logins++
				w.Header().Set("X-Updated-Csrf-Token", "csrf-1")
				http.SetCookie(w, &http.Cookie{Name: "TOKEN", Value: "session-" + in.Username, Path: "/"})
				return
			}
		}
		w.WriteHeader(http.StatusForbidden)
		return
	}
	c, err := r.Cookie("TOKEN")
	actor := strings.TrimPrefix(func() string {
		if err != nil {
			return ""
		}
		return c.Value
	}(), "session-")
	if (actor != "provisioner" && actor != "owner") || r.Header.Get("X-Csrf-Token") != "csrf-1" || f.ExpireOnce {
		f.ExpireOnce = false
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	isOwner := actor == "owner"
	deny := func() { f.reply(w, "CODE_UNAUTHORIZED", nil) }
	path := strings.TrimPrefix(r.URL.Path, "/proxy/users/api")
	userID := strings.Split(strings.TrimPrefix(path, "/v2/user/"), "/")[0]
	switch {
	case r.Method == http.MethodGet && path == "/v2/custom_roles":
		f.reply(w, "SUCCESS", fakeRoles)
	case r.Method == http.MethodGet && path == "/v2/users/admin/uos":
		var out []map[string]any
		for _, id := range sortedKeys(f.Users) {
			u := f.Users[id]
			out = append(out, map[string]any{"unique_id": u.ID, "username": u.Username, "roles": []map[string]string{roleObj(u.Role)}})
		}
		f.reply(w, "SUCCESS", page(r, out, f.IgnorePaging))
	case r.Method == http.MethodPost && path == "/v2/user":
		var in struct {
			U     string `json:"username"`
			P     string `json:"password"`
			R     string `json:"role_id"`
			Local bool   `json:"only_local_account"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if f.FailCreate || (in.R == "super" && !isOwner) || !in.Local {
			deny()
			return
		}
		for _, u := range f.Users {
			if u.Username == in.U {
				f.reply(w, "CODE_ADMIN_USERNAME_EXIST", nil)
				return
			}
		}
		f.nextID++
		id := fmt.Sprintf("id-%d", f.nextID)
		f.Users[id] = &FakeAccount{ID: id, Username: in.U, Password: in.P, Role: in.R, Active: true}
		f.reply(w, "SUCCESS", map[string]string{"unique_id": id, "username": in.U})
	case strings.HasPrefix(path, "/v2/user/") && f.Users[userID] != nil && f.Users[userID].Role == "super" && !isOwner:
		deny() // only the owner may change a Super Admin
	case r.Method == http.MethodPut && strings.HasSuffix(path, "/role"):
		var in struct {
			RoleID string `json:"role_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.RoleID == "super" && !isOwner {
			deny()
			return
		}
		f.Users[userID].Role = in.RoleID
		f.reply(w, "SUCCESS", nil)
	case r.Method == http.MethodPut && strings.HasSuffix(path, "/deactivate"):
		f.Users[userID].Active = false
		f.reply(w, "SUCCESS", nil)
	case r.Method == http.MethodPut && strings.HasPrefix(path, "/v2/user/"):
		if f.FailSetPassword {
			f.reply(w, "CODE_SERVER_ERROR", nil)
			return
		}
		var in struct{ Password string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.Users[userID].Password = in.Password
		f.reply(w, "SUCCESS", nil)
	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/v2/user/"):
		if u := f.Users[userID]; u == nil || u.Active {
			f.reply(w, "CODE_ADMIN_CANNOT_DELETE_ACTIVE_ADMINISTRATOR", nil)
			return
		}
		delete(f.Users, userID)
		f.reply(w, "SUCCESS", nil)
	case r.Method == http.MethodGet && path == "/v2/user_groups":
		var out []map[string]string
		for id, g := range f.groups {
			out = append(out, map[string]string{"unique_id": id, "name": g.name})
		}
		f.reply(w, "SUCCESS", out)
	case r.Method == http.MethodPost && path == "/v2/user_group":
		var in struct{ Name string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		id := "g-" + in.Name
		f.groups[id] = &fakeGroup{name: in.Name, members: map[string]bool{}}
		f.reply(w, "SUCCESS", map[string]string{"unique_id": id, "name": in.Name})
	case strings.HasPrefix(path, "/v2/user_group/"):
		parts := strings.Split(strings.TrimPrefix(path, "/v2/user_group/"), "/")
		g := f.groups[parts[0]]
		if g == nil {
			f.reply(w, "CODE_NOT_FOUND", nil)
			return
		}
		var ids []string
		_ = json.NewDecoder(r.Body).Decode(&ids)
		switch {
		case r.Method == http.MethodGet && parts[1] == "users":
			var out []map[string]string
			for _, id := range sortedKeys(g.members) {
				out = append(out, map[string]string{"unique_id": id})
			}
			f.reply(w, "SUCCESS", page(r, out, f.IgnorePaging))
		case len(parts) == 3 && parts[2] == "delete":
			for _, id := range ids {
				delete(g.members, id)
			}
			f.reply(w, "SUCCESS", nil)
		default:
			for _, id := range ids {
				g.members[id] = true
			}
			f.reply(w, "SUCCESS", nil)
		}
	default:
		http.NotFound(w, r)
	}
}

// ByName returns the account with this username, or nil.
func (f *FakeUniFi) ByName(name string) *FakeAccount {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.Users {
		if u.Username == name {
			return u
		}
	}
	return nil
}

// InGroup reports whether the named user is a member of the named group.
func (f *FakeUniFi) InGroup(group, user string) bool {
	acct := f.ByName(user)
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, g := range f.groups {
		if g.name == group && acct != nil {
			return g.members[acct.ID]
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// page cuts a list by the page_num and page_size query parameters.
func page[T any](r *http.Request, all []T, ignore bool) []T {
	num, _ := strconv.Atoi(r.URL.Query().Get("page_num"))
	size, _ := strconv.Atoi(r.URL.Query().Get("page_size"))
	if ignore || num < 1 || size < 1 {
		return all
	}
	start := min((num-1)*size, len(all))
	return all[start:min(start+size, len(all))]
}
