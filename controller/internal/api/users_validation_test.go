package api

import (
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestUserRoles(t *testing.T) {
	for _, tc := range []struct {
		name, role string
		status     int
	}{
		{"Admin", "admin", 201},
		{"Operator", "operator", 201},
		{"Viewer", "viewer", 201},
		{"Unknown", "legacy-x", 400},
		{"Space", "admin ", 400},
		{"Empty", "", 201},
		{"Omitted", "", 201},
	} {
		t.Run("Create/"+tc.name, func(t *testing.T) {
			s := dao13bAuditFixture(t)
			fields := map[string]string{"username": "new", "password": dao13bPassword}
			if tc.name != "Omitted" {
				fields["role"] = tc.role
			}
			body, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			w := dao13bRequest(dao13bRouter(s), "POST", "/api/users", string(body), "apikey", "", nil)
			dao13bWantStatus(t, w, tc.status)
			if tc.status == 400 {
				q0Equal(t, "creates", s.users.createCalls, 0)
				q0Equal(t, "audits", len(s.audit.rows), 0)
				return
			}
			q0Equal(t, "creates", s.users.createCalls, 1)
			wantRole := tc.role
			if wantRole == "" {
				wantRole = "viewer"
			}
			q0Equal(t, "stored role", s.users.created[0].Role, wantRole)
		})
	}
	for _, tc := range []struct {
		name, body, wantRole string
		status               int
	}{
		{"Unknown", `{"role":"other","enabled":false}`, "legacy-x", 400},
		{"Space", `{"role":"admin ","enabled":false}`, "legacy-x", 400},
		{"LegacySpace", `{"role":"legacy-x ","enabled":false}`, "legacy-x", 400},
		{"LegacyExplicit", `{"role":"legacy-x","enabled":false}`, "legacy-x", 200},
		{"LegacyOmitted", `{"enabled":false}`, "legacy-x", 200},
		{"LegacyEmpty", `{"role":"","enabled":false}`, "legacy-x", 200},
		{"Admin", `{"role":"admin","enabled":false}`, "admin", 200},
		{"Operator", `{"role":"operator","enabled":false}`, "operator", 200},
		{"Viewer", `{"role":"viewer","enabled":false}`, "viewer", 200},
		{"MissingUser", `{"role":"other","password":"x"}`, "", 404},
	} {
		t.Run("Update/"+tc.name, func(t *testing.T) {
			s := dao13bAuditFixture(t)
			user := s.users.rows[5]
			user.Role = "legacy-x"
			s.users.rows[5] = user
			if tc.status == 404 {
				delete(s.users.rows, 5)
			}
			w := dao13bRequest(dao13bRouter(s), "PUT", "/api/users/5", tc.body, "apikey", "", nil)
			dao13bWantStatus(t, w, tc.status)
			q0Equal(t, "lookups", s.users.getCalls, 1)
			if tc.status != 200 {
				q0Equal(t, "updates", s.users.updateCalls, 0)
				q0Equal(t, "audits", len(s.audit.rows), 0)
				return
			}
			q0Equal(t, "updates", s.users.updateCalls, 1)
			q0Equal(t, "stored role", s.users.rows[5].Role, tc.wantRole)
			q0Equal(t, "enabled", s.users.rows[5].Enabled, false)
		})
	}
}

func TestUserPasswordBytes(t *testing.T) {
	const passwordRequired = "Key: 'Password' Error:Field validation for 'Password' failed on the 'required' tag"
	const usernameRequired = "Key: 'Username' Error:Field validation for 'Username' failed on the 'required' tag"
	for _, tc := range []struct{ name, body, wantError string }{
		{"Omitted", `{"username":"new","role":"viewer"}`, passwordRequired},
		{"MissingBoth", `{}`, usernameRequired + "\n" + passwordRequired},
	} {
		t.Run("POST/"+tc.name, func(t *testing.T) {
			s := dao13bAuditFixture(t)
			w := dao13bRequest(dao13bRouter(s), "POST", "/api/users", tc.body, "apikey", "", nil)
			dao13bWantStatus(t, w, 400)
			q0Equal(t, "error", q0JSON(t, w.Body.Bytes())["error"], tc.wantError)
			q0Equal(t, "writes", s.users.createCalls+s.users.updateCalls+s.users.deleteCalls, 0)
			q0Equal(t, "audits", len(s.audit.rows), 0)
		})
	}
	for _, method := range []string{"POST", "PUT"} {
		for _, tc := range []struct {
			name, input string
			valid       bool
		}{
			{"Bytes7", strings.Repeat("a", 7), false},
			{"Bytes8", strings.Repeat("a", 8), true},
			{"Bytes72", strings.Repeat("a", 72), true},
			{"Bytes73", strings.Repeat("a", 73), false},
			{"UTF8Bytes8", "界界ab", true},
			{"UTF8Bytes72", strings.Repeat("界", 24), true},
			{"UTF8Bytes73", strings.Repeat("界", 24) + "a", false},
			{"Padded", " abcdef ", method == "POST"},
			{"Padded72", "\t" + strings.Repeat("a", 72) + "\n", method == "PUT"},
			{"Trimmed", "  abcdefgh  ", true},
			{"Whitespace", " \t\n ", method == "PUT"},
			{"Empty", "", method == "PUT"},
		} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				s := dao13bAuditFixture(t)
				old := s.users.rows[5].Password
				path, wantStatus := "/api/users", 201
				fields := map[string]string{"password": tc.input}
				wantPassword := tc.input
				if method == "PUT" {
					path, wantStatus = "/api/users/5", 200
					wantPassword = strings.TrimSpace(tc.input)
				} else {
					fields["username"], fields["role"] = "new", "viewer"
				}
				body, err := json.Marshal(fields)
				if err != nil {
					t.Fatal(err)
				}
				w := dao13bRequest(dao13bRouter(s), method, path, string(body), "apikey", "", nil)
				if !tc.valid {
					dao13bWantStatus(t, w, 400)
					wantError := "password must be 8-72 bytes"
					if method == "POST" && tc.input == "" {
						wantError = passwordRequired
					}
					q0Equal(t, "error", q0JSON(t, w.Body.Bytes())["error"], wantError)
					q0Equal(t, "writes", s.users.createCalls+s.users.updateCalls+s.users.deleteCalls, 0)
					q0Equal(t, "audits", len(s.audit.rows), 0)
					return
				}
				dao13bWantStatus(t, w, wantStatus)
				q0Equal(t, "audits", len(s.audit.rows), 1)
				var hash string
				if method == "POST" {
					q0Equal(t, "creates", s.users.createCalls, 1)
					hash = s.users.created[0].Password
				} else {
					q0Equal(t, "updates", s.users.updateCalls, 1)
					hash = s.users.rows[5].Password
					q0Equal(t, "password_changed", dao13bDiff(t, s.audit.rows[0])["new"]["password_changed"], wantPassword != "")
					if wantPassword == "" {
						if hash != old {
							t.Error("empty update changed the stored hash")
						}
						return
					}
				}
				if bcrypt.CompareHashAndPassword([]byte(hash), []byte(wantPassword)) != nil {
					t.Error("stored hash did not match expected password")
				}
			})
		}
	}
	t.Run("LegacyLogin", func(t *testing.T) {
		s := dao13bAuditFixture(t)
		user := s.users.rows[5]
		short := strings.Repeat("a", 7)
		hash, err := bcrypt.GenerateFromPassword([]byte(short), bcrypt.MinCost)
		if err != nil {
			t.Fatal(err)
		}
		user.Password = string(hash)
		s.users.rows[5] = user
		w := dao13bLogin(dao13bRouter(s), user.Username, short, "")
		dao13bWantStatus(t, w, 200)
		if token, _ := q0JSON(t, w.Body.Bytes())["token"].(string); token == "" {
			t.Error("missing login token")
		}
	})
}
