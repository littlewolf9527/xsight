package api

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"testing"
	"testing/fstest"
)

func TestSecurityHeaders(t *testing.T) {
	r := NewRouter(Dependencies{
		Store:  &dao13bAuthStore{users: dao13bUserFixture(t)},
		APIKey: dao13bKey, JWTSecret: dao13bSecret,
	})
	const index = "<main>index</main>"
	const asset = "export default 1"
	ServeSPA(r, fstest.MapFS{
		"index.html":    {Data: []byte(index)},
		"assets/app.js": {Data: []byte(asset)},
	})
	login, err := json.Marshal(map[string]string{"username": "viewer", "password": dao13bPassword})
	if err != nil {
		t.Fatal(err)
	}
	wantHeaders := map[string]string{
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "same-origin",
		"Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
	}
	for _, tc := range []struct {
		name, method, path, identity, body string
		status                             int
		wantBody                           string
	}{
		{"API", "GET", "/api/users", "apikey", "", 200, ""},
		{"Unauthorized", "GET", "/api/users", "", "", 401, ""},
		{"NotFound", "GET", "/api/missing", "", "", 404, ""},
		{"Login", "POST", "/api/login", "", string(login), 200, ""},
		{"Static", "GET", "/assets/app.js", "", "", 200, asset},
		{"SPA", "GET", "/settings/users", "", "", 200, index},
	} {
		for _, encoding := range []string{"identity", "gzip"} {
			t.Run(tc.name+"/"+encoding, func(t *testing.T) {
				w := dao13bRequest(r, tc.method, tc.path, tc.body, tc.identity, "", map[string]string{"Accept-Encoding": encoding})
				resp := w.Result()
				defer resp.Body.Close()
				q0Equal(t, "status", resp.StatusCode, tc.status)
				for key, want := range wantHeaders {
					if values := resp.Header.Values(key); len(values) != 1 || values[0] != want {
						t.Errorf("%s=%q, want %q", key, values, want)
					}
				}
				var reader io.Reader = resp.Body
				if encoding == "gzip" && tc.status == 200 {
					q0Equal(t, "encoding", resp.Header.Get("Content-Encoding"), "gzip")
					gz, err := gzip.NewReader(resp.Body)
					if err != nil {
						t.Fatal(err)
					}
					defer gz.Close()
					reader = gz
				}
				body, err := io.ReadAll(reader)
				if err != nil {
					t.Fatal(err)
				}
				if tc.wantBody != "" {
					q0Equal(t, "served file", string(body), tc.wantBody)
				}
			})
		}
	}
}
