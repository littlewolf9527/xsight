package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/littlewolf9527/xsight/controller/internal/store"
)

func checkXDropCredentialAbsent(t *testing.T, out map[string]any) {
	t.Helper()
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), apiV3Key) || strings.Contains(string(raw), apiV3Key[:8]) {
		t.Fatal("response contains the credential or its prefix")
	}
}

func TestXDropTrimmedCredentialEcho(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if r.URL.Path != "/auth/me" || auth != "Bearer "+apiV3Key {
			t.Error("expected the serialized bearer header without trailing whitespace")
		}
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintf(w, `{"code":"rejected","field":"auth","message":"denied %s","name":"%s"}`, auth, auth)
	}))
	defer srv.Close()
	s := &apiV3Store{conn: store.XDropConnector{ID: 7, Enabled: true, APIURL: srv.URL, APIKey: apiV3Key + " "}}
	status, out := apiV3Call(t, s, "POST", xdropAuthPath, true)
	checkXDropCredentialAbsent(t, out)
	data := apiV3Data(out)
	if status != 200 || data["success"] != false || data["status_code"] != float64(401) ||
		data["error"] != "HTTP 401 rejected field=auth: denied Bearer [redacted]" || data["name"] != "Bearer [redacted]" {
		t.Fatal("lost the sanitized v3 error or connector name")
	}
	t.Log("HTTP=200 upstream=401 credential=false prefix=false")
}

func TestXDropAPIErrorBodyBoundary(t *testing.T) {
	for _, tc := range []struct{ name, path, upstream string }{
		{"Connector", xdropAuthPath, "/auth/me"},
		{"Nodes", xdropDeliveryPath, "/nodes"},
		{"Delivery", xdropDeliveryPath, "/rules/rule_test/delivery"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pad := strings.Repeat("a", 1004)
			data := xdropErrorCall(t, tc.path, func(r *http.Request) (*http.Response, error) {
				status, body := 503, pad+apiV3Key
				if tc.name == "Delivery" && r.URL.Path == "/nodes" {
					status, body = 200, `{"epoch":"e"}`
				} else if r.URL.Path != tc.upstream {
					t.Fatal("unexpected upstream path")
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			checkXDropCredentialAbsent(t, data)
			if data["error"] != "HTTP 503: "+pad+"[redacted]" {
				t.Fatal("expected the complete sanitized upstream diagnostic")
			}
			t.Log("upstream=503 credential=false prefix=false")
		})
	}
}

func TestXDropEscapedURLDiagnostic(t *testing.T) {
	data := xdropErrorCall(t, xdropAuthPath, func(*http.Request) (*http.Response, error) {
		body := `{"code":"x","field":"auth","message":"Get \"http://h/api\": refused"}`
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	if data["status_code"] != float64(503) || data["error"] != `HTTP 503 x field=auth: Get "<url>": refused` {
		t.Fatal("expected the v3 code, field and quoted message with the URL removed")
	}
	t.Log("upstream=503 code=x field=auth URL=false")
}

func TestXDropDeliveryNodeCodeRedaction(t *testing.T) {
	saved := http.DefaultTransport
	defer func() { http.DefaultTransport = saved }()
	http.DefaultTransport = dao3APIRoundTrip(func(r *http.Request) (*http.Response, error) {
		body := `{"epoch":"e"}`
		if r.URL.Path == "/rules/rule_test/delivery" {
			body = fmt.Sprintf(`{"nodes":[{"code":"denied %s","error":"check %s"}]}`, apiV3Key, apiV3Key)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	s := &apiV3Store{conn: store.XDropConnector{ID: 7, Enabled: true, APIURL: "https://192.0.2.22", APIKey: apiV3Key}}
	status, out := apiV3Call(t, s, "GET", xdropDeliveryPath, true)
	checkXDropCredentialAbsent(t, out)
	nodes, err := json.Marshal(apiV3Data(out)["nodes"])
	if err != nil || status != 200 || string(nodes) != `[{"code":"denied [redacted]","error":"check [redacted]","name":"","state":""}]` {
		t.Fatal("expected both node diagnostics to be sanitized")
	}
}
