package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/littlewolf9527/xsight/controller/internal/store"
)

const (
	xdropDeliveryPath = "/api/active-actions/xdrop/delivery?connector_id=7&rule_id=rule_test"
	xdropAuthPath     = "/api/settings/xdrop-connectors/7/test"
)

func xdropErrorCall(t *testing.T, path string, transport dao3APIRoundTrip) map[string]any {
	t.Helper()
	saved := http.DefaultTransport
	http.DefaultTransport = transport
	defer func() { http.DefaultTransport = saved }()
	s := &apiV3Store{conn: store.XDropConnector{ID: 7, Enabled: true, APIURL: "https://test-user:test-pass@192.0.2.22", APIKey: apiV3Key}}
	method, want := http.MethodGet, 502
	if path == xdropAuthPath {
		method, want = http.MethodPost, 200
	}
	status, out := apiV3Call(t, s, method, path, true)
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{apiV3Key, "test-user", "test-pass", "192.0.2.22"} {
		if strings.Contains(string(raw), marker) {
			t.Fatal("API exposed a connector credential or URL")
		}
	}
	data := apiV3Data(out)
	if status != want || path == xdropAuthPath && data["success"] != false {
		t.Fatalf("HTTP %d, expected failure with HTTP %d", status, want)
	}
	return data
}

func TestXDropUpstreamErrorRedaction(t *testing.T) {
	for _, tc := range []struct {
		name, path, upstream string
		status               int
	}{
		{"Nodes", xdropDeliveryPath, "/nodes", 503},
		{"Delivery", xdropDeliveryPath, "/rules/rule_test/delivery", 503},
		{"Connector", xdropAuthPath, "/auth/me", 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := xdropErrorCall(t, tc.path, func(r *http.Request) (*http.Response, error) {
				auth := r.Header.Get("Authorization")
				if auth != "Bearer "+apiV3Key {
					t.Fatal("missing test authorization")
				}
				status, body := tc.status, fmt.Sprintf(`{"code":"rejected","field":"auth","message":"check credential: %[1]s","kind":"machine","name":"relay %[1]s"}`, auth)
				if tc.name == "Delivery" && r.URL.Path == "/nodes" {
					status, body = 200, `{"epoch":"e"}`
				} else if r.URL.Path != tc.upstream {
					t.Fatal("unexpected upstream path")
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			want := fmt.Sprintf("HTTP %d rejected field=auth: check credential: Bearer [redacted]", tc.status)
			if data["error"] != want || tc.path == xdropAuthPath && data["status_code"] != float64(tc.status) {
				t.Errorf("lost status or v3 details for HTTP %d", tc.status)
			}
			if tc.path == xdropAuthPath && (data["kind"] != "machine" || data["name"] != "relay Bearer [redacted]") {
				t.Error("non-200 response lost the redacted connector identity")
			}
			t.Logf("upstream=%d redacted=true", tc.status)
		})
	}
}

func TestXDropTransportCredentialRedaction(t *testing.T) {
	for name, path := range map[string]string{"Delivery": xdropDeliveryPath, "Connector": xdropAuthPath} {
		t.Run(name, func(t *testing.T) {
			data := xdropErrorCall(t, path, func(r *http.Request) (*http.Response, error) {
				return nil, errors.New("connection refused for " + r.URL.String() + " " + r.Header.Get("Authorization"))
			})
			want := "connection refused for <url> Bearer [redacted]"
			if path == xdropAuthPath {
				want = "health check failed: " + want
			}
			if data["error"] != want {
				t.Error("expected only the redacted connection refusal and applicable prefix")
			}
		})
	}
}

func TestXDropConnectorInvalidURL(t *testing.T) {
	s := &apiV3Store{conn: store.XDropConnector{ID: 7, Enabled: true, APIURL: "https://test-user:test-pass@192.0.2.22/%zz", APIKey: apiV3Key}}
	status, out := apiV3Call(t, s, "POST", xdropAuthPath, true)
	if status != 400 || len(out) != 1 || out["error"] != "invalid connector URL" {
		t.Fatalf("expected a fixed invalid URL diagnostic, HTTP %d", status)
	}
}

func TestXDropConnectorUnsendableURL(t *testing.T) {
	for name, base := range map[string]string{
		"MissingScheme":     "missing-scheme",
		"MissingHost":       "https:///api/v1",
		"UnsupportedScheme": "ftp://192.0.2.22/api/v1",
	} {
		t.Run(name, func(t *testing.T) {
			s := &apiV3Store{conn: store.XDropConnector{ID: 7, Enabled: true, APIURL: base, APIKey: apiV3Key}}
			status, out := apiV3Call(t, s, "POST", xdropAuthPath, true)
			if status != 200 || len(out) != 2 || out["success"] != false || out["error"] != "invalid connector URL" {
				t.Fatalf("expected a fixed send failure, HTTP %d", status)
			}
		})
	}
}

func TestXDropDeliveryNodeErrorRedaction(t *testing.T) {
	saved := http.DefaultTransport
	defer func() { http.DefaultTransport = saved }()
	http.DefaultTransport = dao3APIRoundTrip(func(r *http.Request) (*http.Response, error) {
		body := `{"epoch":"e"}`
		if r.URL.Path == "/rules/rule_test/delivery" {
			body = fmt.Sprintf(`{"nodes":[{"name":"edge","code":"rejected","error":"access denied: %s"}]}`, r.Header.Get("Authorization"))
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	s := &apiV3Store{conn: store.XDropConnector{ID: 7, Enabled: true, APIURL: "https://192.0.2.22", APIKey: apiV3Key}}
	status, out := apiV3Call(t, s, "GET", xdropDeliveryPath, true)
	nodes, err := json.Marshal(apiV3Data(out)["nodes"])
	if err != nil || status != 200 || string(nodes) != `[{"code":"rejected","error":"access denied: Bearer [redacted]","name":"edge","state":""}]` {
		t.Fatal("delivery must preserve the node diagnostic without disclosing the credential")
	}
}
