package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/littlewolf9527/xsight/controller/internal/store"
)

func TestAPIRedirects(t *testing.T) {
	for _, client := range []string{"WebhookTest", "XDropTest", "Nodes", "Delivery"} {
		t.Run(client, func(t *testing.T) {
			for _, tc := range []struct {
				name string
				code int
			}{
				{"301", 301}, {"302", 302}, {"303", 303}, {"307", 307}, {"308", 308},
				{"MissingLocation", 302}, {"MalformedLocation", 302}, {"Echo", 307},
				{"300", 300}, {"304", 304}, {"399", 399}, {"200", 200}, {"400", 400},
			} {
				t.Run(tc.name, func(t *testing.T) {
					checkAPIRedirect(t, client, tc.name, tc.code)
				})
			}
		})
	}
}

func checkAPIRedirect(t *testing.T, client, name string, code int) {
	const success = `{"kind":"machine","name":"test","epoch":"test","rule_id":"rule_test"}`
	var first, second, otherStep atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		second.Add(1)
		io.WriteString(w, success)
	}))
	defer target.Close()
	location := target.URL + "/final?tag=redirect-marker"
	if name == "MalformedLocation" {
		location = target.URL + "/%zz?tag=redirect-marker"
	}
	paths := map[string]string{"WebhookTest": "/hook", "XDropTest": "/auth/me", "Nodes": "/nodes", "Delivery": "/rules/rule_test/delivery"}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if client == "WebhookTest" {
			if r.Method != http.MethodPost || r.Header.Get("X-Hook-Key") != "test-only" {
				t.Error("wrong webhook method or credential")
			}
		} else if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer test-only" {
			t.Error("wrong xDrop method or credential")
		}
		if r.URL.Path != paths[client] {
			if client == "Delivery" && r.URL.Path == paths["Nodes"] || client == "Nodes" && r.URL.Path == paths["Delivery"] {
				otherStep.Add(1)
				io.WriteString(w, success)
				return
			}
			t.Error("unexpected upstream path")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		first.Add(1)
		if code/100 == 3 && name != "MissingLocation" {
			w.Header().Set("Location", location)
		}
		w.WriteHeader(code)
		switch name {
		case "200":
			io.WriteString(w, success)
		case "400":
			io.WriteString(w, `{"code":"invalid","message":"rejected"}`)
		case "Echo", "MalformedLocation", "MissingLocation":
			fmt.Fprintf(w, `{"kind":"machine","name":%q,"epoch":%q,"rule_id":%q}`, location, location, location)
		}
	}))
	defer origin.Close()

	s := &dao3Store{
		connectors: []store.WebhookConnector{{ID: 1, URL: origin.URL + "/hook", Headers: json.RawMessage(`{"X-Hook-Key":"test-only"}`), Enabled: true}},
		xdrops:     []store.XDropConnector{{ID: 7, APIURL: origin.URL, APIKey: "test-only", Enabled: true}},
	}
	method, path := "GET", "/api/active-actions/xdrop/delivery?connector_id=7&rule_id=rule_test"
	switch client {
	case "WebhookTest":
		method, path = "POST", "/api/settings/webhook-connectors/1/test"
	case "XDropTest":
		method, path = "POST", "/api/settings/xdrop-connectors/7/test"
	}
	w := dao3Call(t, s, method, path, nil)
	var wantOther int32
	if client == "Delivery" || client == "Nodes" && code == 200 {
		wantOther = 1
	}
	if first.Load() != 1 || second.Load() != 0 || otherStep.Load() != wantOther {
		t.Errorf("requests first=%d second=%d other=%d, want 1, 0, %d", first.Load(), second.Load(), otherStep.Load(), wantOther)
	}
	for _, marker := range []string{target.URL, "redirect-marker", "%zz", "test-only"} {
		if strings.Contains(w.Body.String(), marker) {
			t.Fatal("target or credential leaked to API response")
		}
	}
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	wantError := fmt.Sprintf("endpoint returned a redirect (HTTP %d); configure the final URL", code)
	if code == 400 {
		wantError = "HTTP 400 invalid: rejected"
	} else if code == 200 {
		wantError = ""
	}
	if method == "POST" {
		want := map[string]any{"success": code == 200, "status_code": float64(code)}
		if client == "WebhookTest" && code == 400 {
			wantError = ""
		}
		if client == "XDropTest" {
			want["kind"], want["name"] = "", ""
			if code == 200 {
				want["kind"], want["name"] = "machine", "test"
			}
		}
		if wantError != "" {
			want["error"] = wantError
		}
		if w.Code != 200 || !reflect.DeepEqual(got, want) {
			t.Errorf("HTTP %d got %v, want 200 %v", w.Code, got, want)
		}
	} else if code == 200 {
		if w.Code != 200 || got["rule_id"] != "rule_test" || got["epoch"] != "test" {
			t.Error("expected successful delivery")
		}
	} else if w.Code != 502 || !reflect.DeepEqual(got, map[string]any{"error": wantError}) {
		t.Errorf("HTTP %d got %v, want 502 with %q", w.Code, got, wantError)
	}
	t.Logf("first=%d second=%d HTTP=%d result=%v", first.Load(), second.Load(), w.Code, got)
}

func TestWebhookRedirectLogViews(t *testing.T) {
	const redirect = "endpoint returned a redirect (HTTP 307); configure the final URL"
	const redacted = "webhook error (details redacted)"
	const history = "https://192.0.2.1/final?tag=old-marker"
	for _, endpoint := range []string{"action-log", "detail", "mitigation-summary"} {
		t.Run(endpoint, func(t *testing.T) {
			messages := []string{redirect, redirect + " " + history, history, "HTTP 400: " + history, redirect + "\n", " " + redirect, strings.Replace(redirect, "307", "407", 1)}
			want := []string{redirect, redacted, redacted, "HTTP 400", redacted, redacted, redacted}
			var rows []store.ActionExecutionLog
			for i, msg := range messages {
				rows = append(rows, store.ActionExecutionLog{ID: i + 1, ActionType: "webhook", Status: "failed", ErrorMessage: msg})
			}
			s := &dao3Store{logs: dao3Copy(rows)}
			path := "/api/attacks/1"
			if endpoint != "detail" {
				path += "/" + endpoint
			}
			w := dao3Call(t, s, "GET", path, nil)
			if w.Code != 200 || strings.Contains(w.Body.String(), "old-marker") {
				t.Fatalf("unsafe or unsuccessful log response, HTTP %d", w.Code)
			}
			data := w.Body.Bytes()
			if endpoint != "action-log" {
				var fields map[string]json.RawMessage
				if err := json.Unmarshal(data, &fields); err != nil {
					t.Fatal(err)
				}
				if endpoint == "detail" {
					data = fields["actions_log"]
				} else {
					data = fields["executions"]
				}
			}
			var got []store.ActionExecutionLog
			if err := json.Unmarshal(data, &got); err != nil || len(got) != len(want) {
				t.Fatalf("logs=%d err=%v", len(got), err)
			}
			for i, row := range got {
				if row.ErrorMessage != want[i] {
					t.Errorf("log %d message=%q, want %q", i, row.ErrorMessage, want[i])
				}
			}
			if !reflect.DeepEqual(s.logs, rows) {
				t.Error("read modified stored log")
			}
		})
	}
}
