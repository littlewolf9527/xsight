package action

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/littlewolf9527/xsight/controller/internal/store"
)

func TestActionRedirects(t *testing.T) {
	for _, client := range []string{"WebhookConnector", "LegacyWebhook", "XDropCreate"} {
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
					checkActionRedirect(t, client, tc.name, tc.code)
				})
			}
		})
	}
}

func checkActionRedirect(t *testing.T, client, name string, code int) {
	const success = `{"id":"rule_test"}`
	const rejected = `{"code":"invalid","message":"rejected"}`
	var first, second atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		second.Add(1)
		io.WriteString(w, success)
	}))
	defer target.Close()
	location := target.URL + "/final?tag=redirect-marker"
	if name == "MalformedLocation" {
		location = target.URL + "/%zz?tag=redirect-marker"
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first.Add(1)
		if r.Method != http.MethodPost {
			t.Error("wrong first-hop method")
		}
		if client == "XDropCreate" {
			if r.URL.Path != "/rules" || r.Header.Get("Authorization") != "Bearer test-only" {
				t.Error("wrong xDrop path or credential")
			}
		} else if r.Header.Get("X-Hook-Key") != "test-only" {
			t.Error("missing webhook credential")
		}
		if code/100 == 3 && name != "MissingLocation" {
			w.Header().Set("Location", location)
		}
		w.WriteHeader(code)
		switch name {
		case "200":
			io.WriteString(w, success)
		case "400":
			io.WriteString(w, rejected)
		case "Echo", "MissingLocation", "MalformedLocation":
			fmt.Fprintf(w, `{"id":%q,"message":%q}`, location, location)
		}
	}))
	defer origin.Close()
	defer func() {
		if first.Load() != 1 || second.Load() != 0 {
			t.Errorf("requests first=%d second=%d, want 1 and 0", first.Load(), second.Load())
		}
	}()

	logs := dao3Capture(t)
	ctx := context.Background()
	var row store.ActionExecutionLog
	var rules []store.XDropActiveRule
	var dispatchErr error
	if client == "XDropCreate" {
		s := newV3Store(origin.URL)
		s.conn.APIKey = "test-only"
		attack := v3Attack(101, "udp", "192.0.2.1")
		var extra *store.ActionExecutionLog
		extra, dispatchErr = executeXDrop(ctx, s, v3Action(11, ""), attack, "confirmed", attack.DstIP, "test", "on_detected", 101, nil, nil)
		rows := s.logSnapshot()
		rules, _ = s.XDropActiveRules().ListByAttack(ctx, 101)
		if extra != nil || len(rows) != 1 || len(rules) != 1 {
			t.Fatalf("expected one persisted log and rule, got %d and %d", len(rows), len(rules))
		}
		row = rows[0]
	} else {
		wc := store.WebhookConnector{ID: 1, URL: origin.URL, Enabled: true, Headers: json.RawMessage(`{"X-Hook-Key":"test-only"}`)}
		s := &dao9bStore{connectors: []store.WebhookConnector{wc}}
		act := store.ResponseAction{ID: 2, ResponseID: 1, ActionType: "webhook"}
		if client == "WebhookConnector" {
			act.WebhookConnectorID = &wc.ID
		} else {
			act.Config, _ = json.Marshal(webhookConfig{URL: origin.URL, Headers: map[string]string{"X-Hook-Key": "test-only"}})
		}
		NewEngine(s, "auto").executeAction(ctx, dao9bEvent(), act, nil)
		if len(s.rows) != 1 {
			t.Fatalf("webhook log count=%d", len(s.rows))
		}
		row = s.rows[0]
	}

	text := fmt.Sprint(row, rules, dispatchErr, logs.String())
	for _, marker := range []string{target.URL, "redirect-marker", "%zz", "test-only"} {
		if strings.Contains(text, marker) {
			t.Fatal("target or credential leaked to result, stored record or log")
		}
	}
	wantStatus, wantError, wantBody := "failed", fmt.Sprintf("endpoint returned a redirect (HTTP %d); configure the final URL", code), ""
	if code == 200 {
		wantStatus, wantError, wantBody = "success", "", "HTTP 200"
	} else if code == 400 {
		wantError = "HTTP 400"
	}
	if client == "XDropCreate" {
		id, state := "failed-create-101-11", "failed"
		switch code {
		case 200:
			id, state, wantBody = "rule_test", "active", success
		case 400:
			wantError, wantBody = "HTTP 400 invalid: rejected", rejected
		default:
			if !xdropUncertainCreate(row) {
				t.Error("redirect lost the uncertain-create classification")
			}
		}
		if row.StatusCode == nil || *row.StatusCode != code || row.ExternalRuleID != id || rules[0].ExternalRuleID != id || rules[0].Status != state || rules[0].ErrorMessage != wantError {
			t.Error("incorrect upstream status, rule ID, rule state or persisted reason")
		}
		if code == 200 && dispatchErr != nil || code != 200 && (dispatchErr == nil || dispatchErr.Error() != "xdrop action failed: "+wantError) {
			t.Error("unexpected dispatch error")
		}
	}
	if row.Status != wantStatus || row.ErrorMessage != wantError || row.ResponseBody != wantBody {
		t.Errorf("status=%q message=%q response bytes=%d", row.Status, row.ErrorMessage, len(row.ResponseBody))
	}
	t.Logf("first=%d second=%d status=%s message=%q", first.Load(), second.Load(), row.Status, row.ErrorMessage)
}

type redirectBody struct {
	io.Reader
	closed bool
}

func (b *redirectBody) Close() error {
	b.closed = true
	return nil
}

func TestNoRedirectTransport(t *testing.T) {
	for _, code := range []int{200, 300, 302, 304, 399, 400} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			body := &redirectBody{Reader: strings.NewReader("echo")}
			rt := NoRedirectTransport{Base: dao3RoundTrip(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: code, Header: http.Header{"Location": {"/%zz"}}, ContentLength: 4, Body: body}, nil
			})}
			resp, err := rt.RoundTrip(&http.Request{})
			if err != nil || resp.StatusCode != code {
				t.Fatal("unexpected transport error or status")
			}
			defer resp.Body.Close()
			if code/100 == 3 && code != 304 {
				if !body.closed || resp.Body != http.NoBody || resp.ContentLength != 0 || resp.Header.Get("Location") != "" {
					t.Error("redirect retained its body or Location")
				}
			} else if body.closed || resp.Body != body || resp.ContentLength != 4 || resp.Header.Get("Location") != "/%zz" {
				t.Error("non-redirect response modified")
			}
		})
	}
}
