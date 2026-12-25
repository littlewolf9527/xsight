package action

import (
	"context"
	"net/http"
	"testing"

	"github.com/littlewolf9527/xsight/controller/internal/metrics"
	"github.com/littlewolf9527/xsight/controller/internal/store"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestPreconditionG3Eligibility(t *testing.T) {
	for _, tc := range []struct {
		name, mode, direction, kind string
		want                        bool
	}{
		{"observe_xdrop", "observe", "receives", "xdrop", false},
		{"outbound_xdrop", "auto", "sends", "xdrop", false},
		{"outbound_bgp", "auto", "sends", "bgp", false},
		{"inbound_xdrop", "auto", "receives", "xdrop", true},
		{"observe_bgp", "observe", "receives", "bgp", true},
		{"outbound_shell", "auto", "sends", "shell", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := dao9bEvent()
			ev.Attack.Direction = tc.direction
			act := store.ResponseAction{ActionType: tc.kind, TriggerPhase: "on_detected", Execution: "automatic"}
			got := NewEngine(nil, tc.mode).canReserveFirstMatch(context.Background(), ev, act, false)
			if got != tc.want {
				t.Fatalf("eligible=%v want %v", got, tc.want)
			}
		})
	}
}

func TestWebhookG6(t *testing.T) {
	for _, tc := range []struct {
		name            string
		enabled, global bool
		requests        int
	}{
		{"response_disabled", false, false, 0},
		{"response_enabled", true, false, 1},
		{"global_disabled", false, true, 0},
		{"global_enabled", true, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := store.WebhookConnector{ID: 7, Name: "notifications", URL: "https://hooks.invalid/notify", Method: "POST", Enabled: tc.enabled, Global: tc.global}
			s := &dao9bStore{connectors: []store.WebhookConnector{conn}}
			requests := 0
			dao9bTransport(t, func(req *http.Request) (*http.Response, error) {
				requests++
				if req.URL.String() != conn.URL || req.Method != "POST" {
					t.Errorf("unexpected request %s %s", req.Method, req.URL)
				}
				return dao9bOK(req)
			})
			counter := metrics.ActionSkip.WithLabelValues("connector_disabled")
			before := testutil.ToFloat64(counter)
			if tc.global {
				NewEngine(s, "auto").fireGlobalWebhooks(context.Background(), dao9bEvent())
			} else {
				dao9bAction(context.Background(), s, nil)
			}
			if requests != tc.requests {
				t.Errorf("requests=%d want %d", requests, tc.requests)
			}
			var wantSkips float64
			if tc.global {
				if len(s.rows) != 0 {
					t.Errorf("global log rows=%+v", s.rows)
				}
			} else {
				status, reason, detail := "success", "", ""
				if !tc.enabled {
					status, reason, detail = "skipped", "connector_disabled", "webhook connector disabled"
					wantSkips = 1
				}
				row := dao9bRow(t, s, status)
				if row.SkipReason != reason || row.ErrorMessage != detail || row.ConnectorName != conn.Name {
					t.Errorf("unexpected execution log %+v", row)
				}
			}
			if delta := testutil.ToFloat64(counter) - before; delta != wantSkips {
				t.Errorf("connector_disabled delta=%v want %v", delta, wantSkips)
			}
			t.Logf("requests=%d rows=%d", requests, len(s.rows))
		})
	}
}
