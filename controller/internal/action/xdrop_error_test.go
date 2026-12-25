package action

import (
	"net/http"
	"strings"
	"testing"
)

func TestXDropActionErrorBodyBoundary(t *testing.T) {
	for _, op := range []string{"Delete", "Validate", "Create"} {
		t.Run(op, func(t *testing.T) {
			b, e, x := d2bFixture(t)
			pad := strings.Repeat("a", 1004)
			d2HTTP(t, func(r *http.Request) (*http.Response, error) {
				return d2Reply(503, pad+v3TestKey), nil
			})
			want := "HTTP 503: " + pad + "[redacted]"
			var detail string
			switch op {
			case "Delete":
				result := deleteXDropClaim(b.conn, xdropRuleKey{101, 11, 7, "rule-1"})
				if result.HTTPStatus != 503 || result.Error == nil || result.RemoteReleased {
					t.Fatal("expected DELETE failure")
				}
				detail = result.Error.Error()
			case "Validate":
				result := validateXDropClaim(b.conn, []byte(`{}`))
				if result.Error == nil || result.NotFound || result.RuleID != "" {
					t.Fatal("expected validation failure")
				}
				detail = result.Error.Error()
				want = "xDrop POST validate: " + want
			case "Create":
				d2bCreate(b, e, x, "", "on_detected")
				logs := d2bCreateLogs(b)
				if len(logs) != 1 || logs[0].ResponseBody != pad+"[redacted]" {
					t.Fatal("expected one failed create with sanitized response body")
				}
				detail = logs[0].ErrorMessage
				if d2bRow(b, d2bSynthetic).ErrorMessage != detail {
					t.Fatal("rule and execution log diagnostics differ")
				}
			}
			if strings.Contains(detail, v3TestKey) || strings.Contains(detail, v3TestKey[:8]) || detail != want {
				t.Fatal("expected the complete sanitized diagnostic without a credential prefix")
			}
			t.Log("upstream=503 credential=false prefix=false")
		})
	}
}

func TestXDropMalformedRedirect(t *testing.T) {
	for _, op := range []string{"Delete", "Validate"} {
		t.Run(op, func(t *testing.T) {
			s, _, sa := d2Fixture(t, "active")
			calls := 0
			d2HTTP(t, func(r *http.Request) (*http.Response, error) {
				calls++
				resp := xdropRedirectReply(t)
				resp.StatusCode = 301
				resp.Header.Set("Location", "https://192.0.2.21/%zz")
				return resp, nil
			})
			want := "endpoint returned a redirect (HTTP 301); configure the final URL"
			var err error
			if op == "Delete" {
				result := deleteXDropClaim(s.conn, xdropKeyFromSchedule(sa))
				if result.HTTPStatus != 301 || result.RemoteReleased {
					t.Fatalf("DELETE status=%d released=%t", result.HTTPStatus, result.RemoteReleased)
				}
				err = result.Error
			} else {
				result := validateXDropClaim(s.conn, []byte(`{}`))
				if result.NotFound || result.RuleID != "" {
					t.Fatal("redirect resolved a claim")
				}
				err = result.Error
				want = "xDrop POST validate: " + want
			}
			if calls != 1 || err == nil || err.Error() != want {
				t.Fatalf("expected a 301 diagnostic and no redirect hop, requests=%d", calls)
			}
			t.Log("HTTP=301 requests=1 redirect hops=0")
		})
	}
}
