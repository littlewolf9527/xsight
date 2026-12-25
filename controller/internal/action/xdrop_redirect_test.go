package action

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/store"
)

const (
	xdropRedirectMarker = "upstream-body-marker"
	redirectLocation    = "https://192.0.2.21/redirect-target-marker"
)

func xdropRedirectReply(t *testing.T) *http.Response {
	reader := strings.NewReader(xdropRedirectMarker)
	body := &redirectBody{Reader: reader}
	t.Cleanup(func() {
		if !body.closed || reader.Len() != len(xdropRedirectMarker) {
			t.Error("redirect body must be closed without reading")
		}
	})
	resp := &http.Response{StatusCode: http.StatusTemporaryRedirect, Header: make(http.Header), Body: body}
	resp.Header.Set("Location", redirectLocation)
	return resp
}

func checkXDropRedirectFailure(t *testing.T, row store.XDropActiveRule, entries []store.ActionExecutionLog, serverLog, want string, code int) {
	t.Helper()
	if row.Status != "failed" || row.ErrorMessage != want || !strings.Contains(serverLog, want) {
		t.Errorf("status=%s, matching detail in row=%t server log=%t", row.Status, row.ErrorMessage == want, strings.Contains(serverLog, want))
	}
	found := 0
	for _, entry := range entries {
		if entry.ExternalRuleID == row.ExternalRuleID && entry.TriggerPhase == store.TriggerPhaseOnExpired {
			found++
			if entry.Status != "failed" || entry.ErrorMessage != want || entry.ResponseBody != "" ||
				code == 0 && entry.StatusCode != nil || code != 0 && (entry.StatusCode == nil || *entry.StatusCode != code) {
				t.Error("unexpected withdrawal log status, detail or response body")
			}
		}
	}
	if found != 1 {
		t.Errorf("withdrawal logs=%d, want 1", found)
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"row": row.ErrorMessage, "execution": string(raw), "server": serverLog} {
		if strings.Contains(text, xdropRedirectMarker) || strings.Contains(text, "redirect-target-marker") || strings.Contains(text, redirectLocation) {
			t.Errorf("%s retained redirect data", name)
		}
	}
}

func TestXDropCreateRedirectRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, _, x := d2bFixture(t)
		e := NewEngine(&d2R4DetailStore{b.d2Store}, "auto")
		captured := d2R4Capture(t)
		// Commit the create remotely, replacing its response and the first validation.
		d2HTTP(t, func(r *http.Request) (*http.Response, error) {
			resp, err := x.roundTrip(r)
			if err == nil && x.mark() <= 2 {
				resp.Body.Close()
				return xdropRedirectReply(t), nil
			}
			return resp, err
		})
		d2bCreate(b, e, x, "", "on_detected")
		reqs, logs := x.since(0), d2bCreateLogs(b)
		if len(reqs) != 1 || d2bKind(reqs[0]) != "create" || reqs[0].Ref != "a101.x11" || x.ourClaims() != 1 {
			t.Fatal("expected one committed create with the original claim_ref")
		}
		if len(logs) != 1 || logs[0].StatusCode == nil || *logs[0].StatusCode != 307 || logs[0].RequestBody != string(reqs[0].Body) || logs[0].ResponseBody != "" || logs[0].ErrorMessage != RedirectMessage(307) {
			t.Fatal("create log must keep the exact request and only the redirect diagnostic")
		}
		if row := d2bRow(b, d2bSynthetic); row.Status != "failed" || row.ErrorMessage != RedirectMessage(307) {
			t.Fatal("missing failed create row with redirect diagnostic")
		}
		d2bUnblock(b, e, context.Background())
		synctest.Wait()
		d2bRecoveryCheck(t, x.since(1), 1, 0, d2bBodies(logs))
		want := "synthetic failed-create not closed; xDrop POST validate: " + RedirectMessage(307)
		checkXDropRedirectFailure(t, d2bRow(b, d2bSynthetic), b.logSnapshot(), captured.text(), want, 0)
		retry := d2bRetry(e, d2bSynthetic)
		if retry.failures != 1 || !retry.nextAttempt.After(time.Now()) || x.ourClaims() != 1 {
			t.Fatalf("failures=%d next=%v claims=%d", retry.failures, retry.nextAttempt, x.ourClaims())
		}
		<-time.After(time.Until(retry.nextAttempt))
		d2bUnblock(b, e, context.Background())
		synctest.Wait()
		d2bRecoveryCheck(t, x.since(2), 1, 1, d2bBodies(logs))
		if row := d2bRow(b, d2bSynthetic); row.Status != "withdrawn" || x.ourClaims() != 0 || !d2bAnyLog(b, "synthetic failed-create closed locally; released rule ") {
			t.Fatalf("retry status=%s claims=%d, expected a confirmed release", row.Status, x.ourClaims())
		}
		t.Log("create=307 validate=307 failed retries=1 validate=200 DELETE=204 withdrawn")
	})
}

func TestXDropDeleteRedirectPrivacy(t *testing.T) {
	s, _, sa := d2Fixture(t, "active")
	e := NewEngine(&d2R4DetailStore{s}, "auto")
	captured := d2R4Capture(t)
	calls := 0
	d2HTTP(t, func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodDelete || r.URL.Query().Get("claim_ref") != "a101.x11" {
			t.Error("unexpected request")
		}
		return xdropRedirectReply(t), nil
	})
	e.executeRecoveredXDropUnblock(context.Background(), sa)
	rows, err := s.XDropActiveRules().ListByAttack(context.Background(), 101)
	if err != nil || len(rows) != 1 || calls != 1 {
		t.Fatalf("rows=%d calls=%d err=%v", len(rows), calls, err)
	}
	checkXDropRedirectFailure(t, rows[0], s.logSnapshot(), captured.text(), RedirectMessage(307), 307)
	t.Log("DELETE=307 failed redirects followed=0")
}
