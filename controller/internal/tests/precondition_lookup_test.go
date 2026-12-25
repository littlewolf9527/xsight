package tests

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/littlewolf9527/xsight/controller/internal/action"
	"github.com/littlewolf9527/xsight/controller/internal/metrics"
	"github.com/littlewolf9527/xsight/controller/internal/store"
	"github.com/littlewolf9527/xsight/controller/internal/tracker"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

type lookupConditions struct {
	store.PreconditionRepo
	calls map[int]int
	list  func(context.Context, int, int) ([]store.ActionPrecondition, error)
}

func (r *lookupConditions) List(ctx context.Context, id int) ([]store.ActionPrecondition, error) {
	r.calls[id]++
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r.list == nil {
		return r.PreconditionRepo.List(ctx, id)
	}
	rows, err := r.list(ctx, id, r.calls[id])
	if ctx.Err() != nil {
		return rows, ctx.Err()
	}
	return rows, err
}

type lookupLogs struct {
	store.ActionExecLogRepo
	before func(context.Context)
}

func (r *lookupLogs) Create(ctx context.Context, row *store.ActionExecutionLog) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if r.before != nil {
		r.before(ctx)
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return r.ActionExecLogRepo.Create(ctx, row)
}

type lookupStore struct {
	*MockStore
	pc         lookupConditions
	audit      lookupLogs
	shell      dao14c2Shell
	shellCalls atomic.Int32
	http       *dao4Transport
	commands   string
}

func (s *lookupStore) Preconditions() store.PreconditionRepo     { return &s.pc }
func (s *lookupStore) ActionExecLog() store.ActionExecLogRepo    { return &s.audit }
func (s *lookupStore) ShellConnectors() store.ShellConnectorRepo { return s.shell }

func lookupFixture(t *testing.T, kind, event string) (*lookupStore, tracker.AttackEvent) {
	t.Helper()
	ms, _, ev := dao4Fixture(kind, "once", "on_detected")
	ev.Type = event
	s := &lookupStore{MockStore: ms, http: dao4HTTP(t)}
	s.pc = lookupConditions{PreconditionRepo: ms.Preconditions(), calls: map[int]int{}}
	s.audit.ActionExecLogRepo = ms.ActionExecLog()
	a := &ms.responses.actions[0]
	a.Priority = 1
	if event == "expired" || event == "evicted" {
		a.TriggerPhase = "on_expired"
		end := time.Now()
		ev.Attack.EndedAt = &end
	}
	if event == "updated" {
		a.RunMode = "periodic"
	}
	switch kind {
	case "shell":
		a.ShellConnectorID = intPtr(7)
		s.shell = dao14c2Shell{enabled: true, before: func() { s.shellCalls.Add(1) }}
	case "bgp":
		dao14c2BGP(ms)
		ms.bgpConnectors.connectors[0].VtyshPath, s.commands = dao4Vtysh(t)
	case "xdrop":
		a.Config = nil
		ms.xdropConnectors.connectors = []store.XDropConnector{{ID: 7, Name: "filter", APIURL: "http://filter.invalid", Enabled: true}}
	}
	return s, ev
}

func (s *lookupStore) addAction() {
	a := s.responses.actions[0]
	a.ID += len(s.responses.actions)
	a.Priority += len(s.responses.actions)
	s.responses.actions = append(s.responses.actions, a)
}

func (s *lookupStore) checkCalls(t *testing.T, want map[int]int) {
	t.Helper()
	if !maps.Equal(s.pc.calls, want) {
		t.Errorf("lookup calls=%v want %v", s.pc.calls, want)
	}
}

func lookupRow(t *testing.T, rows []store.ActionExecutionLog, id int, status, reason string) store.ActionExecutionLog {
	t.Helper()
	var found []store.ActionExecutionLog
	for _, row := range rows {
		if row.ActionID == id {
			found = append(found, row)
		}
	}
	if len(found) != 1 || found[0].AttackID != 20 || found[0].Status != status || found[0].SkipReason != reason {
		t.Fatalf("action %d rows=%+v want exactly one %s/%s", id, found, status, reason)
	}
	return found[0]
}

func lookupFail(_ context.Context, _ int, _ int) ([]store.ActionPrecondition, error) {
	return []store.ActionPrecondition{{Attribute: "pps", Operator: "gt", Value: "1000"}}, errors.New("unavailable")
}

func TestPreconditionG1(t *testing.T) {
	for _, model := range []string{"webhook", "shell", "bgp", "xdrop", "legacy_webhook"} {
		for _, tc := range []struct {
			name, legacy, event string
			control             bool
		}{
			{"empty", "", "confirmed", false},
			{"matched", `{"peak_pps":">50"}`, "type_upgrade", false},
			{"unmet", `{"peak_pps":">200"}`, "confirmed", false},
			{"updated", "", "updated", false},
			{"control", "", "confirmed", true},
		} {
			t.Run(model+"_"+tc.name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					kind := strings.TrimPrefix(model, "legacy_")
					s, ev := lookupFixture(t, kind, tc.event)
					a := &s.responses.actions[0]
					if model == "legacy_webhook" {
						a.TriggerPhase, a.RunMode, a.ExecutionPolicy = "", "", "once_on_enter"
						if tc.event == "updated" {
							a.ExecutionPolicy = "periodic"
						}
					}
					a.Preconditions = []byte(tc.legacy)
					if !tc.control {
						s.pc.list = func(ctx context.Context, id, n int) ([]store.ActionPrecondition, error) {
							rows, _ := lookupFail(ctx, id, n)
							return rows, fmt.Errorf("read conditions: %w", &pgconn.PgError{Code: "42P01", Message: "private database detail"})
						}
					}
					capture := dao5CaptureLog(t)
					counter := metrics.ActionSkip.WithLabelValues("precondition_lookup_failed")
					before, skipped := testutil.ToFloat64(metrics.PreconditionLookupErrors), testutil.ToFloat64(counter)
					action.NewEngine(s, "auto").HandleEvent(ev)
					synctest.Wait()
					status, reason, message := "skipped", "precondition_lookup_failed", "precondition lookup failed (SQLSTATE 42P01)"
					attempts, executions := 2, 0
					if tc.control {
						status, reason, message, attempts, executions = "success", "", "", 1, 1
					} else if !strings.Contains(capture.text(), "private database detail") {
						t.Error("missing server-side database error")
					}
					s.checkCalls(t, map[int]int{10: attempts})
					effects := s.http.count() + int(s.shellCalls.Load())
					if kind == "bgp" {
						effects += strings.Count(dao4Read(t, s.commands), "network 192.0.2.10/32 route-map RTBH")
					}
					if effects != executions {
						t.Errorf("effects=%d want %d", effects, executions)
					}
					rows := s.actionExecLog.snapshotLogs()
					if len(rows) != 1 {
						t.Fatalf("decision rows=%+v", rows)
					}
					row := lookupRow(t, rows, 10, status, reason)
					detail := ""
					if tc.control && kind == "bgp" {
						detail = "triggered announcement_id=1"
					}
					if row.ErrorMessage != message || row.Detail != detail || row.ActionType != kind {
						t.Errorf("unexpected detail or type: %+v", row)
					}
					delta, skipDelta := testutil.ToFloat64(metrics.PreconditionLookupErrors)-before, testutil.ToFloat64(counter)-skipped
					if delta != float64(1-executions) || skipDelta != delta {
						t.Errorf("lookup delta=%v skip delta=%v", delta, skipDelta)
					}
					t.Logf("calls=%d effects=%d status=%s reason=%s lookup errors=%v", attempts, effects, row.Status, row.SkipReason, delta)
				})
			})
		}
	}
}

func TestPreconditionG2(t *testing.T) {
	for _, tc := range []struct {
		name, value, legacy, message string
		run                          bool
	}{
		{"structured_allow", "50", `{"peak_pps":">200"}`, "", true},
		{"structured_block", "200", `{"peak_pps":">50"}`, "pps gt 200 failed", false},
		{"empty_allow", "", `{"peak_pps":">50"}`, "", true},
		{"empty_block", "", `{"peak_pps":">200"}`, "legacy precondition failed", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, ev := lookupFixture(t, "webhook", "confirmed")
				s.responses.actions[0].Preconditions = []byte(tc.legacy)
				var first context.Context
				s.pc.list = func(ctx context.Context, id, n int) ([]store.ActionPrecondition, error) {
					if n == 1 {
						first = ctx
						return lookupFail(ctx, id, n)
					}
					if ctx == first || first.Err() != nil {
						t.Fatal("retry did not use a distinct context while the event was live")
					}
					if tc.value == "" {
						return nil, nil
					}
					return []store.ActionPrecondition{{Attribute: "pps", Operator: "gt", Value: tc.value}}, nil
				}
				start := time.Now()
				before := testutil.ToFloat64(metrics.PreconditionLookupErrors)
				action.NewEngine(s, "auto").HandleEvent(ev)
				synctest.Wait()
				s.checkCalls(t, map[int]int{10: 2})
				if delta := testutil.ToFloat64(metrics.PreconditionLookupErrors) - before; delta != 0 || time.Since(start) != 0 {
					t.Errorf("lookup error delta=%v elapsed=%v", delta, time.Since(start))
				}
				status, reason, requests := "skipped", "precondition_not_matched", 0
				if tc.run {
					status, reason, requests = "success", "", 1
				}
				dao4WantCount(t, s.http, requests)
				row := lookupRow(t, s.actionExecLog.snapshotLogs(), 10, status, reason)
				if row.ErrorMessage != tc.message {
					t.Errorf("message=%q want %q", row.ErrorMessage, tc.message)
				}
				t.Logf("requests=%d status=%s reason=%s", s.http.count(), row.Status, row.SkipReason)
			})
		})
	}
}

func TestPreconditionG3(t *testing.T) {
	for _, tc := range []struct {
		name, event, state string
		runB               bool
	}{
		{"automatic", "confirmed", "", false},
		{"manual", "confirmed", "manual", true},
		{"success", "type_upgrade", "success", true},
		{"scheduled", "confirmed", "scheduled", true},
		{"inflight", "type_upgrade", "inflight", true},
		{"webhook", "confirmed", "webhook", true},
		{"periodic", "updated", "success", false},
		{"empty_run_mode", "confirmed", "success", false},
		{"legacy_automatic", "confirmed", "", false},
		{"legacy_manual", "confirmed", "manual", true},
		{"legacy_success", "type_upgrade", "success", true},
		{"legacy_scheduled", "confirmed", "scheduled", true},
		{"legacy_inflight", "type_upgrade", "inflight", true},
		{"ended_automatic", "expired", "", false},
		{"ended_manual", "expired", "manual", true},
		{"ended_success", "evicted", "success", true},
		{"earlier_condition", "confirmed", "unmet", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				kind := "shell"
				if tc.state == "webhook" {
					kind = "webhook"
				}
				s, ev := lookupFixture(t, kind, tc.event)
				a := &s.responses.actions[0]
				phase := a.TriggerPhase
				legacy := strings.HasPrefix(tc.name, "legacy_")
				if legacy {
					a.TriggerPhase, a.RunMode, a.ExecutionPolicy = "", "", "once_on_enter"
				}
				if tc.name == "empty_run_mode" {
					a.RunMode = ""
				}
				engine := action.NewEngine(s, "auto")
				var barrier *dao14c2Barrier
				switch tc.state {
				case "success", "scheduled":
					if legacy && tc.state == "success" {
						_, err := s.ActionsLog().Create(context.Background(), &store.ActionLog{AttackID: 20, ActionID: 10, Status: "success"})
						if err != nil {
							t.Fatal(err)
						}
					} else {
						_, err := s.ActionExecLog().Create(context.Background(), &store.ActionExecutionLog{AttackID: 20, ActionID: 10, ActionType: kind, TriggerPhase: phase, Status: tc.state, ExecutedAt: time.Now()})
						if err != nil {
							t.Fatal(err)
						}
					}
				case "inflight":
					barrier = dao14c2NewBarrier()
					s.shell.before = barrier.hit
					first := ev
					first.Type = "confirmed"
					engine.HandleEvent(first)
					<-barrier.entered
					synctest.Wait()
					s.pc.calls = map[int]int{}
				}
				s.addAction()
				if tc.state == "manual" {
					s.responses.actions[0].Execution = "manual"
				}
				if tc.state == "unmet" {
					s.responses.actions[1].Preconditions = []byte(`{"peak_pps":">200"}`)
				}
				s.pc.list = func(ctx context.Context, id, n int) ([]store.ActionPrecondition, error) {
					if id == 10 {
						return lookupFail(ctx, id, n)
					}
					return nil, nil
				}
				offset := len(s.actionExecLog.snapshotLogs())
				engine.HandleEvent(ev)
				synctest.Wait()
				rows := s.actionExecLog.snapshotLogs()[offset:]
				effects := int(s.shellCalls.Load()) + s.http.count()
				if barrier != nil {
					effects = int(barrier.calls.Load()) - 1
					close(barrier.release)
					synctest.Wait()
				}
				wantA := 2
				if phase == "on_expired" {
					wantA = 1
				}
				s.checkCalls(t, map[int]int{10: wantA, 11: 1})
				if len(rows) != 2 {
					t.Fatalf("decision rows=%+v", rows)
				}
				row := lookupRow(t, rows, 10, "skipped", "precondition_lookup_failed")
				if row.ErrorMessage != "precondition lookup failed" {
					t.Errorf("unsafe lookup error %q", row.ErrorMessage)
				}
				status, reason, want := "skipped", "first_match_suppressed", 0
				if tc.runB {
					status, reason, want = "success", "", 1
				} else if tc.state == "unmet" {
					reason = "precondition_not_matched"
				}
				if effects != want {
					t.Errorf("new effects=%d want %d", effects, want)
				}
				b := lookupRow(t, rows, 11, status, reason)
				t.Logf("A=%s B=%s/%s new effects=%d", row.SkipReason, b.Status, b.SkipReason, effects)
			})
		})
	}
}

func TestPreconditionG4(t *testing.T) {
	for _, tc := range []struct {
		name    string
		actions int
		elapsed time.Duration
		calls   map[int]int
		success map[int]bool
	}{
		{"ten_failures", 10, 0, map[int]int{10: 2, 11: 1, 12: 1, 13: 1, 14: 1, 15: 1, 16: 1, 17: 1, 18: 1, 19: 1}, nil},
		{"cumulative", 5, time.Second, map[int]int{10: 2, 11: 2, 12: 2, 13: 1, 14: 1}, map[int]bool{10: true, 11: true}},
		{"blocked_retry", 2, 500 * time.Millisecond, map[int]int{10: 2, 11: 1}, map[int]bool{11: true}},
		{"short_deadline", 2, 26 * time.Second, map[int]int{10: 1, 11: 1}, map[int]bool{11: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, ev := lookupFixture(t, "webhook", "confirmed")
				for len(s.responses.actions) < tc.actions {
					s.addAction()
				}
				start := time.Now()
				s.pc.list = func(ctx context.Context, id, n int) ([]store.ActionPrecondition, error) {
					deadline, ok := ctx.Deadline()
					if !ok || (n == 1 && !deadline.Equal(start.Add(30*time.Second))) {
						t.Errorf("action=%d attempt=%d deadline offset=%v", id, n, deadline.Sub(start))
					}
					switch tc.name {
					case "cumulative":
						if n == 2 {
							select {
							case <-time.After(400 * time.Millisecond):
								return nil, nil
							case <-ctx.Done():
								return nil, ctx.Err()
							}
						}
					case "blocked_retry":
						if id == 11 {
							return nil, nil
						}
						if n == 2 {
							<-ctx.Done()
							return nil, ctx.Err()
						}
					case "short_deadline":
						if id == 11 {
							return nil, nil
						}
						if n == 1 {
							<-time.After(26 * time.Second)
						}
					}
					return lookupFail(ctx, id, n)
				}
				before := testutil.ToFloat64(metrics.PreconditionLookupErrors)
				action.NewEngine(s, "auto").HandleEvent(ev)
				synctest.Wait()
				elapsed := time.Since(start)
				s.checkCalls(t, tc.calls)
				dao4WantCount(t, s.http, len(tc.success))
				delta := testutil.ToFloat64(metrics.PreconditionLookupErrors) - before
				if elapsed != tc.elapsed || delta != float64(tc.actions-len(tc.success)) {
					t.Errorf("elapsed=%v want %v errors=%v want %d", elapsed, tc.elapsed, delta, tc.actions-len(tc.success))
				}
				rows := s.actionExecLog.snapshotLogs()
				if len(rows) != tc.actions {
					t.Fatalf("decision rows=%+v", rows)
				}
				for id := range tc.calls {
					if tc.success[id] {
						lookupRow(t, rows, id, "success", "")
					} else {
						lookupRow(t, rows, id, "skipped", "precondition_lookup_failed")
					}
				}
				t.Logf("elapsed=%v calls=%v requests=%d errors=%v", elapsed, s.pc.calls, s.http.count(), delta)
			})
		})
	}
	for _, event := range []string{"confirmed", "expired", "evicted"} {
		for _, kind := range []string{"shell", "webhook"} {
			t.Run("expired_context_"+event+"_"+kind, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					s, ev := lookupFixture(t, kind, event)
					s.addAction()
					s.addAction()
					start := time.Now()
					s.pc.list = func(ctx context.Context, id, n int) ([]store.ActionPrecondition, error) {
						<-ctx.Done()
						return nil, ctx.Err()
					}
					writes := 0
					s.audit.before = func(ctx context.Context) {
						deadline, ok := ctx.Deadline()
						if !ok || !deadline.Equal(start.Add(31*time.Second)) {
							t.Errorf("log %d deadline offset=%v want 31s", writes, deadline.Sub(start))
						}
						writes++
						if writes <= 2 {
							<-time.After(400 * time.Millisecond)
						}
					}
					action.NewEngine(s, "auto").HandleEvent(ev)
					synctest.Wait()
					s.checkCalls(t, map[int]int{10: 1, 11: 1, 12: 1})
					rows := s.actionExecLog.snapshotLogs()
					if writes != 3 || len(rows) != 3 || s.http.count() != 0 || s.shellCalls.Load() != 0 || time.Since(start) != 30800*time.Millisecond {
						t.Fatalf("writes=%d rows=%+v requests=%d shell=%d elapsed=%v", writes, rows, s.http.count(), s.shellCalls.Load(), time.Since(start))
					}
					for id := 10; id <= 12; id++ {
						row := lookupRow(t, rows, id, "skipped", "precondition_lookup_failed")
						if row.ErrorMessage != "precondition lookup failed" {
							t.Errorf("detail=%q", row.ErrorMessage)
						}
					}
					t.Logf("logs=%d elapsed=%v", len(rows), time.Since(start))
				})
			})
		}
	}
}

func TestPreconditionG5(t *testing.T) {
	for _, tc := range []struct {
		name, kind, event string
		delay             int
	}{
		{"bgp_immediate", "bgp", "expired", 0},
		{"bgp_hold", "bgp", "evicted", 10},
		{"bgp_announcing", "bgp", "expired", 0},
		{"xdrop_immediate", "xdrop", "evicted", 0},
		{"xdrop_hold", "xdrop", "expired", 10},
	} {
		for _, outcome := range []string{"control", "failure"} {
			t.Run(tc.name+"_"+outcome, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctx := context.Background()
					s, ev := lookupFixture(t, tc.kind, "confirmed")
					s.addAction()
					parent, child := &s.responses.actions[0], &s.responses.actions[1]
					parent.PairedWith = intPtr(child.ID)
					child.TriggerPhase, child.AutoGenerated = "on_expired", true
					if tc.kind == "bgp" {
						parent.BGPWithdrawDelayMinutes = tc.delay
					} else {
						parent.UnblockDelayMinutes, child.XDropAction = tc.delay, "unblock"
					}
					engine := action.NewEngine(s, "auto")
					if tc.name == "bgp_announcing" {
						result, err := s.BGPAnnouncements().Attach(ctx, store.BGPAttachParams{Prefix: "192.0.2.10/32", RouteMap: "RTBH", ConnectorID: 7, AttackID: 20, ActionID: intPtr(10)})
						if err != nil || !result.NeedAnnounce {
							t.Fatalf("attach=%+v err=%v", result, err)
						}
						ann, err := s.BGPAnnouncements().Get(ctx, result.AnnouncementID)
						if err != nil || ann == nil || ann.Status != "announcing" || ann.Refcount != 1 {
							t.Fatalf("initial announcement=%+v err=%v", ann, err)
						}
					} else {
						engine.HandleEvent(ev)
						synctest.Wait()
						lookupRow(t, s.actionExecLog.snapshotLogs(), 10, "success", "")
					}
					ev.Type = tc.event
					start := time.Now()
					ev.Attack.EndedAt = &start
					s.pc.calls = map[int]int{}
					wantErrors := 0.
					if outcome == "failure" {
						s.pc.list = lookupFail
						wantErrors = 1
					}
					before := testutil.ToFloat64(metrics.PreconditionLookupErrors)
					engine.HandleEvent(ev)
					synctest.Wait()
					s.checkCalls(t, map[int]int{11: 1})
					if delta := testutil.ToFloat64(metrics.PreconditionLookupErrors) - before; delta != wantErrors || time.Since(start) != 0 {
						t.Errorf("lookup errors=%v want %v elapsed=%v", delta, wantErrors, time.Since(start))
					}
					decision := "success"
					if tc.kind == "bgp" && tc.delay > 0 {
						decision = "scheduled"
					}
					lookupRow(t, s.actionExecLog.snapshotLogs(), 11, decision, "")
					withdrawals := func() int {
						if tc.kind == "bgp" {
							return strings.Count(dao4Read(t, s.commands), "no network 192.0.2.10/32 route-map RTBH")
						}
						count := 0
						for _, req := range s.http.requests {
							if req.Method == "DELETE" {
								count++
								if req.URL.Path != "/rules/rule-1" {
									t.Errorf("unexpected rule path %q", req.URL.Path)
								}
							}
						}
						return count
					}
					checkState := func(status string) {
						t.Helper()
						if tc.kind == "bgp" {
							links, err := s.BGPAnnouncements().ListAttachmentsForAttack(ctx, 20)
							if err != nil || len(links) != 1 || links[0].DetachedAt == nil {
								t.Fatalf("attachments=%+v err=%v", links, err)
							}
							ann, err := s.BGPAnnouncements().Get(ctx, links[0].AnnouncementID)
							if err != nil || ann == nil || ann.Status != status || ann.Refcount != 0 {
								t.Fatalf("announcement=%+v err=%v want %s refcount=0", ann, err, status)
							}
							return
						}
						rules, err := s.XDropActiveRules().ListByAttack(ctx, 20)
						if err != nil || len(rules) != 1 || rules[0].Status != status || rules[0].ExternalRuleID != "rule-1" {
							t.Fatalf("rules=%+v err=%v want %s", rules, err, status)
						}
					}
					delay := time.Duration(tc.delay) * time.Minute
					wantSchedules := map[string]int{}
					if delay > 0 {
						<-time.After(delay - time.Nanosecond)
						synctest.Wait()
						pending, err := s.ScheduledActions().ListPending(ctx)
						if err != nil || len(pending) != 1 || !pending[0].ScheduledFor.Equal(start.Add(delay)) || withdrawals() != 0 {
							t.Fatalf("before deadline pending=%+v err=%v withdrawals=%d", pending, err, withdrawals())
						}
						checkState("delayed")
						t.Logf("before %v pending=1 withdrawals=0", delay)
						<-time.After(time.Nanosecond)
						synctest.Wait()
						wantSchedules["completed"] = 1
					}
					checkState("withdrawn")
					counts, err := s.ScheduledActions().CountByStatus(ctx)
					if err != nil || !maps.Equal(counts, wantSchedules) || withdrawals() != 1 || time.Since(start) != delay {
						t.Fatalf("elapsed=%v schedules=%v err=%v withdrawals=%d", time.Since(start), counts, err, withdrawals())
					}
					t.Logf("elapsed=%v withdrawals=1 schedules=%v", time.Since(start), counts)
				})
			})
		}
	}
	for _, event := range []string{"expired", "evicted"} {
		for _, kind := range []string{"webhook", "shell"} {
			t.Run(event+"_"+kind, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					s, ev := lookupFixture(t, kind, event)
					s.pc.list = lookupFail
					start := time.Now()
					action.NewEngine(s, "auto").HandleEvent(ev)
					synctest.Wait()
					s.checkCalls(t, map[int]int{10: 1})
					rows := s.actionExecLog.snapshotLogs()
					if len(rows) != 1 || time.Since(start) != 0 || s.shellCalls.Load() != 0 || s.http.count() != 0 {
						t.Fatalf("logs=%+v elapsed=%v shell=%d requests=%d", rows, time.Since(start), s.shellCalls.Load(), s.http.count())
					}
					lookupRow(t, rows, 10, "skipped", "precondition_lookup_failed")
				})
			})
		}
	}
}

func TestPreconditionLogReleaseTime(t *testing.T) {
	for _, tc := range []struct {
		name, kind string
		minutes    int
	}{
		{"bgp_immediate", "bgp", 0},
		{"bgp_hold", "bgp", 10},
		{"xdrop_immediate", "xdrop", 0},
		{"xdrop_hold", "xdrop", 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, ev := lookupFixture(t, tc.kind, "confirmed")
				s.addAction()
				parent, child := &s.responses.actions[0], &s.responses.actions[1]
				parent.PairedWith = intPtr(child.ID)
				child.TriggerPhase, child.AutoGenerated = "on_expired", true
				if tc.kind == "bgp" {
					parent.BGPWithdrawDelayMinutes = tc.minutes
				} else {
					parent.UnblockDelayMinutes, child.XDropAction = tc.minutes, "unblock"
				}
				engine := action.NewEngine(s, "auto")
				engine.HandleEvent(ev)
				synctest.Wait()
				lookupRow(t, s.actionExecLog.snapshotLogs(), 10, "success", "")

				s.responses.actions = append(s.responses.actions, store.ResponseAction{
					ID: 12, ResponseID: 1, Priority: 1, Enabled: true, ActionType: "webhook",
					TriggerPhase: "on_expired", Execution: "automatic", RunMode: "once",
				})
				s.pc.calls = map[int]int{}
				s.pc.list = func(ctx context.Context, id, n int) ([]store.ActionPrecondition, error) {
					if id == 12 {
						return lookupFail(ctx, id, n)
					}
					return nil, nil
				}
				// Only the failed webhook lookup has a slow log. Release logs use the normal store.
				probe := &dao14c1Probe{calls: map[string]int{}, hooks: map[string]func(context.Context, int) error{}}
				probe.hook("log_skipped", func(ctx context.Context, _ int) error {
					select {
					case <-time.After(12 * time.Second):
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				})
				s.audit.ActionExecLogRepo = dao14c1Logs{ActionExecLogRepo: s.actionExecLog, p: probe}
				start := time.Now()
				ev.Type, ev.Attack.EndedAt = "expired", &start
				engine.HandleEvent(ev)
				elapsed := time.Since(start)
				synctest.Wait()
				s.checkCalls(t, map[int]int{11: 1, 12: 1})
				if probe.count("log_skipped") != 1 || elapsed != time.Second {
					t.Errorf("skip writes=%d elapsed=%v want 1 write and 1s", probe.count("log_skipped"), elapsed)
				}
				delay := time.Duration(tc.minutes) * time.Minute
				ctx := context.Background()
				if delay > 0 {
					<-time.After(time.Until(start.Add(delay)) - time.Nanosecond)
					synctest.Wait()
					pending, err := s.ScheduledActions().ListPending(ctx)
					if err != nil || len(pending) != 1 || !pending[0].ScheduledFor.Equal(start.Add(delay)) {
						// A late timer cannot advance once the synctest root exits.
						if tc.kind == "bgp" {
							engine.CancelAnnouncementDelay(1, 0, "test cleanup")
						} else {
							engine.CancelDelaysForAttack(ev.DBID)
						}
						synctest.Wait()
						t.Fatalf("pending=%+v err=%v want one release at %v", pending, err, delay)
					}
					<-time.After(time.Nanosecond)
					synctest.Wait()
				}
				var released *time.Time
				if tc.kind == "bgp" {
					ann, err := s.BGPAnnouncements().Get(ctx, 1)
					if err != nil || ann == nil || ann.Status != "withdrawn" ||
						strings.Count(dao4Read(t, s.commands), "no network 192.0.2.10/32 route-map RTBH") != 1 {
						t.Fatalf("expected one BGP withdrawal, announcement=%+v err=%v", ann, err)
					}
					released = ann.WithdrawnAt
				} else {
					rules, err := s.XDropActiveRules().ListByAttack(ctx, ev.DBID)
					if err != nil || len(rules) != 1 || rules[0].Status != "withdrawn" ||
						s.http.count() != 2 || s.http.requests[1].Method != "DELETE" || s.http.requests[1].URL.Path != "/rules/rule-1" {
						t.Fatalf("expected one xDrop withdrawal, rules=%+v err=%v requests=%d", rules, err, s.http.count())
					}
					released = rules[0].WithdrawnAt
				}
				if released == nil || !released.Equal(start.Add(delay)) {
					t.Fatalf("withdrawn at %v want %v", released, start.Add(delay))
				}
				t.Logf("release=%v HandleEvent=%v", released.Sub(start), elapsed)
			})
		})
	}
}

func TestPreconditionLateLookupLog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, ev := lookupFixture(t, "webhook", "confirmed")
		s.pc.list = func(ctx context.Context, id, n int) ([]store.ActionPrecondition, error) {
			<-time.After(29990 * time.Millisecond)
			return lookupFail(ctx, id, n)
		}
		s.audit.before = func(ctx context.Context) {
			select {
			case <-time.After(20 * time.Millisecond):
			case <-ctx.Done():
			}
		}
		counter := metrics.ActionSkip.WithLabelValues("precondition_lookup_failed")
		before := testutil.ToFloat64(counter)
		start := time.Now()
		action.NewEngine(s, "auto").HandleEvent(ev)
		rows := s.actionExecLog.snapshotLogs()
		delta := testutil.ToFloat64(counter) - before
		s.checkCalls(t, map[int]int{10: 1})
		if len(rows) != 1 || delta != 1 || time.Since(start) != 30010*time.Millisecond {
			t.Fatalf("rows=%d skip delta=%v elapsed=%v want 1/1/30.01s", len(rows), delta, time.Since(start))
		}
		lookupRow(t, rows, 10, "skipped", "precondition_lookup_failed")
		t.Logf("rows=%d skip delta=%v elapsed=%v", len(rows), delta, time.Since(start))
	})
}

func TestPreconditionTwoFailureLogs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, ev := lookupFixture(t, "webhook", "confirmed")
		s.addAction()
		s.pc.list = lookupFail
		start := time.Now()
		s.audit.before = func(ctx context.Context) {
			if deadline, ok := ctx.Deadline(); !ok || !deadline.Equal(start.Add(time.Second)) {
				t.Errorf("log deadline offset=%v want 1s", deadline.Sub(start))
			}
			<-time.After(400 * time.Millisecond)
		}
		action.NewEngine(s, "auto").HandleEvent(ev)
		rows := s.actionExecLog.snapshotLogs()
		s.checkCalls(t, map[int]int{10: 2, 11: 1})
		if len(rows) != 2 || rows[0].ActionID != 10 || rows[1].ActionID != 11 || time.Since(start) != 800*time.Millisecond {
			t.Fatalf("logs=%+v elapsed=%v want actions 10, 11 at return after 800ms", rows, time.Since(start))
		}
		for _, id := range []int{10, 11} {
			lookupRow(t, rows, id, "skipped", "precondition_lookup_failed")
		}
		t.Logf("rows=%d elapsed=%v", len(rows), time.Since(start))
	})
}

type lookupGlobalProbe struct {
	store.WebhookConnectorRepo
	started chan time.Time
}

func (r lookupGlobalProbe) ListGlobal(context.Context) ([]store.WebhookConnector, error) {
	r.started <- time.Now()
	return nil, nil
}

func TestPreconditionBlockedLogBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, ev := lookupFixture(t, "webhook", "confirmed")
		s.addAction()
		s.pc.list = lookupFail
		writes := 0
		s.audit.before = func(ctx context.Context) {
			writes++
			<-ctx.Done()
		}
		global := lookupGlobalProbe{started: make(chan time.Time, 1)}
		engine := action.NewEngine(dao14c2Store{Store: s, webhooks: global}, "auto")
		start := time.Now()
		engine.HandleEvent(ev)
		elapsed := time.Since(start)
		synctest.Wait()
		s.checkCalls(t, map[int]int{10: 2, 11: 1})
		select {
		case at := <-global.started:
			if !at.Equal(start) {
				t.Errorf("global dispatch=%v want 0s", at.Sub(start))
			}
		default:
			t.Fatal("global webhook dispatch missing")
		}
		rows := s.actionExecLog.snapshotLogs()
		if elapsed != time.Second || writes != 1 || len(rows) != 0 {
			t.Fatalf("elapsed=%v live writes=%d rows=%d want 1s/1/0", elapsed, writes, len(rows))
		}
		t.Logf("global dispatch=0s elapsed=%v live writes=%d rows=%d", elapsed, writes, len(rows))
	})
}

func TestPreconditionEndedLegacyMismatch(t *testing.T) {
	for _, kind := range []string{"bgp", "xdrop"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, ev := lookupFixture(t, kind, "expired")
				ev.Attack.PeakPPS = 100
				act := &s.responses.actions[0]
				act.Preconditions = []byte(`{"peak_pps":">200"}`)
				if kind == "xdrop" {
					act.XDropAction = "unblock"
				}
				s.pc.list = func(context.Context, int, int) ([]store.ActionPrecondition, error) {
					return []store.ActionPrecondition{{Attribute: "pps", Operator: "gt", Value: "50"}}, errors.New("unavailable")
				}
				// A once action must not even reach the deduplication query after an unmet condition.
				queries := &dao14c2QueryLogs{ActionExecLogRepo: s.actionExecLog}
				s.audit.ActionExecLogRepo = queries
				action.NewEngine(s, "auto").HandleEvent(ev)
				synctest.Wait()
				s.checkCalls(t, map[int]int{10: 1})
				rows := s.actionExecLog.snapshotLogs()
				if len(rows) != 1 || queries.calls.Load() != 0 || s.http.count() != 0 || (kind == "bgp" && dao4Read(t, s.commands) != "") {
					t.Errorf("rows=%d dedup queries=%d requests=%d, expected only one skip", len(rows), queries.calls.Load(), s.http.count())
				}
				row := lookupRow(t, rows, 10, "skipped", "precondition_not_matched")
				if row.ErrorMessage != "legacy precondition failed" {
					t.Errorf("detail=%q", row.ErrorMessage)
				}
				t.Logf("dedup queries=%d reason=%s detail=%s", queries.calls.Load(), row.SkipReason, row.ErrorMessage)
			})
		})
	}
}

func TestPreconditionRetryBoundary(t *testing.T) {
	for _, tc := range []struct {
		name     string
		duration time.Duration
		calls    int
	}{
		{"five_seconds_left", 25 * time.Second, 2},
		{"one_ns_less", 25*time.Second + time.Nanosecond, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, ev := lookupFixture(t, "webhook", "confirmed")
				s.pc.list = func(ctx context.Context, id, n int) ([]store.ActionPrecondition, error) {
					if n == 1 {
						<-time.After(tc.duration)
						return lookupFail(ctx, id, n)
					}
					return nil, nil
				}
				start := time.Now()
				action.NewEngine(s, "auto").HandleEvent(ev)
				synctest.Wait()
				s.checkCalls(t, map[int]int{10: tc.calls})
				if time.Since(start) != tc.duration {
					t.Errorf("elapsed=%v want %v", time.Since(start), tc.duration)
				}
				rows := s.actionExecLog.snapshotLogs()
				if tc.calls == 2 {
					lookupRow(t, rows, 10, "success", "")
					dao4WantCount(t, s.http, 1)
				} else {
					lookupRow(t, rows, 10, "skipped", "precondition_lookup_failed")
					dao4WantCount(t, s.http, 0)
				}
				t.Logf("elapsed=%v calls=%d requests=%d", time.Since(start), s.pc.calls[10], s.http.count())
			})
		})
	}
}
