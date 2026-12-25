package action

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/store"
	"github.com/littlewolf9527/xsight/controller/internal/tracker"
)

// The in-memory repositories normally ignore cancellation on writes.
type deadlineStore struct {
	*v3Store
	upsertDelay time.Duration
	writeBudget time.Duration
	logDelay    time.Duration
	logBudgets  []time.Duration
}
type deadlineRules struct {
	store.XDropActiveRuleRepo
	s *deadlineStore
}
type deadlineLogs struct {
	store.ActionExecLogRepo
	s *deadlineStore
}

func (s *deadlineStore) XDropActiveRules() store.XDropActiveRuleRepo {
	return deadlineRules{s.v3Store.XDropActiveRules(), s}
}

func (s *deadlineStore) ActionExecLog() store.ActionExecLogRepo {
	return deadlineLogs{s.v3Store.ActionExecLog(), s}
}

func (r deadlineRules) Upsert(ctx context.Context, rule *store.XDropActiveRule) (int, error) {
	if deadline, ok := ctx.Deadline(); ok {
		r.s.writeBudget = time.Until(deadline)
	}
	if r.s.upsertDelay > 0 {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(r.s.upsertDelay):
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return r.XDropActiveRuleRepo.Upsert(ctx, rule)
}

func (r deadlineLogs) Create(ctx context.Context, entry *store.ActionExecutionLog) (int, error) {
	deadline, _ := ctx.Deadline()
	r.s.logBudgets = append(r.s.logBudgets, time.Until(deadline))
	if len(r.s.logBudgets) == 1 && r.s.logDelay > 0 {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(r.s.logDelay):
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return r.ActionExecLogRepo.Create(ctx, entry)
}

type deadlineCase struct {
	name                          string
	timeout, upsertDelay          time.Duration
	waitForDeadline, cancelOnPost bool
	wantBudget                    time.Duration
	wantCtxErr                    error
}

func TestXDropCreateCommitAfterDeadline(t *testing.T) {
	for _, tc := range []deadlineCase{
		{name: "expired", timeout: 30 * time.Second, waitForDeadline: true, wantBudget: 5 * time.Second, wantCtxErr: context.DeadlineExceeded},
		{name: "slow_upsert", timeout: 30 * time.Second, upsertDelay: 6 * time.Second, wantBudget: 29 * time.Second},
		{name: "canceled", timeout: 30 * time.Second, cancelOnPost: true, wantBudget: 29 * time.Second, wantCtxErr: context.Canceled},
		{name: "near_deadline", timeout: 2 * time.Second, upsertDelay: 3 * time.Second, wantBudget: 5 * time.Second, wantCtxErr: context.DeadlineExceeded},
		{name: "no_deadline", wantBudget: 5 * time.Second},
	} {
		t.Run(tc.name, tc.run)
	}
}

func (tc deadlineCase) run(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &deadlineStore{v3Store: newV3Store("https://drop.invalid"), upsertDelay: tc.upsertDelay}
		s.conn.APIKey, s.conn.TimeoutMs = "", 60000
		attack := v3Attack(41, "udp", "198.51.100.7")
		create, unblock := v3Action(11, ""), v3Action(12, "")
		unblock.XDropAction, unblock.TriggerPhase = "unblock", "on_expired"
		s.actions = []store.ResponseAction{create, unblock}
		engine := NewEngine(s, "auto")
		var ctx context.Context
		var cancel context.CancelFunc
		if tc.timeout == 0 {
			ctx, cancel = context.WithCancel(context.Background())
		} else {
			ctx, cancel = context.WithTimeout(context.Background(), tc.timeout)
		}
		defer cancel()
		var requests []string
		old := http.DefaultTransport
		defer func() { http.DefaultTransport = old }()
		http.DefaultTransport = dao3RoundTrip(func(req *http.Request) (*http.Response, error) {
			requests = append(requests, req.Method+" "+req.URL.RequestURI())
			code, body := http.StatusNoContent, ""
			if req.Method == http.MethodPost {
				req.Body.Close()
				if tc.waitForDeadline {
					<-ctx.Done()
				} else {
					<-time.After(time.Second)
				}
				if tc.cancelOnPost {
					cancel()
				}
				code, body = http.StatusCreated, `{"id":"late"}`
			}
			return &http.Response{Request: req, StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}, nil
		})

		entry, err := executeXDrop(ctx, s, create, attack, "confirmed", attack.DstIP, "test", create.TriggerPhase, attack.ID, nil, engine)
		if ctx.Err() != tc.wantCtxErr || err != nil || entry != nil {
			t.Fatalf("action err=%v want=%v create err=%v extra log=%v", ctx.Err(), tc.wantCtxErr, err, entry)
		}
		logs := s.logSnapshot()
		state := s.state(attack.ID, create.ID, "late")
		if len(s.rules) != 1 || state != "active" || len(logs) != 1 || logs[0].Status != "success" ||
			logs[0].ExternalRuleID != "late" || logs[0].AttackID != attack.ID || logs[0].ActionID != create.ID ||
			logs[0].ConnectorID == nil || *logs[0].ConnectorID != s.conn.ID {
			t.Fatalf("rules=%d state=%q logs=%+v", len(s.rules), state, logs)
		}
		if s.writeBudget != tc.wantBudget {
			t.Fatalf("write budget=%v want=%v", s.writeBudget, tc.wantBudget)
		}

		entry, err = executeXDrop(t.Context(), s, unblock, attack, "expired", attack.DstIP, "test", unblock.TriggerPhase, attack.ID, nil, engine)
		final := s.state(attack.ID, create.ID, "late")
		if err != nil || entry != nil || final != "withdrawn" || !slices.Equal(requests, []string{"POST /rules", "DELETE /rules/late?claim_ref=a41.x11"}) {
			t.Fatalf("unblock err=%v extra log=%v state=%q requests=%v", err, entry, final, requests)
		}
		t.Logf("action err=%v write budget=%v upsert=%v rules=%d state=%s success logs=%d requests=%v final=%s", ctx.Err(), s.writeBudget, tc.upsertDelay, len(s.rules), state, len(logs), requests, final)
	})
}

func TestXDropRetryAfterUpsertTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &deadlineStore{v3Store: newV3Store("https://drop.invalid"), upsertDelay: 6 * time.Second}
		s.conn.APIKey, s.conn.TimeoutMs = "", 60000
		attack := v3Attack(41, "udp", "198.51.100.7")
		create, unblock := v3Action(11, ""), v3Action(12, "")
		create.RunMode = store.RunModeRetryUntilSuccess
		unblock.XDropAction, unblock.TriggerPhase = "unblock", "on_expired"
		attack.ResponseID = &create.ResponseID
		s.actions = []store.ResponseAction{create, unblock}
		engine := NewEngine(s, "auto")
		var requests []string
		d2HTTP(t, func(req *http.Request) (*http.Response, error) {
			requests = append(requests, req.Method+" "+req.URL.RequestURI())
			if req.Method == http.MethodPost {
				req.Body.Close()
				if len(requests) == 1 {
					<-time.After(29 * time.Second)
					return d2Reply(http.StatusCreated, `{"id":"late"}`), nil
				}
				return d2Reply(http.StatusOK, `{"id":"late","existing":true}`), nil
			}
			return d2Reply(http.StatusNoContent, ""), nil
		})

		engine.HandleEvent(tracker.AttackEvent{Type: "confirmed", DBID: attack.ID, Attack: attack})
		<-time.After(34 * time.Second)
		synctest.Wait()
		if engine.onceInFlight(onceKey{attack.ID, create.ID, create.TriggerPhase}) {
			t.Fatal("first attempt still in flight at 34s")
		}
		done := alreadyExecutedV2(t.Context(), s, attack.ID, create.ID, create.TriggerPhase)
		logs := s.logSnapshot()
		t.Logf("at 34s write budget=%v log budgets=%v rules=%d logs=%d done=%v", s.writeBudget, s.logBudgets, len(s.rules), len(logs), done)
		if !slices.Equal(requests, []string{"POST /rules"}) || s.writeBudget != 5*time.Second ||
			!slices.Equal(s.logBudgets, []time.Duration{0}) || len(s.rules) != 0 || len(logs) != 0 || done {
			t.Errorf("expected both writes to time out after one POST, requests=%v logs=%+v", requests, logs)
		}

		s.upsertDelay = 0
		engine.HandleEvent(tracker.AttackEvent{Type: "updated", DBID: attack.ID, Attack: attack})
		synctest.Wait()
		logs = s.logSnapshot()
		state := s.state(attack.ID, create.ID, "late")
		if !slices.Equal(requests, []string{"POST /rules", "POST /rules"}) || len(s.rules) != 1 || state != "active" ||
			len(logs) != 1 || logs[0].Status != "success" || logs[0].ExternalRuleID != "late" ||
			!alreadyExecutedV2(t.Context(), s, attack.ID, create.ID, create.TriggerPhase) {
			t.Fatalf("retry requests=%v rules=%d state=%q logs=%+v", requests, len(s.rules), state, logs)
		}

		engine.HandleEvent(tracker.AttackEvent{Type: "expired", DBID: attack.ID, Attack: attack})
		synctest.Wait()
		final := s.state(attack.ID, create.ID, "late")
		if !slices.Equal(requests, []string{"POST /rules", "POST /rules", "DELETE /rules/late?claim_ref=a41.x11"}) || final != "withdrawn" {
			t.Fatalf("requests=%v final=%q", requests, final)
		}
		t.Logf("retry state=%s success logs=%d requests=%v final=%s", state, len(logs), requests, final)
	})
}

func TestXDropSlowLogPreventsDuplicateCreate(t *testing.T) {
	for _, tc := range []struct{ mode, event string }{
		{store.RunModeRetryUntilSuccess, "updated"},
		{store.RunModeOnce, "type_upgrade"},
	} {
		t.Run(tc.mode+"_"+tc.event, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d3aRestoreShapeConfig(t)
				SetXDropShapeConfig(80, 1000)
				s := &deadlineStore{v3Store: newV3Store("https://drop.invalid"), logDelay: 6 * time.Second}
				s.conn.APIKey = ""
				attack := d3bAttack()
				create := v3Action(11, d3bSrcTpl)
				create.RunMode = tc.mode
				s.actions = []store.ResponseAction{create}
				s.flows = d3bRows(17, 0, d3bSrc(53, 1000)...)
				engine := NewEngine(s, "auto")
				var ports []int
				d2HTTP(t, func(req *http.Request) (*http.Response, error) {
					if req.Method != http.MethodPost || req.URL.RequestURI() != "/rules" {
						err := fmt.Errorf("unexpected request %s %s", req.Method, req.URL.RequestURI())
						t.Error(err)
						return nil, err
					}
					defer req.Body.Close()
					var body struct {
						Port int `json:"src_port"`
					}
					if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
						t.Error(err)
						return nil, err
					}
					ports = append(ports, body.Port)
					return d2Reply(http.StatusCreated, fmt.Sprintf(`{"id":"port-%d"}`, body.Port)), nil
				})

				engine.HandleEvent(tracker.AttackEvent{Type: "confirmed", DBID: attack.ID, Attack: attack})
				<-time.After(6 * time.Second)
				synctest.Wait()
				if engine.onceInFlight(onceKey{attack.ID, create.ID, create.TriggerPhase}) {
					t.Fatal("first attempt still in flight at 6s")
				}
				logs := s.logSnapshot()
				if !slices.Equal(ports, []int{53}) || s.state(attack.ID, create.ID, "port-53") != "active" ||
					s.writeBudget != 30*time.Second || !slices.Equal(s.logBudgets, []time.Duration{30 * time.Second}) ||
					len(logs) != 1 || logs[0].Status != "success" || logs[0].ExternalRuleID != "port-53" {
					t.Errorf("ports=%v write budget=%v log budgets=%v logs=%+v", ports, s.writeBudget, s.logBudgets, logs)
				}

				s.flows = d3bRows(17, 0, d3bSrc(123, 1000)...)
				if tc.event == "type_upgrade" {
					attack.AttackType = "ntp_reflection"
				}
				fa := analyzeFlows(t.Context(), s, attack)
				if fa == nil || fa.DominantSrcPort != 123 {
					t.Fatalf("second event flow analysis=%+v", fa)
				}
				engine.HandleEvent(tracker.AttackEvent{Type: tc.event, DBID: attack.ID, Attack: attack})
				synctest.Wait()
				logs = s.logSnapshot()
				if !slices.Equal(ports, []int{53}) || len(s.rules) != 1 || len(logs) != 2 ||
					logs[1].Status != "skipped" || logs[1].SkipReason != SkipReasonAlreadyExecuted {
					t.Fatalf("event=%s ports=%v rules=%d logs=%+v", tc.event, ports, len(s.rules), logs)
				}
				t.Logf("log delay=%v budget=%v status=%s event=%s dominant=%d POST ports=%v skip=%s", s.logDelay, s.logBudgets[0], logs[0].Status, tc.event, fa.DominantSrcPort, ports, logs[1].SkipReason)
			})
		})
	}
}

func TestXDropCreateCommitSharedDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &deadlineStore{v3Store: newV3Store("https://drop.invalid"), upsertDelay: 4 * time.Second, logDelay: 4 * time.Second}
		s.conn.APIKey, s.conn.TimeoutMs = "", 60000
		attack := v3Attack(41, "udp", "198.51.100.7")
		create := v3Action(11, "")
		d2HTTP(t, func(req *http.Request) (*http.Response, error) {
			if req.Method != http.MethodPost || req.URL.RequestURI() != "/rules" {
				return nil, fmt.Errorf("unexpected request %s %s", req.Method, req.URL.RequestURI())
			}
			req.Body.Close()
			<-time.After(29 * time.Second)
			return d2Reply(http.StatusCreated, `{"id":"late"}`), nil
		})
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		start := time.Now()
		entry, err := executeXDrop(ctx, s, create, attack, "confirmed", attack.DstIP, "test", create.TriggerPhase, attack.ID, nil, NewEngine(s, "auto"))
		elapsed := time.Since(start)
		state := s.state(attack.ID, create.ID, "late")
		if err != nil || entry != nil || ctx.Err() != context.DeadlineExceeded {
			t.Fatalf("create err=%v extra log=%v action err=%v", err, entry, ctx.Err())
		}
		t.Logf("elapsed=%v write budget=%v log budgets=%v rules=%d state=%q logs=%d", elapsed, s.writeBudget, s.logBudgets, len(s.rules), state, len(s.logSnapshot()))
		if elapsed != 34*time.Second || s.writeBudget != 5*time.Second || !slices.Equal(s.logBudgets, []time.Duration{time.Second}) ||
			len(s.rules) != 1 || state != "active" || len(s.logSnapshot()) != 0 {
			t.Fatal("expected the rule to commit at 33s and the log to time out at 34s")
		}
	})
}
