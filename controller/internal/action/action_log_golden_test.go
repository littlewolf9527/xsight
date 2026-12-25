package action

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/metrics"
	"github.com/littlewolf9527/xsight/controller/internal/store"
	"github.com/littlewolf9527/xsight/controller/internal/tracker"
	"github.com/prometheus/client_golang/prometheus"
)

type goldenStore struct {
	*v3Store
	targets    []store.XDropConnector
	conditions goldenConditions
	upserts    []store.XDropActiveRule
}

type goldenActive struct {
	store.XDropActiveRuleRepo
	s *goldenStore
}

func (s *goldenStore) XDropActiveRules() store.XDropActiveRuleRepo {
	return goldenActive{s.v3Store.XDropActiveRules(), s}
}

func (r goldenActive) Upsert(ctx context.Context, row *store.XDropActiveRule) (int, error) {
	r.s.mu.Lock()
	r.s.upserts = append(r.s.upserts, *row)
	r.s.mu.Unlock()
	return r.XDropActiveRuleRepo.Upsert(ctx, row)
}

type goldenLegacy struct{ store.ActionsLogRepo }
type goldenConditions struct {
	store.PreconditionRepo
	mismatch, fail int
}
type goldenTargets struct {
	store.XDropTargetRepo
	rows []store.XDropConnector
}
type goldenHooks struct{ v3GlobalWebhooks }
type goldenAnnouncements struct{ td104EmptyBGP }
type goldenOverrides struct{ v3Overrides }
type goldenPrefixes struct{ store.PrefixRepo }
type goldenTemplates struct{ store.ThresholdTemplateRepo }

func (s *goldenStore) ActionsLog() store.ActionsLogRepo              { return goldenLegacy{} }
func (s *goldenStore) Preconditions() store.PreconditionRepo         { return s.conditions }
func (s *goldenStore) XDropTargets() store.XDropTargetRepo           { return goldenTargets{rows: s.targets} }
func (s *goldenStore) WebhookConnectors() store.WebhookConnectorRepo { return goldenHooks{} }
func (s *goldenStore) ShellConnectors() store.ShellConnectorRepo {
	return dao9aShellRepo{connector: store.ShellConnector{ID: 7, Name: "echo", Enabled: true, Command: "/bin/echo"}}
}
func (s *goldenStore) BGPConnectors() store.BGPConnectorRepo       { return &dao4BGPConnectors{} }
func (s *goldenStore) BGPAnnouncements() store.BGPAnnouncementRepo { return goldenAnnouncements{} }
func (s *goldenStore) ManualOverrides() store.ActionManualOverrideRepo {
	return goldenOverrides{v3Overrides{s: s.v3Store}}
}
func (s *goldenStore) Prefixes() store.PrefixRepo                      { return goldenPrefixes{} }
func (s *goldenStore) ThresholdTemplates() store.ThresholdTemplateRepo { return goldenTemplates{} }

func (goldenLegacy) FindByAttackAndAction(context.Context, int, int) (*store.ActionLog, error) {
	return nil, nil
}
func (r goldenConditions) List(_ context.Context, id int) ([]store.ActionPrecondition, error) {
	switch id {
	case r.mismatch:
		return []store.ActionPrecondition{{Attribute: "decoder", Operator: "eq", Value: "tcp"}}, nil
	case r.fail:
		return nil, errors.New("lookup unavailable")
	}
	return nil, nil
}
func (r goldenTargets) List(context.Context, int) ([]store.XDropConnector, error) { return r.rows, nil }
func (goldenHooks) Get(_ context.Context, id int) (*store.WebhookConnector, error) {
	if id != 7 {
		return nil, errors.New("missing connector")
	}
	return &store.WebhookConnector{ID: 7, Name: "alerts", URL: "https://hooks.invalid/notify", Enabled: true, Method: "POST"}, nil
}
func (goldenAnnouncements) Attach(context.Context, store.BGPAttachParams) (store.BGPAttachResult, error) {
	return store.BGPAttachResult{AnnouncementID: 3}, nil
}
func (goldenAnnouncements) Detach(context.Context, int, string, string, int) (store.BGPDetachResult, error) {
	return store.BGPDetachResult{AnnouncementID: 3, RefcountAfter: 1}, nil
}
func (goldenOverrides) Exists(context.Context, int, int, int, string) (bool, error) {
	return false, nil
}
func (goldenPrefixes) Get(context.Context, int) (*store.WatchPrefix, error) {
	return &store.WatchPrefix{Prefix: "198.51.100.0/24", ThresholdTemplateID: new(5)}, nil
}
func (goldenTemplates) Get(context.Context, int) (*store.ThresholdTemplate, error) {
	return &store.ThresholdTemplate{ResponseID: new(1)}, nil
}

type goldenRequest struct{ Method, Path, Body string }
type goldenSnapshot struct {
	Logs             []store.ActionExecutionLog
	Requests         []goldenRequest
	Rules            []store.XDropActiveRule
	Upserts          []store.XDropActiveRule
	Schedules        []store.ScheduledAction
	Skips            map[string]float64
	ActionExecutions map[string]float64
}

func goldenCounters(t *testing.T, counter *prometheus.CounterVec) map[string]float64 {
	t.Helper()
	reg := prometheus.NewRegistry()
	reg.MustRegister(counter)
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]float64{}
	for _, family := range families {
		for _, m := range family.Metric {
			var labels []string
			for _, label := range m.Label {
				labels = append(labels, label.GetValue())
			}
			values[strings.Join(labels, "/")] = m.Counter.GetValue()
		}
	}
	return values
}

func goldenDelta(t *testing.T, counter *prometheus.CounterVec) func() map[string]float64 {
	t.Helper()
	before := goldenCounters(t, counter)
	return func() map[string]float64 {
		delta := goldenCounters(t, counter)
		for key := range delta {
			delta[key] -= before[key]
			if delta[key] == 0 {
				delete(delta, key)
			}
		}
		return delta
	}
}

type goldenCase struct {
	kind, event, mode, policy, variant string
}

func (c goldenCase) run(t *testing.T) []goldenSnapshot {
	s := &goldenStore{v3Store: newV3Store("https://drop.invalid")}
	s.conn.APIKey = ""
	attack := &store.Attack{ID: 41, ResponseID: new(1), PrefixID: new(2), Direction: "receives", DstIP: "198.51.100.7",
		AttackType: "udp_flood", DecoderFamily: "udp", StartedAt: time.Now().UTC().Add(-time.Minute)}
	event := tracker.AttackEvent{Type: c.event, Attack: attack, DBID: 41}
	act := store.ResponseAction{ID: 11, Enabled: true, ResponseID: 1, ActionType: c.kind, TriggerPhase: "on_detected",
		RunMode: c.mode, ExecutionPolicy: c.policy, Execution: "automatic"}
	switch c.kind {
	case "webhook":
		act.WebhookConnectorID = new(7)
	case "shell":
		act.ShellConnectorID = new(7)
		act.ShellExtraArgs = "{event} {prefix}"
	case "bgp":
		act.BGPConnectorID = new(7)
		act.BGPRouteMap = "RTBH"
	case "xdrop":
		act.XDropAction = "filter_l4"
	}
	if event.Type == "expired" || event.Type == "evicted" {
		attack.EndedAt = new(time.Now().UTC())
		if event.Type == "evicted" {
			attack.ReasonCodes = []string{"evicted_by_cap"}
		}
		act.TriggerPhase = "on_expired"
		if c.kind == "xdrop" {
			act.XDropAction = "unblock"
		}
	}
	if c.policy != "" {
		act.TriggerPhase = ""
	}
	mode := "auto"
	var release chan struct{}
	switch c.variant {
	case "outbound":
		attack.Direction = "sends"
	case "template", "outbound_template":
		attack.ResponseID = nil
		if c.variant == "outbound_template" {
			attack.Direction = "sends"
		}
	case "observe":
		mode = "observe"
	case "manual":
		act.Execution = "manual"
	case "inflight":
		release = make(chan struct{})
	case "concurrent":
		s.actions = append(s.actions, store.ResponseAction{ID: 10, ResponseID: 1, Enabled: true,
			ActionType: "shell", ShellConnectorID: new(7), TriggerPhase: "on_detected", RunMode: "once"})
	case "create_override", "create_override_multi":
		if c.variant == "create_override_multi" {
			s.targets = []store.XDropConnector{s.conn, {ID: 8, Name: "second", Enabled: true, APIURL: "https://other.invalid/second"}}
		}
		s.overrides = []store.ActionManualOverride{{AttackID: event.DBID, ActionID: act.ID, ConnectorID: s.conn.ID, ExternalRuleID: "prior"}}
	case "first_match", "condition", "lookup":
		if c.variant == "condition" {
			s.conditions.mismatch = act.ID
		}
		if c.variant == "lookup" {
			s.conditions.fail = act.ID
		}
		s.actions = append(s.actions, act)
		act.ID++
	case "decoder":
		attack.DecoderFamily = "ip"
	case "no_connector":
		s.conn.Enabled = false
	case "disabled":
		s.conn.Enabled = false
		s.targets = []store.XDropConnector{s.conn}
	case "missing":
		act.WebhookConnectorID = new(8)
	case "rate":
		act.XDropAction = "rate_limit"
	case "partial":
		act.XDropCustomPayload = json.RawMessage(d3bDstTpl)
		for i, weight := range []int64{410, 290, 180, 120} {
			s.flows = append(s.flows, store.FlowLog{SrcIP: fmt.Sprintf("192.0.2.%d", i+1), DstIP: attack.DstIP,
				Protocol: 17, SrcPort: 3001 + i, DstPort: 8001 + i, Packets: weight})
		}
	case "immediate", "delayed", "removed", "last_connector":
		if c.variant == "last_connector" {
			s.targets = []store.XDropConnector{s.conn, {ID: 8, Name: "unused", Enabled: true, APIURL: "https://other.invalid"}}
		}
		origin := store.ResponseAction{ID: 10, ActionType: "xdrop", TriggerPhase: "on_detected"}
		if c.variant == "delayed" {
			origin.UnblockDelayMinutes = 1
		}
		s.actions = append(s.actions, origin)
		row := &store.XDropActiveRule{AttackID: event.DBID, ActionID: origin.ID, ConnectorID: s.conn.ID, ExternalRuleID: "prior", Status: "active"}
		if _, err := s.XDropActiveRules().Upsert(t.Context(), row); err != nil {
			t.Fatal(err)
		}
		if c.variant == "removed" {
			s.overrides = []store.ActionManualOverride{{AttackID: event.DBID, ActionID: origin.ID, ConnectorID: s.conn.ID, ExternalRuleID: row.ExternalRuleID}}
		}
	}
	s.actions = append(s.actions, act)
	var latency time.Duration
	if c.kind == "xdrop" && c.event == "confirmed" && c.mode == "once" && c.variant == "" {
		latency = 17 * time.Millisecond
	}
	if c.variant == "immediate" {
		latency = 23 * time.Millisecond
	}
	var requests []goldenRequest
	transport := dao3RoundTrip(func(req *http.Request) (*http.Response, error) {
		var b []byte
		if req.Body != nil {
			var err error
			b, err = io.ReadAll(req.Body)
			req.Body.Close()
			if err != nil {
				return nil, err
			}
		}
		body := string(b)
		if req.URL.Host == "hooks.invalid" {
			now := time.Now()
			body = strings.Replace(body, `"timestamp":"`+now.Format(time.RFC3339)+`"`, `"timestamp":"`+now.UTC().Format(time.RFC3339)+`"`, 1)
		}
		s.mu.Lock()
		requests = append(requests, goldenRequest{req.Method, req.URL.RequestURI(), body})
		n := len(requests)
		s.mu.Unlock()
		if release != nil {
			<-release
		}
		if latency > 0 {
			<-time.After(latency)
		}
		code, reply := 201, fmt.Sprintf(`{"id":"rule-%d"}`, n)
		header := make(http.Header)
		switch {
		case req.URL.Host == "hooks.invalid":
			code, reply = 200, "ok"
		case req.Method == "DELETE":
			code, reply = 204, ""
		case c.variant == "4xx":
			code, reply = 422, `{"error":"invalid"}`
		case c.variant == "redirect":
			code, reply = 307, ""
			header.Set("Location", "https://drop.invalid/other")
		case c.variant == "transport":
			return nil, errors.New("unavailable")
		case c.variant == "missing_id":
			reply = `{}`
		case c.variant == "partial" && n == 2:
			code, reply = 503, "busy"
		}
		return &http.Response{Request: req, StatusCode: code, Header: header, Body: io.NopCloser(strings.NewReader(reply))}, nil
	})
	oldHTTP, oldWebhook := http.DefaultTransport, WebhookTransport
	http.DefaultTransport, WebhookTransport = transport, transport
	t.Cleanup(func() { http.DefaultTransport, WebhookTransport = oldHTTP, oldWebhook })

	skips := goldenDelta(t, metrics.ActionSkip)
	executions := goldenDelta(t, metrics.ActionExecutions)
	snapshot := func() goldenSnapshot {
		skipDelta, execDelta := skips(), executions()
		// The delayed worker can write again after the first snapshot.
		s.mu.Lock()
		defer s.mu.Unlock()
		logs := slices.Clone(s.logs)
		// Only independent actions may interleave. Preserve commit order within
		// each action, including the failed item at the end of a partial create.
		if c.variant == "first_match" || c.variant == "concurrent" {
			slices.SortStableFunc(logs, func(a, b store.ActionExecutionLog) int { return a.ActionID - b.ActionID })
			for i := range logs {
				logs[i].ID = i + 1
			}
		}
		for i := range logs {
			logs[i].ExecutedAt = logs[i].ExecutedAt.UTC()
			if ts := logs[i].ScheduledFor; ts != nil {
				logs[i].ScheduledFor = new(ts.UTC())
			}
		}
		var rules []store.XDropActiveRule
		for _, r := range s.rules {
			rules = append(rules, r)
		}
		slices.SortFunc(rules, func(a, b store.XDropActiveRule) int { return a.ID - b.ID })
		schedules := slices.Clone(s.schedules)
		for i := range schedules {
			schedules[i].ScheduledFor = schedules[i].ScheduledFor.UTC()
		}
		return goldenSnapshot{
			Logs: logs, Requests: slices.Clone(requests), Rules: rules, Upserts: slices.Clone(s.upserts),
			Schedules: schedules, Skips: skipDelta, ActionExecutions: execDelta,
		}
	}
	e := NewEngine(metrics.InstrumentStore(s), mode)
	e.HandleEvent(event)
	synctest.Wait()
	if latency > 0 {
		// Wait alone does not advance the virtual clock past the transport timer.
		<-time.After(latency)
		synctest.Wait()
	}
	if release != nil {
		e.HandleEvent(event)
		synctest.Wait()
		close(release)
		synctest.Wait()
	}
	states := []goldenSnapshot{snapshot()}
	if c.variant == "delayed" {
		<-time.After(time.Minute)
		synctest.Wait()
		states = append(states, snapshot())
	}
	return states
}

func TestActionLogGolden(t *testing.T) {
	cases := map[string]goldenCase{}
	for _, kind := range []string{"webhook", "xdrop", "shell", "bgp", "xdrop_api", "unknown"} {
		for _, event := range []string{"confirmed", "updated", "type_upgrade", "expired", "evicted"} {
			for _, mode := range []string{"once", "periodic", "retry_until_success", ""} {
				name := mode
				if mode == "" {
					name = "empty"
				}
				cases[kind+"_"+event+"_"+name] = goldenCase{kind: kind, event: event, mode: mode}
			}
			for _, policy := range []string{"once_on_enter", "periodic", "retry_until_success", "once_on_exit"} {
				cases[kind+"_"+event+"_legacy_"+policy] = goldenCase{kind: kind, event: event, policy: policy}
			}
		}
	}
	for _, variant := range []string{"outbound", "observe", "manual", "first_match", "condition", "lookup", "decoder", "no_connector", "disabled", "4xx", "redirect", "transport", "missing_id", "rate", "partial", "create_override", "create_override_multi"} {
		cases[variant] = goldenCase{kind: "xdrop", event: "confirmed", mode: "once", variant: variant}
	}
	for _, variant := range []string{"immediate", "delayed", "removed", "no_rules", "last_connector"} {
		cases[variant] = goldenCase{kind: "xdrop", event: "expired", mode: "once", variant: variant}
	}
	for _, variant := range []string{"template", "outbound_template", "missing", "concurrent"} {
		cases[variant] = goldenCase{kind: "webhook", event: "confirmed", mode: "once", variant: variant}
	}
	cases["outbound_bgp"] = goldenCase{kind: "bgp", event: "confirmed", mode: "once", variant: "outbound"}
	cases["legacy_inflight"] = goldenCase{kind: "webhook", event: "confirmed", policy: "once_on_enter", variant: "inflight"}

	data, err := os.ReadFile("testdata/action_log.json")
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]json.RawMessage
	if err := json.Unmarshal(data, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) != len(cases) {
		t.Fatalf("fixtures=%d cases=%d", len(want), len(cases))
	}
	for _, name := range slices.Sorted(maps.Keys(cases)) {
		c := cases[name]
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				got, err := json.Marshal(c.run(t))
				if err != nil {
					t.Fatal(err)
				}
				var compact bytes.Buffer
				if err := json.Compact(&compact, want[name]); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, compact.Bytes()) {
					t.Errorf("got %s\nwant %s", got, compact.Bytes())
				}
			})
		})
	}
}
