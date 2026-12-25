package tests

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/action"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

func TestEndedSweepBeforeLookupLog(t *testing.T) {
	for _, mode := range []string{"Normal", "Blocked"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, ev := lookupFixture(t, "webhook", "expired")
				s.pc.list = lookupFail
				s.xdropConnectors.connectors = []store.XDropConnector{{ID: 7, Enabled: true, APIURL: "http://192.0.2.20"}}
				_, err := s.XDropActiveRules().Upsert(t.Context(), &store.XDropActiveRule{
					AttackID: ev.DBID, ActionID: 11, ConnectorID: 7, ExternalRuleID: "rule-1", Status: "active",
				})
				if err != nil {
					t.Fatal(err)
				}
				probe := &dao14c1Probe{calls: map[string]int{}, hooks: map[string]func(context.Context, int) error{}}
				release := make(chan struct{})
				if mode == "Blocked" {
					probe.hook("log_skipped", func(context.Context, int) error {
						<-release
						return nil
					})
				}
				engine := action.NewEngine(dao14c1Store{
					Store: s, sched: s.ScheduledActions(), atks: s.Attacks(), conns: s.BGPConnectors(),
					anns: dao14c1Anns{BGPAnnouncementRepo: s.BGPAnnouncements(), p: probe},
					logs: dao14c1Logs{ActionExecLogRepo: s.ActionExecLog(), p: probe},
				}, "auto")
				start := time.Now()
				returned := make(chan struct{}, 1)
				go func() {
					engine.HandleEvent(ev)
					returned <- struct{}{}
				}()
				synctest.Wait()
				rules, err := s.XDropActiveRules().ListByAttack(t.Context(), ev.DBID)
				if probe.count("log_skipped") != 1 || (len(returned) == 0) != (mode == "Blocked") {
					t.Errorf("skip writes=%d returns=%d", probe.count("log_skipped"), len(returned))
				}
				if err != nil || len(rules) != 1 || rules[0].Status != "withdrawn" || rules[0].WithdrawnAt == nil ||
					!rules[0].WithdrawnAt.Equal(start) || s.http.count() != 1 {
					t.Errorf("expected withdrawal at event time, requests=%d err=%v", s.http.count(), err)
				} else {
					t.Logf("withdrawal=%v DELETE=1", rules[0].WithdrawnAt.Sub(start))
				}
				close(release)
				synctest.Wait()
				s.checkCalls(t, map[int]int{10: 1})
				lookupRow(t, s.actionExecLog.snapshotLogs(), 10, "skipped", "precondition_lookup_failed")
				if len(returned) != 1 || probe.count("listed_attachments") != 1 || s.http.count() != 1 ||
					s.http.requests[0].Method != "DELETE" || s.http.requests[0].URL.Path != "/rules/rule-1" {
					t.Fatalf("returns=%d sweeps=%d requests=%d", len(returned), probe.count("listed_attachments"), s.http.count())
				}
			})
		})
	}
}
