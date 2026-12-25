package action

import (
	"context"
	"testing"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/store"
)

type flowWindowStore struct {
	store.Store
	store.FlowLogRepo
	rows   []store.FlowLog
	filter store.FlowLogFilter
	bySrc  bool
}

func (s *flowWindowStore) FlowLogs() store.FlowLogRepo { return s }

func (s *flowWindowStore) QueryByDstIP(_ context.Context, f store.FlowLogFilter) ([]store.FlowLog, error) {
	return s.query(f, false), nil
}

func (s *flowWindowStore) QueryBySrcIP(_ context.Context, f store.FlowLogFilter) ([]store.FlowLog, error) {
	return s.query(f, true), nil
}

func (s *flowWindowStore) query(f store.FlowLogFilter, bySrc bool) []store.FlowLog {
	s.filter, s.bySrc = f, bySrc
	var rows []store.FlowLog
	for _, row := range s.rows {
		if !row.Time.Before(f.From) && !row.Time.After(f.To) {
			rows = append(rows, row)
		}
	}
	return rows
}

func TestAnalyzeFlowsWindow(t *testing.T) {
	at := func(second int) time.Time {
		return time.Date(2025, 1, 1, 12, 0, second, 0, time.UTC)
	}
	row := func(second int, samples int64) store.FlowLog {
		return store.FlowLog{
			Time: at(second), SrcIP: "192.0.2.1", DstIP: "198.51.100.1",
			Protocol: 17, SrcPort: 53, SampledPackets: &samples, Packets: samples * 100,
		}
	}
	checkCounts := func(t *testing.T, fa *FlowAnalysis, samples, estimated uint64) {
		t.Helper()
		if fa == nil {
			t.Fatalf("no flow analysis, want %d samples and %d estimated packets", samples, estimated)
		}
		t.Logf("samples=%d estimated=%d", fa.SamplePackets, fa.EstimatedPackets)
		if fa.SamplePackets != samples || fa.EstimatedPackets != estimated {
			t.Errorf("samples=%d estimated=%d, want %d and %d", fa.SamplePackets, fa.EstimatedPackets, samples, estimated)
		}
	}
	attack := store.Attack{
		DecoderFamily: "udp", Direction: "receives", DstIP: "198.51.100.1",
		StartedAt: at(29).Add(22 * time.Millisecond),
	}

	for _, tc := range []struct {
		name      string
		startedAt time.Time
		outbound  bool
	}{
		{"FractionalSecond", attack.StartedAt, false},
		{"WholeSecond", at(29), false},
		{"LastMillisecond", at(29).Add(999 * time.Millisecond), false},
		{"Outbound", attack.StartedAt, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := attack
			a.StartedAt = tc.startedAt
			if tc.outbound {
				a.Direction, a.DstIP = "sends", "192.0.2.1"
			}
			// Powers of two let the total identify the included rows.
			s := &flowWindowStore{rows: []store.FlowLog{row(26, 1), row(27, 2), row(28, 4), row(29, 8), row(30, 16)}}
			fa := analyzeFlows(t.Context(), s, &a)
			t.Logf("From=%v bySrc=%t", s.filter.From, s.bySrc)
			if s.bySrc != tc.outbound {
				t.Errorf("QueryBySrcIP=%t, want %t", s.bySrc, tc.outbound)
			}
			if !s.filter.From.Equal(at(28)) {
				t.Errorf("From=%v, want %v", s.filter.From, at(28))
			}
			checkCounts(t, fa, 28, 2800)
		})
	}

	t.Run("Ended", func(t *testing.T) {
		a := attack
		end := at(31)
		a.EndedAt = &end
		s := &flowWindowStore{rows: []store.FlowLog{row(30, 1), row(31, 2), row(32, 4)}}
		fa := analyzeFlows(t.Context(), s, &a)
		t.Logf("To=%v", s.filter.To)
		if !s.filter.To.Equal(end) {
			t.Errorf("To=%v, want %v", s.filter.To, end)
		}
		checkCounts(t, fa, 3, 300)
	})

	t.Run("DefaultSampleThreshold", func(t *testing.T) {
		s := &flowWindowStore{rows: []store.FlowLog{row(28, 60), row(29, 60)}}
		fa := analyzeFlows(t.Context(), s, &attack)
		tpl := map[string]any{"src_port": "{dominant_src_port}"}
		body := map[string]any{"action": "drop", "protocol": "udp"}
		if fa != nil {
			body["src_port"] = fa.DominantSrcPort
		}
		bodies, hints, _ := shapeXDropBodies(tpl, body, fa, &attack, "udp", false, nil)
		t.Logf("minimum=%d bodies=%v hints=%v", xdropShapeSettings.MinSamplePackets, bodies, hints)
		if xdropShapeSettings.MinSamplePackets != 100 {
			t.Errorf("minimum=%d, want 100", xdropShapeSettings.MinSamplePackets)
		}
		if len(bodies) != 1 || bodies[0]["src_port"] != 53 || len(hints) != 1 || hints[0] != "shape: kept src_port=100%" {
			t.Errorf("expected one rule narrowed to src_port=53, got %v (%v)", bodies, hints)
		}
		checkCounts(t, fa, 120, 12000)
	})
}
