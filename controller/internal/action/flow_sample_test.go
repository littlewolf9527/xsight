package action

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"testing"

	"github.com/littlewolf9527/xsight/controller/internal/store"
)

func analyzeSampleRows(t *testing.T, rows ...store.FlowLog) *FlowAnalysis {
	t.Helper()
	s := newV3Store("")
	s.flows = rows
	fa := analyzeFlows(t.Context(), s, v3Attack(1, "udp", "198.51.100.1"))
	if fa == nil {
		t.Fatal("expected UDP flow analysis")
	}
	return fa
}

func TestFlowAnalysisUnits(t *testing.T) {
	xdp := store.FlowLog{NodeID: "xdp", SrcIP: "192.0.2.1", DstIP: "198.51.100.1", SrcPort: 53, DstPort: 8000, Protocol: 17, Packets: 9000, Bytes: 576000, SampledPackets: new(int64(3))}
	flow := store.FlowLog{NodeID: "flow", SrcIP: "192.0.2.2", DstIP: "198.51.100.1", SrcPort: 123, DstPort: 9000, Protocol: 17, Packets: 1000, Bytes: 64000, SampledPackets: new(int64(1))}
	t.Run("MixedNodes", func(t *testing.T) {
		fa := analyzeSampleRows(t, xdp, flow)
		if fa.SamplePackets != 4 || fa.EstimatedPackets != 10000 || fa.TopSrcIPPct != 90 || fa.TopSrcIPs[0] != xdp.SrcIP ||
			fa.DominantSrcPort != 53 || fa.DominantSrcPortPct != 90 || fa.DominantDstPort != 8000 || fa.DominantDstPortPct != 90 {
			t.Fatalf("want 4 samples, 10000 estimated packets and 90%% shares, got %+v", fa)
		}
		if !reflect.DeepEqual(fa.SrcPortRank, []PortCount{{53, 9000}, {123, 1000}}) || !reflect.DeepEqual(fa.DstPortRank, []PortCount{{8000, 9000}, {9000, 1000}}) {
			t.Fatalf("unexpected port weights: src=%v dst=%v", fa.SrcPortRank, fa.DstPortRank)
		}
		a := v3Attack(1, "udp", xdp.DstIP)
		if got := expandParams("{dominant_src_port_pct}/{dominant_dst_port_pct}", a, "confirmed", "", fa); got != "90/90" {
			t.Fatalf("expanded percentages=%q, want 90/90", got)
		}
		var summary []map[string]json.RawMessage
		if err := json.Unmarshal([]byte(fa.FlowSummaryJSON), &summary); err != nil {
			t.Fatal(err)
		}
		if len(summary) != 2 || len(summary[0]) != 7 || len(summary[1]) != 7 ||
			string(summary[0]["packets"]) != "9000" || string(summary[0]["bytes"]) != "576000" ||
			string(summary[1]["packets"]) != "1000" || string(summary[1]["bytes"]) != "64000" {
			t.Fatalf("unexpected flow summary: %s", fa.FlowSummaryJSON)
		}
	})
	t.Run("MixedLegacy", func(t *testing.T) {
		old := store.FlowLog{NodeID: "legacy", SrcIP: "192.0.2.3", DstIP: "198.51.100.1", SrcPort: 80, DstPort: 8080, Protocol: 17, Packets: 500}
		fa := analyzeSampleRows(t, xdp, flow, old)
		if fa.SamplePackets != 504 || fa.EstimatedPackets != 10500 || fa.TopSrcIPPct != 85 || fa.DominantSrcPortPct != 85 || fa.DominantDstPortPct != 85 {
			t.Fatalf("want 504 samples, 10500 estimated packets and 85%% shares, got %+v", fa)
		}
	})
	t.Run("MaxInt64", func(t *testing.T) {
		row := xdp
		row.Packets, row.SampledPackets = math.MaxInt64, new(int64(math.MaxInt64))
		fa := analyzeSampleRows(t, row)
		if fa.SamplePackets != 1<<40 || fa.EstimatedPackets != 1<<40 || fa.TopSrcIPPct != 100 || fa.DominantSrcPortPct != 100 || fa.DominantDstPortPct != 100 {
			t.Fatalf("want capped totals and 100%% shares, got %+v", fa)
		}
	})
	t.Run("FourLargePorts", func(t *testing.T) {
		rows := make([]store.FlowLog, 4)
		for i := range rows {
			rows[i] = store.FlowLog{SrcIP: fmt.Sprintf("192.0.2.%d", i+1), SrcPort: 53 + i, DstPort: 8000 + i, Protocol: 17, Packets: 1 << 62, SampledPackets: new(int64(1 << 32))}
		}
		fa := analyzeSampleRows(t, rows...)
		if fa.SamplePackets != 4<<32 || fa.EstimatedPackets != 4<<40 || fa.TopSrcIPPct != 25 || fa.DominantSrcPortPct != 25 || fa.DominantDstPortPct != 25 {
			t.Fatalf("want 4 equal shares of 25%%, got %+v", fa)
		}
		for start, rank := range map[int][]PortCount{53: fa.SrcPortRank, 8000: fa.DstPortRank} {
			if len(rank) != 4 {
				t.Fatalf("rank=%v, want 4 ports", rank)
			}
			for i, pc := range rank {
				if pc.Port != start+i || pc.Packets != 1<<40 || pc.Packets*100/fa.EstimatedPackets != 25 {
					t.Errorf("rank[%d]=%+v, want port %d with 25%%", i, pc, start+i)
				}
			}
		}
	})
	t.Run("Negative", func(t *testing.T) {
		bad := flow
		bad.Packets, bad.SampledPackets = -42, new(int64(-7))
		fa := analyzeSampleRows(t, xdp, bad)
		if fa.EstimatedPackets != 9000 || fa.SamplePackets != 3 || fa.TopSrcIPPct != 100 || fa.DominantSrcPortPct != 100 || fa.DominantDstPortPct != 100 {
			t.Fatalf("negative counts must contribute zero, got %+v", fa)
		}
	})
}

func shapeSampleRows(t *testing.T, minimum uint64, rows ...store.FlowLog) ([]map[string]any, []string, []string) {
	t.Helper()
	d3bRestoreTopK(t)
	SetXDropTopKConfig(80, 8)
	SetXDropShapeConfig(80, minimum)
	fa := analyzeSampleRows(t, rows...)
	tpl := map[string]any{"src_port": "{dominant_src_port}"}
	body := map[string]any{"src_port": fa.DominantSrcPort, "action": "drop", "protocol": "udp"}
	return shapeXDropBodies(tpl, body, fa, v3Attack(1, "udp", "198.51.100.1"), "udp", false, nil)
}

func TestXDropSampleThreshold(t *testing.T) {
	for _, tc := range []struct {
		name    string
		packets int64
		sampled *int64
		minimum uint64
		narrow  bool
	}{
		{"BelowMinimum", 50000, new(int64(5)), 1000, false},
		{"LegacyFlow", 50000, nil, 1000, true},
		{"LegacyXDP", 5, nil, 1000, false},
		{"LowerMinimum", 50000, new(int64(5)), 1, true},
		{"Disabled", 50000, new(int64(5)), 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := store.FlowLog{SrcPort: 53, Protocol: 17, Packets: tc.packets, SampledPackets: tc.sampled}
			bodies, hints, items := shapeSampleRows(t, tc.minimum, row)
			want := map[string]any{"action": "drop", "protocol": "udp"}
			wantHints := []string{"shape: samples 5 < 1000", "fallback rate unavailable: missing threshold rule ID"}
			if tc.narrow {
				want["src_port"] = 53
				wantHints = []string{"shape: kept src_port=100%"}
			}
			if len(bodies) != 1 || !reflect.DeepEqual(bodies[0], want) || !reflect.DeepEqual(hints, wantHints) || len(items) != 0 {
				t.Fatalf("bodies=%v hints=%v items=%v, want %v and %v", bodies, hints, items, want, wantHints)
			}
		})
	}
}

func TestXDropSampleTopK(t *testing.T) {
	row := func(port int, packets, sampled int64) store.FlowLog {
		return store.FlowLog{SrcPort: port, Protocol: 17, Packets: packets, SampledPackets: &sampled}
	}
	t.Run("EstimatedShare", func(t *testing.T) {
		bodies, hints, items := shapeSampleRows(t, 1000,
			row(53, 40000, 400), row(123, 30000, 300), row(389, 18000, 180), row(443, 12000, 120))
		if len(bodies) != 3 || len(items) != 3 || !reflect.DeepEqual(hints, []string{"shape: topk src_port=3 88%"}) {
			t.Fatalf("bodies=%v hints=%v items=%v, want K=3 at 88%%", bodies, hints, items)
		}
		for i, port := range []int{53, 123, 389} {
			want := map[string]any{"action": "drop", "protocol": "udp", "src_port": port}
			if !reflect.DeepEqual(bodies[i], want) || items[i] != fmt.Sprintf("shape: item %d/3 src_port=%d", i+1, port) {
				t.Errorf("item %d: body=%v hint=%q, want port %d", i, bodies[i], items[i], port)
			}
		}
	})
	t.Run("BelowMinimum", func(t *testing.T) {
		bodies, hints, items := shapeSampleRows(t, 1000, row(53, 30000, 3), row(123, 20000, 2))
		want := []map[string]any{{"action": "drop", "protocol": "udp"}}
		wantHints := []string{"shape: samples 5 < 1000", "fallback rate unavailable: missing threshold rule ID"}
		if !reflect.DeepEqual(bodies, want) || !reflect.DeepEqual(hints, wantHints) || len(items) != 0 {
			t.Fatalf("expected one broad drop with insufficient samples, got %v %v %v", bodies, hints, items)
		}
	})
	t.Run("ZeroEstimate", func(t *testing.T) {
		bodies, hints, items := shapeSampleRows(t, 1000, row(53, 0, 600), row(123, 0, 400))
		if len(bodies) != 1 || bodies[0]["src_port"] != nil || len(items) != 0 || !reflect.DeepEqual(hints, []string{"shape: dropped src_port=0%", "fallback rate unavailable: missing threshold rule ID"}) {
			t.Fatalf("zero estimate must skip top-k, got %v %v %v", bodies, hints, items)
		}
	})
}
