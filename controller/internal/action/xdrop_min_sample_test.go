package action

import (
	"reflect"
	"testing"

	"github.com/littlewolf9527/xsight/controller/internal/store"
)

func TestXDropMinSampleDefault(t *testing.T) {
	t.Run("Consistency", func(t *testing.T) {
		cfg, err := d3aLoad(t, "")
		if err != nil {
			t.Fatal(err)
		}
		loaded, initial := cfg.Action.XDropMinSamplePackets, xdropShapeSettings.MinSamplePackets
		if loaded != 100 || initial != loaded {
			t.Fatalf("config.Load=%d package=%d, want both 100", loaded, initial)
		}
		t.Logf("config.Load=%d package=%d", loaded, initial)
	})

	row := func(port int, packets, samples int64) store.FlowLog {
		return store.FlowLog{Protocol: 17, SrcPort: port, Packets: packets, SampledPackets: &samples}
	}
	broad := []map[string]any{{"action": "drop"}}
	below := []string{"shape: samples 99 < 100", "fallback rate unavailable: missing threshold rule ID"}
	for _, tc := range []struct {
		name       string
		config     string
		samples    uint64
		rows       []store.FlowLog
		wantBodies []map[string]any
		wantHints  []string
		wantItems  []string
	}{
		{
			name: "Single99", samples: 99,
			rows:       []store.FlowLog{row(53, 8000, 80), row(123, 2000, 19)},
			wantBodies: broad, wantHints: below,
		},
		{
			name: "Single100", samples: 100,
			rows:       []store.FlowLog{row(53, 8000, 80), row(123, 2000, 20)},
			wantBodies: []map[string]any{{"action": "drop", "src_port": 53}},
			wantHints:  []string{"shape: kept src_port=80%"},
		},
		{
			name: "TopK99", samples: 99,
			rows:       []store.FlowLog{row(53, 4000, 40), row(123, 4000, 40), row(389, 2000, 19)},
			wantBodies: broad, wantHints: below,
		},
		{
			name: "TopK100", samples: 100,
			rows:       []store.FlowLog{row(53, 4000, 40), row(123, 4000, 40), row(389, 2000, 20)},
			wantBodies: []map[string]any{{"action": "drop", "src_port": 53}, {"action": "drop", "src_port": 123}},
			wantHints:  []string{"shape: topk src_port=2 80%"},
			wantItems:  []string{"shape: item 1/2 src_port=53", "shape: item 2/2 src_port=123"},
		},
		{
			name: "Explicit1000", samples: 500,
			config:     "action_engine:\n  xdrop_min_sample_packets: 1000\n",
			rows:       []store.FlowLog{row(53, 8000, 400), row(123, 2000, 100)},
			wantBodies: broad,
			wantHints:  []string{"shape: samples 500 < 1000", "fallback rate unavailable: missing threshold rule ID"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := d3aLoad(t, tc.config)
			if err != nil {
				t.Fatal(err)
			}
			d3bRestoreTopK(t)
			SetXDropShapeConfig(cfg.Action.XDropNarrowPct, cfg.Action.XDropMinSamplePackets)
			SetXDropTopKConfig(cfg.Action.XDropTopKPct, cfg.Action.XDropTopKMax)
			fa := analyzeSampleRows(t, tc.rows...)
			if fa.SamplePackets != tc.samples {
				t.Fatalf("samples=%d, want %d", fa.SamplePackets, tc.samples)
			}
			tpl := map[string]any{"src_port": "{dominant_src_port}"}
			body := map[string]any{"action": "drop", "src_port": fa.DominantSrcPort}
			bodies, hints, items := shapeXDropBodies(tpl, body, fa, nil, "udp", false, nil)
			t.Logf("samples=%d minimum=%d bodies=%v hints=%q items=%q", fa.SamplePackets, cfg.Action.XDropMinSamplePackets, bodies, hints, items)
			if !reflect.DeepEqual(bodies, tc.wantBodies) || !reflect.DeepEqual(hints, tc.wantHints) || !reflect.DeepEqual(items, tc.wantItems) {
				t.Fatalf("want bodies=%v hints=%q items=%q", tc.wantBodies, tc.wantHints, tc.wantItems)
			}
		})
	}
}
