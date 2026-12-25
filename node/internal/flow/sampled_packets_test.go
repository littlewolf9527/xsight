package flow

import (
	"net"
	"testing"
	"testing/synctest"
)

func TestFlowSampleSampledPackets(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		rates                              []uint32
		packets                            uint64
		duration                           int
		wantPackets, wantSamples, wantTick uint64
	}{
		{"MixedRates", []uint32{1000, 4096}, 1, 0, 5096, 2, 5096},
		{"NetFlow", []uint32{100}, 7, 0, 700, 7, 700},
		{"Duration", []uint32{100}, 7, 4, 700, 7, 175},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				agg := newTestAggregator([]string{"198.51.100.0/24"})
				source := &Source{SampleMode: "auto"}
				for _, rate := range tc.rates {
					agg.Add(FlowRecord{
						SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("198.51.100.1"),
						SrcPort: 53, DstPort: 9000, Protocol: 17,
						Packets: tc.packets, Bytes: tc.packets * 64, SampleRate: rate, Duration: tc.duration,
					}, source)
				}
				msg := flushNow(agg, "n", "flow")
				if len(msg.GetTopFlows()) != 1 || msg.GetGlobalStats().GetMatchedPkts() != tc.wantTick {
					t.Fatalf("flows=%d matched=%d, want 1 and %d", len(msg.GetTopFlows()), msg.GetGlobalStats().GetMatchedPkts(), tc.wantTick)
				}
				f := msg.TopFlows[0]
				if f.Packets != tc.wantPackets || f.SampledPackets != tc.wantSamples || f.BytesTotal != tc.wantPackets*64 {
					t.Fatalf("packets=%d sampled=%d bytes=%d, want %d/%d/%d", f.Packets, f.SampledPackets, f.BytesTotal, tc.wantPackets, tc.wantSamples, tc.wantPackets*64)
				}
				if tc.duration > 1 {
					next := agg.FlushAt(msg.Timestamp+1, "n", "flow", 1)
					if len(next.GetTopFlows()) != 0 || next.GetGlobalStats().GetMatchedPkts() != tc.wantTick {
						t.Fatalf("next tick flows=%d matched=%d, want 0 and %d", len(next.GetTopFlows()), next.GetGlobalStats().GetMatchedPkts(), tc.wantTick)
					}
				}
			})
		})
	}
}
