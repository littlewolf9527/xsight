package collector

import (
	"net"
	"testing"
	"time"

	"github.com/littlewolf9527/xsight/node/internal/sampler"
)

func TestXDPFlowSampleRateBeforeAdjustment(t *testing.T) {
	c := New(nil, 0)
	c.appliedRate = 10
	c.SetFlowTable(sampler.NewFlowTable())
	for range 3 {
		c.flowTable.Add(sampler.PacketSample{SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("198.51.100.1"), PacketLength: 64})
	}
	now := time.Unix(100, 0)
	r := &Report{Timestamp: now, Global: GlobalDelta{MatchedPkts: 200, SrcMatchedPkts: 50}}
	c.collectTopFlows(r, func(pps uint64, at time.Time) uint32 {
		if pps != 250 || at != now || c.appliedRate != 10 {
			t.Fatalf("adjustment input pps=%d time=%v rate=%d", pps, at, c.appliedRate)
		}
		c.appliedRate = 20
		return c.appliedRate
	})
	if r.FlowSampleRate != 10 || r.SampleRate != 20 {
		t.Fatalf("flow rate=%d local rate=%d, want 10/20", r.FlowSampleRate, r.SampleRate)
	}
	if len(r.TopFlows) != 1 || r.TopFlows[0].Stats.Packets != 3 || r.TopFlows[0].Stats.Bytes != 192 {
		t.Fatalf("expected one unscaled flow with 3 packets and 192 bytes, got %v", r.TopFlows)
	}
}
