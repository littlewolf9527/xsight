package main

import (
	"encoding/json"
	"testing"

	"github.com/littlewolf9527/xsight/node/internal/flow"
	"github.com/littlewolf9527/xsight/node/internal/pb"
)

func TestFlowListenerSameAddressDifferentModes(t *testing.T) {
	initial, release := reserveFlowPort(t)
	initial.ProtocolMode = "netflow"
	initial.Sources = []*pb.FlowSourceConfig{{DeviceIp: "192.0.2.3", Enabled: true}}
	agg := flow.NewFlowAggregator(flow.NewPrefixTrie())
	var active []*flow.Listener
	cleanupFlowListeners(t, &active)
	release()
	if err := applyFlowListeners([]*pb.FlowListenerConfig{initial}, agg, &active); err != nil || len(active) != 1 {
		t.Fatalf("initial listeners=%d err=%v", len(active), err)
	}
	original := active[0]
	configs := []*pb.FlowListenerConfig{
		{ListenAddress: initial.ListenAddress, ProtocolMode: "sflow", Enabled: true,
			Sources: []*pb.FlowSourceConfig{{Name: "A", DeviceIp: "192.0.2.1", Enabled: true}}},
		{ListenAddress: initial.ListenAddress, ProtocolMode: "netflow", Enabled: true,
			Sources: []*pb.FlowSourceConfig{{Name: "B", DeviceIp: "192.0.2.2", Enabled: true}}},
	}
	if err := applyFlowListeners(configs, agg, &active); err != nil || len(active) != 2 {
		t.Fatalf("mixed listeners=%d err=%v", len(active), err)
	}
	if active[0] == active[1] {
		active = active[:1]
		t.Fatal("both modes consumed the same listener")
	}
	if active[0] == original || active[1] != original {
		t.Fatalf("original listener reused for %s instead of NetFlow or replaced", active[0].ProtocolMode)
	}
	// Heartbeat sources identify only the address, so inspect each listener separately.
	probe := flow.NewFlowAggregator(flow.NewPrefixTrie())
	for i, listener := range active {
		want := configs[i]
		if listener.ListenAddr != initial.ListenAddress || listener.ProtocolMode != want.ProtocolMode {
			t.Fatalf("listener %d: got mode=%s, want same address and mode=%s", i, listener.ProtocolMode, want.ProtocolMode)
		}
		probe.SetListeners([]*flow.Listener{listener})
		var health struct {
			Sources []struct {
				DeviceIP string `json:"device_ip"`
			} `json:"sources"`
		}
		if err := json.Unmarshal([]byte(probe.Heartbeat("node", "flow", 1).Health.Message), &health); err != nil {
			t.Fatal(err)
		}
		if len(health.Sources) != 1 || health.Sources[0].DeviceIP != want.Sources[0].DeviceIp {
			t.Fatalf("%s sources=%v want only %s", listener.ProtocolMode, health.Sources, want.Sources[0].Name)
		}
	}
	if err := applyFlowListeners(nil, agg, &active); err != nil || len(active) != 0 {
		t.Fatalf("remaining listeners=%d err=%v", len(active), err)
	}
	checkFlowPortReleased(t, initial)
	t.Log("listeners=1->2->0 new sFlow=A original NetFlow=B, ordinary UDP socket rebound")
}
