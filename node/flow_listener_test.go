package main

import (
	"bytes"
	"errors"
	"log"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/littlewolf9527/xsight/node/internal/config"
	"github.com/littlewolf9527/xsight/node/internal/flow"
	"github.com/littlewolf9527/xsight/node/internal/pb"
)

func TestFlowListenerDuplicateAddress(t *testing.T) {
	a, release := reserveFlowPort(t)
	release()
	b := &pb.FlowListenerConfig{ListenAddress: a.ListenAddress, ProtocolMode: a.ProtocolMode, Enabled: true}
	agg := flow.NewFlowAggregator(flow.NewPrefixTrie())
	var active []*flow.Listener
	cleanupFlowListeners(t, &active)
	apply := func(listeners ...*pb.FlowListenerConfig) {
		t.Helper()
		if err := applyFlowListeners(listeners, agg, &active); err != nil || len(active) != len(listeners) {
			t.Fatalf("active=%d want=%d err=%v", len(active), len(listeners), err)
		}
	}
	// Start with one reusable listener so both entries compete for the same instance.
	apply(a)
	first := active[0]
	apply(a, b)
	if active[0] == active[1] {
		active = active[:1] // Cleanup must stop the aliased instance only once.
		t.Fatal("same listener reused twice")
	}
	if active[0] != first || active[1].ListenAddr != a.ListenAddress {
		t.Fatal("expected the original listener and another instance at the same address")
	}
	second := active[1]
	apply(a)
	if active[0] != first && active[0] != second {
		t.Fatal("neither duplicate was retained")
	}
	apply()
	checkFlowPortReleased(t, a)
	t.Log("active=1->2->1->0, ordinary UDP socket rebound")
}

func TestFlowListenerFailurePrefixes(t *testing.T) {
	blocked, _ := reserveFlowPort(t)
	invalid := &pb.FlowListenerConfig{
		ListenAddress: "192.0.2.10:2055", ProtocolMode: "netflow", Enabled: true,
		Sources: []*pb.FlowSourceConfig{{Enabled: true}},
	}
	var active []*flow.Listener
	cleanupFlowListeners(t, &active)
	var logs bytes.Buffer
	old := log.Writer()
	log.SetOutput(&logs)
	err := applyFlowListeners([]*pb.FlowListenerConfig{invalid, blocked}, flow.NewFlowAggregator(flow.NewPrefixTrie()), &active)
	log.SetOutput(old)
	if len(active) != 0 || !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("active=%d err=%v, want no listeners and a bind error", len(active), err)
	}
	for _, want := range []string{
		"flow: failed to create listener " + invalid.ListenAddress + ": invalid device_ip",
		"flow: failed to start listener " + blocked.ListenAddress + ": ",
	} {
		if !strings.Contains(logs.String(), want) || !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in logs=%q or err=%v", want, logs.String(), err)
		}
	}
}

func TestApplyConfigListenerSuccess(t *testing.T) {
	dir := t.TempDir()
	nodeID, err := filepath.Rel("/var/lib/xsight", dir)
	if err != nil {
		t.Fatal(err)
	}
	if path := config.SnapshotPath(nodeID); filepath.Dir(path) != dir {
		t.Fatalf("snapshot path %q outside temporary directory", path)
	}
	a, releaseA := reserveFlowPort(t)
	b, releaseB := reserveFlowPort(t)
	a.Sources = []*pb.FlowSourceConfig{{DeviceIp: "192.0.2.1", Name: "edge", Enabled: true}}
	b.ProtocolMode, b.Sources = "netflow", nil
	releaseA()
	releaseB()
	trie := flow.NewPrefixTrie()
	var active []*flow.Listener
	cleanupFlowListeners(t, &active)
	apply := newFlowApplyConfig(&config.Config{NodeID: nodeID}, trie, flow.NewFlowAggregator(trie), &active)
	wc := &pb.WatchConfig{
		Prefixes:      []*pb.WatchPrefix{{Prefix: []byte{192, 0, 2, 0}, PrefixLen: 24, Name: "edge"}},
		FlowListeners: []*pb.FlowListenerConfig{a, b},
	}
	if err := apply(wc, 43); err != nil || len(active) != 2 {
		t.Fatalf("active=%d want=2 err=%v", len(active), err)
	}
	snap, err := config.LoadSnapshot(nodeID)
	if err != nil || snap == nil {
		t.Fatalf("expected saved snapshot, got %v err=%v", snap, err)
	}
	want := []config.SnapshotFlowListener{
		{ListenAddress: a.ListenAddress, ProtocolMode: "auto", Sources: []config.SnapshotFlowSource{{DeviceIP: "192.0.2.1", Name: "edge"}}},
		{ListenAddress: b.ListenAddress, ProtocolMode: "netflow"},
	}
	if snap.DeliveryVersionApplied != 43 || !reflect.DeepEqual(snap.FlowListeners, want) ||
		!reflect.DeepEqual(snap.WatchPrefixes, []config.SnapshotPrefix{{Prefix: "192.0.2.0/24", Name: "edge"}}) {
		t.Fatalf("unexpected saved snapshot: %+v", snap)
	}
	t.Logf("version=%d prefixes=%d active=%d saved=%d", snap.DeliveryVersionApplied, len(snap.WatchPrefixes), len(active), len(snap.FlowListeners))
}
