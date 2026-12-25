package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/littlewolf9527/xsight/node/internal/config"
	"github.com/littlewolf9527/xsight/node/internal/flow"
	"github.com/littlewolf9527/xsight/node/internal/pb"
)

func reserveFlowPort(t *testing.T) (*pb.FlowListenerConfig, func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	release := func() {
		t.Helper()
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return &pb.FlowListenerConfig{
		ListenAddress: conn.LocalAddr().String(), ProtocolMode: "auto", Enabled: true,
		Sources: []*pb.FlowSourceConfig{{DeviceIp: net.IPv6loopback.String(), Enabled: true}},
	}, release
}

func checkFlowPortReleased(t *testing.T, cfg *pb.FlowListenerConfig) {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp6", cfg.ListenAddress)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp6", addr)
	if err != nil {
		t.Fatalf("listener still bound: %v", err)
	}
	conn.Close()
}

func cleanupFlowListeners(t *testing.T, active *[]*flow.Listener) {
	t.Helper()
	t.Cleanup(func() {
		for _, l := range *active {
			l.Stop()
		}
	})
}

// Each exporter sends one template. All subsequent datagrams use the same socket and domain.
func netFlowExporter(t *testing.T, l *flow.Listener) func(*flow.Listener, int64) {
	t.Helper()
	dst, err := net.ResolveUDPAddr("udp6", l.ListenAddr)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback}, dst)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	var seq uint32
	send := func(set []byte) {
		t.Helper()
		var packet []byte
		for _, word := range []uint32{9<<16 | 1, 0, 1700000000, seq, 7} {
			packet = binary.BigEndian.AppendUint32(packet, word)
		}
		seq++
		if _, err := conn.Write(append(packet, set...)); err != nil {
			t.Fatal(err)
		}
	}
	var template []byte
	for _, word := range []uint16{0, 24, 256, 4, 8, 4, 12, 4, 2, 4, 1, 4} {
		template = binary.BigEndian.AppendUint16(template, word)
	}
	send(template)

	data := binary.BigEndian.AppendUint32(nil, 256<<16|20)
	data = append(data, net.ParseIP("198.51.100.9").To4()...)
	data = append(data, net.ParseIP("192.0.2.9").To4()...)
	data = binary.BigEndian.AppendUint32(data, 1)
	data = binary.BigEndian.AppendUint32(data, 64)
	return func(current *flow.Listener, want int64) {
		t.Helper()
		send(data)
		deadline := time.NewTimer(3 * time.Second)
		defer deadline.Stop()
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			decoded := current.RecordsDecoded.Load()
			misses := current.TemplateMisses.Load()
			if misses != 0 || decoded > want {
				t.Fatalf("decoded=%d template misses=%d, want %d/0", decoded, misses, want)
			}
			if decoded == want {
				return
			}
			select {
			case <-deadline.C:
				t.Fatalf("decoded=%d, want %d, unknown=%d errors=%d", decoded, want, current.UnknownExporter.Load(), current.DecodeErrors.Load())
			case <-tick.C:
			}
		}
	}
}

func TestFlowListenerReconcile(t *testing.T) {
	agg := flow.NewFlowAggregator(flow.NewPrefixTrie())
	var active []*flow.Listener
	cleanupFlowListeners(t, &active)
	apply := func(cfg ...*pb.FlowListenerConfig) {
		t.Helper()
		old := active
		if err := applyFlowListeners(cfg, agg, &active); err != nil {
			t.Fatal(err)
		}
		if len(old) > 0 && len(active) > 0 && &old[0] == &active[0] {
			t.Fatal("reused the previous listener slice")
		}
		var health struct {
			Listeners []struct {
				Address string `json:"listen_addr"`
				Mode    string `json:"protocol_mode"`
			} `json:"listeners"`
		}
		if err := json.Unmarshal([]byte(agg.Heartbeat("node", "flow", 1).Health.Message), &health); err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, c := range cfg {
			if !c.Enabled {
				continue
			}
			if n >= len(active) || active[n].ListenAddr != c.ListenAddress || active[n].ProtocolMode != c.ProtocolMode ||
				n >= len(health.Listeners) || health.Listeners[n].Address != c.ListenAddress || health.Listeners[n].Mode != c.ProtocolMode {
				t.Fatalf("listener %d missing or mismatched in active list or heartbeat", n)
			}
			n++
		}
		if len(active) != n || len(health.Listeners) != n {
			t.Fatalf("active=%d heartbeat=%d, want %d each", len(active), len(health.Listeners), n)
		}
	}

	a, releaseA := reserveFlowPort(t)
	b, releaseB := reserveFlowPort(t)
	releaseA()
	releaseB()
	apply(a, b)
	firstA, firstB := active[0], active[1]
	c, releaseC := reserveFlowPort(t)
	releaseC()
	apply(a, b, c)
	if active[0] != firstA || active[1] != firstB {
		t.Fatal("adding C replaced A or B")
	}
	firstC := active[2]
	sendA := netFlowExporter(t, firstA)
	sendB := netFlowExporter(t, firstB)
	sendC := netFlowExporter(t, firstC)
	sendA(firstA, 1)
	sendB(firstB, 1)
	sendC(firstC, 1)

	previous := active
	apply(a, c)
	if active[0] != firstA || active[1] != firstC || previous[1] != firstB {
		t.Fatal("removing B replaced A or C or modified the old slice")
	}
	checkFlowPortReleased(t, b)
	sendA(active[0], 2)
	sendC(active[1], 2)

	a.ProtocolMode = "netflow"
	apply(a, c)
	if active[0] == firstA || active[1] != firstC {
		t.Fatal("protocol change must replace only A")
	}
	newA := active[0]
	sendA = netFlowExporter(t, newA)
	sendA(newA, 1)
	sendC(active[1], 3)
	c.Enabled = false
	apply(a, c)
	if active[0] != newA {
		t.Fatal("disabling C replaced A")
	}
	checkFlowPortReleased(t, c)
	sendA(active[0], 2)
	apply()
	checkFlowPortReleased(t, a)
	t.Log("active=2->3->2->2->1->0 heartbeat matched, decoded A=2 B=1 C=3 replacement A=2")
}

func TestFlowListenerStartFailure(t *testing.T) {
	a, releaseA := reserveFlowPort(t)
	b, releaseB := reserveFlowPort(t)
	releaseB()
	cfg := []*pb.FlowListenerConfig{a, b}
	agg := flow.NewFlowAggregator(flow.NewPrefixTrie())
	var active []*flow.Listener
	cleanupFlowListeners(t, &active)
	var firstB *flow.Listener
	var sendB func(*flow.Listener, int64)
	for attempt := 1; attempt <= 2; attempt++ {
		err := applyFlowListeners(cfg, agg, &active)
		if !errors.Is(err, syscall.EADDRINUSE) || !strings.Contains(err.Error(), a.ListenAddress) {
			t.Fatalf("attempt %d: expected A's address and bind failure, got %v", attempt, err)
		}
		if len(active) != 1 || active[0].ListenAddr != b.ListenAddress {
			t.Fatalf("attempt %d: expected only B active", attempt)
		}
		if attempt == 1 {
			firstB = active[0]
			sendB = netFlowExporter(t, firstB)
		} else if active[0] != firstB {
			t.Fatal("retry replaced B")
		}
		sendB(firstB, int64(attempt))
	}
	releaseA()
	if err := applyFlowListeners(cfg, agg, &active); err != nil {
		t.Fatal(err)
	}
	if len(active) != 2 || active[0].ListenAddr != a.ListenAddress || active[1] != firstB {
		t.Fatal("expected A to start alongside the original B")
	}
	sendA := netFlowExporter(t, active[0])
	sendA(active[0], 1)
	t.Log("A: two bind failures then 1 decoded, B: same instance, 2 decoded")
}

func TestFlowListenerTemplateKept(t *testing.T) {
	a, releaseA := reserveFlowPort(t)
	releaseA()
	a.ProtocolMode = "netflow"
	agg := flow.NewFlowAggregator(flow.NewPrefixTrie())
	var active []*flow.Listener
	cleanupFlowListeners(t, &active)
	if err := applyFlowListeners([]*pb.FlowListenerConfig{a}, agg, &active); err != nil || len(active) != 1 {
		t.Fatalf("initial active=%d err=%v", len(active), err)
	}
	sendData := netFlowExporter(t, active[0])
	sendData(active[0], 1)

	b, releaseB := reserveFlowPort(t)
	releaseB()
	if err := applyFlowListeners([]*pb.FlowListenerConfig{a, b}, agg, &active); err != nil || len(active) != 2 {
		t.Fatalf("after addition active=%d err=%v", len(active), err)
	}
	sendData(active[0], 2)
	t.Log("NetFlow v9 domain=7 templates sent=1 decoded=1->2 misses=0")
}

func TestFlowSourceFields(t *testing.T) {
	lc, release := reserveFlowPort(t)
	release()
	agg := flow.NewFlowAggregator(flow.NewPrefixTrie())
	var active []*flow.Listener
	cleanupFlowListeners(t, &active)

	check := func(want flow.SourceConfig) {
		t.Helper()
		sources := flowSources(lc.Sources)
		if len(sources) != 1 {
			t.Fatalf("converted %d sources, want 1 enabled", len(sources))
		}
		if err := applyFlowListeners([]*pb.FlowListenerConfig{lc}, agg, &active); err != nil || len(active) != 1 {
			t.Fatalf("active=%d err=%v", len(active), err)
		}
		// No packets are sent here. Only this goroutine replaces the private source table.
		table := reflect.ValueOf(active[0]).Elem().FieldByName("sources")
		entry := table.MapIndex(reflect.ValueOf(want.DeviceIP))
		if table.Len() != 1 || !entry.IsValid() {
			t.Fatal("expected exactly the configured device in the listener")
		}
		expected, converted := reflect.ValueOf(want), reflect.ValueOf(sources[0])
		for i := 0; i < expected.NumField(); i++ {
			field := expected.Type().Field(i).Name
			value := expected.Field(i)
			if value.IsZero() || !converted.Field(i).Equal(value) {
				t.Errorf("%s=%v, want nonzero %v", field, converted.Field(i), value)
			}
			if field == "DeviceIP" || field == "SenderIP" {
				value = reflect.ValueOf(netip.MustParseAddr(value.String()))
			}
			if got := entry.Elem().FieldByName(field); !got.Equal(value) {
				t.Errorf("listener %s=%v, want %v", field, got, value)
			}
		}
	}

	lc.Sources = []*pb.FlowSourceConfig{
		{Name: "edge", DeviceIp: "192.0.2.1", SenderIp: "198.51.100.1", VerifySender: true, SampleMode: "force", SampleRate: 37, Enabled: true},
		{DeviceIp: "192.0.2.2", Enabled: false},
	}
	check(flow.SourceConfig{Name: "edge", DeviceIP: "192.0.2.1", SenderIP: "198.51.100.1", VerifySender: true, SampleMode: "force", SampleRate: 37, Enabled: true})
	original := active[0]
	lc.Sources[0] = &pb.FlowSourceConfig{Name: "core", DeviceIp: "2001:db8::1", SenderIp: "2001:db8::2", VerifySender: true, SampleMode: "auto", SampleRate: 93, Enabled: true}
	check(flow.SourceConfig{Name: "core", DeviceIP: "2001:db8::1", SenderIP: "2001:db8::2", VerifySender: true, SampleMode: "auto", SampleRate: 93, Enabled: true})
	if active[0] != original {
		t.Fatal("source update replaced the listener")
	}
	lc.Sources = append(lc.Sources, &pb.FlowSourceConfig{Enabled: true})
	if err := applyFlowListeners([]*pb.FlowListenerConfig{lc}, agg, &active); err != nil || len(active) != 1 || active[0] != original {
		t.Fatalf("invalid device disturbed the listener: %v", err)
	}
	if table := reflect.ValueOf(original).Elem().FieldByName("sources"); table.Len() != 1 || !table.MapIndex(reflect.ValueOf("2001:db8::1")).IsValid() {
		t.Fatal("invalid device must be skipped on update")
	}
	t.Logf("checked %d fields on create and update, sample rates 37 and 93", reflect.TypeOf(flow.SourceConfig{}).NumField())
}

func TestApplyConfigListenerError(t *testing.T) {
	dir := t.TempDir()
	nodeID, err := filepath.Rel("/var/lib/xsight", dir)
	if err != nil {
		t.Fatal(err)
	}
	if path := config.SnapshotPath(nodeID); filepath.Dir(path) != dir {
		t.Fatalf("snapshot path %q outside temporary directory", path)
	}
	trie := flow.NewPrefixTrie()
	var active []*flow.Listener
	cleanupFlowListeners(t, &active)
	apply := newFlowApplyConfig(&config.Config{NodeID: nodeID}, trie, flow.NewFlowAggregator(trie), &active)
	blocked, _ := reserveFlowPort(t)
	invalid := &pb.FlowListenerConfig{
		ListenAddress: "192.0.2.10:2055", ProtocolMode: "netflow", Enabled: true,
		Sources: []*pb.FlowSourceConfig{{Enabled: true}},
	}
	wc := &pb.WatchConfig{
		Prefixes:      []*pb.WatchPrefix{{Prefix: []byte{192, 0, 2, 0}, PrefixLen: 24, Name: "edge"}},
		FlowListeners: []*pb.FlowListenerConfig{blocked, invalid},
	}
	err = apply(wc, 42)
	if !errors.Is(err, syscall.EADDRINUSE) || !strings.Contains(err.Error(), blocked.ListenAddress) ||
		!strings.Contains(err.Error(), invalid.ListenAddress) || !strings.Contains(err.Error(), "invalid device_ip") {
		t.Errorf("expected both failed addresses and causes, got %v", err)
	}
	if len(active) != 0 || trie.Count() != 1 || trie.Match(net.ParseIP("192.0.2.9")) != "192.0.2.0/24" {
		t.Fatalf("active=%d prefixes=%d, want no listeners and new prefix", len(active), trie.Count())
	}
	snap, err := config.LoadSnapshot(nodeID)
	if err != nil || snap == nil {
		t.Fatalf("expected saved snapshot, got %v, err=%v", snap, err)
	}
	if snap.DeliveryVersionApplied != 42 || !reflect.DeepEqual(snap.WatchPrefixes, []config.SnapshotPrefix{{Prefix: "192.0.2.0/24", Name: "edge"}}) {
		t.Errorf("saved version=%d prefixes=%v", snap.DeliveryVersionApplied, snap.WatchPrefixes)
	}
	if len(snap.FlowListeners) != 2 || snap.FlowListeners[0].ListenAddress != blocked.ListenAddress ||
		snap.FlowListeners[0].ProtocolMode != blocked.ProtocolMode || snap.FlowListeners[1].ListenAddress != invalid.ListenAddress {
		t.Fatal("snapshot missing failed listeners")
	}
	t.Logf("snapshot version=%d prefixes=%d failed listeners saved=%d", snap.DeliveryVersionApplied, len(snap.WatchPrefixes), len(snap.FlowListeners))
}
