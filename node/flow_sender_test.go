package main

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/littlewolf9527/xsight/node/internal/config"
	"github.com/littlewolf9527/xsight/node/internal/flow"
	"github.com/littlewolf9527/xsight/node/internal/pb"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const (
	senderAgent = "192.0.2.5"
	senderOther = "192.0.2.6"
	senderIP    = "198.51.100.4"
)

func senderListener() *pb.FlowListenerConfig {
	return &pb.FlowListenerConfig{
		ListenAddress: "192.0.2.10:6343", ProtocolMode: "auto", Enabled: true,
		Sources: []*pb.FlowSourceConfig{{DeviceIp: senderAgent, SenderIp: senderIP, VerifySender: true, Enabled: true, Name: "edge", SampleMode: "force", SampleRate: 10}},
	}
}

func TestFlowSenderWire(t *testing.T) {
	want := senderListener()
	lc := senderListener()
	source := lc.Sources[0]
	source.SenderIp, source.VerifySender = "", false
	// Supply the wire fields independently of the node's generated field numbers.
	wire := protowire.AppendString(protowire.AppendTag(nil, 6, protowire.BytesType), senderIP)
	wire = protowire.AppendVarint(protowire.AppendTag(wire, 7, protowire.VarintType), 1)
	source.ProtoReflect().SetUnknown(wire)
	wc := &pb.WatchConfig{FlowListeners: []*pb.FlowListenerConfig{lc}}
	for name, msg := range map[string]proto.Message{
		"Handshake": &pb.HandshakeResponse{Accepted: true, WatchConfig: wc},
		"Push":      &pb.ConfigPush{WatchConfig: wc},
	} {
		t.Run(name, func(t *testing.T) {
			data, err := proto.Marshal(msg)
			if err != nil {
				t.Fatal(err)
			}
			got := msg.ProtoReflect().New().Interface()
			if err := proto.Unmarshal(data, got); err != nil {
				t.Fatal(err)
			}
			listeners := got.(interface{ GetWatchConfig() *pb.WatchConfig }).GetWatchConfig().GetFlowListeners()
			if len(listeners) != 1 || !proto.Equal(listeners[0], want) {
				t.Fatal("sender fields lost in node message")
			}
		})
	}
}

func TestFlowSenderSnapshotSave(t *testing.T) {
	lc := senderListener()
	lc.Sources = append(lc.Sources, &pb.FlowSourceConfig{DeviceIp: senderOther})
	snap := config.Snapshot{FlowListeners: snapshotFlowListeners([]*pb.FlowListenerConfig{lc, {}})}
	data, err := json.Marshal(&snap)
	if err != nil {
		t.Fatal(err)
	}
	var stored struct {
		Listeners []struct {
			Sources []struct {
				Sender string `json:"sender_ip"`
				Verify bool   `json:"verify_sender"`
			} `json:"sources"`
		} `json:"flow_listeners"`
	}
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	if len(stored.Listeners) != 1 || len(stored.Listeners[0].Sources) != 1 {
		t.Fatal("snapshot must contain only the enabled source")
	}
	s := stored.Listeners[0].Sources[0]
	if s.Sender != senderIP || !s.Verify {
		t.Fatalf("saved sender=%q verify=%v", s.Sender, s.Verify)
	}
}

func TestFlowSenderSnapshotRestore(t *testing.T) {
	var snap config.Snapshot
	if err := json.Unmarshal([]byte(`{"flow_listeners":[{"listen_address":"192.0.2.10:6343","protocol_mode":"auto","sources":[
		{"device_ip":"192.0.2.5","name":"edge","sample_mode":"force","sample_rate":10,"sender_ip":"198.51.100.4","verify_sender":true}
	]}]}`), &snap); err != nil {
		t.Fatal(err)
	}
	listeners := restoreFlowListeners(snap.FlowListeners)
	if len(listeners) != 1 || !proto.Equal(listeners[0], senderListener()) {
		t.Fatal("restored listener differs from stored settings")
	}
}

func TestFlowSenderSnapshotRoundTrip(t *testing.T) {
	lc := senderListener()
	lc.Sources = append(lc.Sources,
		&pb.FlowSourceConfig{DeviceIp: senderOther, Enabled: true, SenderIp: senderIP},
		&pb.FlowSourceConfig{DeviceIp: "2001:db8::1", Enabled: true, VerifySender: true},
	)
	snap := config.Snapshot{FlowListeners: snapshotFlowListeners([]*pb.FlowListenerConfig{lc})}
	data, err := json.Marshal(&snap)
	if err != nil {
		t.Fatal(err)
	}
	var loaded config.Snapshot
	if err := json.Unmarshal(data, &loaded); err != nil {
		t.Fatal(err)
	}
	restored := restoreFlowListeners(loaded.FlowListeners)
	if len(restored) != 1 || !proto.Equal(restored[0], lc) {
		t.Fatal("sender settings changed across snapshot round trip")
	}
}

func TestFlowSenderLegacySnapshotUDP(t *testing.T) {
	var snap config.Snapshot
	if err := json.Unmarshal([]byte(`{"flow_listeners":[{"listen_address":"192.0.2.10:6343","protocol_mode":"auto","sources":[
		{"device_ip":"192.0.2.5","name":"edge","sample_mode":"auto","sample_rate":1}
	]}]}`), &snap); err != nil {
		t.Fatal(err)
	}
	cfg := restoreFlowListeners(snap.FlowListeners)
	if len(cfg) != 1 || len(cfg[0].Sources) != 1 || cfg[0].Sources[0].VerifySender || cfg[0].Sources[0].SenderIp != "" {
		t.Fatal("legacy snapshot must default to disabled verification")
	}
	check, _ := openSenderListener(t, cfg)
	check(senderAgent, 1, 0)
}

func TestFlowSenderApplyUDP(t *testing.T) {
	lc := senderListener()
	lc.Sources = append(lc.Sources, &pb.FlowSourceConfig{DeviceIp: senderOther, Enabled: true, VerifySender: true, SenderIp: net.IPv6loopback.String()})
	check, _ := openSenderListener(t, []*pb.FlowListenerConfig{lc})
	check(senderAgent, 0, 1)
	check(senderOther, 1, 0)
}

func TestFlowSenderHotUpdateUDP(t *testing.T) {
	lc := senderListener()
	lc.Sources[0].VerifySender = false
	lc.Sources = append(lc.Sources, &pb.FlowSourceConfig{DeviceIp: senderOther, Enabled: true, VerifySender: true, SenderIp: senderIP})
	cfg := []*pb.FlowListenerConfig{lc}
	check, update := openSenderListener(t, cfg)
	check(senderAgent, 1, 0)
	check(senderOther, 0, 1)
	lc.Sources[0].VerifySender = true
	update()
	check(senderAgent, 0, 1)
	lc.Sources[1].SenderIp = net.IPv6loopback.String()
	update()
	check(senderOther, 1, 0)
}

func openSenderListener(t *testing.T, cfg []*pb.FlowListenerConfig) (func(string, int64, int64), func()) {
	t.Helper()
	local := &net.UDPAddr{IP: net.IPv6loopback}
	reservation, err := net.ListenUDP("udp6", local)
	if err != nil {
		t.Fatal(err)
	}
	dst := reservation.LocalAddr().(*net.UDPAddr)
	if err := reservation.Close(); err != nil {
		t.Fatal(err)
	}
	cfg[0].ListenAddress = dst.String()
	agg := flow.NewFlowAggregator(flow.NewPrefixTrie())
	var active []*flow.Listener
	if err := applyFlowListeners(cfg, agg, &active); err != nil {
		t.Fatal(err)
	}
	if len(active) != 1 {
		t.Fatal("expected one active listener")
	}
	t.Cleanup(func() {
		for _, l := range active {
			l.Stop()
		}
	})
	original := active[0]
	update := func() {
		t.Helper()
		if err := applyFlowListeners(cfg, agg, &active); err != nil {
			t.Fatal(err)
		}
		if len(active) != 1 || active[0] != original {
			t.Fatal("sender change replaced the listener")
		}
	}
	conn, err := net.DialUDP("udp6", local, dst)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return func(agent string, received, mismatches int64) {
		t.Helper()
		ip := func(s string) uint32 { return binary.BigEndian.Uint32(netip.MustParseAddr(s).AsSlice()) }
		var data []byte
		for _, word := range []uint32{
			5, 1, ip(agent), 0, 1, 100, 1,
			1, 72, 1, 0, 10, 10, 0, 1, 2, 1,
			3, 32, 64, 17, ip("198.51.100.9"), ip("192.0.2.9"), 1000, 2000, 0, 0,
		} {
			data = binary.BigEndian.AppendUint32(data, word)
		}
		if _, err := conn.Write(data); err != nil {
			t.Fatal(err)
		}
		deadline := time.NewTimer(3 * time.Second)
		defer deadline.Stop()
		tick := time.NewTicker(time.Millisecond)
		defer tick.Stop()
		for {
			var status struct {
				Sources []struct {
					Device   string `json:"device_ip"`
					Listen   string `json:"listen_addr"`
					Received int64  `json:"records_received"`
					Count    int64  `json:"sender_mismatch"`
					Last     string `json:"last_mismatch_ip"`
				} `json:"sources"`
			}
			msg := agg.Heartbeat("node", "flow", 1).Health.Message
			if err := json.Unmarshal([]byte(msg), &status); err != nil {
				t.Fatal(err)
			}
			for _, s := range status.Sources {
				if s.Device != agent || s.Received+s.Count == 0 {
					continue
				}
				wantLast := ""
				if mismatches > 0 {
					wantLast = net.IPv6loopback.String()
				}
				if s.Listen != dst.String() || s.Received != received || s.Count != mismatches || s.Last != wantLast || active[0].UnknownExporter.Load() != 0 {
					t.Fatalf("received=%d mismatch=%d last correct=%v unknown=%d, want %d/%d/true/0", s.Received, s.Count, s.Last == wantLast, active[0].UnknownExporter.Load(), received, mismatches)
				}
				t.Logf("received=%d mismatch=%d last correct=%v", s.Received, s.Count, s.Last == wantLast)
				return
			}
			select {
			case <-deadline.C:
				t.Fatal("no result for sFlow datagram")
			case <-tick.C:
			}
		}
	}, update
}
