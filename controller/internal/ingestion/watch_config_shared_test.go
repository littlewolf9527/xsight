package ingestion

import (
	"context"
	"net"
	"testing"

	"github.com/littlewolf9527/xsight/controller/internal/configpub"
	pb "github.com/littlewolf9527/xsight/controller/internal/pb"
	"github.com/littlewolf9527/xsight/controller/internal/store"
	"google.golang.org/protobuf/proto"
)

type sharedWatchStore struct {
	senderWatchStore
	prefixes dao3PushStore
}

func (s *sharedWatchStore) Prefixes() store.PrefixRepo      { return s.prefixes.Prefixes() }
func (*sharedWatchStore) FlowSources() store.FlowSourceRepo { return sharedWatchSources{} }

type sharedWatchSources struct{ store.FlowSourceRepo }

func (sharedWatchSources) List(_ context.Context, listener int) ([]store.FlowSource, error) {
	if listener != 8 {
		return nil, nil
	}
	return []store.FlowSource{{
		ListenerID: 8, DeviceIP: "192.0.2.10", SenderIP: "198.51.100.20", VerifySender: true,
		Name: "exporter", Enabled: true, SampleMode: "force", SampleRate: 100,
	}}, nil
}

type sharedWatchStream struct {
	pb.XSightService_ControlStreamServer
	pushes []*pb.ConfigPush
}

func (s *sharedWatchStream) Send(msg *pb.ControlMessage) error {
	s.pushes = append(s.pushes, msg.GetConfigPush())
	return nil
}

func TestWatchConfigShared(t *testing.T) {
	s := &sharedWatchStore{}
	s.prefixes.rows = []store.WatchPrefix{
		{Prefix: "192.0.2.0/24", Name: "v4", Enabled: true},
		{Prefix: "198.51.100.0/24", Name: "disabled", Enabled: false},
		{Prefix: "0.0.0.0/0", Enabled: true},
		{Prefix: "::/0", Enabled: true},
		{Prefix: "bad-cidr", Enabled: true},
		{Prefix: "2001:db8::/48", Name: "v6", Enabled: true},
	}
	s.rows = []store.Threshold{
		{Enabled: true, Domain: "internal_ip", Comparison: "over", Unit: "pps", Value: 9000},
		{Enabled: true, Domain: "internal_ip", Comparison: "over", Unit: "pps", Value: 5000},
		{Enabled: true, Domain: "internal_ip", Comparison: "over", Unit: "bps", Value: 80_000_000},
		{Enabled: true, Domain: "internal_ip", Comparison: "over", Unit: "bps", Value: 90_000_000},
		{Enabled: false, Domain: "internal_ip", Comparison: "over", Unit: "pps", Value: 1},
		{Enabled: true, Domain: "subnet", Comparison: "over", Unit: "bps", Value: 2},
		{Enabled: true, Domain: "internal_ip", Comparison: "under", Unit: "pps", Value: 3},
	}
	ctx := t.Context()
	node, err := s.Nodes().Get(ctx, "n1")
	if err != nil {
		t.Fatal(err)
	}
	state := NewNodeState()
	h := NewGRPCHandler(GRPCHandlerConfig{Store: s, NodeState: state})
	resp, err := h.Handshake(ctx, &pb.NodeHandshake{NodeId: node.ID, ApiKey: node.APIKey, Mode: "flow"})
	if err != nil || !resp.GetAccepted() {
		t.Fatalf("handshake rejected: %s, err=%v", resp.GetRejectReason(), err)
	}
	stream := &sharedWatchStream{}
	state.SetControlStream(node.ID, stream)
	pub := configpub.New(s, h, state.ConnectedNodes)
	version, err := pub.Publish(ctx, nil, "flow_listener", "8", "update", nil)
	if err != nil || version != 2 || len(stream.pushes) != 1 {
		t.Fatalf("version=%d pushes=%d err=%v, want 2, 1, nil", version, len(stream.pushes), err)
	}
	got := stream.pushes[0].GetWatchConfig()
	if !proto.Equal(resp.GetWatchConfig(), got) {
		t.Fatalf("handshake=%v push=%v", resp.GetWatchConfig(), got)
	}
	listeners := got.GetFlowListeners()
	if len(listeners) != 1 || len(listeners[0].GetSources()) != 1 {
		t.Fatalf("want one listener with one source, got %v", listeners)
	}
	source := listeners[0].Sources[0].ProtoReflect()
	fields := source.Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		field := fields.Get(i)
		if !source.Has(field) {
			t.Errorf("missing source field %s", field.Name())
		}
	}
	want := &pb.WatchConfig{
		Prefixes: []*pb.WatchPrefix{
			{Prefix: []byte{192, 0, 2, 0}, PrefixLen: 24, Name: "v4"},
			{Prefix: net.ParseIP("2001:db8::"), PrefixLen: 48, Name: "v6"},
		},
		HardThresholds: &pb.HardThresholds{Pps: 5000, Bps: 80_000_000},
		FlowListeners: []*pb.FlowListenerConfig{{
			ListenAddress: ":6343", ProtocolMode: "sflow", Enabled: true,
			Sources: []*pb.FlowSourceConfig{{
				DeviceIp: "192.0.2.10", SenderIp: "198.51.100.20", VerifySender: true,
				Name: "exporter", Enabled: true, SampleMode: "force", SampleRate: 100,
			}},
		}},
	}
	if !proto.Equal(got, want) {
		t.Errorf("config=%v, want %v", got, want)
	}
	t.Logf("prefixes=%d pps=%d bps=%d listeners=%d source fields=%d", len(got.Prefixes),
		got.GetHardThresholds().GetPps(), got.GetHardThresholds().GetBps(), len(listeners), fields.Len())
}
