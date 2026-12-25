package ingestion

import (
	"context"
	"testing"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/configpub"
	pb "github.com/littlewolf9527/xsight/controller/internal/pb"
	"github.com/littlewolf9527/xsight/controller/internal/store"
	"google.golang.org/protobuf/proto"
)

type senderWatchStore struct{ dao14d1WatchStore }
type senderNodes struct{ store.NodeRepo }
type senderListeners struct{ store.FlowListenerRepo }
type senderSources struct{ store.FlowSourceRepo }

func (s *senderWatchStore) Nodes() store.NodeRepo {
	return senderNodes{s.dao14d1WatchStore.Nodes()}
}
func (*senderWatchStore) FlowListeners() store.FlowListenerRepo { return senderListeners{} }
func (*senderWatchStore) FlowSources() store.FlowSourceRepo     { return senderSources{} }

func (senderNodes) List(context.Context) ([]store.Node, error) {
	return []store.Node{{ID: "n1", Mode: "flow", Enabled: true, DeliveryVersionCurrent: 1}}, nil
}

func (senderListeners) List(_ context.Context, node string) ([]store.FlowListener, error) {
	if node != "n1" {
		return nil, nil
	}
	return []store.FlowListener{{ID: 8, NodeID: node, ListenAddress: ":6343", ProtocolMode: "sflow", Enabled: true}}, nil
}

func (senderSources) List(_ context.Context, listener int) ([]store.FlowSource, error) {
	if listener != 8 {
		return nil, nil
	}
	return []store.FlowSource{{
		ID: 9, ListenerID: listener, Name: "agent", DeviceIP: "192.0.2.10", SampleMode: "auto",
		Enabled: true, SenderIP: "198.51.100.20", VerifySender: true,
	}, {
		ID: 10, ListenerID: listener, Name: "relay", DeviceIP: "192.0.2.11", SampleMode: "force", SampleRate: 20,
		Enabled: true, SenderIP: "198.51.100.21", VerifySender: false,
	}}, nil
}

func connectSenderNode(t *testing.T) (*GRPCHandler, pb.XSightServiceClient, *pb.WatchConfig) {
	t.Helper()
	f := dao7New(t, nil)
	f.h.store = &senderWatchStore{}
	_, client := f.dial(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	node, err := f.h.store.Nodes().Get(ctx, "n1")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Handshake(ctx, &pb.NodeHandshake{NodeId: node.ID, ApiKey: node.APIKey, Mode: "flow"})
	if err != nil || !resp.GetAccepted() {
		t.Fatalf("handshake rejected: %s, err=%v", resp.GetRejectReason(), err)
	}
	return f.h, client, resp.GetWatchConfig()
}

func checkSenderConfig(t *testing.T, cfg *pb.WatchConfig) {
	t.Helper()
	listeners := cfg.GetFlowListeners()
	want := []*pb.FlowSourceConfig{
		{Name: "agent", DeviceIp: "192.0.2.10", SenderIp: "198.51.100.20", VerifySender: true, SampleMode: "auto", Enabled: true},
		{Name: "relay", DeviceIp: "192.0.2.11", SenderIp: "198.51.100.21", VerifySender: false, SampleMode: "force", SampleRate: 20, Enabled: true},
	}
	if len(listeners) != 1 || listeners[0].GetListenAddress() != ":6343" || len(listeners[0].GetSources()) != len(want) {
		t.Fatalf("unexpected flow listeners: %v", listeners)
	}
	for i, source := range listeners[0].Sources {
		if !proto.Equal(source, want[i]) {
			t.Fatalf("source %d: got %v, want %v", i, source, want[i])
		}
		t.Logf("source %d sender=%s verify=%t", i, source.SenderIp, source.VerifySender)
	}
}

func TestFlowSenderHandshake(t *testing.T) {
	_, _, cfg := connectSenderNode(t)
	checkSenderConfig(t, cfg)
}

func TestFlowSenderPublish(t *testing.T) {
	h, client, _ := connectSenderNode(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stream, err := client.ControlStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	dao14Eventually(t, "flow control stream", func() bool { return h.nodeState.GetControlStream("n1") != nil })
	publisher := configpub.New(h.store, h, h.nodeState.ConnectedNodes)
	version, err := publisher.Publish(ctx, nil, "flow_source", "9", "update", nil)
	if err != nil || version != 2 {
		t.Fatalf("publish version=%d, err=%v", version, err)
	}
	msg, err := stream.Recv()
	if err != nil || msg.GetConfigPush().GetDeliveryVersionCurrent() != uint64(version) {
		t.Fatalf("config push version=%d, err=%v", msg.GetConfigPush().GetDeliveryVersionCurrent(), err)
	}
	checkSenderConfig(t, msg.GetConfigPush().GetWatchConfig())
}
