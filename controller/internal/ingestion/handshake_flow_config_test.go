package ingestion_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"

	"github.com/littlewolf9527/xsight/controller/internal/ingestion"
	pb "github.com/littlewolf9527/xsight/controller/internal/pb"
	"github.com/littlewolf9527/xsight/controller/internal/store"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type handshakeFlowStore struct {
	sessionStore
	listeners handshakeListeners
	sources   handshakeSources
}

type handshakeListeners struct {
	store.FlowListenerRepo
	reads int
	err   error
	wait  bool
}

type handshakeSources struct {
	store.FlowSourceRepo
	reads     []int
	secondErr error
}

func (s *handshakeFlowStore) FlowListeners() store.FlowListenerRepo { return &s.listeners }
func (s *handshakeFlowStore) FlowSources() store.FlowSourceRepo     { return &s.sources }

func (r *handshakeListeners) List(ctx context.Context, node string) ([]store.FlowListener, error) {
	r.reads++
	if r.wait {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if r.err != nil {
		return nil, r.err
	}
	return []store.FlowListener{
		{ID: 1, NodeID: node, ListenAddress: ":6343", ProtocolMode: "sflow", Enabled: true},
		{ID: 2, NodeID: node, ListenAddress: ":2055", ProtocolMode: "netflow", Enabled: true},
	}, nil
}

func (r *handshakeSources) List(_ context.Context, listener int) ([]store.FlowSource, error) {
	r.reads = append(r.reads, listener)
	ip := "192.0.2.1"
	if listener == 2 {
		if r.secondErr != nil {
			return nil, r.secondErr
		}
		ip = "198.51.100.2"
	}
	return []store.FlowSource{{ListenerID: listener, DeviceIP: ip, Enabled: true}}, nil
}

func newFlowHandshake(t *testing.T) (*sessionRig, *handshakeFlowStore) {
	t.Helper()
	// Leave n1 behind n2 so an unintended version catch-up is observable.
	f := &sessionRig{ns: ingestion.NewNodeState(), db: &sessionNodes{
		rows: map[string]store.Node{
			"n1": {ID: "n1", APIKey: "fixture-1", Enabled: true, Mode: "xdp"},
			"n2": {ID: "n2", APIKey: "fixture-2", Enabled: true, Mode: "xdp", DeliveryVersionCurrent: 7},
		}, writes: make(map[string]int),
	}}
	s := &handshakeFlowStore{sessionStore: sessionStore{nodes: f.db}}
	f.h = ingestion.NewGRPCHandler(ingestion.GRPCHandlerConfig{Store: s, NodeState: f.ns})
	f.ctx = ingestion.SessionContextForTest(t, f.h)
	return f, s
}

func TestHandshakeFlowConfig(t *testing.T) {
	req := &pb.NodeHandshake{NodeId: "n1", ApiKey: "fixture-1", Mode: "flow", Interfaces: []string{"eth0"}}
	readErr := errors.New("injected read failure")
	checkUnchanged := func(t *testing.T, f *sessionRig) {
		t.Helper()
		node, writes, _, _ := f.db.snapshot("n1")
		if writes != 0 || node.Mode != "xdp" || node.DeliveryVersionCurrent != 0 {
			t.Errorf("writes=%d mode=%q version=%d", writes, node.Mode, node.DeliveryVersionCurrent)
		}
		if got := f.ns.GetInterfaces("n1"); len(got) != 0 || !f.sessions(0, 0) {
			t.Errorf("rejected handshake recorded interfaces=%v or bound a session", got)
		}
	}
	checkRejected := func(t *testing.T, f *sessionRig) {
		t.Helper()
		r, err := f.h.Handshake(f.ctx, req)
		if err != nil || r.GetAccepted() || r.GetRejectReason() == "" || r.GetWatchConfig() != nil {
			t.Errorf("want rejection without config, got response=%v err=%v", r, err)
		}
		checkUnchanged(t, f)
	}

	t.Run("ListenerList", func(t *testing.T) {
		f, s := newFlowHandshake(t)
		s.listeners.err = readErr
		checkRejected(t, f)
		if s.listeners.reads != 1 || len(s.sources.reads) != 0 {
			t.Errorf("listener reads=%d source reads=%v", s.listeners.reads, s.sources.reads)
		}
	})
	t.Run("SecondListenerSources", func(t *testing.T) {
		f, s := newFlowHandshake(t)
		s.sources.secondErr = readErr
		checkRejected(t, f)
		if !slices.Equal(s.sources.reads, []int{1, 2}) {
			t.Errorf("source reads=%v, want [1 2]", s.sources.reads)
		}
	})
	t.Run("RetrySameSession", func(t *testing.T) {
		f, s := newFlowHandshake(t)
		s.sources.secondErr = readErr
		checkRejected(t, f)
		s.sources.secondErr = nil
		r, err := f.h.Handshake(f.ctx, req)
		if err != nil || !r.GetAccepted() || !f.sessions(1, 1) || r.GetDeliveryVersionCurrent() != 7 {
			t.Fatalf("retry response=%v err=%v", r, err)
		}
		got := r.GetWatchConfig().GetFlowListeners()
		if len(got) != 2 || got[0].ListenAddress != ":6343" || got[1].ListenAddress != ":2055" ||
			len(got[0].Sources) != 1 || got[0].Sources[0].DeviceIp != "192.0.2.1" ||
			len(got[1].Sources) != 1 || got[1].Sources[0].DeviceIp != "198.51.100.2" {
			t.Errorf("incomplete or mismatched listeners on retry: %v", got)
		}
	})
	t.Run("XDP", func(t *testing.T) {
		f, s := newFlowHandshake(t)
		s.listeners.err = readErr
		checkRejected(t, f)
		// The failed flow handshake must leave the connection free for another node.
		r, err := f.h.Handshake(f.ctx, &pb.NodeHandshake{NodeId: "n2", ApiKey: "fixture-2", Mode: "xdp"})
		if err != nil || !r.GetAccepted() || r.GetWatchConfig() == nil || len(r.WatchConfig.FlowListeners) != 0 {
			t.Errorf("xdp response=%v err=%v", r, err)
		}
		if s.listeners.reads != 1 || len(s.sources.reads) != 0 {
			t.Errorf("listener reads=%d source reads=%v", s.listeners.reads, s.sources.reads)
		}
	})
	t.Run("Deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f, s := newFlowHandshake(t)
			s.listeners.wait = true
			r, err := f.h.Handshake(f.ctx, req)
			if r != nil || status.Code(err) != codes.DeadlineExceeded {
				t.Errorf("want DeadlineExceeded, got response=%v err=%v", r, err)
			}
			checkUnchanged(t, f)
		})
	})
}
