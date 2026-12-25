package ingestion

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	pb "github.com/littlewolf9527/xsight/controller/internal/pb"
	"github.com/littlewolf9527/xsight/controller/internal/store"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type handshakeReadStore struct {
	dao7Store
	nodes handshakeReadNodes
}

type handshakeReadNodes struct {
	dao7Nodes
	entered, release chan struct{}
}

func (s *handshakeReadStore) Nodes() store.NodeRepo { return s.nodes }

func (r handshakeReadNodes) Get(ctx context.Context, id string) (*store.Node, error) {
	close(r.entered)
	select {
	case <-r.release:
		return r.dao7Nodes.Get(ctx, id)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestSessionCloseDuringHandshakeRead(t *testing.T) {
	s := &handshakeReadStore{nodes: handshakeReadNodes{entered: make(chan struct{}), release: make(chan struct{})}}
	release := sync.OnceFunc(func() { close(s.nodes.release) })
	defer release()
	h := NewGRPCHandler(GRPCHandlerConfig{Store: s, NodeState: NewNodeState()})
	ctx := SessionContextForTest(t, h)
	row, err := s.nodes.dao7Nodes.Get(ctx, "n1")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var reply *pb.HandshakeResponse
	var handshakeErr error
	go func() {
		defer close(done)
		reply, handshakeErr = h.Handshake(ctx, &pb.NodeHandshake{NodeId: row.ID, ApiKey: row.APIKey, Interfaces: []string{"eth0"}})
	}()
	dao14Wait(t, s.nodes.entered)
	if err := h.session(ctx).Close(); err != nil {
		t.Fatal(err)
	}
	release()
	dao14Wait(t, done)
	if handshakeErr != nil || ctx.Err() != nil || reply.GetAccepted() || reply.GetRejectReason() != "connection closed or revoked" {
		t.Fatalf("handshake accepted=%t reason=%q err=%v", reply.GetAccepted(), reply.GetRejectReason(), handshakeErr)
	}
	if groups, count := h.SessionCountsForTest(row.ID); groups != 0 || count != 0 || len(h.nodeState.GetInterfaces(row.ID)) != 0 {
		t.Fatalf("closed connection registered: groups=%d sessions=%d", groups, count)
	}
	t.Log("closed before bind, rejected, groups=0 sessions=0")
}

type pendingCloseConn struct {
	net.Conn
	index   int
	entered chan<- int
	release <-chan struct{}
}

func (c pendingCloseConn) Close() error {
	c.entered <- c.index
	<-c.release
	return c.Conn.Close()
}

func TestSessionBatchRevokeRejectsPendingReport(t *testing.T) {
	h := NewGRPCHandler(GRPCHandlerConfig{Store: &dao7Store{}, NodeState: NewNodeState()})
	row, err := h.store.Nodes().Get(t.Context(), "n1")
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan int, 2)
	resume := make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	var peers [2]context.Context
	for i := range peers {
		ctx := SessionContextForTest(t, h)
		peers[i] = ctx
		s := h.session(ctx)
		s.Conn = pendingCloseConn{s.Conn, i, entered, resume}
		reply, err := h.Handshake(ctx, &pb.NodeHandshake{NodeId: row.ID, ApiKey: row.APIKey})
		if err != nil || !reply.GetAccepted() {
			t.Fatalf("handshake %d failed: %v", i, err)
		}
	}
	if groups, count := h.SessionCountsForTest(row.ID); groups != 1 || count != 2 {
		t.Fatal("both sessions must be registered")
	}
	unlock, err := h.LockNode(t.Context(), row.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	done := make(chan struct{})
	go func() { defer close(done); h.RevokeNode(row.ID) }()
	// Map iteration decides which transport closes first. Probe the other one.
	var pending context.Context
	select {
	case first := <-entered:
		pending = peers[1-first]
	case <-time.After(3 * time.Second):
		t.Fatal("revocation did not reach the first close")
	}
	s := h.session(pending)
	h.sessionsMu.RLock()
	_, registered := h.sessions[row.ID][s]
	closed := s.closed
	h.sessionsMu.RUnlock()
	if !registered || closed || pending.Err() != nil {
		t.Fatal("second transport no longer pending")
	}
	stream := &q0CaptureStream{ctx: pending, messages: []*pb.StatsReport{{NodeId: row.ID, InterfaceName: "eth0"}}}
	err = h.StatsStream(stream)
	release()
	dao14Wait(t, done)
	if status.Code(err) != codes.Unauthenticated || h.StatsReceived.Load() != 0 || !h.nodeState.LastStatsAt(row.ID).IsZero() {
		t.Fatalf("pending report status=%s stats=%d", status.Code(err), h.StatsReceived.Load())
	}
	if groups, count := h.SessionCountsForTest(row.ID); groups != 0 || count != 0 {
		t.Fatalf("groups=%d sessions=%d after revoke", groups, count)
	}
	t.Log("pending transport rejected with Unauthenticated, stats=0 sessions=0")
}
