package ingestion

import (
	"context"
	"strings"
	"testing"

	pb "github.com/littlewolf9527/xsight/controller/internal/pb"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestSessions_HandshakeLifecycle(t *testing.T) {
	ns := NewNodeState()
	h := NewGRPCHandler(GRPCHandlerConfig{Store: &dao7Store{}, NodeState: ns})
	req := &pb.NodeHandshake{NodeId: "n1", ApiKey: "dao7-test-key", Interfaces: []string{"eth0"}}
	plain := context.Background()
	r, err := h.Handshake(plain, req)
	if err != nil || !r.GetAccepted() || len(ns.GetInterfaces("n1")) != 1 || len(h.sessions) != 0 {
		t.Fatal("direct handshake must record state without a transport binding")
	}
	ctx := SessionContextForTest(t, h)
	if len(h.sessions) != 0 {
		t.Fatal("transport registered before handshake")
	}
	r, err = h.Handshake(ctx, req)
	if err != nil || !r.GetAccepted() || len(h.sessions["n1"]) != 1 {
		t.Fatal("session was not bound")
	}
	checkRejected := func(ctx context.Context) {
		t.Helper()
		for _, stream := range dao7Streams {
			if got := status.Code(h.requireHandshake(ctx, "n1", stream)); got != codes.Unauthenticated {
				t.Fatalf("%s: %v", stream, got)
			}
		}
	}
	checkRejected(plain)
	unlock, err := h.LockNode(ctx, "n1")
	if err != nil {
		t.Fatal(err)
	}
	h.RevokeNode("n1")
	unlock()
	checkRejected(ctx)
	if err := h.session(ctx).Close(); err != nil {
		t.Fatal(err)
	}
	r, err = h.Handshake(ctx, req)
	if err != nil || r == nil || r.Accepted || len(h.sessions) != 0 {
		t.Fatal("closed transport rebound")
	}
}

func TestSessions_G9_WarnOnce(t *testing.T) {
	logs := dao14CaptureLog(t)
	ns := NewNodeState()
	name := strings.Repeat("x", 65)
	for range 3 {
		ns.NoteCapture("n1", name, 1)
		ns.NoteHandshake("n1", nil)
	}
	ns.NoteCapture("n2", name, 1)
	if strings.Count(logs.String(), "capture interface") != 2 {
		t.Fatal("expected one warning per node")
	}
	ns.ClearNode("n1")
	ns.NoteCapture("n1", name, 1)
	ns.NoteCapture("n2", name, 1)
	if strings.Count(logs.String(), "capture interface") != 3 {
		t.Fatal("warning flag did not follow node deletion")
	}
}
