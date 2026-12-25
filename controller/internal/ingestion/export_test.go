package ingestion

import (
	"context"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/peer"
)

func SessionContextForTest(t *testing.T, h *GRPCHandler) context.Context {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = b.Close() })
	creds := sessionCredentials{insecure.NewCredentials(), h}
	conn, info, err := creds.Clone().ServerHandshake(a)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if info.(*nodeSession).GetCommonAuthInfo().SecurityLevel != credentials.NoSecurity {
		t.Fatal("unexpected transport security level")
	}
	return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: info})
}

func ServerForTest(h *GRPCHandler, opts ...grpc.ServerOption) *grpc.Server {
	if len(opts) == 0 {
		return NewServer(h).grpcServer
	}
	return newServer(h, opts...).grpcServer
}

func (h *GRPCHandler) SessionCountsForTest(id string) (int, int) {
	h.sessionsMu.RLock()
	defer h.sessionsMu.RUnlock()
	return len(h.sessions), len(h.sessions[id])
}

func (h *GRPCHandler) SetTimeoutForTest(t *testing.T, d time.Duration) {
	t.Helper()
	if h.nodeTimeout != 10*time.Second {
		t.Fatalf("default deadline = %s", h.nodeTimeout)
	}
	h.nodeTimeout = d
}
