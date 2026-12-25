package ingestion_test

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/metrics"
	pb "github.com/littlewolf9527/xsight/controller/internal/pb"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

var reports = []string{"stats", "sample", "critical"}

func (c nodeClient) open(t *testing.T, i int) grpc.ClientStream {
	t.Helper()
	var s grpc.ClientStream
	var err error
	switch i {
	case 0:
		s, err = c.StatsStream(c.ctx)
	case 1:
		s, err = c.SampleStream(c.ctx)
	case 2:
		s, err = c.CriticalEventStream(c.ctx)
	}
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func sendReport(t *testing.T, s grpc.ClientStream, i int, id string) {
	t.Helper()
	var m any
	switch i {
	case 0:
		m = &pb.StatsReport{NodeId: id, InterfaceName: "eth0", UpstreamSampleRate: 42}
	case 1:
		m = &pb.SampleBatch{NodeId: id, Samples: []*pb.PacketSample{{}}}
	case 2:
		m = &pb.CriticalEvent{NodeId: id, EventType: "fixture"}
	}
	if err := s.SendMsg(m); err != nil {
		t.Fatal(err)
	}
}

func finish(t *testing.T, s grpc.ClientStream, want codes.Code) {
	t.Helper()
	if err := s.CloseSend(); err != nil {
		t.Fatal(err)
	}
	if err := s.RecvMsg(&emptypb.Empty{}); status.Code(err) != want {
		t.Fatalf("stream ended with %v, want %v", err, want)
	}
}

func (c nodeClient) report(t *testing.T, i int, id string, want codes.Code) {
	t.Helper()
	s := c.open(t, i)
	sendReport(t, s, i, id)
	finish(t, s, want)
}

func (f *sessionRig) counts() [4]int64 {
	return [4]int64{f.calls[0].Load(), f.calls[1].Load(), f.calls[2].Load(), int64(f.pool.Metrics.ReceivedTotal.Load())}
}

func TestSessions_G1_UnboundConnection(t *testing.T) {
	f := tcpRig(t)
	a := f.connected(t)
	a.report(t, 0, "n1", codes.OK)
	before := f.counts()
	if before != [4]int64{1, 0, 0, 0} {
		t.Fatalf("initial counts=%v", before)
	}
	b := f.dial(t)
	for i, name := range reports {
		rejects := metrics.GRPCIdentityRejects.WithLabelValues(name)
		base := testutil.ToFloat64(rejects)
		b.report(t, i, "n1", codes.Unauthenticated)
		if delta := testutil.ToFloat64(rejects) - base; delta != 1 {
			t.Fatalf("%s reject delta=%v", name, delta)
		}
	}
	if got := f.counts(); got != before || f.h.SamplesReceived.Load() != 0 || f.h.StatsReceived.Load() != 1 || f.h.EventsReceived.Load() != 0 {
		t.Fatalf("unbound reports changed counts: %v -> %v", before, got)
	}
	for i := range reports {
		a.report(t, i, "n1", codes.OK)
	}
	eventually(t, 2*time.Second, "original connection callbacks", func() bool { return f.counts() == [4]int64{2, 1, 1, 1} })
	t.Log("unbound: 3 Unauthenticated, callback and sample deltas zero")
}

func TestSessions_G2_WrongNode(t *testing.T) {
	for _, order := range []string{"First", "AfterAccepted"} {
		for i, name := range reports {
			t.Run(order+"/"+name, func(t *testing.T) {
				f := tcpRig(t)
				a := f.connected(t)
				b := f.dial(t)
				b.handshake(t, "n2", "fixture-2", "")
				s := a.open(t, i)
				var want [4]int64
				if order == "AfterAccepted" {
					sendReport(t, s, i, "n1")
					want[i] = 1
					if i == 1 {
						want[3] = 1
					}
					eventually(t, 2*time.Second, "first callback", func() bool { return f.counts() == want })
				}
				rejects := metrics.GRPCIdentityRejects.WithLabelValues(name)
				base := testutil.ToFloat64(rejects)
				sendReport(t, s, i, "n2")
				finish(t, s, codes.PermissionDenied)
				if delta := testutil.ToFloat64(rejects) - base; delta != 1 {
					t.Fatalf("reject delta=%v", delta)
				}
				if f.counts() != want || !f.ns.LastStatsAt("n2").IsZero() || len(f.ns.GetCapture("n2")) != 0 {
					t.Fatalf("n2 report admitted, counts=%v want=%v", f.counts(), want)
				}
			})
		}
	}
}

func TestSessions_G6_PortReuse(t *testing.T) {
	f := tcpRig(t)
	dial := func(local *net.TCPAddr) (nodeClient, <-chan *net.TCPConn) {
		connected := make(chan *net.TCPConn, 1)
		c := f.dial(t, grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			d := net.Dialer{LocalAddr: local}
			conn, err := d.DialContext(ctx, "tcp4", addr)
			if err != nil {
				return nil, err
			}
			connected <- conn.(*net.TCPConn)
			return conn, nil
		}))
		return c, connected
	}
	a, first := dial(nil)
	a.handshake(t, "n1", "fixture-1", "")
	if !f.sessions(1, 1) {
		t.Fatal("missing initial session")
	}
	raw := receive(t, first, 2*time.Second)
	local := raw.LocalAddr().(*net.TCPAddr)
	if err := raw.SetLinger(0); err != nil {
		t.Fatal(err)
	}
	if err := a.conn.Close(); err != nil {
		t.Fatal(err)
	}
	eventually(t, 2*time.Second, "empty registry after handshake-only close", func() bool { return f.sessions(0, 0) })
	b, second := dial(local)
	b.report(t, 0, "n1", codes.Unauthenticated)
	reused := receive(t, second, 2*time.Second).LocalAddr().(*net.TCPAddr)
	if !reused.IP.Equal(local.IP) || reused.Port != local.Port || !f.sessions(0, 0) {
		t.Fatal("local endpoint was not reused or recovered an identity")
	}
	t.Log("registry 1 -> 0, same local port rejected")
}

func TestSessions_G8_OverlappingConnections(t *testing.T) {
	f := newRig(t)
	exited := make(chan struct{}, 2)
	f.serve(t, grpc.StreamInterceptor(func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, next grpc.StreamHandler) error {
		err := next(srv, ss)
		if strings.HasSuffix(info.FullMethod, "/ControlStream") {
			exited <- struct{}{}
		}
		return err
	}))
	a := f.connected(t)
	if _, err := a.ControlStream(f.ctx); err != nil {
		t.Fatal(err)
	}
	eventually(t, 2*time.Second, "first control stream", func() bool { return f.ns.GetControlStream("n1") != nil })
	old := f.ns.GetControlStream("n1")
	b := f.connected(t)
	control, err := b.ControlStream(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, 2*time.Second, "replacement control stream", func() bool {
		now := f.ns.GetControlStream("n1")
		return now != nil && now != old && f.sessions(1, 2)
	})
	if err := a.conn.Close(); err != nil {
		t.Fatal(err)
	}
	receive(t, exited, 2*time.Second)
	eventually(t, 2*time.Second, "only new session", func() bool { return f.sessions(1, 1) })
	b.report(t, 0, "n1", codes.OK)
	if err := f.h.SendConfigPush("n1", &pb.WatchConfig{}, 9); err != nil {
		t.Fatal(err)
	}
	m, err := control.Recv()
	if err != nil || m.GetConfigPush().GetDeliveryVersionCurrent() != 9 || !f.hasControl() {
		t.Fatalf("replacement control stream lost: %v", err)
	}
	if err := b.conn.Close(); err != nil {
		t.Fatal(err)
	}
	eventually(t, 2*time.Second, "both disconnected", func() bool { return f.sessions(0, 0) && len(f.ns.ConnectedNodes()) == 0 })
	t.Log("registry 2 -> 1 -> 0, push version 9 delivered")
}

func TestSessions_G9_CaptureLimit(t *testing.T) {
	f := tcpRig(t)
	c := f.connected(t)
	s, err := c.StatsStream(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	send := func(name string, rate uint32) {
		t.Helper()
		if err := s.Send(&pb.StatsReport{NodeId: "n1", InterfaceName: name, UpstreamSampleRate: rate, GlobalStats: &pb.GlobalStatsMsg{}}); err != nil {
			t.Fatal(err)
		}
	}
	boundary := strings.Repeat("é", 32)
	send(boundary+"x", 1)
	send(boundary, 2)
	for i := 1; i <= 256; i++ {
		send(fmt.Sprintf("eth%d", i), 1)
	}
	send(boundary, 77)
	finish(t, s, codes.OK)
	got := f.ns.GetCapture("n1")
	if len(got) != 256 || got[boundary] != 77 || got["eth255"] != 1 || got["eth256"] != 0 || got[boundary+"x"] != 0 {
		t.Fatalf("entries=%d boundary=%d last=%d overflow=%d oversized=%d", len(got), got[boundary], got["eth255"], got["eth256"], got[boundary+"x"])
	}
	c.handshake(t, "n1", "fixture-1", "")
	if len(f.ns.GetCapture("n1")) != 0 || !f.sessions(1, 1) {
		t.Fatal("same-ID handshake did not reset capture in place")
	}
	t.Log("257 distinct valid names -> 256, 65 bytes ignored, 64 bytes updated, reset -> 0")
}

func TestSessions_G10_SingleIdentity(t *testing.T) {
	f := tcpRig(t)
	a := f.connected(t)
	r, err := a.Handshake(f.ctx, &pb.NodeHandshake{NodeId: "n2", ApiKey: "fixture-2", Mode: "flow"})
	if err != nil || r == nil || r.Accepted || r.RejectReason == "" || !f.sessions(1, 1) {
		t.Fatalf("identity switch accepted or original lost: %v", err)
	}
	a.report(t, 0, "n1", codes.OK)
	a.report(t, 0, "n2", codes.PermissionDenied)
	if f.calls[0].Load() != 1 || !f.ns.LastStatsAt("n2").IsZero() {
		t.Fatal("wrong node received reports")
	}
}

func TestSessions_G10_ConcurrentFirstHandshake(t *testing.T) {
	f := tcpRig(t)
	c := f.dial(t)
	entered, release := f.db.block(t, "get")
	first := c.asyncHandshake("fixture-1", "xdp")
	receive(t, entered, 2*time.Second)
	r, err := c.Handshake(f.ctx, &pb.NodeHandshake{NodeId: "n2", ApiKey: "fixture-2", Mode: "flow"})
	_, writes, _, _ := f.db.snapshot("n2")
	if err != nil || r == nil || r.Accepted || writes != 0 {
		t.Fatalf("concurrent identity switch: writes=%d err=%v", writes, err)
	}
	release()
	if r := receive(t, first, 2*time.Second); r.err != nil || !r.reply.GetAccepted() {
		t.Fatal("first handshake did not complete")
	}
	c.report(t, 0, "n1", codes.OK)
}
