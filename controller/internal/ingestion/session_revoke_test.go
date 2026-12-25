package ingestion_test

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/ingestion"
	pb "github.com/littlewolf9527/xsight/controller/internal/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

const (
	disable  = `{"enabled":false}`
	enable   = `{"enabled":true}`
	describe = `{"description":"edited"}`
)

func (f *sessionRig) hasControl() bool {
	nodes := f.ns.ConnectedNodes()
	return len(nodes) == 1 && nodes[0] == "n1"
}

func configACK(success bool) *pb.ControlMessage {
	return &pb.ControlMessage{Payload: &pb.ControlMessage_ConfigAck{ConfigAck: &pb.ConfigAck{Success: success, DeliveryVersionApplied: 7}}}
}

func (f *sessionRig) revokeIdle(t *testing.T, method, body string) pb.XSightService_ControlStreamClient {
	t.Helper()
	a := f.connected(t)
	f.connected(t)
	streams := make([]grpc.ClientStream, 4)
	for i := range reports {
		streams[i] = a.open(t, i)
		sendReport(t, streams[i], i, "n1")
	}
	control, err := a.ControlStream(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	streams[3] = control
	eventually(t, 2*time.Second, "four live streams and two sessions", func() bool {
		return f.counts() == [4]int64{1, 1, 1, 1} && f.ns.GetCapture("n1")["eth0"] == 42 && f.hasControl() && f.sessions(1, 2)
	})
	type end struct {
		index int
		err   error
	}
	ends := make(chan end, 4)
	for i, s := range streams {
		go func() {
			var reply any = &emptypb.Empty{}
			if i == 3 {
				reply = &pb.ControlMessage{}
			}
			ends <- end{i, s.RecvMsg(reply)}
		}()
	}
	start := time.Now()
	f.api(t, method, body, 200)
	seen := [4]bool{}
	for range streams {
		e := receive(t, ends, 2*time.Second-time.Since(start))
		if e.err == nil || e.err == io.EOF || status.Code(e.err) == codes.DeadlineExceeded || f.ctx.Err() != nil {
			t.Fatalf("stream %d ended without transport failure: %v", e.index, e.err)
		}
		seen[e.index] = true
	}
	eventually(t, 2*time.Second-time.Since(start), "no connected nodes or sessions", func() bool {
		return len(f.ns.ConnectedNodes()) == 0 && f.sessions(0, 0)
	})
	elapsed := time.Since(start)
	if elapsed > 2*time.Second || seen != [4]bool{true, true, true, true} {
		t.Fatalf("closed=%v elapsed=%v", seen, elapsed)
	}
	t.Logf("4 idle streams failed, connected=0 sessions=0 elapsed=%v", elapsed)
	return control
}

func TestSessions_G3_Disable(t *testing.T) {
	f := tcpRig(t)
	f.revokeIdle(t, "PUT", disable)
	f.dial(t).handshake(t, "n1", "fixture-1", "node disabled")
	f.api(t, "PUT", enable, 200)
	f.connected(t).report(t, 0, "n1", codes.OK)
}

func TestSessions_G4_Delete(t *testing.T) {
	f := tcpRig(t)
	f.ns.UpdateFlowMetrics("n1", 1, 2, 3)
	f.ns.UpdateSourceStatuses("n1", []ingestion.SourceStatus{{Active: true}})
	f.ns.UpdateListenerStatuses("n1", []ingestion.ListenerStatus{{SourceCount: 1}})
	old := f.revokeIdle(t, "DELETE", "")
	if len(f.ns.GetInterfaces("n1")) != 0 || len(f.ns.GetCapture("n1")) != 0 || f.ns.GetFlowMetrics("n1") != nil ||
		!f.ns.LastStatsAt("n1").IsZero() || !f.ns.ConnectedAt("n1").IsZero() || len(f.ns.GetSourceStatuses("n1")) != 0 || len(f.ns.GetListenerStatuses("n1")) != 0 {
		t.Fatal("deleted node retained runtime state")
	}
	f.dial(t).handshake(t, "n1", "fixture-1", "node not found")
	f.recreate(t)
	if err := old.Send(configACK(true)); err == nil {
		t.Fatal("old control stream accepted send")
	}
	f.dial(t).handshake(t, "n1", "fixture-1", "invalid api_key")
	f.assertNewRow(t, 2)
	c := f.dial(t)
	c.handshake(t, "n1", "replacement", "")
	c.report(t, 0, "n1", codes.OK)
}

func (f *sessionRig) assertNewRow(t *testing.T, wantWrites int) {
	t.Helper()
	n, writes, acks, failures := f.db.snapshot("n1")
	if n.Description != "new" || n.Mode != "xdp" || n.DeliveryVersionCurrent != 0 || n.DeliveryVersionApplied != 0 || n.ConfigStatus != "" ||
		writes != wantWrites || acks != 0 || failures != 0 || !f.sessions(0, 0) {
		t.Fatalf("recreated node changed: mode=%q version=%d applied=%d writes=%d ACK=%d failed=%d", n.Mode, n.DeliveryVersionCurrent, n.DeliveryVersionApplied, writes, acks, failures)
	}
}

func TestSessions_G4_OldHandshake(t *testing.T) {
	t.Run("BeforeLock", func(t *testing.T) {
		f := newRig(t)
		entered, release := make(chan struct{}), make(chan struct{})
		result := make(chan handshakeResult, 1)
		f.serve(t, grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
			if req.(*pb.NodeHandshake).Mode != "flow" {
				return next(ctx, req)
			}
			close(entered)
			<-release
			// Preserve the old transport identity past cancellation to exercise revocation.
			r, err := next(context.WithoutCancel(ctx), req)
			reply, _ := r.(*pb.HandshakeResponse)
			result <- handshakeResult{reply, err}
			return r, err
		}))
		a := f.connected(t)
		unblock := sync.OnceFunc(func() { close(release) })
		defer unblock()
		done := a.asyncHandshake("replacement", "flow")
		receive(t, entered, 2*time.Second)
		f.api(t, "DELETE", "", 200)
		f.recreate(t)
		unblock()
		r := receive(t, result, 2*time.Second)
		if r.err != nil || r.reply == nil || r.reply.Accepted {
			t.Fatalf("old transport handshake: %v", r.err)
		}
		receive(t, done, 2*time.Second)
		f.assertNewRow(t, 1)
	})
	t.Run("AfterLock", func(t *testing.T) {
		f := tcpRig(t)
		a := f.connected(t)
		entered, release := f.db.block(t, "get")
		done := a.asyncHandshake("fixture-1", "flow")
		receive(t, entered, 2*time.Second)
		deleted := f.waitingAPI(t, "DELETE", "")
		release()
		if code := receive(t, deleted, 2*time.Second); code != 200 {
			t.Fatalf("delete=%d", code)
		}
		f.recreate(t)
		receive(t, done, 2*time.Second)
		f.assertNewRow(t, 2)
	})
}

type delayedControl struct {
	grpc.BidiStreamingServer[pb.ControlMessage, pb.ControlMessage]
	ctx              context.Context
	waiting, release chan struct{}
	step             int
}

func (s *delayedControl) Context() context.Context { return s.ctx }
func (s *delayedControl) Recv() (*pb.ControlMessage, error) {
	s.step++
	switch s.step {
	case 1:
		close(s.waiting)
		<-s.release
		return configACK(true), nil
	case 2:
		return configACK(false), nil
	default:
		return nil, io.EOF
	}
}

func TestSessions_G4b_StaleACK(t *testing.T) {
	f := newRig(t)
	ctx := ingestion.SessionContextForTest(t, f.h)
	r, err := f.h.Handshake(ctx, &pb.NodeHandshake{NodeId: "n1", ApiKey: "fixture-1"})
	if err != nil || !r.GetAccepted() {
		t.Fatalf("setup handshake: %v", err)
	}
	s := &delayedControl{ctx: ctx, waiting: make(chan struct{}), release: make(chan struct{})}
	unblock := sync.OnceFunc(func() { close(s.release) })
	defer unblock()
	done := make(chan error, 1)
	go func() { done <- f.h.ControlStream(s) }()
	receive(t, s.waiting, 2*time.Second)
	if !f.hasControl() {
		t.Fatal("control stream not registered")
	}
	f.api(t, "DELETE", "", 200)
	f.recreate(t)
	unblock()
	if err := receive(t, done, 2*time.Second); err != nil || ctx.Err() != nil || s.step != 3 {
		t.Fatalf("stream did not consume both ACKs: %v", err)
	}
	f.assertNewRow(t, 1)
	t.Log("UpdateACK=0 MarkConfigFailed=0, stream context still live")
}

func TestSessions_G7_Update(t *testing.T) {
	f := tcpRig(t)
	c := f.connected(t)
	control, err := c.ControlStream(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, 2*time.Second, "control registered", f.hasControl)
	f.api(t, "PUT", describe, 200)
	c.report(t, 0, "n1", codes.OK)
	if err := f.h.SendConfigPush("n1", &pb.WatchConfig{}, 7); err != nil {
		t.Fatal(err)
	}
	if m, err := control.Recv(); err != nil || m.GetConfigPush().GetDeliveryVersionCurrent() != 7 {
		t.Fatal("description edit disconnected node")
	}
	f.api(t, "PUT", disable, 200)
	f.api(t, "PUT", disable, 200)
	n, _, _, _ := f.db.snapshot("n1")
	if n.Enabled || n.Description != "edited" || !f.sessions(0, 0) {
		t.Fatal("repeated disable did not preserve edited disabled row")
	}
}

func TestSessions_G12_WriteErrors(t *testing.T) {
	for _, op := range []string{"PUT", "DELETE", "DeleteListener"} {
		t.Run(op, func(t *testing.T) {
			f := tcpRig(t)
			c := f.connected(t)
			c.report(t, 0, "n1", codes.OK)
			f.db.mu.Lock()
			method := op
			if op == "DeleteListener" {
				method = "DELETE"
				f.db.listenerErr = errors.New("injected listener delete failure")
			} else {
				f.db.writeErr = errors.New("injected post-commit error")
			}
			f.db.mu.Unlock()
			f.api(t, method, disable, 500)
			row, _, _, _ := f.db.snapshot("n1")
			if op == "DeleteListener" && row.ID != "n1" {
				t.Fatal("node deleted after failed cascade")
			}
			if !f.sessions(0, 0) || len(f.ns.GetInterfaces("n1")) != 1 || f.ns.GetCapture("n1")["eth0"] != 42 || f.ns.LastStatsAt("n1").IsZero() {
				t.Fatal("write error must revoke and retain runtime state")
			}
		})
	}
	t.Run("SwitchID", func(t *testing.T) {
		f := tcpRig(t)
		c := f.connected(t)
		r, err := c.Handshake(f.ctx, &pb.NodeHandshake{NodeId: "n2", ApiKey: "fixture-2", Mode: "flow"})
		n, writes, _, _ := f.db.snapshot("n2")
		if err != nil || r == nil || r.Accepted || writes != 0 || n.Mode != "xdp" || len(f.ns.GetInterfaces("n2")) != 0 {
			t.Fatalf("rejected switch changed n2: writes=%d err=%v", writes, err)
		}
	})
}
