package ingestion_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	pb "github.com/littlewolf9527/xsight/controller/internal/pb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type handshakeResult struct {
	reply *pb.HandshakeResponse
	err   error
}

func (c nodeClient) asyncHandshake(key, mode string) <-chan handshakeResult {
	done := make(chan handshakeResult, 1)
	go func() {
		r, err := c.Handshake(c.ctx, &pb.NodeHandshake{NodeId: "n1", ApiKey: key, Mode: mode})
		done <- handshakeResult{r, err}
	}()
	return done
}

type observedContext struct {
	context.Context
	observed func()
}

func (c observedContext) Done() <-chan struct{} {
	c.observed()
	return c.Context.Done()
}

func (f *sessionRig) asyncAPI(ctx context.Context, method, body string) <-chan int {
	done := make(chan int, 1)
	go func() { done <- f.request(ctx, method, body) }()
	return done
}

func (f *sessionRig) waitingAPI(t *testing.T, method, body string) <-chan int {
	t.Helper()
	entered := make(chan struct{})
	done := f.asyncAPI(observedContext{f.ctx, sync.OnceFunc(func() { close(entered) })}, method, body)
	select {
	case <-entered:
	case code := <-done:
		t.Fatalf("%s bypassed node lock: status=%d", method, code)
	case <-time.After(2 * time.Second):
		t.Fatalf("%s did not wait on request context", method)
	}
	return done
}

// The database barrier stays closed throughout the probe.
func (f *sessionRig) requireLocked(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 50*time.Millisecond)
	defer cancel()
	unlock, err := f.h.LockNode(ctx, "n1")
	if err == nil {
		unlock()
		t.Fatal("node lock available during blocked database operation")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestSessions_G5_ConcurrentChanges(t *testing.T) {
	t.Run("HandshakeFirst", func(t *testing.T) {
		f := tcpRig(t)
		c := f.dial(t)
		entered, release := f.db.block(t, "get")
		done := c.asyncHandshake("fixture-1", "xdp")
		receive(t, entered, 2*time.Second)
		f.requireLocked(t)
		disabled := f.waitingAPI(t, "PUT", disable)
		release()
		if code := receive(t, disabled, 2*time.Second); code != 200 {
			t.Fatalf("disable=%d", code)
		}
		r := receive(t, done, 2*time.Second)
		// Revocation may close the transport before the accepted reply arrives.
		if !r.reply.GetAccepted() && status.Code(r.err) != codes.Unavailable {
			t.Fatalf("handshake err=%v", r.err)
		}
		n, writes, _, _ := f.db.snapshot("n1")
		if n.Enabled || writes != 1 || !f.sessions(0, 0) {
			t.Fatalf("enabled=%v writes=%d or session survived", n.Enabled, writes)
		}
		f.dial(t).handshake(t, "n1", "fixture-1", "node disabled")
	})
	t.Run("DisableFirst", func(t *testing.T) {
		f := newRig(t)
		started := make(chan struct{})
		signal := sync.OnceFunc(func() { close(started) })
		f.serve(t, grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
			return next(observedContext{ctx, signal}, req)
		}))
		c := f.dial(t)
		entered, release := f.db.block(t, "get")
		disabled := f.asyncAPI(f.ctx, "PUT", disable)
		receive(t, entered, 2*time.Second)
		f.requireLocked(t)
		done := c.asyncHandshake("fixture-1", "xdp")
		receive(t, started, 2*time.Second)
		release()
		if code := receive(t, disabled, 2*time.Second); code != 200 {
			t.Fatalf("disable=%d", code)
		}
		r := receive(t, done, 2*time.Second)
		n, writes, _, _ := f.db.snapshot("n1")
		if r.err != nil || r.reply.GetAccepted() || r.reply.GetRejectReason() != "node disabled" || n.Enabled || writes != 0 || !f.sessions(0, 0) {
			t.Fatalf("handshake reason=%q err=%v enabled=%v writes=%d", r.reply.GetRejectReason(), r.err, n.Enabled, writes)
		}
	})
	for _, tc := range []struct {
		name, first, second string
		enabled             bool
	}{
		{"DescribeThenDisable", describe, disable, false},
		{"DisableThenDescribe", disable, describe, false},
		{"DescribeThenEnable", describe, enable, true},
		{"EnableThenDescribe", enable, describe, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tcpRig(t)
			f.connected(t)
			if tc.enabled {
				f.api(t, "PUT", disable, 200)
			}
			entered, release := f.db.block(t, "get")
			first := f.asyncAPI(f.ctx, "PUT", tc.first)
			receive(t, entered, 2*time.Second)
			f.requireLocked(t)
			second := f.waitingAPI(t, "PUT", tc.second)
			release()
			a, b := receive(t, first, 2*time.Second), receive(t, second, 2*time.Second)
			n, _, _, _ := f.db.snapshot("n1")
			if a != 200 || b != 200 || n.Enabled != tc.enabled || n.Description != "edited" || !f.sessions(0, 0) {
				t.Fatalf("responses=%d,%d enabled=%v description=%q", a, b, n.Enabled, n.Description)
			}
			if tc.enabled {
				f.connected(t).report(t, 0, "n1", codes.OK)
				if !f.sessions(1, 1) {
					t.Fatal("enabled node not bound")
				}
			} else {
				f.dial(t).handshake(t, "n1", "fixture-1", "node disabled")
			}
		})
	}
}

func TestSessions_G11_Isolation(t *testing.T) {
	for _, op := range []string{"get", "ack", "update"} {
		t.Run(op, func(t *testing.T) {
			f := newRig(t)
			const limit = 2 * time.Second
			f.h.SetTimeoutForTest(t, limit)
			f.serve(t)
			a, b := f.dial(t), f.dial(t)
			if op != "get" {
				a.handshake(t, "n1", "fixture-1", "")
			}
			entered, release := f.db.block(t, op)
			var handshake <-chan handshakeResult
			var update <-chan int
			var control pb.XSightService_ControlStreamClient
			start := time.Now()
			switch op {
			case "get":
				handshake = a.asyncHandshake("fixture-1", "xdp")
			case "ack":
				var err error
				control, err = a.ControlStream(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				if err := control.Send(configACK(true)); err != nil {
					t.Fatal(err)
				}
			case "update":
				ctx, cancel := context.WithCancel(t.Context())
				t.Cleanup(cancel)
				update = f.asyncAPI(ctx, "PUT", describe)
			}
			blocked := receive(t, entered, 2*time.Second)
			f.requireLocked(t)
			done := make(chan handshakeResult, 1)
			go func() {
				r, err := b.Handshake(f.ctx, &pb.NodeHandshake{NodeId: "n2", ApiKey: "fixture-2"})
				done <- handshakeResult{r, err}
			}()
			r := receive(t, done, time.Second)
			if r.err != nil || !r.reply.GetAccepted() || blocked.Err() != nil {
				t.Fatalf("other node did not finish independently: %v blocked=%v", r.err, blocked.Err())
			}
			t.Logf("n2 handshake accepted while n1 %s pending at %v", op, time.Since(start))
			if op == "update" {
				if _, ok := blocked.Deadline(); ok {
					t.Fatal("unexpected API database deadline")
				}
				release()
				if code := receive(t, update, 2*time.Second); code != 200 {
					t.Fatalf("update=%d", code)
				}
				return
			}
			deadline, ok := blocked.Deadline()
			if !ok || time.Until(deadline) > limit {
				t.Fatal("database context missing bounded deadline")
			}
			receive(t, blocked.Done(), limit+time.Second)
			if !errors.Is(blocked.Err(), context.DeadlineExceeded) {
				t.Fatalf("database context: %v", blocked.Err())
			}
			ctx, cancel := context.WithTimeout(f.ctx, time.Second)
			defer cancel()
			unlock, err := f.h.LockNode(ctx, "n1")
			if err != nil {
				t.Fatalf("lock retained past deadline: %v", err)
			}
			unlock()
			t.Logf("lock available after %v, injected deadline %v", time.Since(start), limit)
			if op == "get" {
				result := receive(t, handshake, time.Second)
				if status.Code(result.err) != codes.DeadlineExceeded || result.reply.GetAccepted() {
					t.Fatalf("timed out handshake err=%v", result.err)
				}
			} else {
				if err := control.Send(configACK(true)); err != nil {
					t.Fatal(err)
				}
				eventually(t, time.Second, "next ACK after timeout", func() bool { _, _, acks, _ := f.db.snapshot("n1"); return acks == 1 })
			}
		})
	}
}

func TestSessions_G11_Cancellation(t *testing.T) {
	for _, method := range []string{"PUT", "DELETE"} {
		t.Run(method, func(t *testing.T) {
			f := tcpRig(t)
			f.connected(t)
			unlock, err := f.h.LockNode(f.ctx, "n1")
			if err != nil {
				t.Fatal(err)
			}
			defer unlock()
			ctx, cancel := context.WithCancel(f.ctx)
			defer cancel()
			entered := make(chan struct{})
			code := f.asyncAPI(observedContext{ctx, sync.OnceFunc(func() { close(entered) })}, method, disable)
			receive(t, entered, 2*time.Second)
			cancel()
			if got := receive(t, code, time.Second); got != 408 {
				t.Fatalf("canceled request=%d", got)
			}
			n, _, _, _ := f.db.snapshot("n1")
			if !n.Enabled || !f.sessions(1, 1) {
				t.Fatal("canceled request mutated node")
			}
		})
	}
	t.Run("Stream", func(t *testing.T) {
		f := tcpRig(t)
		c := f.connected(t)
		entered, _ := f.db.block(t, "ack")
		ctx, cancel := context.WithCancel(f.ctx)
		defer cancel()
		s, err := c.ControlStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Send(configACK(true)); err != nil {
			t.Fatal(err)
		}
		writing := receive(t, entered, 2*time.Second)
		cancel()
		receive(t, writing.Done(), time.Second)
		if !errors.Is(writing.Err(), context.Canceled) {
			t.Fatal("ACK context detached from stream")
		}
	})
	t.Run("WaitingHandshake", func(t *testing.T) {
		f := newRig(t)
		f.h.SetTimeoutForTest(t, 500*time.Millisecond)
		f.serve(t)
		unlock, err := f.h.LockNode(f.ctx, "n1")
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		r := receive(t, f.dial(t).asyncHandshake("fixture-1", "xdp"), 2*time.Second)
		if status.Code(r.err) != codes.DeadlineExceeded || !f.sessions(0, 0) {
			t.Fatalf("wait excluded from handshake timeout: %v", r.err)
		}
	})
}
