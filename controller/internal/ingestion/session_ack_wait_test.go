package ingestion_test

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/ingestion"
	pb "github.com/littlewolf9527/xsight/controller/internal/pb"
)

func TestSessionACKWaitingDuringRecreate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRig(t)
		ctx := ingestion.SessionContextForTest(t, f.h)
		node, _, _, _ := f.db.snapshot("n1")
		reply, err := f.h.Handshake(ctx, &pb.NodeHandshake{NodeId: node.ID, ApiKey: node.APIKey})
		if err != nil || !reply.GetAccepted() || !f.sessions(1, 1) {
			t.Fatal("initial handshake failed")
		}
		stream := &delayedControl{ctx: ctx, waiting: make(chan struct{}), release: make(chan struct{})}
		done := make(chan error, 1)
		go func() { done <- f.h.ControlStream(stream) }()
		receive(t, stream.waiting, time.Second)
		unlock, err := f.h.LockNode(f.ctx, node.ID)
		if err != nil {
			t.Fatal(err)
		}
		release := sync.OnceFunc(unlock)
		defer release()
		close(stream.release)
		// Recv has returned the first ACK, but writeACK cannot yet take the node lock.
		synctest.Wait()
		if stream.step != 1 || !f.hasControl() || len(done) != 0 {
			t.Fatal("ACK did not wait on the node lock")
		}
		if err := f.db.Delete(f.ctx, node.ID); err != nil {
			t.Fatal(err)
		}
		f.h.RevokeNode(node.ID)
		f.ns.ClearNode(node.ID)
		f.recreate(t)
		f.assertNewRow(t, 1)
		release()
		if err := receive(t, done, time.Second); err != nil || ctx.Err() != nil || stream.step != 3 {
			t.Fatalf("control stream err=%v context=%v step=%d", err, ctx.Err(), stream.step)
		}
		f.assertNewRow(t, 1)
		t.Log("ACK waited across recreation, UpdateACK=0 MarkConfigFailed=0")
	})
}
