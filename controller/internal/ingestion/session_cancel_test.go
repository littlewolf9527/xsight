package ingestion_test

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/ingestion"
	pb "github.com/littlewolf9527/xsight/controller/internal/pb"
)

func checkCanceledNodeGet(t *testing.T, method string) {
	t.Helper()
	f := newRig(t)
	// n29 and n1 share a node lock. Verify the handshake is actually blocked.
	other, _, _, _ := f.db.snapshot("n2")
	other.ID = "n29"
	if err := f.db.Create(f.ctx, &other); err != nil {
		t.Fatal(err)
	}
	entered, release := f.db.block(t, "get")
	defer release()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	request := f.asyncAPI(ctx, method, disable)
	blocked := receive(t, entered, time.Second)
	if _, ok := blocked.Deadline(); ok {
		t.Fatal("node lookup added a deadline")
	}
	peer := ingestion.SessionContextForTest(t, f.h)
	done := make(chan handshakeResult, 1)
	go func() {
		reply, err := f.h.Handshake(peer, &pb.NodeHandshake{NodeId: other.ID, ApiKey: other.APIKey})
		done <- handshakeResult{reply, err}
	}()
	synctest.Wait()
	if len(done) != 0 {
		t.Fatal("second node did not wait for the same lock")
	}
	cancel()
	result := receive(t, done, time.Second)
	code := receive(t, request, time.Second)
	if code != 408 {
		t.Fatalf("canceled %s HTTP=%d", method, code)
	}
	if blocked.Err() != context.Canceled || result.err != nil || !result.reply.GetAccepted() {
		t.Fatalf("lookup=%v second handshake accepted=%t err=%v", blocked.Err(), result.reply.GetAccepted(), result.err)
	}
	node, writes, acks, failures := f.db.snapshot("n1")
	if node.ID != "n1" || !node.Enabled || writes != 0 || acks != 0 || failures != 0 {
		t.Fatal("canceled request changed the original node")
	}
	t.Logf("%s HTTP=%d lookup canceled, n1 enabled, n29 handshake accepted", method, code)
}

func TestUpdateNodeCanceledGet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { checkCanceledNodeGet(t, "PUT") })
}

func TestDeleteNodeCanceledGet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { checkCanceledNodeGet(t, "DELETE") })
}

func TestUpdateNodeCanceledWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newRig(t)
		entered, release := f.db.block(t, "update")
		defer release()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		request := f.asyncAPI(ctx, "PUT", disable)
		blocked := receive(t, entered, time.Second)
		cancel()
		receive(t, request, time.Second)
		node, _, _, _ := f.db.snapshot("n1")
		if blocked.Err() != context.Canceled || !node.Enabled {
			t.Fatalf("update context=%v enabled=%t", blocked.Err(), node.Enabled)
		}
	})
}
