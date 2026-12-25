package api

import (
	"context"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/littlewolf9527/xsight/controller/internal/ingestion"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

type panicNodeStore struct {
	*q0Store
	called      string
	checkLocked func(string)
}
type panicNodeRepo struct {
	store.NodeRepo
	s *panicNodeStore
}

func (s *panicNodeStore) Nodes() store.NodeRepo                 { return panicNodeRepo{s.q0Store.Nodes(), s} }
func (s *panicNodeStore) FlowListeners() store.FlowListenerRepo { return &dao13bListeners{} }
func (r panicNodeRepo) Update(_ context.Context, node *store.Node) error {
	r.s.called = "PUT"
	r.s.checkLocked(node.ID)
	panic("node update failure")
}
func (r panicNodeRepo) Delete(_ context.Context, id string) error {
	r.s.called = "DELETE"
	r.s.checkLocked(id)
	panic("node delete failure")
}

func checkNodeLockAfterPanic(t *testing.T, method string) {
	t.Helper()
	s := &panicNodeStore{q0Store: &q0Store{nodes: []store.Node{{ID: "n1", Enabled: true}}}}
	sessions := ingestion.NewGRPCHandler(ingestion.GRPCHandlerConfig{Store: s})
	s.checkLocked = func(id string) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		unlock, err := sessions.LockNode(ctx, id)
		if err == nil {
			unlock()
			t.Error("node lock released before repository write")
		} else if err != context.DeadlineExceeded {
			t.Errorf("unexpected lock error: %v", err)
		}
	}
	deps := Dependencies{Store: s, NodeSessions: sessions}
	r := gin.New()
	r.Use(gin.RecoveryWithWriter(io.Discard))
	r.PUT("/api/nodes/:id", updateNode(deps))
	r.DELETE("/api/nodes/:id", deleteNode(deps))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(method, "/api/nodes/n1", strings.NewReader(`{"description":"edit"}`)))
	if s.called != method || w.Code != 500 {
		t.Fatalf("repository call=%q HTTP=%d", s.called, w.Code)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	unlock, err := sessions.LockNode(ctx, "n1")
	if err != nil {
		t.Fatalf("lock after %s panic: %v", method, err)
	}
	unlock()
	t.Logf("%s recovered HTTP 500, same node lock reacquired", method)
}

func TestUpdateNodePanicUnlocks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { checkNodeLockAfterPanic(t, "PUT") })
}

func TestDeleteNodePanicUnlocks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { checkNodeLockAfterPanic(t, "DELETE") })
}
