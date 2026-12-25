package api

import (
	"context"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/littlewolf9527/xsight/controller/internal/ingestion"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

type cascadeStore struct {
	*dao13bAuditStore
	flow *cascadeListeners
}

func (s *cascadeStore) FlowListeners() store.FlowListenerRepo { return s.flow }
func (s *cascadeStore) Nodes() store.NodeRepo                 { return cascadeNodes{s.nodes} }

type cascadeNodes struct{ *dao13bNodes }

func (r cascadeNodes) Delete(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return r.dao13bNodes.Delete(ctx, id)
}

type cascadeListeners struct {
	store.FlowListenerRepo
	cancel           context.CancelFunc
	cancelDuringList bool
	cancelAfterList  bool
	listErr          error
	deleted          []int
}

func (r *cascadeListeners) List(ctx context.Context, _ string) ([]store.FlowListener, error) {
	if r.cancelDuringList {
		r.cancel()
	}
	r.listErr = ctx.Err()
	if r.cancelAfterList {
		r.cancel()
	}
	return []store.FlowListener{{ID: 1}, {ID: 2}}, r.listErr
}

func (r *cascadeListeners) Delete(ctx context.Context, id int) error {
	if id == 1 {
		r.cancel()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r.deleted = append(r.deleted, id)
	return nil
}

func runCanceledCascade(t *testing.T, duringList bool) (*cascadeStore, int) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &cascadeStore{
		dao13bAuditStore: &dao13bAuditStore{nodes: &dao13bNodes{rows: map[string]store.Node{"n1": {ID: "n1", Enabled: true}}}},
		flow:             &cascadeListeners{cancel: cancel, cancelDuringList: duringList},
	}
	r := gin.New()
	h := ingestion.NewGRPCHandler(ingestion.GRPCHandlerConfig{Store: s})
	r.DELETE("/nodes/:id", deleteNode(Dependencies{Store: s, NodeSessions: h}))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequestWithContext(ctx, "DELETE", "/nodes/n1", nil))
	if ctx.Err() != context.Canceled {
		t.Fatal("delete did not reach cancellation point")
	}
	return s, w.Code
}

func TestDeleteNodeCanceledListenerList(t *testing.T) {
	s, code := runCanceledCascade(t, true)
	if code != 408 {
		t.Fatalf("canceled listener lookup HTTP=%d", code)
	}
	if s.flow.listErr != context.Canceled || len(s.flow.deleted) != 0 || s.nodes.deletes != 0 || !s.nodes.rows["n1"].Enabled {
		t.Fatalf("List err=%v deleted listeners=%v nodes=%d", s.flow.listErr, s.flow.deleted, s.nodes.deletes)
	}
}

func TestDeleteNodeCanceledAfterListenerList(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &cascadeStore{
		dao13bAuditStore: &dao13bAuditStore{nodes: &dao13bNodes{rows: map[string]store.Node{"n1": {ID: "n1", Enabled: true}}}},
		flow:             &cascadeListeners{cancel: cancel, cancelAfterList: true},
	}
	r := gin.New()
	h := ingestion.NewGRPCHandler(ingestion.GRPCHandlerConfig{Store: s})
	r.DELETE("/nodes/:id", deleteNode(Dependencies{Store: s, NodeSessions: h}))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequestWithContext(ctx, "DELETE", "/nodes/n1", nil))
	if ctx.Err() != context.Canceled || s.flow.listErr != nil || w.Code != 408 || w.Body.String() != `{"error":"request canceled"}` ||
		len(s.flow.deleted) != 0 || s.nodes.deletes != 0 || !s.nodes.rows["n1"].Enabled {
		t.Fatalf("HTTP=%d List err=%v deleted listeners=%d nodes=%d", w.Code, s.flow.listErr, len(s.flow.deleted), s.nodes.deletes)
	}
	t.Log("List succeeded, HTTP=408 deleted listeners=0 nodes=0")
}

func TestDeleteNodeCompletesStartedCascade(t *testing.T) {
	s, code := runCanceledCascade(t, false)
	if code != 200 || !slices.Equal(s.flow.deleted, []int{1, 2}) || s.nodes.deletes != 1 || len(s.nodes.rows) != 0 {
		t.Fatalf("HTTP=%d deleted listeners=%v nodes=%d", code, s.flow.deleted, s.nodes.deletes)
	}
	t.Log("request canceled during first delete, listeners deleted=2 nodes deleted=1")
}
