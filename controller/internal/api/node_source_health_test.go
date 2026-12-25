package api

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/littlewolf9527/xsight/controller/internal/ingestion"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

func TestNodeStatusMissingMismatchFields(t *testing.T) {
	const message = `{"sources":[{"listen_addr":"192.0.2.10:6343","device_ip":"192.0.2.1"}]}`
	var health struct {
		Sources []ingestion.SourceStatus `json:"sources"`
	}
	if err := json.Unmarshal([]byte(message), &health); err != nil {
		t.Fatal(err)
	}
	state := ingestion.NewNodeState()
	state.UpdateSourceStatuses("n1", health.Sources)
	s := &q0Store{nodes: []store.Node{{ID: "n1", Mode: "flow"}}}
	r := gin.New()
	r.GET("/api/nodes/:id/status", getNodeStatus(Dependencies{Store: s, NodeState: state}))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/api/nodes/n1/status", nil))
	var result struct {
		Sources []map[string]json.RawMessage `json:"source_statuses"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || w.Code != 200 || len(result.Sources) != 1 {
		t.Fatalf("invalid status HTTP %d sources=%d err=%v", w.Code, len(result.Sources), err)
	}
	source := result.Sources[0]
	if string(source["listen_addr"]) != `"192.0.2.10:6343"` || string(source["sender_mismatch"]) != "0" || string(source["last_mismatch_ip"]) != `""` {
		t.Fatalf("unexpected REST fields: %s", w.Body)
	}
	t.Log("HTTP 200 sender_mismatch=0 last_mismatch_ip=\"\"")
}
