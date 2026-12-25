package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

type sensorFlowStore struct{ *q0Store }
type sensorFlowRepo struct{ store.FlowLogRepo }

func (sensorFlowStore) FlowLogs() store.FlowLogRepo { return sensorFlowRepo{} }

func (sensorFlowRepo) QueryByDstIP(context.Context, store.FlowLogFilter) ([]store.FlowLog, error) {
	return []store.FlowLog{
		{Packets: 9000, Bytes: 576000, SampledPackets: new(int64(3))},
		{Packets: 500, Bytes: 32000},
	}, nil
}

func TestSensorLogSampledPacketsJSON(t *testing.T) {
	s := sensorFlowStore{&q0Store{attacks: []store.Attack{{ID: 1, DstIP: "198.51.100.1"}}}}
	r := gin.New()
	r.GET("/attacks/:id/sensor-logs", getAttackSensorLogs(Dependencies{Store: s}))
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/attacks/1/sensor-logs", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("sensor logs status=%d", rec.Code)
	}
	var response struct {
		Flows []map[string]json.RawMessage `json:"flows"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	flows := response.Flows
	if len(flows) != 2 || string(flows[0]["sampled_packets"]) != "3" || string(flows[1]["sampled_packets"]) != "null" {
		t.Fatalf("expected numeric and null sampled_packets, got %s", rec.Body)
	}
}
