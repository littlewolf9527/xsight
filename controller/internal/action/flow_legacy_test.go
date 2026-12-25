package action

import (
	"context"
	"encoding/hex"
	"os/exec"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/ingestion"
	"github.com/littlewolf9527/xsight/controller/internal/pb"
	"github.com/littlewolf9527/xsight/controller/internal/store"
	"google.golang.org/protobuf/proto"
)

type legacyFlowCapture struct {
	store.FlowLogRepo
	rows chan []store.FlowLog
}

func (r legacyFlowCapture) BulkInsert(_ context.Context, rows []store.FlowLog) error {
	r.rows <- rows
	// FlowWriter has no shutdown method. End its worker after this single batch.
	runtime.Goexit()
	return nil
}

func TestLegacyControllerXDPSampleThreshold(t *testing.T) {
	// The two internal protobuf packages cannot be imported into the same test.
	cmd := exec.CommandContext(t.Context(), "go", "test", "./internal/reporter", "-run", "^TestXDPSingleSampleWire$", "-count=1", "-v")
	cmd.Dir = "../../../node"
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node report: %v\n%s", err, out)
	}
	_, data, ok := strings.Cut(string(out), "XDP report=")
	if !ok {
		t.Fatalf("missing node report in %s", out)
	}
	line, _, _ := strings.Cut(data, "\n")
	wire, err := hex.DecodeString(strings.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	var report pb.StatsReport
	if err := proto.Unmarshal(wire, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.TopFlows) != 1 || report.UpstreamSampleRate != 1000 || report.LocalSampleRate != 1 {
		t.Fatalf("expected a single flow at 1:1000, got %v", &report)
	}
	f := report.TopFlows[0]
	f.SampledPackets, f.EstimatedPackets, f.EstimatedBytes = 0, 0, 0
	repo := legacyFlowCapture{rows: make(chan []store.FlowLog, 1)}
	ingestion.NewFlowWriter(repo).HandleFlows(report.NodeId, &report)
	select {
	case rows := <-repo.rows:
		if len(rows) != 1 || rows[0].SampledPackets != nil {
			t.Fatalf("expected one legacy row, got %+v", rows)
		}
		bodies, hints, items := shapeSampleRows(t, 1000, rows...)
		want := []map[string]any{{"action": "drop", "protocol": "udp"}}
		wantHints := []string{"shape: samples 1 < 1000", "fallback rate unavailable: missing threshold rule ID"}
		if rows[0].Packets != 1 || rows[0].Bytes != 64 || !reflect.DeepEqual(bodies, want) ||
			!reflect.DeepEqual(hints, wantHints) || len(items) != 0 {
			t.Fatalf("row=%+v bodies=%v hints=%v items=%v, want a broad drop and %v", rows[0], bodies, hints, items, wantHints)
		}
		t.Logf("legacy packets=%d bytes=%d bodies=%v hints=%v", rows[0].Packets, rows[0].Bytes, bodies, hints)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for flow insert")
	}
}
