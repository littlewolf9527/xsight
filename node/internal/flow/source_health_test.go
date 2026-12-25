package flow

import (
	"encoding/json"
	"testing"
)

func sourceHealthFields(t *testing.T, l *Listener) map[string]any {
	t.Helper()
	var status struct {
		Sources []map[string]any `json:"sources"`
	}
	msg := l.aggregator.Heartbeat("node", "flow", 1).Health.Message
	if err := json.Unmarshal([]byte(msg), &status); err != nil || len(status.Sources) != 1 {
		t.Fatalf("invalid source health: %s", msg)
	}
	s := status.Sources[0]
	if s["listen_addr"] != l.ListenAddr || s["device_ip"] != exporterA || l.UnknownExporter.Load() != 0 || l.RecordsDecoded.Load() != 0 {
		t.Fatalf("unexpected source or decoder counters: %s", msg)
	}
	return s
}

func checkNoMismatchFields(t *testing.T, l *Listener) {
	t.Helper()
	fields := sourceHealthFields(t, l)
	for _, key := range []string{"sender_mismatch", "last_mismatch_ip"} {
		if _, ok := fields[key]; ok {
			t.Errorf("unexpected %s in health without mismatches", key)
		}
	}
}

func TestSFlowMismatchHealthJSON(t *testing.T) {
	l := testDecoder(t, SourceConfig{DeviceIP: exporterA, Enabled: true, VerifySender: true})
	l.ListenAddr = "192.0.2.10:6343"
	l.aggregator.SetListeners([]*Listener{l})
	checkNoMismatchFields(t, l)
	decodePacket(t, l, exporterB, sFlowDatagram(exporterA, 1))
	s := sourceHealthFields(t, l)
	if s["sender_mismatch"] != float64(1) || s["last_mismatch_ip"] != exporterB {
		t.Fatalf("unexpected mismatch report: %v", s)
	}
	t.Logf("clean keys absent, mismatch=%v last=%v", s["sender_mismatch"], s["last_mismatch_ip"])
}
