package flow

import (
	"testing"
	"time"
)

func TestNetFlowSourceLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version uint16
	}{
		{"v9", 9}, {"IPFIX", 10},
	} {
		for _, mode := range []string{"disabled", "removed"} {
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				v := tc.version
				a := SourceConfig{DeviceIP: exporterA, Enabled: true, SampleMode: "auto"}
				b := SourceConfig{DeviceIP: exporterB, Enabled: true, SampleMode: "auto"}
				l := testDecoder(t, a, b)
				disableA := func() {
					sources := []SourceConfig{b}
					if mode == "disabled" {
						disabled := a
						disabled.Enabled = false
						sources = append(sources, disabled)
					}
					l.UpdateSources(sources)
				}

				original := nfPacket(v, nfTemplate(v, false))
				data := nfPacket(v, nfData(false))
				decodePacket(t, l, exporterA, original)
				decodePacket(t, l, exporterA, nfOptions(v, 1000))
				decodePacket(t, l, exporterA, data)
				checkFlow(t, l, 1000)
				decodePacket(t, l, exporterB, original)
				decodePacket(t, l, exporterB, nfOptions(v, 3000))
				decodePacket(t, l, exporterB, data)
				checkFlow(t, l, 3000)

				b.Name, b.SampleMode = "renamed", "none"
				disableA()
				reversed := nfPacket(v, nfTemplate(v, true))
				newData := nfPacket(v, nfData(true))
				decodePacket(t, l, exporterA, reversed)
				if got := l.UnknownExporter.Load(); got != 1 {
					t.Fatalf("unknown=%d after template from inactive exporter, want 1", got)
				}
				b.SampleMode = "auto"
				l.UpdateSources([]SourceConfig{a, b})

				before := l.TemplateMisses.Load()
				decoded := l.RecordsDecoded.Load()
				decodePacket(t, l, exporterA, newData)
				if delta := l.TemplateMisses.Load() - before; delta != 1 || l.RecordsDecoded.Load() != decoded ||
					l.sources[exporterA].RecordsReceived.Load() != 0 || l.aggregator.flowRecordTable.Len() != 0 {
					t.Fatalf("A without template: misses +%d, decoded +%d, received=%d, want 1/0/0", delta, l.RecordsDecoded.Load()-decoded, l.sources[exporterA].RecordsReceived.Load())
				}

				// Any successful record resets the listener-wide miss counter.
				decodePacket(t, l, exporterB, data)
				checkFlow(t, l, 3000)
				if l.sources[exporterB].RecordsReceived.Load() != 1 || l.TemplateMisses.Load() != 0 {
					t.Fatal("B did not retain its template or clear the miss counter")
				}

				decodePacket(t, l, exporterA, reversed)
				decodePacket(t, l, exporterA, newData)
				checkFlow(t, l, 1)
				decodePacket(t, l, exporterA, nfOptions(v, 2000))
				decodePacket(t, l, exporterA, newData)
				checkFlow(t, l, 2000)

				a.SampleMode, a.SampleRate = "force", 17
				l.UpdateSources([]SourceConfig{a, b})
				decodePacket(t, l, exporterA, newData)
				checkFlow(t, l, 17)
				disableA()
				l.UpdateSources([]SourceConfig{a, b})
				decodePacket(t, l, exporterA, reversed)
				decodePacket(t, l, exporterA, newData)
				checkFlow(t, l, 17)
				decodePacket(t, l, exporterA, nfOptions(v, 4000))
				decodePacket(t, l, exporterA, newData)
				checkFlow(t, l, 17)
			})
		}
	}
}

func waitForFlow(t *testing.T, description string, ready func() bool) {
	t.Helper()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for !ready() {
		select {
		case <-deadline.C:
			t.Fatalf("timed out waiting for %s", description)
		case <-tick.C:
		}
	}
}

func TestConcurrentSourceUpdate(t *testing.T) {
	a := SourceConfig{DeviceIP: exporterA, Enabled: true, SampleMode: "force", SampleRate: 10}
	l := testDecoder(t, a)
	source := l.sources[exporterA]
	done := make(chan error, 1)

	// Block the first accepted record in Add, after Send has released the source lock.
	func() {
		l.aggregator.mu.Lock()
		defer l.aggregator.mu.Unlock()
		go func() { done <- l.decodeFlowFiltered(flowMessage(exporterA, nfV5(3))) }()
		waitForFlow(t, "first record", func() bool { return source.RecordsReceived.Load() == 1 })
		updated := make(chan struct{})
		go func() {
			l.UpdateSources(nil)
			close(updated)
		}()
		select {
		case <-updated:
		case <-time.After(3 * time.Second):
			t.Fatal("UpdateSources blocked during decode")
		}
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("decode blocked during source removal")
	}
	if l.RecordsDecoded.Load() != 3 || source.RecordsReceived.Load() != 1 || l.UnknownExporter.Load() != 2 || !source.Enabled {
		t.Fatalf("decoded=%d accepted=%d rejected=%d old source enabled=%v", l.RecordsDecoded.Load(), source.RecordsReceived.Load(), l.UnknownExporter.Load(), source.Enabled)
	}
	checkFlow(t, l, 10)

	l.UpdateSources([]SourceConfig{a})
	decodePacket(t, l, exporterA, nfPacket(9, nfTemplate(9, false)))
	msg := flowMessage(exporterA, nfPacket(9, nfData(false)))
	start := make(chan struct{})
	const count = 1000
	go func() {
		<-start
		for i := range count {
			next := a
			next.SampleRate += i % 2
			l.UpdateSources([]SourceConfig{next})
		}
		done <- nil
	}()
	go func() {
		<-start
		for range count {
			if err := l.decodeFlowFiltered(msg); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	close(start)
	deadline := time.After(5 * time.Second)
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-deadline:
			t.Fatal("concurrent update and decode did not finish")
		}
	}
	if !source.Enabled || source.SampleRate != 10 || l.RecordsDecoded.Load() != count+3 || l.UnknownExporter.Load() != 2 || l.TemplateMisses.Load() != 0 {
		t.Fatalf("decoded=%d rejected=%d misses=%d", l.RecordsDecoded.Load(), l.UnknownExporter.Load(), l.TemplateMisses.Load())
	}
}
