package flow

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestUnknownZeroLengthTemplate(t *testing.T) {
	testZeroLengthTemplate(t, false)
}

func TestRegisteredZeroLengthTemplate(t *testing.T) {
	testZeroLengthTemplate(t, true)
}

func testZeroLengthTemplate(t *testing.T, registered bool) {
	t.Helper()
	for _, tc := range []struct {
		name           string
		version, setID uint16
	}{
		{"v9", 9, 0}, {"IPFIX", 10, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if os.Getenv("XSIGHT_TEMPLATE_CHILD") == t.Name() {
				stop := make(chan struct{})
				defer close(stop)
				go guardDecoderHeap(stop)
				payload := nfPacket(tc.version, nfSet(tc.setID, 256, 1, 8, 0), nfSet(256, 0, 1))
				checkUDPRecovery(t, tc.version, payload, registered)
				return
			}

			// A stalled decoder can keep allocating even after the receiver is stopped.
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			pattern := "^" + strings.ReplaceAll(t.Name(), "/", "$/^") + "$"
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run="+pattern, "-test.v")
			cmd.Env = append(os.Environ(), "XSIGHT_TEMPLATE_CHILD="+t.Name(), "GOMEMLIMIT=48MiB", "GOMAXPROCS=2")
			output, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(output), "--- PASS: "+t.Name()+" ") {
				t.Fatalf("child failed: %v (deadline: %v)\n%s", err, ctx.Err(), output)
			}
			t.Logf("%s", output)
		})
	}
}

// GOMEMLIMIT alone cannot bound a growing live heap.
func guardDecoderHeap(stop <-chan struct{}) {
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	var stats runtime.MemStats
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			runtime.ReadMemStats(&stats)
			if stats.HeapAlloc > 64<<20 {
				fmt.Fprintln(os.Stderr, "decoder heap exceeded 64 MiB")
				os.Exit(2)
			}
		}
	}
}

func checkUDPRecovery(t *testing.T, version uint16, bad []byte, registered bool) {
	t.Helper()
	const known = "127.0.0.1"
	const unknown = "127.0.0.2"
	local := &net.UDPAddr{IP: net.ParseIP(known)}
	reservation, err := net.ListenUDP("udp4", local)
	if err != nil {
		t.Fatal(err)
	}
	dst := reservation.LocalAddr().(*net.UDPAddr)
	if err := reservation.Close(); err != nil {
		t.Fatal(err)
	}
	l, err := NewListener(ListenerConfig{
		ListenAddr: dst.String(), ProtocolMode: "auto",
		Sources:    []SourceConfig{{DeviceIP: known, Enabled: true}},
		Aggregator: newTestAggregator([]string{"192.0.2.0/24"}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Start(); err != nil {
		t.Fatal(err)
	}
	defer l.Stop()
	conn, err := net.DialUDP("udp4", local, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	var wantUnknown int64
	if registered {
		if _, err := conn.Write(bad); err != nil {
			t.Fatal(err)
		}
		waitForFlow(t, "zero-length template", func() bool {
			l.mu.RLock()
			pipe := l.netFlowPipes[netip.MustParseAddr(known)]
			l.mu.RUnlock()
			if pipe != nil {
				for _, templates := range pipe.GetTemplatesForAllSources() {
					if len(templates) == 1 {
						return true
					}
				}
			}
			return false
		})
	} else {
		wantUnknown = 1
		other, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(unknown)}, dst)
		if runtime.GOOS == "darwin" && errors.Is(err, syscall.EADDRNOTAVAIL) {
			t.Log("secondary loopback unavailable, injecting the unregistered datagram directly")
			decodePacket(t, l, unknown, bad)
		} else {
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			if _, err := other.Write(bad); err != nil {
				t.Fatal(err)
			}
		}
		waitForFlow(t, "unregistered datagram", func() bool { return l.UnknownExporter.Load() == 1 })
	}

	source := l.sources[known]
	if source.RecordsReceived.Load() != 0 || l.RecordsDecoded.Load() != 0 {
		t.Fatal("zero-length template produced a record")
	}
	if _, err := conn.Write(nfPacket(version, nfTemplate(version, false), nfData(false))); err != nil {
		t.Fatal(err)
	}
	waitForFlow(t, "valid record", func() bool { return source.RecordsReceived.Load() == 1 && l.aggregator.flowRecordTable.Len() == 1 })
	if got := l.UnknownExporter.Load(); got != wantUnknown || l.RecordsDecoded.Load() != 1 || l.TemplateMisses.Load() != 0 {
		t.Fatalf("unknown=%d decoded=%d misses=%d, want %d/1/0", got, l.RecordsDecoded.Load(), l.TemplateMisses.Load(), wantUnknown)
	}
	checkFlow(t, l, 1)
	t.Logf("unknown=%d received=%d", l.UnknownExporter.Load(), source.RecordsReceived.Load())
}
