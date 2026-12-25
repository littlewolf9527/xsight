package flow

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/netsampler/goflow2/v2/decoders/sflow"
	"github.com/netsampler/goflow2/v2/utils"
)

func sFlowDatagram(agent string, samples int) []byte {
	addr := netip.MustParseAddr(agent)
	kind := uint32(1)
	if addr.Is6() {
		kind = 2
	}
	buf := binary.BigEndian.AppendUint32(nil, 5)
	buf = binary.BigEndian.AppendUint32(buf, kind)
	buf = append(buf, addr.AsSlice()...)
	words := func(values ...uint32) {
		for _, v := range values {
			buf = binary.BigEndian.AppendUint32(buf, v)
		}
	}
	words(0, 1, 100, uint32(samples))
	ip := func(s string) uint32 { return binary.BigEndian.Uint32(netip.MustParseAddr(s).AsSlice()) }
	for i := range samples {
		words(1, 72, uint32(i+1), 0, 10, 10, 0, 1, 2, 1)
		words(3, 32, 64, 17, ip(flowSrc), ip(flowDst), 1000, 2000, 0, 0)
	}
	return buf
}

func TestSFlowSenderNormalization(t *testing.T) {
	for _, tc := range []struct {
		name, device, expected, agent, sender string
	}{
		{"MappedConfig", "::ffff:" + exporterA + "/128", "::ffff:" + exporterB, exporterA, exporterB},
		{"MappedAgent", exporterA, exporterB, "::ffff:" + exporterA, exporterB},
		{"MappedUDP", exporterA, exporterB, exporterA, "::ffff:" + exporterB},
		{"ZoneConfig", "2001:db8::1%cfg", "2001:db8::2%cfg", "2001:db8::1", "2001:db8::2"},
		{"ZoneUDP", "2001:db8::1", "", "2001:db8::1", "2001:db8::1%rx"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := testDecoder(t, SourceConfig{DeviceIP: tc.device, SenderIP: tc.expected, Enabled: true, VerifySender: true})
			decodePacket(t, l, tc.sender, sFlowDatagram(tc.agent, 1))
			src := l.sources[netip.MustParseAddr(tc.agent).Unmap().String()]
			if src == nil || src.RecordsReceived.Load() != 1 || l.RecordsDecoded.Load() != 1 ||
				l.UnknownExporter.Load() != 0 || src.SenderMismatch != 0 || src.LastMismatchIP.IsValid() {
				t.Fatalf("decoded=%d unknown=%d, want one accepted record", l.RecordsDecoded.Load(), l.UnknownExporter.Load())
			}
			checkFlow(t, l, 10)
		})
	}
}

func TestSFlowHeaderBoundary(t *testing.T) {
	for _, tc := range []struct {
		name, agent string
		size        int
	}{
		{"IPv4", exporterA, 28}, {"IPv6", "2001:db8::1", 40},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := testDecoder(t, SourceConfig{DeviceIP: tc.agent, Enabled: true, VerifySender: true})
			source := l.sources[tc.agent]
			header := sFlowDatagram(tc.agent, 0)
			if len(header) != tc.size {
				t.Fatal("incorrect fixed header size")
			}
			for n := 0; n < tc.size; n++ {
				err := l.decodeFlowFiltered(flowMessage(exporterB, header[:n]))
				var pipeErr *utils.PipeMessageError
				if !errors.As(err, &pipeErr) || !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("length=%d: want decoder EOF, got %v", n, err)
				}
			}
			unknown := sFlowDatagram(tc.agent, 1)
			binary.BigEndian.PutUint32(unknown[4:], 3)
			err := l.decodeFlowFiltered(flowMessage(exporterB, unknown))
			var decodeErr *sflow.DecoderError
			if !errors.As(err, &decodeErr) || !strings.Contains(err.Error(), "unknown IP version 3") {
				t.Fatalf("unknown address type: %v", err)
			}
			if source.SenderMismatch != 0 || source.LastMismatchIP.IsValid() || l.UnknownExporter.Load() != 0 || l.RecordsDecoded.Load() != 0 {
				t.Fatal("malformed header changed counters")
			}
			// A corrupt sample count would fail decoding if the complete header were allowed through.
			binary.BigEndian.PutUint32(header[tc.size-4:], 1001)
			decodePacket(t, l, exporterB, header)
			if source.SenderMismatch != 1 || source.LastMismatchIP.String() != exporterB || l.UnknownExporter.Load() != 0 {
				t.Fatal("complete header did not trigger sender verification")
			}
			l.UpdateSources(nil)
			decodePacket(t, l, exporterB, header)
			if l.UnknownExporter.Load() != 1 || l.RecordsDecoded.Load() != 0 {
				t.Fatal("complete header from an unknown agent reached the decoder")
			}
			t.Logf("lengths 0..%d and unknown type: no drops counted, length %d: mismatch=1 unknown=1", tc.size-1, tc.size)
		})
	}
}

func TestSFlowPrecheckAllocations(t *testing.T) {
	for _, agent := range []string{exporterA, "2001:db8:1111:2222:3333:4444:5555:6666"} {
		l := testDecoder(t, SourceConfig{DeviceIP: agent, Enabled: true, VerifySender: true})
		payload := sFlowDatagram(agent, 1)
		sender := netip.MustParseAddr(agent)
		allocs := testing.AllocsPerRun(1000, func() {
			if !l.allowSFlow(payload, sender) {
				t.Fatal("registered sender rejected")
			}
		})
		if allocs != 0 {
			t.Fatalf("precheck allocated %v times per datagram", allocs)
		}
		t.Logf("%d-bit agent precheck allocations=%v", sender.BitLen(), allocs)
	}
}

func TestNetFlowIgnoresSender(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload []byte
	}{
		{"V5", nfV5(1)},
		{"V9", nfPacket(9, nfTemplate(9, false), nfData(false))},
		{"IPFIX", nfPacket(10, nfTemplate(10, false), nfData(false))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, sender := range []string{"", exporterB} {
				l := testDecoder(t, SourceConfig{DeviceIP: exporterA, Enabled: true, VerifySender: sender != "", SenderIP: sender})
				decodePacket(t, l, exporterA, tc.payload)
				src := l.sources[exporterA]
				if l.RecordsDecoded.Load() != 1 || src.RecordsReceived.Load() != 1 || src.SenderMismatch != 0 ||
					src.LastMismatchIP.IsValid() || l.UnknownExporter.Load() != 0 || l.TemplateMisses.Load() != 0 || len(l.netFlowPipes) != 1 {
					t.Fatalf("strict=%v decoded=%d received=%d mismatch=%d unknown=%d misses=%d pipes=%d",
						src.VerifySender, l.RecordsDecoded.Load(), src.RecordsReceived.Load(), src.SenderMismatch, l.UnknownExporter.Load(), l.TemplateMisses.Load(), len(l.netFlowPipes))
				}
				checkFlow(t, l, 1)
			}
		})
	}
}

func TestSFlowMismatchUpdate(t *testing.T) {
	sc := SourceConfig{DeviceIP: exporterA, Enabled: true, VerifySender: true, SenderIP: exporterB}
	l := testDecoder(t, sc)
	l.ListenAddr = "192.0.2.10:6343"
	l.aggregator.SetListeners([]*Listener{l})
	payload := sFlowDatagram(exporterA, 2)
	check := func(want int64, ip string) {
		t.Helper()
		var status struct {
			Sources []struct {
				Listen string  `json:"listen_addr"`
				Device string  `json:"device_ip"`
				Count  *int64  `json:"sender_mismatch"`
				Last   *string `json:"last_mismatch_ip"`
			} `json:"sources"`
		}
		msg := l.aggregator.Heartbeat("node", "flow", 1).Health.Message
		if err := json.Unmarshal([]byte(msg), &status); err != nil || len(status.Sources) != 1 {
			t.Fatalf("invalid health: %s", msg)
		}
		s := status.Sources[0]
		if s.Listen != l.ListenAddr || s.Device != exporterA || s.Count == nil || *s.Count != want || s.Last == nil || *s.Last != ip ||
			l.UnknownExporter.Load() != 0 || l.RecordsDecoded.Load() != 0 {
			t.Fatalf("want mismatch=%d last=%q, got %s", want, ip, msg)
		}
		t.Logf("mismatch=%d last=%q", *s.Count, *s.Last)
	}
	decodePacket(t, l, "::ffff:"+flowSrc, payload)
	check(1, flowSrc)
	decodePacket(t, l, "2001:db8::3%rx", payload)
	check(2, "2001:db8::3")
	l.aggregator.prefixTrie.Rebuild([]string{"198.51.100.0/24"})
	l.UpdateSources([]SourceConfig{sc})
	check(2, "2001:db8::3")
	sc.SenderIP = "::ffff:" + exporterB
	sc.SampleRate = 10
	l.UpdateSources([]SourceConfig{sc})
	check(2, "2001:db8::3")
	sc.SenderIP = exporterA
	l.UpdateSources([]SourceConfig{sc})
	checkNoMismatchFields(t, l)
	decodePacket(t, l, exporterB, payload)
	check(1, exporterB)
	sc.VerifySender = false
	l.UpdateSources([]SourceConfig{sc})
	checkNoMismatchFields(t, l)
	decodePacket(t, l, exporterB, payload)
	if l.RecordsDecoded.Load() != 2 || l.sources[exporterA].RecordsReceived.Load() != 2 {
		t.Fatal("disabling verification did not admit both samples")
	}
}

func TestSFlowConcurrentMismatchUpdate(t *testing.T) {
	sc := SourceConfig{DeviceIP: exporterA, Enabled: true, VerifySender: true}
	l := testDecoder(t, sc)
	l.aggregator.SetListeners([]*Listener{l})
	msg := flowMessage(exporterB, sFlowDatagram(exporterA, 1))
	const n = 1000
	start := make(chan struct{})
	done := make(chan error, 3)
	go func() {
		<-start
		for range n {
			if err := l.decodeFlowFiltered(msg); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	go func() {
		<-start
		for range n {
			l.UpdateSources([]SourceConfig{sc})
		}
		done <- nil
	}()
	go func() {
		<-start
		for range n {
			l.aggregator.Heartbeat("node", "flow", 1)
		}
		done <- nil
	}()
	close(start)
	deadline := time.After(5 * time.Second)
	for range 3 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-deadline:
			t.Fatal("concurrent decode, update and heartbeat stalled")
		}
	}
	src := l.sources[exporterA]
	if src.SenderMismatch != n || src.LastMismatchIP.String() != exporterB || l.RecordsDecoded.Load() != 0 || l.UnknownExporter.Load() != 0 {
		t.Fatalf("mismatch=%d last=%v decoded=%d unknown=%d", src.SenderMismatch, src.LastMismatchIP, l.RecordsDecoded.Load(), l.UnknownExporter.Load())
	}
}
