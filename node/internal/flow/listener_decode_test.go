package flow

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/netsampler/goflow2/v2/utils"
)

const (
	exporterA = "192.0.2.1"
	exporterB = "192.0.2.2"
	flowSrc   = "198.51.100.9"
	flowDst   = "192.0.2.9"
)

func testDecoder(t *testing.T, sources ...SourceConfig) *Listener {
	t.Helper()
	l, err := NewListener(ListenerConfig{
		ProtocolMode: "auto", Sources: sources,
		Aggregator: newTestAggregator([]string{"192.0.2.0/24"}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.initPipes(); err != nil {
		t.Fatal(err)
	}
	return l
}

func flowMessage(ip string, payload []byte) *utils.Message {
	return &utils.Message{
		Src:     netip.AddrPortFrom(netip.MustParseAddr(ip), 2055),
		Payload: payload, Received: time.Now(),
	}
}

func decodePacket(t *testing.T, l *Listener, ip string, payload []byte) {
	t.Helper()
	if err := l.decodeFlowFiltered(flowMessage(ip, payload)); err != nil {
		t.Fatal(err)
	}
}

func nfPacket(version uint16, sets ...[]byte) []byte {
	header := 20
	if version == 10 {
		header = 16
	}
	buf := make([]byte, header)
	binary.BigEndian.PutUint16(buf, version)
	binary.BigEndian.PutUint32(buf[header-12:], 1700000000)
	binary.BigEndian.PutUint32(buf[header-4:], 7) // fixed observation domain
	for _, set := range sets {
		buf = append(buf, set...)
	}
	count := len(sets) // one record per set
	if version == 10 {
		count = len(buf)
	}
	binary.BigEndian.PutUint16(buf[2:], uint16(count))
	return buf
}

func nfSet(id uint16, words ...uint16) []byte {
	buf := binary.BigEndian.AppendUint16(nil, id)
	buf = binary.BigEndian.AppendUint16(buf, uint16(4+2*len(words)))
	for _, word := range words {
		buf = binary.BigEndian.AppendUint16(buf, word)
	}
	return buf
}

func nfTemplate(version uint16, reversed bool) []byte {
	var setID uint16
	if version == 10 {
		setID = 2
	}
	src, dst := uint16(8), uint16(12)
	if reversed {
		src, dst = dst, src
	}
	return nfSet(setID, 256, 4, src, 4, dst, 4, 2, 4, 1, 4)
}

func nfData(reversed bool) []byte {
	src, dst := flowSrc, flowDst
	if reversed {
		src, dst = dst, src
	}
	buf := nfSet(256, 0, 0, 0, 0, 0, 1, 0, 64)
	copy(buf[4:], net.ParseIP(src).To4())
	copy(buf[8:], net.ParseIP(dst).To4())
	return buf
}

func nfOptions(version, rate uint16) []byte {
	// v9 uses scope/option lengths in bytes, IPFIX uses total/scope field counts.
	template := nfSet(1, 257, 4, 4, 1, 4, 34, 4, 0)
	if version == 10 {
		template = nfSet(3, 257, 2, 1, 149, 4, 34, 4, 0)
	}
	return nfPacket(version, template, nfSet(257, 0, 7, 0, rate))
}

func nfV5(count uint16) []byte {
	buf := make([]byte, 24+48*int(count))
	binary.BigEndian.PutUint16(buf, 5)
	binary.BigEndian.PutUint16(buf[2:], count)
	for offset := 24; offset < len(buf); offset += 48 {
		copy(buf[offset:], net.ParseIP(flowSrc).To4())
		copy(buf[offset+4:], net.ParseIP(flowDst).To4())
		binary.BigEndian.PutUint32(buf[offset+16:], 1)
		binary.BigEndian.PutUint32(buf[offset+20:], 64)
	}
	return buf
}

func checkFlow(t *testing.T, l *Listener, rate uint64) {
	t.Helper()
	flows := l.aggregator.flowRecordTable.DrainTop(2)
	if len(flows) != 1 {
		t.Fatalf("got %d flows, want 1", len(flows))
	}
	f := flows[0]
	if f.Key.SrcIP != ipTo16(net.ParseIP(flowSrc)) || f.Key.DstIP != ipTo16(net.ParseIP(flowDst)) ||
		f.Packets != rate || f.Bytes != 64*rate {
		t.Fatalf("flow = %+v, want %s -> %s at rate %d", f, flowSrc, flowDst, rate)
	}
}

func TestUnknownExporterPortChurn(t *testing.T) {
	l := testDecoder(t, SourceConfig{DeviceIP: exporterA, Enabled: true})
	msg := flowMessage(exporterB, nfPacket(9, nfTemplate(9, false)))
	for port := 10000; port < 10200; port++ {
		msg.Src = netip.AddrPortFrom(msg.Src.Addr(), uint16(port))
		if err := l.decodeFlowFiltered(msg); err != nil {
			t.Fatal(err)
		}
	}
	shared := len(l.pipe.GetTemplatesForAllSources())
	if got := l.UnknownExporter.Load(); got != 200 || shared != 0 || len(l.netFlowPipes) != 0 {
		t.Fatalf("unknown=%d shared entries=%d source pipes=%d, want 200/0/0", got, shared, len(l.netFlowPipes))
	}
	decodePacket(t, l, exporterA, msg.Payload)
	pipe := l.netFlowPipes[netip.MustParseAddr(exporterA)]
	if len(l.netFlowPipes) != 1 || pipe == nil || len(pipe.GetTemplatesForAllSources()[flowMessage(exporterA, nil).Src.String()]) != 1 {
		t.Fatal("registered exporter did not create one pipe with a template")
	}
	decodePacket(t, l, exporterA, nfPacket(9, nfData(false)))
	checkFlow(t, l, 1)
}

func TestNetFlowSourceRegistration(t *testing.T) {
	a := SourceConfig{DeviceIP: exporterA, Enabled: false}
	l := testDecoder(t, a)
	l.TemplateMisses.Store(3)
	payload := nfV5(2)
	reject := func(want int64) {
		t.Helper()
		decodePacket(t, l, exporterA, payload)
		if got := l.UnknownExporter.Load(); got != want || l.RecordsDecoded.Load() != 0 ||
			l.TemplateMisses.Load() != 3 || len(l.netFlowPipes) != 0 || len(l.pipe.GetTemplatesForAllSources()) != 0 {
			t.Fatalf("unknown=%d decoded=%d misses=%d pipes=%d", got, l.RecordsDecoded.Load(), l.TemplateMisses.Load(), len(l.netFlowPipes))
		}
	}
	reject(1)
	l.UpdateSources(nil)
	reject(2)

	a.Enabled = true
	l.UpdateSources([]SourceConfig{a})
	decodePacket(t, l, "::ffff:"+exporterA, payload)
	decodePacket(t, l, exporterA, payload)
	if got := l.sources[exporterA].RecordsReceived.Load(); got != 4 || l.RecordsDecoded.Load() != 4 ||
		l.UnknownExporter.Load() != 2 || l.TemplateMisses.Load() != 0 || len(l.netFlowPipes) != 1 {
		t.Fatalf("received=%d decoded=%d unknown=%d misses=%d pipes=%d", got, l.RecordsDecoded.Load(), l.UnknownExporter.Load(), l.TemplateMisses.Load(), len(l.netFlowPipes))
	}
}

func TestSFlowRegisteredAgent(t *testing.T) {
	l := testDecoder(t, SourceConfig{DeviceIP: exporterA, Enabled: true})
	ip := func(addr string) uint32 { return binary.BigEndian.Uint32(net.ParseIP(addr).To4()) }
	var payload []byte
	for _, word := range []uint32{
		5, 1, ip(exporterA), 0, 1, 100, 1,
		1, 72, 1, 0, 10, 10, 0, 1, 2, 1, // flow sample
		3, 32, 64, 17, ip(flowSrc), ip(flowDst), 1000, 2000, 0, 0, // sampled IPv4
	} {
		payload = binary.BigEndian.AppendUint32(payload, word)
	}
	decodePacket(t, l, exporterB, payload)
	if got := l.sources[exporterA].RecordsReceived.Load(); got != 1 || l.RecordsDecoded.Load() != 1 ||
		l.UnknownExporter.Load() != 0 || len(l.netFlowPipes) != 0 {
		t.Fatalf("received=%d decoded=%d unknown=%d pipes=%d", got, l.RecordsDecoded.Load(), l.UnknownExporter.Load(), len(l.netFlowPipes))
	}
	checkFlow(t, l, 10)
}

func TestNetFlowPayloadBoundary(t *testing.T) {
	l := testDecoder(t)
	l.TemplateMisses.Store(2)
	for _, version := range []byte{5, 9, 10} {
		payload := []byte{0, version, 0, 1}
		want := l.UnknownExporter.Load() + 1
		for n := len(payload); n >= 0; n-- {
			err := l.decodeFlowFiltered(flowMessage(exporterA, payload[:n]))
			if n < 4 {
				var pipeErr *utils.PipeMessageError
				if !errors.As(err, &pipeErr) || !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Errorf("v%d length=%d: got %v, want wrapped unexpected EOF", version, n, err)
				}
			} else if err != nil {
				t.Errorf("v%d length=4: %v", version, err)
			}
			if got := l.UnknownExporter.Load(); got != want || l.TemplateMisses.Load() != 2 ||
				l.RecordsDecoded.Load() != 0 || l.DecodeErrors.Load() != 0 {
				t.Fatalf("v%d length=%d: unknown=%d want %d, misses=%d decoded=%d errors=%d", version, n, got, want, l.TemplateMisses.Load(), l.RecordsDecoded.Load(), l.DecodeErrors.Load())
			}
		}
	}
	if err := l.decodeFlowFiltered(flowMessage(exporterA, []byte{0, 7, 0, 0})); err == nil || err.Error() != "could not identify protocol 458752" {
		t.Fatalf("unrecognized protocol: %v", err)
	}
	l.ProtocolMode = "ipfix"
	decodePacket(t, l, exporterA, nfPacket(9, nfTemplate(9, false)))
	if l.UnknownExporter.Load() != 3 || len(l.netFlowPipes) != 0 || len(l.pipe.GetTemplatesForAllSources()) != 0 {
		t.Fatal("unrecognized or mismatched protocol reached NetFlow source handling")
	}
}
