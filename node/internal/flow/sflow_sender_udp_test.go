package flow

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
)

func TestSFlowSenderUDP(t *testing.T) {
	local, err := net.ResolveUDPAddr("udp4", "localhost:0")
	if err != nil || !local.IP.IsLoopback() {
		t.Fatal("IPv4 loopback unavailable")
	}
	v4, v6 := local.IP.String(), net.IPv6loopback.String()
	for _, tc := range []struct {
		name, agent, device, sender string
		strict, disabled            bool
		unknown, mismatch           int64
	}{
		{name: "Mismatch", agent: exporterA, device: exporterA, sender: exporterB, strict: true, mismatch: 1},
		{name: "ExplicitOverridesAgent", agent: v4, device: v4, sender: exporterB, strict: true, mismatch: 1},
		{name: "DefaultMismatch", agent: exporterA, device: exporterA, strict: true, mismatch: 1},
		{name: "Explicit", agent: exporterA, device: exporterA, sender: v4, strict: true},
		{name: "Default", agent: v4, device: v4, strict: true},
		{name: "NonStrict", agent: exporterA, device: exporterA, sender: exporterB},
		{name: "IPv6Agent", agent: "2001:db8::1", device: "2001:db8::1", sender: v4, strict: true},
		{name: "MappedConfig", agent: exporterA, device: "::ffff:" + exporterA, sender: "::ffff:" + v4, strict: true},
		{name: "MappedAgent", agent: "::ffff:" + exporterA, device: exporterA, sender: v4, strict: true},
		{name: "Zone", agent: "2001:db8::1", device: "2001:db8::1", sender: v6 + "%cfg", strict: true},
		{name: "Unknown", agent: exporterB, device: exporterA, strict: true, unknown: 1},
		{name: "Disabled", agent: exporterA, device: exporterA, strict: true, disabled: true, unknown: 1},
		{name: "Malformed", agent: exporterA, device: exporterA, sender: v4, strict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			network, bind := "udp4", local
			if tc.name == "Zone" {
				network, bind = "udp6", &net.UDPAddr{IP: net.IPv6loopback}
			}
			reservation, err := net.ListenUDP(network, bind)
			if err != nil {
				t.Fatal(err)
			}
			dst := reservation.LocalAddr().(*net.UDPAddr)
			if err := reservation.Close(); err != nil {
				t.Fatal(err)
			}
			mode := "auto"
			if tc.name == "DefaultMismatch" {
				mode = "sflow"
			}
			l, err := NewListener(ListenerConfig{
				ListenAddr: dst.String(), ProtocolMode: mode,
				Sources:    []SourceConfig{{DeviceIP: tc.device, SenderIP: tc.sender, VerifySender: tc.strict, Enabled: !tc.disabled}},
				Aggregator: newTestAggregator([]string{"192.0.2.0/24"}),
			})
			if err != nil {
				t.Fatal(err)
			}
			src := l.sources[netip.MustParseAddr(tc.device).Unmap().String()]
			if src == nil {
				t.Fatal("source missing after normalization")
			}
			l.TemplateMisses.Store(3)
			if err := l.Start(); err != nil {
				t.Fatal(err)
			}
			func() {
				defer l.Stop()
				conn, err := net.DialUDP(network, bind, dst)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				send := func(buf []byte) {
					t.Helper()
					if _, err := conn.Write(buf); err != nil {
						t.Fatal(err)
					}
				}
				if tc.name == "Malformed" {
					// The following valid datagram is a barrier for the single decoder worker.
					send(sFlowDatagram(exporterB, 0)[:27])
					send(sFlowDatagram("2001:db8::2", 0)[:39])
					buf := sFlowDatagram(exporterB, 1)
					binary.BigEndian.PutUint32(buf[4:], 3)
					send(buf)
				}
				send(sFlowDatagram(tc.agent, 2))
				waitForFlow(t, "sFlow datagram", func() bool {
					src.mismatchMu.Lock()
					defer src.mismatchMu.Unlock()
					return src.SenderMismatch > 0 || l.UnknownExporter.Load() > 0 || l.RecordsDecoded.Load() > 0
				})
			}()
			wantRecords, wantMisses := int64(2), int64(0)
			if tc.unknown+tc.mismatch > 0 {
				wantRecords, wantMisses = 0, 3
			}
			var wantLast netip.Addr
			if tc.mismatch > 0 {
				wantLast = bind.AddrPort().Addr().Unmap()
			}
			if l.UnknownExporter.Load() != tc.unknown || src.SenderMismatch != tc.mismatch || src.LastMismatchIP != wantLast ||
				l.RecordsDecoded.Load() != wantRecords || src.RecordsReceived.Load() != wantRecords || l.DecodeErrors.Load() != 0 ||
				l.TemplateMisses.Load() != wantMisses || (src.LastSeenAt.Load() > 0) != (wantRecords > 0) {
				t.Fatalf("decoded=%d received=%d unknown=%d mismatch=%d last correct=%v misses=%d errors=%d",
					l.RecordsDecoded.Load(), src.RecordsReceived.Load(), l.UnknownExporter.Load(), src.SenderMismatch, src.LastMismatchIP == wantLast, l.TemplateMisses.Load(), l.DecodeErrors.Load())
			}
			if wantRecords == 0 {
				if l.aggregator.flowRecordTable.Len() != 0 {
					t.Fatal("dropped datagram reached aggregator")
				}
			} else {
				checkFlow(t, l, 20)
			}
			t.Logf("decoded=%d received=%d unknown=%d mismatch=%d last correct=%v", l.RecordsDecoded.Load(), src.RecordsReceived.Load(), l.UnknownExporter.Load(), src.SenderMismatch, src.LastMismatchIP == wantLast)
		})
	}
}
