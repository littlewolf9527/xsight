package ingestion

import (
	"math"
	"net"
	"testing"

	"github.com/littlewolf9527/xsight/controller/internal/pb"
)

func TestFlowWriterSampledPackets(t *testing.T) {
	for _, tc := range []struct {
		name                             string
		packets, bytes, sampled          uint64
		estimatedPackets, estimatedBytes uint64
		wantPackets, wantBytes           int64
		wantSampled                      *int64
	}{
		{"LegacyFlow", 50000, 3200000, 0, 0, 0, 50000, 3200000, nil},
		{"LegacyXDP", 5, 320, 0, 0, 0, 5, 320, nil},
		{"Positive", 3, 192, 3, 9000, 576000, 9000, 576000, new(int64(3))},
		{"NewFlow", 50000, 3200000, 5, 50000, 3200000, 50000, 3200000, new(int64(5))},
		{"AtLimit", math.MaxInt64, math.MaxInt64, math.MaxInt64, math.MaxInt64, math.MaxInt64, math.MaxInt64, math.MaxInt64, new(int64(math.MaxInt64))},
		{"Overflow", 1 << 63, math.MaxUint64, 1<<63 + 1, 1 << 63, math.MaxUint64, math.MaxInt64, math.MaxInt64, new(int64(math.MaxInt64))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &FlowWriter{ch: make(chan flowBatch, 1)}
			w.HandleFlows("n", &pb.StatsReport{TopFlows: []*pb.FlowSample{{
				SrcIp: net.ParseIP("192.0.2.1"), DstIp: net.ParseIP("198.51.100.1"),
				Packets: tc.packets, BytesTotal: tc.bytes, SampledPackets: tc.sampled,
				EstimatedPackets: tc.estimatedPackets, EstimatedBytes: tc.estimatedBytes,
			}}})
			select {
			case batch := <-w.ch:
				if len(batch.flows) != 1 {
					t.Fatalf("got %d rows, want 1", len(batch.flows))
				}
				f := batch.flows[0]
				if f.Packets != tc.wantPackets || f.Bytes != tc.wantBytes {
					t.Errorf("packets=%d bytes=%d, want %d/%d", f.Packets, f.Bytes, tc.wantPackets, tc.wantBytes)
				}
				if tc.wantSampled == nil {
					if f.SampledPackets != nil {
						t.Errorf("sampled_packets=%d, want NULL", *f.SampledPackets)
					}
				} else if f.SampledPackets == nil {
					t.Errorf("sampled_packets=NULL, want %d", *tc.wantSampled)
				} else if *f.SampledPackets != *tc.wantSampled {
					t.Errorf("sampled_packets=%d, want %d", *f.SampledPackets, *tc.wantSampled)
				}
			default:
				t.Fatal("missing flow batch")
			}
		})
	}
}
