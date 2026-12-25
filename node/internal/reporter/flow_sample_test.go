package reporter

import (
	"math"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/littlewolf9527/xsight/node/internal/collector"
	"github.com/littlewolf9527/xsight/node/internal/flow"
	"github.com/littlewolf9527/xsight/node/internal/pb"
	"github.com/littlewolf9527/xsight/node/internal/sampler"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"
)

func xdpFlowReport() *collector.Report {
	return &collector.Report{
		SampleRate: 20, FlowSampleRate: 10,
		Global: collector.GlobalDelta{MatchedPkts: 17, MatchedBytes: 1088},
		TopFlows: []sampler.FlowEntry{{
			Key:   sampler.FlowKey{SrcIP: [16]byte{192, 0, 2, 1}, DstIP: [16]byte{198, 51, 100, 1}},
			Stats: sampler.FlowStats{Packets: 3, Bytes: 192},
		}},
	}
}

func checkXDPFlow(t *testing.T, msg *pb.StatsReport, upstream uint32, sampled, rawBytes, estimatedPackets, estimatedBytes uint64) {
	t.Helper()
	if len(msg.GetTopFlows()) != 1 || msg.LocalSampleRate != 20 || msg.UpstreamSampleRate != upstream {
		t.Fatalf("flows=%d local=%d upstream=%d, want 1/20/%d", len(msg.GetTopFlows()), msg.GetLocalSampleRate(), msg.GetUpstreamSampleRate(), upstream)
	}
	f := msg.TopFlows[0]
	if f.Packets != sampled || f.BytesTotal != rawBytes || f.SampledPackets != sampled {
		t.Fatalf("legacy=%d/%d sampled=%d, want %d/%d and %d", f.Packets, f.BytesTotal, f.SampledPackets, sampled, rawBytes, sampled)
	}
	if f.EstimatedPackets != estimatedPackets || f.EstimatedBytes != estimatedBytes {
		t.Fatalf("estimates=%d/%d, want %d/%d", f.EstimatedPackets, f.EstimatedBytes, estimatedPackets, estimatedBytes)
	}
	if msg.GlobalStats.GetMatchedPkts() != 17 || msg.GlobalStats.GetMatchedBytes() != 1088 {
		t.Fatalf("global counters changed: %v", msg.GlobalStats)
	}
}

func TestXDPFlowSampleScaling(t *testing.T) {
	t.Run("BeforeAdjustment", func(t *testing.T) {
		msg := reportToProto(xdpFlowReport(), "n", "xdp", 300, 0, nil, 0)
		checkXDPFlow(t, msg, 300, 3, 192, 9000, 576000)
	})
	t.Run("ZeroUpstream", func(t *testing.T) {
		msg := reportToProto(xdpFlowReport(), "n", "xdp", 0, 0, nil, 0)
		checkXDPFlow(t, msg, 0, 3, 192, 30, 1920)
	})
	t.Run("Overflow", func(t *testing.T) {
		r := xdpFlowReport()
		r.TopFlows[0].Stats = sampler.FlowStats{Packets: 1 << 62, Bytes: 1 << 63}
		msg := reportToProto(r, "n", "xdp", 300, 0, nil, 0)
		checkXDPFlow(t, msg, 300, 1<<62, 1<<63, math.MaxInt64, math.MaxInt64)
	})
	t.Run("BigintBoundary", func(t *testing.T) {
		const limit = math.MaxInt64 / 3000
		r := xdpFlowReport()
		r.TopFlows[0].Stats = sampler.FlowStats{Packets: limit, Bytes: limit + 1}
		msg := reportToProto(r, "n", "xdp", 300, 0, nil, 0)
		checkXDPFlow(t, msg, 300, limit, limit+1, limit*3000, math.MaxInt64)
	})
	t.Run("WideRate", func(t *testing.T) {
		msg := reportToProto(xdpFlowReport(), "n", "xdp", math.MaxUint32, 0, nil, 0)
		checkXDPFlow(t, msg, math.MaxUint32, 3, 192, 30*math.MaxUint32, 1920*math.MaxUint32)
	})
	t.Run("ReporterStartupRate", func(t *testing.T) {
		reports := make(chan *collector.Report, 1)
		reports <- xdpFlowReport()
		close(reports)
		r := New(Config{NodeID: "n", UpstreamRate: 300}, reports, nil)
		var sent []*pb.StatsReport
		r.client = &dao13fClient{stats: &dao13fStream[pb.StatsReport]{send: func(msg *pb.StatsReport) error {
			sent = append(sent, msg)
			return nil
		}}}
		if err := r.runStatsStream(t.Context(), 0); err != nil {
			t.Fatal(err)
		}
		if len(sent) != 1 {
			t.Fatalf("sent %d reports, want 1", len(sent))
		}
		checkXDPFlow(t, sent[0], 300, 3, 192, 9000, 576000)
	})
}

func TestFlowSampleLegacyController(t *testing.T) {
	// Decode the full report with the original eight-field FlowSample schema.
	file := protodesc.ToFileDescriptorProto(pb.File_xsight_proto)
	for _, m := range file.MessageType {
		if m.GetName() == "FlowSample" {
			if len(m.Field) != 11 {
				t.Fatalf("FlowSample fields=%d, want 11", len(m.Field))
			}
			for i, name := range []string{"packets", "bytes_total", "sampled_packets", "estimated_packets", "estimated_bytes"} {
				if f := m.Field[6+i]; f.GetNumber() != int32(7+i) || f.GetName() != name {
					t.Fatalf("field %d=%v, want %s", 7+i, f, name)
				}
			}
			m.Field = m.Field[:8]
		}
	}
	old, err := protodesc.NewFile(file, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, msg *pb.StatsReport, want, sampled, estimated uint64) {
		t.Helper()
		if len(msg.GetTopFlows()) != 1 || msg.TopFlows[0].SampledPackets != sampled {
			t.Fatalf("want one flow with %d samples, got %v", sampled, msg.GetTopFlows())
		}
		if f := msg.TopFlows[0]; f.EstimatedPackets != estimated || f.EstimatedBytes != estimated*64 {
			t.Fatalf("estimates=%d/%d, want %d/%d", f.EstimatedPackets, f.EstimatedBytes, estimated, estimated*64)
		}
		wire, err := proto.Marshal(msg)
		if err != nil {
			t.Fatal(err)
		}
		legacy := dynamicpb.NewMessage(old.Messages().ByName("StatsReport"))
		if err := proto.Unmarshal(wire, legacy); err != nil {
			t.Fatal(err)
		}
		flows := legacy.Get(legacy.Descriptor().Fields().ByNumber(20)).List()
		if flows.Len() != 1 {
			t.Fatalf("legacy flow count=%d, want 1", flows.Len())
		}
		f := flows.Get(0).Message()
		fields := f.Descriptor().Fields()
		if fields.ByNumber(9) != nil || len(f.GetUnknown()) == 0 || f.Get(fields.ByNumber(7)).Uint() != want || f.Get(fields.ByNumber(8)).Uint() != want*64 {
			t.Fatalf("legacy flow=%v, want %d packets, %d bytes and an unknown field", f, want, want*64)
		}
		t.Logf("legacy=%d/%d sampled=%d estimates=%d/%d", f.Get(fields.ByNumber(7)).Uint(), f.Get(fields.ByNumber(8)).Uint(),
			msg.TopFlows[0].SampledPackets, msg.TopFlows[0].EstimatedPackets, msg.TopFlows[0].EstimatedBytes)
	}
	t.Run("XDP", func(t *testing.T) {
		check(t, reportToProto(xdpFlowReport(), "n", "xdp", 300, 0, nil, 0), 3, 3, 9000)
	})
	t.Run("Flow", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			trie := flow.NewPrefixTrie()
			trie.Rebuild([]string{"198.51.100.0/24"})
			agg := flow.NewFlowAggregator(trie)
			agg.Add(flow.FlowRecord{SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("198.51.100.1"), Protocol: 17, Packets: 7, Bytes: 448, SampleRate: 100}, &flow.Source{SampleMode: "auto"})
			check(t, agg.FlushAt(time.Now().Unix(), "n", "flow", 1), 700, 7, 700)
		})
	})
}

// The controller's compatibility test consumes this report across the module boundary.
func TestXDPSingleSampleWire(t *testing.T) {
	r := xdpFlowReport()
	r.SampleRate, r.FlowSampleRate = 1, 1
	f := &r.TopFlows[0]
	f.Key.SrcPort, f.Key.DstPort, f.Key.Protocol = 53, 8000, 17
	f.Stats = sampler.FlowStats{Packets: 1, Bytes: 64}
	msg := reportToProto(r, "n", "xdp", 1000, 0, nil, 0)
	if len(msg.TopFlows) != 1 || msg.TopFlows[0].SampledPackets != 1 ||
		msg.TopFlows[0].EstimatedPackets != 1000 || msg.TopFlows[0].EstimatedBytes != 64000 {
		t.Fatalf("expected one sample and estimates of 1000 packets and 64000 bytes, got %v", msg.TopFlows)
	}
	wire, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("XDP report=%x", wire)
}
