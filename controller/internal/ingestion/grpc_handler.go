package ingestion

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"

	"github.com/littlewolf9527/xsight/controller/internal/metrics"
	pb "github.com/littlewolf9527/xsight/controller/internal/pb"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

// StatsCallback is invoked for each received StatsReport.
type StatsCallback func(nodeID string, report *pb.StatsReport)

// CriticalEventCallback is invoked for each CriticalEvent.
type CriticalEventCallback func(nodeID string, event *pb.CriticalEvent)

// GRPCHandler implements pb.XSightServiceServer.
type GRPCHandler struct {
	pb.UnimplementedXSightServiceServer

	store      store.Store
	nodeState  *NodeState
	samplePool *SampleWorkerPool
	onStats    StatsCallback
	onCritical CriticalEventCallback

	nodeLocks   [64]chan struct{}
	nodeTimeout time.Duration
	sessionsMu  sync.RWMutex
	sessions    map[string]map[*nodeSession]struct{}

	// Metrics
	StatsReceived   atomic.Uint64
	StatsDropped    atomic.Uint64 // reports dropped due to processing queue full
	SamplesReceived atomic.Uint64
	EventsReceived  atomic.Uint64
}

type GRPCHandlerConfig struct {
	Store      store.Store
	NodeState  *NodeState
	SamplePool *SampleWorkerPool
	OnStats    StatsCallback
	OnCritical CriticalEventCallback
}

func NewGRPCHandler(cfg GRPCHandlerConfig) *GRPCHandler {
	h := &GRPCHandler{
		store:       cfg.Store,
		nodeState:   cfg.NodeState,
		samplePool:  cfg.SamplePool,
		onStats:     cfg.OnStats,
		onCritical:  cfg.OnCritical,
		sessions:    make(map[string]map[*nodeSession]struct{}),
		nodeTimeout: 10 * time.Second,
	}
	for i := range h.nodeLocks {
		h.nodeLocks[i] = make(chan struct{}, 1)
	}
	return h
}

// --- 1.2 Handshake ---

func (h *GRPCHandler) Handshake(ctx context.Context, req *pb.NodeHandshake) (*pb.HandshakeResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, h.nodeTimeout)
	defer cancel()
	unlock, err := h.LockNode(ctx, req.NodeId)
	if err != nil {
		return nil, status.FromContextError(err).Err()
	}
	defer unlock()

	s := h.session(ctx)
	if s != nil {
		if !s.beginHandshake(req.NodeId) {
			return &pb.HandshakeResponse{RejectReason: "connection unavailable or bound to another node"}, nil
		}
		defer s.endHandshake()
	}
	log.Printf("grpc: handshake from node_id=%s interfaces=%v", req.NodeId, req.Interfaces)

	node, err := h.store.Nodes().Get(ctx, req.NodeId)
	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	if err != nil {
		log.Printf("grpc: handshake reject: node %q not found: %v", req.NodeId, err)
		return &pb.HandshakeResponse{Accepted: false, RejectReason: "node not found"}, nil
	}
	if node.APIKey != req.ApiKey {
		log.Printf("grpc: handshake reject: node %q bad api_key", req.NodeId)
		return &pb.HandshakeResponse{Accepted: false, RejectReason: "invalid api_key"}, nil
	}
	if !node.Enabled {
		return &pb.HandshakeResponse{Accepted: false, RejectReason: "node disabled"}, nil
	}

	watchConfig, err := h.buildWatchConfig(ctx)
	if err != nil {
		log.Printf("grpc: handshake build watch config: %v", err)
		return &pb.HandshakeResponse{Accepted: false, RejectReason: fmt.Sprintf("internal error: %v", err)}, nil
	}
	// Update node mode from handshake (xdp nodes send "" or "xdp", flow nodes send "flow")
	mode := req.Mode
	if mode == "" {
		mode = "xdp"
	}
	if mode != "xdp" && mode != "flow" {
		return &pb.HandshakeResponse{Accepted: false, RejectReason: fmt.Sprintf("invalid mode: %q (must be xdp or flow)", mode)}, nil
	}
	// Append per-node flow config (only for flow-mode nodes)
	if mode == "flow" {
		if err := h.appendFlowConfig(ctx, watchConfig, req.NodeId); err != nil {
			log.Printf("grpc: handshake flow config for %s failed: %v", req.NodeId, err)
			// Continue with handshake but without flow config — node will retry on next connect
		}
	}

	_ = h.store.Nodes().UpdateMode(ctx, req.NodeId, mode)

	// If this node has never received a config publish (version=0),
	// catch it up to the current max version so it can ACK and become synced.
	version := node.DeliveryVersionCurrent
	if version == 0 {
		allNodes, _ := h.store.Nodes().List(ctx)
		var maxVer int64
		for _, n := range allNodes {
			if n.DeliveryVersionCurrent > maxVer {
				maxVer = n.DeliveryVersionCurrent
			}
		}
		if maxVer > 0 {
			version = maxVer
			_ = h.store.Nodes().UpdateDeliveryVersionCurrent(ctx, req.NodeId, version)
			log.Printf("grpc: handshake: caught up node %s to version=%d", req.NodeId, version)
		}
	}

	if ctx.Err() != nil {
		return nil, status.FromContextError(ctx.Err()).Err()
	}
	if s != nil && !s.bind(req.NodeId) {
		return &pb.HandshakeResponse{RejectReason: "connection closed or revoked"}, nil
	}
	h.nodeState.NoteHandshake(req.NodeId, req.Interfaces)
	log.Printf("grpc: handshake accepted: node=%s prefixes=%d delivery_version=%d",
		req.NodeId, len(watchConfig.Prefixes), version)

	return &pb.HandshakeResponse{
		Accepted:               true,
		WatchConfig:            watchConfig,
		DeliveryVersionCurrent: uint64(version),
	}, nil
}

func (h *GRPCHandler) buildWatchConfig(ctx context.Context) (*pb.WatchConfig, error) {
	prefixes, err := h.store.Prefixes().List(ctx)
	if err != nil {
		return nil, err
	}

	var wp []*pb.WatchPrefix
	for _, p := range prefixes {
		if !p.Enabled {
			continue
		}
		// 0.0.0.0/0 is a virtual global prefix — do NOT push to BPF trie.
		if p.Prefix == "0.0.0.0/0" || p.Prefix == "::/0" {
			continue
		}
		_, ipnet, err := net.ParseCIDR(p.Prefix)
		if err != nil {
			log.Printf("grpc: skip bad prefix %q: %v", p.Prefix, err)
			continue
		}
		ones, _ := ipnet.Mask.Size()
		wp = append(wp, &pb.WatchPrefix{
			Prefix:    ipnet.IP,
			PrefixLen: uint32(ones),
			Name:      p.Name,
		})
	}

	// Load aggregated hard thresholds from DB: lowest per-IP pps/bps
	allThresholds, err := h.store.Thresholds().List(ctx)
	if err != nil {
		return nil, fmt.Errorf("load thresholds: %w", err)
	}
	var minPPS, minBPS int64
	for _, th := range allThresholds {
		if !th.Enabled || th.Comparison != "over" || th.Domain != "internal_ip" {
			continue
		}
		if th.Unit == "pps" && th.Value > 0 && (minPPS == 0 || th.Value < minPPS) {
			minPPS = th.Value
		}
		if th.Unit == "bps" && th.Value > 0 && (minBPS == 0 || th.Value < minBPS) {
			minBPS = th.Value
		}
	}
	if minPPS == 0 {
		minPPS = 1_000_000
	}
	if minBPS == 0 {
		minBPS = 10_000_000_000
	}

	return &pb.WatchConfig{
		Prefixes: wp,
		HardThresholds: &pb.HardThresholds{
			Pps: uint64(minPPS),
			Bps: uint64(minBPS),
		},
	}, nil
}

// appendFlowConfig adds per-node flow listener/source config to a WatchConfig.
// Returns error if DB read fails.
func (h *GRPCHandler) appendFlowConfig(ctx context.Context, wc *pb.WatchConfig, nodeID string) error {
	listeners, err := h.store.FlowListeners().List(ctx, nodeID)
	if err != nil {
		return fmt.Errorf("load flow_listeners for %s: %w", nodeID, err)
	}
	for _, l := range listeners {
		if !l.Enabled {
			continue
		}
		flc := &pb.FlowListenerConfig{
			ListenAddress: l.ListenAddress,
			ProtocolMode:  l.ProtocolMode,
			Enabled:       l.Enabled,
		}
		sources, err := h.store.FlowSources().List(ctx, l.ID)
		if err != nil {
			return fmt.Errorf("load flow_sources for listener %d: %w", l.ID, err)
		}
		for _, s := range sources {
			if !s.Enabled {
				continue
			}
			flc.Sources = append(flc.Sources, &pb.FlowSourceConfig{
				DeviceIp:     s.DeviceIP,
				SenderIp:     s.SenderIP,
				VerifySender: s.VerifySender,
				SampleMode:   s.SampleMode,
				SampleRate:   int32(s.SampleRate),
				Name:         s.Name,
				Enabled:      s.Enabled,
			})
		}
		wc.FlowListeners = append(wc.FlowListeners, flc)
	}
	return nil
}

// --- 1.3 StatsStream ---

func (h *GRPCHandler) requireHandshake(ctx context.Context, nodeID, stream string) error {
	s := h.session(ctx)
	h.sessionsMu.RLock()
	bound := s.activeID()
	h.sessionsMu.RUnlock()
	if bound != "" && bound == nodeID {
		return nil
	}
	metrics.GRPCIdentityRejects.WithLabelValues(stream).Inc()
	if bound == "" {
		log.Printf("WARN grpc: %s rejected node=%s: handshake required", stream, nodeID)
		return status.Error(codes.Unauthenticated, "handshake required")
	}
	return status.Error(codes.PermissionDenied, "node ID does not match connection")
}

func (h *GRPCHandler) StatsStream(stream grpc.ClientStreamingServer[pb.StatsReport, emptypb.Empty]) error {
	// Decouple Recv from processing: Recv into a bounded queue,
	// process in a separate goroutine. This prevents slow onStats
	// (e.g. ring lock contention) from blocking gRPC stream Recv.
	const queueSize = 16
	queue := make(chan *pb.StatsReport, queueSize)
	hbQueue := make(chan *pb.StatsReport, 1)
	done := make(chan error, 1)
	handle := func(msg *pb.StatsReport) {
		if h.onStats != nil {
			h.onStats(msg.NodeId, msg)
		}
	}

	// Processing goroutine
	go func() {
		defer func() { done <- nil }()
	serve:
		for {
			select { // real reports first
			case msg, ok := <-queue:
				if !ok {
					break serve
				}
				handle(msg)
				continue
			default:
			}
			select {
			case msg, ok := <-queue:
				if !ok {
					break serve
				}
				handle(msg)
			case hb := <-hbQueue:
				handle(hb)
			}
		}
		select {
		case hb := <-hbQueue:
			handle(hb)
		default:
		}
	}()

	// Recv loop — fast, only touches lightweight fields
	var recvErr error
	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			close(queue)
			<-done
			return stream.SendAndClose(&emptypb.Empty{})
		}
		if err != nil {
			recvErr = err
			break
		}

		if err := h.requireHandshake(stream.Context(), msg.NodeId, "stats"); err != nil {
			recvErr = err
			break
		}
		h.StatsReceived.Add(1)

		if msg.GapSeconds > 0 {
			log.Printf("grpc: stats node=%s gap=%ds (reconnect)", msg.NodeId, msg.GapSeconds)
		}
		if msg.IpStatsTruncated {
			log.Printf("grpc: stats node=%s ip_stats truncated (total_active=%d, reported=%d)",
				msg.NodeId, msg.TotalActiveIps, len(msg.IpStats))
		}

		if msg.GlobalStats == nil && len(msg.IpStats) == 0 && len(msg.PrefixStats) == 0 &&
			len(msg.SrcIpStats) == 0 && len(msg.SrcPrefixStats) == 0 && len(msg.TopFlows) == 0 {
			select {
			case hbQueue <- msg:
			default: // A heartbeat is already pending.
				h.StatsDropped.Add(1)
				log.Printf("grpc: stats heartbeat pending for node=%s, dropped heartbeat (total_dropped=%d)",
					msg.NodeId, h.StatsDropped.Load())
			}
			h.nodeState.TouchStats(msg.NodeId) // A dropped heartbeat still proves liveness.
			h.nodeState.NoteCapture(msg.NodeId, msg.InterfaceName, msg.UpstreamSampleRate)
			continue
		}
		select {
		case queue <- msg:
		default:
			// Queue full — drop oldest to keep Recv flowing
			h.StatsDropped.Add(1)
			select {
			case <-queue:
			default:
			}
			queue <- msg
			log.Printf("grpc: stats queue full for node=%s, dropped report (total_dropped=%d)",
				msg.NodeId, h.StatsDropped.Load())
		}
		// Always touch online status — msg is enqueued in both paths
		h.nodeState.TouchStats(msg.NodeId)
		h.nodeState.NoteCapture(msg.NodeId, msg.InterfaceName, msg.UpstreamSampleRate)
	}

	close(queue)
	<-done
	return recvErr
}

// --- 1.4 SampleStream ---

func (h *GRPCHandler) SampleStream(stream grpc.ClientStreamingServer[pb.SampleBatch, emptypb.Empty]) error {
	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			return stream.SendAndClose(&emptypb.Empty{})
		}
		if err != nil {
			return err
		}

		if err := h.requireHandshake(stream.Context(), msg.NodeId, "sample"); err != nil {
			return err
		}
		h.SamplesReceived.Add(uint64(len(msg.Samples)))

		if h.samplePool != nil {
			h.samplePool.Submit(msg.NodeId, msg)
		}
	}
}

// --- 1.5 CriticalEventStream ---

func (h *GRPCHandler) CriticalEventStream(stream grpc.ClientStreamingServer[pb.CriticalEvent, emptypb.Empty]) error {
	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			return stream.SendAndClose(&emptypb.Empty{})
		}
		if err != nil {
			return err
		}

		if err := h.requireHandshake(stream.Context(), msg.NodeId, "critical"); err != nil {
			return err
		}
		h.EventsReceived.Add(1)
		log.Printf("grpc: critical event node=%s type=%s dst=%v",
			msg.NodeId, msg.EventType, net.IP(msg.DstIp))

		if h.onCritical != nil {
			h.onCritical(msg.NodeId, msg)
		}
	}
}

// --- 1.6 ControlStream ---

func (h *GRPCHandler) ControlStream(stream grpc.BidiStreamingServer[pb.ControlMessage, pb.ControlMessage]) error {
	s := h.session(stream.Context())
	h.sessionsMu.RLock()
	nodeID := s.activeID()
	if nodeID != "" {
		h.nodeState.SetControlStream(nodeID, stream)
	}
	h.sessionsMu.RUnlock()

	if nodeID != "" {
		log.Printf("grpc: control stream opened for node=%s", nodeID)
	} else {
		log.Printf("grpc: control stream opened without handshake")
	}

	defer func() {
		if nodeID != "" {
			if h.nodeState.ClearControlStream(nodeID, stream) {
				log.Printf("grpc: control stream closed for node=%s", nodeID)
			} else {
				log.Printf("grpc: control stream closed for node=%s (superseded by a newer stream; state kept)", nodeID)
			}
		}
	}()

	for {
		msg, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}

		switch p := msg.Payload.(type) {
		case *pb.ControlMessage_ConfigAck:
			ack := p.ConfigAck
			log.Printf("grpc: control ConfigAck node=%s version=%d success=%v",
				nodeID, ack.DeliveryVersionApplied, ack.Success)

			if nodeID == "" {
				continue
			}

			h.writeACK(stream.Context(), s, nodeID, ack)
		}
	}
}

func (h *GRPCHandler) writeACK(ctx context.Context, s *nodeSession, nodeID string, ack *pb.ConfigAck) {
	ctx, cancel := context.WithTimeout(ctx, h.nodeTimeout)
	defer cancel()
	unlock, err := h.LockNode(ctx, nodeID)
	if err != nil {
		log.Printf("grpc: wait to write ACK for node %s: %v", nodeID, err)
		return
	}
	defer unlock()

	h.sessionsMu.RLock()
	active := s.activeID() == nodeID
	h.sessionsMu.RUnlock()
	if !active {
		return
	}
	version := int64(ack.DeliveryVersionApplied)
	if ack.Success {
		if err := h.store.Nodes().UpdateACK(ctx, nodeID, version); err != nil {
			log.Printf("grpc: update ACK for node %s: %v", nodeID, err)
		}
	} else {
		log.Printf("grpc: node %s config apply failed: %s", nodeID, ack.ErrorMessage)
		if err := h.store.Nodes().MarkConfigFailed(ctx, nodeID, version); err != nil {
			log.Printf("grpc: mark config failed for node %s: %v", nodeID, err)
		}
	}
}

// SendConfigPush sends a ConfigPush to a specific node via its ControlStream.
func (h *GRPCHandler) SendConfigPush(nodeID string, config *pb.WatchConfig, version uint64) error {
	stream := h.nodeState.GetControlStream(nodeID)
	if stream == nil {
		return fmt.Errorf("node %s not connected", nodeID)
	}
	return stream.Send(&pb.ControlMessage{
		Payload: &pb.ControlMessage_ConfigPush{
			ConfigPush: &pb.ConfigPush{
				WatchConfig:            config,
				DeliveryVersionCurrent: version,
			},
		},
	})
}
