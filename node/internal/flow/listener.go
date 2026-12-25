package flow

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	flowpb "github.com/netsampler/goflow2/v2/pb"
	producerpb "github.com/netsampler/goflow2/v2/producer/proto"
	"github.com/netsampler/goflow2/v2/utils"
	"google.golang.org/protobuf/proto"
)

// Source represents a registered exporter device on a listener.
type Source struct {
	Name         string
	DeviceIP     netip.Addr
	SenderIP     netip.Addr
	VerifySender bool
	SampleMode   string // "auto" | "force" | "none"
	SampleRate   int
	Enabled      bool

	// Runtime metrics
	RecordsReceived atomic.Int64
	LastSeenAt      atomic.Int64 // unix timestamp

	// Readers of the source table can update and report this pair concurrently.
	mismatchMu     sync.Mutex
	SenderMismatch int64
	LastMismatchIP netip.Addr
}

// ResolveSampleRate returns the effective sample rate for a flow record.
func (s *Source) ResolveSampleRate(recordRate uint32) uint32 {
	switch s.SampleMode {
	case "force":
		return uint32(s.SampleRate)
	case "none":
		return 1
	default: // "auto"
		if recordRate > 0 {
			return recordRate
		}
		return 1
	}
}

// Listener manages a UDP socket that receives flow exports from one or more devices.
// It uses goflow2's AutoFlowPipe for protocol detection + decoding + producing FlowMessages.
type Listener struct {
	ListenAddr   string
	ProtocolMode string // "auto" | "sflow" | "netflow" | "ipfix"

	mu           sync.RWMutex
	sources      map[string]*Source // device IP string → Source
	netFlowPipes map[netip.Addr]*utils.AutoFlowPipe

	aggregator     *FlowAggregator
	receiver       *utils.UDPReceiver
	producerConfig producerpb.ProtoProducerConfig
	pipe           *utils.AutoFlowPipe

	// Metrics
	UnknownExporter atomic.Int64
	DecodeErrors    atomic.Int64
	RecordsDecoded  atomic.Int64
	TemplateMisses  atomic.Int64

	stopCh chan struct{}
}

// ListenerConfig holds the config for creating a Listener.
type ListenerConfig struct {
	ListenAddr   string
	ProtocolMode string
	Sources      []SourceConfig
	Aggregator   *FlowAggregator
}

// SourceConfig is the config for a single exporter device.
type SourceConfig struct {
	Name         string
	DeviceIP     string
	SenderIP     string
	VerifySender bool
	SampleMode   string
	SampleRate   int
	Enabled      bool
}

func normalizeAddr(addr netip.Addr) netip.Addr {
	return addr.Unmap().WithZone("")
}

func parseSource(sc SourceConfig) (*Source, error) {
	// Older configurations can include an INET host prefix.
	ip, _, _ := strings.Cut(sc.DeviceIP, "/")
	device, err := netip.ParseAddr(ip)
	if err != nil {
		return nil, fmt.Errorf("invalid device_ip")
	}
	var sender netip.Addr
	if sc.SenderIP != "" {
		sender, err = netip.ParseAddr(sc.SenderIP)
		if err != nil {
			return nil, fmt.Errorf("invalid sender_ip")
		}
	}
	return &Source{
		Name:         sc.Name,
		DeviceIP:     normalizeAddr(device),
		SenderIP:     normalizeAddr(sender),
		VerifySender: sc.VerifySender,
		SampleMode:   sc.SampleMode,
		SampleRate:   sc.SampleRate,
		Enabled:      sc.Enabled,
	}, nil
}

// NewListener creates a flow listener (does not start it).
func NewListener(cfg ListenerConfig) (*Listener, error) {
	l := &Listener{
		ListenAddr:   cfg.ListenAddr,
		ProtocolMode: cfg.ProtocolMode,
		sources:      make(map[string]*Source),
		aggregator:   cfg.Aggregator,
		stopCh:       make(chan struct{}),
	}

	for _, sc := range cfg.Sources {
		source, err := parseSource(sc)
		if err != nil {
			return nil, err
		}
		l.sources[source.DeviceIP.String()] = source
	}

	return l, nil
}

// xsightTransport implements goflow2 transport.TransportInterface.
// It receives formatted FlowMessages and feeds them to our aggregator.
// SamplerAddress is the UDP source IP for NetFlow/IPFIX and the agent IP
// from the datagram for sFlow.
type xsightTransport struct {
	listener *Listener
}

func (l *Listener) enabledSourceLocked(addr netip.Addr) *Source {
	// Keep the lookup key on the stack, even for a full IPv6 address.
	var key [39]byte
	source := l.sources[string(normalizeAddr(addr).AppendTo(key[:0]))]
	if source == nil || !source.Enabled {
		return nil
	}
	return source
}

func (t *xsightTransport) Send(key, data []byte) error {
	// data is protobuf-encoded FlowMessage
	var fm flowpb.FlowMessage
	if err := proto.Unmarshal(data, &fm); err != nil {
		t.listener.DecodeErrors.Add(1)
		return nil
	}

	t.listener.RecordsDecoded.Add(1)

	// Template arrived — clear warm-up misses so the counter doesn't scare users
	if t.listener.TemplateMisses.Load() > 0 {
		t.listener.TemplateMisses.Store(0)
	}

	// The exporter may have been disabled during decoding.
	srcAddr, ok := netip.AddrFromSlice(fm.SamplerAddress)
	if !ok {
		t.listener.UnknownExporter.Add(1)
		return nil
	}
	t.listener.mu.RLock()
	source := t.listener.enabledSourceLocked(srcAddr)
	t.listener.mu.RUnlock()

	if source == nil {
		t.listener.UnknownExporter.Add(1)
		return nil
	}

	source.RecordsReceived.Add(1)
	source.LastSeenAt.Store(time.Now().Unix())

	// Convert to FlowRecord
	rec := FlowRecord{
		SrcIP:      net.IP(fm.SrcAddr),
		DstIP:      net.IP(fm.DstAddr),
		SrcPort:    uint16(fm.SrcPort),
		DstPort:    uint16(fm.DstPort),
		Protocol:   uint8(fm.Proto),
		TCPFlags:   uint8(fm.TcpFlags),
		Packets:    fm.Packets,
		Bytes:      fm.Bytes,
		SampleRate: uint32(fm.SamplingRate),
	}

	// Time fields (NetFlow/IPFIX — goflow2 normalizes to nanosecond UTC)
	if fm.TimeFlowStartNs > 0 {
		rec.StartTime = time.Unix(0, int64(fm.TimeFlowStartNs)).UTC()
	}
	if fm.TimeFlowEndNs > 0 {
		rec.EndTime = time.Unix(0, int64(fm.TimeFlowEndNs)).UTC()
	}
	if !rec.StartTime.IsZero() && !rec.EndTime.IsZero() {
		rec.Duration = int(rec.EndTime.Sub(rec.StartTime).Seconds())
		if rec.Duration < 0 {
			rec.Duration = 0
		}
	}

	// Feed to aggregator
	t.listener.aggregator.Add(rec, source)

	return nil
}

// protoFormat marshals ProtoProducerMessage via proto.Marshal (standard protobuf wire format).
// goflow2's built-in "bin" format uses MarshalBinary which is NOT standard protobuf.
type protoFormat struct{}

func (f *protoFormat) Format(data interface{}) ([]byte, []byte, error) {
	if msg, ok := data.(interface {
		GetFlowMessage() *producerpb.ProtoProducerMessage
	}); ok {
		fm := msg.GetFlowMessage()
		b, err := proto.Marshal(&fm.FlowMessage)
		return nil, b, err
	}
	return nil, nil, fmt.Errorf("unexpected message type: %T", data)
}

func (l *Listener) netFlowPipe(addr netip.Addr) (*utils.AutoFlowPipe, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	source := l.enabledSourceLocked(addr)
	if source == nil {
		return nil, nil
	}
	if pipe := l.netFlowPipes[source.DeviceIP]; pipe != nil {
		return pipe, nil
	}
	pipe, err := l.newPipe()
	if err != nil {
		return nil, err
	}
	l.netFlowPipes[source.DeviceIP] = pipe
	return pipe, nil
}

func (l *Listener) allowSFlow(payload []byte, sender netip.Addr) bool {
	// Leave malformed headers to the decoder, including short headers after the agent IP.
	if len(payload) < 28 {
		return true
	}
	var agent netip.Addr
	switch binary.BigEndian.Uint32(payload[4:8]) {
	case 1:
		agent = netip.AddrFrom4([4]byte(payload[8:12]))
	case 2:
		if len(payload) < 40 {
			return true
		}
		agent = netip.AddrFrom16([16]byte(payload[8:24]))
	default:
		return true
	}

	l.mu.RLock()
	defer l.mu.RUnlock()
	source := l.enabledSourceLocked(agent)
	if source == nil {
		l.UnknownExporter.Add(1)
		return false
	}
	if !source.VerifySender {
		return true
	}
	expected := source.SenderIP
	if !expected.IsValid() {
		expected = source.DeviceIP
	}
	sender = normalizeAddr(sender)
	if sender == expected {
		return true
	}
	source.mismatchMu.Lock()
	source.SenderMismatch++
	source.LastMismatchIP = sender
	source.mismatchMu.Unlock()
	return false
}

func (l *Listener) decodeFlowFiltered(msg interface{}) error {
	pipe := l.pipe
	if pkt, ok := msg.(*utils.Message); ok && len(pkt.Payload) >= 4 {
		if l.ProtocolMode != "auto" && !l.matchesProtocolMode(pkt.Payload) {
			return nil
		}
		if binary.BigEndian.Uint32(pkt.Payload) == 5 && !l.allowSFlow(pkt.Payload, pkt.Src.Addr()) {
			return nil
		}
		switch binary.BigEndian.Uint16(pkt.Payload) {
		case 5, 9, 10:
			var err error
			pipe, err = l.netFlowPipe(pkt.Src.Addr())
			if err != nil {
				return err
			}
			if pipe == nil {
				l.UnknownExporter.Add(1)
				return nil
			}
		}
	}
	// Send takes a read lock, so decoding must run outside l.mu.
	err := pipe.DecodeFlow(msg)
	if err != nil && strings.Contains(err.Error(), "template not found") {
		l.TemplateMisses.Add(1)
		return nil // template miss is expected during warm-up, don't propagate
	}
	return err
}

// matchesProtocolMode checks if the payload matches the configured protocol.
func (l *Listener) matchesProtocolMode(payload []byte) bool {
	// sFlow: first 4 bytes are version (5) as uint32
	// NetFlow: first 2 bytes are version (5, 9, 10) as uint16
	proto := uint32(payload[0])<<24 | uint32(payload[1])<<16 | uint32(payload[2])<<8 | uint32(payload[3])
	nfVersion := (proto & 0xFFFF0000) >> 16

	switch l.ProtocolMode {
	case "sflow":
		return proto == 5 // sFlow v5
	case "netflow":
		return nfVersion == 5 || nfVersion == 9
	case "ipfix":
		return nfVersion == 10
	}
	return true // auto
}

func (l *Listener) newPipe() (*utils.AutoFlowPipe, error) {
	// The producer owns the sampling cache, so only its configuration is shared.
	prod, err := producerpb.CreateProtoProducer(l.producerConfig, producerpb.CreateSamplingSystem)
	if err != nil {
		return nil, fmt.Errorf("create proto producer: %w", err)
	}
	return utils.NewFlowPipe(&utils.PipeConfig{
		Producer:  prod,
		Format:    &protoFormat{},
		Transport: &xsightTransport{listener: l},
	}), nil
}

func (l *Listener) initPipes() error {
	cfg, err := (&producerpb.ProducerConfig{}).Compile()
	if err != nil {
		return fmt.Errorf("compile producer config: %w", err)
	}
	l.producerConfig = cfg
	l.netFlowPipes = make(map[netip.Addr]*utils.AutoFlowPipe)
	l.pipe, err = l.newPipe()
	return err
}

// Start begins receiving UDP packets and decoding flow data.
func (l *Listener) Start() error {
	if err := l.initPipes(); err != nil {
		return err
	}

	rcvCfg := &utils.UDPReceiverConfig{
		Workers:   1,
		Sockets:   1,
		QueueSize: 100000,
	}
	var err error
	l.receiver, err = utils.NewUDPReceiver(rcvCfg)
	if err != nil {
		return fmt.Errorf("create UDP receiver: %w", err)
	}

	// Parse listen address
	host, portStr, err := net.SplitHostPort(l.ListenAddr)
	if err != nil {
		return fmt.Errorf("parse listen_address %q: %w", l.ListenAddr, err)
	}
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	log.Printf("flow-listener: starting on %s (protocol=%s, sources=%d)", l.ListenAddr, l.ProtocolMode, len(l.sources))

	if err := l.receiver.Start(host, port, l.decodeFlowFiltered); err != nil {
		return fmt.Errorf("start UDP receiver on %s: %w", l.ListenAddr, err)
	}

	// The receiver keeps its error channel open after Stop.
	errs := l.receiver.Errors()
	go func() {
		for {
			select {
			case <-l.stopCh:
				return
			case err, ok := <-errs:
				if !ok {
					return
				}
				log.Printf("flow-receiver: %v", err)
			}
		}
	}()

	return nil
}

// Stop shuts down the listener.
func (l *Listener) Stop() {
	if l.receiver != nil {
		l.receiver.Stop()
	}
	if l.pipe != nil {
		l.pipe.Close()
	}
	l.mu.Lock()
	for _, pipe := range l.netFlowPipes {
		pipe.Close()
	}
	clear(l.netFlowPipes)
	l.mu.Unlock()
	close(l.stopCh)
	log.Printf("flow-listener: stopped %s", l.ListenAddr)
}

// UpdateSources replaces the source table (called on ConfigPush).
func (l *Listener) UpdateSources(sources []SourceConfig) {
	newMap := make(map[string]*Source, len(sources))
	for _, sc := range sources {
		source, err := parseSource(sc)
		if err != nil {
			continue
		}
		newMap[source.DeviceIP.String()] = source
	}

	l.mu.Lock()
	for ip, source := range newMap {
		old := l.sources[ip]
		if old != nil && old.VerifySender == source.VerifySender && old.SenderIP == source.SenderIP {
			source.SenderMismatch = old.SenderMismatch
			source.LastMismatchIP = old.LastMismatchIP
		}
	}
	l.sources = newMap
	for addr := range l.netFlowPipes {
		if l.enabledSourceLocked(addr) == nil {
			// An in-flight decode may still hold the old pipe.
			delete(l.netFlowPipes, addr)
		}
	}
	l.mu.Unlock()
}
