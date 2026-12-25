// flow_main.go — Flow mode entry point (v3.0)
// Runs when config mode=flow. Completely separate from XDP/BPF path.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/littlewolf9527/xsight/node/internal/config"
	"github.com/littlewolf9527/xsight/node/internal/flow"
	"github.com/littlewolf9527/xsight/node/internal/pb"
	"github.com/littlewolf9527/xsight/node/internal/reporter"
	"github.com/littlewolf9527/xsight/node/internal/watchdog"
)

func runFlowMode(cfg *config.Config) {
	log.Printf("xsight-node starting in FLOW mode: node_id=%s", cfg.NodeID)

	// Prefix trie for matching flow IPs against watch_prefixes
	trie := flow.NewPrefixTrie()

	// Aggregator produces *pb.StatsReport every second
	aggregator := flow.NewFlowAggregator(trie)

	// Channel for aggregator → reporter
	flowReports := make(chan *pb.StatsReport, 8)

	// Listener manager — tracks running listeners, handles dynamic start/stop
	var activeListeners []*flow.Listener

	// Load snapshot for initial prefix trie + flow listeners
	var initialDeliveryVersion uint64
	snap, err := config.LoadSnapshot(cfg.NodeID)
	if err != nil {
		log.Printf("flow: snapshot load error: %v (starting empty)", err)
	} else if snap != nil {
		var cidrs []string
		for _, sp := range snap.WatchPrefixes {
			cidrs = append(cidrs, sp.Prefix)
		}
		trie.Rebuild(cidrs)
		initialDeliveryVersion = snap.DeliveryVersionApplied
		log.Printf("flow: snapshot loaded: version=%d prefixes=%d listeners=%d",
			initialDeliveryVersion, trie.Count(), len(snap.FlowListeners))

		// Restore flow listeners from snapshot (cold start without Controller)
		if len(snap.FlowListeners) > 0 {
			pbListeners := restoreFlowListeners(snap.FlowListeners)
			applyFlowListeners(pbListeners, aggregator, &activeListeners)
			log.Printf("flow: restored %d listeners from snapshot", len(activeListeners))
		}
	}

	// Reporter (flow mode — receives *pb.StatsReport directly)
	rpt := reporter.NewFlow(reporter.Config{
		ControllerAddr: cfg.Controller.Address,
		NodeID:         cfg.NodeID,
		APIKey:         cfg.Auth.NodeAPIKey,
		InterfaceName:  "flow",
		AgentVersion:   "3.0.0",
		UpstreamRate:   1,
		Mode:           "flow",
	}, flowReports, newFlowApplyConfig(cfg, trie, aggregator, &activeListeners))
	rpt.SetDeliveryVersion(initialDeliveryVersion)
	rpt.SetHeartbeat(func() *pb.StatsReport { return aggregator.Heartbeat(cfg.NodeID, "flow", 1) })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rpt.Run(ctx)

	// 1-second aggregation loop — flush aggregator → flowReports channel → reporter → gRPC
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				msg := aggregator.Flush(cfg.NodeID, "flow", 1)
				if msg != nil {
					select {
					case flowReports <- msg:
					default:
						log.Println("flow: report channel full, dropping tick")
					}
				}
			}
		}
	}()

	// Health check
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			log.Printf("flow-health: prefixes=%d grpc=%v", trie.Count(), rpt.Connected())
		}
	}()

	log.Println("xsight-node (flow mode) running, waiting for signals...")

	// Systemd watchdog
	watchdog.Ready()
	watchdogDone := make(chan struct{})
	go watchdog.RunHeartbeat(watchdogDone)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	sig := <-sigCh
	log.Printf("%s received — graceful shutdown", sig)
	watchdog.Stopping()
	close(watchdogDone)
	cancel()
}

func newFlowApplyConfig(cfg *config.Config, trie *flow.PrefixTrie, aggregator *flow.FlowAggregator, active *[]*flow.Listener) reporter.ApplyConfigFunc {
	return func(wc *pb.WatchConfig, deliveryVersion uint64) error {
		var cidrs []string
		var snapPrefixes []config.SnapshotPrefix
		for _, wp := range wc.GetPrefixes() {
			cidr := fmt.Sprintf("%s/%d", prefixBytesToIP(wp.Prefix), wp.PrefixLen)
			cidrs = append(cidrs, cidr)
			snapPrefixes = append(snapPrefixes, config.SnapshotPrefix{
				Prefix: cidr,
				Name:   wp.Name,
			})
		}
		trie.Rebuild(cidrs)
		log.Printf("flow: prefix trie rebuilt with %d prefixes", trie.Count())

		newFlowCfg := wc.GetFlowListeners()
		listenerErr := applyFlowListeners(newFlowCfg, aggregator, active)

		// Persist the requested listeners so a cold start can retry failed binds.
		snap := &config.Snapshot{
			WatchPrefixes:          snapPrefixes,
			FlowListeners:          snapshotFlowListeners(newFlowCfg),
			DeliveryVersionApplied: deliveryVersion,
		}
		if ht := wc.GetHardThresholds(); ht != nil {
			snap.HardThresholds = config.SnapshotThresholds{PPS: ht.Pps, BPS: ht.Bps}
		}
		if err := config.SaveSnapshot(cfg.NodeID, snap); err != nil {
			log.Printf("flow: snapshot save error: %v", err)
		}
		return listenerErr
	}
}

func snapshotFlowListeners(listeners []*pb.FlowListenerConfig) []config.SnapshotFlowListener {
	var saved []config.SnapshotFlowListener
	for _, lc := range listeners {
		if !lc.Enabled {
			continue
		}
		sl := config.SnapshotFlowListener{
			ListenAddress: lc.ListenAddress,
			ProtocolMode:  lc.ProtocolMode,
		}
		for _, sc := range lc.Sources {
			if !sc.Enabled {
				continue
			}
			sl.Sources = append(sl.Sources, config.SnapshotFlowSource{
				DeviceIP:     sc.DeviceIp,
				SenderIP:     sc.SenderIp,
				VerifySender: sc.VerifySender,
				SampleMode:   sc.SampleMode,
				SampleRate:   int(sc.SampleRate),
				Name:         sc.Name,
			})
		}
		saved = append(saved, sl)
	}
	return saved
}

func restoreFlowListeners(listeners []config.SnapshotFlowListener) []*pb.FlowListenerConfig {
	var pbListeners []*pb.FlowListenerConfig
	for _, sl := range listeners {
		lc := &pb.FlowListenerConfig{
			ListenAddress: sl.ListenAddress,
			ProtocolMode:  sl.ProtocolMode,
			Enabled:       true,
		}
		for _, ss := range sl.Sources {
			lc.Sources = append(lc.Sources, &pb.FlowSourceConfig{
				DeviceIp:     ss.DeviceIP,
				SenderIp:     ss.SenderIP,
				VerifySender: ss.VerifySender,
				SampleMode:   ss.SampleMode,
				SampleRate:   int32(ss.SampleRate),
				Name:         ss.Name,
				Enabled:      true,
			})
		}
		pbListeners = append(pbListeners, lc)
	}
	return pbListeners
}

func flowSources(sources []*pb.FlowSourceConfig) []flow.SourceConfig {
	var enabled []flow.SourceConfig
	for _, sc := range sources {
		if !sc.Enabled {
			continue
		}
		enabled = append(enabled, flow.SourceConfig{
			Name:         sc.Name,
			DeviceIP:     sc.DeviceIp,
			SenderIP:     sc.SenderIp,
			VerifySender: sc.VerifySender,
			SampleMode:   sc.SampleMode,
			SampleRate:   int(sc.SampleRate),
			Enabled:      sc.Enabled,
		})
	}
	return enabled
}

func applyFlowListeners(listeners []*pb.FlowListenerConfig, aggregator *flow.FlowAggregator, active *[]*flow.Listener) error {
	type listenerKey struct{ address, mode string }
	wanted := make(map[listenerKey]bool, len(listeners))
	for _, lc := range listeners {
		if lc.Enabled {
			wanted[listenerKey{lc.ListenAddress, lc.ProtocolMode}] = true
		}
	}
	kept := make(map[listenerKey]*flow.Listener, len(*active))
	for _, l := range *active {
		key := listenerKey{l.ListenAddr, l.ProtocolMode}
		if wanted[key] && kept[key] == nil {
			kept[key] = l
		} else {
			l.Stop()
		}
	}

	// The aggregator may still be reading the previous slice.
	newActive := make([]*flow.Listener, 0, len(wanted))
	var failures []error
	for _, lc := range listeners {
		if !lc.Enabled {
			continue
		}
		sources := flowSources(lc.Sources)
		key := listenerKey{lc.ListenAddress, lc.ProtocolMode}
		if l := kept[key]; l != nil {
			delete(kept, key)
			l.UpdateSources(sources)
			newActive = append(newActive, l)
			continue
		}
		l, err := flow.NewListener(flow.ListenerConfig{
			ListenAddr:   lc.ListenAddress,
			ProtocolMode: lc.ProtocolMode,
			Sources:      sources,
			Aggregator:   aggregator,
		})
		if err != nil {
			failure := fmt.Errorf("flow: failed to create listener %s: %w", lc.ListenAddress, err)
			log.Print(failure)
			failures = append(failures, failure)
			continue
		}
		if err := l.Start(); err != nil {
			failure := fmt.Errorf("flow: failed to start listener %s: %w", lc.ListenAddress, err)
			log.Print(failure)
			failures = append(failures, failure)
			continue
		}
		newActive = append(newActive, l)
		log.Printf("flow: started listener %s protocol=%s sources=%d", lc.ListenAddress, lc.ProtocolMode, len(sources))
	}
	*active = newActive
	aggregator.SetListeners(newActive)
	return errors.Join(failures...)
}
