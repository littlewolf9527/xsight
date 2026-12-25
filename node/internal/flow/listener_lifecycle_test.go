package flow

import (
	"bytes"
	"log"
	"net"
	"runtime"
	"testing"
)

func TestListenerStopGoroutines(t *testing.T) {
	for _, tc := range []struct {
		name, port string
		wantError  bool
	}{
		{"started", "0", false},
		{"start_failed", "65536", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := ListenerConfig{ListenAddr: net.JoinHostPort(net.IPv6loopback.String(), tc.port), ProtocolMode: "auto"}
			before := runtime.NumGoroutine()
			for i := range 20 {
				l, err := NewListener(cfg)
				if err != nil {
					t.Fatalf("create listener: %T", err)
				}
				err = l.Start()
				if err == nil {
					l.Stop()
				}
				if (err != nil) != tc.wantError {
					t.Fatalf("iteration %d start error=%T want error=%t", i, err, tc.wantError)
				}
			}
			var after int
			defer func() { t.Logf("cycles=20 goroutines before=%d after=%d", before, after) }()
			waitForFlow(t, "goroutines to return to baseline", func() bool {
				after = runtime.NumGoroutine()
				return after == before
			})
		})
	}
}

type receiverErrorSignal chan struct{}

func (logged receiverErrorSignal) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("flow-receiver:")) && bytes.Contains(p, []byte("could not identify protocol 42")) {
		select {
		case logged <- struct{}{}:
		default:
		}
	}
	return len(p), nil
}

func TestListenerLogsBeforeStop(t *testing.T) {
	local := &net.UDPAddr{IP: net.IPv6loopback}
	reservation, err := net.ListenUDP("udp6", local)
	if err != nil {
		t.Fatalf("reserve port: %T", err)
	}
	dst := reservation.LocalAddr().(*net.UDPAddr)
	if err := reservation.Close(); err != nil {
		t.Fatalf("release port: %T", err)
	}
	logged := make(receiverErrorSignal, 1)
	defer log.SetOutput(log.Writer())
	log.SetOutput(logged)
	l, err := NewListener(ListenerConfig{ListenAddr: dst.String(), ProtocolMode: "auto"})
	if err != nil {
		t.Fatalf("create listener: %T", err)
	}
	if err := l.Start(); err != nil {
		t.Fatalf("start listener: %T", err)
	}
	defer l.Stop()
	conn, err := net.DialUDP("udp6", local, dst)
	if err != nil {
		t.Fatalf("dial listener: %T", err)
	}
	defer conn.Close()
	// The receiver drops errors when its unbuffered error channel has no waiting reader.
	waitForFlow(t, "decoder error log before Stop", func() bool {
		select {
		case <-logged:
			return true
		default:
			if _, err := conn.Write([]byte{0, 0, 0, 42}); err != nil {
				t.Fatalf("send unknown protocol: %T", err)
			}
			return false
		}
	})
}
