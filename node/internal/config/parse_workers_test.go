package config

import (
	"runtime"
	"testing"
)

func TestParseWorkersBounds(t *testing.T) {
	for _, tc := range []struct{ cpus, want int }{
		{1, 1}, {2, 1}, {3, 1}, {15, 7}, {32, 16}, {33, 16}, {34, 16}, {128, 16},
	} {
		if got := defaultParseWorkers(tc.cpus); got != tc.want {
			t.Errorf("defaultParseWorkers(%d) = %d, want %d", tc.cpus, got, tc.want)
		}
	}

	cfg := Config{
		Mode: "xdp", NodeID: "test",
		Interfaces: []Interface{{Name: "test-mirror", Mode: "mirror"}},
		Controller: CtrlConfig{Address: "192.0.2.1:50051"},
		Auth:       AuthConfig{NodeAPIKey: "placeholder"},
	}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	if want := defaultParseWorkers(runtime.NumCPU()); cfg.ParseWorkers != want {
		t.Errorf("default parse_workers = %d, want %d", cfg.ParseWorkers, want)
	}
	cfg.ParseWorkers = 17
	if err := cfg.validate(); err == nil || err.Error() != "parse_workers must be 1-16, got 17" {
		t.Errorf("explicit parse_workers = 17: got %v", err)
	}
}
