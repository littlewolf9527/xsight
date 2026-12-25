package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

type timeseriesAcquireTrace struct {
	pgx.QueryTracer
	attempts int
	cancel   context.CancelFunc
}

func (tr *timeseriesAcquireTrace) TraceAcquireStart(ctx context.Context, _ *pgxpool.Pool, _ pgxpool.TraceAcquireStartData) context.Context {
	tr.attempts++
	return ctx
}

func (tr *timeseriesAcquireTrace) TraceAcquireEnd(context.Context, *pgxpool.Pool, pgxpool.TraceAcquireEndData) {
	if tr.cancel != nil {
		tr.cancel()
	}
}

func TestTimeseriesFallbackCancellation(t *testing.T) {
	failure := errors.New("aggregate unavailable")
	for _, tc := range []struct {
		name     string
		cancel   bool
		attempts int
		wantErr  error
	}{
		{"Canceled", true, 1, context.Canceled},
		{"Active", false, 2, failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			trace := &timeseriesAcquireTrace{}
			if tc.cancel {
				trace.cancel = cancel
			}
			cfg, err := pgxpool.ParseConfig("host=192.0.2.1 sslmode=disable")
			if err != nil {
				t.Fatal(err)
			}
			// Fail before dialing. Each Pool.Query attempts one acquisition, even after cancellation.
			cfg.BeforeConnect = func(context.Context, *pgx.ConnConfig) error { return failure }
			cfg.ConnConfig.Tracer = trace
			pool, err := pgxpool.NewWithConfig(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			repo := statsRepo{pool: pool}
			_, err = repo.QueryTimeseries(ctx, store.TimeseriesFilter{
				Resolution: "5min", From: time.Now().Add(-24 * time.Hour),
			})
			if !errors.Is(err, tc.wantErr) || trace.attempts != tc.attempts {
				t.Fatalf("error=%v attempts=%d, want %v and %d", err, trace.attempts, tc.wantErr, tc.attempts)
			}
		})
	}
}
