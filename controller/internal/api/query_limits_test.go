package api

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

func TestTimeseriesRange(t *testing.T) {
	from := time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC)
	start := "from=" + from.Format(time.RFC3339)
	for _, endpoint := range []string{"timeseries", "total-timeseries"} {
		t.Run(endpoint, func(t *testing.T) {
			get := func(t *testing.T, query, wantError string) store.TimeseriesFilter {
				t.Helper()
				s := &dao14e1Store{}
				w := dao14e1Get(s, "/api/stats/"+endpoint+"?"+query)
				if wantError != "" {
					q0Equal(t, "store calls", len(s.plain)+len(s.total), 0)
					dao13bWantStatus(t, w, 400)
					q0Equal(t, "error", q0JSON(t, w.Body.Bytes())["error"], wantError)
					return store.TimeseriesFilter{}
				}
				dao13bWantStatus(t, w, 200)
				if endpoint == "total-timeseries" {
					return dao14e1TotalFilter(t, s)
				}
				q0Equal(t, "total calls", len(s.total), 0)
				q0Equal(t, "timeseries calls", len(s.plain), 1)
				return s.plain[0]
			}
			for _, tc := range []struct {
				resolution string
				span       time.Duration
				limit      string
			}{
				{"5s", 24 * time.Hour, "24h"},
				{"5min", 31 * 24 * time.Hour, "31 days"},
				{"1h", 400 * 24 * time.Hour, "400 days"},
				{"unknown", 31 * 24 * time.Hour, "31 days"},
			} {
				for _, boundary := range []struct {
					name  string
					delta time.Duration
				}{{"Below", -time.Second}, {"At", 0}, {"Above", time.Second}} {
					t.Run(tc.resolution+"/"+boundary.name, func(t *testing.T) {
						to := from.Add(tc.span + boundary.delta)
						query := start + "&to=" + to.Format(time.RFC3339) + "&resolution=" + tc.resolution
						if boundary.delta > 0 {
							get(t, query, fmt.Sprintf("queries at resolution %q are limited to %s", tc.resolution, tc.limit))
							return
						}
						f := get(t, query, "")
						q0Equal(t, "resolution", f.Resolution, tc.resolution)
						q0Equal(t, "from", f.From, from)
						q0Equal(t, "to", f.To, to)
					})
				}
			}
			t.Run("OmittedTo", func(t *testing.T) {
				get(t, start, `queries at resolution "5min" are limited to 31 days`)
			})
			t.Run("TargetFirst", func(t *testing.T) {
				get(t, start+"&to=1990-01-03T00:00:00Z&resolution=5s&dst_ip=192.0.2.4", "dst_ip queries are limited to 6h")
			})
			for _, tc := range []struct{ name, query string }{
				{"BadTimes", "from=bad&to=bad"},
				{"ZeroFrom", "from=0001-01-01T00:00:00Z"},
				{"Defaults", ""},
			} {
				t.Run(tc.name, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						f := get(t, tc.query, "")
						q0Equal(t, "from", f.From, time.Now().Add(-time.Hour))
						q0Equal(t, "to", f.To, time.Time{})
					})
				})
			}
			for _, tc := range []struct {
				name string
				to   time.Time
			}{{"Reversed", from.Add(-32 * 24 * time.Hour)}, {"Equal", from}} {
				t.Run(tc.name, func(t *testing.T) {
					f := get(t, start+"&to="+tc.to.Format(time.RFC3339), "")
					q0Equal(t, "from", f.From, from)
					q0Equal(t, "to", f.To, tc.to)
				})
			}
		})
	}
}

type queryTestStore struct {
	store.Store
	call func(context.Context, string, int) error
}

type queryTestStats struct {
	store.StatsRepo
	s *queryTestStore
}

type queryTestAttacks struct {
	store.AttackRepo
	s *queryTestStore
}

type queryTestAudit struct {
	store.AuditLogRepo
	s *queryTestStore
}

func (s *queryTestStore) Stats() store.StatsRepo       { return queryTestStats{s: s} }
func (s *queryTestStore) Attacks() store.AttackRepo    { return queryTestAttacks{s: s} }
func (s *queryTestStore) AuditLog() store.AuditLogRepo { return queryTestAudit{s: s} }

func (r queryTestStats) QueryTimeseries(ctx context.Context, _ store.TimeseriesFilter) ([]store.TimeseriesPoint, error) {
	return nil, r.s.call(ctx, "QueryTimeseries", 0)
}

func (r queryTestStats) QueryTotalTimeseries(ctx context.Context, _ store.TimeseriesFilter) ([]store.TimeseriesPoint, error) {
	return nil, r.s.call(ctx, "QueryTotalTimeseries", 0)
}

func (r queryTestAttacks) List(ctx context.Context, f store.AttackFilter) ([]store.Attack, error) {
	return nil, r.s.call(ctx, "Attacks.List", f.Offset)
}

func (r queryTestAttacks) Count(ctx context.Context, f store.AttackFilter) (int, error) {
	return 0, r.s.call(ctx, "Attacks.Count", f.Offset)
}

func (r queryTestAudit) List(ctx context.Context, f store.AuditFilter) ([]store.AuditLog, error) {
	return nil, r.s.call(ctx, "AuditLog.List", f.Offset)
}

func TestListOffset(t *testing.T) {
	for _, endpoint := range []string{"attacks", "audit-log"} {
		for _, offset := range []int{99999, 100000, 100001, -1} {
			t.Run(endpoint+"/"+strconv.Itoa(offset), func(t *testing.T) {
				var calls []string
				s := &queryTestStore{call: func(_ context.Context, method string, got int) error {
					calls = append(calls, method)
					q0Equal(t, "offset", got, offset)
					if got < 0 {
						return &pgconn.PgError{Code: "2201X"}
					}
					return nil
				}}
				path := "/api/" + endpoint + "?offset=" + strconv.Itoa(offset)
				w := dao13bRequest(dao13bRouter(s), "GET", path, "", "apikey", "", nil)
				if offset == 100001 {
					q0Equal(t, "store calls", len(calls), 0)
					dao13bWantStatus(t, w, 400)
					q0Equal(t, "error", q0JSON(t, w.Body.Bytes())["error"], "offset must not exceed 100000")
					return
				}
				want := []string{"AuditLog.List"}
				if endpoint == "attacks" {
					want = []string{"Attacks.List", "Attacks.Count"}
				}
				if offset < 0 {
					want = want[:1]
					dao13bWantStatus(t, w, 400)
					q0Equal(t, "error", q0JSON(t, w.Body.Bytes())["error"], "invalid input")
				} else {
					dao13bWantStatus(t, w, 200)
				}
				q0Equal(t, "store calls", calls, want)
			})
		}
	}
}

func TestQueryCancellation(t *testing.T) {
	for _, tc := range []struct {
		path  string
		calls []string
	}{
		{"/api/stats/timeseries", []string{"QueryTimeseries"}},
		{"/api/stats/total-timeseries", []string{"QueryTotalTimeseries"}},
		{"/api/attacks", []string{"Attacks.List"}},
		{"/api/attacks", []string{"Attacks.List", "Attacks.Count"}},
		{"/api/audit-log", []string{"AuditLog.List"}},
	} {
		target := tc.calls[len(tc.calls)-1]
		t.Run(target, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls []string
			s := &queryTestStore{call: func(got context.Context, method string, _ int) error {
				calls = append(calls, method)
				if method != target {
					return nil
				}
				if got.Err() != nil {
					t.Fatal("repository context canceled before request")
				}
				cancel()
				select {
				case <-got.Done():
					q0Equal(t, "error", got.Err(), context.Canceled)
				default:
					t.Fatal("request cancellation did not reach repository")
				}
				return fmt.Errorf("query interrupted: %w", got.Err())
			}}
			var logs bytes.Buffer
			defer log.SetOutput(log.Writer())
			log.SetOutput(&logs)
			req := httptest.NewRequestWithContext(ctx, "GET", tc.path, nil)
			req.Header.Set("X-API-Key", dao13bKey)
			dao13bRouter(s).ServeHTTP(httptest.NewRecorder(), req)
			q0Equal(t, "store calls", calls, tc.calls)
			if strings.Contains(logs.String(), "ERROR") {
				t.Error("client cancellation logged as error")
			}
		})
	}
	t.Run("ActiveRequestLogsError", func(t *testing.T) {
		var logs bytes.Buffer
		defer log.SetOutput(log.Writer())
		log.SetOutput(&logs)
		w := dao14e1Get(&dao14e1Store{fault: context.Canceled}, "/api/stats/timeseries")
		dao13bWantStatus(t, w, 500)
		if !strings.Contains(logs.String(), "ERROR api: GET /api/stats/timeseries") {
			t.Error("repository failure on an active request was not logged")
		}
	})
}
