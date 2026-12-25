package postgres

import (
	"context"
	"crypto/rand"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

// The upgrade fixture needs a database on which AutoMigrate has never run.
func newFlowSampleDatabase(t *testing.T) *PGStore {
	t.Helper()
	dsn := os.Getenv("XSIGHT_TEST_ADMIN_DSN")
	if dsn == "" {
		t.Skip("XSIGHT_TEST_ADMIN_DSN is not set")
	}
	ctx := t.Context()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	admin, err := pgx.ConnectConfig(ctx, cfg.ConnConfig.Copy())
	if err != nil {
		t.Fatal("cannot connect to test database administrator")
	}
	t.Cleanup(func() { admin.Close(context.Background()) })
	name := "xsight_flow_" + strings.ToLower(rand.Text())
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), "DROP DATABASE "+quoted+" WITH (FORCE)"); err != nil {
			t.Errorf("drop test database: %v", err)
		}
	})
	cfg.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("cannot open flow test database")
	}
	t.Cleanup(pool.Close)
	var actual string
	if err := pool.QueryRow(ctx, "SELECT current_database()").Scan(&actual); err != nil || actual != name {
		t.Fatal("could not verify isolated flow test database")
	}
	return &PGStore{pool: pool, flowLogs: &flowLogRepo{pool: pool}}
}

func flowSampleRows() []store.FlowLog {
	now := time.Now().UTC().Truncate(time.Second)
	row := store.FlowLog{
		Time: now, NodeID: "xdp", SrcIP: "192.0.2.1", DstIP: "198.51.100.1",
		SrcPort: 53, DstPort: 9000, Protocol: 17, TCPFlags: 0,
		Packets: 9000, Bytes: 576000, SampledPackets: new(int64(3)),
	}
	legacy := row
	legacy.Time, legacy.NodeID = now.Add(-48*time.Hour), "legacy"
	legacy.Packets, legacy.Bytes, legacy.SampledPackets = 5000, 320000, nil
	other := row
	other.NodeID, other.Packets, other.Bytes, other.SampledPackets = "flow", 900, 57600, new(int64(9))
	return []store.FlowLog{row, legacy, other}
}

func checkFlowSampleQueries(t *testing.T, db *PGStore, want []store.FlowLog) {
	t.Helper()
	repo := db.FlowLogs()
	for _, tc := range []struct {
		name, addr string
		query      func(context.Context, store.FlowLogFilter) ([]store.FlowLog, error)
	}{
		{"QueryByDstIP", want[0].DstIP, repo.QueryByDstIP},
		{"QueryBySrcIP", want[0].SrcIP, repo.QueryBySrcIP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.query(t.Context(), store.FlowLogFilter{DstIP: tc.addr, From: want[1].Time, To: want[0].Time})
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(want) {
				t.Fatalf("got %d rows, want %d", len(got), len(want))
			}
			for i, row := range got {
				row.Time = row.Time.UTC()
				row.SrcIP = strings.TrimSuffix(row.SrcIP, "/32")
				row.DstIP = strings.TrimSuffix(row.DstIP, "/32")
				if !reflect.DeepEqual(row, want[i]) {
					t.Errorf("row %d = %+v, want %+v", i, row, want[i])
				}
			}
		})
	}
}

func TestFlowSamplePostgresRoundTrip(t *testing.T) {
	db := newFlowSampleDatabase(t)
	if err := db.AutoMigrate(t.Context(), RetentionConfig{}); err != nil {
		t.Fatal(err)
	}
	rows := flowSampleRows()
	if err := db.FlowLogs().BulkInsert(t.Context(), []store.FlowLog{rows[2], rows[1], rows[0]}); err != nil {
		t.Fatal(err)
	}
	checkFlowSampleQueries(t, db, rows)
}

func TestFlowSampleCompressedUpgrade(t *testing.T) {
	db := newFlowSampleDatabase(t)
	f := &dao14d2Fixture{t: t, db: db, ctx: t.Context()}
	if f.count(`SELECT count(*) FROM pg_available_extensions WHERE name='timescaledb'`) == 0 {
		t.Skip("TimescaleDB is not installed")
	}
	f.exec(`CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE`)
	f.exec(`CREATE TABLE flow_logs (
		time TIMESTAMPTZ NOT NULL, node_id TEXT NOT NULL, prefix CIDR,
		src_ip INET NOT NULL, dst_ip INET NOT NULL, src_port INT, dst_port INT,
		protocol SMALLINT, tcp_flags SMALLINT, packets BIGINT, bytes BIGINT
	)`)
	f.exec(`CREATE INDEX idx_flow_logs_time ON flow_logs (time)`)
	f.exec(`CREATE INDEX idx_flow_logs_dst_ip ON flow_logs (dst_ip)`)
	f.exec(`CREATE INDEX idx_flow_logs_src_ip ON flow_logs (src_ip)`)
	f.exec(`SELECT create_hypertable('flow_logs', 'time', chunk_time_interval => INTERVAL '1 day')`)
	f.exec(`ALTER TABLE flow_logs SET (
		timescaledb.compress, timescaledb.compress_segmentby = 'dst_ip', timescaledb.compress_orderby = 'time DESC'
	)`)
	rows := flowSampleRows()
	old := rows[1]
	f.exec(`INSERT INTO flow_logs(time,node_id,src_ip,dst_ip,src_port,dst_port,protocol,tcp_flags,packets,bytes)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
		old.Time, old.NodeID, old.SrcIP, old.DstIP, old.SrcPort, old.DstPort, old.Protocol, old.TCPFlags, old.Packets, old.Bytes)
	chunk := f.text(`SELECT tableoid::regclass::text FROM flow_logs WHERE time=$1 AND node_id=$2`, old.Time, old.NodeID)
	f.exec(`SELECT compress_chunk($1::regclass)`, chunk)
	const compressed = `SELECT count(*) FROM timescaledb_information.chunks
		WHERE hypertable_schema=current_schema() AND hypertable_name='flow_logs' AND is_compressed
			AND format('%I.%I',chunk_schema,chunk_name)::regclass=$1::regclass`
	const column = `SELECT count(*) FROM information_schema.columns
		WHERE table_schema=current_schema() AND table_name='flow_logs' AND column_name='sampled_packets'`
	f.require("preexisting sampled_packets column", f.count(column) == 0)
	f.require("legacy row chunk is not compressed", f.count(compressed, chunk) == 1)
	for i := 1; i <= 2; i++ {
		if err := db.AutoMigrate(t.Context(), RetentionConfig{}); err != nil {
			t.Fatalf("migration %d: %v", i, err)
		}
		if !db.IsHypertable("flow_logs") || f.count(compressed, chunk) != 1 {
			t.Fatalf("migration %d did not preserve the compressed hypertable", i)
		}
		if f.count(column+` AND data_type='bigint' AND is_nullable='YES' AND column_default IS NULL`) != 1 ||
			f.count(`SELECT count(*) FROM flow_logs WHERE node_id=$1 AND time=$2 AND sampled_packets IS NULL`, old.NodeID, old.Time) != 1 {
			t.Fatalf("migration %d expected a nullable bigint without default and a NULL legacy sample count", i)
		}
	}
	if err := db.FlowLogs().BulkInsert(t.Context(), []store.FlowLog{rows[2], rows[0]}); err != nil {
		t.Fatal(err)
	}
	checkFlowSampleQueries(t, db, rows)
}
