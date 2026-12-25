// Package postgres implements the store.Store interface using PostgreSQL + TimescaleDB.
package postgres

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

// PGStore implements store.Store backed by PostgreSQL.
type PGStore struct {
	pool *pgxpool.Pool

	nodes      *nodeRepo
	prefixes   *prefixRepo
	templates  *templateRepo
	thresholds *thresholdRepo
	responses  *responseRepo
	attacks    *attackRepo
	actionsLog *actionsLogRepo
	users      *userRepo
	webhooks   *webhookRepo
	auditLog   *auditLogRepo
	stats      *statsRepo
	dynDetect  *dynDetectRepo

	// Response System v2 connectors
	webhookConnectors *webhookConnectorRepo
	xdropConnectors   *xdropConnectorRepo
	shellConnectors   *shellConnectorRepo
	actionExecLog     *actionExecLogRepo
	xdropTargets      *xdropTargetRepo
	preconditions     *preconditionRepo
	flowLogs          *flowLogRepo
	flowListeners     *flowListenerRepo
	flowSources       *flowSourceRepo
	bgpConnectors     *bgpConnectorRepo
	manualOverrides   *manualOverrideRepo  // v1.2 PR-2
	scheduledActions  *scheduledActionRepo // v1.2 PR-3
	xdropActiveRules  *xdropActiveRuleRepo // v1.2 PR-4
	bgpAnnouncements  *bgpAnnouncementRepo // v1.2 PR-5
	hasTimescale      bool                 // true if TimescaleDB extension is available
	hypertables       map[string]bool
}

func New(ctx context.Context, dsn string) (*PGStore, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("pgxpool: %w", err)
	}

	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("pg ping: %w", err)
	}

	s := &PGStore{pool: pool}
	s.nodes = &nodeRepo{pool: pool}
	s.prefixes = &prefixRepo{pool: pool}
	s.templates = &templateRepo{pool: pool}
	s.thresholds = &thresholdRepo{pool: pool}
	s.responses = &responseRepo{pool: pool}
	s.attacks = &attackRepo{pool: pool}
	s.actionsLog = &actionsLogRepo{pool: pool}
	s.users = &userRepo{pool: pool}
	s.webhooks = &webhookRepo{pool: pool}
	s.auditLog = &auditLogRepo{pool: pool}
	s.stats = &statsRepo{pool: pool}
	s.dynDetect = &dynDetectRepo{pool: pool}
	s.webhookConnectors = &webhookConnectorRepo{pool: pool}
	s.xdropConnectors = &xdropConnectorRepo{pool: pool}
	s.shellConnectors = &shellConnectorRepo{pool: pool}
	s.actionExecLog = &actionExecLogRepo{pool: pool}
	s.xdropTargets = &xdropTargetRepo{pool: pool}
	s.preconditions = &preconditionRepo{pool: pool}
	s.flowLogs = &flowLogRepo{pool: pool}
	s.flowListeners = &flowListenerRepo{pool: pool}
	s.flowSources = &flowSourceRepo{pool: pool}
	s.bgpConnectors = &bgpConnectorRepo{pool: pool}
	s.manualOverrides = &manualOverrideRepo{pool: pool}
	s.scheduledActions = &scheduledActionRepo{pool: pool}
	s.xdropActiveRules = &xdropActiveRuleRepo{pool: pool}
	s.bgpAnnouncements = &bgpAnnouncementRepo{pool: pool}
	return s, nil
}

func (s *PGStore) Nodes() store.NodeRepo                           { return s.nodes }
func (s *PGStore) Prefixes() store.PrefixRepo                      { return s.prefixes }
func (s *PGStore) ThresholdTemplates() store.ThresholdTemplateRepo { return s.templates }
func (s *PGStore) Thresholds() store.ThresholdRepo                 { return s.thresholds }
func (s *PGStore) Responses() store.ResponseRepo                   { return s.responses }
func (s *PGStore) Attacks() store.AttackRepo                       { return s.attacks }
func (s *PGStore) ActionsLog() store.ActionsLogRepo                { return s.actionsLog }
func (s *PGStore) Users() store.UserRepo                           { return s.users }
func (s *PGStore) Webhooks() store.WebhookRepo                     { return s.webhooks }
func (s *PGStore) AuditLog() store.AuditLogRepo                    { return s.auditLog }
func (s *PGStore) Stats() store.StatsRepo                          { return s.stats }
func (s *PGStore) DynDetect() store.DynDetectRepo                  { return s.dynDetect }

// Response System v2 connectors
func (s *PGStore) WebhookConnectors() store.WebhookConnectorRepo   { return s.webhookConnectors }
func (s *PGStore) XDropConnectors() store.XDropConnectorRepo       { return s.xdropConnectors }
func (s *PGStore) ShellConnectors() store.ShellConnectorRepo       { return s.shellConnectors }
func (s *PGStore) ActionExecLog() store.ActionExecLogRepo          { return s.actionExecLog }
func (s *PGStore) XDropTargets() store.XDropTargetRepo             { return s.xdropTargets }
func (s *PGStore) Preconditions() store.PreconditionRepo           { return s.preconditions }
func (s *PGStore) FlowLogs() store.FlowLogRepo                     { return s.flowLogs }
func (s *PGStore) FlowListeners() store.FlowListenerRepo           { return s.flowListeners }
func (s *PGStore) FlowSources() store.FlowSourceRepo               { return s.flowSources }
func (s *PGStore) BGPConnectors() store.BGPConnectorRepo           { return s.bgpConnectors }
func (s *PGStore) ManualOverrides() store.ActionManualOverrideRepo { return s.manualOverrides }  // v1.2 PR-2
func (s *PGStore) ScheduledActions() store.ScheduledActionRepo     { return s.scheduledActions } // v1.2 PR-3
func (s *PGStore) XDropActiveRules() store.XDropActiveRuleRepo     { return s.xdropActiveRules } // v1.2 PR-4
func (s *PGStore) BGPAnnouncements() store.BGPAnnouncementRepo     { return s.bgpAnnouncements } // v1.2 PR-5
func (s *PGStore) Close()                                          { s.pool.Close() }

// Pool exposes the underlying pgxpool for advanced operations (e.g. CopyFrom).
func (s *PGStore) Pool() *pgxpool.Pool { return s.pool }

// HasTimescale returns true if the TimescaleDB extension was successfully loaded.
func (s *PGStore) HasTimescale() bool { return s.hasTimescale }

// IsHypertable reports whether this table is managed by TimescaleDB.
func (s *PGStore) IsHypertable(table string) bool { return s.hypertables[table] }

// RetentionConfig holds retention and compression intervals for TimescaleDB policies.
type RetentionConfig struct {
	TSStatsDays          int // ts_stats retention (default 7)
	TSStatsCompressDays  int // ts_stats compression (default 1)
	TSStatsCaggDays      int // ts_stats_5min cagg retention (default 90)
	TSStatsChunkDays     int // ts_stats chunk size in days (0 = auto)
	FlowLogsDays         int // flow_logs retention (default 7)
	FlowLogsCompressDays int // flow_logs compression (default 1)
	FlowLogsChunkDays    int // flow_logs chunk size in days (0 = auto)
}

// AutoMigrate creates all tables if they don't exist.
func (s *PGStore) AutoMigrate(ctx context.Context, ret RetentionConfig) error {
	// Try to enable TimescaleDB (non-fatal if not installed)
	_, err := s.pool.Exec(ctx, "CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE")
	if err != nil {
		log.Printf("WARNING: TimescaleDB not available: %v (ts_stats will be a plain table)", err)
		s.hasTimescale = false
	} else {
		s.hasTimescale = true
	}

	preexisting := make(map[string]bool)
	for _, segment := range bootstrapSegments {
		var exists bool
		if err := s.pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = $1)", segment.table).Scan(&exists); err != nil {
			return fmt.Errorf("bootstrap probe %s: %w", segment.table, err)
		}
		preexisting[segment.table] = exists
	}
	var tx pgx.Tx
	var segment *bootstrapSegment
	for i, ddl := range migrations {
		for j := range bootstrapSegments {
			if ddl == bootstrapSegments[j].start {
				segment = &bootstrapSegments[j]
				if !preexisting[segment.table] {
					tx, err = s.pool.Begin(ctx)
					if err != nil {
						return fmt.Errorf("migration %d: %w", i, err)
					}
				}
			}
		}
		skip := false
		if segment != nil && preexisting[segment.table] {
			for _, gated := range segment.gated {
				if ddl == gated {
					log.Printf("migration %d: one-time bootstrap skipped (%s existed before this run)", i, segment.table)
					skip = true
				}
			}
		}
		if !skip {
			execDDL := s.pool.Exec
			if tx != nil {
				execDDL = tx.Exec
			}
			if _, err := execDDL(ctx, ddl); err != nil {
				if tx != nil {
					_ = tx.Rollback(ctx)
				}
				return fmt.Errorf("migration %d: %w\n  SQL: %s", i, err, firstLine(ddl))
			}
		}
		if segment != nil && ddl == segment.end {
			if tx != nil {
				if err := tx.Commit(ctx); err != nil {
					_ = tx.Rollback(ctx)
					return fmt.Errorf("migration %d: %w", i, err)
				}
				tx = nil
			}
			segment = nil
		}
	}

	// TimescaleDB-specific DDL (non-fatal)
	for _, ddl := range timescaleMigrations {
		if _, err := s.pool.Exec(ctx, ddl); err != nil {
			log.Printf("WARNING: timescale DDL skipped: %v", err)
		}
	}

	s.hypertables = make(map[string]bool)
	if s.hasTimescale {
		rows, probeErr := s.pool.Query(ctx, "SELECT hypertable_name FROM timescaledb_information.hypertables WHERE hypertable_schema = current_schema() AND hypertable_name IN ('ts_stats','flow_logs')")
		if probeErr == nil {
			for rows.Next() {
				var table string
				if probeErr = rows.Scan(&table); probeErr != nil {
					break
				}
				s.hypertables[table] = true
			}
			if probeErr == nil {
				probeErr = rows.Err()
			}
			rows.Close()
		}
		if probeErr != nil {
			s.hypertables = map[string]bool{"ts_stats": true, "flow_logs": true}
			log.Printf("WARNING: hypertable probe failed: %v; preserving TimescaleDB cleanup ownership", probeErr)
		}
	}
	for _, table := range []string{"ts_stats", "flow_logs"} {
		if !s.IsHypertable(table) {
			log.Printf("WARNING: %s is not a hypertable; falling back to row deletion", table)
		}
	}

	// Continuous aggregate: ensure ts_stats_5min has all protocol columns.
	// If old cagg exists but lacks protocol columns, drop and recreate.
	s.ensureCagg(ctx)

	// Apply retention + compression policies from config (update if already exists)
	if ret.TSStatsDays > 0 {
		s.applyRetentionPolicy(ctx, "ts_stats", ret.TSStatsDays)
	} else if s.IsHypertable("ts_stats") {
		s.removeRetentionPolicy(ctx, "ts_stats")
	}
	if ret.TSStatsCompressDays > 0 {
		s.applyCompressionPolicy(ctx, "ts_stats", ret.TSStatsCompressDays)
	} else if s.IsHypertable("ts_stats") {
		s.removeCompressionPolicy(ctx, "ts_stats")
	}
	if ret.FlowLogsDays > 0 {
		s.applyRetentionPolicy(ctx, "flow_logs", ret.FlowLogsDays)
	} else if s.IsHypertable("flow_logs") {
		s.removeRetentionPolicy(ctx, "flow_logs")
	}
	if ret.FlowLogsCompressDays > 0 {
		s.applyCompressionPolicy(ctx, "flow_logs", ret.FlowLogsCompressDays)
	} else if s.IsHypertable("flow_logs") {
		s.removeCompressionPolicy(ctx, "flow_logs")
	}

	// Chunk sizing. The default chunk_time_interval is 7 days, which makes short
	// retention almost useless: a chunk can only be dropped once its ENTIRE span is
	// past the retention window, so 1-day retention on 7-day chunks still keeps ~8-9
	// days of data (the closing 7-day chunk + the current one). Observed in prod:
	// ts_stats climbed back to 23 GB with retention "working". Operators can set the
	// chunk size explicitly (retention.*_chunk_days); 0 = auto (~1/7 of retention,
	// min 1 day) which keeps ~7 live chunks. resolveChunkDays clamps to <= retention
	// so a misconfig can't re-break the lifecycle. Affects NEW chunks only — existing
	// chunks keep their original span until they age out.
	if ret.TSStatsDays > 0 || ret.TSStatsChunkDays > 0 {
		s.applyChunkInterval(ctx, "ts_stats", resolveChunkDays(ret.TSStatsChunkDays, ret.TSStatsDays))
	}
	if ret.FlowLogsDays > 0 || ret.FlowLogsChunkDays > 0 {
		s.applyChunkInterval(ctx, "flow_logs", resolveChunkDays(ret.FlowLogsChunkDays, ret.FlowLogsDays))
	}
	if ret.TSStatsCaggDays > 0 {
		s.applyCaggChunkInterval(ctx, "ts_stats_5min", resolveChunkDays(0, ret.TSStatsCaggDays))
	}

	// Continuous aggregate refresh policy: keep last 12h materialized, refresh every 5min.
	// Idempotent — skip recreate if the existing policy matches, otherwise the schedule
	// clock would reset on every controller restart (next_start = now() + 5min).
	s.applyCaggRefreshPolicy(ctx, "ts_stats_5min", "12 hours", "1 minute", "5 minutes")

	// Continuous aggregate retention policy (separate from raw ts_stats retention)
	if ret.TSStatsCaggDays > 0 {
		s.applyRetentionPolicy(ctx, "ts_stats_5min", ret.TSStatsCaggDays)
	} else if s.hasTimescale {
		s.removeRetentionPolicy(ctx, "ts_stats_5min")
	}

	return nil
}

func (s *PGStore) removeRetentionPolicy(ctx context.Context, table string) {
	if _, err := s.pool.Exec(ctx, fmt.Sprintf("SELECT remove_retention_policy('%s', if_exists => TRUE)", table)); err != nil {
		log.Printf("WARNING: retention policy for %s not removed: %v (0 = keep forever NOT in effect)", table, err)
		return
	}
	log.Printf("retention policy: %s none (0 = keep forever)", table)
}

func (s *PGStore) removeCompressionPolicy(ctx context.Context, table string) {
	if _, err := s.pool.Exec(ctx, fmt.Sprintf("SELECT remove_compression_policy('%s', if_exists => TRUE)", table)); err != nil {
		log.Printf("WARNING: compression policy for %s not removed: %v (0 = no compression NOT in effect)", table, err)
		return
	}
	log.Printf("compression policy: %s none (0 = no compression)", table)
}

// applyRetentionPolicy creates or updates a TimescaleDB retention policy.
//
// Skips the remove+re-add cycle when the existing policy already matches `days`,
// because add_retention_policy with default initial_start sets
// next_start = now() + schedule_interval. Frequent controller restarts would
// keep pushing the next run forward indefinitely — observed in v1.3.x where
// ts_stats grew to 24+ GB despite a 7-day retention being configured.
//
// Equality is compared as PG intervals (not strings) so that TimescaleDB's
// normalization ("1 days" -> "1 day", "168 hours" -> "7 days") doesn't cause
// spurious recreate.
func (s *PGStore) applyRetentionPolicy(ctx context.Context, table string, days int) {
	desired := fmt.Sprintf("%d days", days)

	var matches bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM timescaledb_information.jobs
			WHERE proc_name = 'policy_retention'
			  AND hypertable_name = $1
			  AND (config->>'drop_after')::interval = $2::interval
		)`, table, desired).Scan(&matches)
	if err == nil && matches {
		log.Printf("retention policy: %s = %s (unchanged, schedule preserved)", table, desired)
		return
	}

	_, _ = s.pool.Exec(ctx, fmt.Sprintf("SELECT remove_retention_policy('%s', if_exists => TRUE)", table))
	_, err = s.pool.Exec(ctx, fmt.Sprintf("SELECT add_retention_policy('%s', INTERVAL '%s', if_not_exists => TRUE)", table, desired))
	if err != nil {
		log.Printf("WARNING: retention policy for %s: %v", table, err)
	} else {
		log.Printf("retention policy: %s = %s (created/changed)", table, desired)
	}
}

// applyCompressionPolicy creates or updates a TimescaleDB compression policy.
// Idempotent for the same reason as applyRetentionPolicy.
func (s *PGStore) applyCompressionPolicy(ctx context.Context, table string, days int) {
	desired := fmt.Sprintf("%d days", days)

	var matches bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM timescaledb_information.jobs
			WHERE proc_name = 'policy_compression'
			  AND hypertable_name = $1
			  AND (config->>'compress_after')::interval = $2::interval
		)`, table, desired).Scan(&matches)
	if err == nil && matches {
		log.Printf("compression policy: %s = %s (unchanged, schedule preserved)", table, desired)
		return
	}

	_, _ = s.pool.Exec(ctx, fmt.Sprintf("SELECT remove_compression_policy('%s', if_exists => TRUE)", table))
	_, err = s.pool.Exec(ctx, fmt.Sprintf("SELECT add_compression_policy('%s', INTERVAL '%s', if_not_exists => TRUE)", table, desired))
	if err != nil {
		log.Printf("WARNING: compression policy for %s: %v", table, err)
	} else {
		log.Printf("compression policy: %s = %s (created/changed)", table, desired)
	}
}

// chunkDaysFor returns the auto chunk_time_interval (in days) for a hypertable
// with the given retention window. Targets ~7 live chunks (interval = retention/7)
// so retention can drop data at a useful granularity, with a floor of 1 day so a
// short retention doesn't create excessively many chunks.
func chunkDaysFor(retentionDays int) int {
	d := retentionDays / 7
	if d < 1 {
		d = 1
	}
	return d
}

// resolveChunkDays picks the effective chunk size for a hypertable.
//   - configured == 0 → auto-derive from retention (chunkDaysFor).
//   - configured  > 0 → use it as-is.
//
// Either way the result is clamped to the retention window when retention is set:
// a chunk wider than retention can never be dropped on schedule (its span never
// fully ages out before new data lands), which is exactly the 7-day-chunk bug this
// path exists to prevent. Floored to 1 day.
func resolveChunkDays(configured, retentionDays int) int {
	days := configured
	if days <= 0 {
		days = chunkDaysFor(retentionDays)
	}
	if retentionDays > 0 && days > retentionDays {
		log.Printf("WARNING: chunk_days=%d exceeds retention=%d days; clamping to %d so retention stays effective", days, retentionDays, retentionDays)
		days = retentionDays
	}
	if days < 1 {
		days = 1
	}
	return days
}

// applyChunkInterval sets the chunk_time_interval for a hypertable. Unlike the
// policy helpers this has no scheduling side effect, so it's safe to call on every
// startup — set_chunk_time_interval to the same value is a no-op, and a changed
// value only affects chunks created afterwards (existing chunks keep their span).
func (s *PGStore) applyChunkInterval(ctx context.Context, table string, days int) {
	_, err := s.pool.Exec(ctx, fmt.Sprintf("SELECT set_chunk_time_interval('%s', INTERVAL '%d days')", table, days))
	if err != nil {
		log.Printf("WARNING: chunk interval for %s: %v", table, err)
	} else {
		log.Printf("chunk interval: %s = %d days (applies to new chunks)", table, days)
	}
}

// applyCaggChunkInterval sizes the materialization hypertable, whose initial chunk
// interval is ten times the source interval. Cagg retention only drops whole chunks.
// Setting the same value is a no-op; changes affect only new chunks. Failures warn
// without preventing startup, as with applyChunkInterval.
func (s *PGStore) applyCaggChunkInterval(ctx context.Context, cagg string, days int) {
	if !s.hasTimescale {
		return
	}
	var mat string
	err := s.pool.QueryRow(ctx, `SELECT format('%I.%I', materialization_hypertable_schema, materialization_hypertable_name)
		FROM timescaledb_information.continuous_aggregates
		WHERE view_schema = current_schema() AND view_name = $1`, cagg).Scan(&mat)
	if errors.Is(err, pgx.ErrNoRows) {
		log.Printf("WARNING: chunk interval for %s skipped: continuous aggregate not found", cagg)
		return
	}
	if err != nil {
		log.Printf("WARNING: chunk interval for %s: %v", cagg, err)
		return
	}
	if _, err := s.pool.Exec(ctx, "SELECT set_chunk_time_interval($1::regclass, $2::interval)", mat, fmt.Sprintf("%d days", days)); err != nil {
		log.Printf("WARNING: chunk interval for %s (%s): %v", cagg, mat, err)
		return
	}
	log.Printf("chunk interval: %s (%s) = %d days (applies to new chunks)", cagg, mat, days)
}

// applyCaggRefreshPolicy creates or updates the refresh policy for a continuous aggregate.
// Idempotent — skips recreate when start_offset / end_offset / schedule_interval all match.
// Comparison uses PG interval equality to handle TimescaleDB normalization.
func (s *PGStore) applyCaggRefreshPolicy(ctx context.Context, cagg, startOffset, endOffset, scheduleInterval string) {
	var matches bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM timescaledb_information.jobs
			WHERE proc_name = 'policy_refresh_continuous_aggregate'
			  AND hypertable_name = $1
			  AND (config->>'start_offset')::interval = $2::interval
			  AND (config->>'end_offset')::interval   = $3::interval
			  AND schedule_interval                   = $4::interval
		)`, cagg, startOffset, endOffset, scheduleInterval).Scan(&matches)
	if err == nil && matches {
		log.Printf("cagg refresh policy: %s = %s interval, %s lookback (unchanged, schedule preserved)", cagg, scheduleInterval, startOffset)
		return
	}

	_, _ = s.pool.Exec(ctx, fmt.Sprintf(`SELECT remove_continuous_aggregate_policy('%s', if_exists => TRUE)`, cagg))
	_, err = s.pool.Exec(ctx, fmt.Sprintf(`SELECT add_continuous_aggregate_policy('%s',
		start_offset => INTERVAL '%s',
		end_offset   => INTERVAL '%s',
		schedule_interval => INTERVAL '%s',
		if_not_exists => TRUE)`, cagg, startOffset, endOffset, scheduleInterval))
	if err != nil {
		log.Printf("WARNING: cagg refresh policy for %s: %v", cagg, err)
	} else {
		log.Printf("cagg refresh policy: %s = %s interval, %s lookback (created/changed)", cagg, scheduleInterval, startOffset)
	}
}

// probeCaggCOALESCE reads the original cagg SQL; tests may replace only this catalog probe.
var probeCaggCOALESCE = func(ctx context.Context, pool *pgxpool.Pool) (bool, error) {
	var hasV7 bool
	err := pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM timescaledb_information.continuous_aggregates
			WHERE view_name = 'ts_stats_5min'
			  AND view_definition LIKE '%COALESCE%'
		)`).Scan(&hasV7)
	return hasV7, err
}

// ensureCagg creates or upgrades the ts_stats_5min continuous aggregate.
// Must run outside DO $$ blocks because TimescaleDB forbids CREATE MATERIALIZED VIEW inside functions.
//
// Version history:
//
//	v1/v2: PPS only
//	v3: PPS + BPS protocol columns
//	v4: PPS + BPS + direction dimension (Phase 3)
//	v5: v4 + avg_frag_pps + avg_frag_bps (v1.3 Phase 1a — fix frag missing from aggregates)
//	v6: v5 + 18 extra decoder aggregates (v1.3.2 — tcp_ack/rst/fin, gre/esp/igmp/ip_other,
//	    bad_fragment/invalid) so chart queries beyond the raw retention window can still
//	    render new decoder lines. SUPERSEDED by v7 because v6 extracted JSONB without
//	    COALESCE, so avg() skipped NULL rows and inflated sparse decoders.
//	v7: v6 + COALESCE(NULL, 0) around every JSONB extract (v1.3.2 audit fix). Missing keys
//	    now count as 0 in the per-bucket average, matching the semantics of the fixed columns.
//	v8: v7 + avg_tcp_syn_bps
//
// Extra decoders live in ts_stats.extra_decoder_pps/bps JSONB; v7 extracts each known
// key as `avg(COALESCE((extra_decoder_pps->>'X')::int, 0))`. Rows where the JSONB is
// NULL or missing the key contribute 0, so a prefix with sporadic tcp_ack is averaged
// against the whole observation window — not just the intervals where it was present.
func (s *PGStore) ensureCagg(ctx context.Context) {
	// Probe current cagg version. v7 marker is COALESCE in the original user SQL
	// exposed by TimescaleDB. The CAGG is a regular view in pg_class (relkind='v')
	// that projects columns from a hidden _materialized_hypertable_N, so:
	//   - pg_matviews has no row (CAGG is not a matview from PG's perspective)
	//   - information_schema.views shows only the projection SELECT, not the user SQL
	// The only catalog that preserves the original CAGG SELECT is
	// timescaledb_information.continuous_aggregates.view_definition — that's where
	// the COALESCE sentinel lives.
	hasV7, probeErr := probeCaggCOALESCE(ctx, s.pool)
	if probeErr != nil {
		log.Printf("WARNING: cagg check failed: %v", probeErr)
	}
	var hasColumns bool
	err := s.pool.QueryRow(ctx, `
		SELECT NOT EXISTS (
			SELECT unnest($1::text[]) EXCEPT
			SELECT column_name::text FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = 'ts_stats_5min'
		)`, append(caggExtraColumnNames(extraDecoderNames()), "avg_tcp_syn_bps")).Scan(&hasColumns)
	if err != nil {
		log.Printf("WARNING: cagg column check failed: %v", err)
		return
	}
	// If the catalog is unreadable, only confirmed missing columns justify rebuilding.
	// If both probes fail, the column-check return above leaves the cagg unchanged.
	if hasColumns && (probeErr != nil || hasV7) {
		return // v8, or all required columns exist with an unknown COALESCE marker
	}

	// Check prior version markers for logging clarity.
	var hasSynBPS, hasExtras, hasFragBPS, hasDirection, hasBPS bool
	_ = s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = 'ts_stats_5min' AND column_name = 'avg_tcp_syn_bps'
		)`).Scan(&hasSynBPS)
	_ = s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_name = 'ts_stats_5min' AND column_name = 'avg_tcp_ack_pps'
		)`).Scan(&hasExtras)
	_ = s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_name = 'ts_stats_5min' AND column_name = 'avg_frag_bps'
		)`).Scan(&hasFragBPS)
	_ = s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_name = 'ts_stats_5min' AND column_name = 'direction'
		)`).Scan(&hasDirection)
	_ = s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM information_schema.columns
			WHERE table_name = 'ts_stats_5min' AND column_name = 'avg_tcp_bps'
		)`).Scan(&hasBPS)

	switch {
	case hasV7 && !hasSynBPS:
		log.Printf("cagg: upgrading ts_stats_5min from v7 to v8 (adding avg_tcp_syn_bps)")
	case hasExtras && !hasColumns:
		log.Printf("cagg: rebuilding ts_stats_5min (missing required aggregate columns)")
	case hasExtras:
		log.Printf("cagg: upgrading ts_stats_5min from v6 to v8 (COALESCE missing JSONB keys to 0 + avg_tcp_syn_bps)")
	case hasFragBPS:
		log.Printf("cagg: upgrading ts_stats_5min from v5 to v8 (adding extra decoder aggregates with COALESCE + avg_tcp_syn_bps)")
	case hasDirection:
		log.Printf("cagg: upgrading ts_stats_5min from v4 to v8 (adding frag + extra decoder aggregates with COALESCE + avg_tcp_syn_bps)")
	case hasBPS:
		log.Printf("cagg: upgrading ts_stats_5min from v3 to v8 (adding direction + frag + extra decoder aggregates with COALESCE + avg_tcp_syn_bps)")
	default:
		log.Printf("cagg: creating ts_stats_5min v8 (fresh)")
	}

	// Drop old cagg and recreate.
	// NOTE: this permanently loses cagg history beyond raw retention.
	// Accepted tradeoff — backfill from raw below restores last 7 days with correct math.
	_, _ = s.pool.Exec(ctx, `DROP MATERIALIZED VIEW IF EXISTS ts_stats_5min CASCADE`)

	// Create v8 cagg (v7 + SYN BPS). Every JSONB extract is wrapped in COALESCE
	// so rows without the key count as 0 instead of NULL (NULL was being skipped by
	// avg(), inflating sparse-decoder averages). See audit 2026-04-20.
	_, err = s.pool.Exec(ctx, `
		CREATE MATERIALIZED VIEW ts_stats_5min
		WITH (timescaledb.continuous) AS
		SELECT time_bucket('5 minutes', time) AS bucket,
			   node_id, prefix, direction,
			   avg(pps)::BIGINT AS avg_pps,
			   avg(bps)::BIGINT AS avg_bps,
			   avg(tcp_pps)::INT AS avg_tcp_pps,
			   avg(tcp_syn_pps)::INT AS avg_tcp_syn_pps,
			   avg(udp_pps)::INT AS avg_udp_pps,
			   avg(icmp_pps)::INT AS avg_icmp_pps,
			   avg(frag_pps)::INT AS avg_frag_pps,
			   avg(tcp_bps)::BIGINT AS avg_tcp_bps,
			   avg(udp_bps)::BIGINT AS avg_udp_bps,
			   avg(icmp_bps)::BIGINT AS avg_icmp_bps,
			   avg(frag_bps)::BIGINT AS avg_frag_bps,
			   avg(tcp_syn_bps)::BIGINT AS avg_tcp_syn_bps,
			   `+caggExtraColumns(extraDecoderNames(), "pps")+`,
			   `+caggExtraColumns(extraDecoderNames(), "bps")+`
		FROM ts_stats
		WHERE dst_ip IS NULL
		GROUP BY bucket, node_id, prefix, direction
		WITH NO DATA
	`)
	if err != nil {
		log.Printf("WARNING: cagg v8 create failed: %v", err)
		return
	}
	log.Printf("cagg: created ts_stats_5min v8 (COALESCE-corrected extras + avg_tcp_syn_bps)")

	// Synchronous backfill last 7 days (= raw retention window).
	_, err = s.pool.Exec(ctx, `CALL refresh_continuous_aggregate('ts_stats_5min', now() - INTERVAL '7 days', now() + INTERVAL '1 hour')`)
	if err != nil {
		log.Printf("cagg: backfill warning (non-fatal): %v", err)
	} else {
		log.Printf("cagg: backfilled last 7 days")
	}
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i > 0 {
		return s[:i]
	}
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

// Core table DDL — executed in order, idempotent (IF NOT EXISTS).
const createWebhookConnectors = `CREATE TABLE IF NOT EXISTS webhook_connectors (
		id          SERIAL PRIMARY KEY,
		name        TEXT NOT NULL UNIQUE,
		url         TEXT NOT NULL,
		method      TEXT DEFAULT 'POST',
		headers     JSONB DEFAULT '{}',
		timeout_ms  INT DEFAULT 5000,
		global      BOOLEAN DEFAULT false,
		enabled     BOOLEAN DEFAULT true,
		created_at  TIMESTAMPTZ DEFAULT now(),
		updated_at  TIMESTAMPTZ DEFAULT now()
	)`

const copyLegacyWebhooks = `INSERT INTO webhook_connectors (name, url, headers, global, enabled)
	 SELECT 'legacy-webhook-' || id, url, CASE WHEN jsonb_typeof(headers) = 'object' THEN headers ELSE '{}'::jsonb END, true, enabled FROM webhooks
	 WHERE NOT EXISTS (SELECT 1 FROM webhook_connectors WHERE name = 'legacy-webhook-' || webhooks.id)
	 ON CONFLICT DO NOTHING`

const createBGPAnnouncements = `CREATE TABLE IF NOT EXISTS bgp_announcements (
		id               SERIAL PRIMARY KEY,
		prefix           TEXT NOT NULL,
		route_map        TEXT NOT NULL,
		connector_id     INT NOT NULL,
		first_action_id  INT,
		status           TEXT NOT NULL DEFAULT 'announcing',
		refcount         INT NOT NULL DEFAULT 0,
		announced_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
		delay_started_at TIMESTAMPTZ,
		delay_minutes    INT NOT NULL DEFAULT 0,
		withdrawn_at     TIMESTAMPTZ,
		error_message    TEXT DEFAULT '',
		created_at       TIMESTAMPTZ DEFAULT now(),
		UNIQUE (prefix, route_map, connector_id),
		CHECK (status IN ('announcing','active','delayed','withdrawing','withdrawn','failed','orphan','dismissed','dismissed_on_upgrade'))
	)`

const bootstrapBGPAnnouncements = `INSERT INTO bgp_announcements (prefix, route_map, connector_id, status, refcount, announced_at)
	 SELECT
	     split_part(l.external_rule_id, '|', 1) AS prefix,
	     split_part(l.external_rule_id, '|', 2) AS route_map,
	     l.connector_id,
	     'active' AS status,
	     COUNT(DISTINCT l.attack_id) AS refcount,
	     MIN(l.executed_at) AS announced_at
	 FROM action_execution_log l
	 WHERE l.action_type = 'bgp'
	   AND l.trigger_phase IN ('on_detected','confirmed','type_upgrade','updated')
	   AND l.status = 'success'
	   AND l.connector_id IS NOT NULL
	   AND l.external_rule_id != ''
	   AND position('|' in l.external_rule_id) > 0
	   AND NOT EXISTS (
	     SELECT 1 FROM action_execution_log o
	     WHERE o.trigger_phase = 'manual_override' AND o.status = 'success'
	       AND o.attack_id = l.attack_id AND o.connector_id = l.connector_id
	       AND o.external_rule_id = l.external_rule_id
	   )
	   AND NOT EXISTS (
	     SELECT 1 FROM action_execution_log l2
	     WHERE l2.action_type = 'bgp'
	       AND l2.trigger_phase IN ('on_expired','expired','evicted')
	       AND l2.status = 'success'
	       AND l2.attack_id = l.attack_id
	       AND l2.external_rule_id = l.external_rule_id
	       AND l2.connector_id = l.connector_id
	   )
	 GROUP BY l.external_rule_id, l.connector_id
	 ON CONFLICT (prefix, route_map, connector_id) DO NOTHING`

const bootstrapBGPAttachments = `INSERT INTO bgp_announcement_attacks (announcement_id, attack_id, action_id, attached_at)
	 SELECT DISTINCT ON (a.id, l.attack_id)
	     a.id AS announcement_id,
	     l.attack_id,
	     l.action_id,
	     l.executed_at AS attached_at
	 FROM action_execution_log l
	 JOIN bgp_announcements a
	   ON a.connector_id = l.connector_id
	  AND a.status IN ('announcing','active','delayed')
	  AND a.prefix = split_part(l.external_rule_id, '|', 1)
	  AND a.route_map = split_part(l.external_rule_id, '|', 2)
	 WHERE l.action_type = 'bgp'
	   AND l.trigger_phase IN ('on_detected','confirmed','type_upgrade','updated')
	   AND l.status = 'success'
	   AND l.connector_id IS NOT NULL
	   AND l.external_rule_id != ''
	   AND NOT EXISTS (
	     SELECT 1 FROM action_execution_log o
	     WHERE o.trigger_phase = 'manual_override' AND o.status = 'success'
	       AND o.attack_id = l.attack_id AND o.connector_id = l.connector_id
	       AND o.external_rule_id = l.external_rule_id
	   )
	   AND NOT EXISTS (
	     SELECT 1 FROM action_execution_log l2
	     WHERE l2.action_type = 'bgp'
	       AND l2.trigger_phase IN ('on_expired','expired','evicted')
	       AND l2.status = 'success'
	       AND l2.attack_id = l.attack_id
	       AND l2.external_rule_id = l.external_rule_id
	       AND l2.connector_id = l.connector_id
	   )
	 ORDER BY a.id, l.attack_id, l.executed_at DESC
	 ON CONFLICT (announcement_id, attack_id) DO NOTHING`

type bootstrapSegment struct {
	table, start, end string
	gated             []string
}

var bootstrapSegments = []bootstrapSegment{
	{"webhook_connectors", createWebhookConnectors, copyLegacyWebhooks, []string{copyLegacyWebhooks}},
	{"bgp_announcements", createBGPAnnouncements, bootstrapBGPAttachments, []string{bootstrapBGPAnnouncements, bootstrapBGPAttachments}},
}

var migrations = []string{
	// Users
	`CREATE TABLE IF NOT EXISTS users (
		id          SERIAL PRIMARY KEY,
		username    TEXT NOT NULL UNIQUE,
		password    TEXT NOT NULL,
		role        TEXT NOT NULL DEFAULT 'viewer',
		enabled     BOOLEAN DEFAULT true,
		created_at  TIMESTAMPTZ DEFAULT now(),
		updated_at  TIMESTAMPTZ DEFAULT now()
	)`,

	// Nodes (XDP Node only, no type column — brainstorm decision)
	`CREATE TABLE IF NOT EXISTS nodes (
		id          TEXT PRIMARY KEY,
		api_key     TEXT NOT NULL,
		description TEXT DEFAULT '',
		enabled     BOOLEAN DEFAULT true,
		delivery_version_current  BIGINT DEFAULT 0,
		delivery_version_applied  BIGINT DEFAULT 0,
		config_status             TEXT DEFAULT 'pending',
		last_ack_at               TIMESTAMPTZ,
		created_at  TIMESTAMPTZ DEFAULT now(),
		updated_at  TIMESTAMPTZ DEFAULT now()
	)`,

	// Flow Collectors (MVP-2, separate table from nodes)
	`CREATE TABLE IF NOT EXISTS flow_collectors (
		id          TEXT PRIMARY KEY,
		type        TEXT NOT NULL,
		listen      TEXT NOT NULL,
		sources     TEXT[],
		sampling_override INTEGER DEFAULT 0,
		force_sampling    BOOLEAN DEFAULT false,
		enabled     BOOLEAN DEFAULT true,
		created_at  TIMESTAMPTZ DEFAULT now(),
		updated_at  TIMESTAMPTZ DEFAULT now()
	)`,

	// Responses (must be created before thresholds due to FK)
	`CREATE TABLE IF NOT EXISTS responses (
		id          SERIAL PRIMARY KEY,
		name        TEXT NOT NULL,
		description TEXT DEFAULT '',
		created_at  TIMESTAMPTZ DEFAULT now()
	)`,

	// Threshold Templates (borrowing Wanguard Threshold Template concept)
	`CREATE TABLE IF NOT EXISTS threshold_templates (
		id          SERIAL PRIMARY KEY,
		name        TEXT NOT NULL UNIQUE,
		description TEXT DEFAULT '',
		created_at  TIMESTAMPTZ DEFAULT now(),
		updated_at  TIMESTAMPTZ DEFAULT now()
	)`,

	// Watch Prefixes
	`CREATE TABLE IF NOT EXISTS watch_prefixes (
		id          SERIAL PRIMARY KEY,
		prefix      CIDR NOT NULL,
		parent_id   INTEGER REFERENCES watch_prefixes(id) ON DELETE SET NULL,
		threshold_template_id INTEGER REFERENCES threshold_templates(id) ON DELETE RESTRICT,
		name        TEXT DEFAULT '',
		ip_group    TEXT DEFAULT '',
		enabled     BOOLEAN DEFAULT true,
		created_at  TIMESTAMPTZ DEFAULT now()
	)`,

	// Thresholds — belong to either a template OR a prefix (XOR)
	`CREATE TABLE IF NOT EXISTS thresholds (
		id          SERIAL PRIMARY KEY,
		template_id INTEGER REFERENCES threshold_templates(id) ON DELETE CASCADE,
		prefix_id   INTEGER REFERENCES watch_prefixes(id) ON DELETE CASCADE,
		domain      TEXT NOT NULL,
		direction   TEXT NOT NULL DEFAULT 'receives',
		decoder     TEXT NOT NULL,
		unit        TEXT NOT NULL,
		comparison  TEXT NOT NULL DEFAULT 'over',
		value       BIGINT NOT NULL,
		inheritable BOOLEAN DEFAULT true,
		response_id INTEGER REFERENCES responses(id) ON DELETE SET NULL,
		enabled     BOOLEAN DEFAULT true,
		created_at  TIMESTAMPTZ DEFAULT now()
	)`,
	// Incremental migration: add template_id to existing thresholds table
	`DO $$ BEGIN
		ALTER TABLE thresholds ADD COLUMN template_id INTEGER REFERENCES threshold_templates(id) ON DELETE CASCADE;
	EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	// Make prefix_id nullable (was NOT NULL implicitly in original CREATE)
	`ALTER TABLE thresholds ALTER COLUMN prefix_id DROP NOT NULL`,
	// XOR constraint: template_id and prefix_id exactly one non-NULL
	`DO $$ BEGIN
		ALTER TABLE thresholds ADD CONSTRAINT thresholds_owner_xor
			CHECK ((template_id IS NOT NULL) != (prefix_id IS NOT NULL));
	EXCEPTION WHEN duplicate_object THEN NULL; END $$`,
	// Incremental: add threshold_template_id to watch_prefixes
	`DO $$ BEGIN
		ALTER TABLE watch_prefixes ADD COLUMN threshold_template_id INTEGER REFERENCES threshold_templates(id) ON DELETE RESTRICT;
	EXCEPTION WHEN duplicate_column THEN NULL; END $$`,

	// Response Actions
	`CREATE TABLE IF NOT EXISTS response_actions (
		id               SERIAL PRIMARY KEY,
		response_id      INTEGER REFERENCES responses(id) ON DELETE CASCADE,
		action_type      TEXT NOT NULL,
		execution_policy TEXT NOT NULL DEFAULT 'once_on_enter',
		priority         INTEGER DEFAULT 0,
		config           JSONB NOT NULL DEFAULT '{}',
		preconditions    JSONB,
		enabled          BOOLEAN DEFAULT true
	)`,

	// Webhooks
	`CREATE TABLE IF NOT EXISTS webhooks (
		id          SERIAL PRIMARY KEY,
		url         TEXT NOT NULL,
		events      TEXT[] NOT NULL DEFAULT '{}',
		headers     JSONB,
		enabled     BOOLEAN DEFAULT true
	)`,

	// Attacks
	`CREATE TABLE IF NOT EXISTS attacks (
		id              SERIAL PRIMARY KEY,
		dst_ip          INET NOT NULL,
		prefix_id       INTEGER REFERENCES watch_prefixes(id) ON DELETE SET NULL,
		direction       TEXT NOT NULL DEFAULT 'receives',
		decoder_family  TEXT NOT NULL,
		attack_type     TEXT DEFAULT '',
		severity        TEXT DEFAULT '',
		confidence      REAL DEFAULT 0,
		peak_pps        BIGINT DEFAULT 0,
		peak_bps        BIGINT DEFAULT 0,
		reason_codes    TEXT[] DEFAULT '{}',
		node_sources    TEXT[] DEFAULT '{}',
		response_id     INTEGER REFERENCES responses(id) ON DELETE SET NULL,
		started_at      TIMESTAMPTZ NOT NULL,
		ended_at        TIMESTAMPTZ,
		created_at      TIMESTAMPTZ DEFAULT now()
	)`,

	// Actions Log
	`CREATE TABLE IF NOT EXISTS actions_log (
		id              SERIAL PRIMARY KEY,
		attack_id       INTEGER REFERENCES attacks(id) ON DELETE CASCADE,
		action_id       INTEGER REFERENCES response_actions(id) ON DELETE SET NULL,
		execution_policy TEXT NOT NULL,
		status          TEXT NOT NULL,
		external_id     TEXT DEFAULT '',
		first_attempt_at TIMESTAMPTZ NOT NULL,
		last_attempt_at  TIMESTAMPTZ NOT NULL,
		last_result     TEXT DEFAULT '',
		retry_count     INTEGER DEFAULT 0,
		created_at      TIMESTAMPTZ DEFAULT now()
	)`,

	// Time-series stats (plain table; TimescaleDB hypertable applied separately)
	`CREATE TABLE IF NOT EXISTS ts_stats (
		time        TIMESTAMPTZ NOT NULL,
		node_id     TEXT NOT NULL,
		dst_ip      INET,
		prefix      CIDR,
		pps         BIGINT DEFAULT 0,
		bps         BIGINT DEFAULT 0,
		tcp_pps     INTEGER DEFAULT 0,
		tcp_syn_pps INTEGER DEFAULT 0,
		udp_pps     INTEGER DEFAULT 0,
		icmp_pps    INTEGER DEFAULT 0,
		frag_pps    INTEGER DEFAULT 0,
		tcp_bps     BIGINT DEFAULT 0,
		udp_bps     BIGINT DEFAULT 0,
		icmp_bps    BIGINT DEFAULT 0
	)`,

	// Per-decoder BPS columns (v2.10.x)
	`DO $$ BEGIN ALTER TABLE ts_stats ADD COLUMN tcp_bps BIGINT DEFAULT 0; EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	`DO $$ BEGIN ALTER TABLE ts_stats ADD COLUMN udp_bps BIGINT DEFAULT 0; EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	`DO $$ BEGIN ALTER TABLE ts_stats ADD COLUMN icmp_bps BIGINT DEFAULT 0; EXCEPTION WHEN duplicate_column THEN NULL; END $$`,

	// v2.11 Phase 3: direction column for bidirectional time series
	`DO $$ BEGIN ALTER TABLE ts_stats ADD COLUMN direction TEXT NOT NULL DEFAULT 'receives'; EXCEPTION WHEN duplicate_column THEN NULL; END $$`,

	// v1.3 Phase 1a: frag_bps fixed column (v2.10.x added tcp/udp/icmp bps but missed frag)
	`DO $$ BEGIN ALTER TABLE ts_stats ADD COLUMN frag_bps BIGINT DEFAULT 0; EXCEPTION WHEN duplicate_column THEN NULL; END $$`,

	// v1.3 Phase 1a: JSONB columns for decoders with index >= StandardCount (5).
	// Written by db_writer when non-zero; NULL when all extra indices are zero.
	// Key = decoder.Names[i] (e.g., "tcp_ack"), value = int for pps / int64 for bps.
	`DO $$ BEGIN ALTER TABLE ts_stats ADD COLUMN extra_decoder_pps JSONB DEFAULT NULL; EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	`DO $$ BEGIN ALTER TABLE ts_stats ADD COLUMN extra_decoder_bps JSONB DEFAULT NULL; EXCEPTION WHEN duplicate_column THEN NULL; END $$`,

	// SYN BPS fixed column, matching the frag_bps migration.
	`DO $$ BEGIN ALTER TABLE ts_stats ADD COLUMN tcp_syn_bps BIGINT DEFAULT 0; EXCEPTION WHEN duplicate_column THEN NULL; END $$`,

	// v1.3 Phase 1c.2/1c.3 REVERTED (2026-04-20): SYN cookie scope removed after
	// architectural reassessment — xSight's scrub-and-return (ingress-only) xdrop
	// topology cannot support stateless SYN cookie without synproxy-style state
	// that contradicts pure-XDP. Customer kernel-level SYN cookies + xdrop pps
	// rate_limit provide the correct layered defense instead.
	// These DROP statements clean up objects left by the earlier (reverted) migration.
	`DROP TABLE IF EXISTS xdrop_syn_cookie_secrets`,
	`DO $$ BEGIN ALTER TABLE xdrop_connectors DROP COLUMN nat_declared; EXCEPTION WHEN undefined_column OR undefined_table THEN NULL; END $$`,

	// Config audit log
	`CREATE TABLE IF NOT EXISTS config_audit_log (
		id              SERIAL PRIMARY KEY,
		user_id         INTEGER REFERENCES users(id) ON DELETE SET NULL,
		entity_type     TEXT NOT NULL,
		entity_id       TEXT NOT NULL,
		action          TEXT NOT NULL,
		diff            JSONB,
		delivery_version BIGINT,
		created_at      TIMESTAMPTZ DEFAULT now()
	)`,

	// Dynamic detection config (singleton row)
	`CREATE TABLE IF NOT EXISTS dynamic_detection_config (
		id                INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
		enabled           BOOLEAN DEFAULT false,
		deviation_min     INT DEFAULT 100,
		deviation_max     INT DEFAULT 200,
		stable_weeks      INT DEFAULT 4,
		min_pps           BIGINT DEFAULT 100000,
		min_bps           BIGINT DEFAULT 1000000000,
		ewma_alpha        REAL DEFAULT 0.3,
		updated_at        TIMESTAMPTZ DEFAULT now()
	)`,
	`INSERT INTO dynamic_detection_config (id) VALUES (1) ON CONFLICT DO NOTHING`,

	// Prefix traffic profiles (per node, prefix, time slot)
	`CREATE TABLE IF NOT EXISTS prefix_profiles (
		node_id          TEXT NOT NULL,
		prefix           CIDR NOT NULL,
		slot_index       INT NOT NULL,
		expected_pps     BIGINT DEFAULT 0,
		expected_bps     BIGINT DEFAULT 0,
		sample_weeks     INT DEFAULT 0,
		last_sample_yw   INT DEFAULT 0,
		updated_at       TIMESTAMPTZ DEFAULT now(),
		PRIMARY KEY (node_id, prefix, slot_index)
	)`,

	// Responses: add enabled column
	`DO $$ BEGIN
		ALTER TABLE responses ADD COLUMN enabled BOOLEAN DEFAULT true;
	EXCEPTION WHEN duplicate_column THEN NULL; END $$`,

	// ──────────────── Response System v2 (connector tables) ────────────────

	// Webhook Connectors (replaces old webhooks table for response-bound usage)
	createWebhookConnectors,

	// xDrop Connectors
	`CREATE TABLE IF NOT EXISTS xdrop_connectors (
		id          SERIAL PRIMARY KEY,
		name        TEXT NOT NULL UNIQUE,
		api_url     TEXT NOT NULL,
		api_key     TEXT NOT NULL,
		timeout_ms  INT DEFAULT 5000,
		enabled     BOOLEAN DEFAULT true,
		created_at  TIMESTAMPTZ DEFAULT now(),
		updated_at  TIMESTAMPTZ DEFAULT now()
	)`,

	// Shell Connectors
	`CREATE TABLE IF NOT EXISTS shell_connectors (
		id              SERIAL PRIMARY KEY,
		name            TEXT NOT NULL UNIQUE,
		command         TEXT NOT NULL,
		default_args    TEXT DEFAULT '',
		timeout_ms      INT DEFAULT 30000,
		pass_stdin      BOOLEAN DEFAULT true,
		enabled         BOOLEAN DEFAULT true,
		created_at      TIMESTAMPTZ DEFAULT now(),
		updated_at      TIMESTAMPTZ DEFAULT now()
	)`,

	// Response Actions v2: typed connector FKs + trigger_phase + run_mode
	`DO $$ BEGIN
		ALTER TABLE response_actions ADD COLUMN trigger_phase TEXT NOT NULL DEFAULT 'on_detected';
	EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	`DO $$ BEGIN
		ALTER TABLE response_actions ADD COLUMN run_mode TEXT NOT NULL DEFAULT 'once';
	EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	`DO $$ BEGIN
		ALTER TABLE response_actions ADD COLUMN period_seconds INT DEFAULT 0;
	EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	`DO $$ BEGIN
		ALTER TABLE response_actions ADD COLUMN execution TEXT DEFAULT 'automatic';
	EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	`DO $$ BEGIN
		ALTER TABLE response_actions ADD COLUMN webhook_connector_id INT REFERENCES webhook_connectors(id);
	EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	`DO $$ BEGIN
		ALTER TABLE response_actions ADD COLUMN shell_connector_id INT REFERENCES shell_connectors(id);
	EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	`DO $$ BEGIN
		ALTER TABLE response_actions ADD COLUMN xdrop_action TEXT DEFAULT '';
	EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	`DO $$ BEGIN
		ALTER TABLE response_actions ADD COLUMN xdrop_custom_payload JSONB;
	EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	`DO $$ BEGIN
		ALTER TABLE response_actions ADD COLUMN shell_extra_args TEXT DEFAULT '';
	EXCEPTION WHEN duplicate_column THEN NULL; END $$`,

	// Action Preconditions (structured, replaces old JSONB preconditions)
	`CREATE TABLE IF NOT EXISTS action_preconditions (
		id              SERIAL PRIMARY KEY,
		action_id       INT NOT NULL REFERENCES response_actions(id) ON DELETE CASCADE,
		attribute       TEXT NOT NULL,
		operator        TEXT NOT NULL,
		value           TEXT NOT NULL,
		created_at      TIMESTAMPTZ DEFAULT now()
	)`,

	// Connector integrity: for NEW v2 actions with connector FKs set.
	// Legacy rows (both FKs NULL, using old config JSONB) are allowed.
	`DO $$ BEGIN
		ALTER TABLE response_actions ADD CONSTRAINT connector_integrity CHECK (
			CASE action_type
				WHEN 'xdrop' THEN webhook_connector_id IS NULL AND shell_connector_id IS NULL
				ELSE num_nonnulls(webhook_connector_id, shell_connector_id) <= 1
			END
		);
	EXCEPTION WHEN duplicate_object THEN NULL; END $$`,

	// Unblock delay (v2.10.1): extra delay before executing unblock action
	`DO $$ BEGIN
		ALTER TABLE response_actions ADD COLUMN unblock_delay_minutes INT DEFAULT 0;
	EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	`DO $$ BEGIN
		ALTER TABLE response_actions ADD CONSTRAINT unblock_delay_range CHECK (unblock_delay_minutes >= 0 AND unblock_delay_minutes <= 1440);
	EXCEPTION WHEN duplicate_object THEN NULL; END $$`,

	// xDrop Action targets (many-to-many join table)
	`CREATE TABLE IF NOT EXISTS response_action_xdrop_targets (
		action_id       INT NOT NULL REFERENCES response_actions(id) ON DELETE CASCADE,
		connector_id    INT NOT NULL REFERENCES xdrop_connectors(id) ON DELETE CASCADE,
		PRIMARY KEY (action_id, connector_id)
	)`,

	// Action Execution Log v2 (replaces actions_log)
	`CREATE TABLE IF NOT EXISTS action_execution_log (
		id              SERIAL PRIMARY KEY,
		attack_id       INT NOT NULL,
		action_id       INT NOT NULL,
		response_name   TEXT,
		action_type     TEXT,
		connector_name  TEXT,
		trigger_phase   TEXT,
		status          TEXT NOT NULL,
		status_code     INT,
		error_message   TEXT,
		request_body    TEXT,
		response_body   TEXT,
		external_rule_id TEXT,
		duration_ms     INT,
		executed_at     TIMESTAMPTZ DEFAULT now()
	)`,

	// Connector ID on action_execution_log (v2.10.x): bind xDrop rules to specific connector
	`DO $$ BEGIN
		ALTER TABLE action_execution_log ADD COLUMN connector_id INT;
	EXCEPTION WHEN duplicate_column THEN NULL; END $$`,

	// Thresholds: add per-rule response binding
	`DO $$ BEGIN
		ALTER TABLE thresholds ADD COLUMN response_id INTEGER REFERENCES responses(id) ON DELETE SET NULL;
	EXCEPTION WHEN duplicate_column THEN NULL; END $$`,

	// Attacks: track which threshold rule triggered the attack
	`DO $$ BEGIN
		ALTER TABLE attacks ADD COLUMN threshold_rule_id INTEGER REFERENCES thresholds(id) ON DELETE SET NULL;
	EXCEPTION WHEN duplicate_column THEN NULL; END $$`,

	// Threshold templates: add default response binding
	`DO $$ BEGIN
		ALTER TABLE threshold_templates ADD COLUMN response_id INTEGER REFERENCES responses(id) ON DELETE SET NULL;
	EXCEPTION WHEN duplicate_column THEN NULL; END $$`,

	// Migrate old global webhooks to webhook_connectors
	copyLegacyWebhooks,

	// Flow logs (top-N flow samples per tick, high volume)
	`CREATE TABLE IF NOT EXISTS flow_logs (
		time        TIMESTAMPTZ NOT NULL,
		node_id     TEXT NOT NULL,
		prefix      CIDR,
		src_ip      INET NOT NULL,
		dst_ip      INET NOT NULL,
		src_port    INT,
		dst_port    INT,
		protocol    SMALLINT,
		tcp_flags   SMALLINT,
		packets     BIGINT,
		bytes       BIGINT
	)`,
	`ALTER TABLE flow_logs ADD COLUMN IF NOT EXISTS sampled_packets BIGINT`,
	`CREATE INDEX IF NOT EXISTS idx_flow_logs_time ON flow_logs (time)`,
	`CREATE INDEX IF NOT EXISTS idx_flow_logs_dst_ip ON flow_logs (dst_ip)`,
	`CREATE INDEX IF NOT EXISTS idx_flow_logs_src_ip ON flow_logs (src_ip)`,

	// Indexes
	`CREATE INDEX IF NOT EXISTS idx_attacks_active ON attacks (started_at) WHERE ended_at IS NULL`,
	`CREATE INDEX IF NOT EXISTS idx_attacks_dst_ip ON attacks (dst_ip)`,
	`CREATE INDEX IF NOT EXISTS idx_ts_stats_time ON ts_stats (time)`,
	`CREATE INDEX IF NOT EXISTS idx_ts_stats_prefix_gist ON ts_stats USING gist (prefix inet_ops)`,
	`CREATE INDEX IF NOT EXISTS idx_ts_stats_time_prefix_only ON ts_stats (time) WHERE dst_ip IS NULL`,
	`CREATE INDEX IF NOT EXISTS idx_thresholds_prefix ON thresholds (prefix_id)`,
	`CREATE INDEX IF NOT EXISTS idx_thresholds_template ON thresholds (template_id) WHERE template_id IS NOT NULL`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_thresholds_template_key ON thresholds (template_id, decoder, unit, direction, domain) WHERE template_id IS NOT NULL`,
	`CREATE UNIQUE INDEX IF NOT EXISTS idx_thresholds_prefix_key ON thresholds (prefix_id, decoder, unit, direction, domain) WHERE prefix_id IS NOT NULL`,
	`CREATE INDEX IF NOT EXISTS idx_prefixes_template ON watch_prefixes (threshold_template_id) WHERE threshold_template_id IS NOT NULL`,
	`CREATE INDEX IF NOT EXISTS idx_config_audit_log_entity ON config_audit_log (entity_type, entity_id)`,
	`CREATE INDEX IF NOT EXISTS idx_config_audit_log_time ON config_audit_log (created_at)`,

	// v3.0: Flow listeners + sources (two-layer model)
	`CREATE TABLE IF NOT EXISTS flow_listeners (
		id              SERIAL PRIMARY KEY,
		node_id         TEXT NOT NULL,
		listen_address  TEXT NOT NULL,
		protocol_mode   TEXT NOT NULL DEFAULT 'auto',
		enabled         BOOLEAN DEFAULT true,
		description     TEXT DEFAULT '',
		created_at      TIMESTAMPTZ DEFAULT now(),
		UNIQUE(node_id, listen_address)
	)`,
	`CREATE TABLE IF NOT EXISTS flow_sources (
		id              SERIAL PRIMARY KEY,
		listener_id     INT NOT NULL REFERENCES flow_listeners(id) ON DELETE CASCADE,
		name            TEXT NOT NULL,
		device_ip       INET NOT NULL,
		sample_mode     TEXT NOT NULL DEFAULT 'auto',
		sample_rate     INT DEFAULT 0,
		description     TEXT DEFAULT '',
		enabled         BOOLEAN DEFAULT true,
		created_at      TIMESTAMPTZ DEFAULT now(),
		UNIQUE(listener_id, device_ip)
	)`,
	`ALTER TABLE flow_sources ADD COLUMN IF NOT EXISTS sender_ip INET NULL`,
	`ALTER TABLE flow_sources ADD COLUMN IF NOT EXISTS verify_sender BOOLEAN NOT NULL DEFAULT false`,
	// v3.0: add mode column to nodes (xdp default, backward compatible)
	`ALTER TABLE nodes ADD COLUMN IF NOT EXISTS mode TEXT NOT NULL DEFAULT 'xdp'`,
	`DO $$ BEGIN
		ALTER TABLE nodes ADD CONSTRAINT chk_node_mode CHECK (mode IN ('xdp','flow'));
	EXCEPTION WHEN duplicate_object THEN NULL;
	END $$`,

	`CREATE INDEX IF NOT EXISTS idx_flow_listeners_node ON flow_listeners (node_id)`,
	`CREATE INDEX IF NOT EXISTS idx_flow_sources_listener ON flow_sources (listener_id)`,

	// v3.1: BGP Connectors
	`CREATE TABLE IF NOT EXISTS bgp_connectors (
		id              SERIAL PRIMARY KEY,
		name            TEXT NOT NULL UNIQUE,
		vtysh_path      TEXT NOT NULL DEFAULT '/usr/bin/vtysh',
		bgp_asn         INT NOT NULL,
		address_family  TEXT NOT NULL DEFAULT 'auto',
		enabled         BOOLEAN DEFAULT true,
		description     TEXT DEFAULT '',
		created_at      TIMESTAMPTZ DEFAULT now(),
		updated_at      TIMESTAMPTZ DEFAULT now()
	)`,
	// BGP action fields on response_actions
	`DO $$ BEGIN ALTER TABLE response_actions ADD COLUMN bgp_connector_id INT REFERENCES bgp_connectors(id) ON DELETE SET NULL; EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	`DO $$ BEGIN ALTER TABLE response_actions ADD COLUMN bgp_route_map TEXT NOT NULL DEFAULT ''; EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	// Update connector_integrity constraint to include bgp
	`ALTER TABLE response_actions DROP CONSTRAINT IF EXISTS connector_integrity`,
	`DO $$ BEGIN
		ALTER TABLE response_actions ADD CONSTRAINT connector_integrity CHECK (
			CASE action_type
				WHEN 'xdrop' THEN webhook_connector_id IS NULL AND shell_connector_id IS NULL AND bgp_connector_id IS NULL
				WHEN 'bgp' THEN webhook_connector_id IS NULL AND shell_connector_id IS NULL
				ELSE num_nonnulls(webhook_connector_id, shell_connector_id, bgp_connector_id) <= 1
			END
		);
	EXCEPTION WHEN duplicate_object THEN NULL; END $$`,

	// Attacks: snapshot template_name and rule_summary at detection time
	`DO $$ BEGIN ALTER TABLE attacks ADD COLUMN template_name TEXT; EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	`DO $$ BEGIN ALTER TABLE attacks ADD COLUMN rule_summary TEXT; EXCEPTION WHEN duplicate_column THEN NULL; END $$`,

	// v1.1: Auto-paired actions — single-direction parent→child link
	`DO $$ BEGIN ALTER TABLE response_actions ADD COLUMN paired_with INT REFERENCES response_actions(id) ON DELETE SET NULL; EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	`DO $$ BEGIN ALTER TABLE response_actions ADD COLUMN auto_generated BOOLEAN NOT NULL DEFAULT false; EXCEPTION WHEN duplicate_column THEN NULL; END $$`,

	// v1.1: BGP withdraw delay (same semantics as xDrop unblock_delay_minutes)
	`DO $$ BEGIN ALTER TABLE response_actions ADD COLUMN bgp_withdraw_delay_minutes INT NOT NULL DEFAULT 0; EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	`DO $$ BEGIN
		ALTER TABLE response_actions ADD CONSTRAINT bgp_withdraw_delay_range CHECK (bgp_withdraw_delay_minutes >= 0 AND bgp_withdraw_delay_minutes <= 1440);
	EXCEPTION WHEN duplicate_object THEN NULL; END $$`,

	// v1.1: Delayed action scheduling timestamp for UI countdown + startup recovery
	`DO $$ BEGIN ALTER TABLE action_execution_log ADD COLUMN scheduled_for TIMESTAMPTZ; EXCEPTION WHEN duplicate_column THEN NULL; END $$`,

	// v1.2 PR-1: structured audit fields on action_execution_log
	// detail: human-readable annotation for success rows (e.g. BGP attach semantics)
	// skip_reason: precondition_not_matched / first_match_suppressed / mode_observe / manual_override / already_executed / decoder_not_xdrop_compatible / xdrop_anomaly_requires_drop (historical) / global_no_target / deprecated_xdrop_api / unknown_action_type / no_connector / connector_disabled / unknown_trigger_phase / stale_generation / incomplete_config / connector_lookup_failed / no_rules_to_unblock
	`DO $$ BEGIN ALTER TABLE action_execution_log ADD COLUMN detail TEXT DEFAULT ''; EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	`DO $$ BEGIN ALTER TABLE action_execution_log ADD COLUMN skip_reason TEXT DEFAULT ''; EXCEPTION WHEN duplicate_column THEN NULL; END $$`,
	`CREATE INDEX IF NOT EXISTS idx_action_exec_log_attack ON action_execution_log (attack_id, action_id, trigger_phase)`,

	// v1.2 PR-2: action_manual_overrides — O(1) lookup replacing log linear scan.
	// Business key (attack_id, action_id, connector_id, external_rule_id) matches
	// the HasManualOverride check in bgp.go/xdrop.go/engine.go. connector_id is
	// NOT NULL — PostgreSQL UNIQUE treats NULLs as distinct, which would break
	// the O(1) semantics and allow duplicate override rows for the same artifact.
	`CREATE TABLE IF NOT EXISTS action_manual_overrides (
		id                SERIAL PRIMARY KEY,
		attack_id         INT NOT NULL,
		action_id         INT NOT NULL,
		connector_id      INT NOT NULL,
		external_rule_id  TEXT NOT NULL,
		created_at        TIMESTAMPTZ DEFAULT now(),
		created_by        TEXT DEFAULT '',
		UNIQUE (attack_id, action_id, connector_id, external_rule_id)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_manual_overrides_attack ON action_manual_overrides(attack_id)`,

	// v1.2 PR-2 bootstrap: backfill from historical action_execution_log rows.
	// Selects successful manual_override rows with nonempty external_rule_id; ON CONFLICT DO NOTHING preserves existing conflicting rows.
	// Skips rows with NULL connector_id (they predate v2.10's connector_id column
	// and cannot have a valid business key; the original log row is still
	// retained for audit purposes).
	// Intentionally repeated on every startup: state-write failure fallback (dao4 4-5).
	`INSERT INTO action_manual_overrides (attack_id, action_id, connector_id, external_rule_id, created_at)
	 SELECT attack_id, action_id, connector_id, external_rule_id, executed_at
	 FROM action_execution_log
	 WHERE trigger_phase = 'manual_override'
	   AND status = 'success'
	   AND connector_id IS NOT NULL
	   AND external_rule_id != ''
	 ON CONFLICT DO NOTHING`,

	// v1.2 PR-3: scheduled_actions — persist pendingDelay across controller restarts.
	// Solves the most dangerous v1.1 bug: delayed withdraw/unblock tasks were
	// stored only in an in-memory map and silently lost on restart.
	//
	// PR-3 uses per-artifact four-tuple identity for BOTH xdrop_unblock and
	// bgp_withdraw. PR-5 (BGP Announcement Manager) will later migrate bgp path
	// to per-announcement identity and populate announcement_id. For now
	// announcement_id is nullable and unused.
	//
	// connector_id is NOT NULL for per-artifact rows — PostgreSQL UNIQUE treats
	// NULL as distinct, which would break idempotency semantics (same pattern
	// as action_manual_overrides).
	`CREATE TABLE IF NOT EXISTS scheduled_actions (
		id                SERIAL PRIMARY KEY,
		action_type       TEXT NOT NULL,
		attack_id         INT NOT NULL,
		action_id         INT NOT NULL,
		connector_id      INT NOT NULL,
		external_rule_id  TEXT NOT NULL,
		announcement_id   INT,
		scheduled_for     TIMESTAMPTZ NOT NULL,
		status            TEXT NOT NULL DEFAULT 'pending',
		cancel_reason     TEXT DEFAULT '',
		error_message     TEXT DEFAULT '',
		created_at        TIMESTAMPTZ DEFAULT now(),
		completed_at      TIMESTAMPTZ,
		CHECK (action_type IN ('xdrop_unblock','bgp_withdraw')),
		CHECK (status IN ('pending','executing','completed','cancelled','failed'))
	)`,
	// Only one pending schedule per artifact (xDrop path: announcement_id IS NULL).
	// Narrowed from the original all-rows predicate so BGP announcement-scoped
	// schedules (announcement_id IS NOT NULL) are excluded — they have their own
	// index below. See fix-plan-xdrop-port-bgp-schedule-2026-05-02.md Bug 2.
	//
	// The DO block is conditional: it only drops the old index when its predicate
	// does not yet include the "announcement_id IS NULL" narrowing. This avoids
	// an unconditional DROP + CREATE on every controller restart.
	`DO $$ BEGIN
	   IF EXISTS (
	     SELECT 1
	     FROM pg_class c
	     JOIN pg_index i ON i.indexrelid = c.oid
	     JOIN pg_namespace n ON n.oid = c.relnamespace
	     WHERE c.relname = 'uq_scheduled_artifact_pending'
	       AND n.nspname = current_schema()
	       AND pg_get_expr(i.indpred, i.indrelid) NOT LIKE '%announcement_id IS NULL%'
	   ) THEN
	     DROP INDEX uq_scheduled_artifact_pending;
	   END IF;
	 END $$`,
	`CREATE UNIQUE INDEX IF NOT EXISTS uq_scheduled_artifact_pending
	 ON scheduled_actions (action_type, attack_id, action_id, connector_id, external_rule_id)
	 WHERE status = 'pending' AND announcement_id IS NULL`,
	// Only one pending schedule per BGP announcement. announcement_id is the
	// identity for BGP delayed-withdraw; the old artifact four-tuple is all
	// zeros for BGP rows, which caused collisions (Bug 2).
	`CREATE UNIQUE INDEX IF NOT EXISTS uq_scheduled_announcement_pending
	 ON scheduled_actions (action_type, announcement_id)
	 WHERE status = 'pending' AND announcement_id IS NOT NULL`,
	// Recovery scans pending rows ordered by scheduled_for.
	`CREATE INDEX IF NOT EXISTS idx_scheduled_pending_for
	 ON scheduled_actions (scheduled_for) WHERE status = 'pending'`,

	// v1.2 PR-4: xdrop_active_rules — authoritative state for xDrop rules.
	// Replaces Mitigations UI's log-scanning state derivation with a direct
	// query of this table. Status transitions:
	//   active      — rule created successfully, currently in effect
	//   delayed     — on_expired paired with unblock_delay_minutes, waiting for timer
	//   withdrawing — intermediate state: DELETE in flight (crash recovery landmark)
	//   withdrawn   — unblock completed; row kept for audit, filtered from Mitigations
	//   failed      — create or unblock failed; surfaced in Mitigations for operator
	//
	// `withdrawing` rows are reconciled on startup — retry xDrop DELETE (404
	// handled as idempotent success) to collapse any crash-induced drift
	// between external state (rule already deleted) and DB state.
	`CREATE TABLE IF NOT EXISTS xdrop_active_rules (
		id                SERIAL PRIMARY KEY,
		attack_id         INT NOT NULL,
		action_id         INT NOT NULL,
		connector_id      INT NOT NULL,
		external_rule_id  TEXT NOT NULL,
		status            TEXT NOT NULL DEFAULT 'active',
		delay_started_at  TIMESTAMPTZ,
		delay_minutes     INT NOT NULL DEFAULT 0,
		error_message     TEXT DEFAULT '',
		created_at        TIMESTAMPTZ DEFAULT now(),
		withdrawn_at      TIMESTAMPTZ,
		UNIQUE (attack_id, action_id, connector_id, external_rule_id),
		CHECK (status IN ('active','delayed','withdrawing','withdrawn','failed'))
	)`,
	`CREATE INDEX IF NOT EXISTS idx_xdrop_active_status ON xdrop_active_rules(status)`,
	`CREATE INDEX IF NOT EXISTS idx_xdrop_active_attack ON xdrop_active_rules(attack_id)`,

	// v1.2 PR-5: BGP Announcement Manager — refcount-based route lifecycle.
	// Replaces per-attack BGP withdraw with per-announcement refcount so that
	// the same prefix shared by multiple attacks gets one vtysh announce/
	// withdraw cycle (Wanguard-style). Eliminates the withdraw race fixed
	// with idempotency in v1.1.3 by removing it at the architectural level.
	//
	// Status lifecycle:
	//   announcing             — vtysh announce in flight (crash landmark)
	//   active                 — announce succeeded, refcount > 0
	//   delayed                — refcount=0 + delay_minutes > 0, countdown running
	//   withdrawing            — vtysh withdraw in flight (crash landmark)
	//   withdrawn              — withdraw completed, row kept for audit
	//   failed                 — announce or withdraw failed; operator-visible
	//   orphan                 — bootstrap found FRR route with no active attack
	//   dismissed              — operator dismissed an orphan (no action taken)
	//   dismissed_on_upgrade   — first upgrade bootstrap found pre-existing FRR routes;
	//                            hidden from Mitigations to avoid startle
	createBGPAnnouncements,
	`CREATE INDEX IF NOT EXISTS idx_bgp_announcements_status ON bgp_announcements(status)`,

	// Join table: which attacks are attached to which announcement.
	// delay_minutes snapshots the originating action's bgp_withdraw_delay
	// for each attack, so the announcement's effective delay can be
	// recomputed as MAX(delay_minutes WHERE detached_at IS NULL).
	`CREATE TABLE IF NOT EXISTS bgp_announcement_attacks (
		announcement_id INT NOT NULL REFERENCES bgp_announcements(id) ON DELETE CASCADE,
		attack_id       INT NOT NULL,
		action_id       INT,
		response_name   TEXT DEFAULT '',
		delay_minutes   INT NOT NULL DEFAULT 0,
		attached_at     TIMESTAMPTZ DEFAULT now(),
		detached_at     TIMESTAMPTZ,
		PRIMARY KEY (announcement_id, attack_id)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_bgp_announcement_attacks_attack ON bgp_announcement_attacks(attack_id) WHERE detached_at IS NULL`,

	// Timeline events per announcement — append-only audit for Mitigations
	// Detail Drawer (announce / attach / detach / delay_started / delay_cancelled
	// / withdrawn / withdraw_failed / orphan_detected).
	`CREATE TABLE IF NOT EXISTS bgp_announcement_events (
		id              SERIAL PRIMARY KEY,
		announcement_id INT NOT NULL REFERENCES bgp_announcements(id) ON DELETE CASCADE,
		event_type      TEXT NOT NULL,
		attack_id       INT,
		detail          TEXT DEFAULT '',
		created_at      TIMESTAMPTZ DEFAULT now()
	)`,
	`CREATE INDEX IF NOT EXISTS idx_bgp_announcement_events_aid ON bgp_announcement_events(announcement_id)`,

	// Bootstrap runs only when bgp_announcements is first created, in the same transaction.
	// Existing databases never derive BGP state from logs again (P1-10).
	// v1.2 PR-5 bootstrap: backfill bgp_announcements from historical BGP
	// on_detected / confirmed / type_upgrade / updated success rows in action_execution_log. For each distinct
	// (prefix, route_map, connector_id) currently still "active" (has
	// no matching on_expired / expired / evicted success), create one
	// announcement row with refcount equal to the number of still-active
	// attacks sharing it.
	//
	// Successful manual_override matches on attack_id / connector_id / external_rule_id, without action_id, are excluded.
	// ON CONFLICT DO NOTHING preserves existing conflicting rows. Skips
	// rows without connector_id (predate v2.10 schema) because they can't
	// produce a valid business key.
	//
	// After upgrade, the first vtysh withdraw for any legacy attack will
	// flow through Detach + performBGPWithdraw, which handles the "Can't
	// find" idempotent case if FRR state doesn't match.
	bootstrapBGPAnnouncements,

	// Backfill bgp_announcement_attacks join table — one row per (attack, announcement).
	bootstrapBGPAttachments,

	// Intentionally repeated on every startup: state-write failure fallback (dao4 4-5).
	// v1.2 PR-4 bootstrap: backfill from historical action_execution_log rows.
	// Select xdrop on_detected / confirmed / type_upgrade / updated success rows
	// without matching on_expired / expired / evicted success rows in the log.
	// Exclude successful manual_override matches on attack_id / action_id / connector_id / external_rule_id.
	// ON CONFLICT DO NOTHING preserves existing conflicting rows in xdrop_active_rules.
	//
	// v1.2.2: the paired on_expired action (auto-created unblock) has a
	// *different* action_id from the on_detected parent — so the NOT EXISTS
	// match must NOT include action_id. Matching on
	// (attack_id, connector_id, external_rule_id) is sufficient: a given
	// xDrop rule is uniquely identified by those three. Including action_id
	// here was the v1.2.0 bug that caused every historical rule (even ones
	// with a successful paired unblock) to be backfilled as "still active".
	// Mirrors the BGP backfill above, which correctly omits action_id.
	`INSERT INTO xdrop_active_rules (attack_id, action_id, connector_id, external_rule_id, status, created_at)
	 SELECT DISTINCT ON (l.attack_id, l.action_id, l.connector_id, l.external_rule_id)
	        l.attack_id, l.action_id, l.connector_id, l.external_rule_id,
	        'active', l.executed_at
	 FROM action_execution_log l
	 WHERE l.action_type = 'xdrop'
	   AND l.trigger_phase IN ('on_detected','confirmed','type_upgrade','updated')
	   AND l.status = 'success'
	   AND l.connector_id IS NOT NULL
	   AND l.external_rule_id != ''
	   AND NOT EXISTS (
	     SELECT 1 FROM action_execution_log l2
	     WHERE l2.action_type = 'xdrop'
	       AND l2.status = 'success'
	       AND l2.attack_id = l.attack_id
	       AND l2.connector_id = l.connector_id
	       AND l2.external_rule_id = l.external_rule_id
	       AND l2.trigger_phase IN ('on_expired','expired','evicted')
	   )
	   AND NOT EXISTS (
	     SELECT 1 FROM action_execution_log o
	     WHERE o.trigger_phase = 'manual_override' AND o.status = 'success'
	       AND o.attack_id = l.attack_id AND o.connector_id = l.connector_id
	       AND o.external_rule_id = l.external_rule_id
	       AND o.action_id = l.action_id
	   )
	 ORDER BY l.attack_id, l.action_id, l.connector_id, l.external_rule_id, l.executed_at DESC
	 ON CONFLICT DO NOTHING`,
	`ALTER TABLE bgp_announcements ADD COLUMN IF NOT EXISTS gen INTEGER NOT NULL DEFAULT 0`,
	`DO $$ BEGIN
	  IF EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'bgp_connectors'::regclass
	             AND attname = 'bgp_asn' AND atttypid = 'int4'::regtype) THEN
	    ALTER TABLE bgp_connectors ALTER COLUMN bgp_asn TYPE BIGINT;
	  END IF;
	END $$`,
}

// TimescaleDB-specific DDL — non-fatal if TimescaleDB is not available.
var timescaleMigrations = []string{
	// Convert ts_stats to hypertable
	`SELECT create_hypertable('ts_stats', 'time', if_not_exists => TRUE)`,

	// NOTE: Continuous aggregate migration is handled in AutoMigrate() Go code
	// because TimescaleDB cannot CREATE MATERIALIZED VIEW inside DO $$ blocks.

	// Enable compression on the hypertable (must be done before adding compression policy)
	`ALTER TABLE ts_stats SET (
		timescaledb.compress,
		timescaledb.compress_segmentby = 'node_id,prefix,direction'
	)`,

	// Compression policy is now applied dynamically from config in AutoMigrate()

	// Retention policies are now applied dynamically from config in AutoMigrate()

	// flow_logs hypertable (high volume, compressed)
	`SELECT create_hypertable('flow_logs', 'time', if_not_exists => TRUE)`,

	// Enable compression on flow_logs
	`ALTER TABLE flow_logs SET (
		timescaledb.compress,
		timescaledb.compress_segmentby = 'dst_ip',
		timescaledb.compress_orderby = 'time DESC'
	)`,
}
