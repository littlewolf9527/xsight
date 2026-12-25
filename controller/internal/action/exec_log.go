package action

import (
	"context"
	"log"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/metrics"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

// v1.2 PR-1: Structured skip_reason values written to action_execution_log when
// an action is skipped instead of executed. Callers (mitigation-summary API,
// Mitigations UI, operator debugging) read these to explain why a given attack
// did not trigger a particular action.
const (
	SkipReasonPreconditionNotMatched   = "precondition_not_matched"
	SkipReasonPreconditionLookupFailed = "precondition_lookup_failed"
	SkipReasonFirstMatchSuppressed     = "first_match_suppressed"
	SkipReasonModeObserve              = "mode_observe"
	SkipReasonManualOverride           = "manual_override"
	SkipReasonAlreadyExecuted          = "already_executed"
	// SkipReasonDecoderNotSupported: attack's decoder_family is an L3
	// aggregate (e.g. `ip`, `ip_other`) that has no clean mapping to xDrop's
	// L4 filter semantics. xDrop is gated at dispatch for these decoders to
	// avoid silent broadening (protocol=all + absent src_port ⇒ full-prefix
	// blackhole). Operators should mitigate L3 aggregates via BGP instead.
	SkipReasonDecoderNotSupported = "decoder_not_xdrop_compatible"
	// Historical value: no longer produced since v3; old log rows still carry it and the UI must still display it.
	SkipReasonXDropAnomalyRequiresDrop = "xdrop_anomaly_requires_drop"
	SkipReasonGlobalNoTarget           = "global_no_target"
	SkipReasonDeprecatedXDropAPI       = "deprecated_xdrop_api"
	SkipReasonUnknownActionType        = "unknown_action_type"
	SkipReasonNoConnector              = "no_connector"
	SkipReasonConnectorDisabled        = "connector_disabled"
	SkipReasonUnknownTriggerPhase      = "unknown_trigger_phase"
	SkipReasonStaleGeneration          = "stale_generation"
	SkipReasonIncompleteConfig         = "incomplete_config"
	SkipReasonConnectorLookupFailed    = "connector_lookup_failed"
	SkipReasonNoRulesToUnblock         = "no_rules_to_unblock"
	// Non-ended outbound attacks must not block their internal source host.
	SkipReasonOutboundBlockForbidden = "outbound_block_forbidden"
)

func newExecutionLog(attackID, actionID int, responseName, actionType, triggerPhase, status string) *store.ActionExecutionLog {
	return &store.ActionExecutionLog{
		AttackID:     attackID,
		ActionID:     actionID,
		ResponseName: responseName,
		ActionType:   actionType,
		TriggerPhase: triggerPhase,
		Status:       status,
		ExecutedAt:   time.Now(),
	}
}

// writeSkipLog records a skip event in action_execution_log with structured
// skip_reason + optional error_message detail (e.g. "domain eq internal_ip
// failed"). Non-fatal: errors are logged but do not block the caller.
func writeSkipLog(ctx context.Context, s store.Store, attackID int, act store.ResponseAction, respName, connName string, skipReason, detail string) {
	logEntry := newExecutionLog(attackID, act.ID, respName, act.ActionType, act.TriggerPhase, "skipped")
	logEntry.ConnectorName = connName
	logEntry.SkipReason = skipReason
	logEntry.ErrorMessage = detail
	if _, err := s.ActionExecLog().Create(ctx, logEntry); err != nil {
		log.Printf("action: write skip log attack=%d action=%d reason=%s: %v", attackID, act.ID, skipReason, err)
	}
	// metrics.RecordAction counter increment happens transparently via the
	// metrics.InstrumentStore wrapper installed at startup (see main.go).
	// Do NOT add inline RecordAction here or we'd double-count.
	// xsight_action_skip_total is a separate counter broken out by
	// skip_reason — the wrapper covers the generic status=skipped bucket.
	metrics.RecordSkip(skipReason)
}

// recordSkip adds only reason and accounting to a handwritten skipped log.
// Callers preserve all other fields and the write path. Like writeSkipLog,
// it counts each skipped log once regardless of whether Create succeeds.
func recordSkip(l *store.ActionExecutionLog, reason string) *store.ActionExecutionLog {
	l.SkipReason = reason
	metrics.RecordSkip(reason)
	return l
}

// execLogContext gives each log write its own budget: the action may have
// exhausted its context on the side effect being recorded. Use only for
// execution logs, never for scheduled-action finalization.
func execLogContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), dbOperationTimeout)
}

func writeExecLog(s store.Store, l *store.ActionExecutionLog) (int, error) {
	ctx, cancel := execLogContext()
	defer cancel()
	return s.ActionExecLog().Create(ctx, l)
}
