package action

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/store"
)

const dbOperationTimeout = 5 * time.Second

func overrideKey(actionID, connectorID int, ruleID string) string {
	return fmt.Sprintf("%d:%d:%s", actionID, connectorID, ruleID)
}

// xDropSyntheticFailedRuleIDPrefix is attached to a rule row when xDrop's
// POST /rules failed before any real rule ID was returned (connect refused,
// timeout, 4xx/5xx, etc.). Surfaces the failure in `xdrop_active_rules` so
// Mitigations UI can show a "failed" badge, while letting the later unblock
// path recognize there's no real rule on the xDrop side to DELETE.
const xDropSyntheticFailedRuleIDPrefix = "failed-create-"

// syntheticFailedXDropRuleID returns a deterministic synthetic rule ID for a
// failed xDrop create. Deterministic on (attack, action) so retries upsert
// the same row (idempotent), and distinguishable via the prefix so the
// unblock path can skip the DELETE.
func syntheticFailedXDropRuleID(attackID, actionID int) string {
	return fmt.Sprintf("%s%d-%d", xDropSyntheticFailedRuleIDPrefix, attackID, actionID)
}

func isSyntheticFailedXDropRuleID(ruleID string) bool {
	return strings.HasPrefix(ruleID, xDropSyntheticFailedRuleIDPrefix)
}

// CloseSyntheticXDropRuleLocal honors the "no real rule to DELETE" contract
// for synthetic "failed-create-*" IDs: writes an audit log, marks the
// xdrop_active_rules row withdrawn, and (if `engine` is non-nil and
// scheduledActionID > 0) completes the corresponding scheduled_action.
//
// Called by both immediate and delayed unblock code paths. Keeping a single
// function guarantees the two paths can never drift — which is what the
// PR-8 audit specifically asked to lock down.
//
// Exported for focused integration testing from the tests package.
func CloseSyntheticXDropRuleLocal(
	ctx context.Context,
	s store.Store,
	engine *Engine,
	attackID, actionID, connectorID int,
	connectorName, triggerPhase, ruleID string,
	scheduledActionID int,
) {
	connID := connectorID
	entry := newExecutionLog(attackID, actionID, "", "xdrop", triggerPhase, "success")
	entry.ConnectorName = connectorName
	entry.ConnectorID = &connID
	entry.ExternalRuleID = ruleID
	entry.ErrorMessage = "synthetic failed-create rule; no xDrop DELETE needed"
	s.ActionExecLog().Create(ctx, entry)
	s.XDropActiveRules().MarkWithdrawn(ctx, attackID, actionID, connectorID, ruleID)
	if engine != nil && scheduledActionID > 0 {
		engine.CompleteDelay(ctx, scheduledActionID, attackID, actionID, connectorID, ruleID)
	}
}

// A skipped connector leaves the previous commit and any lazily created
// engine intact for the rest of this action.
type xdropExecution struct {
	store            store.Store
	action           store.ResponseAction
	attackDBID       int
	responseName     string
	triggerPhase     string
	engine           *Engine
	items            []xdropRequestItem
	rejected         []*store.ActionExecutionLog
	lastLog          *store.ActionExecutionLog
	overrideFiltered bool
}

// executeXDrop executes an xDrop action by calling the xDrop Controller API.
func executeXDrop(
	ctx context.Context,
	s store.Store,
	action store.ResponseAction,
	attack *store.Attack,
	eventType string,
	prefixStr string,
	responseName string,
	triggerPhase string,
	attackDBID int,
	fa *FlowAnalysis,
	engine *Engine, // nil-safe: if non-nil, used to schedule per-artifact cancelable delays
) (*store.ActionExecutionLog, error) {
	x := xdropExecution{
		store: s, action: action, attackDBID: attackDBID,
		responseName: responseName, triggerPhase: triggerPhase, engine: engine,
	}
	connectors, entry, err := x.selectConnectors(ctx)
	if len(connectors) == 0 {
		return entry, err
	}

	// Withdrawal summaries also record the finalized body and its hints.
	if entry, err := x.buildRequests(ctx, attack, eventType, prefixStr, fa); err != nil {
		return entry, err
	}
	if len(x.items) > 0 {
		if action.XDropAction == "unblock" {
			for _, conn := range connectors {
				x.unblockRules(ctx, conn)
			}
		} else {
			for _, conn := range connectors {
				x.createRules(ctx, conn)
			}
		}
	}
	return x.finish()
}

func (x *xdropExecution) skipLog(reason, message string) *store.ActionExecutionLog {
	row := newExecutionLog(x.attackDBID, x.action.ID, x.responseName, "xdrop", x.triggerPhase, "skipped")
	row.ErrorMessage = message
	recordSkip(row, reason)
	return row
}

func (x *xdropExecution) selectConnectors(ctx context.Context) ([]store.XDropConnector, *store.ActionExecutionLog, error) {
	s, action := x.store, x.action
	xdropAction := action.XDropAction
	if xdropAction == "" {
		log.Printf("action: xdrop action %d skipped: xdrop action type is empty", action.ID)
		return nil, x.skipLog(SkipReasonIncompleteConfig, "xdrop action type is empty"), nil
	}

	// Resolve target connectors: action-specific targets first, fall back to all enabled
	connectors, err := s.XDropTargets().List(ctx, action.ID)
	if err != nil {
		err = fmt.Errorf("list xdrop targets for action %d: %w", action.ID, err)
		return nil, x.skipLog(SkipReasonConnectorLookupFailed, err.Error()), err
	}
	if len(connectors) == 0 {
		connectors, err = s.XDropConnectors().ListEnabled(ctx)
		if err != nil {
			err = fmt.Errorf("list enabled xdrop connectors: %w", err)
			return nil, x.skipLog(SkipReasonConnectorLookupFailed, err.Error()), err
		}
	}
	if len(connectors) == 0 {
		execLog := x.skipLog(SkipReasonNoConnector, "no xdrop connectors available")
		log.Printf("action: xdrop action %d skipped: no xdrop connectors available", action.ID)
		return nil, execLog, nil
	}

	// Filter after target resolution so an explicitly disabled target set
	// cannot fall through to global connectors or payload validation.
	if xdropAction != "unblock" {
		enabled := make([]store.XDropConnector, 0, len(connectors))
		for _, conn := range connectors {
			if !conn.Enabled {
				entry := x.skipLog(SkipReasonConnectorDisabled, "connector disabled")
				connID := conn.ID
				entry.ConnectorID, entry.ConnectorName = &connID, conn.Name
				if _, err := writeExecLog(s, entry); err != nil {
					xdropStateWriteFailure("xdrop_exec_log", err)
				}
				continue
			}
			enabled = append(enabled, conn)
		}
		connectors = enabled
	}
	return connectors, nil, nil
}

func (x *xdropExecution) createRules(ctx context.Context, conn store.XDropConnector) {
	s, action := x.store, x.action
	connID := conn.ID
	overrides, err := s.ManualOverrides().ListByAttack(ctx, x.attackDBID)
	if err != nil {
		log.Printf("action: xdrop create override lookup: %v", err)
	}
	blocked := false
	for _, override := range overrides {
		if override.ActionID == action.ID && override.ConnectorID == conn.ID {
			blocked = true
			break
		}
	}
	if blocked {
		writeSkipLog(ctx, s, x.attackDBID, action, x.responseName, conn.Name, SkipReasonManualOverride, "")
		return
	}
	const httpMethod = "POST"
	apiURL := strings.TrimRight(conn.APIURL, "/") + "/rules"

	// Create HTTP client with connector timeout
	timeout := 10 * time.Second
	if conn.TimeoutMs > 0 {
		timeout = time.Duration(conn.TimeoutMs) * time.Millisecond
	}
	client := &http.Client{Timeout: timeout, Transport: NoRedirectTransport{Base: http.DefaultTransport}}

	// Each closure owns its item log and immutable serialized body. Successes
	// commit immediately; failures commit last so partial success stays retryable.
	var failures []func(context.Context)
	deferFailure := func(commit func(context.Context)) {
		failures = append(failures, commit)
	}
	for _, item := range x.items {
		body, hints := item.body, item.hints
		message := strings.Join(hints, "; ")
		requestBody := truncateStr(string(body), 1024)
		execLog := newExecutionLog(x.attackDBID, action.ID, x.responseName, "xdrop", x.triggerPhase, "")
		execLog.ConnectorName = conn.Name
		execLog.ConnectorID = &connID
		execLog.ErrorMessage = message
		execLog.RequestBody = requestBody
		req, err := http.NewRequestWithContext(ctx, httpMethod, apiURL, bytes.NewReader(body))
		if err != nil {
			execLog.Status = "failed"
			execLog.ErrorMessage = redactXDropError(strings.Join(append([]string{fmt.Sprintf("create request: %v", err)}, hints...), "; "), conn.APIKey)
			deferFailure(func(ctx context.Context) {
				// No request was sent, so this failure has no create readback.
				execLog.ExternalRuleID = syntheticFailedXDropRuleID(x.attackDBID, action.ID)
				s.XDropActiveRules().Upsert(ctx, &store.XDropActiveRule{
					AttackID: x.attackDBID, ActionID: action.ID, ConnectorID: conn.ID,
					ExternalRuleID: execLog.ExternalRuleID,
					Status:         "failed",
					ErrorMessage:   execLog.ErrorMessage,
				})
				x.lastLog = execLog
				if _, err := s.ActionExecLog().Create(ctx, execLog); err != nil {
					log.Printf("action: create action_execution_log: %v", err)
				}
			})
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "xsight-controller/1.0")
		SetXDropAuth(req, conn.APIKey)

		start := time.Now()
		resp, err := client.Do(req)
		execLog.DurationMs = int(time.Since(start).Milliseconds())

		if err != nil {
			execLog.Status = "failed"
			execLog.ErrorMessage = redactXDropError(strings.Join(append([]string{xdropTransportError(httpMethod, err).Error()}, hints...), "; "), conn.APIKey)
			deferFailure(func(ctx context.Context) {
				execLog.ExternalRuleID = syntheticFailedXDropRuleID(x.attackDBID, action.ID)
				s.XDropActiveRules().Upsert(ctx, &store.XDropActiveRule{
					AttackID: x.attackDBID, ActionID: action.ID, ConnectorID: conn.ID,
					ExternalRuleID: execLog.ExternalRuleID,
					Status:         "failed",
					ErrorMessage:   execLog.ErrorMessage,
				})
				if x.engine == nil {
					x.engine = NewEngine(s, "auto")
				}
				x.lastLog = execLog
				if _, err := s.ActionExecLog().Create(ctx, execLog); err != nil {
					log.Printf("action: create action_execution_log: %v", err)
				}
				x.engine.xdropAfterCreate(conn, execLog, body)
			})
			continue
		}

		statusCode := resp.StatusCode
		execLog.StatusCode = &statusCode
		redirect := RedirectMessage(statusCode)
		var respBody []byte
		if redirect == "" {
			respBody, _ = io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			execLog.ResponseBody = truncateStr(redactXDropError(string(respBody), conn.APIKey), 1024)
		}
		resp.Body.Close()

		if redirect != "" {
			execLog.Status = "failed"
			execLog.ErrorMessage = redirect
			execLog.ExternalRuleID = syntheticFailedXDropRuleID(x.attackDBID, action.ID)
		} else if statusCode >= 400 {
			execLog.Status = "failed"
			execLog.ErrorMessage = XDropHTTPError(statusCode, respBody, conn.APIKey)
			if len(hints) > 0 {
				execLog.ErrorMessage += "; " + redactXDropError(strings.Join(hints, "; "), conn.APIKey)
			}
			execLog.ExternalRuleID = syntheticFailedXDropRuleID(x.attackDBID, action.ID)
		} else {
			var response struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(respBody, &response) == nil && response.ID != "" && (statusCode == 200 || statusCode == 201) {
				execLog.Status = "success"
				execLog.ExternalRuleID = response.ID
			} else {
				execLog.Status = "failed"
				execLog.ErrorMessage = strings.Join(append([]string{"v3 created but id missing"}, hints...), "; ")
				execLog.ExternalRuleID = syntheticFailedXDropRuleID(x.attackDBID, action.ID)
			}
		}

		commit := func(ctx context.Context) {
			if execLog.ExternalRuleID != "" {
				ruleState := &store.XDropActiveRule{
					AttackID:       x.attackDBID,
					ActionID:       action.ID,
					ConnectorID:    conn.ID,
					ExternalRuleID: execLog.ExternalRuleID,
					Status:         "active",
				}
				if execLog.Status == "failed" {
					ruleState.Status = "failed"
					ruleState.ErrorMessage = execLog.ErrorMessage
				}
				if _, err := s.XDropActiveRules().Upsert(ctx, ruleState); err != nil {
					log.Printf("action: xdrop_active_rules upsert rule=%s: %v", execLog.ExternalRuleID, err)
				}
				if x.engine == nil {
					x.engine = NewEngine(s, "auto")
				}
			}

			x.lastLog = execLog
			if _, err := s.ActionExecLog().Create(ctx, execLog); err != nil {
				log.Printf("action: create action_execution_log: %v", err)
			}
			if execLog.ExternalRuleID != "" {
				x.engine.xdropAfterCreate(conn, execLog, body)
			}
		}
		if execLog.Status == "failed" {
			deferFailure(commit)
		} else {
			// Preserve the action's remaining time and allow withdrawal even after cancellation.
			// Share the deadline so a timed-out rule write cannot leave a success log that suppresses retries.
			deadline := time.Now().Add(dbOperationTimeout)
			if actionDeadline, ok := ctx.Deadline(); ok && actionDeadline.After(deadline) {
				deadline = actionDeadline
			}
			dbCtx, cancel := context.WithDeadline(context.Background(), deadline)
			commit(dbCtx)
			cancel()
		}

		log.Printf("action: xdrop %s connector %d (%s) %s attack=%d",
			action.XDropAction, conn.ID, conn.Name, execLog.Status, x.attackDBID)
	}
	for _, commit := range failures {
		dbCtx, cancel := context.WithTimeout(context.Background(), dbOperationTimeout)
		commit(dbCtx)
		cancel()
	}
}

func (x *xdropExecution) unblockRules(ctx context.Context, conn store.XDropConnector) {
	s := x.store
	connID := conn.ID
	message := strings.Join(x.items[0].hints, "; ")
	requestBody := truncateStr(string(x.items[0].body), 1024)
	execLog := newExecutionLog(x.attackDBID, x.action.ID, x.responseName, "xdrop", x.triggerPhase, "")
	execLog.ConnectorName = conn.Name
	execLog.ConnectorID = &connID
	execLog.ErrorMessage = message
	execLog.RequestBody = requestBody
	allRules, err := s.XDropActiveRules().ListByAttack(ctx, x.attackDBID)
	if err != nil || len(allRules) == 0 {
		execLog.Status = "skipped"
		execLog.ErrorMessage = "no active, delayed or failed rules to unblock"
		if err != nil {
			execLog.Status = "failed"
			execLog.ErrorMessage = fmt.Sprintf("list xdrop_active_rules: %v", err)
		} else {
			recordSkip(execLog, SkipReasonNoRulesToUnblock)
		}
		x.lastLog = execLog
		if _, err := writeExecLog(s, execLog); err != nil {
			xdropStateWriteFailure("xdrop_exec_log", err)
		}
		return
	}

	// Filter: only delete rules that were created on THIS connector.
	// Prevents cross-connector deletion when multiple xDrop connectors are used.
	var rulesWithActions []store.RuleWithAction
	for _, ra := range allRules {
		if ra.ConnectorID == conn.ID && (ra.Status == "active" || ra.Status == "delayed" || ra.Status == "failed") {
			// Synthetic IDs share the recovery and withdrawal helper below.
			rulesWithActions = append(rulesWithActions, store.RuleWithAction{RuleID: ra.ExternalRuleID, ActionID: ra.ActionID, ConnectorID: ra.ConnectorID})
		}
	}
	if len(rulesWithActions) == 0 {
		return // no rules for this connector
	}

	// Different actions may share the same connector and rule. Withdrawal
	// overrides must match the original action as well as the rule.
	overrides, err := s.ManualOverrides().ListByAttack(ctx, x.attackDBID)
	if err != nil {
		log.Printf("action: xdrop unblock override lookup failed (attack=%d): %v — proceeding without override filter", x.attackDBID, err)
	}
	overrideSet := make(map[string]bool, len(overrides))
	for _, o := range overrides {
		overrideSet[overrideKey(o.ActionID, o.ConnectorID, o.ExternalRuleID)] = true
	}
	var filteredRules []store.RuleWithAction
	for _, ra := range rulesWithActions {
		key := overrideKey(ra.ActionID, conn.ID, ra.RuleID)
		if overrideSet[key] {
			x.overrideFiltered = true
			log.Printf("action: xdrop unblock skipping rule %s (manual override, attack=%d action=%d)", ra.RuleID, x.attackDBID, ra.ActionID)
			continue
		}
		filteredRules = append(filteredRules, ra)
	}
	rulesWithActions = filteredRules
	if len(rulesWithActions) == 0 {
		return // all rules on this connector were force-removed
	}

	// Build action ID → delay map by looking up the originating actions
	actionDelays := make(map[int]int) // action_id → unblock_delay_minutes
	for _, ra := range rulesWithActions {
		if _, seen := actionDelays[ra.ActionID]; !seen {
			if act, err := s.Responses().GetAction(ctx, ra.ActionID); err == nil {
				actionDelays[ra.ActionID] = act.UnblockDelayMinutes
			}
		}
	}

	// Group rules by delay
	immediateRules := []store.RuleWithAction{}
	type delayedRule struct {
		rule  store.RuleWithAction
		delay time.Duration
	}
	var delayedRules []delayedRule
	for _, ra := range rulesWithActions {
		delay := actionDelays[ra.ActionID]
		if delay <= 0 {
			immediateRules = append(immediateRules, ra)
		} else {
			delayedRules = append(delayedRules, delayedRule{ra, time.Duration(delay) * time.Minute})
		}
	}

	// All automatic withdrawals share the Engine's business-key lock.
	if x.engine == nil {
		x.engine = NewEngine(s, "auto")
	}
	deleted, skipped := 0, 0
	deferred := map[string]int{}
	var lastErr string
	for _, ra := range immediateRules {
		sa := store.ScheduledAction{ActionType: "xdrop_unblock", AttackID: x.attackDBID, ActionID: ra.ActionID, ConnectorID: connID, ExternalRuleID: ra.RuleID}
		result := x.engine.withdrawXDropRule(ctx, sa, "normal", x.triggerPhase)
		switch result {
		case "withdrawn":
			deleted++
		case "failed", "state_write_error", "list_error":
			lastErr = result
		default:
			skipped++
			switch result {
			case "backoff":
				deferred["backoff"]++
			case "skipped_connector":
				deferred["connector_disabled"]++
			case "busy", "cancelled":
				deferred["busy"]++
			case "skipped_claimed":
				deferred["claimed"]++
			}
		}
	}
	scheduled, scheduleFailed := 0, false
	for _, dr := range delayedRules {
		sa := store.ScheduledAction{ActionType: "xdrop_unblock", AttackID: x.attackDBID, ActionID: dr.rule.ActionID, ConnectorID: connID, ExternalRuleID: dr.rule.RuleID, ScheduledFor: time.Now().Add(dr.delay)}
		persisted, err := x.engine.scheduleXDrop(ctx, sa, x.triggerPhase, x.responseName)
		if persisted {
			scheduled++
		}
		if err != nil {
			scheduleFailed = true
		}
	}

	totalRules := len(immediateRules) + len(delayedRules)
	execLog.DurationMs = int(time.Since(execLog.ExecutedAt).Milliseconds())
	if scheduleFailed {
		execLog.Status = "failed"
		execLog.ErrorMessage = xdropScheduleFailure
	} else if deleted+skipped == len(immediateRules) {
		execLog.Status = "success"
	} else if deleted > 0 {
		execLog.Status = "success"
		execLog.ErrorMessage = fmt.Sprintf("deleted %d/%d immediate rules, last error: %s", deleted, len(immediateRules), lastErr)
	} else if scheduled > 0 {
		execLog.Status = "success"
		execLog.ErrorMessage = fmt.Sprintf("0 immediate, %d delayed rules scheduled", scheduled)
	} else {
		execLog.Status = "failed"
		execLog.ErrorMessage = fmt.Sprintf("deleted 0/%d rules: %s", totalRules, lastErr)
	}
	if !scheduleFailed && deleted < len(immediateRules) {
		var parts []string
		n := 0
		for _, reason := range []string{"backoff", "connector_disabled", "busy", "claimed"} {
			if count := deferred[reason]; count > 0 {
				n += count
				parts = append(parts, fmt.Sprintf("%s=%d", reason, count))
			}
		}
		if n > 0 {
			execLog.ErrorMessage = fmt.Sprintf("deferred %d: %s", n, strings.Join(parts, ", "))
		}
	}
	sc := 200
	execLog.StatusCode = &sc
	x.lastLog = execLog
	if _, err := writeExecLog(s, execLog); err != nil {
		xdropStateWriteFailure("xdrop_exec_log", err)
	}
	log.Printf("action: xdrop unblock connector %d (%s) immediate=%d/%d delayed=%d attack=%d",
		conn.ID, conn.Name, deleted, len(immediateRules), scheduled, x.attackDBID)
}

func (x *xdropExecution) finish() (*store.ActionExecutionLog, error) {
	// Rate rejections have no connector identity. Write each rejected item once,
	// after all connectors, using writeExecLog's independent database budget.
	for _, entry := range x.rejected {
		x.lastLog = entry
		if _, err := writeExecLog(x.store, entry); err != nil {
			xdropStateWriteFailure("xdrop_exec_log", err)
		}
	}

	if x.action.XDropAction == "unblock" && x.lastLog == nil {
		reason, msg := SkipReasonNoRulesToUnblock, "no active, delayed or failed rules to unblock"
		if x.overrideFiltered {
			reason, msg = SkipReasonManualOverride, "all remaining rules were force-removed by operator"
		}
		log.Printf("action: xdrop action %d skipped: %s (attack=%d)", x.action.ID, msg, x.attackDBID)
		return x.skipLog(reason, msg), nil
	}

	if x.lastLog != nil && x.lastLog.Status == "failed" {
		return nil, fmt.Errorf("xdrop action failed: %s", x.lastLog.ErrorMessage)
	}
	return nil, nil
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
