package action

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/metrics"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

// ReconcileOnStartup runs all PR-3/PR-4/PR-5 crash recovery paths once at
// controller startup, BEFORE serving traffic. Order matters:
//  1. `executing` scheduled_actions (PR-3 leftover) — the process may have
//     died between MarkExecuting and Complete. Retry the side effect;
//     idempotency handles the "already done" case.
//  2. `withdrawing` xdrop_active_rules (PR-4) — DELETE in flight, state
//     update not persisted. Retry (only HTTP 204 confirms release).
//  3. `announcing` bgp_announcements (PR-5) — vtysh announce not confirmed;
//     retry it (idempotent — FRR just re-accepts the command).
//  4. `withdrawing` bgp_announcements (PR-5) — vtysh no network not confirmed;
//     retry ("Can't find" = idempotent success).
//  5. `pending` scheduled_actions — re-arm timers for surviving tasks
//     (xdrop_unblock per-artifact + bgp_withdraw per-announcement).
func (e *Engine) ReconcileOnStartup(ctx context.Context) {
	owned := e.reconcileExecutingSchedules(ctx)
	e.reconcileXDropWithdrawing(ctx)
	e.reconcileBGPAnnouncing(ctx)
	e.reconcileBGPWithdrawing(ctx, owned)
	if err := e.RecoverScheduledActions(ctx); err != nil {
		log.Printf("action: RecoverScheduledActions: %v", err)
	}
}

// reconcileBGPAnnouncing retries announce for rows stuck in 'announcing'
// (process crashed between Attach and MarkAnnounced). vtysh network is
// idempotent — FRR simply re-accepts the command for a route that's
// already present.
// Startup retry failures retain announcing: this generation may already be in FRR
// after a successful announce whose state write failed. RunAnnouncingReconcile only probes it.
func (e *Engine) reconcileBGPAnnouncing(ctx context.Context) {
	rows, err := e.store.BGPAnnouncements().ListByStatus(ctx, "announcing")
	if err != nil {
		log.Printf("action: reconcile bgp announcing list: %v", err)
		return
	}
	if len(rows) == 0 {
		return
	}
	log.Printf("action: reconciling %d bgp_announcements stuck in announcing", len(rows))
	for _, r := range rows {
		r := r
		go e.retryBGPAnnounce(r)
	}
}

// reconcileBGPWithdrawing retries withdraw for rows stuck in 'withdrawing'.
// vtysh no network on an already-gone route returns "Can't find" which our
// performBGPWithdraw treats as idempotent success.
func (e *Engine) reconcileBGPWithdrawing(ctx context.Context, owned map[int]bool) {
	rows, err := e.store.BGPAnnouncements().ListByStatus(ctx, "withdrawing")
	if err != nil {
		log.Printf("action: reconcile bgp withdrawing list: %v", err)
		return
	}
	if len(rows) == 0 {
		return
	}
	log.Printf("action: reconciling %d bgp_announcements stuck in withdrawing", len(rows))
	for _, r := range rows {
		if owned[r.ID] {
			log.Printf("INFO action: bgp withdrawing announcement_id=%d owned by executing schedule — skipped", r.ID)
			continue
		}
		r := r
		go e.retryBGPWithdraw(r, r.Gen)
	}
}

// retryBGPAnnounce runs vtysh network for a stuck announcement.
// Startup retry failures retain announcing: this generation may already be in FRR
// after a successful announce whose state write failed. RunAnnouncingReconcile only probes it.
func (e *Engine) retryBGPAnnounce(ann store.BGPAnnouncement) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := e.store.BGPConnectors().Get(ctx, ann.ConnectorID)
	if err != nil {
		log.Printf("action: retry announce lookup connector %d: %v", ann.ConnectorID, err)
		log.Printf("WARN action: retry announce announcement_id=%d prefix=%q route_map=%q gen=%d: %v; leaving announcing for runtime reconcile", ann.ID, ann.Prefix, ann.RouteMap, ann.Gen, err)
		return
	}
	if err := vtyshTokens(ann.Prefix, ann.RouteMap); err != nil {
		log.Printf("WARN action: retry announce announcement_id=%d prefix=%q route_map=%q gen=%d: %v; leaving announcing for runtime reconcile", ann.ID, ann.Prefix, ann.RouteMap, ann.Gen, err)
		return
	}
	af := addressFamilyForPrefix(ann.Prefix)
	cmd := fmt.Sprintf("configure terminal\nrouter bgp %d\naddress-family %s\nnetwork %s route-map %s",
		conn.BGPASN, af, ann.Prefix, ann.RouteMap)
	out, vErr := runVtysh(ctx, conn.VtyshPath, cmd)
	if vErr != nil {
		metrics.RecordVtysh("announce", "failed")
		log.Printf("action: retry announce announcement_id=%d failed: %v output=%s", ann.ID, vErr, out)
		if ctx.Err() != nil {
			log.Printf("WARN bgp announce outcome unknown (ctx ended) announcement_id=%d prefix=%s route_map=%s; leaving announcing for reconcile",
				ann.ID, ann.Prefix, ann.RouteMap)
			return
		}
		log.Printf("WARN action: retry announce announcement_id=%d prefix=%q route_map=%q gen=%d: %v; leaving announcing for runtime reconcile", ann.ID, ann.Prefix, ann.RouteMap, ann.Gen, vErr)
		return
	}
	metrics.RecordVtysh("announce", "success")
	if err := e.store.BGPAnnouncements().MarkAnnounced(ctx, ann.ID, ann.Gen); err != nil && !bgpStateNotApplied(err, ann.ID, ann.Gen, "announced") {
		log.Printf("action: retry announce MarkAnnounced announcement_id=%d: %v", ann.ID, err)
	}
	log.Printf("action: reconciled bgp announcing announcement_id=%d prefix=%s", ann.ID, ann.Prefix)
}

// retryBGPWithdraw runs vtysh no network for a stuck withdrawal.
func (e *Engine) retryBGPWithdraw(ann store.BGPAnnouncement, gen int) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := e.store.BGPConnectors().Get(ctx, ann.ConnectorID)
	if err != nil {
		log.Printf("action: retry withdraw lookup connector %d: %v", ann.ConnectorID, err)
		if wErr := retryBGPStateWrite(func(writeCtx context.Context) error {
			return e.store.BGPAnnouncements().MarkFailedWithdraw(writeCtx, ann.ID, gen, err.Error())
		}); wErr != nil && !bgpStateNotApplied(wErr, ann.ID, gen, "failed_withdraw") {
			metrics.StateWriteFailures.WithLabelValues("bgp_ann_state").Inc()
			log.Printf("ERROR action: bgp MarkFailedWithdraw announcement_id=%d: %v", ann.ID, wErr)
		}
		return
	}
	// Minimal ResponseAction — performBGPWithdraw only needs ID for logs.
	synthAct := store.ResponseAction{ID: 0, ActionType: store.ActionTypeBGP, BGPRouteMap: ann.RouteMap}
	synthAct.BGPConnectorID = &ann.ConnectorID
	_, _ = performBGPWithdraw(ctx, e.store, conn, synthAct, ann.Prefix, ann.RouteMap,
		0 /* attackDBID — no single attack for reconcile */, ann.ID, gen, "", store.TriggerPhaseOnExpired)
	log.Printf("action: reconciled bgp withdrawing announcement_id=%d prefix=%s", ann.ID, ann.Prefix)
}

// reconcileExecutingSchedules handles PR-3 leftover: a scheduled action was
// marked executing but the process crashed before the side effect finished.
// We retry the side effect (idempotent via 404 / "Can't find") and transition
// the row to the right terminal state.
func (e *Engine) reconcileExecutingSchedules(ctx context.Context) map[int]bool {
	owned := make(map[int]bool)
	// Query by direct SQL since ListPending filters to pending only.
	// Use a dedicated lookup method on the repo.
	// For now, lift rows by scanning "executing" via ListPending's opposite —
	// but we actually need a new repo method. Implement inline here via a
	// helper that falls back gracefully if not supported.
	rows, err := e.listExecutingSchedules(ctx)
	if err != nil {
		log.Printf("action: reconcile executing schedules: %v", err)
		return owned
	}
	if len(rows) == 0 {
		return owned
	}
	log.Printf("action: reconciling %d executing scheduled_actions (crash recovery)", len(rows))
	for _, sa := range rows {
		sa := sa
		// Re-run the side effect as if this were a fresh recovery. The
		// underlying executeBGP / xDrop DELETE paths handle idempotency
		// (vtysh "Can't find", HTTP 204) so double-execution is safe.
		metrics.RecordRecovered("executing_retried")
		switch sa.ActionType {
		case "bgp_withdraw":
			if sa.AnnouncementID == nil {
				go e.executeRecoveredBGPWithdraw(ctx, sa)
				continue
			}
			annID := *sa.AnnouncementID
			owned[annID] = true
			snap := e.AnnouncementTakeovers(annID)
			go func() {
				unlock := e.LockAnnouncement(annID)
				defer unlock()
				if e.AnnouncementTakeovers(annID) != snap {
					log.Printf("action: recovered executing schedule_id=%d superseded while waiting for announcement lock", sa.ID)
					if err := e.store.ScheduledActions().Complete(ctx, sa.ID); err != nil {
						log.Printf("action: complete superseded scheduled_action %d: %v", sa.ID, err)
					}
					return
				}
				e.executeRecoveredBGPWithdraw(ctx, sa)
			}()
		case "xdrop_unblock":
			go e.executeRecoveredXDropUnblock(ctx, sa)
		default:
			log.Printf("action: reconcile unknown action_type=%q scheduled_id=%d — marking failed", sa.ActionType, sa.ID)
			e.store.ScheduledActions().Fail(ctx, sa.ID, "unknown action_type during reconcile")
		}
	}
	return owned
}

// listExecutingSchedules fetches scheduled_actions rows stuck in 'executing'.
// Implemented as a direct query on ScheduledActions().ListPending helper —
// we extend the mock/repo to expose this via a new method below.
func (e *Engine) listExecutingSchedules(ctx context.Context) ([]store.ScheduledAction, error) {
	if lister, ok := e.store.ScheduledActions().(interface {
		ListExecuting(context.Context) ([]store.ScheduledAction, error)
	}); ok {
		return lister.ListExecuting(ctx)
	}
	return nil, nil // repo doesn't support it yet (no-op for safety)
}

// reconcileXDropWithdrawing retries DELETE for xDrop rules stuck in
// withdrawing state. Uses the same underlying DELETE code as normal unblock,
// with only HTTP 204 treated as confirmed release.
func (e *Engine) reconcileXDropWithdrawing(ctx context.Context) {
	rows, err := e.store.XDropActiveRules().ListWithdrawing(ctx)
	if err != nil {
		log.Printf("action: reconcile xdrop withdrawing: %v", err)
		return
	}
	if len(rows) == 0 {
		return
	}
	log.Printf("action: reconciling %d xdrop_active_rules stuck in withdrawing", len(rows))
	for _, r := range rows {
		r := r
		go func() {
			// Wrap the retry as a synthetic scheduled_action so we can reuse
			// executeRecoveredXDropUnblock (which already does DELETE + state
			// transitions + audit log).
			sa := store.ScheduledAction{
				ID:             0, // no scheduled row — pass 0 so FailDelay/CompleteDelay no-op on DB
				ActionType:     "xdrop_unblock",
				AttackID:       r.AttackID,
				ActionID:       r.ActionID,
				ConnectorID:    r.ConnectorID,
				ExternalRuleID: r.ExternalRuleID,
			}
			rctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			e.executeRecoveredXDropUnblock(rctx, sa)
		}()
	}
}

// RecoverScheduledActions re-hydrates timers for pending scheduled_actions
// rows at controller startup (v1.2 PR-3 — fixes the critical v1.1 bug where
// restart silently lost all delayed withdraw/unblock tasks).
//
// For each pending row:
//   - scheduled_for > now: arm a timer that fires after the remaining delay
//   - scheduled_for ≤ now: execute immediately (compensation for downtime)
//
// Race safety: each recovery goroutine calls MarkExecutingDelay before doing
// the side effect. Only one goroutine per row can win the pending→executing
// transition, so normal dispatch goroutines (if any are running in parallel)
// and recovery goroutines cannot both execute.
//
// Call exactly once, before the engine starts accepting new events.
func (e *Engine) RecoverScheduledActions(ctx context.Context) error {
	pending, err := e.store.ScheduledActions().ListPending(ctx)
	if err != nil {
		return fmt.Errorf("list pending scheduled actions: %w", err)
	}
	var overdue, armed int
	for _, sa := range pending {
		sa := sa // capture
		remaining := time.Until(sa.ScheduledFor)
		if remaining <= 0 {
			overdue++
			metrics.RecordRecovered("overdue_fired")
			go e.runRecoveredAction(sa, 0)
		} else {
			armed++
			metrics.RecordRecovered("armed")
			go e.runRecoveredAction(sa, remaining)
		}
	}
	log.Printf("action: recovered %d pending scheduled actions (%d armed, %d overdue)", len(pending), armed, overdue)
	return nil
}

// runRecoveredAction is the goroutine body for a recovered task. Arms a
// timer (or skips directly to execution if overdue), then dispatches to the
// action-type-appropriate executor. On completion, marks the row in DB.
func (e *Engine) runRecoveredAction(sa store.ScheduledAction, delay time.Duration) {
	// Register a cancel context so re-breach / force-remove can cancel the
	// recovered task same as a normal scheduled one.
	e.delayMu.Lock()
	cancelCtx, cancel := context.WithCancel(context.Background())
	key := delayKey(sa.AttackID, sa.ActionID, sa.ConnectorID, sa.ExternalRuleID)
	if sa.ActionType == "bgp_withdraw" && sa.AnnouncementID != nil {
		key = announcementDelayKey(*sa.AnnouncementID)
	}
	e.pendingDelay[key] = cancel
	e.delayMu.Unlock()

	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-cancelCtx.Done():
			log.Printf("action: recovered task cancelled scheduled_id=%d", sa.ID)
			return
		}
	}

	if sa.ActionType == "bgp_withdraw" && sa.AnnouncementID != nil {
		unlock := e.LockAnnouncement(*sa.AnnouncementID)
		defer unlock()
		if cancelCtx.Err() != nil {
			log.Printf("action: recovered task cancelled while waiting for announcement lock scheduled_id=%d", sa.ID)
			return
		}
	}

	execCtx, c := context.WithTimeout(context.Background(), 30*time.Second)
	defer c()

	// Race guard: atomic pending→executing. If another goroutine got here
	// first (shouldn't happen, but be defensive), we bail.
	if !e.MarkExecutingDelay(execCtx, sa.ID) {
		log.Printf("action: recovered task scheduled_id=%d no longer pending — skipping", sa.ID)
		return
	}

	switch sa.ActionType {
	case "bgp_withdraw":
		e.executeRecoveredBGPWithdraw(execCtx, sa)
	case "xdrop_unblock":
		e.executeRecoveredXDropUnblock(execCtx, sa)
	default:
		log.Printf("action: recovered task scheduled_id=%d has unknown action_type=%q", sa.ID, sa.ActionType)
		e.FailDelay(execCtx, sa.ID, sa.AttackID, sa.ActionID, sa.ConnectorID, sa.ExternalRuleID,
			fmt.Sprintf("unknown action_type: %s", sa.ActionType))
	}
}

// executeRecoveredBGPWithdraw re-runs a persisted BGP withdraw at startup
// or during reconciliation of an 'executing' schedule. Two modes:
//
//   - announcement_id != nil (v1.2 PR-5): look up the announcement,
//     MarkWithdrawing + performBGPWithdraw + MarkWithdrawn/Failed. This is
//     the path all new BGP delays take.
//   - announcement_id == nil (v1.1/PR-3 legacy): per-artifact schedule with
//     attack_id + action_id. Re-run executeBGP via the normal dispatch.
func (e *Engine) executeRecoveredBGPWithdraw(ctx context.Context, sa store.ScheduledAction) {
	if sa.AnnouncementID != nil {
		e.executeRecoveredBGPWithdrawByAnnouncement(ctx, sa)
		return
	}
	// Legacy per-artifact path — kept for safety during upgrade window.
	act, err := e.store.Responses().GetAction(ctx, sa.ActionID)
	if err != nil {
		e.FailDelay(ctx, sa.ID, sa.AttackID, sa.ActionID, sa.ConnectorID, sa.ExternalRuleID,
			fmt.Sprintf("lookup action: %v", err))
		return
	}
	attack, err := e.store.Attacks().Get(ctx, sa.AttackID)
	if err != nil {
		e.FailDelay(ctx, sa.ID, sa.AttackID, sa.ActionID, sa.ConnectorID, sa.ExternalRuleID,
			fmt.Sprintf("lookup attack: %v", err))
		return
	}
	prefixStr := attack.DstIP
	if attack.PrefixID != nil {
		if p, perr := e.store.Prefixes().Get(ctx, *attack.PrefixID); perr == nil {
			prefixStr = p.Prefix
		}
	}
	responseName := ""
	if resp, rerr := e.store.Responses().Get(ctx, act.ResponseID); rerr == nil {
		responseName = resp.Name
	}
	execLog, err, handled := e.legacyNoRowFailure(ctx, sa, responseName)
	if !handled {
		execLog, err = executeBGP(ctx, e.store, e, *act, attack, "expired", prefixStr, responseName, store.TriggerPhaseOnExpired, sa.AttackID, nil)
	}
	if err != nil {
		log.Printf("action: recovered bgp withdraw failed scheduled_id=%d: %v", sa.ID, err)
		e.FailDelay(ctx, sa.ID, sa.AttackID, sa.ActionID, sa.ConnectorID, sa.ExternalRuleID, err.Error())
	} else {
		e.CompleteDelay(ctx, sa.ID, sa.AttackID, sa.ActionID, sa.ConnectorID, sa.ExternalRuleID)
	}
	if execLog != nil {
		if _, lerr := writeExecLog(e.store, execLog); lerr != nil {
			log.Printf("action: recovered bgp withdraw log create: %v", lerr)
		}
	}
}

// executeRecoveredBGPWithdrawByAnnouncement is the PR-5 announcement-level
// recovery path. Transitions active/delayed → withdrawing and runs vtysh.
func (e *Engine) executeRecoveredBGPWithdrawByAnnouncement(ctx context.Context, sa store.ScheduledAction) {
	annID := *sa.AnnouncementID
	ann, err := e.store.BGPAnnouncements().Get(ctx, annID)
	if err != nil || ann == nil {
		e.FailDelayForAnnouncement(ctx, sa.ID, annID, fmt.Sprintf("lookup announcement %d: %v", annID, err))
		return
	}
	// Active announcements need an attachment check before completing recovery.
	gen := ann.Gen
	switch ann.Status {
	case "active":
		var ok bool
		if gen, ok = e.recoveredActiveEnded(ctx, sa, ann); !ok {
			return
		}
	case "withdrawn", "announcing":
		log.Printf("action: recovered bgp withdraw announcement_id=%d no longer needs withdraw (status=%s) — completing", annID, ann.Status)
		e.CompleteDelayForAnnouncement(ctx, sa.ID, annID)
		return
	case "orphan", "dismissed", "dismissed_on_upgrade":
		log.Printf("action: recovered bgp withdraw announcement_id=%d announcement is operator-managed", annID)
		e.CompleteDelayForAnnouncement(ctx, sa.ID, annID)
		return
	}

	conn, err := e.store.BGPConnectors().Get(ctx, ann.ConnectorID)
	if err != nil {
		e.FailDelayForAnnouncement(ctx, sa.ID, annID, fmt.Sprintf("lookup connector: %v", err))
		return
	}
	// Ensure status=withdrawing before side effect.
	if ann.Status == "delayed" {
		if claimed, err := e.store.BGPAnnouncements().MarkWithdrawing(ctx, annID, ann.Gen); err != nil {
			log.Printf("action: recovered MarkWithdrawing announcement_id=%d: %v", annID, err)
		} else if !claimed {
			current, err := e.store.BGPAnnouncements().Get(ctx, annID)
			if err != nil || current == nil {
				e.FailDelayForAnnouncement(ctx, sa.ID, annID, fmt.Sprintf("lookup announcement %d: %v", annID, err))
				return
			}
			if current.Gen != ann.Gen || (current.Status != "withdrawing" && current.Status != "failed") {
				e.CompleteDelayForAnnouncement(ctx, sa.ID, annID)
				return
			}
		}
	}

	synthAct := store.ResponseAction{ID: 0, ActionType: store.ActionTypeBGP, BGPRouteMap: ann.RouteMap}
	synthAct.BGPConnectorID = &ann.ConnectorID
	execLog, wErr := performBGPWithdraw(ctx, e.store, conn, synthAct, ann.Prefix, ann.RouteMap,
		0 /* attackDBID — announcement-level, no single attack */, annID, gen, "", store.TriggerPhaseOnExpired)
	if wErr != nil {
		e.FailDelayForAnnouncement(ctx, sa.ID, annID, wErr.Error())
	} else {
		e.CompleteDelayForAnnouncement(ctx, sa.ID, annID)
	}
	if execLog != nil {
		if _, lerr := writeExecLog(e.store, execLog); lerr != nil {
			log.Printf("action: recovered bgp withdraw log create: %v", lerr)
		}
	}
}

// recoveredActiveEnded is called with the announcement lock held.
func (e *Engine) recoveredActiveEnded(ctx context.Context, sa store.ScheduledAction, ann *store.BGPAnnouncement) (int, bool) {
	item, cancel := context.WithTimeout(ctx, cleanupItemTimeout)
	defer cancel()
	conn, err := e.store.BGPConnectors().Get(item, ann.ConnectorID)
	if err != nil || conn == nil || !conn.Enabled {
		log.Printf("action: recovered bgp withdraw announcement_id=%d no longer needs withdraw (status=active, connector unavailable: %v) — completing", ann.ID, err)
		e.CompleteDelayForAnnouncement(ctx, sa.ID, ann.ID)
		go e.sweepEnabledBGP(ann.ConnectorID, ann.ID)
		return 0, false
	}
	ended, err := e.endedAttachments(item, ann.ID)
	var r store.BGPReconcileResult
	if err == nil && len(ended) > 0 {
		r, err = e.store.BGPAnnouncements().ReconcileAttachments(item, ann.ID, ended, true)
	}
	if err != nil {
		e.FailDelayForAnnouncement(ctx, sa.ID, ann.ID, fmt.Sprintf("reconcile ended attachments: %v", err))
		go e.sweepEnabledBGP(ann.ConnectorID, ann.ID)
		return 0, false
	}
	if !r.NeedWithdraw {
		log.Printf("action: recovered bgp withdraw announcement_id=%d no longer needs withdraw (status=active, detached=%v) — completing", ann.ID, r.Detached)
		e.CompleteDelayForAnnouncement(ctx, sa.ID, ann.ID)
		return 0, false
	}
	log.Printf("action: recovered bgp withdraw announcement_id=%d active with only ended attachments detached=%v — withdrawing", ann.ID, r.Detached)
	return r.Gen, true
}

const legacyNoRowPrefix = "legacy bgp_withdraw without announcement row"

func legacyNoRowMessage(prefix, routeMap string, conn *store.BGPConnector) string {
	msg := fmt.Sprintf("%s: %s route-map=%s connector=%s (id=%d) may remain in FRR and was not withdrawn automatically; Active Mitigations > BGP Routing > orphan banner > Force Withdraw; if listed under dismissed orphans (incl. Dismissed on upgrade), Un-dismiss first, then Force Withdraw", legacyNoRowPrefix, prefix, routeMap, conn.Name, conn.ID)
	if !conn.Enabled {
		msg += "; connector is disabled: enable it and restart the controller (startup orphan scan), or run `no network` on the FRR host"
	}
	return msg
}

func (e *Engine) legacyNoRowFailure(ctx context.Context, sa store.ScheduledAction, responseName string) (*store.ActionExecutionLog, error, bool) {
	parts := splitExternalRuleID(sa.ExternalRuleID)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" || sa.ConnectorID <= 0 {
		return nil, nil, false
	}
	conn, err := e.store.BGPConnectors().Get(ctx, sa.ConnectorID)
	if err != nil || conn == nil {
		return nil, nil, false
	}
	ann, err := e.store.BGPAnnouncements().FindByBusinessKey(ctx, parts[0], parts[1], sa.ConnectorID)
	if err != nil || ann != nil {
		return nil, nil, false
	}
	msg := legacyNoRowMessage(parts[0], parts[1], conn)
	log.Printf("WARN action: %s (scheduled_id=%d attack=%d)", msg, sa.ID, sa.AttackID)
	entry := newExecutionLog(sa.AttackID, sa.ActionID, responseName, "bgp", store.TriggerPhaseOnExpired, "failed")
	entry.ConnectorName = conn.Name
	entry.ConnectorID = &sa.ConnectorID
	entry.ExternalRuleID = sa.ExternalRuleID
	entry.ErrorMessage = msg
	return entry, errors.New(msg), true
}

// executeRecoveredXDropUnblock re-runs a persisted xDrop unblock by calling
// the connector's DELETE /rules/{id} endpoint. Keeps the success/failure and
// audit log semantics identical to the normal delayed unblock path in
// xdrop.go — writes a per-rule action_execution_log entry so the attack timeline
// reflects the recovery outcome. Mitigations state comes from xdrop_active_rules;
// the log only supplements original request fields.
func (e *Engine) executeRecoveredXDropUnblock(ctx context.Context, sa store.ScheduledAction) {
	e.withdrawXDropRule(ctx, sa, "recovered", store.TriggerPhaseOnExpired)
}
