package action

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/metrics"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

// delayKey returns the map key for a pending delayed action (full business key).
func delayKey(attackID, actionID, connectorID int, externalRuleID string) string {
	return fmt.Sprintf("attack:%d:action:%d:conn:%d:rule:%s", attackID, actionID, connectorID, externalRuleID)
}

// announcementDelayKey returns the in-memory map key for a BGP delayed
// withdraw scheduled at the announcement level (v1.2 PR-5). Distinct from
// the per-artifact delayKey used by xDrop.
func announcementDelayKey(announcementID int) string {
	return fmt.Sprintf("announcement:%d", announcementID)
}

// ScheduleDelayForAnnouncement persists a bgp_withdraw schedule keyed on
// announcement_id (v1.2 PR-5). Mirrors ScheduleDelay but uses the PR-5 BGP
// identity (per-announcement) rather than the per-artifact four-tuple.
//
// Returns the row's DB ID, a cancelable context, and any error. The mocks /
// tests can inspect scheduled_actions.announcement_id to verify persistence.
func (e *Engine) ScheduleDelayForAnnouncement(ctx context.Context, announcementID int, gen int, scheduledFor time.Time) (int, context.Context, error) {
	e.delayMu.Lock()
	stale := e.annGen[announcementID] > gen
	e.delayMu.Unlock()
	if stale {
		return 0, nil, store.ErrStaleAnnouncement
	}
	id, err := e.store.ScheduledActions().Schedule(ctx, &store.ScheduledAction{
		ActionType:     "bgp_withdraw",
		AnnouncementID: &announcementID,
		// attack_id/action_id/connector_id/external_rule_id left zero/empty —
		// BGP schedules in PR-5 are announcement-scoped, not per-artifact.
		ScheduledFor: scheduledFor,
	})
	if err != nil {
		return 0, nil, err
	}
	e.delayMu.Lock()
	defer e.delayMu.Unlock()
	if e.annGen[announcementID] > gen {
		return 0, nil, store.ErrStaleAnnouncement
	}
	key := announcementDelayKey(announcementID)
	if oldCancel, ok := e.pendingDelay[key]; ok {
		oldCancel() // cancel stale goroutine before overwriting
	}
	cancelCtx, cancel := context.WithCancel(context.Background())
	e.pendingDelay[key] = cancel
	e.annGen[announcementID] = gen
	return id, cancelCtx, nil
}

// CompleteDelayForAnnouncement finalizes a successfully-withdrawn BGP delay
// and drops the in-memory cancel entry.
func (e *Engine) CompleteDelayForAnnouncement(ctx context.Context, scheduledID, announcementID int) {
	if scheduledID > 0 {
		if err := e.store.ScheduledActions().Complete(ctx, scheduledID); err != nil {
			log.Printf("action: complete scheduled_action %d: %v", scheduledID, err)
		}
	}
	e.delayMu.Lock()
	defer e.delayMu.Unlock()
	delete(e.pendingDelay, announcementDelayKey(announcementID))
}

// FailDelayForAnnouncement marks a BGP delay row as failed.
func (e *Engine) FailDelayForAnnouncement(ctx context.Context, scheduledID, announcementID int, errMsg string) {
	if scheduledID > 0 {
		if err := e.store.ScheduledActions().Fail(ctx, scheduledID, errMsg); err != nil {
			log.Printf("action: fail scheduled_action %d: %v", scheduledID, err)
		}
	}
	e.delayMu.Lock()
	defer e.delayMu.Unlock()
	delete(e.pendingDelay, announcementDelayKey(announcementID))
}

// CancelAnnouncementDelay is called by Attach when a new attack resurrects
// a delayed announcement (re-breach analog). Cancels the in-memory timer
// and marks the scheduled_actions row as cancelled.
func (e *Engine) CancelAnnouncementDelay(announcementID int, gen int, reason string) {
	e.delayMu.Lock()
	e.annGen[announcementID] = max(e.annGen[announcementID], gen)
	key := announcementDelayKey(announcementID)
	if cancel, ok := e.pendingDelay[key]; ok {
		cancel()
		delete(e.pendingDelay, key)
	}
	e.delayMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), dbOperationTimeout)
	defer cancel()
	// Find and cancel by announcement_id.
	pending, err := e.store.ScheduledActions().ListPending(ctx)
	if err != nil {
		log.Printf("action: CancelAnnouncementDelay list pending: %v", err)
		return
	}
	for _, sa := range pending {
		if sa.ActionType == "bgp_withdraw" && sa.AnnouncementID != nil && *sa.AnnouncementID == announcementID {
			if err := e.store.ScheduledActions().Cancel(ctx, sa.ID, reason); err != nil {
				log.Printf("action: cancel scheduled_action %d: %v", sa.ID, err)
			}
		}
	}
}

// ScheduleDelay registers a cancelable delayed action and persists it to
// scheduled_actions so the timer survives controller restart (v1.2 PR-3).
//
// Returns the row's DB ID, a context.Context cancelled on force-remove /
// re-breach, and any DB error. The caller should use the returned context in
// its `time.After` goroutine and call CompleteDelay(id) / Fail(id) on exit.
//
// Callers pass actionType ('xdrop_unblock' or 'bgp_withdraw'). Both types
// currently use the per-artifact four-tuple as the business key; v1.2 PR-5
// will migrate BGP to per-announcement identity via announcement_id.
func (e *Engine) ScheduleDelay(ctx context.Context, actionType string, attackID, actionID, connectorID int, externalRuleID string, scheduledFor time.Time) (int, context.Context, error) {
	id, err := e.store.ScheduledActions().Schedule(ctx, &store.ScheduledAction{
		ActionType:     actionType,
		AttackID:       attackID,
		ActionID:       actionID,
		ConnectorID:    connectorID,
		ExternalRuleID: externalRuleID,
		ScheduledFor:   scheduledFor,
	})
	if err != nil {
		return 0, nil, err
	}
	e.delayMu.Lock()
	defer e.delayMu.Unlock()
	cancelCtx, cancel := context.WithCancel(context.Background())
	e.pendingDelay[delayKey(attackID, actionID, connectorID, externalRuleID)] = cancel
	return id, cancelCtx, nil
}

// CompleteDelay marks the scheduled_actions row as completed and drops the
// in-memory cancel entry. Called after the action executes successfully.
func (e *Engine) CompleteDelay(ctx context.Context, id, attackID, actionID, connectorID int, externalRuleID string) {
	if id > 0 {
		if err := e.store.ScheduledActions().Complete(ctx, id); err != nil {
			log.Printf("action: complete scheduled_action %d: %v", id, err)
		}
	}
	e.delayMu.Lock()
	defer e.delayMu.Unlock()
	delete(e.pendingDelay, delayKey(attackID, actionID, connectorID, externalRuleID))
}

// FailDelay marks the scheduled_actions row as failed with an error message.
// Called when the delayed action executes but the underlying side effect
// (vtysh / xDrop API) failed. The in-memory entry is also removed.
func (e *Engine) FailDelay(ctx context.Context, id, attackID, actionID, connectorID int, externalRuleID, errMsg string) {
	if id > 0 {
		if err := e.store.ScheduledActions().Fail(ctx, id, errMsg); err != nil {
			log.Printf("action: fail scheduled_action %d: %v", id, err)
		}
	}
	e.delayMu.Lock()
	defer e.delayMu.Unlock()
	delete(e.pendingDelay, delayKey(attackID, actionID, connectorID, externalRuleID))
}

// MarkExecutingDelay guards against a recovery goroutine racing the normal
// dispatch goroutine — only the first MarkExecuting call succeeds. Returns
// true if this caller should proceed; false if another goroutine already took
// the task.
func (e *Engine) MarkExecutingDelay(ctx context.Context, id int) bool {
	if id <= 0 {
		return true // no DB id (legacy / no persistence); assume caller owns it
	}
	var err error
attempts:
	for attempt := 0; attempt < 3; attempt++ {
		writeCtx, cancel := context.WithTimeout(context.Background(), dbOperationTimeout)
		err = e.store.ScheduledActions().MarkExecuting(writeCtx, id)
		cancel()
		if err == nil {
			return true
		}
		if errors.Is(err, store.ErrNotPending) {
			return false
		}
		if attempt < 2 {
			select {
			case <-ctx.Done():
				break attempts
			case <-time.After(time.Second):
			}
		}
	}
	metrics.StateWriteFailures.WithLabelValues("sched_mark_executing").Inc()
	log.Printf("ERROR action: MarkExecuting %d failed: %v; caller ctx: %v", id, err, ctx.Err())
	return false
}

// CancelDelay cancels a specific pending delayed action (per-artifact) in
// both the in-memory map and the scheduled_actions DB row.
func (e *Engine) CancelDelay(attackID, actionID, connectorID int, externalRuleID string) {
	e.delayMu.Lock()
	key := delayKey(attackID, actionID, connectorID, externalRuleID)
	if cancel, ok := e.pendingDelay[key]; ok {
		cancel()
		delete(e.pendingDelay, key)
		log.Printf("action: cancelled delayed action %s (force remove)", key)
	}
	e.delayMu.Unlock()

	// DB cancel outside the map lock — non-blocking for other goroutines.
	ctx, cancel := context.WithTimeout(context.Background(), dbOperationTimeout)
	defer cancel()
	// actionType is not part of the key, but cancel-by-key across both types
	// is safe because the partial unique index on pending state guarantees at
	// most one row per four-tuple regardless of type.
	for _, t := range []string{"xdrop_unblock", "bgp_withdraw"} {
		if err := e.store.ScheduledActions().CancelByBusinessKey(ctx, t, attackID, actionID, connectorID, externalRuleID, "force_remove"); err != nil {
			log.Printf("action: CancelByBusinessKey type=%s: %v", t, err)
		}
	}
}

// CancelDelaysForAttack cancels all pending delayed actions for a given attack.
// Called when an attack re-breaches (Active→Expiring→Active transition).
func (e *Engine) CancelDelaysForAttack(attackID int) {
	e.delayMu.Lock()
	prefix := fmt.Sprintf("attack:%d:", attackID)
	for key, cancel := range e.pendingDelay {
		if strings.HasPrefix(key, prefix) {
			cancel()
			delete(e.pendingDelay, key)
			log.Printf("action: cancelled delayed action %s (attack re-breached)", key)
		}
	}
	e.delayMu.Unlock()

	ctx, cancelFn := context.WithTimeout(context.Background(), dbOperationTimeout)
	defer cancelFn()
	if n, err := e.store.ScheduledActions().CancelAllForAttack(ctx, attackID, "rebreach"); err != nil {
		log.Printf("action: CancelAllForAttack attack=%d: %v", attackID, err)
	} else if n > 0 {
		log.Printf("action: cancelled %d persisted scheduled actions for attack=%d (re-breach)", n, attackID)
	}
}
