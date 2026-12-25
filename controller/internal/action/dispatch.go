package action

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/store"
	"github.com/littlewolf9527/xsight/controller/internal/tracker"
)

func (e *Engine) sendGlobalWebhooks(event tracker.AttackEvent) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	e.fireGlobalWebhooks(ctx, event)
}

// executeAction dispatches to the appropriate action handler.
// fa is pre-computed FlowAnalysis (may be nil if no flow data available).
func (e *Engine) executeAction(ctx context.Context, event tracker.AttackEvent, act store.ResponseAction, fa *FlowAnalysis) {
	attack := event.Attack

	// Resolve owning prefix for dynamic parameters
	prefixStr := attack.DstIP
	if attack.PrefixID != nil {
		if p, err := e.store.Prefixes().Get(ctx, *attack.PrefixID); err == nil {
			prefixStr = p.Prefix
		}
	}

	// Resolve response name for logging
	responseName := ""
	if resp, err := e.store.Responses().Get(ctx, act.ResponseID); err == nil {
		responseName = resp.Name
	}

	// Expand dynamic parameters in action config (includes flow-derived variables)
	configStr := expandParams(string(act.Config), attack, event.Type, prefixStr, fa)

	// Determine trigger phase
	triggerPhase := act.TriggerPhase
	if triggerPhase == "" {
		triggerPhase = event.Type
	}

	switch act.ActionType {
	case store.ActionTypeWebhook:
		e.dispatchWebhook(ctx, event, act, responseName, triggerPhase, configStr, fa)
	case store.ActionTypeXDrop:
		e.dispatchXDrop(ctx, event, act, responseName, triggerPhase, prefixStr, fa)
	case store.ActionTypeShell:
		e.dispatchShell(ctx, event, act, responseName, triggerPhase, prefixStr, fa)
	case store.ActionTypeBGP:
		e.dispatchBGP(ctx, event, act, responseName, triggerPhase, prefixStr)
	case store.ActionTypeXDropAPI:
		e.dispatchXDropAPI(event, act, responseName, triggerPhase)
	default:
		e.dispatchUnknown(event, act, responseName, triggerPhase)
	}
}

func (e *Engine) dispatchWebhook(ctx context.Context, event tracker.AttackEvent, act store.ResponseAction, responseName, triggerPhase, configStr string, fa *FlowAnalysis) {
	attack := event.Attack
	execLog := newExecutionLog(event.DBID, act.ID, responseName, store.ActionTypeWebhook, triggerPhase, "")

	// If webhook_connector_id is set, use the connector; otherwise fall back to old config-based webhook
	if act.WebhookConnectorID != nil {
		wc, err := e.store.WebhookConnectors().Get(ctx, *act.WebhookConnectorID)
		if err != nil {
			execLog.Status = "failed"
			execLog.ErrorMessage = safeWebhookError(0, err)
			log.Printf("action: %s", execLog.ErrorMessage)
		} else if !wc.Enabled {
			execLog.ConnectorName = wc.Name
			execLog.Status = "skipped"
			execLog.ErrorMessage = "webhook connector disabled"
			recordSkip(execLog, SkipReasonConnectorDisabled)
		} else {
			execLog.ConnectorName = wc.Name
			start := time.Now()
			result, err := postConnectorWebhook(ctx, *wc, attack, event.Type, fa)
			execLog.DurationMs = int(time.Since(start).Milliseconds())
			if err != nil {
				execLog.Status = "failed"
				execLog.ErrorMessage = err.Error()
				log.Printf("action: webhook connector %d failed for attack %d: %v", wc.ID, event.DBID, err)
			} else {
				execLog.Status = "success"
				execLog.ResponseBody = result
			}
		}
	} else {
		// Legacy: config-based webhook
		start := time.Now()
		result, err := executeWebhook(ctx, []byte(configStr), attack, event.Type)
		execLog.DurationMs = int(time.Since(start).Milliseconds())
		execLog.ConnectorName = "legacy-config"
		if err != nil {
			execLog.Status = "failed"
			execLog.ErrorMessage = err.Error()
			log.Printf("action: webhook failed for attack %d: %v", event.DBID, err)
		} else {
			execLog.Status = "success"
			execLog.ResponseBody = result
		}
	}

	if _, err := writeExecLog(e.store, execLog); err != nil {
		log.Printf("action: create action_execution_log: %v", err)
	}
}

func (e *Engine) dispatchXDrop(ctx context.Context, event tracker.AttackEvent, act store.ResponseAction, responseName, triggerPhase, prefixStr string, fa *FlowAnalysis) {
	attack := event.Attack
	// NOTE: decoder compatibility gate (v1.2.1) runs in the main
	// dispatch loop (HandleEvent) BEFORE reaching this goroutine, so
	// by the time we're here the decoder is guaranteed compatible.
	// Defense-in-depth: skip xDrop for global attacks (no concrete IP to block)
	if attack.DstIP == "0.0.0.0/0" {
		log.Printf("action: xdrop skipped for global attack %d (0.0.0.0/0 has no concrete target)", event.DBID)
		skipLog := newExecutionLog(event.DBID, act.ID, responseName, store.ActionTypeXDrop, triggerPhase, "skipped")
		skipLog.ErrorMessage = "global attack (0.0.0.0/0) has no concrete IP target for xDrop"
		recordSkip(skipLog, SkipReasonGlobalNoTarget)
		if _, err := writeExecLog(e.store, skipLog); err != nil {
			log.Printf("action: create skip log: %v", err)
		}
		return
	}
	// Manual override suppression: per-artifact checks inside executeXDrop
	// Delay scheduling: per-artifact inside executeXDrop (each rule gets its own cancel context)
	execLog, err := executeXDrop(ctx, e.store, act, attack, event.Type, prefixStr, responseName, triggerPhase, event.DBID, fa, e)
	if err != nil {
		log.Printf("action: xdrop failed for attack %d: %v", event.DBID, err)
	}
	if execLog != nil {
		if _, err := writeExecLog(e.store, execLog); err != nil {
			log.Printf("action: create action_execution_log: %v", err)
		}
	}
}

func (e *Engine) dispatchShell(ctx context.Context, event tracker.AttackEvent, act store.ResponseAction, responseName, triggerPhase, prefixStr string, fa *FlowAnalysis) {
	attack := event.Attack
	execLog, err := executeShell(ctx, e.store, act, attack, event.Type, prefixStr, responseName, triggerPhase, event.DBID, fa)
	if err != nil {
		log.Printf("action: shell failed for attack %d: %v", event.DBID, err)
	}
	if execLog != nil {
		if _, err := writeExecLog(e.store, execLog); err != nil {
			log.Printf("action: create action_execution_log: %v", err)
		}
	}
}

func (e *Engine) dispatchBGP(ctx context.Context, event tracker.AttackEvent, act store.ResponseAction, responseName, triggerPhase, prefixStr string) {
	attack := event.Attack
	// Defense-in-depth: skip BGP for global attacks (no concrete target)
	if attack.DstIP == "0.0.0.0/0" {
		log.Printf("action: bgp skipped for global attack %d (0.0.0.0/0 has no concrete target)", event.DBID)
		skipLog := newExecutionLog(event.DBID, act.ID, responseName, store.ActionTypeBGP, triggerPhase, "skipped")
		skipLog.ErrorMessage = "global attack (0.0.0.0/0) has no concrete target for BGP"
		recordSkip(skipLog, SkipReasonGlobalNoTarget)
		if _, err := writeExecLog(e.store, skipLog); err != nil {
			log.Printf("action: create skip log: %v", err)
		}
		return
	}
	if act.BGPConnectorID == nil {
		log.Printf("action: bgp action %d has no connector_id, skipping", act.ID)
		skipLog := newExecutionLog(event.DBID, act.ID, responseName, store.ActionTypeBGP, triggerPhase, "skipped")
		skipLog.ErrorMessage = "bgp action has no connector_id"
		recordSkip(skipLog, SkipReasonNoConnector)
		if _, err := writeExecLog(e.store, skipLog); err != nil {
			log.Printf("action: create skip log: %v", err)
		}
		return
	}
	// v1.2 PR-5: BGP delay logic moved inside bgpWithdraw (the announcement
	// manager owns delay decisions now). Just call executeBGP — it handles
	// Attach/Detach internally, arms the delay timer if needed, and returns
	// the appropriate log for the immediate / scheduled / shared paths.
	execLog, err := executeBGP(ctx, e.store, e, act, attack, event.Type, prefixStr, responseName, triggerPhase, event.DBID, nil)
	if err != nil {
		log.Printf("action: bgp failed for attack %d: %v", event.DBID, err)
	}
	if execLog != nil {
		if _, err := writeExecLog(e.store, execLog); err != nil {
			log.Printf("action: create action_execution_log: %v", err)
		}
	}
}

func (e *Engine) dispatchXDropAPI(event tracker.AttackEvent, act store.ResponseAction, responseName, triggerPhase string) {
	// Legacy placeholder — log as skipped
	execLog := newExecutionLog(event.DBID, act.ID, responseName, store.ActionTypeXDropAPI, triggerPhase, "skipped")
	execLog.ErrorMessage = "xdrop_api deprecated, use action_type=xdrop"
	recordSkip(execLog, SkipReasonDeprecatedXDropAPI)
	if _, err := writeExecLog(e.store, execLog); err != nil {
		log.Printf("action: create action_execution_log: %v", err)
	}
}

func (e *Engine) dispatchUnknown(event tracker.AttackEvent, act store.ResponseAction, responseName, triggerPhase string) {
	message := fmt.Sprintf("unknown action type: %s", act.ActionType)
	execLog := newExecutionLog(event.DBID, act.ID, responseName, act.ActionType, triggerPhase, "skipped")
	execLog.ErrorMessage = message
	recordSkip(execLog, SkipReasonUnknownActionType)
	if _, err := writeExecLog(e.store, execLog); err != nil {
		log.Printf("action: create action_execution_log: %v", err)
	}
}

// fireGlobalWebhooks sends notifications to all enabled global webhook connectors.
func (e *Engine) fireGlobalWebhooks(ctx context.Context, event tracker.AttackEvent) {
	eventName := eventToWebhookEvent(event.Type)
	if eventName == "" {
		return
	}

	connectors, err := e.store.WebhookConnectors().ListGlobal(ctx)
	if err != nil {
		log.Printf("action: list global webhook connectors: %s", safeWebhookError(0, err))
		return
	}

	for _, wc := range connectors {
		if !wc.Enabled {
			continue
		}

		result, err := postConnectorWebhook(ctx, wc, event.Attack, eventName, nil)
		if err != nil {
			log.Printf("action: global webhook connector %d failed: %v", wc.ID, err)
		} else {
			log.Printf("action: global webhook connector %d sent: %s event=%s attack=%d",
				wc.ID, result, eventName, event.DBID)
		}
	}
}

func eventToWebhookEvent(eventType string) string {
	switch eventType {
	case "confirmed":
		return "attack_start"
	case "expired", "evicted":
		return "attack_end"
	case "type_upgrade":
		return "attack_update"
	}
	return ""
}
