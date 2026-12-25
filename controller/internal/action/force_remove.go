package action

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/littlewolf9527/xsight/controller/internal/metrics"
	"github.com/littlewolf9527/xsight/controller/internal/store"
)

// ForceRemove executes the actual xDrop rule deletion or BGP route withdrawal for a single artifact.
func (e *Engine) ForceRemove(ctx context.Context, attackID, actionID, connectorID int, externalRuleID string) error {
	act, err := e.store.Responses().GetAction(ctx, actionID)
	if err != nil {
		return fmt.Errorf("action %d not found: %w", actionID, err)
	}

	switch act.ActionType {
	case store.ActionTypeXDrop:
		connectors, err := e.store.XDropConnectors().ListEnabled(ctx)
		if err != nil {
			return fmt.Errorf("list xdrop connectors: %w", err)
		}
		for _, conn := range connectors {
			if conn.ID != connectorID {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			k := xdropRuleKey{attackID, actionID, connectorID, externalRuleID}
			// gin's context need not have a deadline. Bound the key wait
			// independently of both it and the subsequent remote operation.
			lockCtx, cancel := context.WithTimeout(context.Background(), xdropTimeout(conn))
			unlock, ok := e.lockXDrop(lockCtx, k, false)
			cancel()
			if !ok {
				if e.xdropStopped(context.Background()) {
					return fmt.Errorf("xdrop rule %s busy: engine stopping", k.rule)
				}
				return fmt.Errorf("xdrop rule %s busy: lock wait exceeded", k.rule)
			}
			defer unlock()
			if err := ctx.Err(); err != nil {
				return err
			}
			if isSyntheticFailedXDropRuleID(k.rule) {
				bodies, count, err := e.xdropSyntheticBodies(ctx, k)
				if err != nil {
					return err
				}
				if count == 0 {
					log.Printf("WARN action: xdrop force-remove synthetic rule=%s no create execution logs", k.rule)
				} else {
					part := e.recoverSyntheticXDrop(ctx, conn, k, bodies, true, true)
					if part.result.Error != nil {
						return part.result.Error
					}
				}
			} else {
				result := deleteXDropClaim(conn, k)
				if result.Error != nil {
					return result.Error
				}
			}
			// Publish operator intent and terminal state before a late create
			// can acquire this key for readback. API repeats these idempotent
			// writes to retain its existing warnings and metrics.
			writeCtx, writeCancel := context.WithTimeout(context.Background(), dbOperationTimeout)
			_, err = e.store.ManualOverrides().Create(writeCtx, &store.ActionManualOverride{
				AttackID: attackID, ActionID: actionID, ConnectorID: connectorID, ExternalRuleID: externalRuleID,
			})
			writeCancel()
			if err != nil {
				log.Printf("WARN action: xdrop force-remove rule=%s manual override write failed: %v", k.rule, err)
			}
			writeCtx, writeCancel = context.WithTimeout(context.Background(), dbOperationTimeout)
			err = e.store.XDropActiveRules().MarkWithdrawn(writeCtx, attackID, actionID, connectorID, externalRuleID)
			writeCancel()
			if err != nil {
				log.Printf("WARN action: xdrop force-remove rule=%s MarkWithdrawn failed: %v", k.rule, err)
			}
			log.Printf("action: force-removed xdrop rule %s (connector=%s attack=%d)", externalRuleID, conn.Name, attackID)
			return nil
		}
		return fmt.Errorf("xdrop connector %d not found or disabled", connectorID)

	case store.ActionTypeBGP:
		// v1.2 PR-5: Force Remove on BGP means "take this route down now,
		// regardless of other attached attacks". Maps to announcement-level
		// ForceWithdraw: detaches all attached attacks, transitions to
		// withdrawing, then we run vtysh no network.
		conn, err := e.store.BGPConnectors().Get(ctx, connectorID)
		if err != nil {
			return fmt.Errorf("bgp connector %d: %w", connectorID, err)
		}
		parts := splitExternalRuleID(externalRuleID)
		if len(parts) != 2 {
			return fmt.Errorf("invalid external_rule_id: %s", externalRuleID)
		}
		prefix, routeMap := parts[0], parts[1]

		// Find the announcement to force withdraw.
		ann, lerr := e.store.BGPAnnouncements().FindByBusinessKey(ctx, prefix, routeMap, connectorID)
		if lerr != nil {
			return fmt.Errorf("lookup announcement: %w", lerr)
		}
		if ann == nil {
			// No announcement row but route may still be in FRR (legacy / pre-PR-5).
			// Fall back to direct vtysh no network for backward compat.
			if err := vtyshTokens(prefix, routeMap); err != nil {
				return err
			}
			af := addressFamilyForPrefix(prefix)
			cmd := fmt.Sprintf("configure terminal\nrouter bgp %d\naddress-family %s\nno network %s route-map %s",
				conn.BGPASN, af, prefix, routeMap)
			out, err := runVtysh(ctx, conn.VtyshPath, cmd)
			if err != nil {
				if errors.Is(err, errVtyshTimeout) {
					return fmt.Errorf("vtysh: %w", err)
				}
				if strings.Contains(out, "Can't find") || strings.Contains(out, "no network") {
					return nil
				}
				return fmt.Errorf("vtysh: %v (%s)", err, out)
			}
			log.Printf("action: force-removed bgp route %s (no announcement row, direct vtysh, connector=%s attack=%d)",
				externalRuleID, conn.Name, attackID)
			return nil
		}

		// Announcement exists — go through the manager.
		unlock := e.LockAnnouncement(ann.ID)
		defer unlock()
		detached, gen, err := e.store.BGPAnnouncements().ForceWithdraw(ctx, ann.ID)
		if err != nil {
			return fmt.Errorf("announcement force withdraw: %w", err)
		}
		// Persist operator intent for every claim detached by the committed transaction.
		for _, attachment := range detached {
			actionID := 0
			if attachment.ActionID != nil {
				actionID = *attachment.ActionID
			}
			if _, err := e.store.ManualOverrides().Create(ctx, &store.ActionManualOverride{
				AttackID: attachment.AttackID, ActionID: actionID, ConnectorID: connectorID, ExternalRuleID: externalRuleID,
			}); err != nil {
				metrics.StateWriteFailures.WithLabelValues("force_remove_override").Inc()
				log.Printf("ERROR action: bgp manual_override index: %v", err)
			}
			entry := newExecutionLog(attachment.AttackID, actionID, "", "manual_override", "manual_override", "success")
			entry.ConnectorID = &connectorID
			entry.ExternalRuleID = externalRuleID
			if _, err := e.store.ActionExecLog().Create(ctx, entry); err != nil {
				metrics.StateWriteFailures.WithLabelValues("force_remove_override").Inc()
				log.Printf("ERROR action: bgp manual_override log: %v", err)
			}
		}
		cur, err := e.store.BGPAnnouncements().Get(ctx, ann.ID)
		if err != nil || cur == nil {
			return fmt.Errorf("re-read announcement after force withdraw: %w", err)
		}
		if cur.Status != "withdrawing" || cur.Gen != gen {
			log.Printf("action: force remove announcement_id=%d already %s (gen %d), skipping vtysh", ann.ID, cur.Status, cur.Gen)
			return nil
		}
		e.NoteAnnouncementTakeover(ann.ID)
		// Also cancel any delay timer that might be armed for this announcement.
		e.CancelAnnouncementDelay(ann.ID, gen, "force remove by operator")

		synthAct := store.ResponseAction{ID: 0, ActionType: store.ActionTypeBGP, BGPRouteMap: routeMap}
		synthAct.BGPConnectorID = &connectorID
		_, wErr := performBGPWithdraw(ctx, e.store, conn, synthAct, prefix, routeMap,
			attackID, ann.ID, gen, "", "manual_override")
		if wErr != nil {
			return fmt.Errorf("vtysh: %w", wErr)
		}
		log.Printf("action: force-removed bgp route %s (announcement_id=%d connector=%s attack=%d)",
			externalRuleID, ann.ID, conn.Name, attackID)
		return nil

	default:
		return fmt.Errorf("unsupported action type for force remove: %s", act.ActionType)
	}
}
