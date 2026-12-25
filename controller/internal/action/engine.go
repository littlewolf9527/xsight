// Package action implements the Action Engine that executes responses
// when attacks are detected.
package action

import (
	"context"
	"errors"
	"fmt"
	"log"
	"regexp"
	"sync"
	"time"

	"github.com/littlewolf9527/xsight/controller/internal/metrics"
	"github.com/littlewolf9527/xsight/controller/internal/store"
	"github.com/littlewolf9527/xsight/controller/internal/tracker"
)

type onceKey struct {
	attackID, actionID int
	phase              string
}

// Engine evaluates and executes response actions when attacks change state.
type Engine struct {
	store store.Store
	mode  string // "observe" | "auto"

	// v1.1: Cancel channels for delayed unblock/withdraw goroutines.
	// Key: "attack:{attackID}:action:{actionID}" → cancel function.
	// When an attack re-breaches, all pending delays for that attack are cancelled.
	delayMu      sync.Mutex
	pendingDelay map[string]context.CancelFunc
	annGen       map[int]int // maximum generation observed; protected by delayMu
	queue        chan dispatchItem
	startOnce    sync.Once
	testStop     chan struct{} // only closed by the test-only stop method
	dispatchDone chan struct{}
	endMu        sync.Mutex
	endCond      *sync.Cond
	endInflight  map[int]int
	onceMu       sync.Mutex
	onceInflight map[onceKey]int

	xdropMu       sync.Mutex
	xdropLocks    map[string]*xdropRuleLock
	xdropRetries  map[string]xdropRetry
	xdropEnabled  map[int]bool
	xdropInterval time.Duration
	xdropContext  context.Context

	announcementMu    sync.Mutex
	announcementLocks map[int]*announcementLock
}

type announcementLock struct {
	held      chan struct{}
	takeovers int // protected by announcementMu
}

// Mode returns the action mode fixed at construction time.
func (e *Engine) Mode() string { return e.mode }

func (e *Engine) announcementLockFor(id int) *announcementLock {
	e.announcementMu.Lock()
	defer e.announcementMu.Unlock()
	if e.announcementLocks == nil {
		e.announcementLocks = make(map[int]*announcementLock)
	}
	if e.announcementLocks[id] == nil {
		e.announcementLocks[id] = &announcementLock{held: make(chan struct{}, 1)}
	}
	return e.announcementLocks[id]
}

// LockAnnouncement serializes announcement takeover and recovery side effects.
func (e *Engine) LockAnnouncement(id int) (unlock func()) {
	l := e.announcementLockFor(id)
	l.held <- struct{}{}
	return func() { <-l.held }
}

func (e *Engine) tryLockAnnouncement(id int) (func(), bool) {
	l := e.announcementLockFor(id)
	select {
	case l.held <- struct{}{}:
		return func() { <-l.held }, true
	default:
		return nil, false
	}
}

// NoteAnnouncementTakeover records a real takeover. The caller must hold the announcement lock.
func (e *Engine) NoteAnnouncementTakeover(id int) {
	l := e.announcementLockFor(id)
	e.announcementMu.Lock()
	l.takeovers++
	e.announcementMu.Unlock()
}

// AnnouncementTakeovers returns the number of real takeovers in this process.
func (e *Engine) AnnouncementTakeovers(id int) int {
	l := e.announcementLockFor(id)
	e.announcementMu.Lock()
	defer e.announcementMu.Unlock()
	return l.takeovers
}

func NewEngine(s store.Store, mode string) *Engine {
	e := &Engine{store: s, mode: mode, pendingDelay: make(map[string]context.CancelFunc), annGen: make(map[int]int), endInflight: make(map[int]int),
		onceInflight: make(map[onceKey]int),
		queue:        make(chan dispatchItem, actionQueueCapacity), testStop: make(chan struct{}), dispatchDone: make(chan struct{})}
	e.endCond = sync.NewCond(&e.endMu)
	return e
}

func (e *Engine) onceInFlight(k onceKey) bool {
	e.onceMu.Lock()
	defer e.onceMu.Unlock()
	return e.onceInflight[k] > 0
}

func (e *Engine) onceAction(k onceKey, delta int) {
	e.onceMu.Lock()
	defer e.onceMu.Unlock()
	e.onceInflight[k] += delta
	if e.onceInflight[k] == 0 {
		delete(e.onceInflight, k)
	}
}

// Buffer bursts without dropping lifecycle events, especially expired events.
const actionQueueCapacity = 4096

type dispatchItem struct {
	event    tracker.AttackEvent
	rebreach bool
	attackID int
	done     chan struct{}
}

// Enqueue accepts events for the entire process lifetime, including after Drain.
// Callers hand over an immutable event snapshot. No dispatcher call may wait on
// the tracker: a full queue can block a producer while it holds the tracker lock.
func (e *Engine) Enqueue(event tracker.AttackEvent) {
	e.enqueue(dispatchItem{event: event})
}

func (e *Engine) EnqueueRebreach(attackDBID int) {
	e.enqueue(dispatchItem{rebreach: true, attackID: attackDBID})
}

func (e *Engine) enqueue(item dispatchItem) {
	select {
	case e.queue <- item:
	default:
		metrics.ActionQueueEvents.WithLabelValues("full").Inc()
		log.Printf("action: queue full; waiting for dispatcher capacity")
		e.queue <- item
	}
}

// Start is independent of detection cancellation. Production never stops intake.
func (e *Engine) Start() {
	e.startOnce.Do(func() {
		go func() {
			defer close(e.dispatchDone)
			for {
				select {
				case <-e.testStop:
					return
				default:
				}
				select {
				case <-e.testStop:
					return
				case item := <-e.queue:
					if item.done != nil {
						close(item.done)
					} else if item.rebreach {
						e.CancelDelaysForAttack(item.attackID)
					} else {
						e.HandleEvent(item.event)
					}
				}
			}
		}()
	})
}

// Drain waits for a FIFO marker, not asynchronous actions or later producers.
// One timer bounds both queue insertion and marker processing; callers share no
// deadline or lock. A timeout never changes event acceptance.
func (e *Engine) Drain(limit time.Duration) {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	if !e.drain(timer.C) {
		metrics.ActionQueueEvents.WithLabelValues("drain_timeout").Inc()
		log.Printf("action: queue drain timed out after %s", limit)
	}
}

func (e *Engine) drain(deadline <-chan time.Time) bool {
	done := make(chan struct{})
	select {
	case e.queue <- dispatchItem{done: done}:
	case <-deadline:
		return false
	}
	select {
	case <-done:
		return true
	case <-deadline:
		return false
	}
}

type lookupFailure struct {
	act    store.ResponseAction
	detail string
}

// Only the synchronous dispatcher may access this state. Workers receive
// snapshots so that later actions can still populate the flow cache.
type eventDispatch struct {
	engine          *Engine
	event           tracker.AttackEvent
	ended           bool
	response        *store.Response
	prefix          string
	fa              *FlowAnalysis
	faLoaded        bool
	firstMatchTypes map[string]bool
	deadline        time.Time
	retryFailed     bool
	retrySpent      time.Duration
	lookupFailures  []lookupFailure
}

// HandleEvent is the callback wired to AttackTracker.
// It evaluates preconditions and executes matching actions.
func (e *Engine) HandleEvent(event tracker.AttackEvent) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	attack := event.Attack
	if attack == nil || event.DBID == 0 {
		return
	}
	ended := event.Type == "expired" || event.Type == "evicted"
	sweepPending := ended
	startSweep := func() {
		if sweepPending {
			sweepPending = false
			go e.sweepEndedAttack(event.DBID)
		}
	}
	defer startSweep()

	resp, actions := e.eventResponse(ctx, event)
	if resp == nil {
		return
	}
	d := eventDispatch{
		engine:          e,
		event:           event,
		ended:           ended,
		response:        resp,
		prefix:          e.eventPrefix(ctx, attack),
		firstMatchTypes: make(map[string]bool),
	}
	d.deadline, _ = ctx.Deadline()
	for _, act := range actions {
		dedup, ok := d.checkLifecycle(ctx, act)
		if !ok || !d.passesDispatchGates(ctx, act) {
			continue
		}
		e.startAction(event, ended, act, d.actionFlow(ctx, act), dedup)
	}

	go e.sendGlobalWebhooks(event)
	startSweep()
	d.writeLookupFailures()
}

func (e *Engine) eventResponse(ctx context.Context, event tracker.AttackEvent) (*store.Response, []store.ResponseAction) {
	attack := event.Attack
	// Outbound attacks must never inherit the inbound template's response.
	var responseID int
	if attack.ResponseID != nil {
		responseID = *attack.ResponseID
	}
	if responseID == 0 && attack.PrefixID != nil && attack.Direction != "sends" {
		if p, err := e.store.Prefixes().Get(ctx, *attack.PrefixID); err == nil && p.ThresholdTemplateID != nil {
			if tmpl, err := e.store.ThresholdTemplates().Get(ctx, *p.ThresholdTemplateID); err == nil && tmpl.ResponseID != nil {
				responseID = *tmpl.ResponseID
			}
		}
	}
	if responseID == 0 {
		// No response configured — still send to global webhooks
		go e.sendGlobalWebhooks(event)
		return nil, nil
	}

	// Check if response is enabled — disabled response = record attack but skip all actions
	resp, err := e.store.Responses().Get(ctx, responseID)
	if err != nil || !resp.Enabled {
		go e.sendGlobalWebhooks(event)
		return nil, nil
	}

	// Load response actions
	actions, err := e.store.Responses().ListActions(ctx, responseID)
	if err != nil {
		log.Printf("action: list actions for response %d: %v", responseID, err)
		return nil, nil
	}
	return resp, actions
}

func (e *Engine) eventPrefix(ctx context.Context, attack *store.Attack) string {
	prefixStr := attack.DstIP
	if attack.PrefixID != nil {
		if p, err := e.store.Prefixes().Get(ctx, *attack.PrefixID); err == nil {
			prefixStr = p.Prefix
		}
	}
	return prefixStr
}

func (d *eventDispatch) flowAnalysis(ctx context.Context) *FlowAnalysis {
	if !d.faLoaded {
		d.faLoaded = true
		d.fa = analyzeFlows(ctx, d.engine.store, d.event.Attack)
	}
	return d.fa
}

func (d *eventDispatch) actionFlow(ctx context.Context, act store.ResponseAction) *FlowAnalysis {
	if d.faLoaded || actionNeedsFlowData(act) {
		return d.flowAnalysis(ctx)
	}
	return nil
}

func (d *eventDispatch) passesPreconditions(ctx context.Context, act store.ResponseAction) bool {
	e, event, attack := d.engine, d.event, d.event.Attack
	structured, err := e.store.Preconditions().List(ctx, act.ID)
	if err != nil && !d.ended && !d.retryFailed && d.retrySpent < time.Second && time.Until(d.deadline) >= 5*time.Second {
		firstErr := err
		start := time.Now()
		retryCtx, stop := context.WithTimeout(ctx, min(500*time.Millisecond, time.Second-d.retrySpent))
		structured, err = e.store.Preconditions().List(retryCtx, act.ID)
		stop()
		d.retrySpent += time.Since(start)
		if err != nil {
			d.retryFailed = true
			err = fmt.Errorf("%w (first attempt: %w)", err, firstErr)
		}
	}
	if err != nil {
		metrics.PreconditionLookupErrors.Inc()
		// The end sweep cannot preserve hold times or release announcing routes.
		if d.ended && (act.ActionType == store.ActionTypeBGP || act.ActionType == store.ActionTypeXDrop) {
			log.Printf("ERROR action: preconditions lookup action=%d attack=%d: %v; falling back to legacy preconditions", act.ID, attack.ID, err)
			structured = nil
		} else {
			log.Printf("ERROR action: preconditions lookup action=%d attack=%d: %v", act.ID, attack.ID, err)
			if e.canReserveFirstMatch(ctx, event, act, d.ended) {
				d.firstMatchTypes[act.ActionType] = true
			}
			detail := "precondition lookup failed"
			var state interface{ SQLState() string }
			if errors.As(err, &state) {
				if code := state.SQLState(); sqlStateCode.MatchString(code) {
					detail += " (SQLSTATE " + code + ")"
				}
			}
			d.lookupFailures = append(d.lookupFailures, lookupFailure{act, detail})
			return false
		}
	}
	getFA := func() *FlowAnalysis { return d.flowAnalysis(ctx) }
	if ok, reason := checkAllPreconditions(structured, act, attack, d.prefix, getFA); !ok {
		writeSkipLog(ctx, e.store, event.DBID, act, d.response.Name, "", SkipReasonPreconditionNotMatched, reason)
		return false
	}
	return true
}

func (d *eventDispatch) checkLifecycle(ctx context.Context, act store.ResponseAction) (*onceKey, bool) {
	if !act.Enabled {
		return nil, false
	}
	if act.TriggerPhase == "" {
		return d.checkLegacyPolicy(ctx, act)
	}

	e, event := d.engine, d.event
	var dedup *onceKey
	// The tracker emits no periodic events after expiry.
	if act.TriggerPhase == store.TriggerPhaseOnExpired && act.RunMode != store.RunModeOnce && act.RunMode != "" {
		return nil, false
	}
	if !phaseMatchesEvent(act.TriggerPhase, event.Type) {
		return nil, false
	}
	if event.Type == "updated" && act.RunMode == store.RunModeOnce {
		return nil, false
	}
	// Retry checks for prior success before preconditions. Once checks afterward.
	if act.TriggerPhase == store.TriggerPhaseOnDetected && act.RunMode == store.RunModeRetryUntilSuccess {
		k := onceKey{event.DBID, act.ID, act.TriggerPhase}
		busy := e.onceInFlight(k)
		if alreadyExecutedV2(ctx, e.store, event.DBID, act.ID, act.TriggerPhase) {
			writeSkipLog(ctx, e.store, event.DBID, act, d.response.Name, "", SkipReasonAlreadyExecuted, "retry_until_success: prior success found")
			return nil, false
		}
		if busy {
			writeSkipLog(ctx, e.store, event.DBID, act, d.response.Name, "", SkipReasonAlreadyExecuted, "retry_until_success: prior attempt in flight")
			return nil, false
		}
		dedup = &k
	}
	if !d.passesPreconditions(ctx, act) {
		return nil, false
	}
	if act.RunMode == store.RunModeOnce {
		k := onceKey{event.DBID, act.ID, act.TriggerPhase}
		// Snapshot before querying: a prior action may finish during the query.
		busy := e.onceInFlight(k)
		if alreadyExecutedV2(ctx, e.store, event.DBID, act.ID, act.TriggerPhase) {
			writeSkipLog(ctx, e.store, event.DBID, act, d.response.Name, "", SkipReasonAlreadyExecuted, "run_mode=once: already executed")
			return nil, false
		}
		if busy {
			writeSkipLog(ctx, e.store, event.DBID, act, d.response.Name, "", SkipReasonAlreadyExecuted, "run_mode=once: already dispatched (in flight)")
			return nil, false
		}
		dedup = &k
	}
	return dedup, true
}

func (d *eventDispatch) checkLegacyPolicy(ctx context.Context, act store.ResponseAction) (*onceKey, bool) {
	e, event := d.engine, d.event
	var dedup *onceKey
	if !policyMatchesEvent(act.ExecutionPolicy, event.Type) {
		return nil, false
	}
	if !d.passesPreconditions(ctx, act) {
		return nil, false
	}
	busy := false
	switch act.ExecutionPolicy {
	case "once_on_enter", "once_on_exit", "retry_until_success":
		k := onceKey{event.DBID, act.ID, act.ExecutionPolicy}
		busy = e.onceInFlight(k)
		dedup = &k
	}
	if shouldSkip(ctx, e.store, event.DBID, act.ID, act.ExecutionPolicy) {
		writeSkipLog(ctx, e.store, event.DBID, act, d.response.Name, "", SkipReasonAlreadyExecuted, "legacy execution_policy: already matched")
		return nil, false
	}
	if busy {
		writeSkipLog(ctx, e.store, event.DBID, act, d.response.Name, "", SkipReasonAlreadyExecuted, "legacy execution_policy: already dispatched (in flight)")
		return nil, false
	}
	return dedup, true
}

func (d *eventDispatch) passesDispatchGates(ctx context.Context, act store.ResponseAction) bool {
	e, event, attack := d.engine, d.event, d.event.Attack
	if (act.ActionType == store.ActionTypeXDropAPI || act.ActionType == store.ActionTypeXDrop) && e.mode != "auto" {
		writeSkipLog(ctx, e.store, event.DBID, act, d.response.Name, "", SkipReasonModeObserve, "action_engine.mode=observe")
		return false
	}

	// Manual actions must not reserve a first-match slot.
	if act.Execution == store.ExecutionManual {
		return false
	}

	if attack.Direction == "sends" && (act.ActionType == store.ActionTypeXDrop || act.ActionType == store.ActionTypeBGP) && !d.ended {
		writeSkipLog(ctx, e.store, event.DBID, act, d.response.Name, "", SkipReasonOutboundBlockForbidden,
			"direction=sends: xDrop/BGP would block the internal source host")
		return false
	}

	// Only otherwise eligible actions compete for the slot. A decoder
	// rejection still consumes it and is logged before HandleEvent returns.
	if act.ActionType != store.ActionTypeWebhook && d.firstMatchTypes[act.ActionType] {
		writeSkipLog(ctx, e.store, event.DBID, act, d.response.Name, "", SkipReasonFirstMatchSuppressed, "")
		return false
	}

	if act.ActionType != store.ActionTypeWebhook {
		d.firstMatchTypes[act.ActionType] = true
	}

	if act.ActionType == store.ActionTypeXDrop && !IsXDropCompatibleDecoder(attack.DecoderFamily) {
		writeSkipLog(ctx, e.store, event.DBID, act, d.response.Name, "",
			SkipReasonDecoderNotSupported,
			fmt.Sprintf("decoder=%s is an L3 aggregate; xDrop is L4-only. Use BGP null-route for this attack class.",
				attack.DecoderFamily))
		return false
	}
	return true
}

func (e *Engine) startAction(event tracker.AttackEvent, ended bool, act store.ResponseAction, flowData *FlowAnalysis, dedup *onceKey) {
	actCtx, actCancel := context.WithTimeout(context.Background(), 30*time.Second)
	if ended {
		e.endAction(event.DBID, 1)
	}
	if dedup != nil {
		e.onceAction(*dedup, 1)
	}
	go func(a store.ResponseAction, fd *FlowAnalysis, k *onceKey) {
		defer actCancel()
		if k != nil {
			// Release only after executeAction has written its execution log.
			defer e.onceAction(*k, -1)
		}
		if ended {
			defer e.endAction(event.DBID, -1)
		}
		e.executeAction(actCtx, event, a, fd)
	}(act, flowData, dedup)
}

func (d *eventDispatch) writeLookupFailures() {
	// Slow log writes must not delay dispatch or shift the start of a hold period.
	if len(d.lookupFailures) > 0 {
		logCtx, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		for _, failure := range d.lookupFailures {
			writeSkipLog(logCtx, d.engine.store, d.event.DBID, failure.act, d.response.Name, "", SkipReasonPreconditionLookupFailed, failure.detail)
		}
	}
}

// phaseMatchesEvent checks if a v2 trigger_phase + run_mode matches the tracker event type.
func phaseMatchesEvent(phase, eventType string) bool {
	switch phase {
	case store.TriggerPhaseOnDetected:
		// confirmed/type_upgrade = attack just started → once/periodic/retry all fire
		// updated = periodic 5min tick → only periodic/retry fire (handled by run_mode check in caller)
		return eventType == "confirmed" || eventType == "type_upgrade" || eventType == "updated"
	case store.TriggerPhaseOnExpired:
		return eventType == "expired" || eventType == "evicted"
	}
	return false
}

// alreadyExecutedV2 checks action_execution_log for v2 idempotency.
func alreadyExecutedV2(ctx context.Context, s store.Store, attackID, actionID int, triggerPhase string) bool {
	done, err := s.ActionExecLog().AllTargetsDone(ctx, attackID, actionID, triggerPhase)
	return err == nil && done
}

func policyMatchesEvent(policy, eventType string) bool {
	switch policy {
	case "once_on_enter":
		return eventType == "confirmed" || eventType == "type_upgrade"
	case "periodic":
		return eventType == "confirmed" || eventType == "updated" || eventType == "type_upgrade"
	case "retry_until_success":
		return eventType == "confirmed" || eventType == "type_upgrade"
	case "once_on_exit":
		return eventType == "expired" || eventType == "evicted"
	}
	return false
}

var sqlStateCode = regexp.MustCompile(`^[0-9A-Z]{5}$`)

// After a lookup failure, reserve only a slot the action could have reached.
// The v2 retry_until_success gate has already run before the lookup.
func (e *Engine) canReserveFirstMatch(ctx context.Context, event tracker.AttackEvent, act store.ResponseAction, ended bool) bool {
	if act.ActionType == store.ActionTypeWebhook || act.Execution == store.ExecutionManual {
		return false
	}
	if (act.ActionType == store.ActionTypeXDrop || act.ActionType == store.ActionTypeXDropAPI) && e.mode != "auto" {
		return false
	}
	if !ended && event.Attack.Direction == "sends" && (act.ActionType == store.ActionTypeXDrop || act.ActionType == store.ActionTypeBGP) {
		return false
	}
	if act.TriggerPhase != "" {
		if act.RunMode != store.RunModeOnce {
			return true
		}
		return !e.onceInFlight(onceKey{event.DBID, act.ID, act.TriggerPhase}) &&
			!alreadyExecutedV2(ctx, e.store, event.DBID, act.ID, act.TriggerPhase)
	}
	switch act.ExecutionPolicy {
	case "once_on_enter", "once_on_exit", "retry_until_success":
		return !e.onceInFlight(onceKey{event.DBID, act.ID, act.ExecutionPolicy}) &&
			!shouldSkip(ctx, e.store, event.DBID, act.ID, act.ExecutionPolicy)
	}
	return true
}

// shouldSkip checks ActionsLog and ActionExecLog for idempotency.
func shouldSkip(ctx context.Context, s store.Store, attackID, actionID int, policy string) bool {
	// Check legacy ActionsLog
	existing, err := s.ActionsLog().FindByAttackAndAction(ctx, attackID, actionID)
	if err == nil && existing != nil {
		switch policy {
		case "once_on_enter", "once_on_exit":
			if existing.Status == "success" {
				return true
			}
		case "retry_until_success":
			if existing.Status == "success" {
				return true
			}
		}
	}

	// Check new ActionExecLog (v2)
	triggerPhase := ""
	switch policy {
	case "once_on_enter":
		triggerPhase = store.TriggerPhaseOnDetected
	case "once_on_exit":
		triggerPhase = store.TriggerPhaseOnExpired
	}
	if triggerPhase != "" {
		done, err := s.ActionExecLog().AllTargetsDone(ctx, attackID, actionID, triggerPhase)
		if err == nil && done {
			return true
		}
	}

	return false
}
