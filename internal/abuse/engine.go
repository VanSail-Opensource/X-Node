package abuse

import (
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

var allowedTier1Ports = map[int]bool{
	80: true, 443: true, 53: true, 853: true,
}

type userEvalState struct {
	window       *userWindow
	score        float64
	tier         uint8
	pendingUp    uint8
	pendingSince time.Time
	downSince    time.Time
	tier3Times   []time.Time
	banUntil     time.Time
	exemptUntil  time.Time
	lastEval     time.Time
	snapshot     protocol.AbuseBreakdownSnapshot
}

// Engine evaluates per-user behavioral risk, emits tier transitions immediately,
// maintains bounded breakdown snapshots, and applies the global drift breaker.
type Engine struct {
	mu           sync.RWMutex
	policy       protocol.AbusePolicy
	key          hashKey
	users        map[int]*userEvalState
	driftTripped bool
	onTransition func(protocol.AbuseTierTransition)
	onDrift      func(protocol.AbuseModelDrift)
	onTierChange func(userID int, scoreBps uint16, tier uint8)
	onBan        func(userID int, until time.Time)
	isolateReady atomic.Bool
}

func New(policy protocol.AbusePolicy) *Engine {
	if policy.Mode == "" {
		policy = protocol.DefaultAbusePolicy()
	}
	return &Engine{
		policy: policy,
		key:    newHashKey(),
		users:  map[int]*userEvalState{},
	}
}

func (e *Engine) SetCallbacks(
	onTransition func(protocol.AbuseTierTransition),
	onDrift func(protocol.AbuseModelDrift),
	onTierChange func(userID int, scoreBps uint16, tier uint8),
	onBan func(userID int, until time.Time),
) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.onTransition = onTransition
	e.onDrift = onDrift
	e.onTierChange = onTierChange
	e.onBan = onBan
}

func (e *Engine) SetIsolateReady(ready bool) { e.isolateReady.Store(ready) }

func (e *Engine) UpdatePolicy(next protocol.AbusePolicy) error {
	if err := next.Validate(); err != nil {
		return err
	}
	e.mu.Lock()
	e.policy = next
	e.mu.Unlock()
	return nil
}

func (e *Engine) Policy() protocol.AbusePolicy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.policy
}

func (e *Engine) Observe(obs Observation) {
	e.mu.RLock()
	policy := e.policy
	if policy.Mode != protocol.FeatureModeOn || obs.UserID <= 0 {
		e.mu.RUnlock()
		return
	}
	st := e.users[obs.UserID]
	key := e.key
	e.mu.RUnlock()
	if st == nil {
		e.mu.Lock()
		st = e.users[obs.UserID]
		if st == nil {
			st = &userEvalState{window: &userWindow{}}
			e.users[obs.UserID] = st
		}
		e.mu.Unlock()
	}
	st.window.record(obs, key, policy.P2PMode == protocol.P2PModeAllow)
}

// Evaluate computes risk scores and tier transitions for all active users.
func (e *Engine) Evaluate(now time.Time, activeConnsFn func(int) int) (protocol.AbuseSummary, map[int]protocol.UserAbuseStatus) {
	e.mu.Lock()
	policy := e.policy
	var transitions []protocol.AbuseTierTransition
	var tierUpdates []struct {
		id    int
		score uint16
		tier  uint8
	}
	var bans []struct {
		id    int
		until time.Time
	}
	summary := protocol.AbuseSummary{PolicyVersion: policy.PolicyVersion, Mode: policy.Mode}
	statuses := map[int]protocol.UserAbuseStatus{}

	activeUsers := 0
	tier2Plus := 0
	for id, st := range e.users {
		st.window.mu.Lock()
		lastSeen := st.window.lastSeen
		st.window.mu.Unlock()
		if !lastSeen.IsZero() && now.Sub(lastSeen) > idleEvictAfter && st.tier == 0 {
			delete(e.users, id)
			continue
		}
		activeConns := 0
		if activeConnsFn != nil {
			activeConns = activeConnsFn(id)
		}
		if policy.Mode != protocol.FeatureModeOn || (!st.exemptUntil.IsZero() && now.Before(st.exemptUntil)) {
			summary.TierCounts[0]++
			continue
		}
		activeUsers++
		w := st.window.aggregateFast(now, activeConns, policy.MinSampleAttempts)
		dt := float64(max(1, policy.EvalIntervalSeconds))
		if !st.lastEval.IsZero() {
			if delta := now.Sub(st.lastEval).Seconds(); delta > 0.1 && delta < 300 {
				dt = delta
			}
		}
		prevScore := st.score
		res := evaluateModel(policy, w, activeConns, prevScore, dt)
		st.score = res.score
		st.lastEval = now
		st.snapshot = protocol.AbuseBreakdownSnapshot{
			Active: true, UserID: id,
			Raw: protocol.AbuseRawFeatures{
				UniqueIPs: w.uniqueIPs, UniquePorts: w.uniquePorts, RiskPortHits: w.riskPortHits,
				ShortConnRatio: w.shortConnRatio, DialFailRatio: w.dialFailRatio, NoSNIRatio: w.noSNIRatio,
				ConnRate: w.connRate, ActiveConns: activeConns, UploadRatio: w.uploadRatio,
			},
			SampleAttempts: w.attempts, Phi: res.phi, Interactions: res.interactions,
			Logit: res.logit, Gamma: res.gamma, RInst: res.rInst,
			ScorePrev: prevScore, ScoreCurr: res.score, ScoreBps: res.scoreBps,
			AlphaUsed: res.alphaUsed, DeltaTSeconds: dt,
			Tier: st.tier, HardRuleTriggered: res.hardRule,
			PolicyVersion: policy.PolicyVersion, EvaluatedAt: now.UTC(),
		}
		if nextTier, action := e.stepTier(st, policy, res, now, e.driftTripped); nextTier != st.tier {
			old := st.tier
			st.tier = nextTier
			st.snapshot.Tier = nextTier
			dir := protocol.DirectionEscalate
			if nextTier < old {
				dir = protocol.DirectionDeescalate
			}
			if nextTier == 3 {
				st.tier3Times = append(st.tier3Times, now)
			}
			if nextTier == 4 {
				st.banUntil = now.Add(time.Duration(policy.Durations.Tier4BanSeconds) * time.Second)
				bans = append(bans, struct {
					id    int
					until time.Time
				}{id: id, until: st.banUntil})
			}
			transitions = append(transitions, protocol.AbuseTierTransition{
				Event: protocol.AbuseTierEventType, UserID: id, Direction: dir,
				FromTier: old, ToTier: nextTier, ScoreBps: res.scoreBps,
				HardRule: res.hardRule, ActionSummary: action,
				PolicyVersion: policy.PolicyVersion, OccurredAt: now.UTC(),
			})
		}
		if st.tier >= 2 {
			tier2Plus++
		}
		summary.TierCounts[min(int(st.tier), 4)]++
		if res.scoreBps != 0 || st.tier != 0 {
			statuses[id] = protocol.UserAbuseStatus{ScoreBps: res.scoreBps, Tier: st.tier}
		}
		tierUpdates = append(tierUpdates, struct {
			id    int
			score uint16
			tier  uint8
		}{id: id, score: res.scoreBps, tier: st.tier})
	}
	var driftEvent *protocol.AbuseModelDrift
	minDriftCount := max(5, int(math.Ceil(policy.DriftRatio*float64(activeUsers))))
	trippedNow := activeUsers >= policy.DriftMinUsers && tier2Plus >= minDriftCount
	if trippedNow != e.driftTripped {
		e.driftTripped = trippedNow
		driftEvent = &protocol.AbuseModelDrift{
			Tripped: trippedNow, ActiveUsers: activeUsers, Tier2Plus: tier2Plus,
			PolicyVersion: policy.PolicyVersion, OccurredAt: now.UTC(),
		}
	}
	summary.DriftTripped = e.driftTripped
	onTrans, onDrift, onTier, onBan := e.onTransition, e.onDrift, e.onTierChange, e.onBan
	e.mu.Unlock()

	if onTier != nil {
		for _, u := range tierUpdates {
			onTier(u.id, u.score, u.tier)
		}
	}
	if onBan != nil {
		for _, b := range bans {
			onBan(b.id, b.until)
		}
	}
	if onTrans != nil {
		for _, tr := range transitions {
			onTrans(tr)
		}
	}
	if onDrift != nil && driftEvent != nil {
		onDrift(*driftEvent)
	}
	return summary, statuses
}

func (e *Engine) stepTier(st *userEvalState, p protocol.AbusePolicy, res evalResult, now time.Time, drift bool) (uint8, string) {
	if st.tier == 4 && !st.banUntil.IsZero() && now.After(st.banUntil) {
		st.banUntil = time.Time{}
		return 2, "Ban expired; stepped down to Tier 2 isolation"
	}
	// Hard rules are never suppressed by the global model drift breaker.
	if res.hardRule != "" && st.tier < 3 {
		return 3, "Hard rule triggered: " + res.hardRule
	}
	// 3x Tier 3 entries within 1 hour escalates to Tier 4 ban.
	cutoff := now.Add(-time.Hour)
	kept := st.tier3Times[:0]
	for _, ts := range st.tier3Times {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	st.tier3Times = kept
	if len(st.tier3Times) >= 3 && st.tier < 4 {
		return 4, "Repeated Tier 3 escalations within 1 hour"
	}
	targetUp, upDur := uint8(0), 0
	switch {
	case res.score >= p.Thresholds.Tier4Up && !drift:
		targetUp, upDur = 4, p.Durations.Tier4UpSeconds
	case res.score >= p.Thresholds.Tier3Up && !drift:
		targetUp, upDur = 3, p.Durations.Tier3UpSeconds
	case res.score >= p.Thresholds.Tier2Up && !drift:
		targetUp, upDur = 2, p.Durations.Tier2UpSeconds
	case res.score >= p.Thresholds.Tier1Up:
		targetUp, upDur = 1, p.Durations.Tier1UpSeconds
	}
	if targetUp > st.tier {
		st.downSince = time.Time{}
		if st.pendingUp != targetUp {
			st.pendingUp = targetUp
			st.pendingSince = now
		}
		if now.Sub(st.pendingSince) >= time.Duration(upDur)*time.Second {
			st.pendingUp = 0
			return targetUp, tierActionSummary(targetUp)
		}
		return st.tier, ""
	}
	st.pendingUp = 0
	// Hysteresis de-escalation.
	downThreshold, downDur := 0.0, 0
	switch st.tier {
	case 3:
		downThreshold, downDur = p.Thresholds.Tier3Down, p.Durations.Tier3DownSeconds
	case 2:
		downThreshold, downDur = p.Thresholds.Tier2Down, p.Durations.Tier2DownSeconds
	case 1:
		downThreshold, downDur = p.Thresholds.Tier1Down, p.Durations.Tier1DownSeconds
	default:
		return st.tier, ""
	}
	if res.score < downThreshold {
		if st.downSince.IsZero() {
			st.downSince = now
		}
		if now.Sub(st.downSince) >= time.Duration(downDur)*time.Second {
			st.downSince = time.Time{}
			return st.tier - 1, tierActionSummary(st.tier - 1)
		}
	} else {
		st.downSince = time.Time{}
	}
	return st.tier, ""
}

func tierActionSummary(tier uint8) string {
	switch tier {
	case 0:
		return "Restored default direct routing"
	case 1:
		return "No-SNI and non-standard ports routed to isolation outbound"
	case 2:
		return "All traffic routed to isolation outbound; admission capped at 15 conn/s"
	case 3:
		return "Bare IP and non-standard ports blocked; admission capped at 5 conn/s"
	case 4:
		return "Temporary ban enforced for 3600s and active connections dropped"
	default:
		return ""
	}
}

func (e *Engine) Inspect(userID int) protocol.AbuseBreakdownSnapshot {
	e.mu.RLock()
	defer e.mu.RUnlock()
	st := e.users[userID]
	if st == nil {
		return protocol.AbuseBreakdownSnapshot{Active: false, UserID: userID, PolicyVersion: e.policy.PolicyVersion}
	}
	return st.snapshot
}

func (e *Engine) Override(args protocol.AbuseOverrideArgs, now time.Time) {
	e.mu.Lock()
	st := e.users[args.UserID]
	if st == nil {
		st = &userEvalState{window: &userWindow{}}
		e.users[args.UserID] = st
	}
	old := st.tier
	var transition *protocol.AbuseTierTransition
	switch args.Action {
	case protocol.AbuseOverrideExempt:
		dur := time.Duration(max(60, args.DurationSeconds)) * time.Second
		st.exemptUntil = now.Add(dur)
		st.tier = 0
		st.banUntil = time.Time{}
	case protocol.AbuseOverrideDeescalate, protocol.AbuseOverrideUnban, protocol.AbuseOverrideReset:
		st.tier = 0
		st.score = 0
		st.banUntil = time.Time{}
		st.pendingUp = 0
		st.downSince = time.Time{}
		st.tier3Times = nil
	}
	if old != st.tier {
		transition = &protocol.AbuseTierTransition{
			Event: protocol.AbuseTierEventType, UserID: args.UserID,
			Direction: protocol.DirectionDeescalate, FromTier: old, ToTier: st.tier,
			ScoreBps: uint16(st.score * 10000), ActionSummary: "Admin override: " + args.Action,
			PolicyVersion: e.policy.PolicyVersion, OccurredAt: now.UTC(),
		}
	}
	onTrans, onTier := e.onTransition, e.onTierChange
	scoreBps := uint16(st.score * 10000)
	tier := st.tier
	e.mu.Unlock()
	if onTier != nil {
		onTier(args.UserID, scoreBps, tier)
	}
	if onTrans != nil && transition != nil {
		onTrans(*transition)
	}
}

// CheckOutbound returns (overrideTag, shouldBlock) for TCP/UDP flows.
// It never overrides explicit block or _xnode_* internal tags, and blocks SMTP 25 by default.
func (e *Engine) CheckOutbound(userID int, tag, destIP string, destPort int, network string, hasSNI bool) (string, bool) {
	e.mu.RLock()
	policy := e.policy
	st := e.users[userID]
	var tier uint8
	if st != nil && (st.exemptUntil.IsZero() || time.Now().After(st.exemptUntil)) {
		tier = st.tier
	}
	e.mu.RUnlock()

	if policy.BlockSMTPPort && network == "tcp" && destPort == 25 {
		return "", true
	}
	if policy.Mode != protocol.FeatureModeOn || tier == 0 {
		return "", false
	}
	isoReady := e.isolateReady.Load()
	switch tier {
	case 1:
		if !hasSNI || !allowedTier1Ports[destPort] {
			if isoReady && policy.IsolationOutbound != "" {
				return policy.IsolationOutbound, false
			}
			// Tier 1 fails open to direct when isolation outbound is unavailable.
		}
	case 2:
		if !isoReady || policy.IsolationOutbound == "" {
			return "", false // Fail open on routing when isolation outbound is unconfigured; admission rate limits remain active.
		}
		return policy.IsolationOutbound, false
	case 3:
		if !hasSNI || !allowedTier1Ports[destPort] {
			return "", true
		}
		if !isoReady || policy.IsolationOutbound == "" {
			return "", false // Fail open for allowed ports when isolation outbound is unavailable.
		}
		return policy.IsolationOutbound, false
	default:
		return "", true
	}
	return "", false
}
