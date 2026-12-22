package agent

import (
	"math"
	"sync"
	"time"

	"github.com/VanSail-Opensource/X-Node/internal/netfp"
	"github.com/VanSail-Opensource/X-Node/internal/protocol"
	"golang.org/x/time/rate"
)

type telemetryV2State struct {
	mu              sync.Mutex
	seq             uint64
	baseKeyframeSeq uint64
	lastKeyframeAt  time.Time
	forceKeyframe   bool
	lastUsers       map[int]protocol.CompactUserMetrics
	inspectLimiter  *rate.Limiter
}

func newTelemetryV2State() *telemetryV2State {
	return &telemetryV2State{
		forceKeyframe:  true,
		lastUsers:      map[int]protocol.CompactUserMetrics{},
		inspectLimiter: rate.NewLimiter(rate.Limit(20), 20),
	}
}

func (t *telemetryV2State) RequestKeyframe() {
	t.mu.Lock()
	t.forceKeyframe = true
	t.mu.Unlock()
}

func (t *telemetryV2State) AllowInspect() bool {
	return t.inspectLimiter.Allow()
}

// BuildReport converts a full TelemetryReport into a compact_telemetry_v2 frame,
// emitting a Keyframe every 60s (or on reconnect/resync) and Deltas in between.
func (t *telemetryV2State) BuildReport(full protocol.TelemetryReport, now time.Time) protocol.CompactTelemetryReport {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seq++
	isFull := t.forceKeyframe || t.baseKeyframeSeq == 0 || now.Sub(t.lastKeyframeAt) >= protocol.DefaultTelemetryL2Seconds*time.Second
	encoded := protocol.CompactTelemetry(full)
	encoded.Seq = t.seq
	if isFull {
		encoded.Full = true
		encoded.BaseKeyframeSeq = t.seq
		t.baseKeyframeSeq = t.seq
		t.lastKeyframeAt = now
		t.forceKeyframe = false
		next := make(map[int]protocol.CompactUserMetrics, len(encoded.Users))
		for _, u := range encoded.Users {
			next[u.ID] = u
		}
		t.lastUsers = next
		return encoded
	}
	encoded.Full = false
	encoded.BaseKeyframeSeq = t.baseKeyframeSeq
	curr := make(map[int]protocol.CompactUserMetrics, len(encoded.Users))
	delta := make([]protocol.CompactUserMetrics, 0)
	for _, u := range encoded.Users {
		curr[u.ID] = u
		prev, existed := t.lastUsers[u.ID]
		if !existed || userDeltaSignificant(prev, u) {
			delta = append(delta, u)
		}
	}
	for id := range t.lastUsers {
		if _, alive := curr[id]; !alive {
			delta = append(delta, protocol.CompactUserMetrics{ID: id, Offline: true})
		}
	}
	encoded.Users = delta
	t.lastUsers = curr
	return encoded
}

func userDeltaSignificant(prev, cur protocol.CompactUserMetrics) bool {
	if prev.Connections != cur.Connections || prev.TotalConnections != cur.TotalConnections ||
		prev.Limited != cur.Limited || prev.Reason != cur.Reason || prev.Scope != cur.Scope ||
		prev.AbuseTier != cur.AbuseTier {
		return true
	}
	// Abuse score delta >= 0.02 (200 bps).
	diffScore := int(cur.AbuseScoreBps) - int(prev.AbuseScoreBps)
	if diffScore >= 200 || diffScore <= -200 {
		return true
	}
	if (prev.Rate == nil) != (cur.Rate == nil) {
		return true
	}
	if prev.Rate != nil && cur.Rate != nil {
		if rateChanged(prev.Rate.Upload, cur.Rate.Upload) || rateChanged(prev.Rate.Download, cur.Rate.Download) {
			return true
		}
	}
	return false
}

func rateChanged(prev, cur float64) bool {
	if prev == 0 && cur == 0 {
		return false
	}
	base := max(math.Abs(prev), 1.0)
	return math.Abs(cur-prev)/base > 0.05
}

func configEIMEnabled(c protocol.Config) bool {
	if protocol.FeatureEnabled(c.Features, "eim_nat", false) {
		return true
	}
	for _, u := range c.Users {
		if u.EIMNATEnabled {
			return true
		}
	}
	for _, p := range c.ReverseBridgePolicies {
		if p.EIMNATEnabled {
			return true
		}
	}
	return false
}

func configFingerprintEnabled(c protocol.Config) bool {
	for _, u := range c.Users {
		if protocol.NormalizeFingerprintProfile(u.FingerprintProfile) != protocol.FingerprintOff {
			return true
		}
	}
	for _, p := range c.ReverseBridgePolicies {
		if protocol.NormalizeFingerprintProfile(p.FingerprintProfile) != protocol.FingerprintOff {
			return true
		}
	}
	return false
}

func (a *Agent) eimEnabled() bool {
	return configEIMEnabled(a.desired)
}

func (a *Agent) featureRuntimeStates() map[string]protocol.FeatureRuntimeState {
	states := map[string]protocol.FeatureRuntimeState{}
	abuseMode := protocol.FeatureModeOff
	if a.Abuse != nil {
		abuseMode = a.Abuse.Policy().Mode
	}
	states["abuse_engine"] = protocol.FeatureRuntimeState{Mode: abuseMode}
	states["tcx_fingerprint"] = netfp.RuntimeState()
	eimEnabled := a.eimEnabled()
	tcxEIM := netfp.EIMTCXActive()
	if !eimEnabled {
		states["eim_nat"] = protocol.FeatureRuntimeState{Mode: protocol.FeatureModeOff}
	} else if a.Guard != nil {
		st := a.Guard.EIMNATState(true)
		if st.Mode == protocol.FeatureModeOn {
			if !tcxEIM {
				st.Reason = netfp.EIMTCXReason()
			}
			states["eim_nat"] = st
		} else if tcxEIM {
			// Host nftables disabled (accept-all); dual-stack tcx EIM-NAT still enforces mappings & ICMP rewrites.
			states["eim_nat"] = protocol.FeatureRuntimeState{Mode: protocol.FeatureModeOn, Reason: "eim_tcx_only"}
		} else {
			states["eim_nat"] = st
		}
	} else if tcxEIM {
		states["eim_nat"] = protocol.FeatureRuntimeState{Mode: protocol.FeatureModeOn, Reason: "eim_tcx_only"}
	} else {
		states["eim_nat"] = protocol.FeatureRuntimeState{Mode: protocol.FeatureModeOff, Reason: netfp.EIMTCXReason()}
	}
	if a.desired.Warp != nil && a.desired.Warp.Enabled {
		states["warp_outbound"] = protocol.FeatureRuntimeState{Mode: protocol.FeatureModeOn}
	} else {
		states["warp_outbound"] = protocol.FeatureRuntimeState{Mode: protocol.FeatureModeOff, Reason: "warp_unconfigured"}
	}
	if a.Store != nil && a.Store.WAL() != nil {
		states["wal"] = protocol.FeatureRuntimeState{Mode: protocol.FeatureModeOn}
	}
	return states
}
