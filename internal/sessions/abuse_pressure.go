package sessions

import (
	"sort"
	"time"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

const defaultPerUserSoftCap = 4096

// SetAbuseState updates the user's risk score (bps) and enforcement tier atomically.
func (r *Registry) SetAbuseState(userID int, scoreBps uint16, tier uint8) {
	r.mu.RLock()
	u := r.users[userID]
	r.mu.RUnlock()
	if u == nil {
		return
	}
	u.abuseScoreBps.Store(uint32(scoreBps))
	u.abuseTier.Store(uint32(tier))
}

// AbuseTier returns the current enforcement tier (0..4) for userID.
func (r *Registry) AbuseTier(userID int) uint8 {
	r.mu.RLock()
	u := r.users[userID]
	r.mu.RUnlock()
	if u == nil {
		return 0
	}
	return uint8(u.abuseTier.Load())
}

// UserPolicy returns a shallow copy of the active user policy for runtime hooks
// such as outbound fingerprint selection and per-user EIM-NAT tagging.
func (r *Registry) UserPolicy(userID int) (protocol.User, bool) {
	r.mu.RLock()
	u := r.users[userID]
	if u == nil || len(u.policy.InboundTags) == 0 {
		r.mu.RUnlock()
		return protocol.User{}, false
	}
	p := u.policy
	r.mu.RUnlock()
	return p, true
}

// SocketOptions returns the active L1 fingerprint profile and EIM-NAT flag for this lease.
func (l *Lease) SocketOptions() (profile string, eimNAT bool) {
	if l == nil || l.user == nil || l.registry == nil {
		return "", false
	}
	l.registry.mu.RLock()
	profile = l.user.policy.FingerprintProfile
	eimNAT = l.user.policy.EIMNATEnabled
	l.registry.mu.RUnlock()
	return profile, eimNAT
}

// SetPressureLevel updates the circuit-breaker level (0=Normal,1=Yellow,2=Orange,3=Red).
func (r *Registry) SetPressureLevel(level int32) {
	r.pressureLevel.Store(level)
}

// PressureLevel returns the current circuit-breaker level.
func (r *Registry) PressureLevel() int32 {
	return r.pressureLevel.Load()
}

// DrainAllCounters pulls per-lease single-writer counters into user/accounting totals,
// including tracked leases that remain in flight after Close.
func (r *Registry) DrainAllCounters() {
	r.mu.RLock()
	leases := make([]*Lease, 0, len(r.connections)+len(r.inflight))
	seen := make(map[*Lease]bool, len(r.connections)+len(r.inflight))
	for _, l := range r.connections {
		seen[l] = true
		leases = append(leases, l)
	}
	for _, l := range r.inflight {
		if !seen[l] {
			leases = append(leases, l)
		}
	}
	r.mu.RUnlock()
	for _, l := range leases {
		l.drain()
	}
}

// EvictIdleByRisk evicts leases idle longer than idleFor, prioritizing higher abuse tiers.
func (r *Registry) EvictIdleByRisk(idleFor time.Duration, maxEvict int) int {
	if maxEvict <= 0 {
		return 0
	}
	cutoff := time.Now().Add(-idleFor).Unix()
	type candidate struct {
		lease *Lease
		score uint32
		tier  uint32
		last  int64
	}
	r.mu.RLock()
	var candidates []candidate
	for _, l := range r.connections {
		if l.transit {
			continue
		}
		last := l.lastActiveUnix.Load()
		if last <= cutoff {
			candidates = append(candidates, candidate{
				lease: l,
				score: l.user.abuseScoreBps.Load(),
				tier:  l.user.abuseTier.Load(),
				last:  last,
			})
		}
	}
	r.mu.RUnlock()
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].tier != candidates[j].tier {
			return candidates[i].tier > candidates[j].tier
		}
		if candidates[i].score != candidates[j].score {
			return candidates[i].score > candidates[j].score
		}
		return candidates[i].last < candidates[j].last
	})
	if len(candidates) > maxEvict {
		candidates = candidates[:maxEvict]
	}
	for _, c := range candidates {
		c.lease.Close()
	}
	return len(candidates)
}

// admitAbuseRate applies admission-only connection rate and concurrency caps for Tier >= 2.
// Caller must hold r.mu.Lock().
func (r *Registry) admitAbuseRate(u *userState, now time.Time) bool {
	tier := u.abuseTier.Load()
	maxRate, maxConc := 0, 0
	switch {
	case tier >= 3:
		maxRate, maxConc = 5, 16
	case tier == 2:
		maxRate, maxConc = 15, 64
	case r.pressureLevel.Load() >= 2:
		maxRate = 5
	}
	if maxConc > 0 && u.clients >= maxConc {
		return false
	}
	if maxRate <= 0 {
		return true
	}
	cutoff := now.Add(-time.Second)
	kept := u.admissionTimes[:0]
	for _, ts := range u.admissionTimes {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= maxRate {
		u.admissionTimes = kept
		return false
	}
	u.admissionTimes = append(kept, now)
	return true
}

// ActiveClientCount returns the current logical client connection count for a user.
func (r *Registry) ActiveClientCount(userID int) int {
	r.mu.RLock()
	u := r.users[userID]
	var n int
	if u != nil {
		n = u.clients
	}
	r.mu.RUnlock()
	return n
}
