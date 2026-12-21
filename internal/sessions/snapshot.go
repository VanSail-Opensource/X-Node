package sessions

import (
	"maps"
	"sort"
	"time"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

type Summary = protocol.UserMetrics

func (r *Registry) Summary() Summary {
	r.mu.RLock()
	now := time.Now()
	s := Summary{
		Connections:      map[int]int{},
		TotalConnections: map[int]int{},
		Rejections:       maps.Clone(r.rejects),
		Status:           make(map[int]LimitStatus, len(r.users)),
		Rates:            maps.Clone(r.rates),
		Abuse:            make(map[int]protocol.UserAbuseStatus, len(r.users)),
		ActiveIPs:        map[int][]string{},
	}
	r.activityHistory.snapshot(&s)
	for id, u := range r.users {
		score := uint16(u.abuseScoreBps.Load())
		tier := uint8(u.abuseTier.Load())
		if score != 0 || tier != 0 {
			s.Abuse[id] = protocol.UserAbuseStatus{ScoreBps: score, Tier: tier}
		}
		if u.clients > 0 {
			s.TotalConnections[id] = u.clients
		}
		status := LimitStatus{UserID: id}
		switch {
		case r.paused:
			status.Limited = true
			status.Reason = "storage_backpressure"
		case r.resources >= 100000:
			status.Limited = true
			status.Reason = "agent_capacity"
		case len(u.policy.InboundTags) == 0:
			status.Limited = true
			status.Reason = "ineligible"
		case u.policy.ValidUntil != nil && !u.policy.ValidUntil.After(now):
			status.Limited = true
			status.Reason = "expired"
		case r.fences[id] > 0 || r.fences[0] > 0 || r.periodFences[accountingKey{id, u.policy.AccountingPeriod}] > 0:
			status.Limited = true
			status.Reason = "block_new"
		case u.policy.BlockNew:
			status.Limited = true
			status.Reason = "block_new"
		case r.bans[id].After(now):
			status.Limited = true
			status.Reason = "torrent_ban"
		case u.policy.ConnectionLimit > 0 && u.clients >= u.policy.ConnectionLimit:
			status.Limited = true
			status.Reason = "connection_limit"
		case r.pressureLevel.Load() >= 3:
			status.Limited = true
			status.Reason = "resource_pressure"
		case u.abuseTier.Load() >= 4:
			status.Limited = true
			status.Reason = "abuse_ban"
		}
		if status.Scope == "" {
			status.Scope = "new_connection"
		}
		s.Status[id] = status
		if count := r.activeCount(id); count > 0 {
			s.Connections[id] = count
			for ip, count := range r.activity.ips[id] {
				if count > r.closedActivity[id][ip] {
					s.ActiveIPs[id] = append(s.ActiveIPs[id], ip)
				}
			}
		}
	}
	r.mu.RUnlock()
	for _, ips := range s.ActiveIPs {
		sort.Strings(ips)
	}
	if len(s.ActiveIPObservations) > 1 {
		sort.Sort(activityObservations(s.ActiveIPObservations))
	}
	return s
}
func (r *Registry) List(after string, limit int) []Connection {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []Connection
	for id, l := range r.connections {
		if id > after && r.activity.connections[id] {
			out = append(out, l.Info)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
