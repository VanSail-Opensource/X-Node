package agent

import (
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/VanSail-Opensource/X-Node/internal/netfp"
	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

const (
	minReverseFPSyncInterval = 5 * time.Second
	reverseFPRefreshInterval = 10 * time.Minute
)

type reverseFPEntry struct {
	lastIP   netip.Addr
	lastSig  [52]byte
	hasSent  bool
	lastSent time.Time
}

type reverseFPSync struct {
	mu      sync.Mutex
	targets map[int]bool // user IDs that are adaptive AND routed via reverse portal
	all     bool         // true if an unscoped reverse rule forwards all adaptive users
	entries map[int]*reverseFPEntry
}

func newReverseFPSync() *reverseFPSync {
	return &reverseFPSync{
		targets: map[int]bool{},
		entries: map[int]*reverseFPEntry{},
	}
}

func (s *reverseFPSync) configure(cfg protocol.Config) {
	if s == nil {
		return
	}
	reverseTags := map[string]bool{}
	adaptiveUsers := map[int]bool{}
	for _, u := range cfg.Users {
		if protocol.IsAdaptiveFingerprintProfile(u.FingerprintProfile) {
			adaptiveUsers[u.ID] = true
		}
		for _, raw := range u.Credentials {
			var acc struct {
				Reverse *struct {
					Tag string `json:"tag"`
				} `json:"reverse"`
			}
			if json.Unmarshal(raw, &acc) == nil && acc.Reverse != nil && acc.Reverse.Tag != "" {
				reverseTags[acc.Reverse.Tag] = true
			}
		}
	}
	targets := map[int]bool{}
	all := false
	if len(reverseTags) > 0 && len(adaptiveUsers) > 0 {
		var root struct {
			Routing struct {
				Rules []struct {
					OutboundTag string   `json:"outboundTag"`
					User        []string `json:"user"`
				} `json:"rules"`
			} `json:"routing"`
		}
		if json.Unmarshal(cfg.Xray, &root) == nil {
			for _, r := range root.Routing.Rules {
				if !reverseTags[r.OutboundTag] {
					continue
				}
				if len(r.User) == 0 {
					all = true
					for id := range adaptiveUsers {
						targets[id] = true
					}
					continue
				}
				for _, matcher := range r.User {
					if id := parseUserMatcherID(matcher); id > 0 && adaptiveUsers[id] {
						targets[id] = true
					}
				}
			}
		}
	}
	s.mu.Lock()
	s.targets = targets
	s.all = all
	for id := range s.entries {
		if !targets[id] {
			delete(s.entries, id)
		}
	}
	s.mu.Unlock()
}

func (s *reverseFPSync) observe(userID int, ip netip.Addr) {
	if s == nil || userID <= 0 || !ip.IsValid() {
		return
	}
	s.mu.Lock()
	tracked := s.targets[userID]
	if tracked {
		e := s.entries[userID]
		if e == nil {
			e = &reverseFPEntry{}
			s.entries[userID] = e
		}
		e.lastIP = ip.Unmap()
	}
	s.mu.Unlock()
}

func (s *reverseFPSync) flush(now time.Time, send func(protocol.Message, bool) bool) {
	if s == nil || send == nil {
		return
	}
	type candidate struct {
		userID int
		ip     netip.Addr
		sig    [52]byte
		has    bool
	}
	var cands []candidate
	s.mu.Lock()
	for id, e := range s.entries {
		if !e.lastIP.IsValid() {
			continue
		}
		if e.hasSent && now.Sub(e.lastSent) < minReverseFPSyncInterval {
			continue
		}
		cands = append(cands, candidate{userID: id, ip: e.lastIP, sig: e.lastSig, has: e.hasSent})
	}
	s.mu.Unlock()
	for _, c := range cands {
		fp, ok := netfp.LookupClientFP(c.ip)
		if !ok {
			continue
		}
		sig := fp.Signature()
		s.mu.Lock()
		e := s.entries[c.userID]
		if e == nil {
			s.mu.Unlock()
			continue
		}
		changed := !e.hasSent || e.lastSig != sig
		dueRefresh := e.hasSent && now.Sub(e.lastSent) >= reverseFPRefreshInterval
		if !changed && !dueRefresh {
			s.mu.Unlock()
			continue
		}
		e.lastSig = sig
		e.hasSent = true
		e.lastSent = now
		s.mu.Unlock()
		raw := fp.MarshalBinary64()
		report := protocol.AdaptiveFingerprintReport{
			UserID:        c.userID,
			SnapshotBytes: raw[:],
		}
		send(protocol.New(protocol.AdaptiveFingerprintReportType, "", 0, report), false)
	}
}

func (a *Agent) observeAdaptiveClientIP(userID int, ip netip.Addr) {
	a.reverseFP.observe(userID, ip)
}

func parseUserMatcherID(matcher string) int {
	if strings.HasPrefix(matcher, "regexp:") {
		rest, ok := strings.CutPrefix(matcher, "regexp:^user@")
		if !ok {
			return 0
		}
		raw, suffix, hasColon := strings.Cut(rest, ":")
		if !hasColon || strings.ContainsAny(suffix, "|()?") {
			return 0
		}
		id, err := strconv.Atoi(raw)
		if err != nil || id <= 0 {
			return 0
		}
		return id
	}
	if !strings.HasPrefix(matcher, "user@") {
		return 0
	}
	raw, _, _ := strings.Cut(strings.TrimPrefix(matcher, "user@"), ":")
	id, err := strconv.Atoi(raw)
	if err != nil || id <= 0 {
		return 0
	}
	return id
}

func extractInboundPorts(xrayRaw json.RawMessage) []uint16 {
	var root struct {
		Inbounds []struct {
			Port json.RawMessage `json:"port"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(xrayRaw, &root) != nil {
		return nil
	}
	seen := map[uint16]bool{}
	var ports []uint16
	add := func(p int) {
		if p > 0 && p <= 65535 && !seen[uint16(p)] {
			seen[uint16(p)] = true
			ports = append(ports, uint16(p))
		}
	}
	for _, in := range root.Inbounds {
		if len(in.Port) == 0 {
			continue
		}
		var single int
		if json.Unmarshal(in.Port, &single) == nil {
			add(single)
			continue
		}
		var rangeStr string
		if json.Unmarshal(in.Port, &rangeStr) == nil {
			for _, part := range strings.Split(rangeStr, ",") {
				a, b, isRange := strings.Cut(strings.TrimSpace(part), "-")
				lo, err := strconv.Atoi(strings.TrimSpace(a))
				if err != nil {
					continue
				}
				if !isRange {
					add(lo)
					continue
				}
				hi, err := strconv.Atoi(strings.TrimSpace(b))
				if err != nil || hi < lo || hi-lo > 128 {
					continue
				}
				for p := lo; p <= hi; p++ {
					add(p)
				}
			}
		}
	}
	return ports
}
