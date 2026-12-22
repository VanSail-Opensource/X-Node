//go:build linux

package netfp

import (
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/cilium/ebpf"
)

type adaptiveMaps struct {
	mu           sync.Mutex
	inboundPorts *ebpf.Map
	clientFP     *ebpf.Map
	sockFP       *ebpf.Map
	userFP       *ebpf.Map
	userCache    map[int]cachedUserFP
}

type cachedUserFP struct {
	fp        AdaptiveFP
	updatedAt time.Time
}

var globalAdaptive adaptiveMaps

func initAdaptiveMapsLocked(coll *ebpf.Collection) {
	globalAdaptive.mu.Lock()
	defer globalAdaptive.mu.Unlock()
	globalAdaptive.inboundPorts = coll.Maps[tcxMapInboundPorts]
	globalAdaptive.clientFP = coll.Maps[tcxMapClientFP]
	globalAdaptive.sockFP = coll.Maps[tcxMapSockFP]
	globalAdaptive.userFP = coll.Maps[tcxMapUserFP]
	if globalAdaptive.userCache == nil {
		globalAdaptive.userCache = make(map[int]cachedUserFP)
	}
}

func clearAdaptiveMapsLocked() {
	globalAdaptive.mu.Lock()
	defer globalAdaptive.mu.Unlock()
	globalAdaptive.inboundPorts = nil
	globalAdaptive.clientFP = nil
	globalAdaptive.sockFP = nil
	globalAdaptive.userFP = nil
}

// SetInboundPorts replaces the set of TCP listening ports inspected by ingress
// adaptive SYN capture so SSH and unrelated probes are never recorded.
func SetInboundPorts(ports []uint16) error {
	globalAdaptive.mu.Lock()
	m := globalAdaptive.inboundPorts
	globalAdaptive.mu.Unlock()
	if m == nil {
		return nil
	}
	want := make(map[uint16]bool, len(ports))
	for _, p := range ports {
		if p > 0 {
			want[p] = true
			v := uint8(1)
			_ = m.Put(&p, &v)
		}
	}
	iter := m.Iterate()
	var k uint16
	var v uint8
	var stale []uint16
	for iter.Next(&k, &v) {
		if !want[k] {
			stale = append(stale, k)
		}
	}
	for _, sk := range stale {
		_ = m.Delete(&sk)
	}
	return nil
}

// LookupClientFP returns the most recent valid TCP SYN fingerprint observed for
// ip within ClientFPTTLSeconds (10 minutes).
func LookupClientFP(ip netip.Addr) (AdaptiveFP, bool) {
	globalAdaptive.mu.Lock()
	m := globalAdaptive.clientFP
	globalAdaptive.mu.Unlock()
	if m == nil {
		return AdaptiveFP{}, false
	}
	key, ok := makeClientIPKey(ip)
	if !ok {
		return AdaptiveFP{}, false
	}
	var raw [AdaptiveSnapshotBytes]byte
	if err := m.Lookup(&key, &raw); err != nil {
		return AdaptiveFP{}, false
	}
	fp, valid := UnmarshalAdaptiveFP64(raw[:])
	if !valid {
		return AdaptiveFP{}, false
	}
	nowSec := boottimeSeconds()
	if fp.SeenSec > 0 && nowSec > fp.SeenSec && nowSec-fp.SeenSec > ClientFPTTLSeconds {
		return AdaptiveFP{}, false
	}
	return fp, true
}

// BindUserAdaptiveFP stores a relayed client fingerprint snapshot for a reverse-proxy
// member on a terminal node (refreshing SeenSec to the terminal's local boot clock).
func BindUserAdaptiveFP(userID int, fp AdaptiveFP) error {
	if userID <= 0 || !fp.Valid() {
		return errors.New("invalid user adaptive fingerprint")
	}
	fp.SeenSec = boottimeSeconds()
	globalAdaptive.mu.Lock()
	m := globalAdaptive.userFP
	if globalAdaptive.userCache == nil {
		globalAdaptive.userCache = make(map[int]cachedUserFP)
	}
	globalAdaptive.userCache[userID] = cachedUserFP{fp: fp, updatedAt: time.Now()}
	globalAdaptive.mu.Unlock()
	if m == nil {
		return nil
	}
	k := uint32(userID)
	raw := fp.MarshalBinary64()
	return m.Put(&k, &raw)
}

// LookupUserAdaptiveFP fetches a non-expired relayed snapshot for a terminal user.
func LookupUserAdaptiveFP(userID int) (AdaptiveFP, bool) {
	if userID <= 0 {
		return AdaptiveFP{}, false
	}
	globalAdaptive.mu.Lock()
	cached, ok := globalAdaptive.userCache[userID]
	m := globalAdaptive.userFP
	globalAdaptive.mu.Unlock()
	if ok {
		if time.Since(cached.updatedAt) <= TerminalFPTTLSeconds*time.Second && cached.fp.Valid() {
			return cached.fp, true
		}
		return AdaptiveFP{}, false
	}
	if m == nil {
		return AdaptiveFP{}, false
	}
	k := uint32(userID)
	var raw [AdaptiveSnapshotBytes]byte
	if err := m.Lookup(&k, &raw); err != nil {
		return AdaptiveFP{}, false
	}
	fp, valid := UnmarshalAdaptiveFP64(raw[:])
	if !valid {
		return AdaptiveFP{}, false
	}
	nowSec := boottimeSeconds()
	if fp.SeenSec > 0 && nowSec > fp.SeenSec && nowSec-fp.SeenSec > TerminalFPTTLSeconds {
		return AdaptiveFP{}, false
	}
	return fp, true
}

// BindSocketAdaptiveFP associates an outbound socket's SO_COOKIE with an AdaptiveFP.
func BindSocketAdaptiveFP(cookie uint64, fp AdaptiveFP) error {
	if cookie == 0 || !fp.Valid() {
		return errors.New("invalid socket adaptive fingerprint")
	}
	globalAdaptive.mu.Lock()
	m := globalAdaptive.sockFP
	globalAdaptive.mu.Unlock()
	if m == nil {
		return errors.New("adaptive sock map unavailable")
	}
	raw := fp.MarshalBinary64()
	return m.Put(&cookie, &raw)
}
