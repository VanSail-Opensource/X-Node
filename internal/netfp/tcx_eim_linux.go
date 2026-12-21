//go:build linux

package netfp

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

//go:embed tcx_eim_nat.o
var tcxEIMNATELF []byte

const (
	eimEgressProgName  = "xnode_tcx_eim_egress"
	eimIngressProgName = "xnode_tcx_eim_ingress"
	eimInMapName       = "eim_in_map"
	eimOutMapName      = "eim_out_map"
	eimConfigMapName   = "eim_config_map"
	eimStatsMapName    = "eim_stats"

	eimStateUDP      = 1
	eimStateTCPEst   = 2
	eimStateTCPClose = 3

	eimUDPIdleNS      = uint64(120 * time.Second)
	eimTCPCloseIdleNS = uint64(120 * time.Second)
	eimTCPEstIdleNS   = uint64(7440 * time.Second) // RFC 5382 REQ-5: 2h4m
)

type eimNatKey struct {
	IP     [4]uint32
	Port   uint16
	Proto  uint8
	Family uint8
}

type eimNatVal struct {
	IP         [4]uint32
	Port       uint16
	State      uint8
	Flags      uint8
	LastSeenNS uint64
}

type eimCfgVal struct {
	PortStart uint32
	PortEnd   uint32
	Enabled   uint32
	Pad       uint32
}

// EIMNATStats holds cumulative counters from the dual-stack tcx EIM-NAT programs.
type EIMNATStats struct {
	MappingsCreated  uint64
	EgressPackets    uint64
	IngressPackets   uint64
	ICMPRewrites     uint64
	CollisionsSolved uint64
	AllocFailures    uint64
	GCDeleted        uint64
}

type eimManager struct {
	mu          sync.Mutex
	coll        *ebpf.Collection
	egressProg  *ebpf.Program
	ingressProg *ebpf.Program
	inMap       *ebpf.Map
	outMap      *ebpf.Map
	cfgMap      *ebpf.Map
	statsMap    *ebpf.Map
	links       map[int][]link.Link
	reason      string
	active      bool
	lastCfg     eimCfgVal
	gcDeleted   uint64
}

var globalEIM eimManager

// LoadEIMCollectionSpec validates and parses the embedded EIM-NAT eBPF ELF.
func LoadEIMCollectionSpec() (*ebpf.CollectionSpec, error) {
	return ebpf.LoadCollectionSpecFromReader(bytes.NewReader(tcxEIMNATELF))
}

func startEIMTCX() error {
	globalEIM.mu.Lock()
	defer globalEIM.mu.Unlock()
	if globalEIM.active {
		return nil
	}
	spec, err := LoadEIMCollectionSpec()
	if err != nil {
		globalEIM.reason = "eim_spec_invalid"
		return fmt.Errorf("load eim spec: %w", err)
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{})
	if err != nil {
		globalEIM.reason = "eim_load_failed"
		return fmt.Errorf("load eim collection: %w", err)
	}
	eg := coll.Programs[eimEgressProgName]
	in := coll.Programs[eimIngressProgName]
	if eg == nil || in == nil {
		coll.Close()
		globalEIM.reason = "eim_program_missing"
		return errors.New("eim program missing in embedded object")
	}
	globalEIM.coll = coll
	globalEIM.egressProg = eg
	globalEIM.ingressProg = in
	globalEIM.inMap = coll.Maps[eimInMapName]
	globalEIM.outMap = coll.Maps[eimOutMapName]
	globalEIM.cfgMap = coll.Maps[eimConfigMapName]
	globalEIM.statsMap = coll.Maps[eimStatsMapName]
	globalEIM.links = make(map[int][]link.Link)
	globalEIM.active = true
	if globalEIM.cfgMap != nil {
		var k uint32
		cfg := globalEIM.lastCfg
		if cfg.Enabled == 0 && cfg.PortStart == 0 && cfg.PortEnd == 0 {
			cfg.Enabled = 1
		}
		_ = globalEIM.cfgMap.Put(&k, &cfg)
	}
	return nil
}

func attachEIMInterface(ifIndex int) error {
	globalEIM.mu.Lock()
	defer globalEIM.mu.Unlock()
	if !globalEIM.active || globalEIM.egressProg == nil || globalEIM.ingressProg == nil {
		return nil
	}
	if _, ok := globalEIM.links[ifIndex]; ok {
		return nil
	}
	egLink, err := link.AttachTCX(link.TCXOptions{
		Interface: ifIndex,
		Program:   globalEIM.egressProg,
		Attach:    ebpf.AttachTCXEgress,
	})
	if err != nil {
		return err
	}
	inLink, err := link.AttachTCX(link.TCXOptions{
		Interface: ifIndex,
		Program:   globalEIM.ingressProg,
		Attach:    ebpf.AttachTCXIngress,
	})
	if err != nil {
		_ = egLink.Close()
		return err
	}
	globalEIM.links[ifIndex] = []link.Link{egLink, inLink}
	globalEIM.reason = ""
	return nil
}

func eimHasInterface(ifIndex int) bool {
	globalEIM.mu.Lock()
	defer globalEIM.mu.Unlock()
	return len(globalEIM.links[ifIndex]) > 0
}

func pruneEIMInterfaces(seen map[int]bool) {
	globalEIM.mu.Lock()
	defer globalEIM.mu.Unlock()
	if !globalEIM.active {
		return
	}
	for idx, lnks := range globalEIM.links {
		if !seen[idx] {
			for _, lnk := range lnks {
				_ = lnk.Close()
			}
			delete(globalEIM.links, idx)
		}
	}
}

func stopEIMTCX() {
	globalEIM.mu.Lock()
	defer globalEIM.mu.Unlock()
	for idx, lnks := range globalEIM.links {
		for _, lnk := range lnks {
			_ = lnk.Close()
		}
		delete(globalEIM.links, idx)
	}
	if globalEIM.coll != nil {
		globalEIM.coll.Close()
		globalEIM.coll = nil
	}
	globalEIM.egressProg = nil
	globalEIM.ingressProg = nil
	globalEIM.inMap = nil
	globalEIM.outMap = nil
	globalEIM.cfgMap = nil
	globalEIM.statsMap = nil
	globalEIM.active = false
	if globalEIM.reason == "" {
		globalEIM.reason = "eim_stopped"
	}
}

// ConfigureEIMNAT updates the BPF config map with optional port bounds and active flag.
func ConfigureEIMNAT(cfg *protocol.EIMNATConfig, enabled bool) {
	var val eimCfgVal
	if enabled {
		val.Enabled = 1
	}
	if cfg != nil {
		val.PortStart = uint32(cfg.PortStart)
		val.PortEnd = uint32(cfg.PortEnd)
	}
	globalEIM.mu.Lock()
	globalEIM.lastCfg = val
	m := globalEIM.cfgMap
	globalEIM.mu.Unlock()
	if m != nil {
		var k uint32
		_ = m.Put(&k, &val)
	}
}

// EIMTCXActive reports whether the dual-stack tcx EIM-NAT program is attached.
func EIMTCXActive() bool {
	globalEIM.mu.Lock()
	defer globalEIM.mu.Unlock()
	return globalEIM.active && len(globalEIM.links) > 0
}

// EIMTCXReason returns any unavailability reason when EIMTCXActive is false.
func EIMTCXReason() string {
	globalEIM.mu.Lock()
	defer globalEIM.mu.Unlock()
	if globalEIM.active && len(globalEIM.links) > 0 {
		return ""
	}
	if globalEIM.reason != "" {
		return globalEIM.reason
	}
	return "eim_tcx_unavailable"
}

// EIMStats returns live counters from the tcx EIM-NAT BPF maps.
func EIMStats() EIMNATStats {
	globalEIM.mu.Lock()
	m := globalEIM.statsMap
	gc := globalEIM.gcDeleted
	globalEIM.mu.Unlock()
	if m == nil {
		return EIMNATStats{GCDeleted: gc}
	}
	read := func(idx uint32) uint64 {
		var v uint64
		_ = m.Lookup(&idx, &v)
		return v
	}
	return EIMNATStats{
		MappingsCreated:  read(0),
		EgressPackets:    read(1),
		IngressPackets:   read(2),
		ICMPRewrites:     read(3),
		CollisionsSolved: read(4),
		AllocFailures:    read(5),
		GCDeleted:        gc,
	}
}

func runEIMGC(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			gcEIMMaps()
		}
	}
}

func monotonicNS() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return uint64(ts.Sec)*1e9 + uint64(ts.Nsec)
}

func eimExpired(state uint8, lastSeen, now uint64) bool {
	if now <= lastSeen {
		return false
	}
	age := now - lastSeen
	switch state {
	case eimStateTCPEst:
		return age > eimTCPEstIdleNS
	case eimStateTCPClose:
		return age > eimTCPCloseIdleNS
	default:
		return age > eimUDPIdleNS
	}
}

func gcEIMMaps() {
	globalEIM.mu.Lock()
	inMap, outMap := globalEIM.inMap, globalEIM.outMap
	globalEIM.mu.Unlock()
	if inMap == nil || outMap == nil {
		return
	}
	now := monotonicNS()
	if now == 0 {
		return
	}
	var deleted uint64
	var key eimNatKey
	var val eimNatVal
	var expiredIn []struct {
		in  eimNatKey
		out eimNatKey
	}
	it := inMap.Iterate()
	for it.Next(&key, &val) {
		if !eimExpired(val.State, val.LastSeenNS, now) {
			continue
		}
		outKey := eimNatKey{IP: val.IP, Port: val.Port, Proto: key.Proto, Family: key.Family}
		var rev eimNatVal
		if err := outMap.Lookup(&outKey, &rev); err == nil && !eimExpired(rev.State, rev.LastSeenNS, now) {
			continue
		}
		expiredIn = append(expiredIn, struct {
			in  eimNatKey
			out eimNatKey
		}{in: key, out: outKey})
	}
	for _, pair := range expiredIn {
		_ = inMap.Delete(&pair.in)
		_ = outMap.Delete(&pair.out)
		deleted++
	}
	var orphanOut []eimNatKey
	itOut := outMap.Iterate()
	for itOut.Next(&key, &val) {
		if !eimExpired(val.State, val.LastSeenNS, now) {
			continue
		}
		inKey := eimNatKey{IP: val.IP, Port: val.Port, Proto: key.Proto, Family: key.Family}
		var fwd eimNatVal
		if err := inMap.Lookup(&inKey, &fwd); err != nil {
			orphanOut = append(orphanOut, key)
		}
	}
	for _, ok := range orphanOut {
		_ = outMap.Delete(&ok)
		deleted++
	}
	if deleted > 0 {
		globalEIM.mu.Lock()
		globalEIM.gcDeleted += deleted
		globalEIM.mu.Unlock()
	}
}
