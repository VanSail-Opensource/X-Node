//go:build linux

package netfp

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

//go:embed tcx_fingerprint.o
var tcxFingerprintELF []byte

const (
	tcxProgName        = "xnode_tcx_fingerprint"
	tcxFPIngressName   = "xnode_tcx_fp_ingress"
	tcxMapStats        = "fp_stats"
	tcxMapConfig       = "fp_config"
	tcxMapInboundPorts = "fp_inbound_ports"
	tcxMapClientFP     = "client_fp_map"
	tcxMapSockFP       = "sock_adaptive_fp_map"
	tcxMapUserFP       = "user_adaptive_fp_map"
	arpHdrEther        = "1"
)

type fpConfigVal struct {
	TSSalt uint32
	Pad    uint32
}

// FingerprintStats holds cumulative counters from the tcx fingerprint programs.
type FingerprintStats struct {
	SYNRewritten        uint64
	WSMismatch          uint64
	PostSYNIPIDFixed    uint64
	PostSYNWinShaped    uint64
	TSValRewritten      uint64
	TSecrRestored       uint64
	PostSYNTTLFixed     uint64
	AdaptiveSYNCaptured uint64
}

type tcxManager struct {
	mu          sync.Mutex
	coll        *ebpf.Collection
	egressProg  *ebpf.Program
	ingressProg *ebpf.Program
	statsMap    *ebpf.Map
	fpLinks     map[int][]link.Link
	ifNames     []string
	reason      string
	active      bool
}

var globalTCX tcxManager

// LoadCollectionSpec validates and parses the embedded fingerprint eBPF ELF.
func LoadCollectionSpec() (*ebpf.CollectionSpec, error) {
	return ebpf.LoadCollectionSpecFromReader(bytes.NewReader(tcxFingerprintELF))
}

// StartTCX loads both embedded tcx programs (fingerprint egress+ingress and
// dual-stack EIM-NAT egress+ingress) in deterministic composition order:
//
//	egress:  fingerprint -> eim_nat
//	ingress: eim_nat -> fp_ingress
func StartTCX(ctx context.Context) error {
	_ = rlimit.RemoveMemlock()
	// Best-effort window scale ceiling tune so win11/android reach wscale=8.
	_, _, _ = EnsureWindowScale()

	fpErr := startFingerprintTCX()
	eimErr := startEIMTCX()

	globalTCX.mu.Lock()
	syncErr := syncAllTCXInterfacesLocked()
	fpActive := len(globalTCX.fpLinks) > 0
	globalTCX.mu.Unlock()

	if fpActive && fpErr == nil {
		globalTCX.mu.Lock()
		globalTCX.reason = ""
		globalTCX.mu.Unlock()
	} else if !fpActive && fpErr == nil {
		stopFingerprintTCX()
		globalTCX.mu.Lock()
		globalTCX.reason = "tcx_attach_failed"
		globalTCX.mu.Unlock()
		fpErr = syncErr
	}

	if ctx != nil && (fpActive || EIMTCXActive()) {
		go watchTCXInterfaces(ctx)
		go runEIMGC(ctx)
	}
	if fpErr != nil {
		return fpErr
	}
	return eimErr
}

func startFingerprintTCX() error {
	globalTCX.mu.Lock()
	defer globalTCX.mu.Unlock()
	if globalTCX.active {
		return nil
	}
	spec, err := LoadCollectionSpec()
	if err != nil {
		globalTCX.reason = "tcx_spec_invalid"
		return fmt.Errorf("load tcx spec: %w", err)
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{})
	if err != nil {
		globalTCX.reason = "tcx_load_failed"
		return fmt.Errorf("load tcx collection: %w", err)
	}
	eg := coll.Programs[tcxProgName]
	if eg == nil {
		coll.Close()
		globalTCX.reason = "tcx_program_missing"
		return errors.New("tcx fingerprint program missing in embedded object")
	}
	if cfgMap := coll.Maps[tcxMapConfig]; cfgMap != nil {
		var seed [4]byte
		_, _ = rand.Read(seed[:])
		salt := binary.LittleEndian.Uint32(seed[:])
		if salt == 0 {
			salt = 0x51a7b3c9
		}
		var k uint32
		_ = cfgMap.Put(&k, &fpConfigVal{TSSalt: salt})
	}
	globalTCX.coll = coll
	globalTCX.egressProg = eg
	globalTCX.ingressProg = coll.Programs[tcxFPIngressName]
	globalTCX.statsMap = coll.Maps[tcxMapStats]
	globalTCX.fpLinks = make(map[int][]link.Link)
	globalTCX.active = true
	initAdaptiveMapsLocked(coll)
	return nil
}

func watchTCXInterfaces(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			globalTCX.mu.Lock()
			if !globalTCX.active && !globalEIM.active {
				globalTCX.mu.Unlock()
				return
			}
			_ = syncAllTCXInterfacesLocked()
			globalTCX.mu.Unlock()
		}
	}
}

func syncAllTCXInterfacesLocked() error {
	ifaces, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("list interfaces: %w", err)
	}
	seen := make(map[int]bool, len(ifaces))
	var firstErr error
	var names []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if !isEthernetInterface(iface.Name) {
			continue
		}
		seen[iface.Index] = true
		attachedHere := false

		// Egress order: fingerprint first, eim_nat second.
		if globalTCX.active && globalTCX.egressProg != nil {
			if _, ok := globalTCX.fpLinks[iface.Index]; !ok {
				egLink, lerr := link.AttachTCX(link.TCXOptions{
					Interface: iface.Index,
					Program:   globalTCX.egressProg,
					Attach:    ebpf.AttachTCXEgress,
				})
				if lerr != nil {
					if firstErr == nil {
						firstErr = fmt.Errorf("attach fp egress on %s: %w", iface.Name, lerr)
					}
				} else {
					globalTCX.fpLinks[iface.Index] = append(globalTCX.fpLinks[iface.Index], egLink)
				}
			}
		}

		// EIM-NAT egress (second) and ingress (first).
		if eerr := attachEIMInterface(iface.Index); eerr != nil && firstErr == nil {
			firstErr = fmt.Errorf("attach eim on %s: %w", iface.Name, eerr)
		}

		// Fingerprint ingress runs after EIM-NAT ingress so TSecr lookup sees original local tuple.
		if globalTCX.active && globalTCX.ingressProg != nil {
			if len(globalTCX.fpLinks[iface.Index]) == 1 {
				inLink, lerr := link.AttachTCX(link.TCXOptions{
					Interface: iface.Index,
					Program:   globalTCX.ingressProg,
					Attach:    ebpf.AttachTCXIngress,
				})
				if lerr != nil {
					if firstErr == nil {
						firstErr = fmt.Errorf("attach fp ingress on %s: %w", iface.Name, lerr)
					}
				} else {
					globalTCX.fpLinks[iface.Index] = append(globalTCX.fpLinks[iface.Index], inLink)
				}
			}
		}

		if len(globalTCX.fpLinks[iface.Index]) > 0 {
			attachedHere = true
		}
		if attachedHere || eimHasInterface(iface.Index) {
			names = append(names, iface.Name)
		}
	}
	if globalTCX.active {
		for idx, lnks := range globalTCX.fpLinks {
			if !seen[idx] {
				for _, lnk := range lnks {
					_ = lnk.Close()
				}
				delete(globalTCX.fpLinks, idx)
			}
		}
	}
	pruneEIMInterfaces(seen)
	globalTCX.ifNames = names
	if len(globalTCX.fpLinks) > 0 {
		globalTCX.reason = ""
	}
	return firstErr
}

func isEthernetInterface(name string) bool {
	raw, err := os.ReadFile(filepath.Join("/sys/class/net", name, "type"))
	if err != nil {
		return false
	}
	uevent, _ := os.ReadFile(filepath.Join("/sys/class/net", name, "uevent"))
	return isAttachableEthernet(name, string(raw), string(uevent))
}

// isAttachableEthernet excludes virtual redirect, bridge, container, and overlay
// interfaces that report ARPHRD_ETHER (type=1). Attaching tcx egress hooks to
// ifb* causes mirred-redirected ingress packets (e.g., CAKE ingress shaping) to
// be rewritten as locally originated egress traffic.
func isAttachableEthernet(name, ifaceType, uevent string) bool {
	if strings.TrimSpace(ifaceType) != arpHdrEther {
		return false
	}
	for _, prefix := range []string{"ifb", "docker", "veth", "br-", "virbr", "dummy", "zt", "tailscale", "wg", "warp", "tun", "tap"} {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	for _, line := range strings.Split(uevent, "\n") {
		if strings.TrimSpace(line) == "DEVTYPE=bridge" {
			return false
		}
	}
	return true
}

func stopFingerprintTCX() {
	globalTCX.mu.Lock()
	defer globalTCX.mu.Unlock()
	for idx, lnks := range globalTCX.fpLinks {
		for _, lnk := range lnks {
			_ = lnk.Close()
		}
		delete(globalTCX.fpLinks, idx)
	}
	clearAdaptiveMapsLocked()
	if globalTCX.coll != nil {
		globalTCX.coll.Close()
		globalTCX.coll = nil
	}
	globalTCX.egressProg = nil
	globalTCX.ingressProg = nil
	globalTCX.statsMap = nil
	globalTCX.ifNames = nil
	globalTCX.active = false
	if globalTCX.reason == "" {
		globalTCX.reason = "tcx_stopped"
	}
}

// StopTCX detaches all fingerprint and EIM-NAT tcx links and closes BPF handles.
func StopTCX() {
	stopFingerprintTCX()
	stopEIMTCX()
}

// Stats returns cumulative rewritten pure-SYN and WScale-mismatch counts.
func Stats() (rewritten uint64, wsMismatch uint64) {
	s := ExtendedStats()
	return s.SYNRewritten, s.WSMismatch
}

// ExtendedStats returns all tcx fingerprint counters.
func ExtendedStats() FingerprintStats {
	globalTCX.mu.Lock()
	m := globalTCX.statsMap
	globalTCX.mu.Unlock()
	if m == nil {
		return FingerprintStats{}
	}
	read := func(idx uint32) uint64 {
		var v uint64
		_ = m.Lookup(&idx, &v)
		return v
	}
	return FingerprintStats{
		SYNRewritten:        read(0),
		WSMismatch:          read(1),
		PostSYNIPIDFixed:    read(2),
		PostSYNWinShaped:    read(3),
		TSValRewritten:      read(4),
		TSecrRestored:       read(5),
		PostSYNTTLFixed:     read(6),
		AdaptiveSYNCaptured: read(7),
	}
}

// AttachedInterfaces returns a copy of Ethernet interface names with active tcx links.
func AttachedInterfaces() []string {
	globalTCX.mu.Lock()
	defer globalTCX.mu.Unlock()
	out := make([]string, len(globalTCX.ifNames))
	copy(out, globalTCX.ifNames)
	return out
}

// RuntimeState returns live L2 tcx attachment state, falling back honestly to
// user_space_only when the eBPF egress hook is not attached.
func RuntimeState() protocol.FeatureRuntimeState {
	globalTCX.mu.Lock()
	defer globalTCX.mu.Unlock()
	if globalTCX.active && len(globalTCX.fpLinks) > 0 {
		return protocol.FeatureRuntimeState{Mode: protocol.FeatureModeOn}
	}
	reason := globalTCX.reason
	if reason == "" {
		reason = "tcx_not_attached"
	}
	return protocol.FeatureRuntimeState{
		Mode:   "user_space_only",
		Reason: reason,
	}
}
