//go:build linux

package netfp

import (
	"bytes"
	"context"
	_ "embed"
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
	tcxProgName = "xnode_tcx_fingerprint"
	tcxMapStats = "fp_stats"
	arpHdrEther = "1"
)

type tcxManager struct {
	mu       sync.Mutex
	coll     *ebpf.Collection
	prog     *ebpf.Program
	statsMap *ebpf.Map
	links    map[int]link.Link
	ifNames  []string
	reason   string
	active   bool
}

var globalTCX tcxManager

// LoadCollectionSpec validates and parses the embedded eBPF ELF bytecode.
func LoadCollectionSpec() (*ebpf.CollectionSpec, error) {
	return ebpf.LoadCollectionSpecFromReader(bytes.NewReader(tcxFingerprintELF))
}

// StartTCX loads the embedded tcx_fingerprint.o program and attaches it to all
// active Ethernet egress interfaces. If the host kernel lacks tcx support or
// privileges, it fails gracefully and RuntimeState reports user_space_only.
func StartTCX(ctx context.Context) error {
	globalTCX.mu.Lock()
	if globalTCX.active {
		globalTCX.mu.Unlock()
		return nil
	}
	_ = rlimit.RemoveMemlock()
	spec, err := LoadCollectionSpec()
	if err != nil {
		globalTCX.reason = "tcx_spec_invalid"
		globalTCX.mu.Unlock()
		return fmt.Errorf("load tcx spec: %w", err)
	}
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{})
	if err != nil {
		globalTCX.reason = "tcx_load_failed"
		globalTCX.mu.Unlock()
		return fmt.Errorf("load tcx collection: %w", err)
	}
	prog := coll.Programs[tcxProgName]
	if prog == nil {
		coll.Close()
		globalTCX.reason = "tcx_program_missing"
		globalTCX.mu.Unlock()
		return errors.New("tcx program missing in embedded object")
	}
	globalTCX.coll = coll
	globalTCX.prog = prog
	globalTCX.statsMap = coll.Maps[tcxMapStats]
	globalTCX.links = make(map[int]link.Link)
	globalTCX.active = true
	attachErr := globalTCX.syncInterfacesLocked()
	attached := len(globalTCX.links)
	globalTCX.mu.Unlock()

	if attached == 0 {
		StopTCX()
		globalTCX.mu.Lock()
		globalTCX.reason = "tcx_attach_failed"
		globalTCX.mu.Unlock()
		if attachErr != nil {
			return attachErr
		}
		return errors.New("no eligible Ethernet egress interface for tcx")
	}

	if ctx != nil {
		go watchTCXInterfaces(ctx)
	}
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
			if !globalTCX.active {
				globalTCX.mu.Unlock()
				return
			}
			_ = globalTCX.syncInterfacesLocked()
			globalTCX.mu.Unlock()
		}
	}
}

func (m *tcxManager) syncInterfacesLocked() error {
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
		if _, ok := m.links[iface.Index]; ok {
			names = append(names, iface.Name)
			continue
		}
		lnk, err := link.AttachTCX(link.TCXOptions{
			Interface: iface.Index,
			Program:   m.prog,
			Attach:    ebpf.AttachTCXEgress,
		})
		if err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("attach tcx on %s: %w", iface.Name, err)
			}
			continue
		}
		m.links[iface.Index] = lnk
		names = append(names, iface.Name)
	}
	for idx, lnk := range m.links {
		if !seen[idx] {
			_ = lnk.Close()
			delete(m.links, idx)
		}
	}
	m.ifNames = names
	if len(m.links) > 0 {
		m.reason = ""
	}
	return firstErr
}

func isEthernetInterface(name string) bool {
	raw, err := os.ReadFile(filepath.Join("/sys/class/net", name, "type"))
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(raw)) == arpHdrEther
}

// StopTCX detaches all tcx egress links and releases BPF program/map descriptors.
func StopTCX() {
	globalTCX.mu.Lock()
	defer globalTCX.mu.Unlock()
	for idx, lnk := range globalTCX.links {
		_ = lnk.Close()
		delete(globalTCX.links, idx)
	}
	if globalTCX.coll != nil {
		globalTCX.coll.Close()
		globalTCX.coll = nil
	}
	globalTCX.prog = nil
	globalTCX.statsMap = nil
	globalTCX.ifNames = nil
	globalTCX.active = false
	if globalTCX.reason == "" {
		globalTCX.reason = "tcx_stopped"
	}
}

// Stats returns cumulative rewritten pure-SYN and WScale-mismatch counts.
func Stats() (rewritten uint64, wsMismatch uint64) {
	globalTCX.mu.Lock()
	m := globalTCX.statsMap
	globalTCX.mu.Unlock()
	if m == nil {
		return 0, 0
	}
	var k0, k1 uint32 = 0, 1
	_ = m.Lookup(&k0, &rewritten)
	_ = m.Lookup(&k1, &wsMismatch)
	return rewritten, wsMismatch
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
	if globalTCX.active && len(globalTCX.links) > 0 {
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
