//go:build linux

package httpguard

import (
	"net/netip"
	"sync"

	"github.com/vishvananda/netlink"
)

// SelfAddressTracker tracks local interface addresses and RT_TABLE_LOCAL (RTN_LOCAL)
// prefixes (including cloud AnyIP /64 routes) to prevent hairpin SSRF.
type SelfAddressTracker struct {
	mu       sync.RWMutex
	prefixes []netip.Prefix
}

func NewSelfAddressTracker() *SelfAddressTracker {
	t := &SelfAddressTracker{}
	t.Refresh()
	return t
}

func (t *SelfAddressTracker) Refresh() {
	var out []netip.Prefix
	if addrs, err := netlink.AddrList(nil, netlink.FAMILY_ALL); err == nil {
		for _, a := range addrs {
			if a.IP == nil {
				continue
			}
			if addr, ok := netip.AddrFromSlice(a.IP); ok {
				addr = addr.Unmap()
				bits := 32
				if addr.Is6() {
					bits = 128
				}
				out = append(out, netip.PrefixFrom(addr, bits))
			}
		}
	}
	filter := &netlink.Route{Table: 255} // RT_TABLE_LOCAL
	if routes, err := netlink.RouteListFiltered(netlink.FAMILY_ALL, filter, netlink.RT_FILTER_TABLE); err == nil {
		for _, r := range routes {
			if r.Type != 2 || r.Dst == nil { // RTN_LOCAL
				continue
			}
			if addr, ok := netip.AddrFromSlice(r.Dst.IP); ok {
				ones, _ := r.Dst.Mask.Size()
				out = append(out, netip.PrefixFrom(addr.Unmap(), ones))
			}
		}
	}
	t.mu.Lock()
	t.prefixes = out
	t.mu.Unlock()
}

func (t *SelfAddressTracker) Contains(addr netip.Addr) bool {
	addr = addr.Unmap()
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, p := range t.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
