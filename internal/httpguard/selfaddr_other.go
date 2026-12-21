//go:build !linux

package httpguard

import "net/netip"

type SelfAddressTracker struct{}

func NewSelfAddressTracker() *SelfAddressTracker { return &SelfAddressTracker{} }
func (*SelfAddressTracker) Refresh()             {}
func (*SelfAddressTracker) Contains(netip.Addr) bool {
	return false
}
