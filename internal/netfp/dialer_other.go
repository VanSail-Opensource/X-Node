//go:build !linux

package netfp

import (
	"net/netip"
	"syscall"
)

func ApplySocketOptions(string, syscall.RawConn, string, bool, int) error {
	return nil
}

func ApplySocketOptionsAdaptive(string, syscall.RawConn, string, *AdaptiveFP, bool, int) error {
	return nil
}

func ResolveAdaptiveFP(netip.Addr, int) (AdaptiveFP, bool) { return AdaptiveFP{}, false }
