//go:build linux

package netfp

import (
	"syscall"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
	"golang.org/x/sys/unix"
)

// ApplySocketOptions applies L1 outbound fingerprint settings and optional
// per-user EIM-NAT fwmark Bit 28 on a socket descriptor using masked SO_MARK
// updates so user-defined Xray sockopt.mark bits remain untouched.
func ApplySocketOptions(network string, c syscall.RawConn, profileName string, eimNAT bool, ttlCompensation int) error {
	profile, hasProfile := Lookup(profileName)
	if !hasProfile && !eimNAT {
		return nil
	}
	isV6 := len(network) > 0 && network[len(network)-1] == '6'
	isTCP := len(network) >= 3 && network[:3] == "tcp"
	var sockErr error
	err := c.Control(func(fd uintptr) {
		if hasProfile && isTCP {
			ttl := profile.TTL + ttlCompensation
			if ttl > 0 && ttl <= 255 {
				if isV6 {
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
				} else {
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl)
				}
			}
			mss := profile.MSSv4
			if isV6 {
				mss = profile.MSSv6
			}
			if mss > 0 {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, mss)
			}
			// Never call SO_RCVBUF (would set SOCK_RCVBUF_LOCK). Use TCP_WINDOW_CLAMP only.
			if profile.WindowClamp > 0 {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP, profile.WindowClamp)
			}
			if profile.DisableTFO {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT, 0)
			}
		}
		curMark, gerr := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
		if gerr != nil {
			// Running without CAP_NET_ADMIN; L1 socket options still applied.
			return
		}
		nextMark := uint32(curMark)
		if hasProfile {
			nextMark = protocol.ApplyFwmark(nextMark, protocol.FwmarkFingerprintMask, protocol.FingerprintMarkValue(profile.Name))
		}
		if eimNAT {
			nextMark = protocol.ApplyFwmark(nextMark, protocol.FwmarkEIMNAT, protocol.FwmarkEIMNAT)
		}
		if nextMark != uint32(curMark) {
			if serr := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(nextMark)); serr != nil {
				sockErr = serr
			}
		}
	})
	if err != nil {
		return err
	}
	return sockErr
}

// RuntimeState returns the current L1/L2 fingerprint feature status.
// L2 tcx bytecode requires clang/bpf2go compilation on Linux 6.12+ hosts.
func RuntimeState() protocol.FeatureRuntimeState {
	return protocol.FeatureRuntimeState{
		Mode:   "user_space_only",
		Reason: "tcx_bytecode_not_embedded",
	}
}
