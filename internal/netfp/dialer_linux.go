//go:build linux

package netfp

import (
	"net/netip"
	"syscall"
	"time"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
	"golang.org/x/sys/unix"
)

const ipLocalPortRangeSockopt = 51 // Linux 6.3+ IPPROTO_IP sockopt IP_LOCAL_PORT_RANGE

// ApplySocketOptions applies L1 outbound fingerprint settings and optional
// per-user EIM-NAT fwmark Bit 28 on a socket descriptor using masked SO_MARK
// updates so user-defined Xray sockopt.mark bits remain untouched.
func ApplySocketOptions(network string, c syscall.RawConn, profileName string, eimNAT bool, ttlCompensation int) error {
	return ApplySocketOptionsAdaptive(network, c, profileName, nil, eimNAT, ttlCompensation)
}

// ApplySocketOptionsAdaptive extends ApplySocketOptions with dynamic adaptive
// fingerprint binding (SO_COOKIE -> sock_adaptive_fp_map), wscale clamping, and
// Linux 6.3+ IP_LOCAL_PORT_RANGE ephemeral source port alignment.
func ApplySocketOptionsAdaptive(network string, c syscall.RawConn, profileName string, adaptive *AdaptiveFP, eimNAT bool, ttlCompensation int) error {
	norm := protocol.NormalizeFingerprintProfile(profileName)
	isAdaptive := IsAdaptiveProfile(norm)
	profile, hasStatic := Lookup(norm)
	hasAdaptive := isAdaptive && adaptive != nil && adaptive.Valid()
	hasProfile := hasStatic || hasAdaptive
	if !hasProfile && !eimNAT {
		return nil
	}
	isTCP := len(network) >= 3 && network[:3] == "tcp"
	var sockErr error
	err := c.Control(func(fd uintptr) {
		domain, derr := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN)
		isV6 := (derr == nil && domain == unix.AF_INET6) || (len(network) > 0 && network[len(network)-1] == '6')
		if hasProfile && isTCP {
			ttl := profile.TTL
			mss := profile.MSSv4
			clamp := profile.WindowClamp
			disableTFO := profile.DisableTFO
			if hasAdaptive {
				ttl = int(adaptive.TTL)
				if ttl == 0 {
					ttl = 64
				}
				mss = adaptive.TargetMSS(norm, isV6)
				if adaptive.Flags&AdaptiveFlagHasWS != 0 {
					clamp = WindowClampForWScale(adaptive.WScale)
				} else {
					clamp = 0
				}
				disableTFO = true
			} else if isV6 {
				mss = profile.MSSv6
			}
			ttl += ttlCompensation
			if ttl > 0 && ttl <= 255 {
				if isV6 {
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
				} else {
					_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl)
				}
			}
			if mss > 0 {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, mss)
			}
			// Never call SO_RCVBUF (would set SOCK_RCVBUF_LOCK). Use TCP_WINDOW_CLAMP only.
			if clamp > 0 {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_WINDOW_CLAMP, clamp)
			}
			if disableTFO {
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_FASTOPEN_CONNECT, 0)
			}
			if lo, hi := EphemeralPortRange(norm, adaptive); lo > 0 && hi >= lo {
				packed := int((uint32(hi) << 16) | uint32(lo))
				_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, ipLocalPortRangeSockopt, packed)
			}
			if hasAdaptive {
				if cookie, cerr := unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE); cerr == nil && cookie != 0 {
					if berr := BindSocketAdaptiveFP(cookie, *adaptive); berr != nil {
						// Fail-open to off when map binding fails so connection proceeds cleanly.
						hasProfile = false
					}
				} else {
					hasProfile = false
				}
			}
		}
		if !hasProfile && !eimNAT {
			return
		}
		curMark, gerr := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
		if gerr != nil {
			// Running without CAP_NET_ADMIN; L1 socket options still applied.
			return
		}
		nextMark := uint32(curMark)
		if hasProfile {
			nextMark = protocol.ApplyFwmark(nextMark, protocol.FwmarkFingerprintMask, protocol.FingerprintMarkValue(norm))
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

// ResolveAdaptiveFP fetches a fresh AdaptiveFP by client IP (normal node) or user ID (terminal).
func ResolveAdaptiveFP(clientIP netip.Addr, userID int) (AdaptiveFP, bool) {
	if clientIP.IsValid() {
		if fp, ok := LookupClientFP(clientIP); ok {
			return fp, true
		}
	}
	if userID > 0 {
		return LookupUserAdaptiveFP(userID)
	}
	return AdaptiveFP{}, false
}

func boottimeSeconds() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return uint64(time.Now().Unix())
	}
	return uint64(ts.Sec)
}
