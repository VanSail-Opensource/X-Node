package httpguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"
)

var (
	errBlockedIP = errors.New("outbound target address blocked by SSRF policy")

	blockedV4Prefixes = mustPrefixes(
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.88.99.0/24",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"224.0.0.0/4",
		"240.0.0.0/4",
	)
	blockedV6Prefixes = mustPrefixes(
		"::/128",
		"::1/128",
		"::/96",
		"64:ff9b:1::/48",
		"100::/64",
		"2001:2::/48",
		"2001:20::/28",
		"2001:db8::/32",
		"3fff::/20",
		"5f00::/16",
		"fc00::/7",
		"fec0::/10",
		"fe80::/10",
		"ff00::/8",
	)
	nat64Prefix  = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour    = netip.MustParsePrefix("2002::/16")
	teredoPrefix = netip.MustParsePrefix("2001::/32")
)

func mustPrefixes(values ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(values))
	for i, v := range values {
		out[i] = netip.MustParsePrefix(v)
	}
	return out
}

// IsBlockedIP returns true if addr falls in private, reserved, loopback,
// multicast, link-local, or embedded-IPv4 (mapped, NAT64, 6to4, Teredo) ranges.
func IsBlockedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	if addr.Zone() != "" {
		return true
	}
	if addr.Is4() {
		for _, p := range blockedV4Prefixes {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	for _, p := range blockedV6Prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	raw := addr.As16()
	if nat64Prefix.Contains(addr) {
		return IsBlockedIP(netip.AddrFrom4([4]byte{raw[12], raw[13], raw[14], raw[15]}))
	}
	if sixToFour.Contains(addr) {
		return IsBlockedIP(netip.AddrFrom4([4]byte{raw[2], raw[3], raw[4], raw[5]}))
	}
	if teredoPrefix.Contains(addr) {
		// Teredo obfuscates the client IPv4 address via bitwise NOT in bytes 12..15.
		return IsBlockedIP(netip.AddrFrom4([4]byte{^raw[12], ^raw[13], ^raw[14], ^raw[15]}))
	}
	return false
}

// PublicDialer returns a net.Dialer using a pure-Go DNS resolver that rejects
// the whole lookup if any returned A/AAAA record hits the SSRF blacklist, and
// re-checks the final IP in Control right before connect().
func PublicDialer(timeout time.Duration, extraBlocked func(netip.Addr) bool) *net.Dialer {
	resolver := &net.Resolver{PreferGo: true}
	return &net.Dialer{
		Timeout:  timeout,
		Resolver: resolver,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return errBlockedIP
			}
			addr, err := netip.ParseAddr(host)
			if err != nil || IsBlockedIP(addr) || (extraBlocked != nil && extraBlocked(addr)) {
				return errBlockedIP
			}
			return nil
		},
	}
}

// ResolvePublicLiteral resolves host once via pure Go DNS, fails if any record
// is private/reserved (preventing DNS rebinding), and returns the first literal IP.
func ResolvePublicLiteral(ctx context.Context, host string, extraBlocked func(netip.Addr) bool) (netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		if IsBlockedIP(addr) || (extraBlocked != nil && extraBlocked(addr)) {
			return netip.Addr{}, errBlockedIP
		}
		return addr.Unmap(), nil
	}
	resolver := &net.Resolver{PreferGo: true}
	ips, err := resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, errBlockedIP
	}
	for _, ip := range ips {
		if IsBlockedIP(ip) || (extraBlocked != nil && extraBlocked(ip)) {
			return netip.Addr{}, errBlockedIP
		}
	}
	return ips[0].Unmap(), nil
}
