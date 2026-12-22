// Package netfp implements L1 userspace TCP/IP fingerprint profile application
// and manages the CO-RE tcx egress+ingress rewrite programs.
package netfp

import "github.com/VanSail-Opensource/X-Node/internal/protocol"

// Profile specifies reference L3/L4 fingerprint targets for outbound TCP sockets.
// NOTE: WScale is guided via sysctl tcp_rmem + TCP_WINDOW_CLAMP (never SO_RCVBUF,
// which locks auto-tuning and risks exceeding cgroup v2 MemoryMax).
type Profile struct {
	Name          string
	ID            uint32
	TTL           int
	MSSv4         int
	MSSv6         int
	WindowClamp   int
	DisableTFO    bool
	ZeroIPv4ID    bool
	DisableTSText bool
	JA4TReference string
}

var baseProfiles = map[string]Profile{
	protocol.FingerprintWin11: {
		Name:          protocol.FingerprintWin11,
		ID:            protocol.FingerprintIDWin11,
		TTL:           128,
		MSSv4:         1460,
		MSSv6:         1440,
		WindowClamp:   8 << 20, // clamps >=8 MiB hosts to wscale=8
		DisableTFO:    true,
		DisableTSText: true,
		JA4TReference: "64240_2-1-3-1-1-4_1460_8",
	},
	protocol.FingerprintApple: {
		Name:          protocol.FingerprintApple,
		ID:            protocol.FingerprintIDApple,
		TTL:           64,
		MSSv4:         1460,
		MSSv6:         1440,
		WindowClamp:   2 << 20, // clamps to wscale=6 (verified live on Linux 7.2)
		DisableTFO:    true,
		ZeroIPv4ID:    true,
		JA4TReference: "65535_2-1-3-1-1-8-4-0-0_1460_6",
	},
	protocol.FingerprintLinux: {
		Name:          protocol.FingerprintLinux,
		ID:            protocol.FingerprintIDLinux,
		TTL:           64,
		MSSv4:         1460,
		MSSv6:         1440,
		WindowClamp:   8 << 20, // clamps >=8 MiB hosts to wscale=8
		DisableTFO:    true,
		JA4TReference: "65535_2-4-8-1-3_1460_8",
	},
}

const (
	cellularMSSv4 = 1360
	cellularMSSv6 = 1220
)

// IsAdaptiveProfile reports whether name selects one of the dynamic adaptive modes.
func IsAdaptiveProfile(name string) bool {
	return protocol.IsAdaptiveFingerprintProfile(name)
}

// WindowClampForWScale converts a target TCP window scale shift (0..8) into a
// safe TCP_WINDOW_CLAMP value compatible with the 12 MiB tcp_rmem[2] ceiling.
// Linux picks wscale as the smallest shift s where (65535 << s) >= clamp/2 (approx).
func WindowClampForWScale(ws uint8) int {
	if ws > 8 {
		ws = 8
	}
	switch ws {
	case 0:
		return 32 << 10
	case 1:
		return 64 << 10
	case 2:
		return 128 << 10
	case 3:
		return 256 << 10
	case 4:
		return 512 << 10
	case 5:
		return 1 << 20
	case 6:
		return 2 << 20
	case 7:
		return 4 << 20
	default:
		return 8 << 20
	}
}

func Lookup(name string) (Profile, bool) {
	norm := protocol.NormalizeFingerprintProfile(name)
	osName, cellular := protocol.SplitFingerprintProfile(norm)
	p, ok := baseProfiles[osName]
	if !ok {
		return Profile{}, false
	}
	p.Name = norm
	if cellular {
		p.ID |= protocol.FwmarkFingerprintCellular
		p.MSSv4 = cellularMSSv4
		p.MSSv6 = cellularMSSv6
	}
	return p, true
}
