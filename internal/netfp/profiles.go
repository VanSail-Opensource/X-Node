// Package netfp implements L1 userspace TCP/IP fingerprint profile application
// and documents the optional CO-RE tcx egress rewrite programs.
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
	protocol.FingerprintMacOS: {
		Name:          protocol.FingerprintMacOS,
		ID:            protocol.FingerprintIDMacOS,
		TTL:           64,
		MSSv4:         1460,
		MSSv6:         1440,
		WindowClamp:   2 << 20, // clamps to wscale=6 (verified live on Linux 7.2)
		DisableTFO:    true,
		ZeroIPv4ID:    true,
		JA4TReference: "65535_2-1-3-1-1-8-4-0-0_1460_6",
	},
	protocol.FingerprintIOS: {
		Name:          protocol.FingerprintIOS,
		ID:            protocol.FingerprintIDIOS,
		TTL:           64,
		MSSv4:         1460,
		MSSv6:         1440,
		WindowClamp:   2 << 20, // XNU wscale=6
		DisableTFO:    true,
		ZeroIPv4ID:    true,
		JA4TReference: "65535_2-1-3-1-1-8-4-0-0_1460_6",
	},
	protocol.FingerprintAndroid: {
		Name:          protocol.FingerprintAndroid,
		ID:            protocol.FingerprintIDAndroid,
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
