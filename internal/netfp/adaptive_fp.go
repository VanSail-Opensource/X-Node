package netfp

import (
	"encoding/binary"
	"net/netip"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

const (
	AdaptiveFlagDF            uint8 = 1 << 0
	AdaptiveFlagIPIDZero      uint8 = 1 << 1
	AdaptiveFlagIPv6FlowZero  uint8 = 1 << 2
	AdaptiveFlagHasTS         uint8 = 1 << 3
	AdaptiveFlagSrcV6         uint8 = 1 << 4
	AdaptiveFlagEphemeralHigh uint8 = 1 << 5
	AdaptiveFlagValid         uint8 = 1 << 6
	AdaptiveFlagHasWS         uint8 = 1 << 7

	AdaptiveSnapshotBytes = protocol.AdaptiveSnapshotSize

	ClientFPTTLSeconds   = 10 * 60 // 10 minutes for QUIC/UDP reuse on same node
	TerminalFPTTLSeconds = 30 * 60 // 30 minutes for relayed Entry->Terminal snapshot
)

// AdaptiveFP mirrors struct adaptive_fp (exact 64-byte ABI) in tcx_fingerprint.c.
type AdaptiveFP struct {
	TTL         uint8
	Flags       uint8
	DSCP        uint8
	WScale      uint8
	Win         uint16
	MSS         uint16
	TSOff       uint8
	RawOptsLen  uint8
	MSSOff      uint8
	WSOff       uint8
	ClientTSVal uint32
	SeenSec     uint64
	RawOpts     [40]byte
}

func (fp AdaptiveFP) Valid() bool {
	return fp.Flags&AdaptiveFlagValid != 0 && fp.RawOptsLen <= 40 && fp.RawOptsLen%4 == 0
}

func (fp AdaptiveFP) MarshalBinary64() [AdaptiveSnapshotBytes]byte {
	var out [AdaptiveSnapshotBytes]byte
	out[0] = fp.TTL
	out[1] = fp.Flags
	out[2] = fp.DSCP
	out[3] = fp.WScale
	binary.LittleEndian.PutUint16(out[4:6], fp.Win)
	binary.LittleEndian.PutUint16(out[6:8], fp.MSS)
	out[8] = fp.TSOff
	out[9] = fp.RawOptsLen
	out[10] = fp.MSSOff
	out[11] = fp.WSOff
	binary.LittleEndian.PutUint32(out[12:16], fp.ClientTSVal)
	binary.LittleEndian.PutUint64(out[16:24], fp.SeenSec)
	copy(out[24:64], fp.RawOpts[:])
	return out
}

func UnmarshalAdaptiveFP64(raw []byte) (AdaptiveFP, bool) {
	if len(raw) != AdaptiveSnapshotBytes {
		return AdaptiveFP{}, false
	}
	var fp AdaptiveFP
	fp.TTL = raw[0]
	fp.Flags = raw[1]
	fp.DSCP = raw[2]
	fp.WScale = raw[3]
	fp.Win = binary.LittleEndian.Uint16(raw[4:6])
	fp.MSS = binary.LittleEndian.Uint16(raw[6:8])
	fp.TSOff = raw[8]
	fp.RawOptsLen = raw[9]
	fp.MSSOff = raw[10]
	fp.WSOff = raw[11]
	fp.ClientTSVal = binary.LittleEndian.Uint32(raw[12:16])
	fp.SeenSec = binary.LittleEndian.Uint64(raw[16:24])
	copy(fp.RawOpts[:], raw[24:64])
	return fp, fp.Valid()
}

// KeyBytes returns a comparable signature of the observable TCP/IP characteristics
// (excluding SeenSec and ClientTSVal) used to throttle Entry->Terminal relays.
func (fp AdaptiveFP) Signature() [52]byte {
	var sig [52]byte
	raw := fp.MarshalBinary64()
	copy(sig[0:12], raw[0:12])
	copy(sig[12:52], raw[24:64])
	return sig
}

// TargetMSS resolves the desired TCP MSS for an adaptive profile and egress family.
func (fp AdaptiveFP) TargetMSS(profileName string, egressV6 bool) int {
	switch protocol.NormalizeFingerprintProfile(profileName) {
	case protocol.FingerprintAdaptiveWifi:
		if egressV6 {
			return 1440
		}
		return 1460
	case protocol.FingerprintAdaptiveCellular:
		if egressV6 {
			return cellularMSSv6
		}
		return cellularMSSv4
	default:
		mss := int(fp.MSS)
		if mss == 0 {
			if egressV6 {
				return 1440
			}
			return 1460
		}
		srcV6 := fp.Flags&AdaptiveFlagSrcV6 != 0
		if !srcV6 && egressV6 {
			mss -= 20
		} else if srcV6 && !egressV6 {
			mss += 20
		}
		if egressV6 {
			if mss < 1220 {
				return 1220
			}
			if mss > 1440 {
				return 1440
			}
		} else {
			if mss < 536 {
				return 536
			}
			if mss > 1460 {
				return 1460
			}
		}
		return mss
	}
}

// EphemeralPortRange selects the Linux IP_LOCAL_PORT_RANGE tuple (low, high).
// Windows/Apple and high-port adaptive clients use IANA 49152-65535; Linux uses 32768-60999.
func EphemeralPortRange(profileName string, fp *AdaptiveFP) (low, high uint16) {
	if protocol.IsAdaptiveFingerprintProfile(profileName) && fp != nil {
		if fp.Flags&AdaptiveFlagEphemeralHigh != 0 {
			return 49152, 65535
		}
		return 32768, 60999
	}
	osName, _ := protocol.SplitFingerprintProfile(profileName)
	switch osName {
	case protocol.FingerprintWin11, protocol.FingerprintApple:
		return 49152, 65535
	case protocol.FingerprintLinux:
		return 32768, 60999
	default:
		return 0, 0
	}
}

type clientIPKey struct {
	IP   [16]byte
	IsV6 uint8
	Pad  [3]byte
}

func makeClientIPKey(addr netip.Addr) (clientIPKey, bool) {
	if !addr.IsValid() {
		return clientIPKey{}, false
	}
	addr = addr.Unmap()
	var k clientIPKey
	if addr.Is4() {
		b4 := addr.As4()
		copy(k.IP[0:4], b4[:])
		k.IsV6 = 0
		return k, true
	}
	b16 := addr.As16()
	copy(k.IP[:], b16[:])
	k.IsV6 = 1
	return k, true
}
