//go:build !linux

package netfp

import (
	"context"
	"net/netip"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

type FingerprintStats struct {
	SYNRewritten        uint64
	WSMismatch          uint64
	PostSYNIPIDFixed    uint64
	PostSYNWinShaped    uint64
	TSValRewritten      uint64
	TSecrRestored       uint64
	PostSYNTTLFixed     uint64
	AdaptiveSYNCaptured uint64
}

func StartTCX(context.Context) error  { return nil }
func StopTCX()                        {}
func Stats() (uint64, uint64)         { return 0, 0 }
func ExtendedStats() FingerprintStats { return FingerprintStats{} }
func AttachedInterfaces() []string    { return nil }
func SetInboundPorts([]uint16) error  { return nil }
func LookupClientFP(netip.Addr) (AdaptiveFP, bool) {
	return AdaptiveFP{}, false
}
func BindUserAdaptiveFP(int, AdaptiveFP) error { return nil }
func LookupUserAdaptiveFP(int) (AdaptiveFP, bool) {
	return AdaptiveFP{}, false
}
func BindSocketAdaptiveFP(uint64, AdaptiveFP) error { return nil }
func RuntimeState() protocol.FeatureRuntimeState {
	return protocol.FeatureRuntimeState{Mode: "user_space_only", Reason: "unsupported_os"}
}
