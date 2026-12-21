//go:build !linux

package netfp

import (
	"context"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

type FingerprintStats struct {
	SYNRewritten     uint64
	WSMismatch       uint64
	PostSYNIPIDFixed uint64
	PostSYNWinShaped uint64
	TSValRewritten   uint64
	TSecrRestored    uint64
	PostSYNTTLFixed  uint64
}

func StartTCX(context.Context) error  { return nil }
func StopTCX()                        {}
func Stats() (uint64, uint64)         { return 0, 0 }
func ExtendedStats() FingerprintStats { return FingerprintStats{} }
func AttachedInterfaces() []string    { return nil }
func RuntimeState() protocol.FeatureRuntimeState {
	return protocol.FeatureRuntimeState{Mode: "user_space_only", Reason: "unsupported_os"}
}
