//go:build !linux

package netfp

import "github.com/VanSail-Opensource/X-Node/internal/protocol"

type EIMNATStats struct {
	MappingsCreated  uint64
	EgressPackets    uint64
	IngressPackets   uint64
	ICMPRewrites     uint64
	CollisionsSolved uint64
	AllocFailures    uint64
	GCDeleted        uint64
}

func ConfigureEIMNAT(*protocol.EIMNATConfig, bool) {}
func EIMTCXActive() bool                           { return false }
func EIMTCXReason() string                         { return "unsupported_os" }
func EIMStats() EIMNATStats                        { return EIMNATStats{} }
