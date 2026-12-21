//go:build !linux

package netfp

import (
	"context"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

func StartTCX(context.Context) error { return nil }

func StopTCX() {}

func Stats() (uint64, uint64) { return 0, 0 }

func AttachedInterfaces() []string { return nil }

func RuntimeState() protocol.FeatureRuntimeState {
	return protocol.FeatureRuntimeState{
		Mode:   "user_space_only",
		Reason: "unsupported_platform",
	}
}
