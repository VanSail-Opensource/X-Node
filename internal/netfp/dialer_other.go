//go:build !linux

package netfp

import (
	"syscall"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

func ApplySocketOptions(string, syscall.RawConn, string, bool, int) error {
	return nil
}

func RuntimeState() protocol.FeatureRuntimeState {
	return protocol.FeatureRuntimeState{
		Mode:   "user_space_only",
		Reason: "non_linux_platform",
	}
}
