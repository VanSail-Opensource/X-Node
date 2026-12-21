//go:build !linux

package firewall

import "github.com/VanSail-Opensource/X-Node/internal/protocol"

func (g *Guard) EIMNATState(enabled bool) protocol.FeatureRuntimeState {
	if !enabled {
		return protocol.FeatureRuntimeState{Mode: protocol.FeatureModeOff}
	}
	return protocol.FeatureRuntimeState{Mode: protocol.FeatureModeOff, Reason: "non_linux_platform"}
}
