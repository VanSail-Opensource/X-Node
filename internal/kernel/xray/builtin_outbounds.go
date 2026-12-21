package xray

import (
	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

// appendBuiltinOutbounds injects standardized _xnode_block (always) and optional
// _xnode_warp (WireGuard) tags so member DIY rules can target them directly.
func appendBuiltinOutbounds(outs []any, warp *protocol.WarpConfig) []any {
	hasBlock, hasWarp := false, false
	for _, entry := range outs {
		if m, ok := entry.(map[string]any); ok {
			switch m["tag"] {
			case protocol.BuiltinBlockOutboundTag:
				hasBlock = true
			case protocol.BuiltinWarpOutboundTag:
				hasWarp = true
			}
		}
	}
	if !hasBlock {
		outs = append(outs, map[string]any{
			"tag":      protocol.BuiltinBlockOutboundTag,
			"protocol": "blackhole",
			"settings": map[string]any{"response": map[string]any{"type": "none"}},
		})
	}
	if warp != nil && warp.Enabled && !hasWarp {
		mtu := warp.MTU
		if mtu == 0 {
			mtu = 1280
		}
		peer := map[string]any{
			"publicKey": warp.PublicKey,
			"endpoint":  warp.Endpoint,
		}
		addresses := warp.Addresses
		if len(addresses) == 0 {
			addresses = []string{"172.16.0.2/32"}
		}
		settings := map[string]any{
			"noKernelTun": true,
			"secretKey":   warp.SecretKey,
			"address":     addresses,
			"peers":       []any{peer},
			"mtu":         mtu,
		}
		if len(warp.Reserved) == 3 {
			settings["reserved"] = warp.Reserved
		}
		outs = append(outs, map[string]any{
			"tag":      protocol.BuiltinWarpOutboundTag,
			"protocol": "wireguard",
			"settings": settings,
		})
	}
	return outs
}
