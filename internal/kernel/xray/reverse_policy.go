package xray

import (
	"encoding/json"
	"maps"
	"net/netip"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

func (r *Runtime) SetClientIPObserver(observe func(userID int, ip netip.Addr)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.observeClientIP = observe
}

func cloneReversePolicies(src map[string]protocol.ReverseBridgePolicy) map[string]protocol.ReverseBridgePolicy {
	if len(src) == 0 {
		return nil
	}
	return maps.Clone(src)
}

// extractReverseOutboundTags finds entry-node VLESS reverse portal bridge tags
// encoded inside synthetic bridge user credentials so entry sockets never apply
// member fingerprint or EIM-NAT marks to internal tunnel traffic.
func extractReverseOutboundTags(users []protocol.User) map[string]bool {
	var tags map[string]bool
	for _, user := range users {
		for _, raw := range user.Credentials {
			var account struct {
				Reverse *struct {
					Tag string `json:"tag"`
				} `json:"reverse"`
			}
			if json.Unmarshal(raw, &account) == nil && account.Reverse != nil && account.Reverse.Tag != "" {
				if tags == nil {
					tags = make(map[string]bool)
				}
				tags[account.Reverse.Tag] = true
			}
		}
	}
	return tags
}
