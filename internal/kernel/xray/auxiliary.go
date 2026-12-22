package xray

import (
	"sync/atomic"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

func storeTagSet(target *atomic.Pointer[map[string]bool], tags map[string]bool) {
	copyMap := make(map[string]bool, len(tags))
	for tag, enabled := range tags {
		copyMap[tag] = enabled
	}
	target.Store(&copyMap)
}

func tagAllowed(target *atomic.Pointer[map[string]bool], tag string) bool {
	tags := target.Load()
	return tags != nil && (*tags)[tag]
}

func (b *integration) setAuxiliary(tags map[string]bool) {
	storeTagSet(&b.Auxiliary, tags)
}

func (b *integration) auxiliaryAllowed(tag string) bool {
	return tagAllowed(&b.Auxiliary, tag)
}

func (b *integration) setReverseBridges(tags map[string]bool) {
	storeTagSet(&b.ReverseBridges, tags)
}

func (b *integration) reverseAllowed(tag string) bool {
	return tagAllowed(&b.ReverseBridges, tag)
}

func (b *integration) setReversePolicies(policies map[string]protocol.ReverseBridgePolicy) {
	copyMap := make(map[string]protocol.ReverseBridgePolicy, len(policies))
	for tag, p := range policies {
		copyMap[tag] = p
	}
	b.ReversePolicies.Store(&copyMap)
}

func (b *integration) reversePolicy(tag string) (protocol.ReverseBridgePolicy, bool) {
	policies := b.ReversePolicies.Load()
	if policies == nil {
		return protocol.ReverseBridgePolicy{}, false
	}
	p, ok := (*policies)[tag]
	return p, ok
}

func (b *integration) setReverseOutboundTags(tags map[string]bool) {
	storeTagSet(&b.ReverseOutboundTags, tags)
}

func (b *integration) isReverseOutbound(tag string) bool {
	return tagAllowed(&b.ReverseOutboundTags, tag)
}
