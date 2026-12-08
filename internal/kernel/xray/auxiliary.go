package xray

import "sync/atomic"

func storeTagSet(target *atomic.Pointer[map[string]bool], tags map[string]bool) {
	copy := make(map[string]bool, len(tags))
	for tag, enabled := range tags {
		copy[tag] = enabled
	}
	target.Store(&copy)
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
