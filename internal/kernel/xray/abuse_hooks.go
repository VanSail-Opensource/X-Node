package xray

import "time"

// SetAbuseHooks wires optional abuse feature observation and outbound override
// callbacks into the managed bridge.
func (r *Runtime) SetAbuseHooks(
	observe func(userID int, destIP string, destPort int, network string, proto string, hasSNI bool, isQUICUnsniffed bool, upBytes, downBytes uint64, dur time.Duration, dialErr error),
	override func(userID int, tag string, destIP string, destPort int, network string, hasSNI bool) (string, bool),
) {
	r.bridge.AbuseObserve = observe
	r.bridge.AbuseOverride = override
}
