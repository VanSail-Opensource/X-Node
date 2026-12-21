package xray

import "time"

type abuseObserveFunc = func(userID int, destIP string, destPort int, network string, proto string, hasSNI bool, isQUICUnsniffed bool, upBytes, downBytes uint64, dur time.Duration, dialErr error)
type abuseOverrideFunc = func(userID int, tag string, destIP string, destPort int, network string, hasSNI bool) (string, bool)

// SetAbuseHooks wires optional abuse feature observation and outbound override
// callbacks into the runtime and any active managed bridge.
func (r *Runtime) SetAbuseHooks(observe abuseObserveFunc, override abuseOverrideFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.abuseObserve = observe
	r.abuseOverride = override
	if r.bridge != nil {
		r.bridge.AbuseObserve = observe
		r.bridge.AbuseOverride = override
	}
}
