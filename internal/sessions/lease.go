package sessions

import "time"

// revokeTransport is called outside the registry lock. An authorization change
// and the hourly controller may both revoke the same transport.
func (l *Lease) revokeTransport() {
	if l.nativeFence != nil {
		defer l.Close()
		l.nativeFenceOnce.Do(l.nativeFence)
		return
	}
	l.Close()
}

func (l *Lease) Close() {
	l.once.Do(func() {
		l.drain()
		r := l.registry
		r.mu.Lock()
		delete(r.connections, l.Info.ID)
		l.closed = true
		r.activityHistory.close(l)
		r.invalidateActivity(l)
		l.releaseResource()
		l.user.count--
		if !l.transit {
			l.user.clients--
			l.user.ips[l.Info.SourceIP]--
			if l.user.ips[l.Info.SourceIP] <= 0 {
				delete(l.user.ips, l.Info.SourceIP)
			}
		}
		r.mu.Unlock()
		l.closeHourly()
		if l.cancel != nil {
			l.cancel()
		}
		if !l.tracked {
			l.Finish()
		}
	})
}

// Account records payload bytes using pull-model single-writer counters
// drained on the 1s sampler tick and at Lease.Close.
func (l *Lease) Account(upload bool, n uint64) {
	if n == 0 {
		return
	}
	if upload {
		l.up.Add(n)
	} else {
		l.down.Add(n)
	}
	l.lastActiveUnix.Store(time.Now().Unix())
}

func (l *Lease) drain() (uint64, uint64) {
	var du, dd uint64
	for {
		prev := l.reportedUp.Load()
		cur := l.up.Load()
		if cur <= prev {
			break
		}
		if l.reportedUp.CompareAndSwap(prev, cur) {
			du = cur - prev
			l.user.upload.Add(du)
			if l.accounting != nil {
				l.accounting.upload.Add(du)
			}
			break
		}
	}
	for {
		prev := l.reportedDown.Load()
		cur := l.down.Load()
		if cur <= prev {
			break
		}
		if l.reportedDown.CompareAndSwap(prev, cur) {
			dd = cur - prev
			l.user.download.Add(dd)
			if l.accounting != nil {
				l.accounting.download.Add(dd)
			}
			break
		}
	}
	return du, dd
}

func (l *Lease) totalBytes() uint64 {
	return l.up.Load() + l.down.Load()
}
func (r *Registry) CloseUser(id int, tag string) {
	r.mu.RLock()
	var close []*Lease
	for _, l := range r.connections {
		if l.Info.UserID == id && (tag == "" || l.Info.InboundTag == tag) {
			close = append(close, l)
		}
	}
	r.mu.RUnlock()
	for _, l := range close {
		l.Close()
	}
}
func (r *Registry) CloseConnection(id string) bool {
	r.mu.RLock()
	l := r.connections[id]
	r.mu.RUnlock()
	if l == nil {
		return false
	}
	l.Close()
	return true
}
func (r *Registry) CloseAll() {
	r.mu.RLock()
	var close []*Lease
	for _, l := range r.connections {
		close = append(close, l)
	}
	r.mu.RUnlock()
	for _, l := range close {
		l.Close()
	}
}
func (r *Registry) CloseUserInbound(tag string) {
	r.mu.RLock()
	var close []*Lease
	for _, l := range r.connections {
		if l.Info.InboundTag == tag {
			close = append(close, l)
		}
	}
	r.mu.RUnlock()
	for _, l := range close {
		l.Close()
	}
}
