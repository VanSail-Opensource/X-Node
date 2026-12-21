package sessions

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

type accountingKey struct {
	user   int
	period string
}
type accountingCounters struct {
	upload, download atomic.Uint64
	leases           int
	generation       uint64
}
type AccountingCounter struct {
	UserID           int
	Period           string
	Upload, Download uint64
	Generation       uint64
}

func (r *Registry) Acquire(ctx context.Context, id int, identity, tag, ip, destination, network string, port int, cancel func()) (*Lease, error) {
	return r.acquireHourly(ctx, id, identity, tag, ip, destination, network, port, cancel, false, nil)
}

// AcquireTracked keeps a separate completion barrier after admission slots are released.
func (r *Registry) AcquireTracked(ctx context.Context, id int, identity, tag, ip, destination, network string, port int, cancel func()) (*Lease, error) {
	return r.acquireHourly(ctx, id, identity, tag, ip, destination, network, port, cancel, true, nil)
}

func (r *Registry) initializeAccounting(lease *Lease, tracked bool) {
	lease.accountingKey = accountingKey{lease.Info.UserID, lease.user.policy.AccountingPeriod}
	lease.tracked, lease.finished = tracked, make(chan struct{})
	if r.inflight == nil {
		r.inflight = map[string]*Lease{}
	}
	if tracked {
		r.inflight[lease.Info.ID] = lease
		lease.user.handlers++
	}
	if lease.user.policy.AccountingPeriod == "" {
		return
	}
	if r.accounting == nil {
		r.accounting = map[accountingKey]*accountingCounters{}
	}
	key := lease.accountingKey
	counter := r.accounting[key]
	if counter == nil {
		counter = &accountingCounters{generation: r.sequence}
		r.accounting[key] = counter
	}
	counter.leases++
	lease.accounting = counter
}

// Finish is called when the native outbound handler has completed all payload copying.
func (l *Lease) Finish() {
	l.finishOnce.Do(func() {
		l.drain()
		l.registry.mu.Lock()
		delete(l.registry.inflight, l.Info.ID)
		l.nativeFinished = true
		if l.closed {
			l.registry.activityHistory.close(l)
		}
		l.releaseResource()
		if l.tracked {
			l.user.handlers--
		}
		if l.accounting != nil {
			l.accounting.leases--
		}
		l.registry.mu.Unlock()
		close(l.finished)
	})
}

// AccountingCounters keeps old-period counters reachable until their leases and sampler finish.
func (r *Registry) AccountingCounters() []AccountingCounter {
	r.DrainAllCounters()
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]AccountingCounter, 0, len(r.accounting))
	for key, value := range r.accounting {
		out = append(out, AccountingCounter{UserID: key.user, Period: key.period, Upload: value.upload.Load(), Download: value.download.Load(), Generation: value.generation})
	}
	return out
}

// PruneAccounting retires only the exact counters successfully persisted by the sampler.
func (r *Registry) PruneAccounting(captured []AccountingCounter) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, sample := range captured {
		key := accountingKey{sample.UserID, sample.Period}
		value := r.accounting[key]
		if value == nil || value.generation != sample.Generation || value.leases != 0 || value.upload.Load() != sample.Upload || value.download.Load() != sample.Download {
			continue
		}
		u := r.users[key.user]
		if u == nil || u.policy.AccountingPeriod != key.period || len(u.policy.InboundTags) == 0 {
			delete(r.accounting, key)
		}
	}
}

func (r *Registry) SetRates(delta protocol.Traffic, elapsed float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rates = nil
	if elapsed <= 0 {
		return
	}
	for id, user := range r.users {
		if user.policy.AccountingPeriod == "" {
			continue
		}
		if r.rates == nil {
			r.rates = map[int]protocol.UserRate{}
		}
		r.rates[id] = protocol.UserRate{UploadBytesPerSecond: float64(delta[id][0]) / elapsed, DownloadBytesPerSecond: float64(delta[id][1]) / elapsed, SampleSeconds: elapsed}
	}
}

func (r *Registry) ExpireUsers(now time.Time) {
	r.mu.RLock()
	controller := r.hourly
	var expired []*Lease
	for _, user := range r.users {
		if user.count != 0 && expiredOrdinaryUser(user, now) {
			// Capture matching leases in one pass, under the same policy
			// snapshot. Idle expired users must not trigger any flow scan.
			for _, lease := range r.connections {
				if expiredOrdinaryUser(r.users[lease.Info.UserID], now) {
					expired = append(expired, lease)
				}
			}
			break
		}
	}
	r.mu.RUnlock()
	if controller != nil {
		controller.ExpirePaid(now)
	}
	for _, lease := range expired {
		lease.Close()
	}
}

func expiredOrdinaryUser(user *userState, now time.Time) bool {
	return user != nil && user.policy.Hourly == nil && user.policy.ValidUntil != nil && !user.policy.ValidUntil.After(now)
}

// Quiesce requires an admission fence, closes streams, and waits for their native handlers.
// The returned release function must run after the actor seals its traffic barrier.
func (r *Registry) Quiesce(ctx context.Context, id int) (func(), error) {
	r.mu.Lock()
	for userID, user := range r.users {
		if id != 0 && userID != id {
			continue
		}
		if len(user.policy.InboundTags) > 0 && !user.policy.BlockNew && (user.policy.ValidUntil == nil || user.policy.ValidUntil.After(time.Now())) {
			r.mu.Unlock()
			return nil, errors.New("traffic quiescence requires blocked admission")
		}
	}
	if r.fences == nil {
		r.fences = map[int]int{}
	}
	r.fences[id]++
	var tracked []*Lease
	for _, lease := range r.inflight {
		if id == 0 || lease.Info.UserID == id || lease.accountingKey.user == id {
			tracked = append(tracked, lease)
		}
	}
	r.mu.Unlock()
	release := func() {
		r.mu.Lock()
		r.fences[id]--
		if r.fences[id] == 0 {
			delete(r.fences, id)
		}
		r.mu.Unlock()
	}
	if id == 0 {
		r.CloseAll()
	} else {
		r.CloseUser(id, "")
	}
	// Identity replacement can move the live principal while a handler still
	// contributes to the original accounting key. Close every captured handler
	// before waiting, including those no longer selected by CloseUser.
	for _, lease := range tracked {
		lease.Close()
	}
	for _, lease := range tracked {
		select {
		case <-lease.finished:
		case <-ctx.Done():
			release()
			return nil, ctx.Err()
		}
	}
	return release, nil
}
