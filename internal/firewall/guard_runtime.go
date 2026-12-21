package firewall

import (
	"context"
	"github.com/VanSail-Opensource/X-Node/internal/protocol"
	"sync"
	"time"
)

func (g *Guard) Run(ctx context.Context, send func(protocol.Message, bool) bool) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var workers sync.WaitGroup
	defer func() { g.mu.Lock(); g.closeSourceLookups(); g.mu.Unlock() }()
	defer workers.Wait()
	nextReport := time.Time{}
	nextCleanup := time.Now().Add(time.Minute)
	applyCh := make(chan uint64, 1)
	var appliedGen uint64
	var desiredGen uint64
	workers.Add(1)
	go func() {
		defer workers.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case gen := <-applyCh:
				// Execute Netlink enforcement outside the tick loop's lock hold,
				// serialized through this single applier goroutine with generation fencing.
				g.mu.Lock()
				if gen < appliedGen {
					g.mu.Unlock()
					continue
				}
				e := g.enforce(ctx)
				appliedGen = gen
				g.applying = false
				if e != nil {
					g.kernelError = "FIREWALL_SYNC_PENDING"
				} else {
					g.kernelError = ""
				}
				g.mu.Unlock()
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			g.mu.Lock()
			_ = g.compact()
			g.mu.Unlock()
			return
		case ids := <-g.acks:
			g.mu.Lock()
			_ = g.acknowledge(ids)
			g.mu.Unlock()
		case <-ticker.C:
			g.mu.Lock()
			g.automatic.prune(time.Now())
			err := g.flushPending()
			if err == nil {
				err = g.processHits(time.Now().UTC())
			}
			if err == nil {
				err = g.expire(time.Now().UTC())
			}
			if err == nil && (g.dirty || g.sourcesDirty) && !g.applying && g.enforcementDue(time.Now()) {
				g.applying = true
				desiredGen++
				gen := desiredGen
				select {
				case applyCh <- gen:
				default:
					g.applying = false
				}
			}
			if err == nil && (g.journalBytes > 32<<20 || time.Since(g.compacted) > time.Hour) {
				err = g.compact()
			}
			if err != nil {
				send(protocol.New("agent.error", "", 0, map[string]string{"error": "firewall durable state remains pending"}), false)
			}
			if !time.Now().Before(nextReport) {
				if policy := g.policy.Load(); policy != nil && policy.MasterControlled {
					status := g.statusLocked()
					send(protocol.New("firewall.events", "", 0, protocol.FirewallEvents{State: &status, InstanceID: g.state.EventNamespace, Events: g.pendingEvents(protocol.MaxFirewallEventsPerFrame), Dropped: g.dropped.Load(), KernelReady: g.kernelReady.Load()}), true)
				}
				nextReport = time.Now().Add(5 * time.Second)
			}
			g.mu.Unlock()
			if !time.Now().Before(nextCleanup) {
				g.cleanupExpiredSources(ctx)
				nextCleanup = time.Now().Add(time.Minute)
			}
		}
	}
}
