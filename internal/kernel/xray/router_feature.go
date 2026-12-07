package xray

import (
	"context"
	"sync"
	"sync/atomic"

	approuter "github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"google.golang.org/protobuf/proto"
)

// The dispatcher keeps a reference to its Router for the lifetime of the
// core. Replace the implementation behind that reference when strategy or
// script changes. Decisions already in progress finish on the old instance.
type reloadableRouter struct {
	// mu fences paired routing/outbound publication only long enough to
	// capture immutable snapshots. DNS, scripts and matching run unlocked.
	mu         sync.RWMutex
	active     *routerGeneration
	ctx        context.Context
	dns        dns.Client
	outbounds  outbound.Manager
	dispatcher routing.Dispatcher
}

type routerGeneration struct {
	router approuter.Router
	refs   atomic.Int64
}

func (g *routerGeneration) release() {
	if g.refs.Add(-1) == 0 {
		_ = g.router.Close()
	}
}

func init() {
	common.Must(common.RegisterConfig((*RouterConfig)(nil), func(ctx context.Context, raw any) (any, error) {
		config := new(approuter.Config)
		if err := proto.Unmarshal(raw.(*RouterConfig).NativeValue, config); err != nil {
			return nil, err
		}
		r := &reloadableRouter{ctx: ctx}
		if err := core.RequireFeatures(ctx, func(d dns.Client, o outbound.Manager, dispatcher routing.Dispatcher) error {
			r.dns, r.outbounds, r.dispatcher = d, o, dispatcher
			g, err := r.build(config)
			if err == nil {
				r.active = g
			}
			return err
		}); err != nil {
			return nil, err
		}
		return r, nil
	}))
}

func installReloadableRouter(config *core.Config) {
	for i, app := range config.App {
		if app.Type == routerMessageType {
			config.App[i] = serial.ToTypedMessage(&RouterConfig{NativeValue: app.Value})
		}
	}
}

func (r *reloadableRouter) build(config *approuter.Config) (*routerGeneration, error) {
	g := new(routerGeneration)
	if err := g.router.Init(r.ctx, config, r.dns, r.outbounds, r.dispatcher); err != nil {
		return nil, err
	}
	g.refs.Store(1) // owned by the candidate, then by the active pointer
	return g, nil
}

func (r *reloadableRouter) acquire() *routerGeneration {
	r.mu.RLock()
	g := r.acquireLocked()
	r.mu.RUnlock()
	return g
}

func (r *reloadableRouter) acquireLocked() *routerGeneration {
	g := r.active
	if g != nil {
		g.refs.Add(1)
	}
	return g
}

func (r *reloadableRouter) swap(g *routerGeneration) *routerGeneration {
	r.mu.Lock()
	old := r.swapLocked(g)
	r.mu.Unlock()
	return old
}

func (r *reloadableRouter) swapLocked(g *routerGeneration) *routerGeneration {
	old := r.active
	r.active = g
	return old
}

func (*reloadableRouter) Type() any { return routing.RouterType() }

func (r *reloadableRouter) Start() error {
	g := r.acquire()
	if g == nil {
		return common.ErrNoClue
	}
	defer g.release()
	return g.router.Start()
}

func (r *reloadableRouter) Close() error {
	if old := r.swap(nil); old != nil {
		old.release()
	}
	return nil
}

func (r *reloadableRouter) PickRoute(ctx routing.Context) (routing.Route, error) {
	g := r.acquire()
	if g == nil {
		return nil, common.ErrNoClue
	}
	defer g.release()
	return g.router.PickRoute(ctx)
}

// PickRouteAndHandler is used by the native dispatcher adapter. It preserves
// the exact handler for a decision already in progress during a publication,
// including a tag removed from the new routing and outbound configuration.
func (r *reloadableRouter) PickRouteAndHandler(ctx routing.Context) (routing.Route, outbound.Handler, error) {
	r.mu.RLock()
	g := r.acquireLocked()
	var table *outboundTable
	if manager, ok := r.outbounds.(*managedManager); ok {
		table = manager.table.Load()
	}
	r.mu.RUnlock()
	if g == nil {
		return nil, nil, common.ErrNoClue
	}
	defer g.release()
	route, err := g.router.PickRoute(ctx)
	if err != nil {
		return nil, nil, err
	}
	tag := route.GetOutboundTag()
	if table != nil {
		if handler := table.tagged[tag]; handler != nil {
			return route, handler, nil
		}
	}
	// Preserve native dynamic tags that first became available during
	// matching. A missing tag must still fail closed in the dispatcher.
	if manager, ok := r.outbounds.(*managedManager); ok {
		return route, manager.getManagedHandler(tag), nil
	}
	return route, r.outbounds.GetHandler(tag), nil
}

func (r *reloadableRouter) AddRule(config *serial.TypedMessage, appendOnly bool) error {
	g := r.acquire()
	if g == nil {
		return common.ErrNoClue
	}
	defer g.release()
	return g.router.AddRule(config, appendOnly)
}

func (r *reloadableRouter) RemoveRule(tag string) error {
	g := r.acquire()
	if g == nil {
		return common.ErrNoClue
	}
	defer g.release()
	return g.router.RemoveRule(tag)
}

func (r *reloadableRouter) ListRule() []routing.Route {
	g := r.acquire()
	if g == nil {
		return nil
	}
	defer g.release()
	return g.router.ListRule()
}

func (r *reloadableRouter) GetPrincipleTarget(tag string) ([]string, error) {
	g := r.acquire()
	if g == nil {
		return nil, common.ErrNoClue
	}
	defer g.release()
	return g.router.GetPrincipleTarget(tag)
}

func (r *reloadableRouter) SetOverrideTarget(tag, target string) error {
	g := r.acquire()
	if g == nil {
		return common.ErrNoClue
	}
	defer g.release()
	return g.router.SetOverrideTarget(tag, target)
}

func (r *reloadableRouter) GetOverrideTarget(tag string) (string, error) {
	g := r.acquire()
	if g == nil {
		return "", common.ErrNoClue
	}
	defer g.release()
	return g.router.GetOverrideTarget(tag)
}
