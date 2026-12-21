package xray

import (
	"context"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"

	"github.com/VanSail-Opensource/X-Node/internal/sessions"
)

type bridgeKey struct{}
type leaseKey struct{}
type integration struct {
	Observe        func(InboundObservation)
	AbuseObserve   func(userID int, destIP string, destPort int, network string, proto string, hasSNI bool, isQUICUnsniffed bool, upBytes, downBytes uint64, dur time.Duration, dialErr error)
	AbuseOverride  func(userID int, tag string, destIP string, destPort int, network string, hasSNI bool) (overrideTag string, block bool)
	Registry       *sessions.Registry
	BanNanos       atomic.Int64
	stopping       atomic.Bool
	Auxiliary      atomic.Pointer[map[string]bool]
	ReverseBridges atomic.Pointer[map[string]bool]
	inboundGate    atomic.Pointer[inboundGate]
}
type managedOutbound struct {
	outbound.Handler
	bridge   *integration
	lifetime *outboundLifetime
}

func (h *managedOutbound) SenderSettings() *serial.TypedMessage {
	settings := h.Handler.SenderSettings()
	runtime.KeepAlive(h)
	return settings
}

func (h *managedOutbound) ProxySettings() *serial.TypedMessage {
	settings := h.Handler.ProxySettings()
	runtime.KeepAlive(h)
	return settings
}

func (h *managedOutbound) Dispatch(ctx context.Context, link *transport.Link) {
	// Native routing looks up the handler before dispatching. The wrapper
	// remains a lifetime pin from lookup until the concrete handler returns.
	defer func() { runtime.KeepAlive(h) }()
	if h.bridge.stopping.Load() || ctx.Err() != nil {
		_ = common.Interrupt(link.Reader)
		_ = common.Interrupt(link.Writer)
		return
	}
	si := session.InboundFromContext(ctx)
	// Native forwarding and VLESS/native reverse bridges admit streams with an empty email.
	if si == nil || si.Tag == coreDNSTag || (si.User == nil || si.User.Email == "") && (h.bridge.auxiliaryAllowed(si.Tag) || h.bridge.reverseAllowed(si.Tag)) {
		h.Handler.Dispatch(ctx, link)
		return
	}
	if lease, ok := ctx.Value(leaseKey{}).(*sessions.Lease); ok {
		if !lease.TrackOutbound(h.Tag()) {
			common.Interrupt(link.Reader)
			_ = common.Interrupt(link.Writer)
			return
		}
		h.Handler.Dispatch(ctx, link)
		return
	} // Chained outbounds share one reservation.
	reject := func() { _ = common.Interrupt(link.Reader); _ = common.Interrupt(link.Writer) }
	if si.User == nil || !strings.HasPrefix(si.User.Email, "user@") {
		reject()
		return
	}
	identityID, _, _ := strings.Cut(strings.TrimPrefix(si.User.Email, "user@"), ":")
	id, err := strconv.Atoi(identityID)
	if err != nil || id <= 0 {
		reject()
		return
	}
	obs := session.OutboundsFromContext(ctx)
	if len(obs) == 0 {
		reject()
		return
	}
	dest := obs[len(obs)-1].Target
	child, cancel := context.WithCancel(ctx)
	connection := si.Conn
	lease, err := h.bridge.Registry.AcquireTrackedWithTransportFence(child, id, si.User.Email, si.Tag, si.Source.Address.IP().String(), dest.NetAddr(), strings.ToLower(dest.Network.String()), int(dest.Port), func() { cancel(); reject() }, func() {
		if connection != nil {
			_ = connection.Close()
		}
	})
	if err != nil {
		cancel()
		reject()
		return
	}
	defer func() { lease.Close(); lease.Finish() }()
	if !lease.TrackOutbound(h.Tag()) {
		return
	}
	// Apply abuse override for TCP/UDP without overriding explicit block or _xnode_* internal tags.
	if h.bridge.AbuseOverride != nil && !strings.HasPrefix(h.Tag(), "_xnode_") && h.Tag() != "block" {
		destIP := ""
		if dest.Address.Family().IsIP() {
			destIP = dest.Address.IP().String()
		}
		if _, block := h.bridge.AbuseOverride(id, h.Tag(), destIP, int(dest.Port), strings.ToLower(dest.Network.String()), dest.Address.Family().IsDomain()); block {
			return
		}
	}
	child = context.WithValue(child, leaseKey{}, lease)
	if h.Tag() == "_xnode_torrent" {
		h.bridge.Registry.Ban(id, time.Now().Add(time.Duration(h.bridge.BanNanos.Load())))
		return
	}
	stop := context.AfterFunc(child, lease.Close)
	defer stop()
	started := time.Now()
	var upCounter, downCounter atomic.Uint64
	// Preserve native splice(2) for direct non-hourly flows; only disable raw splice for hourly byte-grant enforcement.
	wrapped := &transport.Link{Reader: &meterReader{Reader: link.Reader, lease: lease, total: &upCounter}, Writer: &meterWriter{Writer: link.Writer, lease: lease, total: &downCounter}}
	if flow, hourlyMode := lease.HourlyFlow(); hourlyMode {
		if flow == nil {
			return
		}
		copied := *si
		copied.CanSpliceCopy = 3
		copied.Conn = nil
		child = session.ContextWithInbound(child, &copied)
		reader := &hourlyReader{Reader: link.Reader, ctx: child, cancel: cancel, lease: lease, acquire: hourlyAcquirer(flow), datagram: lease.Info.Network == "udp"}
		writer := &hourlyWriter{Writer: link.Writer, ctx: child, cancel: cancel, lease: lease, acquire: hourlyAcquirer(flow), datagram: lease.Info.Network == "udp"}
		defer reader.releasePending()
		wrapped = &transport.Link{Reader: reader, Writer: writer}
	}
	h.Handler.Dispatch(child, wrapped)
	if h.bridge.AbuseObserve != nil {
		destIP := ""
		if dest.Address.Family().IsIP() {
			destIP = dest.Address.IP().String()
		}
		h.bridge.AbuseObserve(id, destIP, int(dest.Port), strings.ToLower(dest.Network.String()), "", dest.Address.Family().IsDomain(), false, upCounter.Load(), downCounter.Load(), time.Since(started), child.Err())
	}
}

type meterReader struct {
	buf.Reader
	lease *sessions.Lease
	total *atomic.Uint64
}

func (r *meterReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if len(mb) > 0 {
		n := uint64(mb.Len())
		r.lease.Account(true, n)
		r.total.Add(n)
	}
	return mb, err
}
func (r *meterReader) Interrupt() { common.Interrupt(r.Reader) }

type meterWriter struct {
	buf.Writer
	lease *sessions.Lease
	total *atomic.Uint64
}

func (w *meterWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	n := uint64(mb.Len())
	err := w.Writer.WriteMultiBuffer(mb)
	if err == nil {
		w.lease.Account(false, n)
		w.total.Add(n)
	}
	return err
}
func (w *meterWriter) Close() error { return common.Close(w.Writer) }
