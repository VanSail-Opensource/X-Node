package xray

import (
	"context"
	"net/netip"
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

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
	"github.com/VanSail-Opensource/X-Node/internal/sessions"
)

type bridgeKey struct{}
type leaseKey struct{}
type egressPolicyKey struct{}
type skipEgressPolicyKey struct{}
type integration struct {
	Observe             func(InboundObservation)
	ObserveClientIP     func(userID int, ip netip.Addr)
	AbuseObserve        func(userID int, destIP string, destPort int, network string, proto string, hasSNI bool, isQUICUnsniffed bool, upBytes, downBytes uint64, dur time.Duration, dialErr error)
	AbuseOverride       func(userID int, tag string, destIP string, destPort int, network string, hasSNI bool) (overrideTag string, block bool)
	LookupOutbound      func(tag string) outbound.Handler
	Registry            *sessions.Registry
	BanNanos            atomic.Int64
	stopping            atomic.Bool
	Auxiliary           atomic.Pointer[map[string]bool]
	ReverseBridges      atomic.Pointer[map[string]bool]
	ReversePolicies     atomic.Pointer[map[string]protocol.ReverseBridgePolicy]
	ReverseOutboundTags atomic.Pointer[map[string]bool]
	inboundGate         atomic.Pointer[inboundGate]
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
		if si != nil && h.bridge.reverseAllowed(si.Tag) {
			if policy, ok := h.bridge.reversePolicy(si.Tag); ok {
				ctx = context.WithValue(ctx, egressPolicyKey{}, policy)
			}
		}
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
	network, proto, hasSNI, isQUICUnsniffed := classifyFlow(ctx, obs[len(obs)-1], dest)
	targetHandler, pinnedAlt, targetTag, block := resolveAbuseTarget(h.bridge, id, h, dest, network, hasSNI)
	if block {
		return
	}
	if pinnedAlt != nil {
		defer runtime.KeepAlive(pinnedAlt)
	}
	if !lease.TrackOutbound(targetTag) {
		return
	}
	var diag flowDiag
	child = context.WithValue(context.WithValue(child, leaseKey{}, lease), diagKey{}, &diag)
	if h.bridge.isReverseOutbound(targetTag) {
		child = context.WithValue(child, skipEgressPolicyKey{}, true)
	}
	if h.bridge.ObserveClientIP != nil && si.Source.Address != nil && si.Source.Address.Family().IsIP() {
		if addr, ok := netip.AddrFromSlice(si.Source.Address.IP()); ok {
			h.bridge.ObserveClientIP(id, addr.Unmap())
		}
	}
	if targetTag == "_xnode_torrent" {
		h.bridge.Registry.Ban(id, time.Now().Add(time.Duration(h.bridge.BanNanos.Load())))
		return
	}
	stop := context.AfterFunc(child, lease.Close)
	defer stop()
	started := time.Now()
	var upCounter, downCounter atomic.Uint64
	// Disable raw socket splice so Vision/REALITY flows traverse meterReader/meterWriter for exact byte accounting.
	copied := *si
	copied.CanSpliceCopy = 3
	copied.Conn = nil
	child = session.ContextWithInbound(child, &copied)
	wrapped := &transport.Link{Reader: &meterReader{Reader: link.Reader, lease: lease, total: &upCounter}, Writer: &meterWriter{Writer: link.Writer, lease: lease, total: &downCounter}}
	if flow, hourlyMode := lease.HourlyFlow(); hourlyMode {
		if flow == nil {
			return
		}
		reader := &hourlyReader{Reader: link.Reader, ctx: child, cancel: cancel, lease: lease, total: &upCounter, acquire: hourlyAcquirer(flow), datagram: lease.Info.Network == "udp"}
		writer := &hourlyWriter{Writer: link.Writer, ctx: child, cancel: cancel, lease: lease, total: &downCounter, acquire: hourlyAcquirer(flow), datagram: lease.Info.Network == "udp"}
		defer reader.releasePending()
		wrapped = &transport.Link{Reader: reader, Writer: writer}
	}
	targetHandler.Dispatch(child, wrapped)
	if h.bridge.AbuseObserve != nil {
		destIP := ""
		if dest.Address.Family().IsIP() {
			destIP = dest.Address.IP().String()
		}
		var dialErr error
		if diag.dialFailed.Load() {
			dialErr = errOutboundDialFailed
		}
		h.bridge.AbuseObserve(id, destIP, int(dest.Port), network, proto, hasSNI, isQUICUnsniffed, upCounter.Load(), downCounter.Load(), time.Since(started), dialErr)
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
