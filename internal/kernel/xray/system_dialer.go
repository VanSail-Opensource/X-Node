package xray

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet"
)

type diagKey struct{}

type flowDiag struct {
	dialFailed atomic.Bool
}

var (
	errOutboundDialFailed = errors.New("outbound dial failed")
	installDialerOnce     sync.Once
)

func installSystemDialer() {
	installDialerOnce.Do(func() {
		internet.UseAlternativeSystemDialer(&xnodeSystemDialer{
			fallback: &internet.DefaultSystemDialer{},
		})
	})
}

func recordDialResult(ctx context.Context, err error) {
	if err == nil || errors.Is(err, context.Canceled) {
		return
	}
	if diag, ok := ctx.Value(diagKey{}).(*flowDiag); ok && diag != nil {
		diag.dialFailed.Store(true)
	}
}

func classifyFlow(ctx context.Context, ob *session.Outbound, dest net.Destination) (network, proto string, hasSNI, isQUICUnsniffed bool) {
	network = strings.ToLower(dest.Network.String())
	if content := session.ContentFromContext(ctx); content != nil {
		raw := strings.ToLower(strings.TrimSpace(content.Protocol))
		switch {
		case strings.Contains(raw, "bittorrent"):
			proto = "bittorrent"
		case strings.Contains(raw, "quic"):
			proto = "quic"
		case strings.Contains(raw, "tls"):
			proto = "tls"
		case strings.Contains(raw, "http"):
			proto = "http"
		}
	}
	hasDomain := dest.Address.Family().IsDomain() ||
		(ob != nil && ob.RouteTarget.Address != nil && ob.RouteTarget.Address.Family().IsDomain()) ||
		(ob != nil && ob.OriginalTarget.Address != nil && ob.OriginalTarget.Address.Family().IsDomain())
	hasSNI = hasDomain || proto == "tls" || proto == "http" || proto == "quic"
	isQUICUnsniffed = network == "udp" && int(dest.Port) == 443 && !hasSNI
	return network, proto, hasSNI, isQUICUnsniffed
}

func resolveAbuseTarget(b *integration, id int, h *managedOutbound, dest net.Destination, network string, hasSNI bool) (target outbound.Handler, pinned outbound.Handler, tag string, block bool) {
	target, tag = h.Handler, h.Tag()
	if b.AbuseOverride == nil || strings.HasPrefix(tag, "_xnode_") || tag == "block" {
		return target, nil, tag, false
	}
	destIP := ""
	if dest.Address.Family().IsIP() {
		destIP = dest.Address.IP().String()
	}
	overrideTag, shouldBlock := b.AbuseOverride(id, tag, destIP, int(dest.Port), network, hasSNI)
	if shouldBlock {
		return nil, nil, tag, true
	}
	if overrideTag != "" && overrideTag != tag && b.LookupOutbound != nil {
		if alt := b.LookupOutbound(overrideTag); alt != nil {
			if mh, ok := alt.(*managedOutbound); ok {
				return mh.Handler, mh, mh.Tag(), false
			}
			return alt, alt, alt.Tag(), false
		}
	}
	return target, nil, tag, false
}
