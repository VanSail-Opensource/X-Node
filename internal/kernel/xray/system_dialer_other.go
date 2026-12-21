//go:build !linux

package xray

import (
	"context"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

type xnodeSystemDialer struct {
	fallback *internet.DefaultSystemDialer
}

func (d *xnodeSystemDialer) DestIpAddress() net.IP { return d.fallback.DestIpAddress() }

func (d *xnodeSystemDialer) Dial(ctx context.Context, src net.Address, dest net.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	conn, err := d.fallback.Dial(ctx, src, dest, sockopt)
	recordDialResult(ctx, err)
	return conn, err
}
