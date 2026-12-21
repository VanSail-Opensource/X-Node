//go:build !linux

package transport

import "net"

type BatchUDPConn struct {
	net.PacketConn
}

func NewBatchUDPConn(pc net.PacketConn, _ bool) *BatchUDPConn {
	return &BatchUDPConn{PacketConn: pc}
}
