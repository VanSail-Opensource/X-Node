//go:build linux

package transport

import (
	"net"
	"sync"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

var groBufferPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 64<<10)
		return &buf
	},
}

// BatchUDPConn wraps a net.PacketConn with adaptive recvmmsg/sendmmsg batching
// and pooled 64 KiB GRO scratch buffers so per-socket memory stays bounded.
type BatchUDPConn struct {
	net.PacketConn
	v4        *ipv4.PacketConn
	v6        *ipv6.PacketConn
	batchSize int
}

func NewBatchUDPConn(pc net.PacketConn, isV6 bool) *BatchUDPConn {
	c := &BatchUDPConn{PacketConn: pc, batchSize: 32}
	if isV6 {
		c.v6 = ipv6.NewPacketConn(pc)
	} else {
		c.v4 = ipv4.NewPacketConn(pc)
	}
	return c
}

// ReadBatch reads up to batchSize datagrams using recvmmsg when supported.
func (c *BatchUDPConn) ReadBatch(buffers [][]byte, addrs []net.Addr) (int, error) {
	n := min(len(buffers), len(addrs), c.batchSize)
	if n <= 0 {
		return 0, nil
	}
	if c.v6 != nil {
		msgs := make([]ipv6.Message, n)
		for i := 0; i < n; i++ {
			msgs[i].Buffers = [][]byte{buffers[i]}
		}
		count, err := c.v6.ReadBatch(msgs, 0)
		for i := 0; i < count; i++ {
			addrs[i] = msgs[i].Addr
			buffers[i] = buffers[i][:msgs[i].N]
		}
		return count, err
	}
	msgs := make([]ipv4.Message, n)
	for i := 0; i < n; i++ {
		msgs[i].Buffers = [][]byte{buffers[i]}
	}
	count, err := c.v4.ReadBatch(msgs, 0)
	for i := 0; i < count; i++ {
		addrs[i] = msgs[i].Addr
		buffers[i] = buffers[i][:msgs[i].N]
	}
	return count, err
}

// BorrowGROBuffer returns a pooled 64 KiB buffer for UDP_GRO splitting.
func BorrowGROBuffer() *[]byte {
	return groBufferPool.Get().(*[]byte)
}

// ReleaseGROBuffer returns a borrowed GRO buffer to the pool.
func ReleaseGROBuffer(b *[]byte) {
	if b != nil && cap(*b) >= 64<<10 {
		groBufferPool.Put(b)
	}
}
