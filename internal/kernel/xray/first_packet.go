package xray

import (
	"net"
	"time"
)

const FirstPayloadPrefetchTimeout = 50 * time.Millisecond

// PrefetchFirstPayload reads the initial client payload within 50ms on
// unsniffed or MetadataOnly paths to eliminate Accept -> ClientHello timing gaps.
func PrefetchFirstPayload(conn net.Conn, maxBytes int) ([]byte, error) {
	if conn == nil || maxBytes <= 0 {
		return nil, nil
	}
	_ = conn.SetReadDeadline(time.Now().Add(FirstPayloadPrefetchTimeout))
	buf := make([]byte, maxBytes)
	n, err := conn.Read(buf)
	_ = conn.SetReadDeadline(time.Time{})
	if n > 0 {
		return buf[:n], nil
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return nil, nil
	}
	return nil, err
}
