//go:build linux

package xray

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/VanSail-Opensource/X-Node/internal/netfp"
	"github.com/VanSail-Opensource/X-Node/internal/protocol"
	"github.com/VanSail-Opensource/X-Node/internal/sessions"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

type xnodeSystemDialer struct {
	fallback *internet.DefaultSystemDialer
}

func (d *xnodeSystemDialer) DestIpAddress() net.IP { return d.fallback.DestIpAddress() }

func (d *xnodeSystemDialer) Dial(ctx context.Context, src net.Address, dest net.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	if skip, _ := ctx.Value(skipEgressPolicyKey{}).(bool); skip {
		conn, err := d.fallback.Dial(ctx, src, dest, sockopt)
		recordDialResult(ctx, err)
		return conn, err
	}
	lease, _ := ctx.Value(leaseKey{}).(*sessions.Lease)
	profile, eimNAT := "", false
	var userID int
	var clientIP netip.Addr
	if lease != nil {
		profile, eimNAT = lease.SocketOptions()
		userID = lease.Info.UserID
		if addr, err := netip.ParseAddr(lease.Info.SourceIP); err == nil {
			clientIP = addr.Unmap()
		}
	} else if policy, ok := ctx.Value(egressPolicyKey{}).(protocol.ReverseBridgePolicy); ok {
		profile = policy.FingerprintProfile
		eimNAT = policy.EIMNATEnabled
		userID = policy.UserID
	}
	var adaptiveFP *netfp.AdaptiveFP
	if netfp.IsAdaptiveProfile(profile) {
		if fp, ok := netfp.ResolveAdaptiveFP(clientIP, userID); ok {
			adaptiveFP = &fp
		} else {
			// Safe cold-start/expiry fallback: pass through untouched rather than blocking connect.
			profile = ""
		}
	}
	if (profile == "" || profile == protocol.FingerprintOff) && !eimNAT {
		conn, err := d.fallback.Dial(ctx, src, dest, sockopt)
		recordDialResult(ctx, err)
		return conn, err
	}
	if dest.Network == net.Network_UDP {
		conn, err := dialLinuxUDP(ctx, src, dest, sockopt, profile, adaptiveFP, eimNAT)
		recordDialResult(ctx, err)
		return conn, err
	}
	conn, err := dialLinuxTCP(ctx, src, dest, sockopt, profile, adaptiveFP, eimNAT)
	recordDialResult(ctx, err)
	return conn, err
}

func resolveSrcIP(network net.Network, src net.Address) net.Addr {
	if src == nil || src == net.AnyIP {
		return nil
	}
	if network == net.Network_TCP {
		return &net.TCPAddr{IP: src.IP()}
	}
	return &net.UDPAddr{IP: src.IP()}
}

func dialLinuxUDP(ctx context.Context, src net.Address, dest net.Destination, sockopt *internet.SocketConfig, profile string, adaptiveFP *netfp.AdaptiveFP, eimNAT bool) (net.Conn, error) {
	destAddr, err := net.ResolveUDPAddr("udp", dest.NetAddr())
	if err != nil {
		return nil, err
	}
	srcAddr := resolveSrcIP(net.Network_UDP, src)
	if srcAddr == nil {
		wildcard := net.AnyIP.IP()
		if destAddr.IP.To4() == nil {
			wildcard = net.AnyIPv6.IP()
		}
		srcAddr = &net.UDPAddr{IP: wildcard}
	}
	var lc net.ListenConfig
	lc.Control = buildControl(destAddr.String(), sockopt, profile, adaptiveFP, eimNAT)
	pc, err := lc.ListenPacket(ctx, srcAddr.Network(), srcAddr.String())
	if err != nil {
		return nil, err
	}
	return &net.PacketConnWrapper{PacketConn: pc, Dest: destAddr}, nil
}

func dialLinuxTCP(ctx context.Context, src net.Address, dest net.Destination, sockopt *internet.SocketConfig, profile string, adaptiveFP *netfp.AdaptiveFP, eimNAT bool) (net.Conn, error) {
	ka := net.KeepAliveConfig{Enable: true, Idle: 45 * time.Second, Interval: 45 * time.Second, Count: -1}
	keepAlive := time.Duration(0)
	if sockopt != nil {
		if sockopt.TcpKeepAliveIdle*sockopt.TcpKeepAliveInterval < 0 {
			return nil, errors.New("invalid keepalive configuration")
		}
		if sockopt.TcpKeepAliveIdle < 0 || sockopt.TcpKeepAliveInterval < 0 {
			keepAlive, ka.Enable = -1, false
		}
		if sockopt.TcpKeepAliveIdle > 0 {
			ka.Idle = time.Duration(sockopt.TcpKeepAliveIdle) * time.Second
		}
		if sockopt.TcpKeepAliveInterval > 0 {
			ka.Interval = time.Duration(sockopt.TcpKeepAliveInterval) * time.Second
		}
	}
	dialer := &net.Dialer{
		Timeout:         16 * time.Second,
		LocalAddr:       resolveSrcIP(dest.Network, src),
		KeepAlive:       keepAlive,
		KeepAliveConfig: ka,
		Control:         buildControl(dest.NetAddr(), sockopt, profile, adaptiveFP, eimNAT),
	}
	if sockopt != nil && sockopt.TcpMptcp {
		dialer.SetMultipathTCP(true)
	}
	return dialer.DialContext(ctx, dest.Network.SystemString(), dest.NetAddr())
}

func buildControl(destAddr string, sockopt *internet.SocketConfig, profile string, adaptiveFP *netfp.AdaptiveFP, eimNAT bool) func(string, string, syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		internet.ControllersLock.Lock()
		controllers := append([]func(string, string, syscall.RawConn) error(nil), internet.Controllers...)
		internet.ControllersLock.Unlock()
		for _, ctl := range controllers {
			if err := ctl(network, destAddr, c); err != nil {
				return err
			}
		}
		if sockopt != nil {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = applyLinuxSockopt(network, fd, sockopt)
			}); err != nil {
				return err
			}
			var bindErr *internet.BindError
			if errors.As(sockErr, &bindErr) {
				return sockErr
			}
		}
		_ = netfp.ApplySocketOptionsAdaptive(network, c, profile, adaptiveFP, eimNAT, 0)
		return nil
	}
}

func applyLinuxSockopt(network string, fd uintptr, cfg *internet.SocketConfig) error {
	if cfg.Mark != 0 {
		if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(cfg.Mark)); err != nil {
			return err
		}
	}
	if cfg.Interface != "" {
		if err := syscall.BindToDevice(int(fd), cfg.Interface); err != nil {
			return internet.NewBindError(err)
		}
	}
	if strings.HasPrefix(network, "tcp") {
		if tfo := cfg.ParseTFOValue(); tfo >= 0 {
			if tfo > 0 {
				tfo = 1
			}
			_ = syscall.SetsockoptInt(int(fd), syscall.SOL_TCP, unix.TCP_FASTOPEN_CONNECT, tfo)
		}
		if cfg.TcpCongestion != "" {
			_ = syscall.SetsockoptString(int(fd), syscall.SOL_TCP, syscall.TCP_CONGESTION, cfg.TcpCongestion)
		}
		if cfg.TcpWindowClamp > 0 {
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_WINDOW_CLAMP, int(cfg.TcpWindowClamp))
		}
		if cfg.TcpUserTimeout > 0 {
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(cfg.TcpUserTimeout))
		}
		if cfg.TcpMaxSeg > 0 {
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, unix.TCP_MAXSEG, int(cfg.TcpMaxSeg))
		}
	}
	for _, custom := range cfg.CustomSockopt {
		if (custom.System != "" && custom.System != runtime.GOOS) || !strings.HasPrefix(network, custom.Network) || len(custom.Opt) == 0 {
			continue
		}
		level := 0x6
		if custom.Level != "" {
			level, _ = strconv.Atoi(custom.Level)
		}
		opt, _ := strconv.Atoi(custom.Opt)
		if custom.Type == "int" {
			val, _ := strconv.Atoi(custom.Value)
			_ = syscall.SetsockoptInt(int(fd), level, opt, val)
		} else if custom.Type == "str" {
			_ = syscall.SetsockoptString(int(fd), level, opt, custom.Value)
		}
	}
	if cfg.Tproxy.IsEnabled() {
		_ = syscall.SetsockoptInt(int(fd), syscall.SOL_IP, syscall.IP_TRANSPARENT, 1)
	}
	return nil
}
