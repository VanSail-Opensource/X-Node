//go:build linux

package firewall

import (
	"github.com/VanSail-Opensource/X-Node/internal/protocol"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// EIMNATState reports whether the host kernel/firewall supports per-user EIF
// via socket mark matching (fail-closed: never widen firewall rules on fallback).
func (g *Guard) EIMNATState(enabled bool) protocol.FeatureRuntimeState {
	if !enabled {
		return protocol.FeatureRuntimeState{Mode: protocol.FeatureModeOff}
	}
	if !g.kernelReady.Load() {
		return protocol.FeatureRuntimeState{Mode: protocol.FeatureModeOff, Reason: "firewall_disabled"}
	}
	return protocol.FeatureRuntimeState{Mode: protocol.FeatureModeOn}
}

// addUserEIFMarkRule emits an input rule allowing UDP replies only for sockets
// tagged with fwmark Bit 28 (0x10000000) so non-EIM users remain strictly filtered.
// nftables socket mark expressions use host byte order (same as skb->mark).
func (b *policyPlan) addUserEIFMarkRule() {
	mark := binaryutil.NativeEndian.PutUint32(protocol.FwmarkEIMNAT)
	b.add("input", "eim-nat-socket-mark",
		l4(unix.IPPROTO_UDP),
		expressions{
			&expr.Socket{Key: expr.SocketKeyMark, Register: 1},
			&expr.Bitwise{SourceRegister: 1, DestRegister: 1, Len: 4, Mask: mark, Xor: make([]byte, 4)},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: mark},
		},
		accept(),
	)
}
