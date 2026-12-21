package netfp

import (
	"testing"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

func TestProfilesNormalAndCellular(t *testing.T) {
	cases := []struct {
		name  string
		ttl   int
		mss4  int
		mss6  int
		clamp int
		id    uint32
	}{
		{protocol.FingerprintWin11, 128, 1460, 1440, 8 << 20, 1},
		{protocol.FingerprintWin11Cellular, 128, 1360, 1220, 8 << 20, 9},
		{protocol.FingerprintMacOS, 64, 1460, 1440, 2 << 20, 2},
		{protocol.FingerprintMacOSCellular, 64, 1360, 1220, 2 << 20, 10},
		{protocol.FingerprintAndroid, 64, 1460, 1440, 8 << 20, 3},
		{protocol.FingerprintAndroidCellular, 64, 1360, 1220, 8 << 20, 11},
		{protocol.FingerprintIOS, 64, 1460, 1440, 2 << 20, 4},
		{protocol.FingerprintIOSCellular, 64, 1360, 1220, 2 << 20, 12},
	}
	for _, tc := range cases {
		if !protocol.ValidFingerprintProfile(tc.name) {
			t.Fatalf("expected valid profile %q", tc.name)
		}
		p, ok := Lookup(tc.name)
		if !ok {
			t.Fatalf("missing profile %q", tc.name)
		}
		if p.TTL != tc.ttl || p.MSSv4 != tc.mss4 || p.MSSv6 != tc.mss6 || p.WindowClamp != tc.clamp {
			t.Fatalf("%s mismatch: got ttl=%d mss=%d/%d clamp=%d", tc.name, p.TTL, p.MSSv4, p.MSSv6, p.WindowClamp)
		}
		if gotID := protocol.FingerprintProfileID(tc.name); gotID != tc.id {
			t.Fatalf("%s fwmark id=%d want %d", tc.name, gotID, tc.id)
		}
		mark := protocol.FingerprintMarkValue(tc.name)
		if mark&^protocol.FwmarkFingerprintMask != 0 {
			t.Fatalf("%s mark %#x overflows mask", tc.name, mark)
		}
	}
	if _, ok := Lookup(protocol.FingerprintOff); ok {
		t.Fatal("off profile should not lookup")
	}
	if osName, cell := protocol.SplitFingerprintProfile(protocol.FingerprintIOSCellular); osName != protocol.FingerprintIOS || !cell {
		t.Fatalf("unexpected split for ios_cellular: %q %v", osName, cell)
	}
	if osName, cell := protocol.SplitFingerprintProfile(protocol.FingerprintAndroid); osName != protocol.FingerprintAndroid || cell {
		t.Fatalf("unexpected split for android: %q %v", osName, cell)
	}
}
