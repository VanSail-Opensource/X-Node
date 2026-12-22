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
		{protocol.FingerprintWin11, 128, 1460, 1440, 8 << 20, 0x1},
		{protocol.FingerprintWin11Cellular, 128, 1360, 1220, 8 << 20, 0x9},
		{protocol.FingerprintApple, 64, 1460, 1440, 2 << 20, 0x2},
		{protocol.FingerprintAppleCellular, 64, 1360, 1220, 2 << 20, 0xA},
		{protocol.FingerprintLinux, 64, 1460, 1440, 8 << 20, 0x3},
		{protocol.FingerprintLinuxCellular, 64, 1360, 1220, 8 << 20, 0xB},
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
			t.Fatalf("%s fwmark id=%#x want %#x", tc.name, gotID, tc.id)
		}
		mark := protocol.FingerprintMarkValue(tc.name)
		if mark&^protocol.FwmarkFingerprintMask != 0 {
			t.Fatalf("%s mark %#x overflows mask", tc.name, mark)
		}
	}
	for name, wantID := range map[string]uint32{
		protocol.FingerprintAdaptive:         0x4,
		protocol.FingerprintAdaptiveWifi:     0x5,
		protocol.FingerprintAdaptiveCellular: 0xC,
	} {
		if !protocol.ValidFingerprintProfile(name) || !IsAdaptiveProfile(name) {
			t.Fatalf("expected valid adaptive profile %q", name)
		}
		if got := protocol.FingerprintProfileID(name); got != wantID {
			t.Fatalf("%s fwmark id=%#x want %#x", name, got, wantID)
		}
		if _, ok := Lookup(name); ok {
			t.Fatalf("%s should not lookup as static profile", name)
		}
	}
	if _, ok := Lookup(protocol.FingerprintOff); ok {
		t.Fatal("off profile should not lookup")
	}
	// Legacy aliases normalize smoothly.
	for alias, want := range map[string]string{
		"macos":            protocol.FingerprintApple,
		"ios":              protocol.FingerprintApple,
		"macos_cellular":   protocol.FingerprintAppleCellular,
		"ios_cellular":     protocol.FingerprintAppleCellular,
		"android":          protocol.FingerprintLinux,
		"android_cellular": protocol.FingerprintLinuxCellular,
	} {
		if got := protocol.NormalizeFingerprintProfile(alias); got != want {
			t.Fatalf("normalize %q = %q, want %q", alias, got, want)
		}
		if !protocol.ValidFingerprintProfile(alias) {
			t.Fatalf("expected legacy alias %q to validate during rolling upgrade", alias)
		}
	}
	if osName, cell := protocol.SplitFingerprintProfile(protocol.FingerprintAdaptiveCellular); osName != protocol.FingerprintAdaptive || !cell {
		t.Fatalf("unexpected split for adaptive_cellular: %q %v", osName, cell)
	}
	if osName, cell := protocol.SplitFingerprintProfile(protocol.FingerprintLinux); osName != protocol.FingerprintLinux || cell {
		t.Fatalf("unexpected split for linux: %q %v", osName, cell)
	}
}
