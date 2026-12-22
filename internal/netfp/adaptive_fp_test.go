package netfp

import (
	"testing"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

func TestAdaptiveFPRoundTripAndSignature(t *testing.T) {
	fp := AdaptiveFP{
		TTL:         64,
		Flags:       AdaptiveFlagValid | AdaptiveFlagDF | AdaptiveFlagIPIDZero | AdaptiveFlagHasTS | AdaptiveFlagEphemeralHigh,
		DSCP:        0x28,
		WScale:      6,
		Win:         65535,
		MSS:         1460,
		TSOff:       12,
		RawOptsLen:  24,
		MSSOff:      0,
		WSOff:       5,
		ClientTSVal: 123456,
		SeenSec:     900,
	}
	copy(fp.RawOpts[:24], []byte{2, 4, 5, 0xb4, 1, 3, 3, 6, 1, 1, 8, 10, 0, 0, 0, 0, 0, 0, 0, 0, 4, 2, 0, 0})

	raw := fp.MarshalBinary64()
	got, ok := UnmarshalAdaptiveFP64(raw[:])
	if !ok {
		t.Fatal("expected valid round-trip snapshot")
	}
	if got != fp {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", got, fp)
	}
	if _, ok := UnmarshalAdaptiveFP64(raw[:63]); ok {
		t.Fatal("short buffer must fail")
	}

	later := fp
	later.SeenSec = 999
	later.ClientTSVal = 654321
	if fp.Signature() != later.Signature() {
		t.Fatal("Signature must ignore SeenSec and ClientTSVal")
	}
	later.MSS = 1360
	if fp.Signature() == later.Signature() {
		t.Fatal("Signature must change when MSS changes")
	}
}

func TestAdaptiveTargetMSSAndEphemeralPorts(t *testing.T) {
	v4 := AdaptiveFP{Flags: AdaptiveFlagValid | AdaptiveFlagEphemeralHigh, MSS: 1420}
	if got := v4.TargetMSS(protocol.FingerprintAdaptive, false); got != 1420 {
		t.Fatalf("v4->v4 MSS = %d, want 1420", got)
	}
	if got := v4.TargetMSS(protocol.FingerprintAdaptive, true); got != 1400 {
		t.Fatalf("v4->v6 MSS = %d, want 1400", got)
	}
	if got := v4.TargetMSS(protocol.FingerprintAdaptiveWifi, false); got != 1460 {
		t.Fatalf("adaptive_wifi v4 MSS = %d, want 1460", got)
	}
	if got := v4.TargetMSS(protocol.FingerprintAdaptiveWifi, true); got != 1440 {
		t.Fatalf("adaptive_wifi v6 MSS = %d, want 1440", got)
	}
	if got := v4.TargetMSS(protocol.FingerprintAdaptiveCellular, false); got != 1360 {
		t.Fatalf("adaptive_cellular v4 MSS = %d, want 1360", got)
	}
	if got := v4.TargetMSS(protocol.FingerprintAdaptiveCellular, true); got != 1220 {
		t.Fatalf("adaptive_cellular v6 MSS = %d, want 1220", got)
	}

	v6 := AdaptiveFP{Flags: AdaptiveFlagValid | AdaptiveFlagSrcV6, MSS: 1380}
	if got := v6.TargetMSS(protocol.FingerprintAdaptive, false); got != 1400 {
		t.Fatalf("v6->v4 MSS = %d, want 1400", got)
	}
	if got := v6.TargetMSS(protocol.FingerprintAdaptive, true); got != 1380 {
		t.Fatalf("v6->v6 MSS = %d, want 1380", got)
	}
	zero := AdaptiveFP{Flags: AdaptiveFlagValid}
	if got := zero.TargetMSS(protocol.FingerprintAdaptive, false); got != 1460 {
		t.Fatalf("zero v4 MSS = %d, want 1460", got)
	}
	if got := zero.TargetMSS(protocol.FingerprintAdaptive, true); got != 1440 {
		t.Fatalf("zero v6 MSS = %d, want 1440", got)
	}
	huge := AdaptiveFP{Flags: AdaptiveFlagValid, MSS: 9000}
	if got := huge.TargetMSS(protocol.FingerprintAdaptive, false); got != 1460 {
		t.Fatalf("clamped high v4 MSS = %d, want 1460", got)
	}
	tiny := AdaptiveFP{Flags: AdaptiveFlagValid, MSS: 100}
	if got := tiny.TargetMSS(protocol.FingerprintAdaptive, false); got != 536 {
		t.Fatalf("clamped low v4 MSS = %d, want 536", got)
	}
	if got := tiny.TargetMSS(protocol.FingerprintAdaptive, true); got != 1220 {
		t.Fatalf("clamped low v6 MSS = %d, want 1220", got)
	}

	if lo, hi := EphemeralPortRange(protocol.FingerprintAdaptive, &v4); lo != 49152 || hi != 65535 {
		t.Fatalf("high adaptive port range = %d-%d", lo, hi)
	}
	if lo, hi := EphemeralPortRange(protocol.FingerprintAdaptive, &v6); lo != 32768 || hi != 60999 {
		t.Fatalf("low adaptive port range = %d-%d", lo, hi)
	}
	if lo, hi := EphemeralPortRange(protocol.FingerprintApple, nil); lo != 49152 || hi != 65535 {
		t.Fatalf("apple port range = %d-%d", lo, hi)
	}
	if lo, hi := EphemeralPortRange(protocol.FingerprintLinux, nil); lo != 32768 || hi != 60999 {
		t.Fatalf("linux port range = %d-%d", lo, hi)
	}
	if lo, hi := EphemeralPortRange(protocol.FingerprintOff, nil); lo != 0 || hi != 0 {
		t.Fatalf("off port range = %d-%d", lo, hi)
	}
}
