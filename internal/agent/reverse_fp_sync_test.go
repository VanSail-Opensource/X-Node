package agent

import (
	"encoding/json"
	"testing"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

func TestParseUserMatcherID(t *testing.T) {
	cases := []struct {
		matcher string
		want    int
	}{
		{"user@42:0123456789abcdef0123456789abcdef@0123456789abcdef01234567", 42},
		{"user@6412530296:abc@def", 6412530296},
		{"regexp:^user@6412530296:[0-9a-f]{32}@[0-9a-f]{24}$", 6412530296},
		{"regexp:^user@8998507336:[0-9a-f]{32}@[0-9a-f]{24}$", 8998507336},
		{"regexp:^user@4503599627393850:[0-9a-f]{32}@[0-9a-f]{24}$", 4503599627393850},
		{"regexp:^user@123|456:abc$", 0},
		{"regexp:^user@123:(a|b)$", 0},
		{"regexp:^user@123:?abc$", 0},
		{"regexp:^user@123.*$", 0},
		{"regexp:^user@0:[0-9a-f]{32}@[0-9a-f]{24}$", 0},
		{"regexp:^other@123:[0-9a-f]{32}@[0-9a-f]{24}$", 0},
		{"email@123", 0},
		{"", 0},
	}
	for _, tc := range cases {
		if got := parseUserMatcherID(tc.matcher); got != tc.want {
			t.Errorf("parseUserMatcherID(%q) = %d, want %d", tc.matcher, got, tc.want)
		}
	}
}

func TestReverseFPSyncConfigureMatchesRegexpRules(t *testing.T) {
	bridgeCred := json.RawMessage(`{"id":"u","email":"xnode-rp-term-6412530296","reverse":{"tag":"rp-adapt"}}`)
	bridgeCred2 := json.RawMessage(`{"id":"u2","email":"xnode-rp-term-8998507336","reverse":{"tag":"rp-wifi"}}`)
	bridgeCred3 := json.RawMessage(`{"id":"u3","email":"xnode-rp-term-1141759158","reverse":{"tag":"rp-manual"}}`)
	xray := json.RawMessage(`{
		"routing": {
			"rules": [
				{"type":"field","user":["regexp:^user@6412530296:[0-9a-f]{32}@[0-9a-f]{24}$"],"outboundTag":"rp-adapt"},
				{"type":"field","user":["regexp:^user@8998507336:[0-9a-f]{32}@[0-9a-f]{24}$"],"outboundTag":"rp-wifi"},
				{"type":"field","user":["regexp:^user@1141759158:[0-9a-f]{32}@[0-9a-f]{24}$"],"outboundTag":"rp-manual"}
			]
		}
	}`)
	cfg := protocol.Config{
		Xray: xray,
		Users: []protocol.User{
			{ID: 6412530296, FingerprintProfile: protocol.FingerprintAdaptive},
			{ID: 8998507336, FingerprintProfile: protocol.FingerprintAdaptiveWifi},
			{ID: 1141759158, FingerprintProfile: protocol.FingerprintApple},
			{ID: 900001, Credentials: map[string]json.RawMessage{"rp": bridgeCred}},
			{ID: 900002, Credentials: map[string]json.RawMessage{"rp": bridgeCred2}},
			{ID: 900003, Credentials: map[string]json.RawMessage{"rp": bridgeCred3}},
		},
	}
	s := newReverseFPSync()
	s.configure(cfg)
	if !s.targets[6412530296] {
		t.Fatal("expected adaptive user 6412530296 to be tracked")
	}
	if !s.targets[8998507336] {
		t.Fatal("expected adaptive_wifi user 8998507336 to be tracked")
	}
	if s.targets[1141759158] {
		t.Fatal("manual fingerprint user 1141759158 must not be tracked")
	}
	if len(s.targets) != 2 {
		t.Fatalf("expected 2 tracked adaptive users, got %d", len(s.targets))
	}
}
