//go:build linux

package netfp

import "testing"

func TestEmbeddedTCXSpecs(t *testing.T) {
	fpSpec, err := LoadCollectionSpec()
	if err != nil {
		t.Fatalf("LoadCollectionSpec: %v", err)
	}
	for _, prog := range []string{tcxProgName, tcxFPIngressName} {
		if fpSpec.Programs[prog] == nil {
			t.Fatalf("missing program %q in tcx_fingerprint.o", prog)
		}
	}
	for _, m := range []string{tcxMapStats, tcxMapConfig, "fp_ts_map", "fp_win_ipid", tcxMapInboundPorts, tcxMapClientFP, tcxMapSockFP, tcxMapUserFP} {
		if fpSpec.Maps[m] == nil {
			t.Fatalf("missing map %q in tcx_fingerprint.o", m)
		}
	}

	eimSpec, err := LoadEIMCollectionSpec()
	if err != nil {
		t.Fatalf("LoadEIMCollectionSpec: %v", err)
	}
	for _, prog := range []string{eimEgressProgName, eimIngressProgName} {
		if eimSpec.Programs[prog] == nil {
			t.Fatalf("missing program %q in tcx_eim_nat.o", prog)
		}
	}
	for _, m := range []string{eimInMapName, eimOutMapName, eimConfigMapName, eimStatsMapName} {
		if eimSpec.Maps[m] == nil {
			t.Fatalf("missing map %q in tcx_eim_nat.o", m)
		}
	}
}

func TestIsAttachableEthernet(t *testing.T) {
	cases := []struct {
		name      string
		ifaceType string
		uevent    string
		want      bool
	}{
		{"ens3", "1\n", "", true},
		{"eth0", "1", "INTERFACE=eth0\n", true},
		{"ifb0", "1\n", "", false},
		{"ifb1", "1", "", false},
		{"docker0", "1", "DEVTYPE=bridge\n", false},
		{"veth1234", "1", "", false},
		{"br-abc123", "1", "DEVTYPE=bridge\n", false},
		{"custombr", "1", "DEVTYPE=bridge\n", false},
		{"virbr0", "1", "", false},
		{"dummy0", "1", "", false},
		{"ztfp6jeims", "1", "", false},
		{"tailscale0", "1", "", false},
		{"wg0", "1", "", false},
		{"warp", "1", "", false},
		{"tun0", "1", "", false},
		{"tap0", "1", "", false},
		{"lo", "772\n", "", false},
		{"wg_raw", "65534\n", "", false},
	}
	for _, tc := range cases {
		if got := isAttachableEthernet(tc.name, tc.ifaceType, tc.uevent); got != tc.want {
			t.Errorf("isAttachableEthernet(%q, %q, %q) = %v, want %v", tc.name, tc.ifaceType, tc.uevent, got, tc.want)
		}
	}
}
