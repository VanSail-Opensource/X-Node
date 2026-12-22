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
