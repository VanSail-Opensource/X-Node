//go:build linux

package netfp

import "testing"

func TestEmbeddedTCXSpecValid(t *testing.T) {
	spec, err := LoadCollectionSpec()
	if err != nil {
		t.Fatalf("LoadCollectionSpec failed: %v", err)
	}
	if spec.Programs[tcxProgName] == nil {
		t.Fatalf("missing program %q in embedded tcx_fingerprint.o", tcxProgName)
	}
	if spec.Maps[tcxMapStats] == nil {
		t.Fatalf("missing map %q in embedded tcx_fingerprint.o", tcxMapStats)
	}
}
