package xray

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
	"github.com/VanSail-Opensource/X-Node/internal/sessions"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

type policyCaptureOutbound struct {
	outbound.Handler
	captured protocol.ReverseBridgePolicy
	has      bool
}

func (c *policyCaptureOutbound) Tag() string { return "capture" }
func (c *policyCaptureOutbound) Dispatch(ctx context.Context, link *transport.Link) {
	c.captured, c.has = ctx.Value(egressPolicyKey{}).(protocol.ReverseBridgePolicy)
}

func TestReverseBridgePolicyInjectedWithoutAccounting(t *testing.T) {
	reg := sessions.New()
	bridge := &integration{Registry: reg}
	bridge.setReverseBridges(map[string]bool{"rp-1": true})
	want := protocol.ReverseBridgePolicy{
		UserID:             42,
		FingerprintProfile: protocol.FingerprintAdaptive,
		EIMNATEnabled:      true,
	}
	bridge.setReversePolicies(map[string]protocol.ReverseBridgePolicy{"rp-1": want})

	capture := &policyCaptureOutbound{}
	managed := &managedOutbound{Handler: capture, bridge: bridge}

	r, w := pipe.New()
	defer r.Interrupt()
	defer w.Interrupt()
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "rp-1"})
	managed.Dispatch(ctx, &transport.Link{Reader: r, Writer: w})

	if !capture.has {
		t.Fatal("expected egressPolicyKey to be injected for reverse bridge stream")
	}
	if capture.captured != want {
		t.Fatalf("captured policy = %+v, want %+v", capture.captured, want)
	}
	if len(reg.Counters()) != 0 {
		t.Fatalf("reverse bridge must not record member accounting counters: %+v", reg.Counters())
	}
}

func TestExtractReverseOutboundTags(t *testing.T) {
	users := []protocol.User{
		{ID: 1, Credentials: map[string]json.RawMessage{"vless": json.RawMessage(`{"id":"a"}`)}},
		{ID: 99, Credentials: map[string]json.RawMessage{"rp-portal": json.RawMessage(`{"id":"b","reverse":{"tag":"rp-deadbeef"}}`)}},
	}
	tags := extractReverseOutboundTags(users)
	if !tags["rp-deadbeef"] || len(tags) != 1 {
		t.Fatalf("unexpected reverse outbound tags: %+v", tags)
	}
}
