package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xtls/xray-core/features/outbound"
	vlessin "github.com/xtls/xray-core/proxy/vless/inbound"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
	"github.com/VanSail-Opensource/X-Node/internal/sessions"
)

func TestVLESSReverseBridgeReconnectAndLiveReloadPreservePortalAndAccounting(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("works"))
	}))
	defer upstream.Close()
	memberPort := reserveTCPPort(t)
	portalPort := reserveTCPPort(t)
	const (
		memberUUID = "550e8400-e29b-41d4-a716-446655440000"
		secondUUID = "770e8400-e29b-41d4-a716-446655440000"
		bridgeUUID = "660e8400-e29b-41d4-a716-446655440000"
		bridgeTag  = "rp-bridge-reconnect"
	)
	entryConfig := protocol.Config{
		Xray: json.RawMessage(fmt.Sprintf(`{
			"log":{"loglevel":"none"},
			"inbounds":[
				{"tag":"member-in","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none"}},
				{"tag":"rp-portal","listen":"127.0.0.1","port":%d,"protocol":"vless","settings":{"decryption":"none"}}
			],
			"outbounds":[{"tag":"direct","protocol":"freedom"}],
			"routing":{"rules":[{"type":"field","inboundTag":["member-in"],"outboundTag":%q}]}
		}`, memberPort, portalPort, bridgeTag)),
		Users: []protocol.User{
			{ID: 1, UUID: memberUUID, InboundTags: []string{"member-in"}},
			{ID: 9001, UUID: bridgeUUID, InboundTags: []string{"rp-portal"}, Credentials: map[string]json.RawMessage{
				"rp-portal": json.RawMessage(fmt.Sprintf(`{"id":%q,"reverse":{"tag":%q}}`, bridgeUUID, bridgeTag)),
			}},
		},
	}
	entryRegistry := sessions.New()
	entryRegistry.SetUsers(entryConfig.Users)
	entryRuntime := New(entryRegistry)
	defer entryRuntime.Stop()
	if err := entryRuntime.Apply(context.Background(), entryConfig); err != nil {
		t.Fatal(err)
	}

	terminalConfig := protocol.Config{
		Xray: json.RawMessage(fmt.Sprintf(`{
			"log":{"loglevel":"none"},
			"inbounds":[],
			"outbounds":[
				{"tag":"direct-v4","protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.0/8","::1/128"]}]}},
				{"tag":"rp-client","protocol":"vless","settings":{"address":"127.0.0.1","port":%d,"encryption":"none","id":%q,"reverse":{"tag":%q}}}
			],
			"routing":{"domainStrategy":"IPIfNonMatch","rules":[{"type":"field","inboundTag":[%q],"outboundTag":"direct-v4"}]}
		}`, portalPort, bridgeUUID, bridgeTag, bridgeTag)),
		Users: []protocol.User{},
	}
	startTerminal := func() (*Runtime, *sessions.Registry) {
		reg := sessions.New()
		rt := New(reg)
		if err := rt.Apply(context.Background(), terminalConfig); err != nil {
			t.Fatal(err)
		}
		return rt, reg
	}
	awaitRequest := func(client *http.Client) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			if requestOK(client, upstream.URL) {
				return
			}
			time.Sleep(150 * time.Millisecond)
		}
		t.Fatal("reverse bridge request failed")
	}

	terminal1, _ := startTerminal()
	client1 := testClient(t, memberPort, memberUUID, false)
	awaitRequest(client1)
	awaitMeteredTraffic(t, entryRegistry, 1, 1, 1)
	firstTotals := entryRegistry.Counters()[1]

	manager := entryRuntime.instance.GetFeature(outbound.ManagerType()).(*managedManager)
	if _, ok := manager.GetHandler(bridgeTag).(*vlessin.Reverse); !ok {
		t.Fatal("managedManager.GetHandler did not unwrap dynamic VLESS reverse portal")
	}
	if _, ok := manager.getManagedHandler(bridgeTag).(*managedOutbound); !ok {
		t.Fatal("managedManager.getManagedHandler did not preserve accounting wrapper")
	}

	// Simulate terminal disconnect/restart while the entry instance stays live.
	terminal1.Stop()
	terminal2, terminalReg2 := startTerminal()
	defer terminal2.Stop()
	awaitRequest(client1)
	awaitMeteredTraffic(t, entryRegistry, 1, firstTotals[0]+1, firstTotals[1]+1)

	// Live entry reload adding another member must preserve the active bridge.
	entryConfig.Users = append(entryConfig.Users, protocol.User{ID: 2, UUID: secondUUID, InboundTags: []string{"member-in"}})
	entryRegistry.SetUsers(entryConfig.Users)
	if err := entryRuntime.Apply(context.Background(), entryConfig); err != nil {
		t.Fatal(err)
	}
	awaitRequest(testClient(t, memberPort, secondUUID, false))
	awaitMeteredTraffic(t, entryRegistry, 2, 1, 1)
	for id, totals := range terminalReg2.Counters() {
		if totals[0] != 0 || totals[1] != 0 {
			t.Fatalf("terminal charged reverse bridge bytes to user %d: %v", id, totals)
		}
	}
}
