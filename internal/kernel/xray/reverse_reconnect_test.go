package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/reverse"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/mux"
	xnet "github.com/xtls/xray-core/common/net"
	xproto "github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	vlessin "github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/pipe"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
	"github.com/VanSail-Opensource/X-Node/internal/sessions"
)

func startReverseBridgeWorker(t *testing.T, terminal *Runtime, bridgeTag string) func() {
	t.Helper()
	managed := terminal.instance.GetFeature(outbound.ManagerType()).(*managedManager).getManagedHandler("rp-dialer").(*managedOutbound)
	dialer := managed.Handler.(interface {
		proxy.GetOutbound
		internet.Dialer
	})
	dispatcher := terminal.instance.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
	reader1, writer1 := pipe.New(pipe.WithSizeLimit(2 * buf.Size))
	reader2, writer2 := pipe.New(pipe.WithSizeLimit(2 * buf.Size))
	workerCtx, cancel := context.WithCancel(session.ContextWithInbound(context.Background(), &session.Inbound{Tag: bridgeTag, Name: "vless-reverse", User: &xproto.MemoryUser{}}))
	worker := &reverse.BridgeWorker{Tag: bridgeTag, Dispatcher: dispatcher}
	muxWorker, err := mux.NewServerWorker(session.ContextWithIsReverseMux(workerCtx, true), worker, &transport.Link{Reader: reader1, Writer: writer2})
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	worker.Worker = muxWorker
	done := make(chan struct{})
	go func() {
		defer close(done)
		processCtx := session.ContextWithOutbounds(workerCtx, []*session.Outbound{{Target: xnet.Destination{Address: xnet.DomainAddress("v1.rvs.cool")}}})
		_ = dialer.GetOutbound().Process(processCtx, &transport.Link{Reader: reader2, Writer: writer1}, dialer)
		_ = common.Interrupt(reader1)
		_ = common.Interrupt(reader2)
		_ = muxWorker.Close()
	}()
	stop := func() { cancel(); _ = muxWorker.Close(); <-done }
	t.Cleanup(stop)
	return stop
}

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
				{"tag":"rp-dialer","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":%q,"encryption":"none"}]}]}}
			],
			"routing":{"domainStrategy":"IPIfNonMatch","rules":[{"type":"field","inboundTag":[%q],"outboundTag":"direct-v4"}]}
		}`, portalPort, bridgeUUID, bridgeTag)),
		Users: []protocol.User{},
	}
	terminalRegistry := sessions.New()
	terminalRuntime := New(terminalRegistry)
	defer terminalRuntime.Stop()
	if err := terminalRuntime.Apply(context.Background(), terminalConfig); err != nil {
		t.Fatal(err)
	}
	terminalRuntime.bridge.setReverseBridges(map[string]bool{bridgeTag: true})

	awaitRequest := func(client *http.Client) {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			if requestOK(client, upstream.URL) {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("reverse bridge request failed")
	}

	stopWorker1 := startReverseBridgeWorker(t, terminalRuntime, bridgeTag)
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

	// Open a second concurrent worker, then drop both and reconnect with a third.
	stopWorker2 := startReverseBridgeWorker(t, terminalRuntime, bridgeTag)
	awaitRequest(client1)
	stopWorker1()
	stopWorker2()

	startReverseBridgeWorker(t, terminalRuntime, bridgeTag)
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
	for id, totals := range terminalRegistry.Counters() {
		if totals[0] != 0 || totals[1] != 0 {
			t.Fatalf("terminal charged reverse bridge bytes to user %d: %v", id, totals)
		}
	}
}
