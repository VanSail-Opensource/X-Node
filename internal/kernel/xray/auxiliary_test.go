package xray

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
	"github.com/VanSail-Opensource/X-Node/internal/sessions"
)

func TestNativeAuxiliaryForwardingSurvivesManagedUserChanges(t *testing.T) {
	for _, kind := range []string{"dokodemo-door", "tunnel"} {
		t.Run(kind, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("works")) }))
			defer upstream.Close()
			_, target, err := net.SplitHostPort(upstream.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			targetPort, _ := strconv.Atoi(target)
			reserved, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := reserved.Addr().(*net.TCPAddr).Port
			_ = reserved.Close()
			config, _ := testConfig(t)
			var native map[string]any
			_ = json.Unmarshal(config.Xray, &native)
			native["inbounds"] = append(native["inbounds"].([]any), map[string]any{"tag": "utility", "protocol": kind, "listen": "127.0.0.1", "port": port, "settings": map[string]any{"address": "127.0.0.1", "port": targetPort, "network": "tcp"}})
			config.Xray, _ = json.Marshal(native)
			registry := sessions.New()
			registry.SetUsers(config.Users)
			runtime := New(registry)
			defer runtime.Stop()
			if err = runtime.Apply(context.Background(), config); err != nil {
				t.Fatal(err)
			}
			instance := runtime.instance
			client := upstream.Client()
			client.Timeout = 3 * time.Second
			url := "http://127.0.0.1:" + strconv.Itoa(port) + "/utility"
			if !requestOK(client, url) {
				t.Fatal("auxiliary forwarding was denied")
			}
			config.Users = []protocol.User{}
			registry.SetUsers(config.Users)
			if err = runtime.Apply(context.Background(), config); err != nil {
				t.Fatal(err)
			}
			if runtime.instance != instance || !requestOK(client, url) {
				t.Fatal("managed revocation interrupted auxiliary listener")
			}
			for _, totals := range registry.Counters() {
				if totals[0] != 0 || totals[1] != 0 {
					t.Fatal("auxiliary bytes charged to a member")
				}
			}
		})
	}
}

func reserveTCPPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	return port
}

func TestVLESSReverseOutboundBridgeEgressBypassesMemberAccounting(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("works"))
	}))
	defer upstream.Close()
	memberPort := reserveTCPPort(t)
	portalPort := reserveTCPPort(t)
	const (
		memberUUID = "550e8400-e29b-41d4-a716-446655440000"
		bridgeUUID = "660e8400-e29b-41d4-a716-446655440000"
		bridgeTag  = "rp-bridge-1"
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
	terminalRegistry := sessions.New()
	terminalRuntime := New(terminalRegistry)
	defer terminalRuntime.Stop()
	if err := terminalRuntime.Apply(context.Background(), terminalConfig); err != nil {
		t.Fatal(err)
	}

	client := testClient(t, memberPort, memberUUID, false)
	deadline := time.Now().Add(8 * time.Second)
	ok := false
	for time.Now().Before(deadline) {
		if requestOK(client, upstream.URL) {
			ok = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !ok {
		t.Fatal("reverse bridge request failed")
	}
	for id, totals := range terminalRegistry.Counters() {
		if totals[0] != 0 || totals[1] != 0 {
			t.Fatalf("terminal charged reverse bridge bytes to user %d: %v", id, totals)
		}
	}
}
