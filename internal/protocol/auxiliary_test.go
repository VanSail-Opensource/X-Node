package protocol

import (
	"encoding/json"
	"testing"
)

func TestAuxiliaryInboundsCannotBypassManagedAccountIsolation(t *testing.T) {
	for _, body := range []string{
		`{"inbounds":[{"tag":"utility","protocol":"dokodemo-door","settings":{"clients":[]}}]}`,
		`{"inbounds":[{"tag":"_xnode_dns","protocol":"tunnel"}]}`,
		`{"inbounds":[{"tag":"utility","protocol":"tunnel"},{"tag":"utility","protocol":"dokodemo-door"}]}`,
	} {
		if _, err := AuxiliaryInboundTags(json.RawMessage(body)); err == nil {
			t.Fatalf("unsafe auxiliary document accepted: %s", body)
		}
	}
	config := Config{Xray: json.RawMessage(`{"inbounds":[{"tag":"utility","protocol":"tunnel"}]}`), Users: []User{{ID: 1, UUID: "secret", InboundTags: []string{"utility"}}}}
	if err := config.Validate(); err == nil {
		t.Fatal("managed user bound an unmetered auxiliary listener")
	}
}

func TestReverseBridgeTagsValidation(t *testing.T) {
	valid := `{"inbounds":[],"outbounds":[{"tag":"rp-client","protocol":"vless","settings":{"address":"203.0.113.10","port":20443,"id":"11111111-1111-4111-8111-111111111111","encryption":"none","reverse":{"tag":"rp-bridge-1"}}}]}`
	tags, err := ReverseBridgeTags(json.RawMessage(valid))
	if err != nil || len(tags) != 1 || tags[0] != "rp-bridge-1" {
		t.Fatalf("ReverseBridgeTags = (%v, %v), want [rp-bridge-1]", tags, err)
	}
	for _, bad := range []string{
		`{"outbounds":[{"tag":"c1","protocol":"vless","settings":{"reverse":{"tag":"_xnode_bad"}}}]}`,
		`{"outbounds":[{"tag":"c1","protocol":"vless","settings":{"reverse":{"tag":"dup"}}},{"tag":"c2","protocol":"vless","settings":{"reverse":{"tag":"dup"}}}]}`,
		`{"outbounds":[{"tag":"c1","protocol":"vless","settings":{"reverse":{"tag":""}}}]}`,
	} {
		if _, err := ReverseBridgeTags(json.RawMessage(bad)); err == nil {
			t.Fatalf("invalid reverse bridge document accepted: %s", bad)
		}
	}
	bound := Config{
		Xray:  json.RawMessage(`{"inbounds":[{"tag":"rp-bridge-1","protocol":"vless","settings":{"decryption":"none"}}],"outbounds":[{"tag":"c1","protocol":"vless","settings":{"address":"203.0.113.10","port":20443,"id":"11111111-1111-4111-8111-111111111111","encryption":"none","reverse":{"tag":"rp-bridge-1"}}}]}`),
		Users: []User{{ID: 1, UUID: "secret", InboundTags: []string{"rp-bridge-1"}}},
	}
	if err := bound.Validate(); err == nil {
		t.Fatal("managed user bound a reverse bridge listener")
	}
}
