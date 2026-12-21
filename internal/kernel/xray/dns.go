package xray

import (
	"errors"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

const coreDNSTag = "_xnode_dns_core"

// scopedDNS intercepts only authenticated managed listeners. Core DNS queries
// carry a separate tag and narrow finalRules to the explicit dns.servers endpoints.
func scopedDNS(root map[string]any, outs []any, policy protocol.DNSPolicy, users []protocol.User) ([]any, error) {
	if !policy.Redirect {
		return outs, nil
	}
	resolver, _ := root["dns"].(map[string]any)
	if resolver == nil {
		resolver = map[string]any{}
	}
	servers, _ := resolver["servers"].([]any)
	if len(servers) == 0 {
		return nil, errors.New("DNS interception requires configured Xray DNS servers")
	}
	resolver["tag"] = coreDNSTag
	root["dns"] = resolver
	tags := map[string]bool{}
	for _, user := range users {
		for _, tag := range user.InboundTags {
			tags[tag] = true
		}
	}
	managed := make([]string, 0, len(tags))
	for tag := range tags {
		managed = append(managed, tag)
	}
	sort.Strings(managed)
	finalRules := dnsServerFinalRules(servers)
	outs = append(outs,
		map[string]any{"protocol": "freedom", "tag": coreDNSTag, "settings": map[string]any{"finalRules": finalRules}},
		map[string]any{"protocol": "dns", "tag": "_xnode_dns_out"},
	)
	routing, _ := root["routing"].(map[string]any)
	if routing == nil {
		routing = map[string]any{}
	}
	rules, _ := routing["rules"].([]any)
	guards := []any{map[string]any{"type": "field", "inboundTag": []string{coreDNSTag}, "outboundTag": coreDNSTag}}
	if len(managed) > 0 {
		guards = append(guards, map[string]any{"type": "field", "inboundTag": managed, "port": "53", "network": "tcp,udp", "outboundTag": "_xnode_dns_out"})
	}
	routing["rules"] = append(guards, rules...)
	root["routing"] = routing
	return outs, nil
}

func dnsServerFinalRules(servers []any) []any {
	rules := make([]any, 0, len(servers))
	seen := map[string]bool{}
	add := func(addr netip.Addr, port int) {
		cidr := addr.String() + "/32"
		if addr.Is6() {
			cidr = addr.String() + "/128"
		}
		if port <= 0 || port > 65535 {
			port = 53
		}
		key := cidr + ":" + strconv.Itoa(port)
		if seen[key] {
			return
		}
		seen[key] = true
		rules = append(rules, map[string]any{"action": "allow", "ip": []string{cidr}, "port": strconv.Itoa(port)})
	}
	for _, entry := range servers {
		var rawAddr string
		port := 53
		switch v := entry.(type) {
		case string:
			rawAddr = v
		case map[string]any:
			rawAddr, _ = v["address"].(string)
			if p, ok := v["port"].(float64); ok && p > 0 {
				port = int(p)
			}
		}
		rawAddr = strings.TrimSpace(rawAddr)
		if rawAddr == "" {
			continue
		}
		if addr, err := netip.ParseAddr(rawAddr); err == nil {
			add(addr.Unmap(), port)
			continue
		}
		if u, err := url.Parse(rawAddr); err == nil && u.Hostname() != "" {
			if p, err := strconv.Atoi(u.Port()); err == nil && p > 0 {
				port = p
			} else if strings.HasPrefix(u.Scheme, "https") {
				port = 443
			} else if strings.HasPrefix(u.Scheme, "tls") {
				port = 853
			}
			if addr, err := netip.ParseAddr(u.Hostname()); err == nil {
				add(addr.Unmap(), port)
			}
		}
	}
	if len(rules) == 0 {
		// Preserve explicit loopback fallback only when DNS servers use non-IP schemes (e.g. localhost).
		rules = append(rules, map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32", "::1/128"}, "port": "53"})
	}
	return rules
}
