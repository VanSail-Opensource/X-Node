package protocol

import (
	"encoding/json"
	"errors"
	"strings"
)

// AuxiliaryInboundTags identifies native forwarding/utility listeners. These
// listeners have no managed account and cannot be assigned to panel users.
func AuxiliaryInboundTags(raw json.RawMessage) ([]string, error) {
	var root struct {
		Inbounds []struct {
			Tag      string                     `json:"tag"`
			Protocol string                     `json:"protocol"`
			Settings map[string]json.RawMessage `json:"settings"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(raw, &root) != nil {
		return nil, errors.New("invalid auxiliary inbound document")
	}
	tags := []string{}
	seen := map[string]bool{}
	for _, inbound := range root.Inbounds {
		if inbound.Protocol != "dokodemo-door" && inbound.Protocol != "tunnel" {
			continue
		}
		if !ValidName(inbound.Tag) || seen[inbound.Tag] || strings.HasPrefix(inbound.Tag, "_xnode_") {
			return nil, errors.New("invalid auxiliary inbound tag")
		}
		for _, key := range []string{"clients", "users", "accounts"} {
			if _, exists := inbound.Settings[key]; exists {
				return nil, errors.New("auxiliary listeners cannot contain account lists")
			}
		}
		seen[inbound.Tag] = true
		tags = append(tags, inbound.Tag)
	}
	return tags, nil
}

// ReverseBridgeTags identifies native reverse-tunnel bridge tags declared by
// VLESS reverse outbounds or top-level reverse bridges. Streams arriving on
// these bridges originate from an upstream portal without a local managed user.
func ReverseBridgeTags(raw json.RawMessage) ([]string, error) {
	var root struct {
		Outbounds []struct {
			Protocol string `json:"protocol"`
			Settings *struct {
				Reverse *struct {
					Tag string `json:"tag"`
				} `json:"reverse"`
			} `json:"settings"`
		} `json:"outbounds"`
		Reverse *struct {
			Bridges []struct {
				Tag string `json:"tag"`
			} `json:"bridges"`
		} `json:"reverse"`
	}
	if json.Unmarshal(raw, &root) != nil {
		return nil, errors.New("invalid reverse bridge document")
	}
	tags := []string{}
	seen := map[string]bool{}
	add := func(tag string) error {
		if !ValidName(tag) || seen[tag] || strings.HasPrefix(tag, "_xnode_") {
			return errors.New("invalid reverse bridge tag")
		}
		seen[tag] = true
		tags = append(tags, tag)
		return nil
	}
	for _, outbound := range root.Outbounds {
		if outbound.Protocol == "vless" && outbound.Settings != nil && outbound.Settings.Reverse != nil {
			if err := add(outbound.Settings.Reverse.Tag); err != nil {
				return nil, err
			}
		}
	}
	if root.Reverse != nil {
		for _, bridge := range root.Reverse.Bridges {
			if err := add(bridge.Tag); err != nil {
				return nil, err
			}
		}
	}
	return tags, nil
}

func validateAuxiliaryUsers(config Config) error {
	tags, err := AuxiliaryInboundTags(config.Xray)
	if err != nil {
		return err
	}
	bridgeTags, err := ReverseBridgeTags(config.Xray)
	if err != nil {
		return err
	}
	auxiliary := map[string]bool{}
	for _, tag := range tags {
		auxiliary[tag] = true
	}
	for _, tag := range bridgeTags {
		auxiliary[tag] = true
	}
	for _, user := range config.Users {
		for _, tag := range user.InboundTags {
			if auxiliary[tag] {
				return errors.New("managed users cannot bind auxiliary or reverse bridge listeners")
			}
		}
	}
	return nil
}
