package xray

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

type Prepared struct {
	Source              protocol.Config
	Native              map[string]any
	Core                *core.Config
	Inbounds            map[string]*core.InboundHandlerConfig
	InboundBase         map[string]string
	Epochs              map[string]string
	Auxiliary           map[string]bool
	ReverseBridges      map[string]bool
	ReversePolicies     map[string]protocol.ReverseBridgePolicy
	ReverseOutboundTags map[string]bool
	Outbounds           map[string]*core.OutboundHandlerConfig
	Router              *router.Config
	StaticHash          [32]byte
	Keys                map[string][32]byte
	Counts              BuildCounts
	ruleKeys            [][32]byte // ordered with Router.Rule
}

func Prepare(c protocol.Config) (*Prepared, error) {
	return PrepareCached(c, nil)
}

// PrepareCached reuses immutable sections of one previous candidate. The
// caller owns serialization; neither source nor previous protobufs are mutated.
func PrepareCached(c protocol.Config, previous *Prepared) (*Prepared, error) {
	if err := protocol.ValidateNativePolicies(c); err != nil {
		return nil, err
	}
	tags, err := protocol.AuxiliaryInboundTags(c.Xray)
	if err != nil {
		return nil, err
	}
	auxiliary := map[string]bool{}
	for _, tag := range tags {
		auxiliary[tag] = true
	}
	reverseTags, err := protocol.ReverseBridgeTags(c.Xray)
	if err != nil {
		return nil, err
	}
	reverseBridges := map[string]bool{}
	for _, tag := range reverseTags {
		reverseBridges[tag] = true
	}
	for _, user := range c.Users {
		for _, tag := range user.InboundTags {
			if auxiliary[tag] || reverseBridges[tag] {
				return nil, errors.New("managed users cannot bind auxiliary listeners")
			}
		}
	}
	var root map[string]any
	if err := json.Unmarshal(c.Xray, &root); err != nil || root == nil {
		return nil, errors.New("invalid native configuration")
	}
	// xray-core reads the Hysteria QUIC validator from the concrete
	// *hysteria.Server when the TCP worker starts. The observation wrapper
	// replaces that concrete type, which leaves the validator nil and makes the
	// listener fail to start, so Hysteria inbounds must stay unwrapped.
	rawHysteria := map[string]bool{}
	if nativeInbounds, ok := root["inbounds"].([]any); ok {
		for _, raw := range nativeInbounds {
			inbound, _ := raw.(map[string]any)
			inboundTag, _ := inbound["tag"].(string)
			proto, _ := inbound["protocol"].(string)
			if proto == "hysteria" && inboundTag != "" {
				rawHysteria[inboundTag] = true
			}
		}
	}
	supported := map[string]bool{}
	typ := reflect.TypeOf(conf.Config{})
	for i := 0; i < typ.NumField(); i++ {
		tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		if tag != "" {
			supported[tag] = true
		}
	}
	for key := range root {
		if !supported[key] {
			return nil, fmt.Errorf("unsupported Xray root field %s", key)
		}
	}
	// Assets are prepared, hash checked and scheduled by the agent; do not run a second unverified core downloader.
	delete(root, "geodata")
	base, epochs, err := renderInbounds(c, root, auxiliary)
	if err != nil {
		return nil, err
	}
	inbounds := root["inbounds"].([]any)
	if err := renderGlobals(c, root); err != nil {
		return nil, err
	}
	reverseOutboundTags := extractReverseOutboundTags(c.Users)
	p := &Prepared{
		Source: protocol.Clone(c), Native: root, InboundBase: base, Epochs: epochs,
		Auxiliary: auxiliary, ReverseBridges: reverseBridges,
		ReversePolicies:     cloneReversePolicies(c.ReverseBridgePolicies),
		ReverseOutboundTags: reverseOutboundTags,
		Keys:                map[string][32]byte{},
	}
	for _, raw := range inbounds {
		in := raw.(map[string]any)
		tag := in["tag"].(string)
		p.Keys["in:"+tag] = sectionKey([]any{raw, base[tag]})
	}
	for _, raw := range root["outbounds"].([]any) {
		out := raw.(map[string]any)
		material, err := listenerIdentity(raw)
		if err != nil {
			return nil, err
		}
		p.Keys["out:"+out["tag"].(string)] = sectionKey(material)
	}
	routingKey := []any{root["routing"]}
	if assetReferences(root["routing"], "") {
		routingKey = append(routingKey, root["env"])
		p.Keys["routing-env"] = sectionKey(root["env"])
	}
	p.Keys["routing"] = sectionKey(routingKey)
	if err := buildSections(p, previous); err != nil {
		return nil, fmt.Errorf("Xray configuration validation failed: %w", err)
	}
	pb := p.Core
	hasBuiltRouter := p.Router != nil
	// Loading PEM during configuration parsing does not itself check key pairing.
	for _, in := range pb.Inbound {
		if e := validateTLSMaterial(in.ReceiverSettings); e != nil {
			return nil, e
		}
	}
	for i, app := range pb.App {
		if p.Router != nil && app.Type == routerMessageType {
			continue // incremental builder already owns the immutable protobuf
		}
		obj, err := app.GetInstance()
		if err != nil {
			return nil, err
		}
		if _, ok := obj.(*proxyman.OutboundConfig); ok {
			pb.App[i] = serial.ToTypedMessage(&ManagerConfig{})
		}
		if routing, ok := obj.(*router.Config); ok {
			p.Router = routing
		}
	}
	if !hasBuiltRouter {
		if err := validateRouteAttributes(p.Router); err != nil {
			return nil, err
		}
	}
	pbmap := map[string]*core.InboundHandlerConfig{}
	for _, in := range pb.Inbound {
		obj, err := in.ProxySettings.GetInstance()
		if err != nil {
			return nil, err
		}
		_, wrapped := obj.(*InboundConfig)
		if !auxiliary[in.Tag] && !rawHysteria[in.Tag] && !wrapped {
			reality := false
			for _, raw := range inbounds {
				item, _ := raw.(map[string]any)
				if item["tag"] == in.Tag {
					stream, _ := item["streamSettings"].(map[string]any)
					reality = stream["security"] == "reality"
					break
				}
			}
			in.ProxySettings = serial.ToTypedMessage(&InboundConfig{NativeType: in.ProxySettings.Type, NativeValue: in.ProxySettings.Value, Tag: in.Tag, Reality: reality})
		}
		pbmap[in.Tag] = in
	}
	p.Inbounds = pbmap
	p.Outbounds = map[string]*core.OutboundHandlerConfig{}
	for _, out := range pb.Outbound {
		p.Outbounds[out.Tag] = out
	}
	return p, nil
}
