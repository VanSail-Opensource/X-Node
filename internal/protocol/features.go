package protocol

import (
	"errors"
	"net/netip"
	"slices"
)

const (
	SpeedLimitUnsupportedCapability    = "speed_limit_unsupported"
	ActiveIPLimitUnsupportedCapability = "active_ip_limit_unsupported"
	AutonomousCadenceCapability        = "autonomous_cadence_v1"
	AbusePolicyCapability              = "abuse_policy_v1"
	AbuseBreakdownCapability           = "abuse_breakdown_v1"
	AbuseTierEventsCapability          = "abuse_tier_events_v1"
	TrafficWALCapability               = "traffic_wal_v1"
	BatchIDDedupeCapability            = "batch_id_dedupe_v1"
	FingerprintCapability              = "fingerprint_v1"
	EIMNATCapability                   = "eim_nat_v1"
	PerUserEIMNATCapability            = "per_user_eim_nat_v1"
	BuiltinBlockOutboundCapability     = "builtin_block_outbound_v1"
	WarpOutboundCapability             = "warp_outbound_v1"

	BuiltinBlockOutboundTag = "_xnode_block"
	BuiltinWarpOutboundTag  = "_xnode_warp"

	FeatureModeOff = "off"
	FeatureModeOn  = "on"

	FingerprintOff             = "off"
	FingerprintWin11           = "win11"
	FingerprintWin11Cellular   = "win11_cellular"
	FingerprintMacOS           = "macos"
	FingerprintMacOSCellular   = "macos_cellular"
	FingerprintIOS             = "ios"
	FingerprintIOSCellular     = "ios_cellular"
	FingerprintAndroid         = "android"
	FingerprintAndroidCellular = "android_cellular"

	DefaultTelemetryL1Seconds = 5
	RedTelemetryL1Seconds     = 10
	DefaultTelemetryL2Seconds = 60
)

// FeatureConfig controls a runtime feature directly with off/on modes (no shadow state).
type FeatureConfig struct {
	Mode string `json:"mode"`
}

// FeatureRuntimeState reports the effective mode and any kernel fallback reason.
type FeatureRuntimeState struct {
	Mode   string `json:"mode"`
	Reason string `json:"reason,omitempty"`
}

// WarpConfig defines the node-level built-in Cloudflare WARP WireGuard outbound.
type WarpConfig struct {
	Enabled    bool     `json:"enabled"`
	SecretKey  string   `json:"secret_key,omitempty"`
	PublicKey  string   `json:"public_key,omitempty"`
	Endpoint   string   `json:"endpoint,omitempty"`
	Addresses  []string `json:"addresses,omitempty"`
	Reserved   []int    `json:"reserved,omitempty"`
	MTU        int      `json:"mtu,omitempty"`
	HealthHost string   `json:"health_host,omitempty"`
}

// EIMNATConfig holds optional RFC 4787 gateway port-allocation bounds.
type EIMNATConfig struct {
	PortStart int `json:"port_start,omitempty"`
	PortEnd   int `json:"port_end,omitempty"`
}

func ValidFingerprintProfile(profile string) bool {
	switch profile {
	case "", FingerprintOff,
		FingerprintWin11, FingerprintWin11Cellular,
		FingerprintMacOS, FingerprintMacOSCellular,
		FingerprintIOS, FingerprintIOSCellular,
		FingerprintAndroid, FingerprintAndroidCellular:
		return true
	default:
		return false
	}
}

func NormalizeFingerprintProfile(profile string) string {
	if profile == "" {
		return FingerprintOff
	}
	return profile
}

// SplitFingerprintProfile separates a normalized profile string into its base
// OS key ("off", "win11", "macos", "ios", "android") and whether cellular MSS applies.
func SplitFingerprintProfile(profile string) (osName string, cellular bool) {
	switch NormalizeFingerprintProfile(profile) {
	case FingerprintWin11:
		return FingerprintWin11, false
	case FingerprintWin11Cellular:
		return FingerprintWin11, true
	case FingerprintMacOS:
		return FingerprintMacOS, false
	case FingerprintMacOSCellular:
		return FingerprintMacOS, true
	case FingerprintIOS:
		return FingerprintIOS, false
	case FingerprintIOSCellular:
		return FingerprintIOS, true
	case FingerprintAndroid:
		return FingerprintAndroid, false
	case FingerprintAndroidCellular:
		return FingerprintAndroid, true
	default:
		return FingerprintOff, false
	}
}

func ValidateFeatures(features map[string]FeatureConfig) error {
	for name, cfg := range features {
		if !ValidName(name) {
			return errors.New("invalid feature name")
		}
		if cfg.Mode != FeatureModeOff && cfg.Mode != FeatureModeOn {
			return errors.New("feature mode must be off or on")
		}
	}
	return nil
}

func (w *WarpConfig) Validate() error {
	if w == nil || !w.Enabled {
		return nil
	}
	if w.SecretKey == "" || w.PublicKey == "" || w.Endpoint == "" {
		return errors.New("warp requires secret_key, public_key and endpoint")
	}
	if w.MTU != 0 && (w.MTU < 576 || w.MTU > 1500) {
		return errors.New("warp mtu must be between 576 and 1500")
	}
	if len(w.Reserved) != 0 && len(w.Reserved) != 3 {
		return errors.New("warp reserved must contain 3 bytes")
	}
	for _, v := range w.Reserved {
		if v < 0 || v > 255 {
			return errors.New("warp reserved byte out of range")
		}
	}
	for _, addr := range w.Addresses {
		if _, err := netip.ParsePrefix(addr); err != nil {
			if _, err2 := netip.ParseAddr(addr); err2 != nil {
				return errors.New("invalid warp interface address")
			}
		}
	}
	return nil
}

func (e *EIMNATConfig) Validate() error {
	if e == nil || (e.PortStart == 0 && e.PortEnd == 0) {
		return nil
	}
	if e.PortStart < 1024 || e.PortEnd < e.PortStart || e.PortEnd > 65535 {
		return errors.New("invalid EIM-NAT port range")
	}
	return nil
}

func FeatureEnabled(features map[string]FeatureConfig, name string, defaultOn bool) bool {
	if features == nil {
		return defaultOn
	}
	cfg, ok := features[name]
	if !ok {
		return defaultOn
	}
	return cfg.Mode == FeatureModeOn
}

func CloneCapabilities(caps []string) []string {
	return slices.Clone(caps)
}
