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
	AdaptiveFingerprintCapability      = "adaptive_fingerprint_v1"
	ReverseBridgePolicyCapability      = "reverse_bridge_policy_v1"
	EIMNATCapability                   = "eim_nat_v1"
	PerUserEIMNATCapability            = "per_user_eim_nat_v1"
	BuiltinBlockOutboundCapability     = "builtin_block_outbound_v1"
	WarpOutboundCapability             = "warp_outbound_v1"

	AdaptiveFingerprintReportType = "fingerprint.adaptive"
	AdaptiveFingerprintSyncType   = "fingerprint.adaptive.sync"
	AdaptiveSnapshotSize          = 64

	BuiltinBlockOutboundTag = "_xnode_block"
	BuiltinWarpOutboundTag  = "_xnode_warp"

	FeatureModeOff = "off"
	FeatureModeOn  = "on"

	FingerprintOff              = "off"
	FingerprintWin11            = "win11"
	FingerprintWin11Cellular    = "win11_cellular"
	FingerprintApple            = "apple"
	FingerprintAppleCellular    = "apple_cellular"
	FingerprintLinux            = "linux"
	FingerprintLinuxCellular    = "linux_cellular"
	FingerprintAdaptive         = "adaptive"
	FingerprintAdaptiveWifi     = "adaptive_wifi"
	FingerprintAdaptiveCellular = "adaptive_cellular"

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

// ReverseBridgePolicy carries per-member egress network policy to a reverse-proxy
// terminal node without charging traffic or connection quotas on the terminal.
type ReverseBridgePolicy struct {
	UserID             int    `json:"user_id"`
	FingerprintProfile string `json:"fingerprint_profile,omitempty"`
	EIMNATEnabled      bool   `json:"eim_nat_enabled,omitempty"`
}

// AdaptiveFingerprintReport relays a compact 64-byte client SYN fingerprint snapshot
// from an entry node through master memory to its bound reverse-proxy terminal.
type AdaptiveFingerprintReport struct {
	UserID        int    `json:"user_id"`
	SnapshotBytes []byte `json:"snapshot_bytes"`
}

func (r AdaptiveFingerprintReport) Validate() error {
	if r.UserID <= 0 || len(r.SnapshotBytes) != AdaptiveSnapshotSize {
		return errors.New("invalid adaptive fingerprint report")
	}
	return nil
}

func ValidFingerprintProfile(profile string) bool {
	switch NormalizeFingerprintProfile(profile) {
	case FingerprintOff,
		FingerprintWin11, FingerprintWin11Cellular,
		FingerprintApple, FingerprintAppleCellular,
		FingerprintLinux, FingerprintLinuxCellular,
		FingerprintAdaptive, FingerprintAdaptiveWifi, FingerprintAdaptiveCellular:
		return true
	default:
		return false
	}
}

// NormalizeFingerprintProfile maps empty and retired OS aliases smoothly onto
// the canonical 10-value profile set for zero-downtime rolling upgrades.
func NormalizeFingerprintProfile(profile string) string {
	switch profile {
	case "":
		return FingerprintOff
	case "macos", "ios":
		return FingerprintApple
	case "macos_cellular", "ios_cellular":
		return FingerprintAppleCellular
	case "android":
		return FingerprintLinux
	case "android_cellular":
		return FingerprintLinuxCellular
	default:
		return profile
	}
}

// IsAdaptiveFingerprintProfile reports whether profile dynamically mirrors client SYNs.
func IsAdaptiveFingerprintProfile(profile string) bool {
	switch NormalizeFingerprintProfile(profile) {
	case FingerprintAdaptive, FingerprintAdaptiveWifi, FingerprintAdaptiveCellular:
		return true
	default:
		return false
	}
}

// SplitFingerprintProfile separates a normalized profile string into its base
// OS/mode key ("off", "win11", "apple", "linux", "adaptive", "adaptive_wifi")
// and whether the cellular MSS flag (bit 27) applies.
func SplitFingerprintProfile(profile string) (osName string, cellular bool) {
	switch NormalizeFingerprintProfile(profile) {
	case FingerprintWin11:
		return FingerprintWin11, false
	case FingerprintWin11Cellular:
		return FingerprintWin11, true
	case FingerprintApple:
		return FingerprintApple, false
	case FingerprintAppleCellular:
		return FingerprintApple, true
	case FingerprintLinux:
		return FingerprintLinux, false
	case FingerprintLinuxCellular:
		return FingerprintLinux, true
	case FingerprintAdaptive:
		return FingerprintAdaptive, false
	case FingerprintAdaptiveWifi:
		return FingerprintAdaptiveWifi, false
	case FingerprintAdaptiveCellular:
		return FingerprintAdaptive, true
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
