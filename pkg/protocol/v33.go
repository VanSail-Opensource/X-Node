package protocol

import wire "github.com/VanSail-Opensource/X-Node/internal/protocol"

const (
	SpeedLimitUnsupportedCapability    = wire.SpeedLimitUnsupportedCapability
	ActiveIPLimitUnsupportedCapability = wire.ActiveIPLimitUnsupportedCapability
	AutonomousCadenceCapability        = wire.AutonomousCadenceCapability
	AbusePolicyCapability              = wire.AbusePolicyCapability
	AbuseBreakdownCapability           = wire.AbuseBreakdownCapability
	AbuseTierEventsCapability          = wire.AbuseTierEventsCapability
	TrafficWALCapability               = wire.TrafficWALCapability
	BatchIDDedupeCapability            = wire.BatchIDDedupeCapability
	FingerprintCapability              = wire.FingerprintCapability
	AdaptiveFingerprintCapability      = wire.AdaptiveFingerprintCapability
	ReverseBridgePolicyCapability      = wire.ReverseBridgePolicyCapability
	EIMNATCapability                   = wire.EIMNATCapability
	PerUserEIMNATCapability            = wire.PerUserEIMNATCapability
	BuiltinBlockOutboundCapability     = wire.BuiltinBlockOutboundCapability
	WarpOutboundCapability             = wire.WarpOutboundCapability

	AdaptiveFingerprintReportType = wire.AdaptiveFingerprintReportType
	AdaptiveFingerprintSyncType   = wire.AdaptiveFingerprintSyncType
	AdaptiveSnapshotSize          = wire.AdaptiveSnapshotSize

	BuiltinBlockOutboundTag = wire.BuiltinBlockOutboundTag
	BuiltinWarpOutboundTag  = wire.BuiltinWarpOutboundTag

	FeatureModeOff = wire.FeatureModeOff
	FeatureModeOn  = wire.FeatureModeOn

	FingerprintOff              = wire.FingerprintOff
	FingerprintWin11            = wire.FingerprintWin11
	FingerprintWin11Cellular    = wire.FingerprintWin11Cellular
	FingerprintApple            = wire.FingerprintApple
	FingerprintAppleCellular    = wire.FingerprintAppleCellular
	FingerprintLinux            = wire.FingerprintLinux
	FingerprintLinuxCellular    = wire.FingerprintLinuxCellular
	FingerprintAdaptive         = wire.FingerprintAdaptive
	FingerprintAdaptiveWifi     = wire.FingerprintAdaptiveWifi
	FingerprintAdaptiveCellular = wire.FingerprintAdaptiveCellular

	FwmarkFingerprintOSMask   = wire.FwmarkFingerprintOSMask
	FwmarkFingerprintCellular = wire.FwmarkFingerprintCellular

	DefaultTelemetryL1Seconds = wire.DefaultTelemetryL1Seconds
	RedTelemetryL1Seconds     = wire.RedTelemetryL1Seconds
	DefaultTelemetryL2Seconds = wire.DefaultTelemetryL2Seconds

	AbuseInspectCommand     = wire.AbuseInspectCommand
	AbuseTierEventType      = wire.AbuseTierEventType
	AbuseDriftEventType     = wire.AbuseDriftEventType
	AbusePolicyUpdateType   = wire.AbusePolicyUpdateType
	AbuseOverrideType       = wire.AbuseOverrideType
	TelemetryResyncType     = wire.TelemetryResyncType
	PressureLevelNormal     = wire.PressureLevelNormal
	PressureLevelYellow     = wire.PressureLevelYellow
	PressureLevelOrange     = wire.PressureLevelOrange
	PressureLevelRed        = wire.PressureLevelRed
	P2PModeAllow            = wire.P2PModeAllow
	P2PModeIsolate          = wire.P2PModeIsolate
	P2PModeBlock            = wire.P2PModeBlock
	DirectionEscalate       = wire.DirectionEscalate
	DirectionDeescalate     = wire.DirectionDeescalate
	AbuseOverrideExempt     = wire.AbuseOverrideExempt
	AbuseOverrideDeescalate = wire.AbuseOverrideDeescalate
	AbuseOverrideUnban      = wire.AbuseOverrideUnban
	AbuseOverrideReset      = wire.AbuseOverrideReset
)

type FeatureConfig = wire.FeatureConfig
type FeatureRuntimeState = wire.FeatureRuntimeState
type WarpConfig = wire.WarpConfig
type EIMNATConfig = wire.EIMNATConfig
type ReverseBridgePolicy = wire.ReverseBridgePolicy
type AdaptiveFingerprintReport = wire.AdaptiveFingerprintReport
type AbuseFeatureParam = wire.AbuseFeatureParam
type AbuseInteractions = wire.AbuseInteractions
type AbuseTierThresholds = wire.AbuseTierThresholds
type AbuseTierDurations = wire.AbuseTierDurations
type AbusePolicy = wire.AbusePolicy
type NodePressure = wire.NodePressure
type AbuseSummary = wire.AbuseSummary
type UserAbuseStatus = wire.UserAbuseStatus
type AbuseTierTransition = wire.AbuseTierTransition
type AbuseModelDrift = wire.AbuseModelDrift
type AbuseRawFeatures = wire.AbuseRawFeatures
type AbuseBreakdownSnapshot = wire.AbuseBreakdownSnapshot
type AbuseInspectArgs = wire.AbuseInspectArgs
type AbuseOverrideArgs = wire.AbuseOverrideArgs
type TelemetryResyncArgs = wire.TelemetryResyncArgs

func DefaultAbusePolicy() AbusePolicy             { return wire.DefaultAbusePolicy() }
func ValidFingerprintProfile(profile string) bool { return wire.ValidFingerprintProfile(profile) }
func NormalizeFingerprintProfile(p string) string { return wire.NormalizeFingerprintProfile(p) }
func IsAdaptiveFingerprintProfile(p string) bool  { return wire.IsAdaptiveFingerprintProfile(p) }
func SplitFingerprintProfile(p string) (string, bool) {
	return wire.SplitFingerprintProfile(p)
}
func ApplyFwmark(cur, mask, val uint32) uint32   { return wire.ApplyFwmark(cur, mask, val) }
func FingerprintProfileID(profile string) uint32 { return wire.FingerprintProfileID(profile) }
func FingerprintMarkValue(profile string) uint32 { return wire.FingerprintMarkValue(profile) }
