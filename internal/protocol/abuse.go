package protocol

import (
	"errors"
	"math"
	"time"
)

const (
	AbuseInspectCommand     = "abuse.inspect_user"
	AbuseTierEventType      = "abuse.tier_transition"
	AbuseDriftEventType     = "abuse.model_drift"
	AbusePolicyUpdateType   = "config.abuse_policy"
	AbuseOverrideType       = "abuse.override"
	TelemetryResyncType     = "telemetry.resync"
	PressureLevelNormal     = "normal"
	PressureLevelYellow     = "yellow"
	PressureLevelOrange     = "orange"
	PressureLevelRed        = "red"
	P2PModeAllow            = "allow"
	P2PModeIsolate          = "isolate"
	P2PModeBlock            = "block"
	DirectionEscalate       = "escalate"
	DirectionDeescalate     = "deescalate"
	AbuseOverrideExempt     = "exempt"
	AbuseOverrideDeescalate = "force_deescalate"
	AbuseOverrideUnban      = "unban"
	AbuseOverrideReset      = "reset"
)

type AbuseFeatureParam struct {
	Threshold float64 `json:"threshold"`
	Scale     float64 `json:"scale"`
	Weight    float64 `json:"weight"`
}

type AbuseInteractions struct {
	IPShort   float64 `json:"ip_short"`
	PortFail  float64 `json:"port_fail"`
	NoSNIRate float64 `json:"nosni_rate"`
}

type AbuseTierThresholds struct {
	Tier1Up   float64 `json:"tier1_up"`
	Tier1Down float64 `json:"tier1_down"`
	Tier2Up   float64 `json:"tier2_up"`
	Tier2Down float64 `json:"tier2_down"`
	Tier3Up   float64 `json:"tier3_up"`
	Tier3Down float64 `json:"tier3_down"`
	Tier4Up   float64 `json:"tier4_up"`
}

type AbuseTierDurations struct {
	Tier1UpSeconds   int `json:"tier1_up_seconds"`
	Tier1DownSeconds int `json:"tier1_down_seconds"`
	Tier2UpSeconds   int `json:"tier2_up_seconds"`
	Tier2DownSeconds int `json:"tier2_down_seconds"`
	Tier3UpSeconds   int `json:"tier3_up_seconds"`
	Tier3DownSeconds int `json:"tier3_down_seconds"`
	Tier4UpSeconds   int `json:"tier4_up_seconds"`
	Tier4BanSeconds  int `json:"tier4_ban_seconds"`
}

// AbusePolicy holds the hot-reloadable risk model and tier enforcement config.
type AbusePolicy struct {
	Mode                string               `json:"mode"`
	PolicyVersion       uint64               `json:"policy_version"`
	WindowSeconds       int                  `json:"window_seconds"`
	EvalIntervalSeconds int                  `json:"eval_interval_seconds"`
	MinSampleAttempts   int                  `json:"min_sample_attempts"`
	Intercept           float64              `json:"intercept"`
	HalfLifeUpSeconds   float64              `json:"half_life_up_seconds"`
	HalfLifeDownSeconds float64              `json:"half_life_down_seconds"`
	Features            [8]AbuseFeatureParam `json:"features"`
	Interactions        AbuseInteractions    `json:"interactions"`
	Thresholds          AbuseTierThresholds  `json:"thresholds"`
	Durations           AbuseTierDurations   `json:"durations"`
	P2PMode             string               `json:"p2p_mode"`
	IsolationOutbound   string               `json:"isolation_outbound,omitempty"`
	BlockSMTPPort       bool                 `json:"block_smtp_port"`
	DriftMinUsers       int                  `json:"drift_min_users"`
	DriftRatio          float64              `json:"drift_ratio"`
}

func DefaultAbusePolicy() AbusePolicy {
	return AbusePolicy{
		Mode:                FeatureModeOn,
		PolicyVersion:       1,
		WindowSeconds:       60,
		EvalIntervalSeconds: 5,
		MinSampleAttempts:   40,
		Intercept:           -4.20,
		HalfLifeUpSeconds:   6,
		HalfLifeDownSeconds: 27,
		Features: [8]AbuseFeatureParam{
			{Threshold: math.Log(51), Scale: 0.80, Weight: 0.95},  // 0: unique_ip
			{Threshold: math.Log(21), Scale: 0.70, Weight: 1.10},  // 1: unique_port
			{Threshold: 0.55, Scale: 0.15, Weight: 0.85},          // 2: short_conn_ratio
			{Threshold: 0.35, Scale: 0.15, Weight: 1.15},          // 3: dial_fail_ratio
			{Threshold: 0.40, Scale: 0.20, Weight: 0.65},          // 4: nosni_ratio
			{Threshold: math.Log(13), Scale: 0.70, Weight: 0.80},  // 5: conn_rate
			{Threshold: math.Log(161), Scale: 0.80, Weight: 0.50}, // 6: active_conns
			{Threshold: 0.88, Scale: 0.08, Weight: 0.40},          // 7: upload_ratio
		},
		Interactions: AbuseInteractions{IPShort: 0.65, PortFail: 0.85, NoSNIRate: 0.55},
		Thresholds: AbuseTierThresholds{
			Tier1Up: 0.40, Tier1Down: 0.22,
			Tier2Up: 0.68, Tier2Down: 0.35,
			Tier3Up: 0.85, Tier3Down: 0.30,
			Tier4Up: 0.94,
		},
		Durations: AbuseTierDurations{
			Tier1UpSeconds: 15, Tier1DownSeconds: 300,
			Tier2UpSeconds: 30, Tier2DownSeconds: 600,
			Tier3UpSeconds: 20, Tier3DownSeconds: 1800,
			Tier4UpSeconds: 20, Tier4BanSeconds: 3600,
		},
		P2PMode:           P2PModeAllow,
		IsolationOutbound: BuiltinWarpOutboundTag,
		BlockSMTPPort:     true,
		DriftMinUsers:     12,
		DriftRatio:        0.15,
	}
}

func (p AbusePolicy) Validate() error {
	if p.Mode != FeatureModeOff && p.Mode != FeatureModeOn {
		return errors.New("abuse policy mode must be off or on")
	}
	if p.WindowSeconds < 10 || p.WindowSeconds > 600 || p.EvalIntervalSeconds < 1 || p.EvalIntervalSeconds > 60 {
		return errors.New("invalid abuse window or evaluation interval")
	}
	if p.MinSampleAttempts < 1 || p.MinSampleAttempts > 10000 {
		return errors.New("invalid min_sample_attempts")
	}
	if !finiteRange(p.Intercept, -20, 20) || !finiteRange(p.HalfLifeUpSeconds, 1, 3600) || !finiteRange(p.HalfLifeDownSeconds, 1, 86400) {
		return errors.New("invalid abuse EWMA parameters")
	}
	for _, f := range p.Features {
		if !finiteRange(f.Threshold, 0, 20) || !finiteRange(f.Scale, 0.01, 20) || !finiteRange(f.Weight, 0, 10) {
			return errors.New("invalid abuse feature parameter")
		}
	}
	if !finiteRange(p.Interactions.IPShort, 0, 10) || !finiteRange(p.Interactions.PortFail, 0, 10) || !finiteRange(p.Interactions.NoSNIRate, 0, 10) {
		return errors.New("invalid abuse interaction weight")
	}
	t := p.Thresholds
	if !finiteRange(t.Tier1Up, 0.05, 0.99) || !finiteRange(t.Tier1Down, 0, t.Tier1Up) ||
		!finiteRange(t.Tier2Up, t.Tier1Up, 0.99) || !finiteRange(t.Tier2Down, 0, t.Tier2Up) ||
		!finiteRange(t.Tier3Up, t.Tier2Up, 0.99) || !finiteRange(t.Tier3Down, 0, t.Tier3Up) ||
		!finiteRange(t.Tier4Up, t.Tier3Up, 1.0) {
		return errors.New("invalid abuse tier thresholds")
	}
	d := p.Durations
	if d.Tier1UpSeconds < 1 || d.Tier1DownSeconds < 10 || d.Tier2UpSeconds < 1 || d.Tier2DownSeconds < 10 ||
		d.Tier3UpSeconds < 1 || d.Tier3DownSeconds < 10 || d.Tier4UpSeconds < 1 || d.Tier4BanSeconds < 60 || d.Tier4BanSeconds > 604800 {
		return errors.New("invalid abuse tier durations")
	}
	if p.P2PMode != P2PModeAllow && p.P2PMode != P2PModeIsolate && p.P2PMode != P2PModeBlock {
		return errors.New("invalid p2p_mode")
	}
	if p.DriftMinUsers < 5 || p.DriftMinUsers > 100000 || !finiteRange(p.DriftRatio, 0.01, 0.50) {
		return errors.New("invalid drift breaker configuration")
	}
	return nil
}

func finiteRange(v, minV, maxV float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= minV && v <= maxV
}

// NodePressure summarizes conntrack, file descriptor, and PSI memory pressure.
type NodePressure struct {
	ConntrackPct float64 `json:"ct_pct"`
	FDPct        float64 `json:"fd_pct"`
	PSIMem       float64 `json:"psi_mem"`
	Level        string  `json:"level"`
}

// AbuseSummary reports fleet-facing tier distribution and drift status.
// TierCounts indexes Tier 0..4.
type AbuseSummary struct {
	TierCounts    [5]int `json:"tier_counts"`
	PolicyVersion uint64 `json:"policy_version"`
	Mode          string `json:"mode"`
	DriftTripped  bool   `json:"drift_tripped,omitempty"`
}

// UserAbuseStatus carries compact per-user risk score (0..10000 bps) and tier (0..4).
type UserAbuseStatus struct {
	ScoreBps uint16 `json:"score_bps"`
	Tier     uint8  `json:"tier"`
}

// AbuseTierTransition is emitted on Lane 0 immediately when a user's tier changes.
type AbuseTierTransition struct {
	Event         string    `json:"event"`
	UserID        int       `json:"user_id"`
	Direction     string    `json:"direction"`
	FromTier      uint8     `json:"from_tier"`
	ToTier        uint8     `json:"to_tier"`
	ScoreBps      uint16    `json:"score_bps"`
	HardRule      string    `json:"hard_rule,omitempty"`
	ActionSummary string    `json:"action_summary"`
	PolicyVersion uint64    `json:"policy_version"`
	OccurredAt    time.Time `json:"occurred_at"`
}

// AbuseModelDrift reports activation or recovery of the global 5% model drift breaker.
type AbuseModelDrift struct {
	Tripped       bool      `json:"tripped"`
	ActiveUsers   int       `json:"active_users"`
	Tier2Plus     int       `json:"tier2plus_users"`
	PolicyVersion uint64    `json:"policy_version"`
	OccurredAt    time.Time `json:"occurred_at"`
}

// AbuseRawFeatures holds the 9 raw window observations returned by abuse.inspect_user.
type AbuseRawFeatures struct {
	UniqueIPs      int     `json:"unique_ips"`
	UniquePorts    int     `json:"unique_ports"`
	RiskPortHits   int     `json:"risk_port_hits"`
	ShortConnRatio float64 `json:"short_conn_ratio"`
	DialFailRatio  float64 `json:"dial_fail_ratio"`
	NoSNIRatio     float64 `json:"nosni_ratio"`
	ConnRate       float64 `json:"conn_rate"`
	ActiveConns    int     `json:"active_conns"`
	UploadRatio    float64 `json:"upload_ratio"`
}

// AbuseBreakdownSnapshot is the per-user explanation returned by abuse.inspect_user.
type AbuseBreakdownSnapshot struct {
	Active            bool             `json:"active"`
	UserID            int              `json:"user_id"`
	Raw               AbuseRawFeatures `json:"raw"`
	SampleAttempts    int              `json:"sample_attempts"`
	Phi               [8]float64       `json:"phi"`
	Interactions      [3]float64       `json:"interactions"`
	Logit             float64          `json:"logit"`
	Gamma             float64          `json:"gamma"`
	RInst             float64          `json:"r_inst"`
	ScorePrev         float64          `json:"score_prev"`
	ScoreCurr         float64          `json:"score_curr"`
	ScoreBps          uint16           `json:"score_bps"`
	AlphaUsed         float64          `json:"alpha_used"`
	DeltaTSeconds     float64          `json:"delta_t_seconds"`
	Tier              uint8            `json:"tier"`
	HardRuleTriggered string           `json:"hard_rule_triggered,omitempty"`
	PolicyVersion     uint64           `json:"policy_version"`
	EvaluatedAt       time.Time        `json:"evaluated_at"`
}

type AbuseInspectArgs struct {
	UserID int `json:"user_id"`
}

type AbuseOverrideArgs struct {
	UserID          int    `json:"user_id"`
	Action          string `json:"action"`
	Reason          string `json:"reason,omitempty"`
	DurationSeconds int    `json:"duration_seconds,omitempty"`
}

type TelemetryResyncArgs struct {
	Reason string `json:"reason,omitempty"`
}
