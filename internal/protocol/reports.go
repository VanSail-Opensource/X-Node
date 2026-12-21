package protocol

import (
	"encoding/json"
	"time"
)

type AgentHello struct {
	AgentID            string                         `json:"agent_id"`
	BootID             string                         `json:"boot_id"`
	Version            string                         `json:"version"`
	XrayVersion        string                         `json:"xray_version"`
	ConfigRevision     uint64                         `json:"config_revision"`
	Ready              bool                           `json:"ready"`
	Capabilities       []string                       `json:"capabilities"`
	UpgradePending     bool                           `json:"upgrade_pending,omitempty"`
	BinarySHA256       string                         `json:"binary_sha256,omitempty"`
	Platform           string                         `json:"platform,omitempty"`
	TelemetryL1Seconds int                            `json:"telemetry_l1_seconds,omitempty"`
	FeatureStates      map[string]FeatureRuntimeState `json:"feature_states,omitempty"`
}

type UserLimitStatus struct {
	UserID  int    `json:"user_id"`
	Limited bool   `json:"limited"`
	Reason  string `json:"reason,omitempty"`
	Scope   string `json:"scope"`
}

// OpenConnectionsCapability distinguishes total open client flows from sampled activity.
const OpenConnectionsCapability = "open_connections_v1"
const OpenConnectionsHeader = "X-XNode-Open-Connections"
const OpenConnectionsFormat = "v1"

type UserMetrics struct {
	SampledAt            *time.Time              `json:"sampled_at,omitempty"`
	ActiveIPObservations []IPActivity            `json:"active_ip_observations,omitempty"`
	ObservationDrops     uint64                  `json:"observation_drops,string,omitempty"`
	Connections          map[int]int             `json:"connections"`
	TotalConnections     map[int]int             `json:"total_connections,omitempty"`
	ActiveIPs            map[int][]string        `json:"active_ips,omitempty"`
	Rejections           map[string]uint64       `json:"rejections"`
	Status               map[int]UserLimitStatus `json:"status"`
	Rates                map[int]UserRate        `json:"rates,omitempty"`
	Abuse                map[int]UserAbuseStatus `json:"abuse,omitempty"`
	Offline              []int                   `json:"offline,omitempty"`
}

type TelemetryReport struct {
	AgentID          string          `json:"agent_id"`
	BootID           string          `json:"boot_id"`
	Time             time.Time       `json:"time"`
	Seq              uint64          `json:"seq,omitempty"`
	BaseKeyframeSeq  uint64          `json:"base_keyframe_seq,omitempty"`
	Full             bool            `json:"full,omitempty"`
	Connected        bool            `json:"connected"`
	Liveness         bool            `json:"liveness"`
	Ready            bool            `json:"ready"`
	Synchronized     bool            `json:"synchronized"`
	ConfigRevision   uint64          `json:"config_revision"`
	Users            UserMetrics     `json:"users"`
	Pressure         *NodePressure   `json:"pressure,omitempty"`
	Abuse            *AbuseSummary   `json:"abuse,omitempty"`
	Machine          json.RawMessage `json:"machine"`
	Certificates     json.RawMessage `json:"certificates"`
	TransportDropped uint64          `json:"transport_dropped"`
}
