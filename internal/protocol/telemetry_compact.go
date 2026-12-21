package protocol

import (
	"encoding/json"
	"time"
)

const CompactTelemetryCapability = "compact_telemetry_v2"
const TelemetryFormatHeader = "X-XNode-Telemetry"
const CompactTelemetryFormat = "compact-v2"

// CompactTelemetryReport is the v2 Keyframe+Delta wire format.
// When Full is true, Users replaces the expanded user map atomically.
// When Full is false, Users carries deltas against BaseKeyframeSeq and Offline rows delete users.
type CompactTelemetryReport struct {
	SampledAt            *time.Time           `json:"q,omitempty"`
	ActiveIPObservations []IPActivity         `json:"h,omitempty"`
	ObservationDrops     uint64               `json:"j,string,omitempty"`
	AgentID              string               `json:"a"`
	BootID               string               `json:"b"`
	Time                 time.Time            `json:"t"`
	Seq                  uint64               `json:"seq,omitempty"`
	BaseKeyframeSeq      uint64               `json:"base_keyframe_seq,omitempty"`
	Full                 bool                 `json:"full,omitempty"`
	Connected            bool                 `json:"c,omitempty"`
	Liveness             bool                 `json:"l,omitempty"`
	Ready                bool                 `json:"r,omitempty"`
	Synchronized         bool                 `json:"s,omitempty"`
	ConfigRevision       uint64               `json:"v,omitempty"`
	Users                []CompactUserMetrics `json:"u"`
	Rejections           map[string]uint64    `json:"x,omitempty"`
	Pressure             *NodePressure        `json:"p,omitempty"`
	Abuse                *AbuseSummary        `json:"ab,omitempty"`
	Machine              json.RawMessage      `json:"m,omitempty"`
	Certificates         json.RawMessage      `json:"k,omitempty"`
	TransportDropped     uint64               `json:"d,omitempty"`
}

type CompactUserMetrics struct {
	ID               int              `json:"i"`
	Connections      int              `json:"c,omitempty"`
	TotalConnections int              `json:"o,omitempty"`
	Limited          bool             `json:"l,omitempty"`
	Reason           string           `json:"r,omitempty"`
	Scope            string           `json:"s,omitempty"`
	Rate             *CompactUserRate `json:"b,omitempty"`
	AbuseScoreBps    uint16           `json:"as,omitempty"`
	AbuseTier        uint8            `json:"at,omitempty"`
	Offline          bool             `json:"off,omitempty"`
}

type CompactUserRate struct {
	Upload   float64 `json:"u,omitempty"`
	Download float64 `json:"d,omitempty"`
	Seconds  float64 `json:"s"`
}
