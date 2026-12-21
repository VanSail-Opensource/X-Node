package protocol

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestCompactTelemetryV2PreservesObservationsAndClearsInactiveUsers(t *testing.T) {
	report := TelemetryReport{
		AgentID: "agent", BootID: "boot", Ready: true, Seq: 1, BaseKeyframeSeq: 1, Full: true,
		Pressure: &NodePressure{ConntrackPct: 34, FDPct: 18, PSIMem: 1.2, Level: PressureLevelNormal},
		Abuse:    &AbuseSummary{TierCounts: [5]int{10, 1, 0, 0, 0}, PolicyVersion: 1, Mode: FeatureModeOn},
		Users: UserMetrics{
			Connections: map[int]int{1: 3},
			Rejections:  map[string]uint64{"blocked": 17},
			Status:      map[int]UserLimitStatus{1: {UserID: 1, Scope: "new_connection"}, 2: {UserID: 2, Scope: "new_connection"}, 3: {UserID: 3, Limited: true, Reason: "expired", Scope: "new_connection"}},
			Rates:       map[int]UserRate{1: {UploadBytesPerSecond: 123.5, DownloadBytesPerSecond: 456.25, SampleSeconds: 5}},
			Abuse:       map[int]UserAbuseStatus{1: {ScoreBps: 1800, Tier: 0}, 4: {ScoreBps: 6420, Tier: 2}},
		},
	}
	compact := CompactTelemetry(report)
	if len(compact.Users) != 3 || compact.Users[0].ID != 1 || compact.Users[1].ID != 3 || compact.Users[2].ID != 4 {
		t.Fatal("default rows were retained or active rows lost", compact.Users)
	}
	decoded, err := ExpandTelemetry(compact)
	if err != nil || decoded.Users.Connections[1] != 3 || decoded.Users.Rates[1] != report.Users.Rates[1] || decoded.Users.Abuse[4] != report.Users.Abuse[4] || decoded.Users.Status[3] != report.Users.Status[3] || decoded.Users.Rejections["blocked"] != 17 || decoded.Pressure == nil || decoded.Abuse == nil {
		t.Fatal("compact v2 observations changed", decoded, err)
	}
	empty := CompactTelemetry(TelemetryReport{AgentID: "agent", BootID: "boot", Full: true})
	raw, err := json.Marshal(empty)
	if err != nil || !strings.Contains(string(raw), `"u":[]`) {
		t.Fatal("empty snapshot malformed", string(raw), err)
	}
	decoded, err = ExpandTelemetry(empty)
	if err != nil || len(decoded.Users.Connections)+len(decoded.Users.Rates)+len(decoded.Users.Status)+len(decoded.Users.Abuse) != 0 {
		t.Fatal("empty report retained old user observations", decoded, err)
	}
}

func TestCompactTelemetryRejectsMissingDuplicateAndInvalidMetrics(t *testing.T) {
	if _, err := ExpandTelemetry(CompactTelemetryReport{}); err == nil {
		t.Fatal("implicit snapshot accepted")
	}
	for _, rows := range [][]CompactUserMetrics{
		{{ID: 0}}, {{ID: 1}, {ID: 1}}, {{ID: 1, Connections: -1}}, {{ID: 1, TotalConnections: -1}},
		{{ID: 1, Rate: &CompactUserRate{Seconds: 0}}}, {{ID: 1, Rate: &CompactUserRate{Seconds: 1, Upload: math.Inf(1)}}},
		{{ID: 1, AbuseScoreBps: 10001}}, {{ID: 1, AbuseTier: 5}},
	} {
		if _, err := ExpandTelemetry(CompactTelemetryReport{Users: rows}); err == nil {
			t.Fatal("invalid compact metrics accepted", rows)
		}
	}
}

func TestIdleOpenConnectionsSurviveBothTelemetryFormats(t *testing.T) {
	report := TelemetryReport{Users: UserMetrics{TotalConnections: map[int]int{7: 2}}}
	for _, compact := range []bool{false, true} {
		var decoded TelemetryReport
		var err error
		if compact {
			data, marshalErr := json.Marshal(CompactTelemetry(report))
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			var frame CompactTelemetryReport
			if err = json.Unmarshal(data, &frame); err == nil {
				decoded, err = ExpandTelemetry(frame)
			}
		} else {
			data, marshalErr := json.Marshal(report)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			err = json.Unmarshal(data, &decoded)
		}
		if err != nil || decoded.Users.TotalConnections[7] != 2 || decoded.Users.Connections[7] != 0 {
			t.Fatal("idle connections lost or counted as traffic activity", compact, decoded, err)
		}
	}
	empty, err := ExpandTelemetry(CompactTelemetry(TelemetryReport{}))
	if err != nil || len(empty.Users.TotalConnections) != 0 {
		t.Fatal("empty snapshot retained open connections", empty, err)
	}
}

func TestPayloadExpansionBoundPrecedesDecoding(t *testing.T) {
	if _, err := ReadMessagePayload(strings.NewReader(strings.Repeat("x", MaxFrameBytes+1))); err == nil {
		t.Fatal("oversized expansion accepted")
	}
	data, err := ReadMessagePayload(strings.NewReader(`{"v":1,"type":"state.request"}`))
	if err != nil || len(data) == 0 {
		t.Fatal("small uncompressed fallback failed", err)
	}
}
