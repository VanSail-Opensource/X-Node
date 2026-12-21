package protocol

import (
	"errors"
	"math"
)

func ExpandTelemetry(compact CompactTelemetryReport) (TelemetryReport, error) {
	report := TelemetryReport{
		AgentID:          compact.AgentID,
		BootID:           compact.BootID,
		Time:             compact.Time,
		Seq:              compact.Seq,
		BaseKeyframeSeq:  compact.BaseKeyframeSeq,
		Full:             compact.Full,
		Connected:        compact.Connected,
		Liveness:         compact.Liveness,
		Ready:            compact.Ready,
		Synchronized:     compact.Synchronized,
		ConfigRevision:   compact.ConfigRevision,
		Pressure:         compact.Pressure,
		Abuse:            compact.Abuse,
		Machine:          compact.Machine,
		Certificates:     compact.Certificates,
		TransportDropped: compact.TransportDropped,
	}
	if compact.Users == nil {
		return report, errors.New("compact telemetry requires an explicit user snapshot")
	}
	report.Users = UserMetrics{
		Connections:      map[int]int{},
		TotalConnections: map[int]int{},
		Rejections:       compact.Rejections,
		Status:           map[int]UserLimitStatus{},
		Rates:            map[int]UserRate{},
		Abuse:            map[int]UserAbuseStatus{},
	}
	seen := make(map[int]bool, len(compact.Users))
	report.Users.SampledAt, report.Users.ActiveIPObservations, report.Users.ObservationDrops = compact.SampledAt, compact.ActiveIPObservations, compact.ObservationDrops
	for _, row := range compact.Users {
		if row.ID <= 0 || seen[row.ID] || row.Connections < 0 || row.TotalConnections < 0 {
			return report, errors.New("invalid compact telemetry user")
		}
		if row.AbuseScoreBps > 10000 || row.AbuseTier > 4 {
			return report, errors.New("invalid compact telemetry abuse status")
		}
		seen[row.ID] = true
		if row.Offline {
			report.Users.Offline = append(report.Users.Offline, row.ID)
			continue
		}
		if row.Connections != 0 {
			report.Users.Connections[row.ID] = row.Connections
		}
		if row.TotalConnections != 0 {
			report.Users.TotalConnections[row.ID] = row.TotalConnections
		}
		if row.Limited || row.Reason != "" || row.Scope != "" {
			scope := row.Scope
			if scope == "" {
				scope = "new_connection"
			}
			report.Users.Status[row.ID] = UserLimitStatus{UserID: row.ID, Limited: row.Limited, Reason: row.Reason, Scope: scope}
		}
		if rate := row.Rate; rate != nil {
			if !finiteRate(rate.Upload) || !finiteRate(rate.Download) || rate.Seconds <= 0 || math.IsNaN(rate.Seconds) || math.IsInf(rate.Seconds, 0) {
				return report, errors.New("invalid compact telemetry rate")
			}
			report.Users.Rates[row.ID] = UserRate{UploadBytesPerSecond: rate.Upload, DownloadBytesPerSecond: rate.Download, SampleSeconds: rate.Seconds}
		}
		if row.AbuseScoreBps != 0 || row.AbuseTier != 0 {
			report.Users.Abuse[row.ID] = UserAbuseStatus{ScoreBps: row.AbuseScoreBps, Tier: row.AbuseTier}
		}
	}
	return report, ValidateActivity(report.Users)
}

func finiteRate(value float64) bool { return value >= 0 && !math.IsNaN(value) && !math.IsInf(value, 0) }
