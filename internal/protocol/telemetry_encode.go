package protocol

import "slices"

func CompactTelemetry(report TelemetryReport) CompactTelemetryReport {
	compact := CompactTelemetryReport{
		AgentID:          report.AgentID,
		BootID:           report.BootID,
		Time:             report.Time,
		Seq:              report.Seq,
		BaseKeyframeSeq:  report.BaseKeyframeSeq,
		Full:             report.Full,
		Connected:        report.Connected,
		Liveness:         report.Liveness,
		Ready:            report.Ready,
		Synchronized:     report.Synchronized,
		ConfigRevision:   report.ConfigRevision,
		Users:            []CompactUserMetrics{},
		Rejections:       report.Users.Rejections,
		Pressure:         report.Pressure,
		Abuse:            report.Abuse,
		Machine:          report.Machine,
		Certificates:     report.Certificates,
		TransportDropped: report.TransportDropped,
	}
	compact.SampledAt, compact.ActiveIPObservations, compact.ObservationDrops = report.Users.SampledAt, report.Users.ActiveIPObservations, report.Users.ObservationDrops
	ids := map[int]bool{}
	offline := make(map[int]bool, len(report.Users.Offline))
	for _, id := range report.Users.Offline {
		if id > 0 {
			offline[id] = true
			ids[id] = true
		}
	}
	for id := range report.Users.Connections {
		ids[id] = true
	}
	for id := range report.Users.TotalConnections {
		ids[id] = true
	}
	for id := range report.Users.Status {
		ids[id] = true
	}
	for id := range report.Users.Rates {
		ids[id] = true
	}
	for id := range report.Users.Abuse {
		ids[id] = true
	}
	for id := range ids {
		if offline[id] {
			compact.Users = append(compact.Users, CompactUserMetrics{ID: id, Offline: true})
			continue
		}
		row := CompactUserMetrics{
			ID:               id,
			Connections:      report.Users.Connections[id],
			TotalConnections: report.Users.TotalConnections[id],
		}
		status := report.Users.Status[id]
		if status.Limited || status.Reason != "" {
			row.Limited, row.Reason = status.Limited, status.Reason
			if status.Scope != "new_connection" {
				row.Scope = status.Scope
			}
		}
		if rate, exists := report.Users.Rates[id]; exists && (rate.UploadBytesPerSecond != 0 || rate.DownloadBytesPerSecond != 0 || rate.SampleSeconds <= 0) {
			row.Rate = &CompactUserRate{Upload: rate.UploadBytesPerSecond, Download: rate.DownloadBytesPerSecond, Seconds: rate.SampleSeconds}
		}
		if abuse, exists := report.Users.Abuse[id]; exists {
			row.AbuseScoreBps = abuse.ScoreBps
			row.AbuseTier = abuse.Tier
		}
		if row.Connections != 0 || row.TotalConnections != 0 || row.Limited || row.Reason != "" || row.Rate != nil || row.AbuseScoreBps != 0 || row.AbuseTier != 0 {
			compact.Users = append(compact.Users, row)
		}
	}
	slices.SortFunc(compact.Users, func(a, b CompactUserMetrics) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return compact
}
