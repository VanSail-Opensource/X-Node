package agent

import (
	"context"
	"encoding/json"

	"github.com/VanSail-Opensource/X-Node/internal/nlog"
	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

const (
	reportStatus uint32 = 1 << iota
	reportPeriodic
	reportReplay

	maxLogReportEntries = 500
	maxLogReportBytes   = 220 << 10 // safely under the panel's 256 KiB logs.report limit
)

// Requests coalesce into one bounded worker. Accounting capture stays actor-owned.
func (a *Agent) requestReports(flags uint32) {
	a.reportFlags.Or(flags)
	select {
	case a.reportWake <- struct{}{}:
	default:
	}
}

func (a *Agent) runReports(ctx context.Context) {
	var traffic protocol.Message // immutable, report worker only
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.reportWake:
			if ctx.Err() != nil {
				return
			}
			flags := a.reportFlags.Swap(0)
			if flags&reportStatus != 0 {
				a.publishStatus()
			}
			if flags&reportPeriodic != 0 {
				if a.ddnsJournal != nil && a.Client.DDNSChanges() {
					if changes := a.ddnsJournal.Pending(); len(changes) > 0 {
						a.Client.Send(protocol.New("ddns.changes", "", 0, protocol.DDNSChanges{Changes: changes}), true)
					}
				}
				if err := a.sendTrafficReport(&traffic, true); err != nil {
					a.failStorage(err)
				}
				entries, dropped := a.Logs.Drain()
				for _, batch := range logReportBatches(entries, dropped) {
					a.Client.Send(protocol.New("logs.report", "", 0, batch), false)
				}
			} else if flags&reportReplay != 0 {
				// A replay never seals, so unlike the periodic operation it cannot
				// fail from queue pressure.
				_ = a.sendTrafficReport(&traffic, false)
			}
		}
	}
}

func (a *Agent) sendTrafficReport(cached *protocol.Message, seal bool) error {
	batch, unchanged, err := a.Store.TrafficReportHead(cached.ID, seal)
	if err != nil {
		return err
	}
	if !unchanged {
		*cached = protocol.Message{}
		if batch == nil {
			return nil
		}
		*cached = protocol.New("traffic.report", batch.ID, 0, batch)
	}
	// Negotiated compatibility is still checked by the socket writer on each
	// send. An unchanged report is replayed, not treated as acknowledged.
	a.Client.Send(*cached, true)
	return nil
}

type logsReport struct {
	Entries []nlog.Entry `json:"entries"`
	Dropped uint64       `json:"dropped"`
}

// logReportBatches splits drained logs so every frame stays within the panel's
// 500-entry and 256 KiB logs.report limits without discarding burst entries.
func logReportBatches(entries []nlog.Entry, dropped uint64) []logsReport {
	if len(entries) == 0 {
		if dropped == 0 {
			return nil
		}
		return []logsReport{{Dropped: dropped}}
	}
	const envelopeReserve = 64
	var out []logsReport
	cur := make([]nlog.Entry, 0, min(len(entries), maxLogReportEntries))
	curBytes := envelopeReserve
	flush := func() {
		if len(cur) == 0 {
			return
		}
		out = append(out, logsReport{Entries: cur, Dropped: dropped})
		dropped = 0
		cur = nil
		curBytes = envelopeReserve
	}
	for _, entry := range entries {
		raw, err := json.Marshal(entry)
		if err != nil || len(raw)+envelopeReserve > maxLogReportBytes {
			dropped++
			continue
		}
		if len(cur) > 0 && (len(cur) >= maxLogReportEntries || curBytes+len(raw)+1 > maxLogReportBytes) {
			flush()
		}
		cur = append(cur, entry)
		curBytes += len(raw) + 1
	}
	flush()
	if dropped > 0 {
		out = append(out, logsReport{Dropped: dropped})
	}
	return out
}
