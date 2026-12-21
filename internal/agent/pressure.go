package agent

import (
	"sync"
	"time"

	"github.com/VanSail-Opensource/X-Node/internal/monitor"
	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

const (
	pressureNormal int32 = 0
	pressureYellow int32 = 1
	pressureOrange int32 = 2
	pressureRed    int32 = 3
)

type pressureController struct {
	mu           sync.Mutex
	level        int32
	pendingLevel int32
	pendingSince time.Time
	recoverSince time.Time
	lastSample   monitor.PressureSample
}

func newPressureController() *pressureController {
	return &pressureController{level: pressureNormal}
}

func (p *pressureController) Step(now time.Time, sample monitor.PressureSample) (protocol.NodePressure, int32, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastSample = sample
	peak := max(sample.ConntrackPct, sample.FDPct)
	prev := p.level

	// Hysteresis escalation triggers.
	target := pressureNormal
	upHold := time.Duration(0)
	switch {
	case peak >= 93:
		target, upHold = pressureRed, 0
	case peak >= 85:
		target, upHold = pressureOrange, 2*time.Second
	case peak >= 75 || sample.PSIMemSome >= 10:
		target, upHold = pressureYellow, 3*time.Second
	}
	if target > p.level {
		p.recoverSince = time.Time{}
		if p.pendingLevel != target {
			p.pendingLevel = target
			p.pendingSince = now
		}
		if upHold == 0 || now.Sub(p.pendingSince) >= upHold {
			p.level = target
			p.pendingLevel = pressureNormal
		}
	} else {
		p.pendingLevel = pressureNormal
		// Hysteresis recovery.
		recThreshold, recHold := 0.0, time.Duration(0)
		switch p.level {
		case pressureRed:
			recThreshold, recHold = 80, 60*time.Second
		case pressureOrange:
			recThreshold, recHold = 75, 30*time.Second
		case pressureYellow:
			recThreshold, recHold = 65, 15*time.Second
		}
		if p.level > pressureNormal && peak < recThreshold && sample.PSIMemSome < 5 {
			if p.recoverSince.IsZero() {
				p.recoverSince = now
			}
			if now.Sub(p.recoverSince) >= recHold {
				p.level--
				p.recoverSince = time.Time{}
			}
		} else {
			p.recoverSince = time.Time{}
		}
	}
	out := protocol.NodePressure{
		ConntrackPct: sample.ConntrackPct,
		FDPct:        sample.FDPct,
		PSIMem:       sample.PSIMemSome,
		Level:        pressureLevelName(p.level),
	}
	return out, p.level, p.level != prev
}

func (p *pressureController) Current() (protocol.NodePressure, int32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return protocol.NodePressure{
		ConntrackPct: p.lastSample.ConntrackPct,
		FDPct:        p.lastSample.FDPct,
		PSIMem:       p.lastSample.PSIMemSome,
		Level:        pressureLevelName(p.level),
	}, p.level
}

func (p *pressureController) TelemetryL1Seconds() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.level >= pressureRed {
		return protocol.RedTelemetryL1Seconds
	}
	return protocol.DefaultTelemetryL1Seconds
}

func pressureLevelName(level int32) string {
	switch level {
	case pressureYellow:
		return protocol.PressureLevelYellow
	case pressureOrange:
		return protocol.PressureLevelOrange
	case pressureRed:
		return protocol.PressureLevelRed
	default:
		return protocol.PressureLevelNormal
	}
}
