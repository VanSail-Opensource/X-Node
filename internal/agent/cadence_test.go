package agent

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/VanSail-Opensource/X-Node/internal/protocol"
)

func TestAutonomousCadenceAndPressureBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cadence := newCadence(protocol.Config{})
		defer cadence.stop()
		start := time.Now()
		if at := <-cadence.sample.C; at.Sub(start) != time.Second {
			t.Fatal("default sample interval drifted", at.Sub(start))
		}
		if at := <-cadence.report.C; at.Sub(start) != protocol.DefaultTelemetryL1Seconds*time.Second {
			t.Fatal("default L1 report interval drifted", at.Sub(start))
		}
		cadence.setReportInterval(protocol.RedTelemetryL1Seconds * time.Second)
		if at := <-cadence.report.C; at.Sub(start) != (protocol.DefaultTelemetryL1Seconds+protocol.RedTelemetryL1Seconds)*time.Second {
			t.Fatal("red-pressure L1 backoff not applied", at.Sub(start))
		}
	})
}
