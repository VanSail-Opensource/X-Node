//go:build !linux

package monitor

type PressureSample struct {
	ConntrackCount int64
	ConntrackMax   int64
	ConntrackPct   float64
	FDCount        int64
	FDMax          int64
	FDPct          float64
	PSIMemSome     float64
	PSICPUSome     float64
}

func SamplePressure() PressureSample { return PressureSample{} }

func ReadSockstatSummary() (tcpInUse, udpInUse, tcpMemPages int64) { return 0, 0, 0 }
