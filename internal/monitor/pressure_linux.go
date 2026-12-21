//go:build linux

package monitor

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

// PressureSample captures zero-overhead kernel pressure counters from procfs.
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

func SamplePressure() PressureSample {
	var s PressureSample
	s.ConntrackCount = readInt64File("/proc/sys/net/netfilter/nf_conntrack_count")
	s.ConntrackMax = readInt64File("/proc/sys/net/netfilter/nf_conntrack_max")
	if s.ConntrackMax > 0 {
		s.ConntrackPct = float64(s.ConntrackCount) * 100.0 / float64(s.ConntrackMax)
	}
	if entries, err := os.ReadDir("/proc/self/fd"); err == nil {
		s.FDCount = int64(len(entries))
	}
	s.FDMax = readFileMaxLimit("/proc/self/limits")
	if s.FDMax > 0 {
		s.FDPct = float64(s.FDCount) * 100.0 / float64(s.FDMax)
	}
	s.PSIMemSome = readPSISomeAvg10("/proc/pressure/memory")
	s.PSICPUSome = readPSISomeAvg10("/proc/pressure/cpu")
	return s
}

func readInt64File(path string) int64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	v, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	return v
}

func readFileMaxLimit(path string) int64 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "Max open files") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 4 {
			v, _ := strconv.ParseInt(fields[3], 10, 64)
			return v
		}
	}
	return 0
}

func readPSISomeAvg10(path string) float64 {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "some ") {
			continue
		}
		for _, field := range strings.Fields(line) {
			if strings.HasPrefix(field, "avg10=") {
				v, _ := strconv.ParseFloat(strings.TrimPrefix(field, "avg10="), 64)
				return v
			}
		}
	}
	return 0
}

// ReadSockstatSummary parses /proc/net/sockstat and /proc/net/sockstat6 in O(1).
func ReadSockstatSummary() (tcpInUse, udpInUse, tcpMemPages int64) {
	for _, path := range []string{"/proc/net/sockstat", "/proc/net/sockstat6"} {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 3 {
				continue
			}
			switch fields[0] {
			case "TCP:", "TCP6:":
				for i := 1; i+1 < len(fields); i += 2 {
					v, _ := strconv.ParseInt(fields[i+1], 10, 64)
					if fields[i] == "inuse" {
						tcpInUse += v
					} else if fields[i] == "mem" {
						tcpMemPages += v
					}
				}
			case "UDP:", "UDP6:":
				for i := 1; i+1 < len(fields); i += 2 {
					if fields[i] == "inuse" {
						v, _ := strconv.ParseInt(fields[i+1], 10, 64)
						udpInUse += v
					}
				}
			}
		}
		_ = f.Close()
	}
	return tcpInUse, udpInUse, tcpMemPages
}
