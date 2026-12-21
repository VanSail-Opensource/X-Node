//go:build linux

package host

import (
	"bufio"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// ApplyDynamicMemoryLimit configures Go's soft memory limit to ~52% of
// min(cgroup v2 memory.max, MemTotal) and tunes GOGC=150 if unset.
func ApplyDynamicMemoryLimit() int64 {
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(150)
	}
	memTotal := readMemTotalBytes()
	cgroupMax := readCgroupMemoryMax()
	base := memTotal
	if cgroupMax > 0 && (base == 0 || cgroupMax < base) {
		base = cgroupMax
	}
	if base <= 0 {
		return 0
	}
	pct := int64(52)
	if base <= 1280<<20 {
		// Leave extra headroom for OS, nftables, and monitoring on ~1 GiB zero-swap hosts.
		pct = 45
	}
	limit := (base * pct) / 100
	if limit < 64<<20 {
		limit = 64 << 20
	}
	debug.SetMemoryLimit(limit)
	return limit
}

func readCgroupMemoryMax() int64 {
	b, err := os.ReadFile("/sys/fs/cgroup/memory.max")
	if err != nil {
		return 0
	}
	raw := strings.TrimSpace(string(b))
	if raw == "" || raw == "max" {
		return 0
	}
	v, _ := strconv.ParseInt(raw, 10, 64)
	return v
}

func readMemTotalBytes() int64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			kib, _ := strconv.ParseInt(fields[1], 10, 64)
			return kib * 1024
		}
	}
	return 0
}
