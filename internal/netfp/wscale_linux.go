//go:build linux

package netfp

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

const (
	tcpRmemPath        = "/proc/sys/net/ipv4/tcp_rmem"
	meminfoPath        = "/proc/meminfo"
	targetMaxRMEM      = 12 << 20  // 12 MiB: strictly above 8 MiB WindowClamp (65535<<7 = 8,388,480)
	minMemTotalForRMEM = 512 << 10 // 512 MiB (KiB from /proc/meminfo)
)

// EnsureWindowScale raises net.ipv4.tcp_rmem[2] (max auto-tune ceiling only)
// to 12 MiB when MemTotal >= 512 MiB so TCP_WINDOW_CLAMP=8 MiB consistently
// negotiates wscale=8 across all hosts without setting SO_RCVBUF or modifying
// tcp_rmem min/default or global tcp_mem limits.
func EnsureWindowScale() (adjusted bool, maxRMEM int, err error) {
	memKB, merr := readMemTotalKB()
	if merr != nil {
		return false, 0, merr
	}
	raw, rerr := os.ReadFile(tcpRmemPath)
	if rerr != nil {
		return false, 0, rerr
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 3 {
		return false, 0, fmt.Errorf("unexpected tcp_rmem format: %q", strings.TrimSpace(string(raw)))
	}
	curMax, perr := strconv.Atoi(fields[2])
	if perr != nil {
		return false, 0, fmt.Errorf("parse tcp_rmem max: %w", perr)
	}
	if curMax >= targetMaxRMEM {
		return false, curMax, nil
	}
	if memKB < minMemTotalForRMEM {
		return false, curMax, nil
	}
	next := fmt.Sprintf("%s %s %d\n", fields[0], fields[1], targetMaxRMEM)
	if werr := os.WriteFile(tcpRmemPath, []byte(next), 0o644); werr != nil {
		return false, curMax, werr
	}
	return true, targetMaxRMEM, nil
}

func readMemTotalKB() (int, error) {
	raw, err := os.ReadFile(meminfoPath)
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				return strconv.Atoi(parts[1])
			}
		}
	}
	return 0, fmt.Errorf("MemTotal not found in %s", meminfoPath)
}
