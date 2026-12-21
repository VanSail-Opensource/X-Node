//go:build linux

package speedtest

import (
	"bufio"
	"errors"
	"os"
	"strconv"
	"strings"
)

const minAvailableMemoryKiB = 256 * 1024

func checkAvailableMemory() error {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "MemAvailable:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			kib, err := strconv.ParseInt(fields[1], 10, 64)
			if err == nil && kib < minAvailableMemoryKiB {
				return errors.New("insufficient available memory for speedtest (< 256 MiB)")
			}
		}
		break
	}
	return nil
}
