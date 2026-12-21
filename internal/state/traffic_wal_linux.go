//go:build linux

package state

import (
	"os"
	"syscall"
)

func preallocateSegment(f *os.File, size int64) error {
	if err := syscall.Fallocate(int(f.Fd()), 0, 0, size); err == nil {
		return nil
	}
	return f.Truncate(size)
}

func syncFileData(f *os.File) error {
	if err := syscall.Fdatasync(int(f.Fd())); err == nil {
		return nil
	}
	return f.Sync()
}
