//go:build !linux

package state

import "os"

func preallocateSegment(f *os.File, size int64) error {
	return f.Truncate(size)
}

func syncFileData(f *os.File) error {
	return f.Sync()
}
