//go:build !linux

package host

func ApplyDynamicMemoryLimit() int64 { return 0 }
