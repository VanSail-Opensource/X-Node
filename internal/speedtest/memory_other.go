//go:build !linux

package speedtest

func checkAvailableMemory() error { return nil }
