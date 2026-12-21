//go:build !linux

package netfp

func EnsureWindowScale() (bool, int, error) { return false, 0, nil }
