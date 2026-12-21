//go:build !linux

package netfp

import "syscall"

func ApplySocketOptions(string, syscall.RawConn, string, bool, int) error {
	return nil
}
