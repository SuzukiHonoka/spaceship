//go:build !windows

package testutil

import (
	"errors"
	"syscall"
)

// IsConnReset reports whether err represents a TCP connection reset (RST).
func IsConnReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET)
}
