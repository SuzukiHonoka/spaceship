//go:build !windows

package rpc_test

import (
	"syscall"
	"time"
)

// procCPU returns the user plus system CPU time consumed by this process.
func procCPU() time.Duration {
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		return 0
	}
	return time.Duration(usage.Utime.Nano()) + time.Duration(usage.Stime.Nano())
}
