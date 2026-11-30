//go:build windows

package rpc_test

import (
	"time"

	"golang.org/x/sys/windows"
)

// procCPU returns the user plus kernel CPU time consumed by this process.
func procCPU() time.Duration {
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(windows.CurrentProcess(), &creation, &exit, &kernel, &user); err != nil {
		return 0
	}
	// FILETIME counts 100ns intervals.
	ticks := func(ft windows.Filetime) time.Duration {
		return time.Duration(uint64(ft.HighDateTime)<<32|uint64(ft.LowDateTime)) * 100
	}
	return ticks(kernel) + ticks(user)
}
