//go:build !windows

package tools

import "syscall"

func newKillJob() (killJob, error) { return nil, nil }

func killProcessTree(pid int) bool {
	if pid <= 0 {
		return false
	}
	return syscall.Kill(-pid, syscall.SIGKILL) == nil
}
