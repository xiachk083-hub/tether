//go:build !windows

package tools

import (
	"os/exec"
	"syscall"
)

func isShellShim(string) bool { return false }

func newPlatformCommand(executable string, args []string, _ bool) (*exec.Cmd, error) {
	cmd := exec.Command(executable, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return cmd, nil
}
