//go:build windows

package tools

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

func isShellShim(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".cmd", ".bat":
		return true
	default:
		return false
	}
}

func newPlatformCommand(executable string, args []string, viaCmd bool) (*exec.Cmd, error) {
	if !viaCmd {
		cmd := exec.Command(executable, args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
		return cmd, nil
	}
	comspec := strings.TrimSpace(os.Getenv("COMSPEC"))
	if comspec == "" {
		comspec = "cmd.exe"
	}
	cmdLine, err := buildShimCmdLine(executable, args)
	if err != nil {
		return nil, err
	}
	// SysProcAttr.CmdLine bypasses Go's default Windows argument escaping,
	// which otherwise corrupts `cmd.exe /c` quoting for paths with spaces.
	cmd := exec.Command(comspec)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:       cmdLine,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	return cmd, nil
}

func buildShimCmdLine(executable string, args []string) (string, error) {
	quotedExecutable, err := quoteForCmd(executable)
	if err != nil {
		return "", err
	}
	parts := []string{quotedExecutable}
	for _, arg := range args {
		quoted, quoteErr := quoteForCmd(arg)
		if quoteErr != nil {
			return "", quoteErr
		}
		parts = append(parts, quoted)
	}
	// cmd.exe /s /c strips the outer quote pair; the inner quoted executable
	// keeps paths such as "C:\Program Files\nodejs\npm.cmd" intact.
	return `/d /s /c "` + strings.Join(parts, " ") + `"`, nil
}

func quoteForCmd(value string) (string, error) {
	if strings.ContainsAny(value, "\"\r\n\x00%!") {
		return "", fmt.Errorf("argument %q contains a character that cannot be passed safely through cmd.exe", value)
	}
	return `"` + value + `"`, nil
}
