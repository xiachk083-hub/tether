package tools

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/xiachk083-hub/tether/internal/security"
)

const (
	commandCapBytes = 64 * 1024
	maxArgvItems    = 128
	maxArgvChars    = 16384
	maxArgChars     = 8192
)

// killJob is implemented by the Windows Job Object wrapper. On other
// platforms newKillJob returns nil and process-group termination is used.
type killJob interface {
	Assign(pid int) error
	Terminate() error
	Close() error
}

// runCmd executes one whitelisted program in a workspace with a hard timeout.
func (r *Registry) runCmd(args map[string]any) (map[string]any, error) {
	workspace, err := stringArg(args, "workspace", true)
	if err != nil {
		return nil, err
	}
	argv, err := stringSliceArg(args, "argv")
	if err != nil {
		return nil, err
	}
	timeoutSec, err := intArg(args, "timeout_sec", 30, 1, 60)
	if err != nil {
		return nil, err
	}
	ws, realRoot, err := r.requireWorkspace(workspace)
	if err != nil {
		return nil, err
	}
	program, err := security.CheckCommand(argv, ws.ExtraAllowedCmds)
	if err != nil {
		return nil, err
	}
	if ws.ReadOnly && !security.IsReadOnlyCommand(program, argv[1:]) {
		return nil, fmt.Errorf("workspace %q is read-only; refusing to run a mutating command", workspace)
	}
	resolved, err := exec.LookPath(argv[0])
	if err != nil {
		if alt, altErr := exec.LookPath(program); altErr == nil {
			resolved = alt
		} else {
			return nil, fmt.Errorf("program %q was not found on PATH", argv[0])
		}
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return nil, fmt.Errorf("resolve executable: %w", err)
	}
	viaCmd := isShellShim(resolved)
	cmd, err := newPlatformCommand(resolved, argv[1:], viaCmd)
	if err != nil {
		return nil, err
	}
	cmd.Dir = realRoot
	cmd.Env = childEnv()

	stdout := &cappedBuffer{limit: commandCapBytes}
	stderr := &cappedBuffer{limit: commandCapBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	startedAt := time.Now()
	if err := cmd.Start(); err != nil {
		return map[string]any{
			"ok":               false,
			"workspace":        workspace,
			"program":          program,
			"argv":             argv,
			"cwd":              realRoot,
			"rc":               -1,
			"elapsed_ms":       elapsedMillis(startedAt),
			"timed_out":        false,
			"killed":           false,
			"stdout":           "",
			"stderr":           err.Error(),
			"stdout_bytes":     0,
			"stderr_bytes":     0,
			"stdout_truncated": false,
			"stderr_truncated": false,
			"via_cmd":          viaCmd,
			"timeout_sec":      timeoutSec,
			"error":            "failed to start command: " + err.Error(),
		}, nil
	}

	job, jobErr := newKillJob()
	if jobErr == nil && job != nil {
		if assignErr := job.Assign(cmd.Process.Pid); assignErr != nil {
			_ = job.Close()
			job = nil
		}
	}
	defer func() {
		if job != nil {
			_ = job.Close()
		}
	}()

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	timedOut := false
	killed := false
	var waitErr error
	select {
	case waitErr = <-waitCh:
	case <-time.After(time.Duration(timeoutSec) * time.Second):
		timedOut = true
		if job != nil {
			_ = job.Terminate()
			killed = true
		} else {
			killed = killProcessTree(cmd.Process.Pid)
			if !killed {
				_ = cmd.Process.Kill()
			}
		}
		select {
		case waitErr = <-waitCh:
		case <-time.After(8 * time.Second):
			waitErr = errors.New("process did not exit after termination")
		}
	}
	_ = waitErr
	elapsed := elapsedMillis(startedAt)
	rc := -1
	if cmd.ProcessState != nil {
		rc = cmd.ProcessState.ExitCode()
	}
	outText := stdout.String()
	errText := stderr.String()
	ok := !timedOut && rc == 0
	result := map[string]any{
		"ok":               ok,
		"workspace":        workspace,
		"program":          program,
		"argv":             argv,
		"cwd":              realRoot,
		"rc":               rc,
		"elapsed_ms":       elapsed,
		"timed_out":        timedOut,
		"killed":           killed,
		"stdout":           outText,
		"stderr":           errText,
		"stdout_bytes":     stdout.Total(),
		"stderr_bytes":     stderr.Total(),
		"stdout_chars":     len([]rune(outText)),
		"stderr_chars":     len([]rune(errText)),
		"stdout_truncated": stdout.Truncated(),
		"stderr_truncated": stderr.Truncated(),
		"via_cmd":          viaCmd,
		"timeout_sec":      timeoutSec,
		"success":          ok,
	}
	if timedOut {
		result["error"] = fmt.Sprintf("command timed out after %d seconds; the process tree was terminated", timeoutSec)
	}
	return result, nil
}

func stringSliceArg(args map[string]any, key string) ([]string, error) {
	value, present := args[key]
	if !present || value == nil {
		return nil, fmt.Errorf("%s is required", key)
	}
	var raw []any
	switch typed := value.(type) {
	case []any:
		raw = typed
	case []string:
		raw = make([]any, len(typed))
		for i, item := range typed {
			raw[i] = item
		}
	default:
		return nil, fmt.Errorf("%s must be an array of strings", key)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%s must not be empty", key)
	}
	if len(raw) > maxArgvItems {
		return nil, fmt.Errorf("%s has too many items (maximum %d)", key, maxArgvItems)
	}
	out := make([]string, 0, len(raw))
	total := 0
	for index, item := range raw {
		text, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("%s[%d] must be a string", key, index)
		}
		if index == 0 {
			text = strings.TrimSpace(text)
			if text == "" {
				return nil, fmt.Errorf("%s[0] must not be empty", key)
			}
		}
		if strings.ContainsRune(text, 0) {
			return nil, fmt.Errorf("%s must not contain NUL", key)
		}
		if len(text) > maxArgChars {
			return nil, fmt.Errorf("%s[%d] is too long", key, index)
		}
		total += len(text)
		out = append(out, text)
	}
	if total > maxArgvChars {
		return nil, fmt.Errorf("%s is too long in total", key)
	}
	return out, nil
}

type cappedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	total int
	limit int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total += len(p)
	if remaining := b.limit - b.buf.Len(); remaining > 0 {
		if len(p) > remaining {
			_, _ = b.buf.Write(p[:remaining])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *cappedBuffer) Total() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total
}

func (b *cappedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total > b.buf.Len()
}

func childEnv() []string {
	env := make([]string, 0, len(os.Environ())+2)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(strings.ToUpper(key), "TETHER_") {
			continue
		}
		env = append(env, entry)
	}
	env = append(env, "GIT_TERMINAL_PROMPT=0", "PYTHONUTF8=1")
	return env
}

func elapsedMillis(start time.Time) int64 {
	return time.Since(start).Milliseconds()
}
