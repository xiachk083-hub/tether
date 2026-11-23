package tools

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xiachk083-hub/tether/internal/config"
)

type testRegistry struct {
	reg  *Registry
	cfg  *config.Config
	root string
}

func newTestRegistry(t *testing.T, readOnly bool) *testRegistry {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "workspace")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "workspaces.json")
	rootJSON, _ := json.Marshal(root)
	body := `{"workspaces":{"test":{"root":` + string(rootJSON) + `,"description":"test","read_only":` + boolJSON(readOnly) + `}}}`
	if err := os.WriteFile(configPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(configPath, filepath.Join(dir, "data"))
	if err != nil {
		t.Fatal(err)
	}
	return &testRegistry{reg: New(cfg), cfg: cfg, root: root}
}

func boolJSON(value bool) string {
	if value {
		return "true"
	}
	return "false"
}

func callMap(t *testing.T, reg *Registry, name string, args map[string]any) map[string]any {
	t.Helper()
	result, err := reg.Call(name, args)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return result
}

func TestReadWriteFileAtomicAndTruncation(t *testing.T) {
	env := newTestRegistry(t, false)
	missing := callMap(t, env.reg, "tether_read_file", map[string]any{"workspace": "test", "rel_path": "missing.txt"})
	if missing["ok"] != false {
		t.Fatalf("missing read = %+v", missing)
	}
	write := callMap(t, env.reg, "tether_write_file", map[string]any{
		"workspace": "test", "rel_path": "sub/new.txt", "content": "hello world",
	})
	if write["ok"] != true || write["created"] != true {
		t.Fatalf("write = %+v", write)
	}
	read := callMap(t, env.reg, "tether_read_file", map[string]any{
		"workspace": "test", "rel_path": "sub/new.txt", "max_chars": 5,
	})
	if read["content"] != "hello" || read["truncated"] != true || read["chars"] != 5 {
		t.Fatalf("truncated read = %+v", read)
	}
	noOverwrite := callMap(t, env.reg, "tether_write_file", map[string]any{
		"workspace": "test", "rel_path": "sub/new.txt", "content": "replacement",
	})
	if noOverwrite["ok"] != false {
		t.Fatalf("overwrite without flag = %+v", noOverwrite)
	}
	overwrite := callMap(t, env.reg, "tether_write_file", map[string]any{
		"workspace": "test", "rel_path": "sub/new.txt", "content": "replacement", "overwrite": true,
	})
	if overwrite["ok"] != true || overwrite["overwritten"] != true {
		t.Fatalf("overwrite = %+v", overwrite)
	}
	disk, err := os.ReadFile(filepath.Join(env.root, "sub", "new.txt"))
	if err != nil || string(disk) != "replacement" {
		t.Fatalf("disk content = %q, %v", disk, err)
	}
	files, _ := filepath.Glob(filepath.Join(env.root, "sub", ".tether-*.tmp"))
	if len(files) != 0 {
		t.Fatalf("temporary files were left behind: %v", files)
	}
}

func TestEditFileCRLFCompatibility(t *testing.T) {
	env := newTestRegistry(t, false)
	path := filepath.Join(env.root, "crlf.txt")
	if err := os.WriteFile(path, []byte("alpha\r\nbeta\r\ngamma\r\ndelta\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	result := callMap(t, env.reg, "tether_edit_file", map[string]any{
		"workspace": "test", "rel_path": "crlf.txt",
		"old_string": "beta\ngamma", "new_string": "BETA\nGAMMA",
	})
	if result["ok"] != true {
		t.Fatalf("edit = %+v", result)
	}
	if result["line_ending"] != "CRLF" || result["normalized"] != true {
		t.Fatalf("line ending metadata = %+v", result)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "alpha\r\nBETA\r\nGAMMA\r\ndelta\r\n" {
		t.Fatalf("CRLF was not preserved: %q", raw)
	}
	// Exact-match path still works and occurrences are counted.
	exact := callMap(t, env.reg, "tether_edit_file", map[string]any{
		"workspace": "test", "rel_path": "crlf.txt",
		"old_string": "BETA", "new_string": "beta",
	})
	if exact["ok"] != true || exact["occurrences"] != 1 {
		t.Fatalf("exact edit = %+v", exact)
	}
	// Ambiguous replacement is refused.
	ambiguous := callMap(t, env.reg, "tether_edit_file", map[string]any{
		"workspace": "test", "rel_path": "crlf.txt",
		"old_string": "a", "new_string": "A",
	})
	if ambiguous["ok"] != false {
		t.Fatalf("ambiguous edit = %+v", ambiguous)
	}
	// Empty old_string is rejected.
	empty := callMap(t, env.reg, "tether_edit_file", map[string]any{
		"workspace": "test", "rel_path": "crlf.txt", "old_string": "", "new_string": "x",
	})
	if empty["ok"] != false {
		t.Fatalf("empty old_string = %+v", empty)
	}
}

func TestGlobAndGrep(t *testing.T) {
	env := newTestRegistry(t, false)
	write := func(rel, content string) {
		t.Helper()
		target := filepath.Join(env.root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.txt", "needle one\n")
	write("sub/b.go", "package sub\n// needle two\n")
	write("sub/c.txt", "other\n")
	write(".env", "TOKEN=needle\n")
	write(".git/config", "[core]\n")
	write("node_modules/x.go", "needle dependency\n")
	write("binary.dat", "needle\x00binary\n")

	glob := callMap(t, env.reg, "tether_glob", map[string]any{"workspace": "test", "pattern": "*.txt"})
	files := glob["files"].([]string)
	if !contains(files, "a.txt") || !contains(files, "sub/c.txt") || contains(files, ".env") {
		t.Fatalf("glob *.txt = %v", files)
	}
	globGo := callMap(t, env.reg, "tether_glob", map[string]any{"workspace": "test", "pattern": "**/*.go"})
	if !contains(globGo["files"].([]string), "sub/b.go") {
		t.Fatalf("glob **/*.go = %v", globGo["files"])
	}
	if contains(globGo["files"].([]string), "node_modules/x.go") {
		t.Fatal("glob descended into node_modules")
	}

	grep := callMap(t, env.reg, "tether_grep", map[string]any{"workspace": "test", "pattern": "needle"})
	matches := grep["matches"].([]map[string]any)
	paths := map[string]bool{}
	for _, match := range matches {
		paths[match["path"].(string)] = true
	}
	if !paths["a.txt"] || !paths["sub/b.go"] {
		t.Fatalf("grep matches = %+v", matches)
	}
	if paths[".env"] || paths[".git/config"] || paths["node_modules/x.go"] || paths["binary.dat"] {
		t.Fatalf("grep included sensitive/ignored/binary files: %+v", paths)
	}
	grepFiltered := callMap(t, env.reg, "tether_grep", map[string]any{
		"workspace": "test", "pattern": "needle", "glob_filter": "**/*.go",
	})
	if grepFiltered["count"] != 1 {
		t.Fatalf("grep filter count = %v", grepFiltered["count"])
	}
	grepScope := callMap(t, env.reg, "tether_grep", map[string]any{
		"workspace": "test", "pattern": "needle", "rel_path": "sub",
	})
	if grepScope["count"] != 1 {
		t.Fatalf("grep scope count = %v", grepScope["count"])
	}
}

func TestSensitiveAndTraversalRejected(t *testing.T) {
	env := newTestRegistry(t, false)
	write := func(rel, content string) {
		target := filepath.Join(env.root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(".env", "TOKEN=x")
	write("secret.txt", "x")
	readEnv := callMap(t, env.reg, "tether_read_file", map[string]any{"workspace": "test", "rel_path": ".env"})
	if readEnv["ok"] != false {
		t.Fatalf("read .env = %+v", readEnv)
	}
	readSecret := callMap(t, env.reg, "tether_read_file", map[string]any{"workspace": "test", "rel_path": "secret.txt"})
	if readSecret["ok"] != false {
		t.Fatalf("read secret.txt = %+v", readSecret)
	}
	traversal := callMap(t, env.reg, "tether_read_file", map[string]any{"workspace": "test", "rel_path": "../outside.txt"})
	if traversal["ok"] != false {
		t.Fatalf("traversal = %+v", traversal)
	}
	absolute := callMap(t, env.reg, "tether_read_file", map[string]any{"workspace": "test", "rel_path": `C:\Windows\win.ini`})
	if absolute["ok"] != false {
		t.Fatalf("absolute path = %+v", absolute)
	}
}

func TestReadOnlyWorkspace(t *testing.T) {
	env := newTestRegistry(t, true)
	if err := os.WriteFile(filepath.Join(env.root, "existing.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	write := callMap(t, env.reg, "tether_write_file", map[string]any{"workspace": "test", "rel_path": "new.txt", "content": "x"})
	if write["ok"] != false {
		t.Fatalf("read-only write = %+v", write)
	}
	edit := callMap(t, env.reg, "tether_edit_file", map[string]any{
		"workspace": "test", "rel_path": "existing.txt", "old_string": "x", "new_string": "y",
	})
	if edit["ok"] != false {
		t.Fatalf("read-only edit = %+v", edit)
	}
	run := callMap(t, env.reg, "tether_run_cmd", map[string]any{
		"workspace": "test", "argv": []any{"npm", "install"}, "timeout_sec": 5,
	})
	if run["ok"] != false {
		t.Fatalf("read-only npm install = %+v", run)
	}
	read := callMap(t, env.reg, "tether_read_file", map[string]any{"workspace": "test", "rel_path": "existing.txt"})
	if read["ok"] != true {
		t.Fatalf("read-only read = %+v", read)
	}
}

func TestRunCmdNpmVersion(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows .cmd shim test")
	}
	if _, err := exec.LookPath("npm"); err != nil {
		t.Skip("npm is not installed")
	}
	env := newTestRegistry(t, false)
	result := callMap(t, env.reg, "tether_run_cmd", map[string]any{
		"workspace": "test", "argv": []any{"npm", "--version"}, "timeout_sec": 30,
	})
	if result["ok"] != true {
		t.Fatalf("npm --version = %+v", result)
	}
	if result["via_cmd"] != true {
		t.Fatalf("npm should run through cmd.exe on Windows: %+v", result)
	}
	if strings.TrimSpace(result["stdout"].(string)) == "" {
		t.Fatalf("npm produced no version output: %+v", result)
	}
}

func TestRunCmdGitGuardsAndStatus(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	env := newTestRegistry(t, false)
	initCmd := exec.Command("git", "init", "-q")
	initCmd.Dir = env.root
	if err := initCmd.Run(); err != nil {
		t.Fatalf("git init: %v", err)
	}
	status := callMap(t, env.reg, "tether_run_cmd", map[string]any{
		"workspace": "test", "argv": []any{"git", "status", "--short"}, "timeout_sec": 20,
	})
	if status["ok"] != true {
		t.Fatalf("git status = %+v", status)
	}
	blocked := [][]any{
		{"git", "push", "--force"},
		{"git", "branch", "-D", "main"},
		{"git", "reset", "--hard"},
		{"git", "clean", "-fd"},
	}
	for _, argv := range blocked {
		result := callMap(t, env.reg, "tether_run_cmd", map[string]any{
			"workspace": "test", "argv": argv, "timeout_sec": 10,
		})
		if result["ok"] != false {
			t.Errorf("run_cmd %v was not blocked: %+v", argv, result)
		}
	}
}

func TestRunCmdTimeoutKillsProcessTree(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows Job Object test")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node is not installed")
	}
	env := newTestRegistry(t, false)
	script := `
const {spawn} = require('child_process');
const fs = require('fs');
const child = spawn(process.execPath, ['-e', 'setTimeout(()=>{}, 30000)'], {stdio: 'ignore'});
fs.writeFileSync('child.pid', String(child.pid));
setTimeout(()=>{}, 30000);
`
	started := time.Now()
	result := callMap(t, env.reg, "tether_run_cmd", map[string]any{
		"workspace": "test", "argv": []any{"node", "-e", script}, "timeout_sec": 1,
	})
	if result["timed_out"] != true || result["ok"] != false {
		t.Fatalf("timeout result = %+v", result)
	}
	if time.Since(started) > 15*time.Second {
		t.Fatalf("timeout cleanup took too long: %s", time.Since(started))
	}
	pidBytes, err := os.ReadFile(filepath.Join(env.root, "child.pid"))
	if err != nil {
		t.Skipf("child did not write pid (node may have been killed too early): %v", err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
	if pid > 0 && processAlive(pid) {
		t.Fatalf("child process %d survived timeout cleanup", pid)
	}
}

func contains(haystack []string, needle string) bool {
	for _, item := range haystack {
		if item == needle {
			return true
		}
	}
	return false
}
