// Package config resolves tether's local paths and loads workspace definitions.
//
// The workspace file is intentionally hot-reloaded: every read checks the
// file's modification time and size, so adding or removing a workspace does
// not require restarting tether.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Version is the tether release version exposed by CLI, /health and MCP.
const Version = "0.1.0"

// Workspace describes one local development directory reachable through tether.
type Workspace struct {
	Name             string   `json:"name,omitempty"`
	Root             string   `json:"root"`
	Description      string   `json:"description,omitempty"`
	ReadOnly         bool     `json:"read_only,omitempty"`
	ExtraAllowedCmds []string `json:"extra_allowed_cmds,omitempty"`
}

// fileShape is the on-disk schema of config/workspaces.json.
type fileShape struct {
	Workspaces map[string]Workspace `json:"workspaces"`
}

// Config is a hot-reloadable workspace configuration rooted at a known file.
type Config struct {
	mu sync.RWMutex

	path     string
	dataDir  string
	oauth    string
	loadedAt time.Time
	modTime  time.Time
	size     int64
	missing  bool

	workspaces map[string]Workspace
	lastErr    error
}

// ExecutableDir returns the absolute directory containing the running binary.
func ExecutableDir() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve executable path: %w", err)
	}
	abs, err := filepath.Abs(exe)
	if err != nil {
		return "", fmt.Errorf("absolute executable path: %w", err)
	}
	return filepath.Dir(abs), nil
}

// WorkspacesPath discovers the workspace configuration file.
//
// Priority: TETHER_WORKSPACES_FILE, then <exe-dir>/config/workspaces.json when
// it exists, then <cwd>/config/workspaces.json.
func WorkspacesPath() (string, error) {
	if raw := strings.TrimSpace(os.Getenv("TETHER_WORKSPACES_FILE")); raw != "" {
		abs, err := filepath.Abs(raw)
		if err != nil {
			return "", fmt.Errorf("resolve TETHER_WORKSPACES_FILE: %w", err)
		}
		return abs, nil
	}
	exeDir, err := ExecutableDir()
	if err == nil {
		candidate := filepath.Join(exeDir, "config", "workspaces.json")
		if st, statErr := os.Stat(candidate); statErr == nil && !st.IsDir() {
			return candidate, nil
		}
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("resolve working directory: %w", err)
	}
	return filepath.Join(cwd, "config", "workspaces.json"), nil
}

// DataDir discovers the directory that stores oauth.json.
//
// Priority: TETHER_DATA_DIR, then <exe-dir>/data. It deliberately never falls
// back to the process working directory, so launching tether from a random
// shell cannot split OAuth state.
func DataDir() (string, error) {
	if raw := strings.TrimSpace(os.Getenv("TETHER_DATA_DIR")); raw != "" {
		abs, err := filepath.Abs(raw)
		if err != nil {
			return "", fmt.Errorf("resolve TETHER_DATA_DIR: %w", err)
		}
		return abs, nil
	}
	exeDir, err := ExecutableDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(exeDir, "data"), nil
}

// Load reads the workspace file (which may not exist yet) and prepares a
// hot-reloading Config. A malformed or invalid file fails startup.
func Load(path, dataDir string) (*Config, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("absolute workspace path: %w", err)
	}
	dataAbs, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, fmt.Errorf("absolute data directory: %w", err)
	}
	c := &Config{
		path:       abs,
		dataDir:    dataAbs,
		oauth:      filepath.Join(dataAbs, "oauth.json"),
		workspaces: map[string]Workspace{},
	}
	if err := c.reloadLocked(); err != nil {
		return nil, err
	}
	return c, nil
}

// LoadFromEnv discovers and loads paths from the environment.
func LoadFromEnv() (*Config, error) {
	wp, err := WorkspacesPath()
	if err != nil {
		return nil, err
	}
	dd, err := DataDir()
	if err != nil {
		return nil, err
	}
	return Load(wp, dd)
}

// Path returns the absolute workspace configuration path.
func (c *Config) Path() string { return c.path }

// DataDir returns the absolute state directory.
func (c *Config) DataDir() string { return c.dataDir }

// OAuthPath returns the absolute oauth.json path used by this process.
func (c *Config) OAuthPath() string { return c.oauth }

// LoadedAt returns when the current configuration snapshot was read.
func (c *Config) LoadedAt() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.loadedAt
}

// LastError reports the most recent background reload error, if any. Reads
// continue to use the last known-good snapshot.
func (c *Config) LastError() error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastErr
}

// Workspaces returns a defensive copy of all workspaces keyed by name.
func (c *Config) Workspaces() map[string]Workspace {
	c.reloadIfChanged()
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]Workspace, len(c.workspaces))
	for name, ws := range c.workspaces {
		ws.Name = name
		ws.ExtraAllowedCmds = append([]string(nil), ws.ExtraAllowedCmds...)
		out[name] = ws
	}
	return out
}

// Workspace looks up one workspace.
func (c *Config) Workspace(name string) (Workspace, bool) {
	c.reloadIfChanged()
	c.mu.RLock()
	defer c.mu.RUnlock()
	ws, ok := c.workspaces[name]
	if !ok {
		return Workspace{}, false
	}
	ws.Name = name
	ws.ExtraAllowedCmds = append([]string(nil), ws.ExtraAllowedCmds...)
	return ws, true
}

// Names returns sorted workspace names.
func (c *Config) Names() []string {
	ws := c.Workspaces()
	names := make([]string, 0, len(ws))
	for name := range ws {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Reload forces an immediate reload. It is mainly useful for diagnostics.
func (c *Config) Reload() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reloadLocked()
}

func (c *Config) reloadIfChanged() {
	c.mu.Lock()
	defer c.mu.Unlock()

	st, err := os.Stat(c.path)
	if err != nil {
		if os.IsNotExist(err) {
			// Missing file means an empty workspace set. Only replace the
			// snapshot once when the transition is observed.
			if !c.missing {
				c.missing = true
				c.modTime = time.Time{}
				c.size = -1
				c.workspaces = map[string]Workspace{}
				c.loadedAt = time.Now()
				c.lastErr = nil
			}
			return
		}
		c.lastErr = fmt.Errorf("stat workspace config: %w", err)
		return
	}
	if !c.missing && st.ModTime().Equal(c.modTime) && st.Size() == c.size {
		return
	}
	if err := c.reloadLocked(); err != nil {
		c.lastErr = err
		return
	}
	c.lastErr = nil
}

// reloadLocked assumes c.mu is exclusively held (or the Config is not shared).
func (c *Config) reloadLocked() error {
	st, statErr := os.Stat(c.path)
	if statErr != nil && !os.IsNotExist(statErr) {
		return fmt.Errorf("stat workspace config %s: %w", c.path, statErr)
	}
	if os.IsNotExist(statErr) {
		c.workspaces = map[string]Workspace{}
		c.modTime = time.Time{}
		c.size = -1
		c.missing = true
		c.loadedAt = time.Now()
		return nil
	}
	raw, err := os.ReadFile(c.path)
	if err != nil {
		return fmt.Errorf("read workspace config %s: %w", c.path, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return fmt.Errorf("workspace config %s is empty", c.path)
	}
	var fs fileShape
	if err := json.Unmarshal(raw, &fs); err != nil {
		return fmt.Errorf("parse workspace config %s: %w", c.path, err)
	}
	normalized, err := normalizeWorkspaces(fs.Workspaces, filepath.Dir(c.path))
	if err != nil {
		return fmt.Errorf("invalid workspace config %s: %w", c.path, err)
	}
	c.workspaces = normalized
	c.modTime = st.ModTime()
	c.size = st.Size()
	c.missing = false
	c.loadedAt = time.Now()
	c.lastErr = nil
	return nil
}

func normalizeWorkspaces(in map[string]Workspace, baseDir string) (map[string]Workspace, error) {
	out := make(map[string]Workspace, len(in))
	for rawName, ws := range in {
		name := strings.TrimSpace(rawName)
		if name == "" {
			return nil, fmt.Errorf("workspace name is empty")
		}
		if strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, 0) {
			return nil, fmt.Errorf("workspace %q has an invalid name", rawName)
		}
		root := strings.TrimSpace(ws.Root)
		if root == "" {
			return nil, fmt.Errorf("workspace %q has an empty root", name)
		}
		if !filepath.IsAbs(root) {
			root = filepath.Join(baseDir, root)
		}
		abs, err := filepath.Abs(root)
		if err != nil {
			return nil, fmt.Errorf("workspace %q root: %w", name, err)
		}
		ws.Name = name
		ws.Root = filepath.Clean(abs)
		ws.Description = strings.TrimSpace(ws.Description)
		ws.ExtraAllowedCmds, err = normalizeCommandNames(ws.ExtraAllowedCmds)
		if err != nil {
			return nil, fmt.Errorf("workspace %q extra_allowed_cmds: %w", name, err)
		}
		if _, exists := out[name]; exists {
			return nil, fmt.Errorf("duplicate workspace name %q", name)
		}
		out[name] = ws
	}
	return out, nil
}

func normalizeCommandNames(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, item := range in {
		cmd := strings.ToLower(strings.TrimSpace(item))
		if cmd == "" {
			continue
		}
		if strings.ContainsAny(cmd, `/\:`) || strings.ContainsRune(cmd, 0) {
			return nil, fmt.Errorf("command %q must be a bare program name", item)
		}
		for _, suffix := range []string{".exe", ".cmd", ".bat"} {
			cmd = strings.TrimSuffix(cmd, suffix)
		}
		if cmd == "" || seen[cmd] {
			continue
		}
		seen[cmd] = true
		out = append(out, cmd)
	}
	sort.Strings(out)
	return out, nil
}

// EnvSeconds reads a positive integer number of seconds from the environment.
func EnvSeconds(name string, fallback int64) int64 {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}
