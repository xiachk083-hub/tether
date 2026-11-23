package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadAndNormalize(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "workspace")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "workspaces.json")
	writeJSONFile(t, configPath, `{
  "workspaces": {
    "beta": {"root": "`+escapeJSON(root)+`", "description": "b", "read_only": true, "extra_allowed_cmds": ["RustC.exe", "rustc"]},
    "alpha": {"root": "`+escapeJSON(root)+`", "description": "a"}
  }
}`)
	cfg, err := Load(configPath, filepath.Join(dir, "data"))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	names := cfg.Names()
	if strings.Join(names, ",") != "alpha,beta" {
		t.Fatalf("names = %v", names)
	}
	beta, ok := cfg.Workspace("beta")
	if !ok || !beta.ReadOnly || len(beta.ExtraAllowedCmds) != 1 || beta.ExtraAllowedCmds[0] != "rustc" {
		t.Fatalf("unexpected beta workspace: %+v", beta)
	}
	if cfg.OAuthPath() != filepath.Join(dir, "data", "oauth.json") {
		t.Fatalf("oauth path = %s", cfg.OAuthPath())
	}
}

func TestHotReloadByMtime(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "workspace")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "workspaces.json")
	writeConfig := func(body string) {
		t.Helper()
		writeJSONFile(t, configPath, body)
		// Force a distinct mtime even on filesystems with coarse timestamps.
		future := time.Now().Add(2 * time.Second)
		if err := os.Chtimes(configPath, future, future); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig(`{"workspaces": {"one": {"root": "` + escapeJSON(root) + `"}}}`)
	cfg, err := Load(configPath, filepath.Join(dir, "data"))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Names(); len(got) != 1 || got[0] != "one" {
		t.Fatalf("initial names = %v", got)
	}
	writeConfig(`{"workspaces": {"one": {"root": "` + escapeJSON(root) + `"}, "two": {"root": "` + escapeJSON(root) + `"}}}`)
	if got := cfg.Names(); len(got) != 2 {
		t.Fatalf("hot-reloaded names = %v", got)
	}
	if _, ok := cfg.Workspace("two"); !ok {
		t.Fatal("workspace two was not hot-loaded")
	}
}

func TestMissingConfigIsEmpty(t *testing.T) {
	dir := t.TempDir()
	cfg, err := Load(filepath.Join(dir, "absent.json"), filepath.Join(dir, "data"))
	if err != nil {
		t.Fatalf("Load missing: %v", err)
	}
	if len(cfg.Workspaces()) != 0 {
		t.Fatalf("expected no workspaces, got %v", cfg.Workspaces())
	}
}

func TestInvalidConfigFails(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "workspaces.json")
	writeJSONFile(t, configPath, `{"workspaces": {"bad": {"root": ""}}}`)
	if _, err := Load(configPath, filepath.Join(dir, "data")); err == nil {
		t.Fatal("expected empty root to fail")
	}
	writeJSONFile(t, configPath, `{not json}`)
	if _, err := Load(configPath, filepath.Join(dir, "data")); err == nil {
		t.Fatal("expected malformed JSON to fail")
	}
}

func TestEnvironmentPathDiscovery(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "custom.json")
	writeJSONFile(t, configPath, `{"workspaces": {}}`)
	t.Setenv("TETHER_WORKSPACES_FILE", configPath)
	t.Setenv("TETHER_DATA_DIR", filepath.Join(dir, "state"))
	got, err := WorkspacesPath()
	if err != nil || got != configPath {
		t.Fatalf("WorkspacesPath = %q, %v", got, err)
	}
	data, err := DataDir()
	if err != nil || data != filepath.Join(dir, "state") {
		t.Fatalf("DataDir = %q, %v", data, err)
	}
}

func TestEnvSeconds(t *testing.T) {
	t.Setenv("TETHER_TEST_TTL", "123")
	if got := EnvSeconds("TETHER_TEST_TTL", 999); got != 123 {
		t.Fatalf("EnvSeconds = %d", got)
	}
	t.Setenv("TETHER_TEST_TTL", "bogus")
	if got := EnvSeconds("TETHER_TEST_TTL", 999); got != 999 {
		t.Fatalf("EnvSeconds fallback = %d", got)
	}
}

func writeJSONFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func escapeJSON(value string) string {
	return strings.ReplaceAll(value, `\`, `\\`)
}
