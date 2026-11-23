package mcp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xiachk083-hub/tether/internal/config"
	"github.com/xiachk083-hub/tether/internal/tools"
)

func newTestServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "workspace")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hello from tether\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "workspaces.json")
	configBody := `{"workspaces":{"test":{"root":` + quoteJSON(root) + `,"description":"test workspace"}}}`
	if err := os.WriteFile(configPath, []byte(configBody), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(configPath, filepath.Join(dir, "data"))
	if err != nil {
		t.Fatal(err)
	}
	reg := tools.New(cfg)
	srv := httptest.NewServer(New(reg))
	t.Cleanup(srv.Close)
	return srv, root
}

func TestMCPInitializeNotificationListAndCall(t *testing.T) {
	srv, _ := newTestServer(t)
	init := rpcCall(t, srv.URL, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","clientInfo":{"name":"test"}}}`)
	if init["error"] != nil {
		t.Fatalf("initialize error: %+v", init)
	}
	result := init["result"].(map[string]any)
	if result["protocolVersion"] != "2025-06-18" {
		t.Fatalf("protocolVersion = %v", result["protocolVersion"])
	}
	serverInfo := result["serverInfo"].(map[string]any)
	if serverInfo["name"] != "tether" || serverInfo["version"] != config.Version {
		t.Fatalf("serverInfo = %+v", serverInfo)
	}
	caps := result["capabilities"].(map[string]any)["tools"].(map[string]any)
	if caps["listChanged"] != false {
		t.Fatalf("capabilities = %+v", result["capabilities"])
	}

	// Notifications must return 202 and no JSON body.
	resp, err := http.Post(srv.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted || len(body) != 0 {
		t.Fatalf("notification => %d %q", resp.StatusCode, body)
	}

	list := rpcCall(t, srv.URL, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	toolsList := list["result"].(map[string]any)["tools"].([]any)
	if len(toolsList) != 7 {
		t.Fatalf("tools/list returned %d tools", len(toolsList))
	}
	names := map[string]bool{}
	for _, raw := range toolsList {
		tool := raw.(map[string]any)
		names[tool["name"].(string)] = true
		if tool["inputSchema"] == nil {
			t.Fatalf("tool %v has no inputSchema", tool["name"])
		}
	}
	for _, name := range []string{
		"tether_list_workspaces", "tether_read_file", "tether_write_file",
		"tether_edit_file", "tether_glob", "tether_grep", "tether_run_cmd",
	} {
		if !names[name] {
			t.Errorf("missing tool %s", name)
		}
	}

	call := rpcCall(t, srv.URL, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"tether_read_file","arguments":{"workspace":"test","rel_path":"hello.txt","max_chars":100}}}`)
	callResult := call["result"].(map[string]any)
	if callResult["isError"] != false {
		t.Fatalf("read_file isError = %v", callResult["isError"])
	}
	content := callResult["content"].([]any)
	text := content[0].(map[string]any)["text"].(string)
	var fileResult map[string]any
	if err := json.Unmarshal([]byte(text), &fileResult); err != nil {
		t.Fatal(err)
	}
	if fileResult["content"] != "hello from tether\n" || fileResult["ok"] != true {
		t.Fatalf("read_file result = %+v", fileResult)
	}

	errCall := rpcCall(t, srv.URL, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"does_not_exist","arguments":{}}}`)
	if errCall["error"] == nil {
		t.Fatal("unknown tool returned no JSON-RPC error")
	}
}

func TestMCPProtocolVersionFallbackAndDelete(t *testing.T) {
	srv, _ := newTestServer(t)
	init := rpcCall(t, srv.URL, `{"jsonrpc":"2.0","id":"a","method":"initialize","params":{}}`)
	result := init["result"].(map[string]any)
	if result["protocolVersion"] != "2025-03-26" {
		t.Fatalf("fallback protocolVersion = %v", result["protocolVersion"])
	}
	req, _ := http.NewRequest(http.MethodDelete, srv.URL, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE /mcp status = %d", resp.StatusCode)
	}
}

func TestMCPParseAndMethodErrors(t *testing.T) {
	srv, _ := newTestServer(t)
	parse := rpcCall(t, srv.URL, `{broken`)
	if code := int(parse["error"].(map[string]any)["code"].(float64)); code != -32700 {
		t.Fatalf("parse error code = %d", code)
	}
	missing := rpcCall(t, srv.URL, `{"jsonrpc":"2.0","id":1,"method":"nope"}`)
	if code := int(missing["error"].(map[string]any)["code"].(float64)); code != -32601 {
		t.Fatalf("method error code = %d", code)
	}
	toolErr := rpcCall(t, srv.URL, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tether_read_file","arguments":{"workspace":"test","rel_path":"../escape"}}}`)
	result := toolErr["result"].(map[string]any)
	if result["isError"] != true {
		t.Fatalf("path escape isError = %v", result["isError"])
	}
}

func rpcCall(t *testing.T, url, payload string) map[string]any {
	t.Helper()
	resp, err := http.Post(url, "application/json", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("RPC status = %d: %s", resp.StatusCode, body)
	}
	var decoded map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}

func quoteJSON(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}
