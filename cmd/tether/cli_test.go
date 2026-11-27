package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestExtractQuickTunnelURL(t *testing.T) {
	line := `2026-11-27T05:22:37Z INF |  https://stated-rewards-mesa-www.trycloudflare.com  |`
	got := extractQuickTunnelURL(line)
	want := "https://stated-rewards-mesa-www.trycloudflare.com"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if u := extractQuickTunnelURL("no url here"); u != "" {
		t.Fatalf("expected empty, got %q", u)
	}
}

func TestStateRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	in := runtimeState{
		Version:        "0.2.0",
		PID:            1234,
		CloudflaredPID: 5678,
		Addr:           "127.0.0.1:8795",
		PublicURL:      "https://example-test.trycloudflare.com",
		MCPEndpoint:    "https://example-test.trycloudflare.com/mcp",
		Protocol:       "http2",
		StartedAt:      time.Now().UTC().Truncate(time.Second),
	}
	if err := writeState(p, in); err != nil {
		t.Fatalf("writeState: %v", err)
	}
	out, err := readState(p)
	if err != nil {
		t.Fatalf("readState: %v", err)
	}
	if out.PID != in.PID || out.CloudflaredPID != in.CloudflaredPID || out.MCPEndpoint != in.MCPEndpoint {
		t.Fatalf("mismatch: got %+v, want %+v", out, in)
	}
}
