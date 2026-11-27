// Command tether is a single-binary local Agent Harness exposed through MCP
// Streamable HTTP, OAuth 2.1, and (optionally) a Cloudflare Tunnel.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/xiachk083-hub/tether/internal/config"
	"github.com/xiachk083-hub/tether/internal/mcp"
	"github.com/xiachk083-hub/tether/internal/oauth"
	"github.com/xiachk083-hub/tether/internal/tools"
)

const defaultAddr = "127.0.0.1:8795"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "tether: "+err.Error())
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		printUsage(os.Stderr)
		return errors.New("a subcommand is required (up, down, status, serve, health, workspaces, install-path, version)")
	}
	switch args[0] {
	case "up":
		return runUp(args[1:])
	case "down":
		return runDown(args[1:])
	case "status":
		return runStatus(args[1:])
	case "install-path":
		return runInstallPath(args[1:])
	case "serve":
		return runServe(args[1:])
	case "health":
		return runHealth(args[1:])
	case "workspaces":
		return runWorkspaces(args[1:])
	case "version":
		fmt.Printf("tether %s\n", config.Version)
		return nil
	case "help", "--help", "-h":
		printUsage(os.Stdout)
		return nil
	default:
		printUsage(os.Stderr)
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `tether - local Agent Harness over MCP Streamable HTTP

Usage:
  tether up           [--addr 127.0.0.1:8795] [--tunnel=true] [--protocol http2] [--token ...]
  tether status       [--addr 127.0.0.1:8795]
  tether down
  tether install-path Add tether directory to User PATH (Windows)
  tether serve        [--addr 127.0.0.1:8795]
  tether health       [--addr 127.0.0.1:8795]
  tether workspaces
  tether version

Environment:
  TETHER_ADDR                  listen address for serve/up (default 127.0.0.1:8795)
  TETHER_WORKSPACES_FILE       workspace JSON path
  TETHER_DATA_DIR              directory holding oauth.json and state.json
  TETHER_PUBLIC_URL            external base URL for OAuth metadata
  TETHER_TUNNEL_TOKEN          optional Cloudflare Named Tunnel token for tether up
  TETHER_ACCESS_TOKEN_TTL      access-token lifetime in seconds (default 604800)
  TETHER_REFRESH_TOKEN_TTL     refresh-token lifetime in seconds (default 2592000)`)
}

type runningServer struct {
	server   *http.Server
	listener net.Listener
}

func (rs *runningServer) serve() error {
	return rs.server.Serve(rs.listener)
}

func (rs *runningServer) shutdown(ctx context.Context) error {
	if err := rs.server.Shutdown(ctx); err != nil {
		_ = rs.server.Close()
		return err
	}
	return nil
}

func startHTTPServer(addr string) (*runningServer, string, error) {
	cfg, err := config.LoadFromEnv()
	if err != nil {
		return nil, "", err
	}
	accessTTL := time.Duration(config.EnvSeconds("TETHER_ACCESS_TOKEN_TTL", 604800)) * time.Second
	refreshTTL := time.Duration(config.EnvSeconds("TETHER_REFRESH_TOKEN_TTL", 2592000)) * time.Second
	store, err := oauth.OpenStore(cfg.OAuthPath(), accessTTL, refreshTTL)
	if err != nil {
		return nil, "", err
	}
	oauthHandler := oauth.NewHandler(store, os.Getenv("TETHER_PUBLIC_URL"), func() []oauth.WorkspaceInfo {
		workspaces := cfg.Workspaces()
		names := make([]string, 0, len(workspaces))
		for name := range workspaces {
			names = append(names, name)
		}
		sort.Strings(names)
		items := make([]oauth.WorkspaceInfo, 0, len(names))
		for _, name := range names {
			ws := workspaces[name]
			items = append(items, oauth.WorkspaceInfo{
				Name:        name,
				Description: ws.Description,
				ReadOnly:    ws.ReadOnly,
			})
		}
		return items
	})
	registry := tools.New(cfg)
	mcpHandler := mcp.New(registry)

	mux := http.NewServeMux()
	oauthHandler.Register(mux)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"version":     config.Version,
			"workspaces":  cfg.Names(),
			"oauth_store": store.Path(),
		})
	})
	mux.Handle("/mcp", oauthHandler.RequireBearer(mcpHandler))

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, "", fmt.Errorf("listen on %s: %w", addr, err)
	}
	actualAddr := listener.Addr().String()
	server := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	fmt.Fprintf(os.Stdout, "tether %s listening on http://%s\n", config.Version, actualAddr)
	fmt.Fprintf(os.Stdout, "  MCP endpoint:        http://%s/mcp\n", actualAddr)
	fmt.Fprintf(os.Stdout, "  Health:              http://%s/health\n", actualAddr)
	fmt.Fprintf(os.Stdout, "  Resource metadata:   http://%s/.well-known/oauth-protected-resource\n", actualAddr)
	fmt.Fprintf(os.Stdout, "  Auth server meta:    http://%s/.well-known/oauth-authorization-server\n", actualAddr)
	fmt.Fprintf(os.Stdout, "  OAuth store:         %s\n", store.Path())
	names := cfg.Names()
	fmt.Fprintf(os.Stdout, "  Workspaces (%d):      %s\n", len(names), strings.Join(names, ", "))
	if publicURL := strings.TrimSpace(os.Getenv("TETHER_PUBLIC_URL")); publicURL != "" {
		fmt.Fprintf(os.Stdout, "  Public URL:          %s\n", strings.TrimRight(publicURL, "/"))
	}

	return &runningServer{server: server, listener: listener}, actualAddr, nil
}

func defaultAddress() string {
	if value := strings.TrimSpace(os.Getenv("TETHER_ADDR")); value != "" {
		return value
	}
	return defaultAddr
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	addr := fs.String("addr", defaultAddress(), "listen address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}

	rs, _, err := startHTTPServer(*addr)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- rs.serve()
	}()
	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve: %w", err)
		}
		return nil
	case <-ctx.Done():
		stop()
	}
	fmt.Fprintln(os.Stdout, "shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := rs.shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}

func runHealth(args []string) error {
	fs := flag.NewFlagSet("health", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	addr := fs.String("addr", defaultAddress(), "server address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	base := strings.TrimRight(strings.TrimSpace(*addr), "/")
	if !strings.Contains(base, "://") {
		base = "http://" + base
	}
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Get(base + "/health")
	if err != nil {
		return fmt.Errorf("health request failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read health response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	fmt.Println(strings.TrimSpace(string(body)))
	return nil
}

func runWorkspaces(args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("workspaces takes no arguments")
	}
	cfg, err := config.LoadFromEnv()
	if err != nil {
		return err
	}
	type item struct {
		Name        string `json:"name"`
		Root        string `json:"root"`
		Description string `json:"description,omitempty"`
		ReadOnly    bool   `json:"read_only"`
		Exists      bool   `json:"exists"`
	}
	workspaces := cfg.Workspaces()
	names := make([]string, 0, len(workspaces))
	for name := range workspaces {
		names = append(names, name)
	}
	sort.Strings(names)
	items := make([]item, 0, len(names))
	for _, name := range names {
		ws := workspaces[name]
		exists := false
		if st, statErr := os.Stat(ws.Root); statErr == nil && st.IsDir() {
			exists = true
		}
		items = append(items, item{
			Name:        name,
			Root:        ws.Root,
			Description: ws.Description,
			ReadOnly:    ws.ReadOnly,
			Exists:      exists,
		})
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(map[string]any{
		"ok":         true,
		"config":     cfg.Path(),
		"workspaces": items,
	})
}
