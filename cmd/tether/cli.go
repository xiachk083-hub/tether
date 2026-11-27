package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xiachk083-hub/tether/internal/config"
)

// runtimeState is persisted to <dataDir>/state.json while `tether up` is active.
type runtimeState struct {
	Version        string    `json:"version"`
	PID            int       `json:"pid"`
	CloudflaredPID int       `json:"cloudflared_pid,omitempty"`
	Addr           string    `json:"addr"`
	PublicURL      string    `json:"public_url,omitempty"`
	MCPEndpoint    string    `json:"mcp_endpoint,omitempty"`
	Protocol       string    `json:"protocol,omitempty"`
	StartedAt      time.Time `json:"started_at"`
}

var quickTunnelURLRe = regexp.MustCompile(`https://[a-zA-Z0-9-]+\.trycloudflare\.com`)

func extractQuickTunnelURL(line string) string {
	return quickTunnelURLRe.FindString(line)
}

func stateFilePath() (string, error) {
	dd, err := config.DataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dd, "state.json"), nil
}

func writeState(path string, st runtimeState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readState(path string) (runtimeState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return runtimeState{}, err
	}
	var st runtimeState
	if err := json.Unmarshal(raw, &st); err != nil {
		return runtimeState{}, err
	}
	return st, nil
}

func findCloudflared(override string) (string, error) {
	if p := strings.TrimSpace(override); p != "" {
		if _, err := os.Stat(p); err != nil {
			return "", fmt.Errorf("cloudflared not found at %q: %w", p, err)
		}
		return p, nil
	}
	if p, err := exec.LookPath("cloudflared"); err == nil {
		return p, nil
	}
	candidates := []string{
		`C:\Program Files (x86)\cloudflared\cloudflared.exe`,
		`C:\Program Files\cloudflared\cloudflared.exe`,
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", errors.New("cloudflared executable not found in PATH or standard Program Files locations")
}

func copyToClipboard(text string) bool {
	if runtime.GOOS != "windows" {
		return false
	}
	cmd := exec.Command("clip")
	cmd.Stdin = strings.NewReader(text)
	return cmd.Run() == nil
}

func runUp(args []string) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	addr := fs.String("addr", defaultAddress(), "listen address")
	useTunnel := fs.Bool("tunnel", true, "automatically start and supervise cloudflared tunnel")
	protocol := fs.String("protocol", "http2", "cloudflared transport protocol (http2 or quic)")
	cloudflaredPath := fs.String("cloudflared", "", "path to cloudflared executable (auto-detected if empty)")
	namedToken := fs.String("token", strings.TrimSpace(os.Getenv("TETHER_TUNNEL_TOKEN")), "optional Cloudflare Named Tunnel token (or TETHER_TUNNEL_TOKEN)")
	noClip := fs.Bool("no-clip", false, "do not copy the MCP endpoint URL to clipboard")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}

	var cfBin string
	if *useTunnel {
		var err error
		cfBin, err = findCloudflared(*cloudflaredPath)
		if err != nil {
			return err
		}
	}

	server, actualAddr, err := startHTTPServer(*addr)
	if err != nil {
		return err
	}

	statePath, _ := stateFilePath()
	var stateMu sync.Mutex
	st := runtimeState{
		Version:   config.Version,
		PID:       os.Getpid(),
		Addr:      actualAddr,
		Protocol:  *protocol,
		StartedAt: time.Now(),
	}
	saveState := func() {
		if statePath == "" {
			return
		}
		stateMu.Lock()
		snapshot := st
		stateMu.Unlock()
		_ = writeState(statePath, snapshot)
	}
	saveState()
	defer func() {
		if statePath != "" {
			_ = os.Remove(statePath)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- server.serve()
	}()

	var tunnelWG sync.WaitGroup
	if *useTunnel {
		tunnelWG.Add(1)
		go func() {
			defer tunnelWG.Done()
			superviseCloudflared(ctx, cfBin, actualAddr, *protocol, *namedToken, *noClip, func(cfPID int, pubURL string) {
				stateMu.Lock()
				st.CloudflaredPID = cfPID
				if pubURL != "" {
					st.PublicURL = pubURL
					st.MCPEndpoint = strings.TrimRight(pubURL, "/") + "/mcp"
				}
				stateMu.Unlock()
				saveState()
			})
		}()
	}

	select {
	case err := <-serveErr:
		stop()
		tunnelWG.Wait()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve: %w", err)
		}
		return nil
	case <-ctx.Done():
		stop()
	}

	fmt.Fprintln(os.Stdout, "\nshutting down tether and tunnel...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = server.shutdown(shutdownCtx)
	tunnelWG.Wait()
	return nil
}

func superviseCloudflared(
	ctx context.Context,
	cfBin, actualAddr, protocol, namedToken string,
	noClip bool,
	onUpdate func(cfPID int, pubURL string),
) {
	backoff := 2 * time.Second
	for attempt := 1; ; attempt++ {
		if ctx.Err() != nil {
			return
		}
		var cfArgs []string
		if namedToken != "" {
			cfArgs = []string{"tunnel", "run", "--protocol", protocol, "--token", namedToken}
		} else {
			cfArgs = []string{"tunnel", "--protocol", protocol, "--url", "http://" + actualAddr}
		}
		if attempt == 1 {
			fmt.Fprintf(os.Stdout, "starting cloudflared (%s, protocol=%s)...\n", filepath.Base(cfBin), protocol)
		} else {
			fmt.Fprintf(os.Stdout, "restarting cloudflared (attempt %d)...\n", attempt)
		}

		cmd := exec.CommandContext(ctx, cfBin, cfArgs...)
		pr, pw := io.Pipe()
		cmd.Stdout = pw
		cmd.Stderr = pw

		if err := cmd.Start(); err != nil {
			_ = pw.Close()
			_ = pr.Close()
			fmt.Fprintf(os.Stderr, "tether: cloudflared start failed: %v\n", err)
		} else {
			onUpdate(cmd.Process.Pid, "")
			announced := false
			scanDone := make(chan struct{})
			go func() {
				defer close(scanDone)
				sc := bufio.NewScanner(pr)
				sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
				for sc.Scan() {
					line := sc.Text()
					if !announced {
						if u := extractQuickTunnelURL(line); u != "" {
							announced = true
							mcpURL := u + "/mcp"
							onUpdate(cmd.Process.Pid, u)
							copied := ""
							if !noClip && copyToClipboard(mcpURL) {
								copied = "  (copied to clipboard)"
							}
							fmt.Fprintf(os.Stdout, "\n+----------------------------------------------------------------------+\n")
							fmt.Fprintf(os.Stdout, "|  Tether Ready!%s\n", copied)
							fmt.Fprintf(os.Stdout, "|  Public URL:   %s\n", u)
							fmt.Fprintf(os.Stdout, "|  MCP Endpoint: %s\n", mcpURL)
							fmt.Fprintf(os.Stdout, "+----------------------------------------------------------------------+\n\n")
						}
					}
					if strings.Contains(line, "ERR ") {
						fmt.Fprintf(os.Stderr, "[cloudflared] %s\n", line)
					}
				}
			}()

			err := cmd.Wait()
			_ = pw.Close()
			<-scanDone
			_ = pr.Close()
			onUpdate(0, "")
			if ctx.Err() != nil {
				return
			}
			fmt.Fprintf(os.Stderr, "tether: cloudflared exited (%v); retrying in %s\n", err, backoff)
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
			if backoff < 15*time.Second {
				backoff += 2 * time.Second
			}
		}
	}
}

func runStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	addr := fs.String("addr", defaultAddress(), "server address")
	if err := fs.Parse(args); err != nil {
		return err
	}

	base := strings.TrimRight(strings.TrimSpace(*addr), "/")
	if !strings.Contains(base, "://") {
		base = "http://" + base
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(base + "/health")
	if err != nil {
		fmt.Fprintf(os.Stdout, "Server:       DOWN (%s unreachable)\n", base)
	} else {
		defer resp.Body.Close()
		var h struct {
			OK         bool     `json:"ok"`
			Version    string   `json:"version"`
			Workspaces []string `json:"workspaces"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&h)
		fmt.Fprintf(os.Stdout, "Server:       UP (%s, v%s)\n", base, h.Version)
		fmt.Fprintf(os.Stdout, "Workspaces:   %s\n", strings.Join(h.Workspaces, ", "))
	}

	if sp, spErr := stateFilePath(); spErr == nil {
		if st, rErr := readState(sp); rErr == nil {
			fmt.Fprintf(os.Stdout, "PID:          tether=%d", st.PID)
			if st.CloudflaredPID > 0 {
				fmt.Fprintf(os.Stdout, ", cloudflared=%d", st.CloudflaredPID)
			}
			fmt.Fprintln(os.Stdout)
			if st.MCPEndpoint != "" {
				fmt.Fprintf(os.Stdout, "MCP Endpoint: %s\n", st.MCPEndpoint)
			}
			if !st.StartedAt.IsZero() {
				fmt.Fprintf(os.Stdout, "Uptime:       %s\n", time.Since(st.StartedAt).Round(time.Second))
			}
		}
	}
	return nil
}

func runDown(args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("down takes no arguments")
	}
	sp, err := stateFilePath()
	if err != nil {
		return err
	}
	st, err := readState(sp)
	if err != nil {
		if os.IsNotExist(err) {
			fmt.Fprintln(os.Stdout, "tether: no active state.json found (already stopped)")
			return nil
		}
		return err
	}
	killPID := func(name string, pid int) {
		if pid <= 0 || pid == os.Getpid() {
			return
		}
		if p, findErr := os.FindProcess(pid); findErr == nil {
			if kErr := p.Kill(); kErr == nil {
				fmt.Fprintf(os.Stdout, "stopped %s (pid=%d)\n", name, pid)
			}
		}
	}
	killPID("cloudflared", st.CloudflaredPID)
	killPID("tether", st.PID)
	_ = os.Remove(sp)
	return nil
}

func runInstallPath(args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("install-path takes no arguments")
	}
	if runtime.GOOS != "windows" {
		exeDir, err := config.ExecutableDir()
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "Add %s to your shell PATH (e.g. export PATH=\"%s:$PATH\").\n", exeDir, exeDir)
		return nil
	}
	exeDir, err := config.ExecutableDir()
	if err != nil {
		return err
	}
	ps := fmt.Sprintf(
		`$dir = %q; $cur = [Environment]::GetEnvironmentVariable('Path', 'User'); `+
			`$parts = @(); if ($cur) { $parts = $cur -split ';' | Where-Object { $_ -ne '' } }; `+
			`if ($parts -notcontains $dir) { $new = (($parts + $dir) -join ';'); [Environment]::SetEnvironmentVariable('Path', $new, 'User'); Write-Output ('ADDED ' + $dir) } else { Write-Output ('ALREADY_IN_PATH ' + $dir) }`,
		exeDir,
	)
	out, err := exec.Command("powershell", "-NoProfile", "-Command", ps).CombinedOutput()
	if err != nil {
		return fmt.Errorf("update User PATH: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	fmt.Fprintf(os.Stdout, "%s\nOpen a new terminal and run: tether up\n", strings.TrimSpace(string(out)))
	return nil
}
