package security

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestValidateRelRejectsEscapes(t *testing.T) {
	cases := []string{
		``,
		`../escape.txt`,
		`a/../../escape.txt`,
		`C:\Windows\win.ini`,
		`C:relative`,
		`\\server\share\file.txt`,
		`/etc/passwd`,
		`sub/file.txt:stream`,
		`CON`,
		`sub/name.`,
	}
	for _, input := range cases {
		if _, err := ValidateRel(input); err == nil {
			t.Errorf("ValidateRel(%q) unexpectedly succeeded", input)
		}
	}
	clean, err := ValidateRel(`sub\dir/../file.txt`)
	if err == nil || clean != "" {
		t.Fatalf("ValidateRel accepted ..: clean=%q err=%v", clean, err)
	}
	clean, err = ValidateRel(`sub\dir/file.txt`)
	if err != nil || clean != "sub/dir/file.txt" {
		t.Fatalf("ValidateRel valid = %q, %v", clean, err)
	}
}

func TestSensitiveBlacklist(t *testing.T) {
	sensitive := []string{
		".env", "config/.env.local", "certs/server.pem", "certs/server.key",
		"id_rsa", "id_ed25519.pub", "token.json", "client_oauth_state.json",
		"my-secret-value.txt", "credentials.json", ".git/config",
	}
	for _, path := range sensitive {
		if !IsSensitive(path) {
			t.Errorf("IsSensitive(%q) = false, want true", path)
		}
	}
	for _, path := range []string{"main.go", "internal/security/path.go", "docs/env.md", "tokenizer.go"} {
		if IsSensitive(path) {
			t.Errorf("IsSensitive(%q) = true, want false", path)
		}
	}
}

func TestResolveInsideWorkspace(t *testing.T) {
	root := t.TempDir()
	target, clean, err := Resolve(root, `sub\new.txt`, true)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if clean != "sub/new.txt" {
		t.Fatalf("clean = %q", clean)
	}
	want := filepath.Join(root, "sub", "new.txt")
	if target != want {
		t.Fatalf("target = %q, want %q", target, want)
	}
}

func TestResolveJunctionEscape(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("junction test is Windows-specific")
	}
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("outside"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := exec.Command("cmd", "/c", "mklink", "/J", link, outside).Run(); err != nil {
		t.Skipf("could not create junction (probably not permitted): %v", err)
	}
	defer os.Remove(link)
	if _, _, err := Resolve(root, `link/secret.txt`, false); err == nil {
		t.Fatal("junction escape read was allowed")
	}
	if _, _, err := Resolve(root, `link/secret.txt`, true); err == nil {
		t.Fatal("junction escape write was allowed")
	}
	if !IsLinkLike(link) {
		t.Fatal("IsLinkLike did not detect the junction")
	}
}

func TestSensitiveResolve(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{".env", "sub/secret.txt", "token.json"} {
		if _, _, err := Resolve(root, rel, false); err == nil {
			t.Errorf("Resolve(%q) allowed a sensitive file", rel)
		}
	}
}

func TestGitGuard(t *testing.T) {
	allowed := [][]string{
		{"status", "--short"},
		{"diff", "--stat"},
		{"log", "--oneline", "-n", "5"},
		{"branch", "-a"},
		{"branch", "-av"},
		{"branch", "--show-current"},
		{"branch", "-d", "old-feature"},
		{"status", "-sb"},
		{"log", "--output=log.txt"},
		{"rev-parse", "--show-toplevel"},
		{"ls-files"},
		{"show", "HEAD"},
	}
	for _, args := range allowed {
		if err := CheckGit(args); err != nil {
			t.Errorf("CheckGit(%v) rejected: %v", args, err)
		}
	}
	blocked := [][]string{
		{"push", "--force"},
		{"push", "-f", "origin", "main"},
		{"push", "--force-with-lease=main", "origin", "main"},
		{"push", "origin", ":main"},
		{"push", "--delete", "origin", "main"},
		{"reset", "--hard"},
		{"clean", "-fd"},
		{"filter-branch", "--all"},
		{"branch", "-D", "main"},
		{"branch", "-d", "-f", "main"},
		{"branch", "new-branch"},
		{"-c", "alias.x=!evil", "status"},
		{"-C", `C:\Windows`, "status"},
		{"--git-dir", `C:\other\.git`, "status"},
		{"--work-tree", `C:\other`, "status"},
		{"-c", "core.pager=evil", "log"},
		{"--config-env", "x=Y", "status"},
		{"--exec-path", `C:\evil`, "status"},
		{"--upload-pack", "evil", "fetch"},
		{"--receive-pack", "evil", "push"},
		{"fetch", "--upload-pack=evil"},
		{"push", "--receive-pack=evil"},
		{"status", "-c", "core.pager=evil"},
		{"log", "--git-dir=C:\\other\\.git"},
		{"push", "-fd"},
		{"push", "-df", "origin", "main"},
		{"push", "--force-w", "origin", "main"},
		{"push", "--del", "origin", "main"},
		{"push", "--mir"},
		{"push", "--pru"},
		{"fetch", "--upl=evil"},
		{"checkout", "--forc", "main"},
		{"branch", "-df", "old"},
	}
	for _, args := range blocked {
		if err := CheckGit(args); err == nil {
			t.Errorf("CheckGit(%v) was allowed", args)
		}
	}
}

func TestCheckCommandWhitelistAndExtras(t *testing.T) {
	if _, err := CheckCommand([]string{"git", "status"}, nil); err != nil {
		t.Fatalf("git status rejected: %v", err)
	}
	if _, err := CheckCommand([]string{"rm", "-rf", "x"}, nil); err == nil {
		t.Fatal("rm should not be whitelisted")
	}
	if _, err := CheckCommand([]string{`C:\Windows\System32\cmd.exe`, "/c", "dir"}, nil); err == nil {
		t.Fatal("absolute executable path should be rejected")
	}
	if _, err := CheckCommand([]string{"rustc", "--version"}, []string{"RustC.exe"}); err != nil {
		t.Fatalf("extra command rejected: %v", err)
	}
}

func TestReadOnlyCommandPolicy(t *testing.T) {
	allowed := [][2]any{
		{"git", []string{"status", "--short"}},
		{"git", []string{"branch", "-a"}},
		{"git", []string{"branch", "-av"}},
		{"rg", []string{"needle"}},
		{"npm", []string{"--version"}},
		{"go", []string{"version"}},
		{"python", []string{"--version"}},
	}
	for _, item := range allowed {
		program := item[0].(string)
		args := item[1].([]string)
		if !IsReadOnlyCommand(program, args) {
			t.Errorf("IsReadOnlyCommand(%s, %v) = false", program, args)
		}
	}
	blocked := [][2]any{
		{"git", []string{"checkout", "main"}},
		{"git", []string{"branch", "-d", "x"}},
		{"git", []string{"diff", "--output=out.txt"}},
		{"git", []string{"log", "--out=out.txt"}},
		{"git", []string{"show", "--output=out.txt"}},
		{"rg", []string{"--pre", "evil", "needle"}},
		{"rg", []string{"--pre=evil", "needle"}},
		{"npm", []string{"install"}},
		{"npx", []string{"create-react-app"}},
		{"python", []string{"-c", "open('x','w')"}},
	}
	for _, item := range blocked {
		program := item[0].(string)
		args := item[1].([]string)
		if IsReadOnlyCommand(program, args) {
			t.Errorf("IsReadOnlyCommand(%s, %v) = true", program, args)
		}
	}
}
