package security

import (
	"fmt"
	"strings"
)

// DefaultAllowedPrograms is the base command whitelist. Per-workspace
// extra_allowed_cmds extend it.
var DefaultAllowedPrograms = []string{
	"python", "py", "go", "git", "npm", "npx", "rg", "pytest", "node",
}

var allowedGitSubcommands = map[string]bool{
	"status": true, "diff": true, "log": true, "branch": true,
	"fetch": true, "merge": true, "add": true, "commit": true,
	"stash": true, "checkout": true, "restore": true, "ls-files": true,
	"rev-parse": true, "show": true, "push": true,
}

var safeGitGlobalOptions = map[string]bool{
	"--version": true, "--help": true, "-h": true,
	"--no-pager": true, "-P": true, "--literal-pathspecs": true,
	"--no-optional-locks": true, "--html-path": true,
	"--man-path": true, "--info-path": true,
}

// Git accepts unambiguous long-option abbreviations and bundled short flags.
// These lists are matched by prefix so `--force-w`, `-fd`, etc. cannot slip
// through the "strict" guard.
var dangerousGitGlobalLong = []string{
	"--git-dir", "--work-tree", "--exec", "--exec-path", "--config-env",
	"--upload-pack", "--receive-pack", "--namespace", "--super-prefix", "--attr-source",
}

var dangerousGitAnywhereLong = []string{
	"--force", "--hard", "--upload-pack", "--receive-pack",
}

var dangerousGitPushLong = []string{
	"--delete", "--mirror", "--prune",
}

// NormalizeProgram validates a bare program name and returns its normalized
// lowercase form. Path separators and drive prefixes are rejected so a remote
// caller cannot point at an arbitrary executable.
func NormalizeProgram(arg0 string) (string, error) {
	name := strings.TrimSpace(arg0)
	if name == "" {
		return "", fmt.Errorf("argv[0] must not be empty")
	}
	if strings.ContainsAny(name, `/\:`) || strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("argv[0] must be a bare program name (path separators are forbidden): %q", arg0)
	}
	name = strings.ToLower(name)
	for _, suffix := range []string{".exe", ".cmd", ".bat"} {
		name = strings.TrimSuffix(name, suffix)
	}
	if name == "" {
		return "", fmt.Errorf("argv[0] is not a valid program name")
	}
	return name, nil
}

// CheckCommand validates argv against the base whitelist plus workspace extras
// and applies the Git guard. It returns the normalized program name.
func CheckCommand(argv []string, extraAllowed []string) (string, error) {
	if len(argv) == 0 {
		return "", fmt.Errorf("argv must be a non-empty array")
	}
	program, err := NormalizeProgram(argv[0])
	if err != nil {
		return "", err
	}
	allowed := map[string]bool{}
	for _, item := range DefaultAllowedPrograms {
		allowed[strings.ToLower(item)] = true
	}
	for _, item := range extraAllowed {
		name, normErr := NormalizeProgram(item)
		if normErr != nil {
			continue
		}
		allowed[name] = true
	}
	if !allowed[program] {
		names := make([]string, 0, len(allowed))
		for name := range allowed {
			names = append(names, name)
		}
		return "", fmt.Errorf("program %q is not in the allowed command list", argv[0])
	}
	if program == "git" {
		if err := CheckGit(argv[1:]); err != nil {
			return "", err
		}
	}
	return program, nil
}

// CheckGit rejects dangerous Git subcommands, repository/config redirection
// options, force pushes, branch deletion via -D, and hard resets. It expands
// short-option bundles and unambiguous long-option abbreviations before
// matching, because Git itself accepts forms such as `-fd` and `--force-w`.
func CheckGit(args []string) error {
	if len(args) == 0 {
		return nil
	}
	// Parse global options before the subcommand.
	subIdx := -1
	for i, item := range args {
		if item == "--" {
			continue
		}
		if isGitLongOption(item) {
			name := gitLongName(item)
			if gitLongMatches(name, dangerousGitGlobalLong) {
				return fmt.Errorf("refusing git option %q: it can redirect the repository, inject config, or execute a helper", item)
			}
			if !safeGitGlobalOptions[item] {
				return fmt.Errorf("refusing unsupported git global option %q", item)
			}
			continue
		}
		if isGitShortOption(item) {
			flags := item[1:]
			if strings.ContainsAny(flags, "cC") {
				return fmt.Errorf("refusing git global option %q: it can redirect the repository or inject config", item)
			}
			if item == "-P" || item == "-h" {
				continue
			}
			return fmt.Errorf("refusing unsupported git global option %q", item)
		}
		subIdx = i
		break
	}
	if subIdx < 0 {
		return nil
	}
	sub := strings.ToLower(args[subIdx])
	if !allowedGitSubcommands[sub] {
		if sub == "reset" {
			return fmt.Errorf("refusing dangerous git command: reset")
		}
		return fmt.Errorf("refusing unsupported git subcommand: %s", sub)
	}
	rest := args[subIdx+1:]

	// Options after the subcommand. Force options are rejected for every
	// subcommand; push-specific deletion/mirror options are scoped to push.
	for _, item := range rest {
		if item == "--" {
			continue
		}
		if isGitLongOption(item) {
			name := gitLongName(item)
			if gitLongMatches(name, dangerousGitGlobalLong) {
				return fmt.Errorf("refusing git option %q: it can redirect the repository, inject config, or execute a helper", item)
			}
			if gitLongMatches(name, dangerousGitAnywhereLong) {
				return fmt.Errorf("refusing dangerous git option: %s", item)
			}
			if sub == "push" && gitLongMatches(name, dangerousGitPushLong) {
				return fmt.Errorf("refusing dangerous git push option: %s", item)
			}
			continue
		}
		if !isGitShortOption(item) {
			continue
		}
		if strings.ContainsAny(item[1:], "cC") {
			return fmt.Errorf("refusing git global option %q: it can redirect the repository or inject config", item)
		}
		if hasGitShortFlag(item, 'f') {
			return fmt.Errorf("refusing dangerous git force option: %s", item)
		}
		if sub == "push" && hasGitShortFlag(item, 'd') {
			return fmt.Errorf("refusing dangerous git push option: %s", item)
		}
	}

	if sub == "push" {
		for _, item := range rest {
			if item == "--" || strings.HasPrefix(item, "-") {
				continue
			}
			if strings.HasPrefix(item, "+") || strings.HasPrefix(item, ":") {
				return fmt.Errorf("refusing force-push or remote-branch deletion refspec: %s", item)
			}
		}
	}
	if sub == "branch" {
		if err := checkGitBranch(rest); err != nil {
			return err
		}
	}
	return nil
}

func isGitLongOption(item string) bool {
	return strings.HasPrefix(item, "--") && len(item) > 2
}

func isGitShortOption(item string) bool {
	return len(item) > 1 && item[0] == '-' && item[1] != '-'
}

func gitLongName(item string) string {
	name := item
	if index := strings.IndexByte(name, '='); index >= 0 {
		name = name[:index]
	}
	return strings.ToLower(name)
}

// gitLongMatches reports an exact option, an abbreviation of a dangerous
// option, or a dangerous option that extends one of the supplied names.
func gitLongMatches(name string, candidates []string) bool {
	if name == "" || name == "--" {
		return false
	}
	for _, candidate := range candidates {
		if name == candidate || strings.HasPrefix(candidate, name) || strings.HasPrefix(name, candidate) {
			return true
		}
	}
	return false
}

func hasGitShortFlag(item string, flag byte) bool {
	if !isGitShortOption(item) {
		return false
	}
	return strings.IndexByte(item[1:], flag) >= 0
}

func checkGitBranch(args []string) error {
	deleting := false
	queryWithPattern := false
	for _, item := range args {
		low := strings.ToLower(item)
		switch {
		case strings.HasPrefix(item, "-D"):
			return fmt.Errorf("refusing dangerous git branch delete: %s", item)
		case low == "-d" || low == "--delete":
			deleting = true
		case low == "-f" || low == "--force":
			return fmt.Errorf("refusing dangerous git branch force option: %s", item)
		case low == "-m" || low == "--move" ||
			low == "-c" || low == "--copy":
			return fmt.Errorf("refusing mutating git branch option: %s", item)
		case low == "-u" || low == "--set-upstream-to" || low == "--unset-upstream" ||
			low == "--edit-description":
			return fmt.Errorf("refusing mutating git branch option: %s", item)
		case low == "-l" || low == "--list" || low == "--contains" || low == "--no-contains" ||
			low == "--merged" || low == "--no-merged" || low == "--points-at":
			queryWithPattern = true
		case strings.HasPrefix(item, "-"):
			if !isSafeBranchQueryOption(low) {
				return fmt.Errorf("refusing git branch option %q: only queries and safe -d are allowed", item)
			}
		}
	}
	if deleting || queryWithPattern {
		return nil
	}
	for _, item := range args {
		if !strings.HasPrefix(item, "-") {
			return fmt.Errorf("refusing git branch creation: %q (only queries and safe -d are allowed)", item)
		}
	}
	return nil
}

func isSafeBranchQueryOption(low string) bool {
	if strings.HasPrefix(low, "-") && !strings.HasPrefix(low, "--") {
		flags := low[1:]
		if flags != "" && strings.Trim(flags, "arvlq") == "" {
			return true
		}
	}
	if low == "-a" || low == "--all" || low == "-r" || low == "--remotes" ||
		low == "-v" || low == "-vv" || low == "--verbose" || low == "--list" ||
		low == "-l" || low == "--show-current" || low == "--merged" ||
		low == "--no-merged" || low == "--contains" || low == "--no-contains" ||
		low == "--points-at" || low == "--column" || low == "--no-column" ||
		low == "--no-abbrev" || low == "--omit-empty" {
		return true
	}
	for _, prefix := range []string{"--format=", "--sort=", "--abbrev="} {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	return false
}

// IsReadOnlyCommand reports whether a command is safe to run in a workspace
// marked read_only. Interpreters are intentionally conservative: only
// version/query invocations are allowed.
func IsReadOnlyCommand(program string, args []string) bool {
	program = strings.ToLower(program)
	switch program {
	case "git":
		sub := gitSubcommand(args)
		switch sub {
		case "status", "rev-parse", "ls-files":
			return true
		case "diff", "log", "show":
			return !hasGitWriteOption(args)
		case "branch":
			return !hasBranchMutation(args)
		default:
			return false
		}
	case "rg":
		return rgReadOnly(args)
	case "go":
		sub := firstNonOption(args)
		switch sub {
		case "version", "env", "list", "vet":
			return true
		}
		return false
	case "npm":
		if len(args) == 0 {
			return false
		}
		switch strings.ToLower(args[0]) {
		case "--version", "-v", "view", "list", "ls", "outdated":
			return true
		case "config":
			return len(args) > 1 && strings.EqualFold(args[1], "get")
		}
		return false
	case "python", "py", "node", "pytest":
		if len(args) == 1 && isVersionFlag(args[0]) {
			return true
		}
		if len(args) == 0 {
			return false
		}
		if program == "pytest" && strings.EqualFold(args[0], "--collect-only") {
			return true
		}
		return false
	default:
		return false
	}
}

func isVersionFlag(arg string) bool {
	switch strings.ToLower(arg) {
	case "--version", "-v", "-version", "version":
		return true
	default:
		return false
	}
}

func gitSubcommand(args []string) string {
	for _, item := range args {
		if strings.HasPrefix(item, "-") {
			continue
		}
		return strings.ToLower(item)
	}
	return ""
}

func firstNonOption(args []string) string {
	for _, item := range args {
		if !strings.HasPrefix(item, "-") {
			return strings.ToLower(item)
		}
	}
	return ""
}

func hasBranchMutation(args []string) bool {
	for _, item := range args {
		low := strings.ToLower(item)
		if low == "--delete" || strings.HasPrefix(low, "--delete=") ||
			low == "--force" || strings.HasPrefix(low, "--force=") ||
			low == "--move" || low == "--copy" || low == "--set-upstream-to" ||
			low == "--unset-upstream" || low == "--edit-description" {
			return true
		}
		if isGitShortOption(item) {
			flags := item[1:]
			if strings.ContainsAny(flags, "dDfmcu") {
				return true
			}
		}
	}
	return false
}

// hasGitWriteOption catches read-only-looking Git commands that can still
// write a file or invoke a configured helper.
func hasGitWriteOption(args []string) bool {
	for _, item := range args {
		low := strings.ToLower(item)
		if item == "-o" || strings.HasPrefix(low, "--out") ||
			low == "--ext-diff" || low == "--textconv" {
			return true
		}
	}
	return false
}

// rgReadOnly rejects ripgrep's preprocessor option, which executes an
// arbitrary command for each searched file.
func rgReadOnly(args []string) bool {
	for _, item := range args {
		name := strings.ToLower(item)
		if index := strings.IndexByte(name, '='); index >= 0 {
			name = name[:index]
		}
		if name == "--pre" || name == "--pre-glob" {
			return false
		}
	}
	return true
}
