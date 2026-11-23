package tools

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/xiachk083-hub/tether/internal/config"
	"github.com/xiachk083-hub/tether/internal/security"
)

const (
	defaultReadChars = 8000
	maxReadChars     = 200000
	maxGlobResults   = 2000
	maxGrepMatches   = 1000
	maxGrepFileBytes = 2 * 1024 * 1024
	maxGrepLineRunes = 300
)

var skipDirNames = map[string]bool{
	".git":         true,
	"node_modules": true,
	"__pycache__":  true,
	".venv":        true,
	"dist":         true,
}

func (r *Registry) readFile(args map[string]any) (map[string]any, error) {
	workspace, err := stringArg(args, "workspace", true)
	if err != nil {
		return nil, err
	}
	relPath, err := stringArg(args, "rel_path", true)
	if err != nil {
		return nil, err
	}
	maxChars, err := intArg(args, "max_chars", defaultReadChars, 1, maxReadChars)
	if err != nil {
		return nil, err
	}
	ws, _, err := r.requireWorkspace(workspace)
	if err != nil {
		return nil, err
	}
	target, cleanRel, err := security.Resolve(ws.Root, relPath, false)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(target)
	if err != nil {
		return nil, fmt.Errorf("file does not exist or cannot be read: %s", cleanRel)
	}
	if st.IsDir() {
		return nil, fmt.Errorf("path is a directory, not a file: %s", cleanRel)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("path is not a regular file: %s", cleanRel)
	}
	limit := int64(maxChars)*4 + 8
	f, err := os.Open(target)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", cleanRel, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", cleanRel, err)
	}
	limitedBySize := int64(len(data)) > limit
	if limitedBySize {
		data = data[:limit]
	}
	content := strings.ToValidUTF8(string(data), "\uFFFD")
	runes := []rune(content)
	truncated := limitedBySize || st.Size() > int64(len(data)) || len(runes) > maxChars
	if len(runes) > maxChars {
		content = string(runes[:maxChars])
	}
	runes = []rune(content)
	return map[string]any{
		"ok":         true,
		"workspace":  workspace,
		"rel_path":   cleanRel,
		"size_bytes": st.Size(),
		"max_chars":  maxChars,
		"chars":      len(runes),
		"truncated":  truncated,
		"content":    content,
	}, nil
}

func (r *Registry) writeFile(args map[string]any) (map[string]any, error) {
	workspace, err := stringArg(args, "workspace", true)
	if err != nil {
		return nil, err
	}
	relPath, err := stringArg(args, "rel_path", true)
	if err != nil {
		return nil, err
	}
	content, ok := args["content"].(string)
	if !ok {
		return nil, fmt.Errorf("content must be a string")
	}
	overwrite, err := boolArg(args, "overwrite", false)
	if err != nil {
		return nil, err
	}
	ws, _, err := r.requireWorkspace(workspace)
	if err != nil {
		return nil, err
	}
	if ws.ReadOnly {
		return nil, fmt.Errorf("workspace %q is read-only; refusing tether_write_file", workspace)
	}
	target, cleanRel, err := security.Resolve(ws.Root, relPath, true)
	if err != nil {
		return nil, err
	}
	existed := false
	mode := os.FileMode(0o644)
	if st, statErr := os.Stat(target); statErr == nil {
		if st.IsDir() {
			return nil, fmt.Errorf("target already exists and is a directory: %s", cleanRel)
		}
		existed = true
		mode = st.Mode().Perm()
		if !overwrite {
			return map[string]any{
				"ok":          false,
				"workspace":   workspace,
				"rel_path":    cleanRel,
				"error":       "target already exists; pass overwrite=true to replace it",
				"overwritten": false,
				"created":     false,
			}, nil
		}
	} else if !os.IsNotExist(statErr) {
		return nil, fmt.Errorf("stat target: %w", statErr)
	}
	data := []byte(content)
	if err := atomicWrite(target, data, mode); err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":          true,
		"workspace":   workspace,
		"rel_path":    cleanRel,
		"bytes":       len(data),
		"chars":       utf8.RuneCountInString(content),
		"overwritten": existed,
		"created":     !existed,
	}, nil
}

func (r *Registry) editFile(args map[string]any) (map[string]any, error) {
	workspace, err := stringArg(args, "workspace", true)
	if err != nil {
		return nil, err
	}
	relPath, err := stringArg(args, "rel_path", true)
	if err != nil {
		return nil, err
	}
	oldString, _ := args["old_string"].(string)
	newString, ok := args["new_string"].(string)
	if !ok {
		return nil, fmt.Errorf("new_string must be a string (it may be empty)")
	}
	if oldString == "" {
		return nil, fmt.Errorf("old_string must not be empty")
	}
	replaceAll, err := boolArg(args, "replace_all", false)
	if err != nil {
		return nil, err
	}
	ws, _, err := r.requireWorkspace(workspace)
	if err != nil {
		return nil, err
	}
	if ws.ReadOnly {
		return nil, fmt.Errorf("workspace %q is read-only; refusing tether_edit_file", workspace)
	}
	target, cleanRel, err := security.Resolve(ws.Root, relPath, true)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(target)
	if err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("file does not exist or is not a regular file: %s", cleanRel)
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", cleanRel, err)
	}
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("file is not valid UTF-8: %s", cleanRel)
	}
	content := string(raw)
	lineEnding := detectLineEnding(content)
	occurrences := strings.Count(content, oldString)
	normalized := false
	result := content
	if occurrences > 0 {
		if !replaceAll && occurrences != 1 {
			return editRefusal(workspace, cleanRel, lineEnding, occurrences, replaceAll, normalized), nil
		}
		if replaceAll {
			result = strings.ReplaceAll(content, oldString, newString)
		} else {
			result = strings.Replace(content, oldString, newString, 1)
		}
	} else {
		normalizedContent := normalizeLineEndings(content)
		normalizedOld := normalizeLineEndings(oldString)
		normalizedNew := normalizeLineEndings(newString)
		occurrences = strings.Count(normalizedContent, normalizedOld)
		if occurrences == 0 {
			return editRefusal(workspace, cleanRel, lineEnding, 0, replaceAll, true), nil
		}
		if !replaceAll && occurrences != 1 {
			return editRefusal(workspace, cleanRel, lineEnding, occurrences, replaceAll, true), nil
		}
		normalized = true
		if replaceAll {
			result = strings.ReplaceAll(normalizedContent, normalizedOld, normalizedNew)
		} else {
			result = strings.Replace(normalizedContent, normalizedOld, normalizedNew, 1)
		}
		if lineEnding == "CRLF" {
			result = strings.ReplaceAll(result, "\n", "\r\n")
		}
	}
	replacements := occurrences
	if !replaceAll {
		replacements = 1
	}
	data := []byte(result)
	if err := atomicWrite(target, data, st.Mode().Perm()); err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":           true,
		"workspace":    workspace,
		"rel_path":     cleanRel,
		"occurrences":  occurrences,
		"replacements": replacements,
		"replace_all":  replaceAll,
		"line_ending":  lineEnding,
		"normalized":   normalized,
		"bytes_before": len(raw),
		"bytes_after":  len(data),
	}, nil
}

func editRefusal(workspace, relPath, lineEnding string, occurrences int, replaceAll, normalized bool) map[string]any {
	message := fmt.Sprintf("old_string occurs %d times; replace_all=false requires exactly one occurrence", occurrences)
	if occurrences == 0 {
		message = "old_string occurs 0 times; no change was made"
	}
	return map[string]any{
		"ok":           false,
		"workspace":    workspace,
		"rel_path":     relPath,
		"error":        message,
		"occurrences":  occurrences,
		"replacements": 0,
		"replace_all":  replaceAll,
		"line_ending":  lineEnding,
		"normalized":   normalized,
	}
}

func (r *Registry) glob(args map[string]any) (map[string]any, error) {
	workspace, err := stringArg(args, "workspace", true)
	if err != nil {
		return nil, err
	}
	rawPattern, err := stringArg(args, "pattern", true)
	if err != nil {
		return nil, err
	}
	pattern, err := security.NormalizeGlob(rawPattern)
	if err != nil {
		return nil, err
	}
	maxResults, err := intArg(args, "max_results", 200, 1, maxGlobResults)
	if err != nil {
		return nil, err
	}
	_, realRoot, err := r.requireWorkspace(workspace)
	if err != nil {
		return nil, err
	}
	files := make([]string, 0, min(maxResults, 64))
	scanned := 0
	skippedSensitive := 0
	skippedUnsafe := 0
	truncated := false
	walkErr := filepath.WalkDir(realRoot, func(current string, entry fs.DirEntry, err error) error {
		if err != nil {
			if current == realRoot {
				return err
			}
			skippedUnsafe++
			if entry != nil && entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if current == realRoot {
			return nil
		}
		rel, relErr := filepath.Rel(realRoot, current)
		if relErr != nil {
			skippedUnsafe++
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if entry.IsDir() {
			if skipDirNames[entry.Name()] || security.IsLinkLike(current) {
				return fs.SkipDir
			}
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 || security.IsLinkLike(current) {
			skippedUnsafe++
			return nil
		}
		scanned++
		if !matchGlob(relSlash, pattern) {
			return nil
		}
		if security.IsSensitive(relSlash) {
			skippedSensitive++
			return nil
		}
		if _, _, resolveErr := security.Resolve(realRoot, relSlash, false); resolveErr != nil {
			skippedUnsafe++
			return nil
		}
		files = append(files, relSlash)
		if len(files) > maxResults {
			truncated = true
			return fs.SkipAll
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, fs.SkipAll) {
		return nil, fmt.Errorf("walk workspace: %w", walkErr)
	}
	if len(files) > maxResults {
		files = files[:maxResults]
	}
	sort.Strings(files)
	return map[string]any{
		"ok":                true,
		"workspace":         workspace,
		"pattern":           pattern,
		"files":             files,
		"count":             len(files),
		"max_results":       maxResults,
		"truncated":         truncated,
		"scanned":           scanned,
		"skipped_sensitive": skippedSensitive,
		"skipped_unsafe":    skippedUnsafe,
	}, nil
}

func (r *Registry) grep(args map[string]any) (map[string]any, error) {
	workspace, err := stringArg(args, "workspace", true)
	if err != nil {
		return nil, err
	}
	pattern, err := stringArg(args, "pattern", true)
	if err != nil {
		return nil, err
	}
	if utf8.RuneCountInString(pattern) > 2000 {
		return nil, fmt.Errorf("pattern is too long (maximum 2000 characters)")
	}
	relPath, err := stringArg(args, "rel_path", false)
	if err != nil {
		return nil, err
	}
	globFilter, err := stringArg(args, "glob_filter", false)
	if err != nil {
		return nil, err
	}
	if globFilter != "" {
		globFilter, err = security.NormalizeGlob(globFilter)
		if err != nil {
			return nil, fmt.Errorf("invalid glob_filter: %w", err)
		}
	}
	ignoreCase, err := boolArg(args, "ignore_case", false)
	if err != nil {
		return nil, err
	}
	maxMatches, err := intArg(args, "max_matches", 100, 1, maxGrepMatches)
	if err != nil {
		return nil, err
	}
	expr := pattern
	if ignoreCase {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, fmt.Errorf("invalid regular expression: %w", err)
	}
	_, realRoot, err := r.requireWorkspace(workspace)
	if err != nil {
		return nil, err
	}
	result := map[string]any{
		"ok":                true,
		"workspace":         workspace,
		"pattern":           pattern,
		"rel_path":          relPath,
		"glob_filter":       globFilter,
		"ignore_case":       ignoreCase,
		"max_matches":       maxMatches,
		"matches":           []map[string]any{},
		"count":             0,
		"truncated":         false,
		"skipped_scope":     false,
		"files_scanned":     0,
		"skipped_binary":    0,
		"skipped_sensitive": 0,
		"skipped_unsafe":    0,
		"skipped_large":     0,
	}
	if relPath != "" {
		if hasSkippedSegment(relPath) {
			result["skipped_scope"] = true
			return result, nil
		}
		scope, cleanRel, resolveErr := security.Resolve(realRoot, relPath, false)
		if resolveErr != nil {
			return nil, resolveErr
		}
		result["rel_path"] = cleanRel
		st, statErr := os.Stat(scope)
		if statErr != nil {
			return nil, fmt.Errorf("path does not exist: %s", cleanRel)
		}
		if st.IsDir() {
			return r.grepDir(realRoot, scope, re, globFilter, maxMatches, result)
		}
		if !st.Mode().IsRegular() {
			return nil, fmt.Errorf("not a regular file: %s", cleanRel)
		}
		r.grepFile(realRoot, scope, re, globFilter, maxMatches, result)
		result["count"] = len(result["matches"].([]map[string]any))
		return result, nil
	}
	return r.grepDir(realRoot, realRoot, re, globFilter, maxMatches, result)
}

func (r *Registry) grepDir(realRoot, scope string, re *regexp.Regexp, globFilter string, maxMatches int, result map[string]any) (map[string]any, error) {
	walkErr := filepath.WalkDir(scope, func(current string, entry fs.DirEntry, err error) error {
		if err != nil {
			if current == scope {
				return err
			}
			incCounter(result, "skipped_unsafe")
			if entry != nil && entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if current == scope && entry.IsDir() {
			return nil
		}
		if entry.IsDir() {
			if skipDirNames[entry.Name()] || security.IsLinkLike(current) {
				return fs.SkipDir
			}
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 || security.IsLinkLike(current) {
			incCounter(result, "skipped_unsafe")
			return nil
		}
		if truncated(result) {
			return fs.SkipAll
		}
		if r.grepFile(realRoot, current, re, globFilter, maxMatches, result) {
			return fs.SkipAll
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, fs.SkipAll) {
		return nil, fmt.Errorf("walk workspace: %w", walkErr)
	}
	result["count"] = len(result["matches"].([]map[string]any))
	return result, nil
}

// grepFile appends matches and reports whether the match limit was exceeded.
func (r *Registry) grepFile(realRoot, file string, re *regexp.Regexp, globFilter string, maxMatches int, result map[string]any) bool {
	rel, err := filepath.Rel(realRoot, file)
	if err != nil {
		incCounter(result, "skipped_unsafe")
		return false
	}
	relSlash := filepath.ToSlash(rel)
	if security.IsSensitive(relSlash) {
		incCounter(result, "skipped_sensitive")
		return false
	}
	if globFilter != "" && !matchGlob(relSlash, globFilter) {
		return false
	}
	if _, _, err := security.Resolve(realRoot, relSlash, false); err != nil {
		incCounter(result, "skipped_unsafe")
		return false
	}
	st, err := os.Stat(file)
	if err != nil || !st.Mode().IsRegular() {
		incCounter(result, "skipped_unsafe")
		return false
	}
	if st.Size() > maxGrepFileBytes {
		incCounter(result, "skipped_large")
		return false
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		incCounter(result, "skipped_unsafe")
		return false
	}
	probe := raw
	if len(probe) > 8192 {
		probe = probe[:8192]
	}
	if bytes.IndexByte(probe, 0) >= 0 {
		incCounter(result, "skipped_binary")
		return false
	}
	incCounter(result, "files_scanned")
	text := strings.ToValidUTF8(string(raw), "\uFFFD")
	lines := strings.Split(text, "\n")
	matches := result["matches"].([]map[string]any)
	for index, line := range lines {
		if !re.MatchString(line) {
			continue
		}
		line = strings.TrimSuffix(line, "\r")
		lineTruncated := false
		runes := []rune(line)
		if len(runes) > maxGrepLineRunes {
			line = string(runes[:maxGrepLineRunes])
			lineTruncated = true
		}
		matches = append(matches, map[string]any{
			"path":           relSlash,
			"line":           index + 1,
			"text":           line,
			"line_truncated": lineTruncated,
		})
		if len(matches) > maxMatches {
			result["matches"] = matches[:maxMatches]
			result["truncated"] = true
			result["count"] = maxMatches
			return true
		}
	}
	result["matches"] = matches
	return false
}

func (r *Registry) requireWorkspace(name string) (config.Workspace, string, error) {
	ws, ok := r.cfg.Workspace(name)
	if !ok {
		names := r.cfg.Names()
		return config.Workspace{}, "", fmt.Errorf("unknown workspace %q (available: %s)", name, strings.Join(names, ", "))
	}
	st, err := os.Stat(ws.Root)
	if err != nil || !st.IsDir() {
		return config.Workspace{}, "", fmt.Errorf("workspace %q directory does not exist: %s", name, ws.Root)
	}
	realRoot, err := security.RealRoot(ws.Root)
	if err != nil {
		return config.Workspace{}, "", fmt.Errorf("resolve workspace %q: %w", name, err)
	}
	return ws, realRoot, nil
}

func (r *Registry) workspaceRoot(name string) string {
	ws, ok := r.cfg.Workspace(name)
	if !ok {
		return ""
	}
	return ws.Root
}

func stringArg(args map[string]any, key string, required bool) (string, error) {
	value, present := args[key]
	if !present || value == nil {
		if required {
			return "", fmt.Errorf("%s is required", key)
		}
		return "", nil
	}
	text, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", key)
	}
	if required && strings.TrimSpace(text) == "" {
		return "", fmt.Errorf("%s must not be empty", key)
	}
	return text, nil
}

func boolArg(args map[string]any, key string, fallback bool) (bool, error) {
	value, present := args[key]
	if !present || value == nil {
		return fallback, nil
	}
	switch typed := value.(type) {
	case bool:
		return typed, nil
	case string:
		switch strings.ToLower(strings.TrimSpace(typed)) {
		case "1", "true", "yes", "on":
			return true, nil
		case "0", "false", "no", "off", "":
			return false, nil
		}
	}
	return false, fmt.Errorf("%s must be a boolean", key)
}

func intArg(args map[string]any, key string, fallback, lo, hi int) (int, error) {
	value, present := args[key]
	if !present || value == nil {
		return fallback, nil
	}
	var n int64
	switch typed := value.(type) {
	case float64:
		n = int64(typed)
		if float64(n) != typed {
			return 0, fmt.Errorf("%s must be an integer", key)
		}
	case int64:
		n = typed
	case int:
		n = int64(typed)
	case string:
		if _, err := fmt.Sscanf(strings.TrimSpace(typed), "%d", &n); err != nil {
			return 0, fmt.Errorf("%s must be an integer", key)
		}
	default:
		return 0, fmt.Errorf("%s must be an integer", key)
	}
	if n < int64(lo) || n > int64(hi) {
		return 0, fmt.Errorf("%s must be between %d and %d", key, lo, hi)
	}
	return int(n), nil
}

func atomicWrite(target string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create parent directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".tether-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if mode == 0 {
		mode = 0o644
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temporary file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary file: %w", err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("atomic rename: %w", err)
	}
	cleanup = false
	return nil
}

func detectLineEnding(content string) string {
	crlf, lf := 0, 0
	for i := 0; i < len(content); i++ {
		if content[i] != '\n' {
			continue
		}
		if i > 0 && content[i-1] == '\r' {
			crlf++
		} else {
			lf++
		}
	}
	if crlf >= lf && crlf > 0 {
		return "CRLF"
	}
	return "LF"
}

func normalizeLineEndings(content string) string {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	return strings.ReplaceAll(content, "\r", "\n")
}

func hasSkippedSegment(rel string) bool {
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		if skipDirNames[part] {
			return true
		}
	}
	return false
}

func matchGlob(relSlash, pattern string) bool {
	if runtime.GOOS == "windows" {
		relSlash = strings.ToLower(relSlash)
		pattern = strings.ToLower(pattern)
	}
	if !strings.Contains(pattern, "/") {
		ok, err := path.Match(pattern, path.Base(relSlash))
		return err == nil && ok
	}
	return matchSegments(strings.Split(relSlash, "/"), strings.Split(pattern, "/"))
}

func matchSegments(parts, patterns []string) bool {
	dp := make([][]bool, len(parts)+1)
	for i := range dp {
		dp[i] = make([]bool, len(patterns)+1)
	}
	dp[0][0] = true
	for i := 0; i <= len(parts); i++ {
		for j := 0; j <= len(patterns); j++ {
			if !dp[i][j] {
				continue
			}
			if j < len(patterns) && patterns[j] == "**" {
				dp[i][j+1] = true
				if i < len(parts) {
					dp[i+1][j] = true
				}
				continue
			}
			if i < len(parts) && j < len(patterns) {
				if ok, err := path.Match(patterns[j], parts[i]); err == nil && ok {
					dp[i+1][j+1] = true
				}
			}
		}
	}
	return dp[len(parts)][len(patterns)]
}

func incCounter(result map[string]any, key string) {
	if value, ok := result[key].(int); ok {
		result[key] = value + 1
	}
}

func truncated(result map[string]any) bool {
	value, _ := result["truncated"].(bool)
	return value
}

func statDir(root string) (bool, error) {
	st, err := os.Stat(root)
	if err != nil {
		return false, err
	}
	return st.IsDir(), nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
