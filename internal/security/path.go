// Package security contains tether's path sandbox and command guard rails.
//
// Path handling is deliberately paranoid on Windows: Go's filepath.EvalSymlinks
// does not resolve NTFS junctions, so evalPath resolves every reparse point
// component itself and then verifies the final real path is inside the
// workspace's real root.
package security

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
)

var sensitiveSegmentPatterns = []string{
	".env",
	".env.*",
	"*.pem",
	"*.key",
	"*.p12",
	"*.pfx",
	"id_rsa*",
	"id_ed25519*",
	"*oauth*.json",
	"*secret*",
	"*credential*",
	"*token*.json",
}

// IsSensitive reports whether a workspace-relative path is on the sensitive
// file blacklist. Matching is case-insensitive and checks every path segment.
func IsSensitive(rel string) bool {
	rel = filepath.ToSlash(strings.TrimSpace(rel))
	if rel == "" || rel == "." {
		return false
	}
	low := strings.ToLower(rel)
	low = strings.TrimPrefix(low, "./")
	if low == ".git/config" || strings.HasSuffix(low, "/.git/config") {
		return true
	}
	for _, part := range strings.Split(low, "/") {
		if part == "" || part == "." {
			continue
		}
		if part == ".env" {
			return true
		}
		for _, pattern := range sensitiveSegmentPatterns {
			if ok, _ := path.Match(strings.ToLower(pattern), part); ok {
				return true
			}
		}
	}
	return false
}

// ValidateRel validates a remote-supplied workspace-relative file path and
// returns a clean slash-separated relative path.
func ValidateRel(rel string) (string, error) {
	if strings.TrimSpace(rel) == "" {
		return "", fmt.Errorf("rel_path is required")
	}
	if strings.ContainsRune(rel, 0) {
		return "", fmt.Errorf("rel_path must not contain NUL")
	}
	s := strings.ReplaceAll(rel, `\`, "/")
	if strings.HasPrefix(s, "/") {
		return "", fmt.Errorf("rel_path must be relative (absolute paths and UNC are forbidden)")
	}
	if filepath.IsAbs(rel) {
		return "", fmt.Errorf("rel_path must be relative (absolute paths are forbidden)")
	}
	if len(s) >= 2 && s[1] == ':' {
		return "", fmt.Errorf("rel_path must not contain a drive letter")
	}
	if strings.Contains(s, ":") {
		return "", fmt.Errorf("rel_path must not contain ':' (drive or alternate data stream)")
	}
	parts := make([]string, 0, 8)
	for _, part := range strings.Split(s, "/") {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return "", fmt.Errorf("rel_path must not contain '..' path traversal")
		}
		if err := validateWindowsSegment(part); err != nil {
			return "", err
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return "", fmt.Errorf("rel_path must not be the workspace root")
	}
	return strings.Join(parts, "/"), nil
}

// NormalizeGlob validates a workspace-relative glob pattern (which may contain
// wildcards) while applying the same traversal rules as ValidateRel.
func NormalizeGlob(pattern string) (string, error) {
	if strings.TrimSpace(pattern) == "" {
		return "", fmt.Errorf("pattern is required")
	}
	if strings.ContainsRune(pattern, 0) {
		return "", fmt.Errorf("pattern must not contain NUL")
	}
	s := strings.ReplaceAll(pattern, `\`, "/")
	if strings.HasPrefix(s, "/") || filepath.IsAbs(pattern) {
		return "", fmt.Errorf("pattern must be relative (absolute paths and UNC are forbidden)")
	}
	if len(s) >= 2 && s[1] == ':' {
		return "", fmt.Errorf("pattern must not contain a drive letter")
	}
	if strings.Contains(s, ":") {
		return "", fmt.Errorf("pattern must not contain ':'")
	}
	parts := make([]string, 0, 8)
	for _, part := range strings.Split(s, "/") {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return "", fmt.Errorf("pattern must not contain '..' path traversal")
		}
		if err := validateWindowsSegment(part); err != nil {
			return "", err
		}
		parts = append(parts, part)
	}
	if len(parts) == 0 {
		return "", fmt.Errorf("pattern must not be empty")
	}
	return strings.Join(parts, "/"), nil
}

// validateWindowsSegment rejects aliases that Windows silently normalizes and
// device names that can escape ordinary file semantics.
func validateWindowsSegment(part string) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
		return fmt.Errorf("path segment %q ends with a dot or space", part)
	}
	base := part
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	upper := strings.ToUpper(strings.TrimSpace(base))
	switch upper {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return fmt.Errorf("path segment %q is a reserved Windows device name", part)
	}
	return nil
}

// Resolve resolves a workspace-relative path to a real absolute path and
// enforces containment in the workspace root. When write is true, symlink or
// junction components are rejected outright.
func Resolve(root, rel string, write bool) (target string, cleanRel string, err error) {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return "", "", fmt.Errorf("absolute workspace root: %w", err)
	}
	rootReal, err := evalPath(rootAbs)
	if err != nil {
		return "", "", fmt.Errorf("resolve workspace root: %w", err)
	}
	cleanRel, err = ValidateRel(rel)
	if err != nil {
		return "", "", err
	}
	if IsSensitive(cleanRel) {
		return "", "", fmt.Errorf("refusing sensitive path: %s", cleanRel)
	}

	target = filepath.Join(rootReal, filepath.FromSlash(cleanRel))
	base, suffix, err := nearestExisting(target)
	if err != nil {
		return "", "", err
	}
	baseReal, err := evalPath(base)
	if err != nil {
		return "", "", fmt.Errorf("resolve path %s: %w", cleanRel, err)
	}
	realTarget := baseReal
	for _, part := range suffix {
		realTarget = filepath.Join(realTarget, part)
	}
	if !within(rootReal, realTarget) {
		return "", "", fmt.Errorf("rel_path resolves outside the workspace: %s", cleanRel)
	}
	resolvedRel, relErr := filepath.Rel(rootReal, realTarget)
	if relErr == nil {
		resolvedClean, cleanErr := ValidateRel(filepath.ToSlash(resolvedRel))
		if cleanErr == nil && IsSensitive(resolvedClean) {
			return "", "", fmt.Errorf("refusing sensitive path: %s", cleanRel)
		}
	}

	if write {
		cur := rootAbs
		for _, part := range strings.Split(cleanRel, "/") {
			cur = filepath.Join(cur, part)
			if _, statErr := os.Lstat(cur); statErr == nil && IsLinkLike(cur) {
				return "", "", fmt.Errorf("refusing to write through a symlink/junction: %s", cleanRel)
			}
		}
	}
	return realTarget, cleanRel, nil
}

// RealRoot returns the resolved absolute workspace root.
func RealRoot(root string) (string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	return evalPath(abs)
}

func within(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil || filepath.IsAbs(rel) {
		return false
	}
	if rel == "." {
		return true
	}
	sep := string(filepath.Separator)
	return rel != ".." && !strings.HasPrefix(rel, ".."+sep)
}

func nearestExisting(target string) (base string, suffix []string, err error) {
	cur := filepath.Clean(target)
	for {
		if _, statErr := os.Lstat(cur); statErr == nil {
			return cur, suffix, nil
		} else if !os.IsNotExist(statErr) {
			return "", nil, fmt.Errorf("stat %s: %w", cur, statErr)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", nil, fmt.Errorf("no existing ancestor for %s", target)
		}
		suffix = append([]string{filepath.Base(cur)}, suffix...)
		cur = parent
	}
}

// evalPath resolves symlinks and NTFS reparse points (junctions) component by
// component. It returns a cleaned absolute path. Nonexistent trailing
// components are allowed and appended unchanged.
func evalPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	current := filepath.Clean(abs)
	for depth := 0; depth < 64; depth++ {
		vol := filepath.VolumeName(current)
		rest := strings.TrimPrefix(current, vol)
		rest = strings.TrimLeft(rest, `\/`)
		parts := []string{}
		if rest != "" {
			parts = strings.FieldsFunc(rest, func(r rune) bool { return r == '\\' || r == '/' })
		}
		prefix := vol
		if prefix == "" {
			prefix = string(filepath.Separator)
		} else if !strings.HasSuffix(prefix, `\`) && !strings.HasSuffix(prefix, "/") {
			prefix += string(filepath.Separator)
		}
		cur := prefix
		resolved := false
		for i, part := range parts {
			next := filepath.Join(cur, part)
			fi, statErr := os.Lstat(next)
			if statErr != nil {
				if os.IsNotExist(statErr) {
					tail := append([]string{cur}, parts[i:]...)
					return filepath.Clean(filepath.Join(tail...)), nil
				}
				return "", statErr
			}
			if fi.Mode()&os.ModeSymlink != 0 || isReparsePoint(next) {
				linkTarget, readErr := os.Readlink(next)
				if readErr != nil {
					return "", fmt.Errorf("read link %s: %w", next, readErr)
				}
				if !filepath.IsAbs(linkTarget) {
					linkTarget = filepath.Join(filepath.Dir(next), linkTarget)
				}
				if i+1 < len(parts) {
					linkTarget = filepath.Join(linkTarget, filepath.Join(parts[i+1:]...))
				}
				current = filepath.Clean(linkTarget)
				resolved = true
				break
			}
			cur = next
		}
		if !resolved {
			return filepath.Clean(cur), nil
		}
	}
	return "", fmt.Errorf("too many levels of symlinks/junctions resolving %s", p)
}

// IsLinkLike reports whether path itself is a symlink or NTFS reparse point.
func IsLinkLike(path string) bool {
	fi, err := os.Lstat(path)
	if err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return true
	}
	return isReparsePoint(path)
}

func isReparsePoint(path string) bool { return platformIsReparsePoint(path) }
