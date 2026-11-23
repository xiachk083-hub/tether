//go:build !windows

package security

func platformIsReparsePoint(string) bool { return false }
