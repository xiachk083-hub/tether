//go:build !windows

package tools

func processAlive(int) bool { return false }
