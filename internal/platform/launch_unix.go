//go:build !windows

/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package platform

import (
	"os"
	"runtime"

	"golang.org/x/term"
)

// LaunchedWithoutTerminal reports true when spore was opened from a desktop
// launcher without an attached TTY or piped stdin.
func LaunchedWithoutTerminal() bool {
	if os.Getenv("SPORE_NO_UI") != "" || os.Getenv("CI") != "" {
		return false
	}
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return false
	}
	info, err := os.Stdin.Stat()
	if err == nil && (info.Mode()&os.ModeNamedPipe) != 0 {
		return false
	}
	if runtime.GOOS == "darwin" {
		return true
	}

	return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
}

func enforcePrivatePermissions(path string) error {
	return os.Chmod(path, privateFileMode)
}
