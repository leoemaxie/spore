//go:build !windows

/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package platform

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"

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
	if err := os.Chmod(path, privateFileMode); err != nil {
		return fmt.Errorf("chmod %s: %w", path, err)
	}

	return nil
}

// OpenBrowser opens a local loopback URL in the system default browser.
func OpenBrowser(ctx context.Context, rawURL string) error {
	if !strings.HasPrefix(rawURL, "http://127.0.0.1:") {
		return errors.New("refusing to open non-loopback URL")
	}
	bin := "xdg-open"
	if runtime.GOOS == "darwin" {
		bin = "open"
	}
	cmd := exec.CommandContext(ctx, bin, rawURL)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("launch browser: %w", err)
	}

	return nil
}
