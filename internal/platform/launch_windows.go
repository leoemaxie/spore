//go:build windows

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
	"strings"
	"syscall"
	"unsafe"
)

// LaunchedWithoutTerminal reports true when Windows spawned a fresh console
// solely for this process (e.g., double-click in Explorer).
func LaunchedWithoutTerminal() bool {
	if os.Getenv("SPORE_NO_UI") != "" || os.Getenv("CI") != "" {
		return false
	}
	if isPipedStdin() {
		return false
	}

	return consoleProcessCount() <= 1
}

func isPipedStdin() bool {
	info, err := os.Stdin.Stat()
	if err != nil {
		return false
	}

	return (info.Mode() & os.ModeNamedPipe) != 0
}

func consoleProcessCount() uint32 {
	kernel32 := syscall.NewLazyDLL("kernel32.dll")
	proc := kernel32.NewProc("GetConsoleProcessList")
	var pids [2]uint32
	n, _, _ := proc.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))

	return uint32(n)
}

func enforcePrivatePermissions(path string) error {
	// Windows ignores POSIX mode bits beyond read-only; Chmod keeps parity
	// while temp files inherit user-profile ACLs.
	return os.Chmod(path, privateFileMode)
}

// OpenBrowser opens a local loopback URL in the system default browser.
func OpenBrowser(ctx context.Context, rawURL string) error {
	if !strings.HasPrefix(rawURL, "http://127.0.0.1:") {
		return errors.New("refusing to open non-loopback URL")
	}
	cmd := exec.CommandContext(ctx, "rundll32", "url.dll,FileProtocolHandler", rawURL)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("launch browser: %w", err)
	}

	return nil
}
