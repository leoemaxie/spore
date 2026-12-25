/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

// Package platform isolates all OS-specific behavior (terminal launch detection
// and private atomic file writes) behind explicit build tags.
package platform

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const (
	privateFileMode fs.FileMode = 0o600
	privateDirMode  fs.FileMode = 0o700
)

// ErrSymlinkTarget is returned when an operation would overwrite a symlink.
var ErrSymlinkTarget = errors.New("refusing to write through symlink target")

// WriteFilePrivateAtomic writes data to a sibling temp file with 0600 mode,
// fsyncs it, and atomically renames it into place. It refuses symlink targets.
func WriteFilePrivateAtomic(target string, data []byte) error {
	if err := rejectSymlinkTarget(target); err != nil {
		return err
	}
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, privateDirMode); err != nil {
		return fmt.Errorf("create parent dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".spore.tmp.*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	if err := writeSyncClose(tmp, data); err != nil {
		_ = os.Remove(tmpPath) //nolint:gosec // best-effort cleanup after write error

		return err
	}
	if err := enforcePrivatePermissions(tmpPath); err != nil {
		_ = os.Remove(tmpPath) //nolint:gosec // best-effort cleanup after chmod error

		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath) //nolint:gosec // best-effort cleanup after rename error

		return fmt.Errorf("atomic rename: %w", err)
	}

	return nil
}

func rejectSymlinkTarget(target string) error {
	info, err := os.Lstat(target)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat target: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", ErrSymlinkTarget, target)
	}

	return nil
}

func writeSyncClose(f *os.File, data []byte) error {
	if err := f.Chmod(privateFileMode); err != nil {
		_ = f.Close() //nolint:gosec // best-effort close after chmod error

		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close() //nolint:gosec // best-effort close after write error

		return fmt.Errorf("write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close() //nolint:gosec // best-effort close after sync error

		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}

	return nil
}
