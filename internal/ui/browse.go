/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package ui

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type browseReq struct {
	Path     string `json:"path"`
	OnlyDirs bool   `json:"only_dirs"`
}

type browseEntry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	IsDir bool   `json:"is_dir"`
}

func (s *Server) handleBrowse(w io.Writer, r *liteReq) {
	var req browseReq
	if len(r.body) > 0 {
		if err := decodeJSONBody(r, &req); err != nil {
			writeJSONError(w, statusBadRequest, err.Error())

			return
		}
	}
	dir, err := resolveBrowseDir(req.Path)
	if err != nil {
		writeJSONError(w, statusBadRequest, err.Error())

		return
	}
	entries, err := listBrowseEntries(dir, req.OnlyDirs)
	if err != nil {
		writeJSONError(w, statusBadRequest, err.Error())

		return
	}
	parent := filepath.Dir(dir)
	if parent == dir {
		parent = ""
	}
	writeJSON(w, statusOK, map[string]any{
		"ok":      true,
		"path":    dir,
		"parent":  parent,
		"entries": entries,
	})
}

func resolveBrowseDir(raw string) (string, error) {
	target := expandHomePrefix(strings.TrimSpace(raw))
	if target == "" {
		return fallbackHomeDir()
	}
	abs, err := filepath.Abs(target)
	if err != nil {
		return "", fmt.Errorf("resolve browse path: %w", err)
	}

	return nearestExistingDir(abs)
}

func expandHomePrefix(p string) string {
	if p != "~" && !strings.HasPrefix(p, "~/") && !strings.HasPrefix(p, `~\`) {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return p
	}
	if p == "~" {
		return home
	}

	return filepath.Join(home, p[2:])
}

func fallbackHomeDir() (string, error) {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		abs, absErr := filepath.Abs(home)
		if absErr != nil {
			return "", fmt.Errorf("resolve home dir: %w", absErr)
		}

		return abs, nil
	}

	abs, err := filepath.Abs(".")
	if err != nil {
		return "", fmt.Errorf("resolve working dir: %w", err)
	}

	return abs, nil
}

func nearestExistingDir(abs string) (string, error) {
	cur := abs
	for {
		info, err := os.Stat(cur)
		if err == nil && info.IsDir() {
			return cur, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return fallbackHomeDir()
		}
		cur = parent
	}
}

func listBrowseEntries(dir string, onlyDirs bool) ([]browseEntry, error) {
	rawEntries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read dir: %w", err)
	}
	out := make([]browseEntry, 0, len(rawEntries))
	for _, de := range rawEntries {
		if de.Type()&fs.ModeSymlink != 0 {
			continue
		}
		if onlyDirs && !de.IsDir() {
			continue
		}
		out = append(out, browseEntry{
			Name:  de.Name(),
			Path:  filepath.Join(dir, de.Name()),
			IsDir: de.IsDir(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}

		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})

	return out, nil
}
