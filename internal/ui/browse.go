/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package ui

import (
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
	target := strings.TrimSpace(raw)
	if target == "" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			target = home
		} else {
			target = "."
		}
	}

	return filepath.Abs(target)
}

func listBrowseEntries(dir string, onlyDirs bool) ([]browseEntry, error) {
	rawEntries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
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
