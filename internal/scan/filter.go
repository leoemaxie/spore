/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package scan

import (
	"bufio"
	"os"
	"path"
	"path/filepath"
	"strings"
)

func loadSporeIgnore(root string) []string {
	f, err := os.Open(filepath.Join(root, ".sporeignore")) //nolint:gosec // user ignore file
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }() //nolint:gosec // read-only file close

	var patterns []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		patterns = append(patterns, line)
	}

	return patterns
}

func shouldSkipDir(absRoot, dirPath, name string, excludes []string) bool {
	if dirPath == absRoot {
		return false
	}
	if isIgnoredDir(name) {
		return true
	}
	if len(excludes) == 0 {
		return false
	}
	rel, err := filepath.Rel(absRoot, dirPath)
	if err != nil {
		return false
	}

	return matchesAnyGlob(filepath.ToSlash(rel), name, excludes)
}

func matchesInclude(name string, includeTemplates bool, extra []string) bool {
	if isEnvFilename(name, includeTemplates) {
		return true
	}
	for _, pat := range extra {
		p := strings.TrimSpace(pat)
		if p == "" {
			continue
		}
		if ok, err := path.Match(p, name); err == nil && ok {
			return true
		}
	}

	return false
}

func matchesAnyGlob(posixRel, baseName string, patterns []string) bool {
	for _, raw := range patterns {
		pat := strings.TrimSpace(filepath.ToSlash(raw))
		if pat == "" {
			continue
		}
		if matchSinglePattern(posixRel, baseName, pat) {
			return true
		}
	}

	return false
}

func matchSinglePattern(posixRel, baseName, pat string) bool {
	if dirPat, ok := strings.CutSuffix(pat, "/"); ok {
		if posixRel == dirPat || strings.HasPrefix(posixRel, dirPat+"/") {
			return true
		}

		return baseName == dirPat
	}
	if !strings.Contains(pat, "/") {
		if ok, err := path.Match(pat, baseName); err == nil && ok {
			return true
		}
	}
	if ok, err := path.Match(pat, posixRel); err == nil && ok {
		return true
	}

	return false
}
