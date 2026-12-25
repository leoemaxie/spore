/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

// Package anchor implements two-tier destination path resolution (canonical git
// remote priority, relative workspace tree fallback) with strict path jailing.
package anchor

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// ErrPathEscape is returned when a resolved path attempts to leave destRoot.
var ErrPathEscape = errors.New("resolved target escapes destination root")

// Entry captures the path and optional git anchor metadata of one packed file.
type Entry struct {
	RelPath    string
	GitRemote  string
	GitRelPath string
}

// Resolve maps an entry to a target path strictly confined within destRoot.
// Returns (targetPath, matchedByGitRemote, error).
func Resolve(destRoot string, repoIndex map[string]string, e Entry) (string, bool, error) {
	if e.GitRemote != "" && e.GitRelPath != "" {
		if repoDir, ok := repoIndex[e.GitRemote]; ok {
			target, err := safeJoin(destRoot, repoDir, e.GitRelPath)

			return target, true, err
		}
	}
	target, err := safeJoin(destRoot, destRoot, e.RelPath)

	return target, false, err
}

// IndexRepos walks root and maps canonical origin remotes to repo directories.
func IndexRepos(root string) (map[string]string, error) {
	index := make(map[string]string)
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve root: %w", err)
	}
	if _, err := os.Stat(absRoot); errors.Is(err, os.ErrNotExist) {
		return index, nil
	}
	err = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, walkErr error) error {
		return visitRepoDir(p, d, walkErr, index)
	})
	if err != nil {
		return nil, fmt.Errorf("index git repos: %w", err)
	}

	return index, nil
}

func visitRepoDir(p string, d fs.DirEntry, walkErr error, index map[string]string) error {
	if walkErr != nil {
		return nil //nolint:nilerr // unreadable subtrees are skipped during repo indexing
	}
	if d.Type()&fs.ModeSymlink != 0 || !d.IsDir() {
		return nil
	}
	if shouldSkipIndexDir(d.Name()) {
		return filepath.SkipDir
	}
	if remote := ReadOriginRemote(filepath.Join(p, ".git")); remote != "" {
		if _, exists := index[remote]; !exists {
			index[remote] = p
		}
	}

	return nil
}

// ReadOriginRemote parses .git/config and returns the canonical origin URL.
func ReadOriginRemote(gitDir string) string {
	cfgPath := filepath.Join(gitDir, "config")
	f, err := os.Open(cfgPath) //nolint:gosec // reads .git/config inside walked workspace
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }() //nolint:gosec // read-only file close

	inOrigin := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			inOrigin = line == `[remote "origin"]`

			continue
		}
		if !inOrigin {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "url" {
			return CanonicalRemote(v)
		}
	}

	return ""
}

// CanonicalRemote normalizes SSH and HTTPS git URLs to "host/owner/repo".
func CanonicalRemote(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimSuffix(s, ".git")
	for _, prefix := range []string{"https://", "http://", "ssh://"} {
		s = strings.TrimPrefix(s, prefix)
	}
	if at := strings.IndexByte(s, '@'); at >= 0 {
		s = s[at+1:]
	}
	if colon := strings.IndexByte(s, ':'); colon >= 0 && !strings.Contains(s[:colon], "/") {
		s = s[:colon] + "/" + s[colon+1:]
	}

	return strings.ToLower(strings.Trim(s, "/"))
}

func safeJoin(destRoot, baseDir, posixRel string) (string, error) {
	if posixRel == "" || strings.HasPrefix(posixRel, "/") || strings.Contains(posixRel, `\`) {
		return "", ErrPathEscape
	}
	if slices.Contains(strings.Split(posixRel, "/"), "..") {
		return "", ErrPathEscape
	}
	cleanRel := path.Clean("/" + posixRel)
	if cleanRel == "/" {
		return "", ErrPathEscape
	}
	candidate := filepath.Join(baseDir, filepath.FromSlash(strings.TrimPrefix(cleanRel, "/")))
	rel, err := filepath.Rel(filepath.Clean(destRoot), filepath.Clean(candidate))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", ErrPathEscape
	}

	return candidate, nil
}

func shouldSkipIndexDir(name string) bool {
	switch name {
	case ".git", "node_modules", "vendor", ".venv", "venv", "target", "dist", "build":
		return true
	default:
		return false
	}
}
