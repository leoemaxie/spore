/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

// Package scan discovers .env* files across a workspace while enforcing ignore
// defaults, symlink refusal, binary/size guards, and git-remote capture.
package scan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/leoemaxie/spore/internal/anchor"
	"github.com/leoemaxie/spore/pkg/events"
	"github.com/leoemaxie/spore/pkg/manifest"
)

// DefaultMaxFileSize caps individual .env files to prevent sweeping binaries.
const DefaultMaxFileSize int64 = 512 * 1024

// Options configures workspace scanning behavior.
type Options struct {
	IncludeTemplates bool
	MaxFileSize      int64
	Exclude          []string
	Include          []string
}

// FoundFile holds a scanned .env file's verbatim bytes and metadata.
type FoundFile struct {
	RelPath    string
	AbsPath    string
	Data       []byte
	SHA256     string
	GitRemote  string
	GitRelPath string
	Keys       []string
}

// Skipped records a candidate file skipped by a safety guardrail.
type Skipped struct {
	RelPath string `json:"rel_path"`
	Reason  string `json:"reason"`
}

// Result contains all discovered .env files and guardrail skip records.
type Result struct {
	Root    string
	Files   []FoundFile
	Skipped []Skipped
}

// Scan walks root recursively and returns matching .env* files in sorted order.
func Scan(root string, opts Options, emit *events.Emitter) (*Result, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve scan root: %w", err)
	}
	if opts.MaxFileSize <= 0 {
		opts.MaxFileSize = DefaultMaxFileSize
	}
	opts.Exclude = append(loadSporeIgnore(absRoot), opts.Exclude...)
	res := &Result{Root: absRoot}
	repoCache := make(map[string]repoMeta)

	err = filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fmt.Errorf("walk %s: %w", p, walkErr)
		}

		return visitEntry(absRoot, p, d, opts, repoCache, res, emit)
	})
	if err != nil {
		return nil, fmt.Errorf("scan workspace: %w", err)
	}
	sort.Slice(res.Files, func(i, j int) bool {
		return res.Files[i].RelPath < res.Files[j].RelPath
	})

	return res, nil
}

type repoMeta struct {
	root   string
	remote string
}

func visitEntry(
	absRoot, p string,
	d fs.DirEntry,
	opts Options,
	cache map[string]repoMeta,
	res *Result,
	emit *events.Emitter,
) error {
	if d.IsDir() {
		if shouldSkipDir(absRoot, p, d.Name(), opts.Exclude) {
			return filepath.SkipDir
		}

		return nil
	}
	if !matchesInclude(d.Name(), opts.IncludeTemplates, opts.Include) {
		return nil
	}
	rel, err := filepath.Rel(absRoot, p)
	if err != nil {
		return fmt.Errorf("relative path: %w", err)
	}
	posixRel := filepath.ToSlash(rel)
	if matchesAnyGlob(posixRel, d.Name(), opts.Exclude) {
		res.Skipped = append(res.Skipped, Skipped{RelPath: posixRel, Reason: "excluded"})

		return nil
	}
	if d.Type()&fs.ModeSymlink != 0 {
		res.Skipped = append(res.Skipped, Skipped{RelPath: posixRel, Reason: "symlink"})

		return nil
	}

	return readCandidate(absRoot, p, posixRel, opts.MaxFileSize, cache, res, emit)
}

func readCandidate(
	absRoot, absPath, posixRel string,
	maxBytes int64,
	cache map[string]repoMeta,
	res *Result,
	emit *events.Emitter,
) error {
	info, err := os.Lstat(absPath)
	if err != nil {
		return fmt.Errorf("stat %s: %w", posixRel, err)
	}
	if info.Size() > maxBytes {
		res.Skipped = append(res.Skipped, Skipped{RelPath: posixRel, Reason: "too_large"})

		return nil
	}
	data, err := os.ReadFile(absPath) //nolint:gosec // reads .env files under walked root
	if err != nil {
		return fmt.Errorf("read %s: %w", posixRel, err)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		res.Skipped = append(res.Skipped, Skipped{RelPath: posixRel, Reason: "binary_nul"})

		return nil
	}
	sum := sha256.Sum256(data)
	gitRemote, gitRel := findRepoMeta(absRoot, absPath, cache)
	found := FoundFile{
		RelPath:    posixRel,
		AbsPath:    absPath,
		Data:       data,
		SHA256:     hex.EncodeToString(sum[:]),
		GitRemote:  gitRemote,
		GitRelPath: gitRel,
		Keys:       manifest.ExtractKeyNames(data),
	}
	res.Files = append(res.Files, found)
	emit.Emit("scan.found", map[string]any{
		"rel_path":   found.RelPath,
		"git_remote": found.GitRemote,
		"key_count":  len(found.Keys),
	})

	return nil
}

func findRepoMeta(absRoot, filePath string, cache map[string]repoMeta) (string, string) {
	dir := filepath.Dir(filePath)
	for {
		if m, ok := cache[dir]; ok {
			return formatRepoRel(m, filePath)
		}
		if remote := anchor.ReadOriginRemote(filepath.Join(dir, ".git")); remote != "" {
			m := repoMeta{root: dir, remote: remote}
			cache[dir] = m

			return formatRepoRel(m, filePath)
		}
		if dir == absRoot {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	cache[filepath.Dir(filePath)] = repoMeta{}

	return "", ""
}

func formatRepoRel(m repoMeta, filePath string) (string, string) {
	if m.remote == "" {
		return "", ""
	}
	rel, err := filepath.Rel(m.root, filePath)
	if err != nil {
		return "", ""
	}

	return m.remote, filepath.ToSlash(rel)
}

func isEnvFilename(name string, includeTemplates bool) bool {
	if name != ".env" && !strings.HasPrefix(name, ".env.") {
		return false
	}
	if includeTemplates {
		return true
	}
	switch strings.ToLower(name) {
	case ".env.example", ".env.sample", ".env.template", ".env.dist", ".env.schema":
		return false
	default:
		return true
	}
}

func isIgnoredDir(name string) bool {
	switch name {
	case ".git", "node_modules", "vendor", ".venv", "venv",
		"target", "dist", "build", ".next", ".svelte-kit",
		"__pycache__", ".terraform", ".cache":
		return true
	default:
		return false
	}
}
