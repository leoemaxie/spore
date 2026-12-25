/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

// Package apply computes destination diffs and safely restores .env files with
// two-tier path anchoring, atomic 0600 writes, backups, and pending staging.
package apply

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"

	"github.com/leoemaxie/spore/internal/anchor"
	"github.com/leoemaxie/spore/internal/bundle"
	"github.com/leoemaxie/spore/pkg/manifest"
)

// ConflictPolicy controls behavior when a destination .env differs on disk.
type ConflictPolicy string

const (
	// ConflictSkip keeps existing destination files untouched.
	ConflictSkip ConflictPolicy = "skip"
	// ConflictBackup saves existing files before replacing them.
	ConflictBackup ConflictPolicy = "backup"
	// ConflictOverwrite replaces existing files in place.
	ConflictOverwrite ConflictPolicy = "overwrite"
)

// MissingRepoPolicy controls behavior when a git-anchored repo is not cloned yet.
type MissingRepoPolicy string

const (
	// MissingRepoCreate creates missing repository directories at the relative path.
	MissingRepoCreate MissingRepoPolicy = "create"
	// MissingRepoSkip leaves files for uncloned repositories unwritten.
	MissingRepoSkip MissingRepoPolicy = "skip"
	// MissingRepoStage stages files for uncloned repositories in a pending bundle.
	MissingRepoStage MissingRepoPolicy = "stage"
)

// DiffStatus classifies one bundle entry relative to the destination workspace.
type DiffStatus string

const (
	// StatusNew indicates the target file does not yet exist on disk.
	StatusNew DiffStatus = "new"
	// StatusUnchanged indicates disk contents match the bundle byte-for-byte.
	StatusUnchanged DiffStatus = "unchanged"
	// StatusConflict indicates disk contents differ from the bundle.
	StatusConflict DiffStatus = "conflict"
	// StatusMissingRepo indicates the entry's git remote is not cloned locally.
	StatusMissingRepo DiffStatus = "missing_repo"
)

// DiffItem describes the planned action for one entry without exposing secrets.
type DiffItem struct {
	RelPath      string     `json:"rel_path"`
	TargetPath   string     `json:"target_path"`
	GitRemote    string     `json:"git_remote,omitempty"`
	MatchedByGit bool       `json:"matched_by_git"`
	Status       DiffStatus `json:"status"`
	KeyDiff      *KeyDiff   `json:"key_diff,omitempty"`
}

// Diff compares a decrypted bundle payload against destRoot without writing.
func Diff(destRoot string, p *bundle.Payload) ([]DiffItem, error) {
	return DiffWithOptions(destRoot, p, false)
}

// DiffWithOptions compares a decrypted bundle payload against destRoot,
// optionally computing per-key SHA-256 diffs without exposing secret values.
func DiffWithOptions(destRoot string, p *bundle.Payload, includeKeys bool) ([]DiffItem, error) {
	repos, err := anchor.IndexRepos(destRoot)
	if err != nil {
		return nil, err
	}
	items := make([]DiffItem, 0, len(p.Manifest.Files))
	for _, f := range p.Manifest.Files {
		var blob []byte
		if includeKeys {
			blob = p.Blobs[f.BlobPath]
		}
		item, err := classifyEntry(destRoot, repos, f, blob, includeKeys)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}

	return items, nil
}

func classifyEntry(
	destRoot string,
	repos map[string]string,
	f manifest.FileEntry,
	bundleBlob []byte,
	includeKeys bool,
) (DiffItem, error) {
	target, byGit, err := anchor.Resolve(destRoot, repos, anchor.Entry{
		RelPath:    f.RelPath,
		GitRemote:  f.GitRemote,
		GitRelPath: f.GitRelPath,
	})
	if err != nil {
		return DiffItem{}, err
	}
	item := DiffItem{
		RelPath:      f.RelPath,
		TargetPath:   target,
		GitRemote:    f.GitRemote,
		MatchedByGit: byGit,
	}
	if f.GitRemote != "" && !byGit {
		item.Status = StatusMissingRepo

		return item, nil
	}
	status, diskData, err := compareDisk(target, f.SHA256)
	if err != nil {
		return DiffItem{}, err
	}
	item.Status = status
	if includeKeys && (status == StatusConflict || status == StatusNew) {
		item.KeyDiff = ComputeKeyDiff(diskData, bundleBlob)
	}

	return item, nil
}

func compareDisk(target, wantSHA string) (DiffStatus, []byte, error) {
	data, err := os.ReadFile(target) //nolint:gosec // target is path-jailed by anchor.Resolve
	if errors.Is(err, os.ErrNotExist) {
		return StatusNew, nil, nil
	}
	if err != nil {
		return "", nil, fmt.Errorf("read existing %s: %w", target, err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) == wantSHA {
		return StatusUnchanged, nil, nil
	}

	return StatusConflict, data, nil
}
