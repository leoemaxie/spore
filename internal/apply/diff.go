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
	ConflictSkip      ConflictPolicy = "skip"
	ConflictBackup    ConflictPolicy = "backup"
	ConflictOverwrite ConflictPolicy = "overwrite"
)

// MissingRepoPolicy controls behavior when a git-anchored repo is not cloned yet.
type MissingRepoPolicy string

const (
	MissingRepoCreate MissingRepoPolicy = "create"
	MissingRepoSkip   MissingRepoPolicy = "skip"
	MissingRepoStage  MissingRepoPolicy = "stage"
)

// DiffStatus classifies one bundle entry relative to the destination workspace.
type DiffStatus string

const (
	StatusNew         DiffStatus = "new"
	StatusUnchanged   DiffStatus = "unchanged"
	StatusConflict    DiffStatus = "conflict"
	StatusMissingRepo DiffStatus = "missing_repo"
)

// DiffItem describes the planned action for one entry without exposing secrets.
type DiffItem struct {
	RelPath      string     `json:"rel_path"`
	TargetPath   string     `json:"target_path"`
	GitRemote    string     `json:"git_remote,omitempty"`
	MatchedByGit bool       `json:"matched_by_git"`
	Status       DiffStatus `json:"status"`
}

// Diff compares a decrypted bundle payload against destRoot without writing.
func Diff(destRoot string, p *bundle.Payload) ([]DiffItem, error) {
	repos, err := anchor.IndexRepos(destRoot)
	if err != nil {
		return nil, err
	}
	items := make([]DiffItem, 0, len(p.Manifest.Files))
	for _, f := range p.Manifest.Files {
		item, err := classifyEntry(destRoot, repos, f)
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
	status, err := compareDisk(target, f.SHA256)
	if err != nil {
		return DiffItem{}, err
	}
	item.Status = status

	return item, nil
}

func compareDisk(target, wantSHA string) (DiffStatus, error) {
	data, err := os.ReadFile(target)
	if errors.Is(err, os.ErrNotExist) {
		return StatusNew, nil
	}
	if err != nil {
		return "", fmt.Errorf("read existing %s: %w", target, err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) == wantSHA {
		return StatusUnchanged, nil
	}

	return StatusConflict, nil
}
