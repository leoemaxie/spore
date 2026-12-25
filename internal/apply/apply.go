/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package apply

import (
	"fmt"
	"os"
	"time"

	"github.com/leoemaxie/spore/internal/bundle"
	"github.com/leoemaxie/spore/internal/platform"
	"github.com/leoemaxie/spore/pkg/events"
	"github.com/leoemaxie/spore/pkg/manifest"
)

// Options configures restore execution behavior.
type Options struct {
	OnConflict  ConflictPolicy
	MissingRepo MissingRepoPolicy
	DryRun      bool
}

// Report summarizes the outcome of Apply without including any secret values.
type Report struct {
	Written   []string           `json:"written,omitempty"`
	Unchanged []string           `json:"unchanged,omitempty"`
	Skipped   []string           `json:"skipped,omitempty"`
	BackedUp  []string           `json:"backed_up,omitempty"`
	Staged    []bundle.InputFile `json:"-"`
	StagedCnt int                `json:"staged_count"`
}

// Apply restores bundle entries into destRoot honoring conflict and repo policies.
func Apply(
	destRoot string,
	p *bundle.Payload,
	opts Options,
	emit *events.Emitter,
) (*Report, error) {
	if opts.OnConflict == "" {
		opts.OnConflict = ConflictSkip
	}
	if opts.MissingRepo == "" {
		opts.MissingRepo = MissingRepoCreate
	}
	items, err := Diff(destRoot, p)
	if err != nil {
		return nil, err
	}
	rep := &Report{}
	for i, item := range items {
		f := p.Manifest.Files[i]
		blob := p.Blobs[f.BlobPath]
		if err := applyOne(item, f, blob, opts, rep, emit); err != nil {
			return nil, err
		}
	}
	rep.StagedCnt = len(rep.Staged)

	return rep, nil
}

func applyOne(
	item DiffItem,
	f manifest.FileEntry,
	blob []byte,
	opts Options,
	rep *Report,
	emit *events.Emitter,
) error {
	if item.Status == StatusMissingRepo {
		return handleMissingRepo(item, f, blob, opts, rep, emit)
	}
	if item.Status == StatusUnchanged {
		rep.Unchanged = append(rep.Unchanged, item.TargetPath)
		emit.Emit("apply.unchanged", map[string]any{"target": item.TargetPath})

		return nil
	}
	if item.Status == StatusConflict {
		return handleConflict(item, blob, opts, rep, emit)
	}

	return writeAndRecord(item.TargetPath, blob, opts.DryRun, rep, emit)
}

func handleMissingRepo(
	item DiffItem,
	f manifest.FileEntry,
	blob []byte,
	opts Options,
	rep *Report,
	emit *events.Emitter,
) error {
	switch opts.MissingRepo {
	case MissingRepoSkip:
		rep.Skipped = append(rep.Skipped, item.RelPath)
		emit.Emit("apply.skipped", map[string]any{
			"rel_path": item.RelPath,
			"reason":   "missing_repo",
		})

		return nil
	case MissingRepoStage:
		rep.Staged = append(rep.Staged, bundle.InputFile{
			RelPath:    f.RelPath,
			Data:       blob,
			GitRemote:  f.GitRemote,
			GitRelPath: f.GitRelPath,
			Keys:       f.Keys,
		})
		emit.Emit("apply.staged", map[string]any{
			"rel_path":   f.RelPath,
			"git_remote": f.GitRemote,
		})

		return nil
	default:
		return createIntoMissingRepo(item, f, blob, opts, rep, emit)
	}
}

func createIntoMissingRepo(
	item DiffItem,
	f manifest.FileEntry,
	blob []byte,
	opts Options,
	rep *Report,
	emit *events.Emitter,
) error {
	status, _, err := compareDisk(item.TargetPath, f.SHA256)
	if err != nil {
		return err
	}
	item.Status = status
	if status == StatusUnchanged {
		rep.Unchanged = append(rep.Unchanged, item.TargetPath)

		return nil
	}
	if status == StatusConflict {
		return handleConflict(item, blob, opts, rep, emit)
	}

	return writeAndRecord(item.TargetPath, blob, opts.DryRun, rep, emit)
}

func handleConflict(
	item DiffItem,
	blob []byte,
	opts Options,
	rep *Report,
	emit *events.Emitter,
) error {
	switch opts.OnConflict {
	case ConflictSkip:
		rep.Skipped = append(rep.Skipped, item.TargetPath)
		emit.Emit("apply.conflict", map[string]any{
			"target": item.TargetPath,
			"action": "skip",
		})

		return nil
	case ConflictBackup:
		if !opts.DryRun {
			existing, err := os.ReadFile(item.TargetPath)
			if err != nil {
				return fmt.Errorf("read conflict backup %s: %w", item.TargetPath, err)
			}
			bakPath := fmt.Sprintf("%s.bak.%d", item.TargetPath, time.Now().UTC().Unix())
			if err := platform.WriteFilePrivateAtomic(bakPath, existing); err != nil {
				return err
			}
			rep.BackedUp = append(rep.BackedUp, bakPath)
		}

		return writeAndRecord(item.TargetPath, blob, opts.DryRun, rep, emit)
	case ConflictOverwrite:
		return writeAndRecord(item.TargetPath, blob, opts.DryRun, rep, emit)
	default:
		return fmt.Errorf("unknown conflict policy %q", opts.OnConflict)
	}
}

func writeAndRecord(
	target string,
	blob []byte,
	dryRun bool,
	rep *Report,
	emit *events.Emitter,
) error {
	if !dryRun {
		if err := platform.WriteFilePrivateAtomic(target, blob); err != nil {
			return err
		}
	}
	rep.Written = append(rep.Written, target)
	emit.Emit("apply.written", map[string]any{"target": target, "dry_run": dryRun})

	return nil
}
