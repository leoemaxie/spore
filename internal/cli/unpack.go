/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package cli

import (
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"github.com/leoemaxie/spore/internal/apply"
	"github.com/leoemaxie/spore/internal/bundle"
	"github.com/leoemaxie/spore/internal/platform"
	"github.com/leoemaxie/spore/pkg/events"
)

const schemaUnpack = "spore.unpack.v1"

type unpackConfig struct {
	useStdin    bool
	dest        string
	onConflict  string
	missingRepo string
	stageOut    string
	dryRun      bool
	keys        openKeyFlags
	fmt         formatFlags
}

type unpackResult struct {
	Dest         string   `json:"dest"`
	DryRun       bool     `json:"dry_run"`
	Written      []string `json:"written,omitempty"`
	Unchanged    []string `json:"unchanged,omitempty"`
	Skipped      []string `json:"skipped,omitempty"`
	BackedUp     []string `json:"backed_up,omitempty"`
	StagedCount  int      `json:"staged_count"`
	StagedBundle string   `json:"staged_bundle,omitempty"`
}

func runUnpack(args []string, ioStreams IO) int {
	cfg, posArgs, err := parseUnpackArgs(args, ioStreams.Stderr)
	if err != nil {
		return writeFailure(ioStreams.Stdout, ioStreams.Stderr, cfg.fmt, err)
	}
	emit := cfg.fmt.emitter(ioStreams.Stdout)
	res, err := executeUnpack(cfg, posArgs, ioStreams, emit)
	if err != nil {
		return writeFailure(ioStreams.Stdout, ioStreams.Stderr, cfg.fmt, err)
	}

	return writeResult(ioStreams.Stdout, cfg.fmt, schemaUnpack, res, func(w io.Writer) {
		printUnpackHuman(w, res)
	})
}

func parseUnpackArgs(args []string, errOut io.Writer) (unpackConfig, []string, error) {
	fs := flag.NewFlagSet("unpack", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var cfg unpackConfig
	fs.BoolVar(&cfg.useStdin, "stdin", false, "read encrypted bundle from stdin")
	fs.StringVar(&cfg.dest, "dest", ".", "destination workspace root")
	fs.StringVar(&cfg.onConflict, "on-conflict", "skip", "conflict policy: skip|backup|overwrite")
	fs.StringVar(&cfg.missingRepo, "missing-repo", "create", "missing git repo: create|skip|stage")
	fs.StringVar(&cfg.stageOut, "stage-out", "", "path for encrypted staged bundle")
	fs.BoolVar(&cfg.dryRun, "dry-run", false, "preview restore without writing files")
	registerOpenKeyFlags(fs, &cfg.keys)
	registerFormatFlags(fs, &cfg.fmt)

	if err := parseInterspersed(fs, args); err != nil {
		return cfg, nil, err
	}
	if err := validateUnpackPolicies(cfg); err != nil {
		return cfg, nil, err
	}

	return cfg, fs.Args(), nil
}

func validateUnpackPolicies(cfg unpackConfig) error {
	switch apply.ConflictPolicy(cfg.onConflict) {
	case apply.ConflictSkip, apply.ConflictBackup, apply.ConflictOverwrite:
	default:
		return newCLIError(
			"invalid_args",
			fmt.Sprintf("invalid --on-conflict %q", cfg.onConflict),
			"use skip, backup, or overwrite",
			2,
		)
	}
	switch apply.MissingRepoPolicy(cfg.missingRepo) {
	case apply.MissingRepoCreate, apply.MissingRepoSkip, apply.MissingRepoStage:
	default:
		return newCLIError(
			"invalid_args",
			fmt.Sprintf("invalid --missing-repo %q", cfg.missingRepo),
			"use create, skip, or stage",
			2,
		)
	}

	return nil
}

func executeUnpack(
	cfg unpackConfig,
	posArgs []string,
	ioStreams IO,
	emit *events.Emitter,
) (*unpackResult, error) {
	raw, err := readBundleInput(cfg.useStdin, posArgs, ioStreams.Stdin)
	if err != nil {
		return nil, err
	}
	plain, mat, err := openPayload(raw, cfg.keys, ioStreams)
	if err != nil {
		return nil, err
	}
	defer mat.Clear()
	defer clear(plain)

	payload, err := bundle.Unpack(plain)
	if err != nil {
		return nil, err
	}
	rep, err := apply.Apply(cfg.dest, payload, apply.Options{
		OnConflict:  apply.ConflictPolicy(cfg.onConflict),
		MissingRepo: apply.MissingRepoPolicy(cfg.missingRepo),
		DryRun:      cfg.dryRun,
	}, emit)
	if err != nil {
		return nil, err
	}
	stagedPath, err := writeStagedBundle(cfg, rep.Staged, mat)
	if err != nil {
		return nil, err
	}

	return &unpackResult{
		Dest:         cfg.dest,
		DryRun:       cfg.dryRun,
		Written:      rep.Written,
		Unchanged:    rep.Unchanged,
		Skipped:      rep.Skipped,
		BackedUp:     rep.BackedUp,
		StagedCount:  rep.StagedCnt,
		StagedBundle: stagedPath,
	}, nil
}

func writeStagedBundle(
	cfg unpackConfig,
	staged []bundle.InputFile,
	mat *openMaterial,
) (string, error) {
	if len(staged) == 0 || cfg.dryRun {
		return "", nil
	}
	outPath := cfg.stageOut
	if outPath == "" {
		outPath = filepath.Join(cfg.dest, ".spore-pending.spore")
	}
	plain, _, err := bundle.Pack(staged)
	if err != nil {
		return "", err
	}
	defer clear(plain)

	sealed, err := mat.Reseal(plain)
	if err != nil {
		return "", err
	}
	if err := platform.WriteFilePrivateAtomic(outPath, sealed); err != nil {
		return "", err
	}

	return outPath, nil
}

func printUnpackHuman(w io.Writer, res *unpackResult) {
	prefix := "Restored"
	if res.DryRun {
		prefix = "Dry-run"
	}
	_, _ = fmt.Fprintf(
		w,
		"%s -> %s: written=%d unchanged=%d skipped=%d backed_up=%d staged=%d\n",
		prefix, res.Dest,
		len(res.Written), len(res.Unchanged), len(res.Skipped),
		len(res.BackedUp), res.StagedCount,
	)
	if res.StagedBundle != "" {
		_, _ = fmt.Fprintf(w, "Staged pending repos -> %s\n", res.StagedBundle)
	}
}
