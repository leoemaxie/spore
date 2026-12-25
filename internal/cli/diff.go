/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package cli

import (
	"flag"
	"fmt"
	"io"

	"github.com/leoemaxie/spore/internal/apply"
	"github.com/leoemaxie/spore/internal/bundle"
)

const schemaDiff = "spore.diff.v1"

type diffConfig struct {
	useStdin bool
	dest     string
	showKeys bool
	keys     openKeyFlags
	fmt      formatFlags
}

type diffSummary struct {
	New         int `json:"new"`
	Unchanged   int `json:"unchanged"`
	Conflict    int `json:"conflict"`
	MissingRepo int `json:"missing_repo"`
}

type diffResult struct {
	Dest    string           `json:"dest"`
	Items   []apply.DiffItem `json:"items"`
	Summary diffSummary      `json:"summary"`
}

func runDiff(args []string, ioStreams IO) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(ioStreams.Stderr)

	var cfg diffConfig
	fs.BoolVar(&cfg.useStdin, "stdin", false, "read encrypted bundle from stdin")
	fs.StringVar(&cfg.dest, "dest", ".", "destination workspace root")
	fs.BoolVar(&cfg.showKeys, "keys", false, "show per-key diff (+added, -removed, ~changed)")
	registerOpenKeyFlags(fs, &cfg.keys)
	registerFormatFlags(fs, &cfg.fmt)

	if err := parseInterspersed(fs, args); err != nil {
		return writeFailure(ioStreams.Stdout, ioStreams.Stderr, cfg.fmt, err)
	}
	res, err := executeDiff(cfg, fs.Args(), ioStreams)
	if err != nil {
		return writeFailure(ioStreams.Stdout, ioStreams.Stderr, cfg.fmt, err)
	}

	return writeResult(ioStreams.Stdout, cfg.fmt, schemaDiff, res, func(w io.Writer) {
		printDiffHuman(w, res)
	})
}

func executeDiff(cfg diffConfig, posArgs []string, ioStreams IO) (*diffResult, error) {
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
	items, err := apply.DiffWithOptions(cfg.dest, payload, cfg.showKeys)
	if err != nil {
		return nil, err
	}

	return &diffResult{
		Dest:    cfg.dest,
		Items:   items,
		Summary: summarizeDiff(items),
	}, nil
}

func summarizeDiff(items []apply.DiffItem) diffSummary {
	var s diffSummary
	for _, item := range items {
		switch item.Status {
		case apply.StatusNew:
			s.New++
		case apply.StatusUnchanged:
			s.Unchanged++
		case apply.StatusConflict:
			s.Conflict++
		case apply.StatusMissingRepo:
			s.MissingRepo++
		}
	}

	return s
}

func printDiffHuman(w io.Writer, res *diffResult) {
	for _, item := range res.Items {
		via := "tree"
		if item.MatchedByGit {
			via = "git"
		}
		_, _ = fmt.Fprintf(
			w, "[%-12s] (%s) %s -> %s\n",
			item.Status, via, item.RelPath, item.TargetPath,
		)
		printKeyDiff(w, item.KeyDiff)
	}
	_, _ = fmt.Fprintf(
		w,
		"Summary: new=%d unchanged=%d conflict=%d missing_repo=%d\n",
		res.Summary.New, res.Summary.Unchanged, res.Summary.Conflict, res.Summary.MissingRepo,
	)
}

func printKeyDiff(w io.Writer, kd *apply.KeyDiff) {
	if kd == nil {
		return
	}
	for _, k := range kd.Added {
		_, _ = fmt.Fprintf(w, "    +%s\n", k)
	}
	for _, k := range kd.Removed {
		_, _ = fmt.Fprintf(w, "    -%s\n", k)
	}
	for _, k := range kd.Changed {
		_, _ = fmt.Fprintf(w, "    ~%s\n", k)
	}
}
