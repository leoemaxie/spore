/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package cli

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/leoemaxie/spore/internal/bundle"
	"github.com/leoemaxie/spore/internal/platform"
	"github.com/leoemaxie/spore/internal/scan"
	"github.com/leoemaxie/spore/pkg/events"
)

const schemaPack = "spore.pack.v1"

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }

func (s *stringListFlag) Set(val string) error {
	for part := range strings.SplitSeq(val, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			*s = append(*s, trimmed)
		}
	}

	return nil
}

type packConfig struct {
	outPath          string
	toStdout         bool
	includeTemplates bool
	maxFileSize      int64
	excludes         stringListFlag
	includes         stringListFlag
	keys             sealKeyFlags
	fmt              formatFlags
}

type packResult struct {
	Count        int            `json:"count"`
	Bytes        int            `json:"bytes"`
	SkippedCount int            `json:"skipped_count"`
	Skipped      []scan.Skipped `json:"skipped,omitempty"`
	Mode         string         `json:"mode"`
	Output       string         `json:"output"`
}

func runPack(args []string, ioStreams IO) int {
	cfg, root, err := parsePackArgs(args, ioStreams.Stderr)
	metaOut := ioStreams.Stdout
	if cfg.toStdout {
		metaOut = ioStreams.Stderr
	}
	if err != nil {
		return writeFailure(metaOut, ioStreams.Stderr, cfg.fmt, err)
	}
	emit := cfg.fmt.emitter(metaOut)
	res, err := executePack(root, cfg, ioStreams, emit)
	if err != nil {
		return writeFailure(metaOut, ioStreams.Stderr, cfg.fmt, err)
	}

	return writeResult(metaOut, cfg.fmt, schemaPack, res, func(w io.Writer) {
		_, _ = fmt.Fprintf(
			w,
			"Packed %d .env file(s) (%d bytes, mode=%s) -> %s\n",
			res.Count, res.Bytes, res.Mode, res.Output,
		)
	})
}

func parsePackArgs(args []string, errOut io.Writer) (packConfig, string, error) {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var cfg packConfig
	fs.StringVar(&cfg.outPath, "o", "", "output .spore bundle file path")
	fs.BoolVar(&cfg.toStdout, "stdout", false, "write encrypted bundle bytes to stdout")
	fs.BoolVar(&cfg.includeTemplates, "include-templates", false, "include .env.example templates")
	fs.Int64Var(&cfg.maxFileSize, "max-file-size", scan.DefaultMaxFileSize, "max .env size bytes")
	fs.Var(&cfg.excludes, "exclude", "glob pattern to exclude (repeatable or comma-separated)")
	fs.Var(&cfg.includes, "include", "extra filename glob to include (e.g. *.tfvars)")
	registerSealKeyFlags(fs, &cfg.keys)
	registerFormatFlags(fs, &cfg.fmt)

	if err := parseInterspersed(fs, args); err != nil {
		return cfg, "", err
	}
	if cfg.toStdout && cfg.outPath != "" {
		return cfg, "", newCLIError(
			"invalid_args",
			"cannot specify both -o and --stdout",
			"choose either -o <file> or --stdout",
			2,
		)
	}
	if !cfg.toStdout && cfg.outPath == "" {
		return cfg, "", newCLIError(
			"invalid_args",
			"missing output destination",
			"pass -o <file.spore> or --stdout",
			2,
		)
	}
	root := "."
	if fs.NArg() > 1 {
		return cfg, "", newCLIError("invalid_args", "expected at most one directory path", "", 2)
	}
	if fs.NArg() == 1 {
		root = fs.Arg(0)
	}

	return cfg, root, nil
}

func executePack(
	root string,
	cfg packConfig,
	ioStreams IO,
	emit *events.Emitter,
) (*packResult, error) {
	scanRes, err := scan.Scan(root, scan.Options{
		IncludeTemplates: cfg.includeTemplates,
		MaxFileSize:      cfg.maxFileSize,
		Exclude:          cfg.excludes,
		Include:          cfg.includes,
	}, emit)
	if err != nil {
		return nil, err
	}
	inputs := make([]bundle.InputFile, 0, len(scanRes.Files))
	for _, f := range scanRes.Files {
		inputs = append(inputs, bundle.InputFile{
			RelPath:    f.RelPath,
			Data:       f.Data,
			GitRemote:  f.GitRemote,
			GitRelPath: f.GitRelPath,
			Keys:       f.Keys,
		})
	}
	plain, _, err := bundle.Pack(inputs)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	sealed, mode, err := sealPayload(plain, cfg.keys, ioStreams)
	if err != nil {
		return nil, err
	}
	outputName, err := writePackedBundle(cfg, sealed, ioStreams.Stdout)
	if err != nil {
		return nil, err
	}

	return &packResult{
		Count:        len(scanRes.Files),
		Bytes:        len(sealed),
		SkippedCount: len(scanRes.Skipped),
		Skipped:      scanRes.Skipped,
		Mode:         mode,
		Output:       outputName,
	}, nil
}

func writePackedBundle(cfg packConfig, sealed []byte, stdout io.Writer) (string, error) {
	if cfg.toStdout {
		if _, err := stdout.Write(sealed); err != nil {
			return "", fmt.Errorf("write bundle to stdout: %w", err)
		}

		return "stdout", nil
	}
	if err := platform.WriteFilePrivateAtomic(cfg.outPath, sealed); err != nil {
		return "", err
	}

	return cfg.outPath, nil
}
