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
	"time"

	"github.com/leoemaxie/spore/internal/bundle"
	"github.com/leoemaxie/spore/pkg/manifest"
)

const schemaInspect = "spore.inspect.v1"

type inspectConfig struct {
	useStdin bool
	showKeys bool
	keys     openKeyFlags
	fmt      formatFlags
}

type inspectFile struct {
	RelPath   string   `json:"rel_path"`
	Size      int64    `json:"size"`
	SHA256    string   `json:"sha256"`
	GitRemote string   `json:"git_remote,omitempty"`
	KeyCount  int      `json:"key_count"`
	Keys      []string `json:"keys,omitempty"`
}

type inspectResult struct {
	Schema    string        `json:"schema"`
	CreatedAt time.Time     `json:"created_at"`
	SourceOS  string        `json:"source_os"`
	Count     int           `json:"count"`
	Files     []inspectFile `json:"files"`
}

func runInspect(args []string, ioStreams IO) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(ioStreams.Stderr)

	var cfg inspectConfig
	fs.BoolVar(&cfg.useStdin, "stdin", false, "read encrypted bundle from stdin")
	fs.BoolVar(&cfg.showKeys, "keys", false, "include variable key names (never values)")
	registerOpenKeyFlags(fs, &cfg.keys)
	registerFormatFlags(fs, &cfg.fmt)

	if err := parseInterspersed(fs, args); err != nil {
		return writeFailure(ioStreams.Stdout, ioStreams.Stderr, cfg.fmt, err)
	}
	res, err := executeInspect(cfg, fs.Args(), ioStreams)
	if err != nil {
		return writeFailure(ioStreams.Stdout, ioStreams.Stderr, cfg.fmt, err)
	}

	return writeResult(ioStreams.Stdout, cfg.fmt, schemaInspect, res, func(w io.Writer) {
		printInspectHuman(w, res, cfg.showKeys)
	})
}

func executeInspect(cfg inspectConfig, posArgs []string, ioStreams IO) (*inspectResult, error) {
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

	return buildInspectResult(payload.Manifest, cfg.showKeys), nil
}

func buildInspectResult(m *manifest.Manifest, showKeys bool) *inspectResult {
	files := make([]inspectFile, 0, len(m.Files))
	for _, f := range m.Files {
		entry := inspectFile{
			RelPath:   f.RelPath,
			Size:      f.Size,
			SHA256:    f.SHA256,
			GitRemote: f.GitRemote,
			KeyCount:  f.KeyCount,
		}
		if showKeys {
			entry.Keys = f.Keys
		}
		files = append(files, entry)
	}

	return &inspectResult{
		Schema:    m.Schema,
		CreatedAt: m.CreatedAt,
		SourceOS:  m.SourceOS,
		Count:     len(files),
		Files:     files,
	}
}

func printInspectHuman(w io.Writer, res *inspectResult, showKeys bool) {
	_, _ = fmt.Fprintf(
		w,
		"Bundle: %s (created %s, os=%s, files=%d)\n",
		res.Schema, res.CreatedAt.Format(time.RFC3339), res.SourceOS, res.Count,
	)
	for _, f := range res.Files {
		remote := ""
		if f.GitRemote != "" {
			remote = " [" + f.GitRemote + "]"
		}
		_, _ = fmt.Fprintf(w, "  %s (%d B, %d keys)%s\n", f.RelPath, f.Size, f.KeyCount, remote)
		if showKeys && len(f.Keys) > 0 {
			_, _ = fmt.Fprintf(w, "    keys: %s\n", strings.Join(f.Keys, ", "))
		}
	}
}
