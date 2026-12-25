/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package cli

import (
	"flag"
	"fmt"
	"io"

	"github.com/leoemaxie/spore/internal/bundle"
	"github.com/leoemaxie/spore/pkg/envelope"
)

const schemaVerify = "spore.verify.v1"

type verifyConfig struct {
	useStdin bool
	keys     openKeyFlags
	fmt      formatFlags
}

type verifyResult struct {
	Verified   bool   `json:"verified"`
	Schema     string `json:"schema"`
	Mode       string `json:"mode"`
	FileCount  int    `json:"file_count"`
	TotalBytes int64  `json:"total_bytes"`
}

func runVerify(args []string, ioStreams IO) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(ioStreams.Stderr)

	var cfg verifyConfig
	fs.BoolVar(&cfg.useStdin, "stdin", false, "read encrypted bundle from stdin")
	registerOpenKeyFlags(fs, &cfg.keys)
	registerFormatFlags(fs, &cfg.fmt)

	if err := parseInterspersed(fs, args); err != nil {
		return writeFailure(ioStreams.Stdout, ioStreams.Stderr, cfg.fmt, err)
	}
	res, err := executeVerify(cfg, fs.Args(), ioStreams)
	if err != nil {
		return writeFailure(ioStreams.Stdout, ioStreams.Stderr, cfg.fmt, err)
	}

	return writeResult(ioStreams.Stdout, cfg.fmt, schemaVerify, res, func(w io.Writer) {
		_, _ = fmt.Fprintf(
			w,
			"Verified %d file(s) (%d bytes, mode=%s, schema=%s)\n",
			res.FileCount, res.TotalBytes, res.Mode, res.Schema,
		)
	})
}

func executeVerify(cfg verifyConfig, posArgs []string, ioStreams IO) (*verifyResult, error) {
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
		return nil, newCLIError("verify_failed", err.Error(), "bundle archive is corrupted", 1)
	}
	var total int64
	for _, f := range payload.Manifest.Files {
		total += f.Size
	}

	return &verifyResult{
		Verified:   true,
		Schema:     payload.Manifest.Schema,
		Mode:       keyModeName(mat.mode),
		FileCount:  len(payload.Manifest.Files),
		TotalBytes: total,
	}, nil
}

func keyModeName(mode byte) string {
	switch mode {
	case envelope.ModePassphrase:
		return "passphrase"
	case envelope.ModeHybridPQ:
		return "hybrid_pq"
	case envelope.ModeRawKey:
		return "raw_key"
	default:
		return "unknown"
	}
}
