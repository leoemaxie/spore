/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

// Package cli implements the spore command-line interface and subcommand routing.
package cli

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/leoemaxie/spore/internal/platform"
)

var (
	// Version is overridden at build time via -ldflags.
	Version = "dev"
	// Commit is overridden at build time via -ldflags.
	Commit = "none"
)

// IO bundles standard streams and environment hooks for testable CLI execution.
type IO struct {
	Stdin      io.Reader
	Stdout     io.Writer
	Stderr     io.Writer
	Getenv     func(string) string
	PromptPass func(prompt string) ([]byte, error)
}

// DefaultIO returns an IO bound to the current process stdio and environment.
func DefaultIO() IO {
	return IO{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
		Getenv: os.Getenv,
	}
}

// Run dispatches args to the requested subcommand and returns a process exit code.
func Run(ctx context.Context, args []string, ioStreams IO) int {
	ioStreams = normalizeIO(ioStreams)
	if len(args) == 0 {
		if platform.LaunchedWithoutTerminal() {
			return runUI(ctx, nil, ioStreams)
		}
		printUsage(ioStreams.Stdout)

		return 0
	}

	return dispatch(ctx, args[0], args[1:], ioStreams)
}

func dispatch(ctx context.Context, cmd string, rest []string, ioStreams IO) int {
	switch cmd {
	case "pack":
		return runPack(rest, ioStreams)
	case "unpack":
		return runUnpack(rest, ioStreams)
	case "inspect":
		return runInspect(rest, ioStreams)
	case "diff":
		return runDiff(rest, ioStreams)
	case "verify":
		return runVerify(rest, ioStreams)
	case "keygen":
		return runKeygen(rest, ioStreams)
	case "ui", "gui":
		return runUI(ctx, rest, ioStreams)
	default:
		return dispatchMeta(cmd, ioStreams)
	}
}

func dispatchMeta(cmd string, ioStreams IO) int {
	switch cmd {
	case "version", "-v", "--version":
		_, _ = fmt.Fprintf(ioStreams.Stdout, "spore %s (%s)\n", Version, Commit)

		return 0
	case "help", "-h", "--help":
		printUsage(ioStreams.Stdout)

		return 0
	default:
		_, _ = fmt.Fprintf(ioStreams.Stderr, "unknown command %q\n\n", cmd)
		printUsage(ioStreams.Stderr)

		return 2
	}
}

func normalizeIO(ioStreams IO) IO {
	if ioStreams.Stdin == nil {
		ioStreams.Stdin = os.Stdin
	}
	if ioStreams.Stdout == nil {
		ioStreams.Stdout = os.Stdout
	}
	if ioStreams.Stderr == nil {
		ioStreams.Stderr = os.Stderr
	}
	if ioStreams.Getenv == nil {
		ioStreams.Getenv = os.Getenv
	}

	return ioStreams
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `spore — move .env trees across machines with post-quantum encryption

Usage:
  spore pack <dir> [-o <file> | --stdout] [flags]
  spore unpack [<bundle> | --stdin] --dest <dir> [flags]
  spore inspect [<bundle> | --stdin] [--keys] [flags]
  spore diff [<bundle> | --stdin] --dest <dir> [--keys] [flags]
  spore verify [<bundle> | --stdin] [flags]
  spore keygen [-o <path>] [--force] [--json]
  spore ui [--no-open]
  spore version

Run "spore <command> --help" for command-specific flags.
`)
}
