/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/leoemaxie/spore/pkg/events"
)

type cliError struct {
	code     string
	message  string
	next     string
	exitCode int
}

func (e *cliError) Error() string {
	return e.message
}

func newCLIError(code, message, next string, exitCode int) error {
	return &cliError{code: code, message: message, next: next, exitCode: exitCode}
}

type formatFlags struct {
	jsonOut    bool
	jsonStream bool
}

func registerFormatFlags(fs *flag.FlagSet, f *formatFlags) {
	fs.BoolVar(&f.jsonOut, "json", false, "emit final result as JSON envelope")
	fs.BoolVar(&f.jsonStream, "json-stream", false, "emit NDJSON progress events and result")
}

func (f formatFlags) structured() bool {
	return f.jsonOut || f.jsonStream
}

func (f formatFlags) emitter(w io.Writer) *events.Emitter {
	return events.NewEmitter(w, f.jsonStream)
}

func writeResult(
	w io.Writer,
	f formatFlags,
	schema string,
	data any,
	human func(io.Writer),
) int {
	if f.structured() {
		if err := events.WriteResult(w, schema, data); err != nil {
			return 1
		}

		return 0
	}
	if human != nil {
		human(w)
	}

	return 0
}

func writeFailure(out, errOut io.Writer, f formatFlags, err error) int {
	code := "error"
	msg := err.Error()
	next := ""
	exitCode := 1
	var ce *cliError
	if errors.As(err, &ce) {
		code = ce.code
		msg = ce.message
		next = ce.next
		if ce.exitCode > 0 {
			exitCode = ce.exitCode
		}
	}
	if f.structured() {
		_ = events.WriteError(out, code, msg, next) //nolint:gosec // best-effort error output

		return exitCode
	}
	_, _ = fmt.Fprintf(errOut, "error: %s\n", msg)
	if next != "" {
		_, _ = fmt.Fprintf(errOut, "next: %s\n", next)
	}

	return exitCode
}

// parseInterspersed parses flags even when positional arguments precede them.
func parseInterspersed(fs *flag.FlagSet, args []string) error {
	reordered := reorderFlagArgs(fs, args)
	if err := fs.Parse(reordered); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}

	return nil
}

func reorderFlagArgs(fs *flag.FlagSet, args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			pos = append(pos, args[i+1:]...)

			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			pos = append(pos, arg)

			continue
		}
		flags = append(flags, arg)
		if !strings.Contains(arg, "=") && flagTakesValue(fs, arg) && i+1 < len(args) {
			i++
			flags = append(flags, args[i])
		}
	}

	return append(flags, pos...)
}

func flagTakesValue(fs *flag.FlagSet, arg string) bool {
	name := strings.TrimLeft(arg, "-")
	f := fs.Lookup(name)
	if f == nil {
		return false
	}
	type boolFlagger interface {
		IsBoolFlag() bool
	}
	if bf, ok := f.Value.(boolFlagger); ok && bf.IsBoolFlag() {
		return false
	}

	return true
}

func readBundleInput(useStdin bool, args []string, stdin io.Reader) ([]byte, error) {
	if useStdin {
		if len(args) > 0 {
			return nil, newCLIError(
				"invalid_args",
				"cannot specify both --stdin and a bundle path",
				"omit the file path when using --stdin",
				2,
			)
		}
		data, err := io.ReadAll(stdin)
		if err != nil {
			return nil, fmt.Errorf("read bundle from stdin: %w", err)
		}

		return data, nil
	}
	if len(args) != 1 {
		return nil, newCLIError(
			"invalid_args",
			"expected exactly one bundle file path (or --stdin)",
			"pass a .spore file path or --stdin",
			2,
		)
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		return nil, fmt.Errorf("read bundle %s: %w", args[0], err)
	}

	return data, nil
}
