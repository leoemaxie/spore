/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package cli

import (
	"context"
	"flag"
	"fmt"

	"github.com/leoemaxie/spore/internal/platform"
	"github.com/leoemaxie/spore/internal/ui"
)

func runUI(ctx context.Context, args []string, ioStreams IO) int {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	fs.SetOutput(ioStreams.Stderr)

	var noOpen bool
	var addr string
	fs.BoolVar(&noOpen, "no-open", false, "do not launch the default web browser")
	fs.StringVar(&addr, "addr", "127.0.0.1:0", "loopback listen address")

	if err := parseInterspersed(fs, args); err != nil {
		_, _ = fmt.Fprintf(ioStreams.Stderr, "error: %v\n", err)

		return 2
	}
	srv, err := ui.Start(ctx, addr)
	if err != nil {
		_, _ = fmt.Fprintf(ioStreams.Stderr, "error: %v\n", err)

		return 1
	}
	url := srv.URL()
	_, _ = fmt.Fprintf(ioStreams.Stdout, "spore UI listening at %s\n", url)
	if !noOpen {
		if err := platform.OpenBrowser(ctx, url); err != nil {
			_, _ = fmt.Fprintf(ioStreams.Stderr, "warning: could not open browser: %v\n", err)
		}
	}
	if err := srv.Serve(); err != nil {
		_, _ = fmt.Fprintf(ioStreams.Stderr, "error: %v\n", err)

		return 1
	}

	return 0
}
