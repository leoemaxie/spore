/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

// Command molt-plugin-spore adapts spore to the Molt Plugin API v1 protocol.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/leoemaxie/spore/internal/moltplugin"
)

// Version is overridden at build time via -ldflags.
var Version = "0.1.0"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := moltplugin.Serve(ctx, os.Stdin, os.Stdout, moltplugin.NewHandler(Version))
	stop()
	if err != nil {
		os.Exit(1)
	}
}
