/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package moltplugin

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

const (
	pluginName     = "spore"
	pluginPriority = 80
	pluginHomepage = "https://github.com/leoemaxie/spore"
	pendingBundle  = ".spore-pending.spore"
)

// Handler implements Molt's detect, collect, plan, and doctor methods for spore.
type Handler struct {
	Version  string
	LookPath func(string) (string, error)
	Getenv   func(string) string
	RunDiff  func(ctx context.Context, bundle, dest string, keyArgs []string) (DiffSummary, error)
}

// NewHandler returns a Handler wired to the local OS environment.
func NewHandler(version string) *Handler {
	if version == "" {
		version = "0.1.0"
	}

	return &Handler{
		Version:  version,
		LookPath: exec.LookPath,
		Getenv:   os.Getenv,
		RunDiff:  ExecDiff,
	}
}

// Info describes the spore plugin to Molt.
func (h *Handler) Info() Info {
	return Info{
		Name:         pluginName,
		Version:      h.Version,
		API:          APIVersion,
		Description:  "Encrypted .env trees managed by spore",
		Homepage:     pluginHomepage,
		Capabilities: []string{MethodDetect, MethodCollect, MethodPlan, MethodDoctor},
		Priority:     pluginPriority,
	}
}

// Detect reports whether spore or any .spore bundle is present on this machine.
func (h *Handler) Detect(_ context.Context, req Request) bool {
	if _, err := h.lookPath("spore"); err == nil {
		return true
	}

	return len(h.discoverBundles(req.Platform.Home)) > 0
}

// Collect records encrypted .spore bundles as secret items without copying
// their bytes into the Molt bundle.
func (h *Handler) Collect(_ context.Context, req Request) ([]Item, error) {
	bundles := h.discoverBundles(req.Platform.Home)
	destAttr := h.defaultDestAttr(req.Platform.Home)
	items := make([]Item, 0, len(bundles))

	for _, absPath := range bundles {
		sum, err := fileSHA256(absPath)
		if err != nil {
			return nil, err
		}
		base := filepath.Base(absPath)
		items = append(items, Item{
			ID:      "secret:" + pluginName + ":" + base,
			Kind:    "secret",
			Name:    base,
			Plugin:  pluginName,
			Include: true,
			Note:    "Encrypted .env bundle managed by spore; move the .spore file separately.",
			Attrs: map[string]string{
				"bundle": portableHome(absPath, req.Platform.Home),
				"dest":   destAttr,
				"sha256": sum,
			},
		})
	}

	return items, nil
}

func (h *Handler) discoverBundles(home string) []string {
	seen := map[string]bool{}
	var out []string

	if envPath := strings.TrimSpace(h.getenv("SPORE_BUNDLE")); envPath != "" {
		abs := filepath.Clean(expandHome(envPath, home))
		if fileExists(abs) {
			seen[abs] = true
			out = append(out, abs)
		}
	}
	if home == "" {
		return out
	}

	entries, err := os.ReadDir(filepath.Join(home, ".spore"))
	if err != nil {
		return out
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".spore") || name == pendingBundle {
			continue
		}
		abs := filepath.Clean(filepath.Join(home, ".spore", name))
		if !seen[abs] {
			seen[abs] = true
			out = append(out, abs)
		}
	}
	slices.Sort(out)

	return out
}

func (h *Handler) defaultDestAttr(home string) string {
	if d := strings.TrimSpace(h.getenv("SPORE_DEST")); d != "" {
		return portableHome(expandHome(d, home), home)
	}

	return "~"
}

func (h *Handler) lookPath(name string) (string, error) {
	if h.LookPath != nil {
		return h.LookPath(name)
	}

	p, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("look up %s: %w", name, err)
	}

	return p, nil
}

func (h *Handler) getenv(key string) string {
	if h.Getenv != nil {
		return h.Getenv(key)
	}

	return os.Getenv(key)
}

func (h *Handler) runDiff(
	ctx context.Context,
	bundle, dest string,
	keyArgs []string,
) (DiffSummary, error) {
	if h.RunDiff != nil {
		return h.RunDiff(ctx, bundle, dest, keyArgs)
	}

	return ExecDiff(ctx, bundle, dest, keyArgs)
}
