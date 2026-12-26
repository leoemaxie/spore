/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package moltplugin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// DiffSummary mirrors spore diff --json summary counters.
type DiffSummary struct {
	New         int `json:"new"`
	Unchanged   int `json:"unchanged"`
	Conflict    int `json:"conflict"`
	MissingRepo int `json:"missing_repo"`
}

// HasDrift reports whether restoring the bundle would write, conflict, or stage files.
func (s DiffSummary) HasDrift() bool {
	return s.New > 0 || s.Conflict > 0 || s.MissingRepo > 0
}

type diffEnvelope struct {
	OK   bool `json:"ok"`
	Data struct {
		Summary DiffSummary `json:"summary"`
	} `json:"data"`
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// ExecDiff runs "spore diff <bundle> --dest <dest> --json" with keyArgs.
func ExecDiff(
	ctx context.Context,
	bundlePath, destPath string,
	keyArgs []string,
) (DiffSummary, error) {
	args := make([]string, 0, 5+len(keyArgs))
	args = append(args, "diff", bundlePath, "--dest", destPath, "--json")
	args = append(args, keyArgs...)

	// #nosec G204 -- spore binary is fixed; args are validated paths and key flags.
	cmd := exec.CommandContext(ctx, "spore", args...)
	out, err := cmd.Output()
	if err != nil {
		return DiffSummary{}, fmt.Errorf("run spore diff: %w", err)
	}

	var env diffEnvelope
	if err := json.Unmarshal(out, &env); err != nil {
		return DiffSummary{}, fmt.Errorf("parse spore diff output: %w", err)
	}
	if !env.OK {
		msg := "spore diff failed"
		if env.Error != nil && env.Error.Message != "" {
			msg = env.Error.Message
		}

		return DiffSummary{}, fmt.Errorf("%s", msg)
	}

	return env.Data.Summary, nil
}

// resolveKeyArgs returns non-interactive key flags when available in env or ~/.spore.
func resolveKeyArgs(home string, getenv func(string) string) []string {
	if strings.TrimSpace(getenv("SPORE_KEY")) != "" {
		return []string{"--key-env", "SPORE_KEY"}
	}
	if getenv("SPORE_PASSPHRASE") != "" {
		return []string{"--passphrase-env", "SPORE_PASSPHRASE"}
	}
	idPath := strings.TrimSpace(getenv("SPORE_IDENTITY"))
	if idPath == "" && home != "" {
		idPath = filepath.Join(home, ".spore", "identity.key")
	}
	if idPath != "" && fileExists(idPath) {
		return []string{"--identity", idPath}
	}

	return nil
}

func fileSHA256(path string) (string, error) {
	// #nosec G304 -- path is resolved from user-configured ~/.spore or SPORE_BUNDLE.
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	defer func() { _ = f.Close() }() //nolint:gosec // read-only file close

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash %s: %w", path, err)
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

func fileExists(path string) bool {
	st, err := os.Stat(path)

	return err == nil && !st.IsDir()
}

func expandHome(p, home string) string {
	if p == "~" {
		return home
	}
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		return filepath.Join(home, filepath.FromSlash(rest))
	}

	return p
}

func portableHome(p, home string) string {
	if home == "" {
		return filepath.ToSlash(p)
	}
	rel, err := filepath.Rel(home, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return filepath.ToSlash(p)
	}
	if rel == "." {
		return "~"
	}

	return "~/" + filepath.ToSlash(rel)
}
