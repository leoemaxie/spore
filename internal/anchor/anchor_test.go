/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package anchor_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/leoemaxie/spore/internal/anchor"
)

func TestCanonicalRemoteNormalization(t *testing.T) {
	t.Parallel()

	cases := []string{
		"git@github.com:LeoEmaxie/Spore.git",
		"https://github.com/leoemaxie/spore.git",
		"ssh://git@github.com/leoemaxie/spore",
	}
	for _, raw := range cases {
		if got := anchor.CanonicalRemote(raw); got != "github.com/leoemaxie/spore" {
			t.Fatalf("CanonicalRemote(%q) = %q", raw, got)
		}
	}
}

func TestResolveGitPriorityAndPathEscapeRejection(t *testing.T) {
	t.Parallel()

	dest := t.TempDir()
	movedRepo := filepath.Join(dest, "work", "renamed-api")
	gitDir := filepath.Join(movedRepo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := "[remote \"origin\"]\n\turl = git@github.com:leoemaxie/api.git\n"
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	idx, err := anchor.IndexRepos(dest)
	if err != nil {
		t.Fatalf("IndexRepos: %v", err)
	}
	target, byGit, err := anchor.Resolve(dest, idx, anchor.Entry{
		RelPath:    "old-folder/services/auth/.env",
		GitRemote:  "github.com/leoemaxie/api",
		GitRelPath: "services/auth/.env",
	})
	if err != nil || !byGit {
		t.Fatalf("expected git match, got target=%q byGit=%v err=%v", target, byGit, err)
	}
	want := filepath.Join(movedRepo, "services", "auth", ".env")
	if target != want {
		t.Fatalf("target=%q want=%q", target, want)
	}

	badEntries := []anchor.Entry{
		{RelPath: "../outside/.env"},
		{RelPath: "/etc/passwd"},
		{RelPath: "a/../../escape/.env"},
	}
	for _, bad := range badEntries {
		if _, _, err := anchor.Resolve(dest, idx, bad); !errors.Is(err, anchor.ErrPathEscape) {
			t.Fatalf("expected ErrPathEscape for %+v, got %v", bad, err)
		}
	}
}
