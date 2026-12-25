/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package scan_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/leoemaxie/spore/internal/scan"
)

func TestScanGuardrailsAndGitMetadata(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	mustWrite := func(rel string, body []byte) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	gitCfg := "[remote \"origin\"]\n\turl = https://github.com/acme/web.git\n"
	mustWrite("repo/.git/config", []byte(gitCfg))
	mustWrite("repo/apps/api/.env", []byte("DB_PASS=secret1\n"))
	mustWrite("repo/apps/api/.env.example", []byte("DB_PASS=\n"))
	mustWrite("repo/node_modules/pkg/.env", []byte("IGNORED=1\n"))
	mustWrite("misc/.env.bin", []byte{0x00, 0x01, 0x02})

	linkTarget := filepath.Join(root, "repo", "apps", "api", ".env")
	linkPath := filepath.Join(root, "misc", ".env.link")
	if err := os.Symlink(linkTarget, linkPath); err != nil {
		t.Skipf("symlink unsupported on this platform: %v", err)
	}

	res, err := scan.Scan(root, scan.Options{}, nil)
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if len(res.Files) != 1 {
		t.Fatalf("expected 1 valid file, got %d (%+v)", len(res.Files), res.Files)
	}
	got := res.Files[0]
	if got.RelPath != "repo/apps/api/.env" ||
		got.GitRemote != "github.com/acme/web" ||
		got.GitRelPath != "apps/api/.env" {
		t.Fatalf("unexpected git metadata: %+v", got)
	}
	if len(res.Skipped) != 2 {
		t.Fatalf("expected 2 skipped guardrails (binary + symlink), got %+v", res.Skipped)
	}
}

func TestScanExcludeIncludeAndSporeIgnore(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	mustWrite := func(rel, body string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mustWrite(".sporeignore", "# ignore staging\nstaging/\n*.local\n")
	mustWrite("app/.env", "A=1\n")
	mustWrite("app/.env.local", "B=2\n")
	mustWrite("staging/.env", "C=3\n")
	mustWrite("infra/prod.tfvars", "token = \"abc\"\n")
	mustWrite("skipme/.env", "D=4\n")

	res, err := scan.Scan(root, scan.Options{
		Exclude: []string{"skipme/"},
		Include: []string{"*.tfvars"},
	}, nil)
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if len(res.Files) != 2 {
		t.Fatalf("expected 2 files (app/.env + infra/prod.tfvars), got %+v", res.Files)
	}
	if res.Files[0].RelPath != "app/.env" || res.Files[1].RelPath != "infra/prod.tfvars" {
		t.Fatalf("unexpected scanned files: %+v", res.Files)
	}
}
