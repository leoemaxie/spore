/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package apply_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/leoemaxie/spore/internal/apply"
	"github.com/leoemaxie/spore/internal/bundle"
	"github.com/leoemaxie/spore/internal/platform"
)

func TestApplyIdempotencyPermissionsAndConflicts(t *testing.T) {
	t.Parallel()

	dest := t.TempDir()
	secretV1 := []byte("API_KEY=v1_secret\n")
	secretV2 := []byte("API_KEY=v2_secret\n")

	rawV1, _, err := bundle.Pack([]bundle.InputFile{{RelPath: "svc/.env", Data: secretV1}})
	if err != nil {
		t.Fatal(err)
	}
	payloadV1, err := bundle.Unpack(rawV1)
	if err != nil {
		t.Fatal(err)
	}

	rep1, err := apply.Apply(dest, payloadV1, apply.Options{}, nil)
	if err != nil || len(rep1.Written) != 1 {
		t.Fatalf("first apply: rep=%+v err=%v", rep1, err)
	}
	target := filepath.Join(dest, "svc", ".env")
	if runtime.GOOS != "windows" {
		info, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
		}
	}

	// Re-applying identical content must be idempotent.
	rep2, err := apply.Apply(dest, payloadV1, apply.Options{}, nil)
	if err != nil || len(rep2.Unchanged) != 1 || len(rep2.Written) != 0 {
		t.Fatalf("expected idempotent unchanged, got rep=%+v err=%v", rep2, err)
	}

	// Conflicting content defaults to skip.
	rawV2, _, err := bundle.Pack([]bundle.InputFile{{RelPath: "svc/.env", Data: secretV2}})
	if err != nil {
		t.Fatal(err)
	}
	payloadV2, err := bundle.Unpack(rawV2)
	if err != nil {
		t.Fatal(err)
	}

	repSkip, err := apply.Apply(dest, payloadV2, apply.Options{OnConflict: apply.ConflictSkip}, nil)
	if err != nil || len(repSkip.Skipped) != 1 {
		t.Fatalf("expected skip on conflict, got rep=%+v err=%v", repSkip, err)
	}
	if got, _ := os.ReadFile(target); !bytes.Equal(got, secretV1) {
		t.Fatal("skip policy mutated existing file")
	}

	// Backup policy preserves old file and writes new file.
	repBak, err := apply.Apply(
		dest,
		payloadV2,
		apply.Options{OnConflict: apply.ConflictBackup},
		nil,
	)
	if err != nil || len(repBak.BackedUp) != 1 || len(repBak.Written) != 1 {
		t.Fatalf("expected backup+write, got rep=%+v err=%v", repBak, err)
	}
	if got, _ := os.ReadFile(target); !bytes.Equal(got, secretV2) {
		t.Fatal("backup policy did not write updated file")
	}
	if bak, _ := os.ReadFile(repBak.BackedUp[0]); !bytes.Equal(bak, secretV1) {
		t.Fatal("backup file did not retain previous secret")
	}
}

func TestApplyRejectsSymlinkTarget(t *testing.T) {
	t.Parallel()

	dest := t.TempDir()
	outside := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(outside, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dest, ".env")
	if err := os.Symlink(outside, linkPath); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	raw, _, err := bundle.Pack([]bundle.InputFile{{RelPath: ".env", Data: []byte("X=1\n")}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := bundle.Unpack(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, err = apply.Apply(dest, p, apply.Options{OnConflict: apply.ConflictOverwrite}, nil)
	if !errors.Is(err, platform.ErrSymlinkTarget) {
		t.Fatalf("expected ErrSymlinkTarget, got %v", err)
	}
}

func TestDiffWithKeysNoSecretLeak(t *testing.T) {
	t.Parallel()

	dest := t.TempDir()
	diskEnv := []byte("SAME=keep_me\nCHANGED=old_secret_val\nREMOVED=bye_secret\n")
	if err := os.WriteFile(filepath.Join(dest, ".env"), diskEnv, 0o600); err != nil {
		t.Fatal(err)
	}
	bundleEnv := []byte("SAME=keep_me\nCHANGED=new_secret_val\nADDED=fresh_secret\n")
	raw, _, err := bundle.Pack([]bundle.InputFile{{RelPath: ".env", Data: bundleEnv}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := bundle.Unpack(raw)
	if err != nil {
		t.Fatal(err)
	}
	items, err := apply.DiffWithOptions(dest, p, true)
	if err != nil || len(items) != 1 || items[0].KeyDiff == nil {
		t.Fatalf("expected 1 item with KeyDiff, got %+v err=%v", items, err)
	}
	kd := items[0].KeyDiff
	if len(kd.Added) != 1 || kd.Added[0] != "ADDED" ||
		len(kd.Removed) != 1 || kd.Removed[0] != "REMOVED" ||
		len(kd.Changed) != 1 || kd.Changed[0] != "CHANGED" {
		t.Fatalf("unexpected key diff: %+v", kd)
	}
	b, _ := json.Marshal(items)
	secrets := []string{
		"keep_me", "old_secret_val", "new_secret_val", "bye_secret", "fresh_secret",
	}
	for _, secret := range secrets {
		if strings.Contains(string(b), secret) {
			t.Fatalf("secret %q leaked in diff JSON", secret)
		}
	}
}
