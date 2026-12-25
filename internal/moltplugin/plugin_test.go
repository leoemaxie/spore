/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package moltplugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func testHandler(env map[string]string, hasCLI bool) *Handler {
	return &Handler{
		Version: "0.1.0",
		LookPath: func(string) (string, error) {
			if hasCLI {
				return "/usr/local/bin/spore", nil
			}

			return "", errors.New("not found")
		},
		Getenv: func(k string) string {
			return env[k]
		},
	}
}

func writeFakeBundle(t *testing.T, home, name string, data []byte) {
	t.Helper()
	dir := filepath.Join(home, ".spore")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir .spore: %v", err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
}

func TestServeDescribeAndDetect(t *testing.T) {
	home := t.TempDir()
	h := testHandler(nil, false)

	var out bytes.Buffer
	in := strings.NewReader(`{"api":1,"method":"describe"}`)
	if err := Serve(context.Background(), in, &out, h); err != nil {
		t.Fatalf("describe failed: %v", err)
	}

	var resp Response
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal describe: %v", err)
	}
	if resp.Info == nil || resp.Info.Name != "spore" || resp.Info.Priority != 80 {
		t.Fatalf("unexpected info: %+v", resp.Info)
	}
	if resp.Info.API != 1 {
		t.Fatalf("expected API 1, got %d", resp.Info.API)
	}

	out.Reset()
	req := Request{API: 1, Method: MethodDetect, Platform: Platform{Home: home}}
	raw, _ := json.Marshal(req)
	if err := Serve(context.Background(), bytes.NewReader(raw), &out, h); err != nil {
		t.Fatalf("detect failed: %v", err)
	}
	resp = Response{}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal detect: %v", err)
	}
	if resp.Detected == nil || *resp.Detected {
		t.Fatalf("expected detected=false without CLI or bundles")
	}

	writeFakeBundle(t, home, "dev.spore", []byte("ciphertext"))
	if !h.Detect(context.Background(), req) {
		t.Fatalf("expected detected=true when ~/.spore/dev.spore exists")
	}
}

func TestCollectRecordsPortablePathAndHash(t *testing.T) {
	home := t.TempDir()
	writeFakeBundle(t, home, "dev.spore", []byte("opaque-encrypted-bytes"))
	writeFakeBundle(t, home, pendingBundle, []byte("ignored"))

	h := testHandler(map[string]string{"SPORE_DEST": "~/dev"}, true)
	items, err := h.Collect(context.Background(), Request{
		API:      1,
		Method:   MethodCollect,
		Platform: Platform{Home: home},
	})
	if err != nil {
		t.Fatalf("collect failed: %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("expected 1 item, got %d", len(items))
	}
	it := items[0]
	if it.ID != "secret:spore:dev.spore" || it.Kind != "secret" || it.Plugin != "spore" {
		t.Fatalf("unexpected item identity: %+v", it)
	}
	if it.Attrs["bundle"] != "~/.spore/dev.spore" || it.Attrs["dest"] != "~/dev" {
		t.Fatalf("unexpected attrs: %+v", it.Attrs)
	}
	if len(it.Attrs["sha256"]) != 64 {
		t.Fatalf("expected 64-char sha256, got %q", it.Attrs["sha256"])
	}
}

func TestPlanModes(t *testing.T) {
	home := t.TempDir()
	item := Item{
		ID:     "secret:spore:dev.spore",
		Kind:   "secret",
		Name:   "dev.spore",
		Plugin: "spore",
		Attrs:  map[string]string{"bundle": "~/.spore/dev.spore", "dest": "~/dev"},
	}
	req := Request{
		API:      1,
		Method:   MethodPlan,
		Platform: Platform{Home: home},
		Items:    []Item{item},
	}

	t.Run("missing bundle becomes manual", func(t *testing.T) {
		h := testHandler(map[string]string{"SPORE_KEY": "deadbeef"}, true)
		actions, err := h.Plan(context.Background(), req)
		if err != nil || len(actions) != 1 {
			t.Fatalf("plan failed: %v, actions=%v", err, actions)
		}
		if actions[0].Type != "manual" || actions[0].Status != "manual" {
			t.Fatalf("expected manual action, got %+v", actions[0])
		}
	})

	writeFakeBundle(t, home, "dev.spore", []byte("encrypted"))

	t.Run("passphrase only becomes manual", func(t *testing.T) {
		h := testHandler(nil, true)
		actions, err := h.Plan(context.Background(), req)
		if err != nil || len(actions) != 1 {
			t.Fatalf("plan failed: %v", err)
		}
		if actions[0].Type != "manual" || actions[0].Status != "manual" {
			t.Fatalf("expected manual action without key, got %+v", actions[0])
		}
	})

	t.Run("key with zero drift is satisfied", func(t *testing.T) {
		h := testHandler(map[string]string{"SPORE_KEY": "abc"}, true)
		h.RunDiff = func(context.Context, string, string, []string) (DiffSummary, error) {
			return DiffSummary{Unchanged: 3}, nil
		}
		actions, err := h.Plan(context.Background(), req)
		if err != nil || len(actions) != 1 {
			t.Fatalf("plan failed: %v", err)
		}
		if actions[0].Status != "satisfied" {
			t.Fatalf("expected satisfied, got %+v", actions[0])
		}
	})

	t.Run("key with drift proposes exec", func(t *testing.T) {
		h := testHandler(map[string]string{"SPORE_KEY": "abc"}, true)
		h.RunDiff = func(context.Context, string, string, []string) (DiffSummary, error) {
			return DiffSummary{New: 2}, nil
		}
		actions, err := h.Plan(context.Background(), req)
		if err != nil || len(actions) != 1 {
			t.Fatalf("plan failed: %v", err)
		}
		a := actions[0]
		if a.Type != "exec" || a.Status != "pending" {
			t.Fatalf("expected pending exec, got %+v", a)
		}
		hasSpore := slices.Contains(a.Requires, "spore")
		hasStage := slices.Contains(a.Command, "--missing-repo=stage")
		if !hasSpore || !hasStage {
			t.Fatalf("unexpected command/requires: %+v", a)
		}
	})
}

func TestDoctorFindings(t *testing.T) {
	home := t.TempDir()
	writeFakeBundle(t, home, "good.spore", []byte("bytes"))
	badItem := Item{
		ID:      "secret:spore:good.spore",
		Kind:    "secret",
		Name:    "good.spore",
		Plugin:  "spore",
		Include: true,
		Attrs:   map[string]string{"bundle": "~/.spore/good.spore", "sha256": "0000"},
	}
	missingItem := Item{
		ID:      "secret:spore:missing.spore",
		Kind:    "secret",
		Name:    "missing.spore",
		Plugin:  "spore",
		Include: true,
		Attrs:   map[string]string{"bundle": "~/.spore/missing.spore"},
	}

	h := testHandler(nil, false)
	findings := h.Doctor(context.Background(), Request{
		API:      1,
		Method:   MethodDoctor,
		Platform: Platform{Home: home},
		Manifest: &Manifest{Schema: 1, Items: []Item{badItem, missingItem}},
	})
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings (cli, sha256, missing), got %d: %+v", len(findings), findings)
	}
	rules := []string{findings[0].Rule, findings[1].Rule, findings[2].Rule}
	wantRules := []string{"spore.missing_cli", "spore.sha256_mismatch", "spore.missing_bundle"}
	for _, want := range wantRules {
		if !slices.Contains(rules, want) {
			t.Fatalf("missing expected rule %q in %v", want, rules)
		}
	}
}
