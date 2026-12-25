/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package ui_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leoemaxie/spore/internal/ui"
)

func TestUIServerLoopbackTokenAndZeroSecretLeak(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if _, err := ui.Start(ctx, "0.0.0.0:0"); err == nil {
		t.Fatal("expected non-loopback address to be rejected")
	}

	srv, err := ui.Start(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	go func() { _ = srv.Serve() }()
	defer func() { _ = srv.Shutdown(context.Background()) }()

	base := "http://" + srv.Addr()

	// Unauthenticated request must fail with 403.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without token, got %d", resp.StatusCode)
	}

	// Authenticated pack + inspect must succeed without leaking secret values.
	src := t.TempDir()
	envFile := filepath.Join(src, ".env")
	if err := os.WriteFile(envFile, []byte("STRIPE_KEY=ui_super_secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(t.TempDir(), "ui.spore")

	packResp := postAPI(t, ctx, base+"/api/pack", srv.Token(), map[string]any{
		"source_dir":  src,
		"output_path": bundlePath,
		"passphrase":  "test-passphrase-123",
	})
	if strings.Contains(packResp, "ui_super_secret") {
		t.Fatal("secret leaked in pack response")
	}

	inspectResp := postAPI(t, ctx, base+"/api/inspect", srv.Token(), map[string]any{
		"bundle_path": bundlePath,
		"passphrase":  "test-passphrase-123",
	})
	if !strings.Contains(inspectResp, "STRIPE_KEY") {
		t.Fatalf("expected key name in inspect response: %s", inspectResp)
	}
	if strings.Contains(inspectResp, "ui_super_secret") {
		t.Fatal("secret leaked in inspect response")
	}

	// Browse endpoint lists directory entries without leaking secrets.
	browseResp := postAPI(t, ctx, base+"/api/browse", srv.Token(), map[string]any{
		"path":      src,
		"only_dirs": false,
	})
	if !strings.Contains(browseResp, ".env") {
		t.Fatalf("expected .env in browse response: %s", browseResp)
	}
	if strings.Contains(browseResp, "ui_super_secret") {
		t.Fatal("secret leaked in browse response")
	}

	// Browsing a file path or a nonexistent partial path resolves to the nearest existing folder.
	for _, typed := range []string{envFile, filepath.Join(src, "does-not-exist.spore")} {
		resp := postAPI(t, ctx, base+"/api/browse", srv.Token(), map[string]any{
			"path":      typed,
			"only_dirs": false,
		})
		if !strings.Contains(resp, ".env") {
			t.Fatalf("expected fallback browse for %q to list %s: %s", typed, src, resp)
		}
	}
}

func postAPI(t *testing.T, ctx context.Context, url, token string, body any) string {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Spore-Token", token)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST %s returned %d: %s", url, resp.StatusCode, string(out))
	}

	return string(out)
}
