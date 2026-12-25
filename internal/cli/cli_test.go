/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package cli_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leoemaxie/spore/internal/cli"
	"github.com/leoemaxie/spore/pkg/events"
)

func TestEndToEndHybridPackInspectDiffUnpack(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	src := t.TempDir()
	dest := t.TempDir()
	keysDir := t.TempDir()

	secretBody := []byte(
		"# comment\nDB_URL=postgres://user:super_secret_val@localhost/db\nAPI_TOKEN=tok_999\n",
	)
	envPath := filepath.Join(src, "apps", "api", ".env")
	if err := os.MkdirAll(filepath.Dir(envPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(envPath, secretBody, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. keygen
	idPath := filepath.Join(keysDir, "identity.key")
	out, errOut, code := runCLI(ctx, []string{"keygen", "-o", idPath, "--json"}, nil, nil)
	if code != 0 {
		t.Fatalf("keygen failed (%d): %s %s", code, out, errOut)
	}
	assertEnvelopeOK(t, out, "spore.keygen.v1")

	// 2. pack with hybrid PQ recipient file
	bundlePath := filepath.Join(keysDir, "dev.spore")
	out, errOut, code = runCLI(ctx, []string{
		"pack", src, "-o", bundlePath, "--recipient-file", idPath + ".pub", "--json",
	}, nil, nil)
	if code != 0 {
		t.Fatalf("pack failed (%d): %s %s", code, out, errOut)
	}
	assertEnvelopeOK(t, out, "spore.pack.v1")
	assertNoSecretLeak(t, out+errOut, "super_secret_val")

	// 3. inspect --keys
	out, errOut, code = runCLI(ctx, []string{
		"inspect", bundlePath, "--identity", idPath, "--keys", "--json",
	}, nil, nil)
	if code != 0 {
		t.Fatalf("inspect failed (%d): %s %s", code, out, errOut)
	}
	assertEnvelopeOK(t, out, "spore.inspect.v1")
	if !strings.Contains(out, "DB_URL") || !strings.Contains(out, "API_TOKEN") {
		t.Fatalf("inspect missing key names: %s", out)
	}
	assertNoSecretLeak(t, out+errOut, "super_secret_val")

	// 4. diff before unpack
	out, errOut, code = runCLI(ctx, []string{
		"diff", bundlePath, "--dest", dest, "--identity", idPath, "--json",
	}, nil, nil)
	if code != 0 {
		t.Fatalf("diff failed (%d): %s %s", code, out, errOut)
	}
	assertEnvelopeOK(t, out, "spore.diff.v1")
	if !strings.Contains(out, `"status":"new"`) {
		t.Fatalf("expected new status in diff: %s", out)
	}

	// 5. unpack and verify verbatim bytes
	out, errOut, code = runCLI(ctx, []string{
		"verify", bundlePath, "--identity", idPath, "--json",
	}, nil, nil)
	if code != 0 {
		t.Fatalf("verify failed (%d): %s %s", code, out, errOut)
	}
	assertEnvelopeOK(t, out, "spore.verify.v1")
	assertNoSecretLeak(t, out+errOut, "super_secret_val")

	// Tampered bundle must fail verify.
	tampered, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	tampered[len(tampered)-1] ^= 0xFF
	badPath := filepath.Join(keysDir, "tampered.spore")
	if err := os.WriteFile(badPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, badCode := runCLI(ctx, []string{"verify", badPath, "--identity", idPath}, nil, nil); badCode == 0 {
		t.Fatal("expected tampered bundle verify to fail")
	}

	out, errOut, code = runCLI(ctx, []string{
		"unpack", bundlePath, "--dest", dest, "--identity", idPath, "--json",
	}, nil, nil)
	if code != 0 {
		t.Fatalf("unpack failed (%d): %s %s", code, out, errOut)
	}
	assertEnvelopeOK(t, out, "spore.unpack.v1")
	got, err := os.ReadFile(filepath.Join(dest, "apps", "api", ".env"))
	if err != nil || !bytes.Equal(got, secretBody) {
		t.Fatalf("restored bytes mismatch: err=%v got=%q", err, got)
	}
}

func TestMoltStdoutStdinKeyEnvAndJSONStream(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	src := t.TempDir()
	dest := t.TempDir()

	gitCfg := "[remote \"origin\"]\n\turl = https://github.com/acme/missing.git\n"
	mustWriteFile(t, filepath.Join(src, "svc", ".git", "config"), []byte(gitCfg))
	mustWriteFile(t, filepath.Join(src, "svc", ".env"), []byte("SECRET_KEY=molt_secret\n"))

	rawKey := make([]byte, 32)
	if _, err := rand.Read(rawKey); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"SPORE_KEY": hex.EncodeToString(rawKey)}

	var bundleBuf, packErr bytes.Buffer
	code := cli.Run(ctx, []string{
		"pack", src, "--stdout", "--key-env", "SPORE_KEY", "--json-stream",
	}, cli.IO{
		Stdout: &bundleBuf,
		Stderr: &packErr,
		Getenv: func(k string) string { return env[k] },
	})
	if code != 0 {
		t.Fatalf("pack --stdout failed (%d): %s", code, packErr.String())
	}
	assertStreamHasEvent(t, packErr.String(), "scan.found", "spore.pack.v1")
	assertNoSecretLeak(t, packErr.String(), "molt_secret")

	var unpackOut, unpackErr bytes.Buffer
	code = cli.Run(ctx, []string{
		"unpack", "--stdin", "--dest", dest, "--key-env", "SPORE_KEY",
		"--missing-repo=stage", "--json-stream",
	}, cli.IO{
		Stdin:  bytes.NewReader(bundleBuf.Bytes()),
		Stdout: &unpackOut,
		Stderr: &unpackErr,
		Getenv: func(k string) string { return env[k] },
	})
	if code != 0 {
		t.Fatalf("unpack --stdin failed (%d): %s %s", code, unpackOut.String(), unpackErr.String())
	}
	assertStreamHasEvent(t, unpackOut.String(), "apply.staged", "spore.unpack.v1")
	assertNoSecretLeak(t, unpackOut.String()+unpackErr.String(), "molt_secret")

	stagedPath := filepath.Join(dest, ".spore-pending.spore")
	if _, err := os.Stat(stagedPath); err != nil {
		t.Fatalf("expected encrypted staged bundle at %s: %v", stagedPath, err)
	}
}

func runCLI(
	ctx context.Context,
	args []string,
	stdin []byte,
	env map[string]string,
) (string, string, int) {
	var stdout, stderr bytes.Buffer
	code := cli.Run(ctx, args, cli.IO{
		Stdin:  bytes.NewReader(stdin),
		Stdout: &stdout,
		Stderr: &stderr,
		Getenv: func(k string) string { return env[k] },
	})

	return stdout.String(), stderr.String(), code
}

func assertEnvelopeOK(t *testing.T, raw, wantSchema string) {
	t.Helper()
	var env events.Envelope
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &env); err != nil {
		t.Fatalf("invalid json envelope %q: %v", raw, err)
	}
	if !env.OK || env.Schema != wantSchema {
		t.Fatalf("unexpected envelope: %+v (want ok=true schema=%s)", env, wantSchema)
	}
}

func assertStreamHasEvent(t *testing.T, ndjson, wantEvent, wantFinalSchema string) {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(ndjson), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected at least 2 NDJSON lines, got %q", ndjson)
	}
	foundEv := false
	for _, line := range lines[:len(lines)-1] {
		var ev events.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("invalid event line %q: %v", line, err)
		}
		if ev.Schema == events.SchemaEvent && ev.Type == wantEvent {
			foundEv = true
		}
	}
	if !foundEv {
		t.Fatalf("missing event %q in stream:\n%s", wantEvent, ndjson)
	}
	assertEnvelopeOK(t, lines[len(lines)-1], wantFinalSchema)
}

func assertNoSecretLeak(t *testing.T, output, secret string) {
	t.Helper()
	if strings.Contains(output, secret) {
		t.Fatalf("secret %q leaked into CLI output", secret)
	}
}

func mustWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
