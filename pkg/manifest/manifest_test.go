/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package manifest_test

import (
	"os"
	"reflect"
	"testing"

	"github.com/leoemaxie/spore/pkg/manifest"
)

func TestExtractKeyNamesNeverReturnsValues(t *testing.T) {
	t.Parallel()

	raw := []byte(`
# comment line
export DATABASE_URL="postgres://secret"
API_KEY=super_secret_value
INVALID KEY=bad
PRIVATE_KEY="-----BEGIN KEY-----
multiline_body
-----END KEY-----"
API_KEY=duplicate_key
`)
	got := manifest.ExtractKeyNames(raw)
	want := []string{"API_KEY", "DATABASE_URL", "PRIVATE_KEY"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ExtractKeyNames got %v, want %v", got, want)
	}
}

func TestManifestSchemaFreeze(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("testdata/schema.v1.json")
	if err != nil {
		t.Fatalf("read freeze fixture: %v", err)
	}
	m, err := manifest.Parse(raw)
	if err != nil {
		t.Fatalf("parse frozen manifest: %v", err)
	}
	if m.Schema != manifest.SchemaV1 || len(m.Files) != 1 {
		t.Fatalf("unexpected frozen manifest: %+v", m)
	}
}
