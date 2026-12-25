/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package bundle_test

import (
	"bytes"
	"testing"

	"github.com/leoemaxie/spore/internal/bundle"
)

func TestBundlePreservesVerbatimBytes(t *testing.T) {
	t.Parallel()

	raw := []byte("# keep comments\nexport TOKEN='a=b=c'\nKEY=\"line1\nline2\"\n")
	packed, m, err := bundle.Pack([]bundle.InputFile{
		{
			RelPath:    "apps/api/.env",
			Data:       raw,
			GitRemote:  "github.com/leoemaxie/demo",
			GitRelPath: "apps/api/.env",
		},
	})
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	if len(m.Files) != 1 || m.Files[0].KeyCount != 2 {
		t.Fatalf("unexpected manifest: %+v", m.Files)
	}

	unpacked, err := bundle.Unpack(packed)
	if err != nil {
		t.Fatalf("Unpack: %v", err)
	}
	got := unpacked.Blobs[unpacked.Manifest.Files[0].BlobPath]
	if !bytes.Equal(got, raw) {
		t.Fatalf("verbatim mismatch:\ngot:  %q\nwant: %q", got, raw)
	}
}
