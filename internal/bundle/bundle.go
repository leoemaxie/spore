/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

// Package bundle encodes and decodes verbatim .env blobs paired with a v1
// manifest inside an in-memory gzipped tar stream (zero plaintext temp files).
package bundle

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"runtime"
	"time"

	"github.com/leoemaxie/spore/pkg/manifest"
)

const (
	manifestFilename = "manifest.json"
	// MaxDecompressedBytes caps gzip expansion to defend against zip bombs.
	MaxDecompressedBytes int64 = 64 * 1024 * 1024
)

// InputFile describes one verbatim .env file to seal into a bundle payload.
type InputFile struct {
	RelPath    string
	Data       []byte
	GitRemote  string
	GitRelPath string
	Keys       []string
}

// Payload is the decrypted in-memory representation of a .spore bundle.
type Payload struct {
	Manifest *manifest.Manifest
	Blobs    map[string][]byte
}

// Pack builds a deterministic gzipped tar archive strictly in memory.
func Pack(files []InputFile) ([]byte, *manifest.Manifest, error) {
	m := &manifest.Manifest{
		Schema:    manifest.SchemaV1,
		CreatedAt: time.Now().UTC().Truncate(time.Second),
		SourceOS:  runtime.GOOS,
		Files:     make([]manifest.FileEntry, 0, len(files)),
	}
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, nil, fmt.Errorf("init gzip writer: %w", err)
	}
	tw := tar.NewWriter(gz)

	blobs := make([][]byte, len(files))
	for i, f := range files {
		sum := sha256.Sum256(f.Data)
		blobPath := fmt.Sprintf("blobs/%04d.env", i)
		keys := f.Keys
		if keys == nil {
			keys = manifest.ExtractKeyNames(f.Data)
		}
		m.Files = append(m.Files, manifest.FileEntry{
			RelPath:    f.RelPath,
			BlobPath:   blobPath,
			SHA256:     hex.EncodeToString(sum[:]),
			Size:       int64(len(f.Data)),
			GitRemote:  f.GitRemote,
			GitRelPath: f.GitRelPath,
			KeyCount:   len(keys),
			Keys:       keys,
		})
		blobs[i] = f.Data
	}

	if err := writeArchiveEntries(tw, m, blobs); err != nil {
		return nil, nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, nil, fmt.Errorf("close tar: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, nil, fmt.Errorf("close gzip: %w", err)
	}

	return buf.Bytes(), m, nil
}

// Unpack decompresses and verifies a bundle payload strictly in memory.
func Unpack(gzData []byte) (*Payload, error) {
	gz, err := gzip.NewReader(bytes.NewReader(gzData))
	if err != nil {
		return nil, fmt.Errorf("open gzip stream: %w", err)
	}
	defer func() { _ = gz.Close() }() //nolint:gosec // read-only gzip reader close

	limited := io.LimitReader(gz, MaxDecompressedBytes+1)
	tr := tar.NewReader(limited)

	rawEntries, err := readAllTarEntries(tr)
	if err != nil {
		return nil, err
	}
	mBytes, ok := rawEntries[manifestFilename]
	if !ok {
		return nil, errors.New("bundle missing manifest.json")
	}
	m, err := manifest.Parse(mBytes)
	if err != nil {
		return nil, err
	}
	if err := verifyBlobHashes(m, rawEntries); err != nil {
		return nil, err
	}
	delete(rawEntries, manifestFilename)

	return &Payload{Manifest: m, Blobs: rawEntries}, nil
}

func writeArchiveEntries(tw *tar.Writer, m *manifest.Manifest, blobs [][]byte) error {
	mBytes, err := m.Marshal()
	if err != nil {
		return err
	}
	if err := writeTarBlob(tw, manifestFilename, mBytes); err != nil {
		return err
	}
	for i, f := range m.Files {
		if err := writeTarBlob(tw, f.BlobPath, blobs[i]); err != nil {
			return err
		}
	}

	return nil
}

func writeTarBlob(tw *tar.Writer, name string, data []byte) error {
	hdr := &tar.Header{
		Name: name,
		Mode: 0o600,
		Size: int64(len(data)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("write tar header %s: %w", name, err)
	}
	if _, err := tw.Write(data); err != nil {
		return fmt.Errorf("write tar body %s: %w", name, err)
	}

	return nil
}

func readAllTarEntries(tr *tar.Reader) (map[string][]byte, error) {
	entries := make(map[string][]byte)
	var total int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar header: %w", err)
		}
		total += hdr.Size
		if total > MaxDecompressedBytes {
			return nil, errors.New("bundle exceeds maximum decompressed size")
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return nil, fmt.Errorf("read tar entry %s: %w", hdr.Name, err)
		}
		entries[hdr.Name] = data
	}

	return entries, nil
}

func verifyBlobHashes(m *manifest.Manifest, blobs map[string][]byte) error {
	for _, f := range m.Files {
		data, ok := blobs[f.BlobPath]
		if !ok {
			return fmt.Errorf("missing blob %s for %s", f.BlobPath, f.RelPath)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != f.SHA256 {
			return fmt.Errorf("sha256 mismatch for %s", f.RelPath)
		}
	}

	return nil
}
