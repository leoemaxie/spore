/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

// Package manifest defines the frozen v1 JSON metadata contract stored inside
// encrypted spore bundles and provides read-only .env key-name extraction.
package manifest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

const (
	// SchemaV1 is the frozen identifier for spore bundle manifests.
	SchemaV1 = "spore.manifest.v1"
)

// Manifest describes every .env file sealed inside a bundle without storing any
// secret values.
type Manifest struct {
	Schema    string      `json:"schema"`
	CreatedAt time.Time   `json:"created_at"`
	SourceOS  string      `json:"source_os"`
	Files     []FileEntry `json:"files"`
}

// FileEntry records metadata and optional git anchoring for one packed .env file.
type FileEntry struct {
	RelPath    string   `json:"rel_path"`
	BlobPath   string   `json:"blob_path"`
	SHA256     string   `json:"sha256"`
	Size       int64    `json:"size"`
	GitRemote  string   `json:"git_remote,omitempty"`
	GitRelPath string   `json:"git_rel_path,omitempty"`
	KeyCount   int      `json:"key_count"`
	Keys       []string `json:"keys,omitempty"`
}

// Marshal encodes a Manifest deterministically as canonical JSON.
func (m *Manifest) Marshal() ([]byte, error) {
	if m.Schema == "" {
		m.Schema = SchemaV1
	}
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal manifest: %w", err)
	}

	return out, nil
}

// Parse decodes and validates a v1 Manifest JSON payload.
func Parse(data []byte) (*Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	if m.Schema != SchemaV1 {
		return nil, fmt.Errorf("unsupported manifest schema %q", m.Schema)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}

	return &m, nil
}

// Validate checks required fields and ensures no path traversal tokens exist.
func (m *Manifest) Validate() error {
	for _, f := range m.Files {
		if f.RelPath == "" || f.BlobPath == "" || f.SHA256 == "" {
			return errors.New("manifest entry missing required path or hash")
		}
		if strings.HasPrefix(f.RelPath, "/") || strings.Contains(f.RelPath, "..") {
			return fmt.Errorf("invalid manifest rel_path %q", f.RelPath)
		}
	}

	return nil
}

// ExtractKeyNames performs a read-only scan of raw .env bytes and returns the
// sorted, unique variable names without retaining or returning any values.
func ExtractKeyNames(raw []byte) []string {
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		key, ok := parseEnvKeyLine(scanner.Text())
		if ok {
			seen[key] = struct{}{}
		}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	return keys
}

func parseEnvKeyLine(line string) (string, bool) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") {
		return "", false
	}
	s = strings.TrimPrefix(s, "export ")
	s = strings.TrimSpace(s)
	eq := strings.IndexByte(s, '=')
	if eq <= 0 {
		return "", false
	}
	name := strings.TrimSpace(s[:eq])
	if !isValidEnvName(name) {
		return "", false
	}

	return name, true
}

func isValidEnvName(name string) bool {
	if name == "" || !isEnvStartChar(rune(name[0])) {
		return false
	}
	for _, r := range name {
		if !isEnvStartChar(r) && !isEnvDigit(r) {
			return false
		}
	}

	return true
}

func isEnvStartChar(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_'
}

func isEnvDigit(r rune) bool {
	return r >= '0' && r <= '9'
}
