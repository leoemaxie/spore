/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package apply

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"sort"
	"strings"
)

// KeyDiff reports variable-level differences between disk and bundle .env files
// using SHA-256 hashes of values without ever retaining or exposing secret values.
type KeyDiff struct {
	Added   []string `json:"added,omitempty"`
	Removed []string `json:"removed,omitempty"`
	Changed []string `json:"changed,omitempty"`
}

// ComputeKeyDiff compares key-value SHA-256 digests between disk and bundle bytes.
func ComputeKeyDiff(diskBytes, bundleBytes []byte) *KeyDiff {
	disk := hashEnvKeys(diskBytes)
	want := hashEnvKeys(bundleBytes)

	var kd KeyDiff
	for k, wantSum := range want {
		diskSum, exists := disk[k]
		if !exists {
			kd.Added = append(kd.Added, k)
		} else if diskSum != wantSum {
			kd.Changed = append(kd.Changed, k)
		}
	}
	for k := range disk {
		if _, exists := want[k]; !exists {
			kd.Removed = append(kd.Removed, k)
		}
	}
	sort.Strings(kd.Added)
	sort.Strings(kd.Removed)
	sort.Strings(kd.Changed)

	if len(kd.Added) == 0 && len(kd.Removed) == 0 && len(kd.Changed) == 0 {
		return nil
	}

	return &kd
}

func hashEnvKeys(raw []byte) map[string][32]byte {
	out := make(map[string][32]byte)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		k, valHash, ok := parseEnvKeyHash(scanner.Text())
		if ok {
			out[k] = valHash
		}
	}

	return out
}

func parseEnvKeyHash(line string) (string, [32]byte, bool) {
	s := strings.TrimSpace(line)
	if s == "" || strings.HasPrefix(s, "#") {
		return "", [32]byte{}, false
	}
	s = strings.TrimSpace(strings.TrimPrefix(s, "export "))
	eq := strings.IndexByte(s, '=')
	if eq <= 0 {
		return "", [32]byte{}, false
	}
	name := strings.TrimSpace(s[:eq])
	if !isValidKeyName(name) {
		return "", [32]byte{}, false
	}
	val := strings.TrimSpace(s[eq+1:])

	return name, sha256.Sum256([]byte(val)), true
}

func isValidKeyName(name string) bool {
	if name == "" || !isKeyStartChar(rune(name[0])) {
		return false
	}
	for _, r := range name {
		if !isKeyStartChar(r) && !isKeyDigit(r) {
			return false
		}
	}

	return true
}

func isKeyStartChar(r rune) bool {
	return (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_'
}

func isKeyDigit(r rune) bool {
	return r >= '0' && r <= '9'
}
