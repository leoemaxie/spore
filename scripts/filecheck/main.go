/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

// Command filecheck enforces per-file line budgets and the MIT license header
// across every Go source file in the repository.
package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxProdLines  = 250
	maxTestLines  = 350
	licenseMarker = "SPDX-License-Identifier: MIT"
)

func main() {
	if err := run("."); err != nil {
		fmt.Fprintf(os.Stderr, "filecheck failed: %v\n", err)
		os.Exit(1)
	}
}

func run(root string) error {
	var violations []string

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "vendor" {
				return filepath.SkipDir
			}

			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}

		return checkFile(path, &violations)
	})
	if err != nil {
		return fmt.Errorf("walk repo: %w", err)
	}
	if len(violations) > 0 {
		return fmt.Errorf("violations:\n  %s", strings.Join(violations, "\n  "))
	}

	return nil
}

func checkFile(path string, violations *[]string) error {
	data, err := os.ReadFile(path) //nolint:gosec // checks repository Go source files
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	lines := bytes.Count(data, []byte{'\n'})
	limit := maxProdLines
	if strings.HasSuffix(path, "_test.go") {
		limit = maxTestLines
	}
	if lines > limit {
		msg := fmt.Sprintf("%s: %d lines (max %d)", path, lines, limit)
		*violations = append(*violations, msg)
	}
	head := data
	if len(head) > 256 {
		head = head[:256]
	}
	if !bytes.Contains(head, []byte(licenseMarker)) {
		*violations = append(*violations, path+": missing MIT license header")
	}

	return nil
}
