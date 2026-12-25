/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/leoemaxie/spore/internal/platform"
	"github.com/leoemaxie/spore/pkg/envelope"
)

const schemaKeygen = "spore.keygen.v1"

type keygenResult struct {
	IdentityPath  string `json:"identity_path,omitempty"`
	RecipientPath string `json:"recipient_path,omitempty"`
	Recipient     string `json:"recipient"`
	Identity      string `json:"identity,omitempty"`
}

func runKeygen(args []string, ioStreams IO) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(ioStreams.Stderr)

	var outPath string
	var force bool
	var fmtFlags formatFlags
	fs.StringVar(&outPath, "o", "", "write private identity to path (and public key to <path>.pub)")
	fs.BoolVar(&force, "force", false, "overwrite existing identity file")
	registerFormatFlags(fs, &fmtFlags)

	if err := parseInterspersed(fs, args); err != nil {
		return writeFailure(ioStreams.Stdout, ioStreams.Stderr, fmtFlags, err)
	}
	res, err := executeKeygen(outPath, force)
	if err != nil {
		return writeFailure(ioStreams.Stdout, ioStreams.Stderr, fmtFlags, err)
	}

	return writeResult(ioStreams.Stdout, fmtFlags, schemaKeygen, res, func(w io.Writer) {
		printKeygenHuman(w, res)
	})
}

func executeKeygen(outPath string, force bool) (*keygenResult, error) {
	id, err := envelope.GenerateHybridIdentity()
	if err != nil {
		return nil, err
	}
	pubStr := id.Recipient().Encode()
	if outPath == "" {
		return &keygenResult{Recipient: pubStr, Identity: id.Encode()}, nil
	}
	if !force {
		if _, err := os.Lstat(outPath); !errors.Is(err, os.ErrNotExist) {
			return nil, newCLIError(
				"file_exists",
				fmt.Sprintf("identity file already exists: %s", outPath),
				"pass --force to overwrite or choose a new -o path",
				1,
			)
		}
	}
	pubPath := outPath + ".pub"
	privBytes := []byte(id.Encode() + "\n")
	defer clear(privBytes)

	if err := platform.WriteFilePrivateAtomic(outPath, privBytes); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(pubPath), 0o700); err != nil {
		return nil, fmt.Errorf("create recipient dir: %w", err)
	}
	if err := os.WriteFile(pubPath, []byte(pubStr+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write recipient file: %w", err)
	}

	return &keygenResult{
		IdentityPath:  outPath,
		RecipientPath: pubPath,
		Recipient:     pubStr,
	}, nil
}

func printKeygenHuman(w io.Writer, res *keygenResult) {
	if res.IdentityPath != "" {
		_, _ = fmt.Fprintf(w, "Identity:  %s\nRecipient: %s\n", res.IdentityPath, res.RecipientPath)
		_, _ = fmt.Fprintf(w, "Public:    %s\n", res.Recipient)

		return
	}
	_, _ = fmt.Fprintf(w, "Identity:  %s\nRecipient: %s\n", res.Identity, res.Recipient)
}
