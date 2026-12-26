/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/leoemaxie/spore/pkg/envelope"
)

type openMaterial struct {
	mode     byte
	rawKey   []byte
	pass     []byte
	identity *envelope.HybridIdentity
}

func (m *openMaterial) Clear() {
	if m == nil {
		return
	}
	clear(m.rawKey)
	clear(m.pass)
}

func (m *openMaterial) Reseal(plaintext []byte) ([]byte, error) {
	switch m.mode {
	case envelope.ModeRawKey:
		return envelope.SealRawKey(plaintext, m.rawKey)
	case envelope.ModeHybridPQ:
		return envelope.SealHybridPQ(plaintext, m.identity.Recipient())
	default:
		return envelope.SealPassphrase(plaintext, m.pass)
	}
}

func openPayload(raw []byte, kf openKeyFlags, ioStreams IO) ([]byte, *openMaterial, error) {
	mode, err := envelope.InspectMode(raw)
	if err != nil {
		return nil, nil, newCLIError("invalid_bundle", err.Error(), "verify .spore file", 1)
	}
	switch mode {
	case envelope.ModeRawKey:
		return openRawKeyBundle(raw, kf.keyEnv, ioStreams.Getenv)
	case envelope.ModeHybridPQ:
		return openHybridBundle(raw, kf.identityFile)
	case envelope.ModePassphrase:
		return openPassphraseBundle(raw, kf.passEnv, ioStreams)
	default:
		return nil, nil, newCLIError("invalid_bundle", "unsupported bundle key mode", "", 1)
	}
}

func openRawKeyBundle(
	raw []byte,
	keyEnv string,
	getenv func(string) string,
) ([]byte, *openMaterial, error) {
	if keyEnv == "" {
		return nil, nil, newCLIError(
			"missing_key",
			"bundle requires a 32-byte raw key",
			"pass --key-env <ENV_VAR>",
			2,
		)
	}
	key, err := decodeRawKeyEnv(keyEnv, getenv)
	if err != nil {
		return nil, nil, err
	}
	pt, err := envelope.OpenRawKey(raw, key)
	if err != nil {
		clear(key)

		return nil, nil, newCLIError("decrypt_failed", err.Error(), "check key value", 1)
	}

	return pt, &openMaterial{mode: envelope.ModeRawKey, rawKey: key}, nil
}

func openHybridBundle(raw []byte, identityFile string) ([]byte, *openMaterial, error) {
	if identityFile == "" {
		identityFile = resolveDefaultIdentity()
	}
	if identityFile == "" {
		return nil, nil, newCLIError(
			"missing_identity",
			"bundle was sealed for a hybrid PQ identity",
			"pass --identity <path> or store a default key at ~/.spore/identity.key",
			2,
		)
	}
	idBytes, err := os.ReadFile(identityFile) //nolint:gosec // user-supplied identity file
	if err != nil {
		return nil, nil, fmt.Errorf("read identity %s: %w", identityFile, err)
	}
	defer clear(idBytes)

	id, err := envelope.ParseHybridIdentity(string(idBytes))
	if err != nil {
		return nil, nil, newCLIError("invalid_identity", err.Error(), "check identity file", 2)
	}
	pt, err := envelope.OpenHybridPQ(raw, id)
	if err != nil {
		return nil, nil, newCLIError("decrypt_failed", err.Error(), "check identity file", 1)
	}

	return pt, &openMaterial{mode: envelope.ModeHybridPQ, identity: id}, nil
}

func openPassphraseBundle(
	raw []byte,
	passEnv string,
	ioStreams IO,
) ([]byte, *openMaterial, error) {
	pass, err := resolveOpenPassphrase(passEnv, ioStreams)
	if err != nil {
		return nil, nil, err
	}
	pt, err := envelope.OpenPassphrase(raw, pass)
	if err != nil {
		clear(pass)

		return nil, nil, newCLIError("decrypt_failed", err.Error(), "verify passphrase", 1)
	}

	return pt, &openMaterial{mode: envelope.ModePassphrase, pass: pass}, nil
}

func resolveOpenPassphrase(passEnv string, ioStreams IO) ([]byte, error) {
	if passEnv != "" {
		v := ioStreams.Getenv(passEnv)
		if v == "" {
			return nil, newCLIError(
				"missing_passphrase",
				fmt.Sprintf("environment variable %s is empty", passEnv),
				"set the decryption passphrase",
				2,
			)
		}

		return []byte(v), nil
	}

	return promptPassword("Passphrase: ", ioStreams)
}

func resolveDefaultIdentity() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	candidate := filepath.Join(home, ".spore", "identity.key")
	if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
		return candidate
	}

	return ""
}
