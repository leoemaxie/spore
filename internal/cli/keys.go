/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/leoemaxie/spore/pkg/envelope"
)

type sealKeyFlags struct {
	keyEnv         string
	passEnv        string
	recipients     stringListFlag
	recipientFiles stringListFlag
}

type openKeyFlags struct {
	keyEnv       string
	passEnv      string
	identityFile string
}

func registerSealKeyFlags(fs *flag.FlagSet, k *sealKeyFlags) {
	fs.StringVar(&k.keyEnv, "key-env", "", "env var holding 32-byte hex/base64 raw key")
	fs.StringVar(&k.passEnv, "passphrase-env", "", "env var holding encryption passphrase")
	fs.Var(&k.recipients, "recipient", "hybrid PQ public recipient string (repeatable)")
	fs.Var(&k.recipientFiles, "recipient-file", "path to hybrid PQ .pub file (repeatable)")
}

func registerOpenKeyFlags(fs *flag.FlagSet, k *openKeyFlags) {
	fs.StringVar(&k.keyEnv, "key-env", "", "env var holding 32-byte hex/base64 raw key")
	fs.StringVar(&k.passEnv, "passphrase-env", "", "env var holding decryption passphrase")
	fs.StringVar(&k.identityFile, "identity", "", "path to hybrid PQ private identity file")
}

func sealPayload(plaintext []byte, kf sealKeyFlags, ioStreams IO) ([]byte, string, error) {
	if err := validateSealKeyFlags(kf); err != nil {
		return nil, "", err
	}
	if kf.keyEnv != "" {
		return sealWithEnvKey(plaintext, kf.keyEnv, ioStreams.Getenv)
	}
	if len(kf.recipients) > 0 || len(kf.recipientFiles) > 0 {
		return sealWithRecipients(plaintext, kf.recipients, kf.recipientFiles)
	}
	pass, err := resolveSealPassphrase(kf.passEnv, ioStreams)
	if err != nil {
		return nil, "", err
	}
	defer clear(pass)

	sealed, err := envelope.SealPassphrase(plaintext, pass)
	if err != nil {
		return nil, "", err
	}

	return sealed, "passphrase", nil
}

func validateSealKeyFlags(kf sealKeyFlags) error {
	modes := 0
	if kf.keyEnv != "" {
		modes++
	}
	if kf.passEnv != "" {
		modes++
	}
	if len(kf.recipients) > 0 || len(kf.recipientFiles) > 0 {
		modes++
	}
	if modes > 1 {
		return newCLIError(
			"invalid_args",
			"specify only one key mode (--key-env, --passphrase-env, or --recipient)",
			"remove conflicting key flags",
			2,
		)
	}

	return nil
}

func sealWithEnvKey(
	plaintext []byte,
	envName string,
	getenv func(string) string,
) ([]byte, string, error) {
	key, err := decodeRawKeyEnv(envName, getenv)
	if err != nil {
		return nil, "", err
	}
	defer clear(key)

	sealed, err := envelope.SealRawKey(plaintext, key)
	if err != nil {
		return nil, "", err
	}

	return sealed, "raw_key", nil
}

func sealWithRecipients(plaintext []byte, recStrs, recFiles []string) ([]byte, string, error) {
	recs, err := loadHybridRecipients(recStrs, recFiles)
	if err != nil {
		return nil, "", err
	}
	sealed, err := envelope.SealHybridPQMulti(plaintext, recs)
	if err != nil {
		return nil, "", err
	}
	if len(recs) > 1 {
		return sealed, "hybrid_pq_multi", nil
	}

	return sealed, "hybrid_pq", nil
}

func loadHybridRecipients(recStrs, recFiles []string) ([]*envelope.HybridRecipient, error) {
	rawList := make([]string, 0, len(recStrs)+len(recFiles))
	rawList = append(rawList, recStrs...)
	for _, f := range recFiles {
		b, err := os.ReadFile(f) //nolint:gosec // user-supplied recipient file path
		if err != nil {
			return nil, fmt.Errorf("read recipient file %s: %w", f, err)
		}
		for line := range strings.SplitSeq(string(b), "\n") {
			s := strings.TrimSpace(line)
			if s != "" && !strings.HasPrefix(s, "#") {
				rawList = append(rawList, s)
			}
		}
	}
	recs := make([]*envelope.HybridRecipient, 0, len(rawList))
	for _, raw := range rawList {
		rec, err := envelope.ParseHybridRecipient(raw)
		if err != nil {
			return nil, newCLIError("invalid_recipient", err.Error(), "check recipient key", 2)
		}
		recs = append(recs, rec)
	}

	return recs, nil
}

func decodeRawKeyEnv(envName string, getenv func(string) string) ([]byte, error) {
	val := strings.TrimSpace(getenv(envName))
	if val == "" {
		return nil, newCLIError(
			"missing_key",
			fmt.Sprintf("environment variable %s is empty", envName),
			"set a 32-byte hex or base64 key in "+envName,
			2,
		)
	}
	if b, err := hex.DecodeString(val); err == nil && len(b) == 32 {
		return b, nil
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(val); err == nil && len(b) == 32 {
			return b, nil
		}
	}

	return nil, newCLIError(
		"invalid_key",
		fmt.Sprintf("%s must decode to exactly 32 bytes (64 hex chars or base64)", envName),
		"generate a 32-byte key",
		2,
	)
}

func resolveSealPassphrase(passEnv string, ioStreams IO) ([]byte, error) {
	if passEnv != "" {
		v := ioStreams.Getenv(passEnv)
		if v == "" {
			return nil, newCLIError(
				"missing_passphrase",
				fmt.Sprintf("environment variable %s is empty", passEnv),
				"set a non-empty passphrase",
				2,
			)
		}

		return []byte(v), nil
	}
	p1, err := promptPassword("Passphrase: ", ioStreams)
	if err != nil {
		return nil, err
	}
	p2, err := promptPassword("Confirm passphrase: ", ioStreams)
	if err != nil {
		clear(p1)

		return nil, err
	}
	defer clear(p2)

	if !bytes.Equal(p1, p2) {
		clear(p1)

		return nil, newCLIError("passphrase_mismatch", "passphrases do not match", "try again", 2)
	}

	return p1, nil
}

func promptPassword(prompt string, ioStreams IO) ([]byte, error) {
	if ioStreams.PromptPass != nil {
		return ioStreams.PromptPass(prompt)
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, newCLIError(
			"non_interactive",
			"cannot prompt for passphrase without a TTY",
			"use --passphrase-env, --key-env, or --identity/--recipient",
			2,
		)
	}
	_, _ = fmt.Fprint(ioStreams.Stderr, prompt)
	pw, err := term.ReadPassword(fd)
	_, _ = fmt.Fprintln(ioStreams.Stderr)
	if err != nil {
		return nil, fmt.Errorf("read passphrase: %w", err)
	}
	if len(pw) == 0 {
		return nil, errors.New("passphrase must not be empty")
	}

	return pw, nil
}
