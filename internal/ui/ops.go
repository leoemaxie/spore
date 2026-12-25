/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package ui

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/leoemaxie/spore/internal/bundle"
	"github.com/leoemaxie/spore/internal/platform"
	"github.com/leoemaxie/spore/internal/scan"
	"github.com/leoemaxie/spore/pkg/envelope"
)

func (s *Server) handleKeygen(w io.Writer, r *liteReq) {
	var req keygenReq
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, statusBadRequest, err.Error())

		return
	}
	if req.OutputPath == "" {
		writeJSONError(w, statusBadRequest, "output_path is required")

		return
	}
	if !req.Force {
		if _, err := os.Lstat(req.OutputPath); !errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, statusConflict, "identity file already exists")

			return
		}
	}
	id, err := envelope.GenerateHybridIdentity()
	if err != nil {
		writeJSONError(w, statusInternalErr, err.Error())

		return
	}
	pubStr := id.Recipient().Encode()
	if err := writeKeygenFiles(req.OutputPath, id, pubStr); err != nil {
		writeJSONError(w, statusInternalErr, err.Error())

		return
	}
	writeJSON(w, statusOK, map[string]any{
		"ok":             true,
		"identity_path":  req.OutputPath,
		"recipient_path": req.OutputPath + ".pub",
		"recipient":      pubStr,
	})
}

func writeKeygenFiles(outPath string, id *envelope.HybridIdentity, pubStr string) error {
	privBytes := []byte(id.Encode() + "\n")
	defer clear(privBytes)

	if err := platform.WriteFilePrivateAtomic(outPath, privBytes); err != nil {
		return err
	}
	pubPath := outPath + ".pub"
	if err := os.MkdirAll(filepath.Dir(pubPath), 0o700); err != nil {
		return fmt.Errorf("create recipient dir: %w", err)
	}
	if err := os.WriteFile(pubPath, []byte(pubStr+"\n"), 0o600); err != nil {
		return fmt.Errorf("write recipient file: %w", err)
	}

	return nil
}

func packAndSeal(files []scan.FoundFile, passphrase, recipient string) ([]byte, string, error) {
	inputs := make([]bundle.InputFile, 0, len(files))
	for _, f := range files {
		inputs = append(inputs, bundle.InputFile{
			RelPath:    f.RelPath,
			Data:       f.Data,
			GitRemote:  f.GitRemote,
			GitRelPath: f.GitRelPath,
			Keys:       f.Keys,
		})
	}
	plain, _, err := bundle.Pack(inputs)
	if err != nil {
		return nil, "", err
	}
	defer clear(plain)

	if strings.TrimSpace(recipient) != "" {
		rec, err := envelope.ParseHybridRecipient(recipient)
		if err != nil {
			return nil, "", err
		}
		sealed, err := envelope.SealHybridPQ(plain, rec)

		return sealed, "hybrid_pq", err
	}
	pass := []byte(passphrase)
	defer clear(pass)
	sealed, err := envelope.SealPassphrase(plain, pass)

	return sealed, "passphrase", err
}

func openBundleFromReq(req openReq) (*bundle.Payload, error) {
	payload, _, err := openBundleWithMode(req)

	return payload, err
}

func openBundleWithMode(req openReq) (*bundle.Payload, byte, error) {
	if req.BundlePath == "" {
		return nil, 0, errors.New("bundle_path is required")
	}
	raw, err := os.ReadFile(req.BundlePath)
	if err != nil {
		return nil, 0, fmt.Errorf("read bundle: %w", err)
	}
	mode, err := envelope.InspectMode(raw)
	if err != nil {
		return nil, 0, err
	}
	plain, err := decryptUIBytes(raw, mode, req)
	if err != nil {
		return nil, 0, err
	}
	defer clear(plain)

	payload, err := bundle.Unpack(plain)

	return payload, mode, err
}

func writeUIStagedBundle(req openReq, mode byte, staged []bundle.InputFile) (string, error) {
	if len(staged) == 0 || req.DryRun {
		return "", nil
	}
	outPath := req.StageOut
	if outPath == "" {
		outPath = filepath.Join(req.DestDir, ".spore-pending.spore")
	}
	plain, _, err := bundle.Pack(staged)
	if err != nil {
		return "", err
	}
	defer clear(plain)

	sealed, err := resealUIBytes(plain, mode, req)
	if err != nil {
		return "", err
	}
	if err := platform.WriteFilePrivateAtomic(outPath, sealed); err != nil {
		return "", err
	}

	return outPath, nil
}

func resealUIBytes(plain []byte, mode byte, req openReq) ([]byte, error) {
	if mode == envelope.ModeHybridPQ {
		idPath := req.IdentityPath
		if idPath == "" {
			idPath = defaultUIIdentityPath()
		}
		idBytes, err := os.ReadFile(idPath) //nolint:gosec // user-selected identity file
		if err != nil {
			return nil, fmt.Errorf("read identity file: %w", err)
		}
		defer clear(idBytes)

		id, err := envelope.ParseHybridIdentity(string(idBytes))
		if err != nil {
			return nil, err
		}

		return envelope.SealHybridPQ(plain, id.Recipient())
	}
	pass := []byte(req.Passphrase)
	defer clear(pass)

	return envelope.SealPassphrase(plain, pass)
}

func decryptUIBytes(raw []byte, mode byte, req openReq) ([]byte, error) {
	switch mode {
	case envelope.ModeHybridPQ:
		idPath := req.IdentityPath
		if idPath == "" {
			idPath = defaultUIIdentityPath()
		}
		idBytes, err := os.ReadFile(idPath) //nolint:gosec // user-selected identity file
		if err != nil {
			return nil, fmt.Errorf("read identity file: %w", err)
		}
		defer clear(idBytes)

		id, err := envelope.ParseHybridIdentity(string(idBytes))
		if err != nil {
			return nil, err
		}

		return envelope.OpenHybridPQ(raw, id)
	case envelope.ModePassphrase:
		pass := []byte(req.Passphrase)
		defer clear(pass)

		return envelope.OpenPassphrase(raw, pass)
	default:
		return nil, errors.New("unsupported key mode for web UI")
	}
}

func defaultUIIdentityPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	cand := filepath.Join(home, ".spore", "identity.key")
	if info, err := os.Stat(cand); err == nil && !info.IsDir() {
		return cand
	}

	return ""
}
