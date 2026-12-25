/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package ui

import (
	"io"
	"path/filepath"

	"github.com/leoemaxie/spore/internal/apply"
	"github.com/leoemaxie/spore/internal/platform"
	"github.com/leoemaxie/spore/internal/scan"
)

type packReq struct {
	SourceDir        string `json:"source_dir"`
	OutputPath       string `json:"output_path"`
	Passphrase       string `json:"passphrase"`
	Recipient        string `json:"recipient"`
	IncludeTemplates bool   `json:"include_templates"`
}

type openReq struct {
	BundlePath   string `json:"bundle_path"`
	DestDir      string `json:"dest_dir"`
	Passphrase   string `json:"passphrase"`
	IdentityPath string `json:"identity_path"`
	OnConflict   string `json:"on_conflict"`
	MissingRepo  string `json:"missing_repo"`
	StageOut     string `json:"stage_out"`
	ShowKeys     bool   `json:"show_keys"`
	DryRun       bool   `json:"dry_run"`
}

type keygenReq struct {
	OutputPath string `json:"output_path"`
	Force      bool   `json:"force"`
}

func (s *Server) handlePack(w io.Writer, r *liteReq) {
	var req packReq
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, statusBadRequest, err.Error())

		return
	}
	if req.SourceDir == "" || req.OutputPath == "" {
		writeJSONError(w, statusBadRequest, "source_dir and output_path are required")

		return
	}
	scanRes, err := scan.Scan(req.SourceDir, scan.Options{
		IncludeTemplates: req.IncludeTemplates,
	}, nil)
	if err != nil {
		writeJSONError(w, statusBadRequest, err.Error())

		return
	}
	sealed, mode, err := packAndSeal(scanRes.Files, req.Passphrase, req.Recipient)
	if err != nil {
		writeJSONError(w, statusBadRequest, err.Error())

		return
	}
	if err := platform.WriteFilePrivateAtomic(req.OutputPath, sealed); err != nil {
		writeJSONError(w, statusInternalErr, err.Error())

		return
	}
	absOut, err := filepath.Abs(req.OutputPath)
	if err != nil {
		absOut = req.OutputPath
	}
	writeJSON(w, statusOK, map[string]any{
		"ok":            true,
		"count":         len(scanRes.Files),
		"bytes":         len(sealed),
		"skipped_count": len(scanRes.Skipped),
		"mode":          mode,
		"output":        absOut,
	})
}

func (s *Server) handleInspect(w io.Writer, r *liteReq) {
	var req openReq
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, statusBadRequest, err.Error())

		return
	}
	payload, err := openBundleFromReq(req)
	if err != nil {
		writeJSONError(w, statusBadRequest, err.Error())

		return
	}
	writeJSON(w, statusOK, map[string]any{
		"ok":       true,
		"manifest": payload.Manifest,
	})
}

func (s *Server) handleDiff(w io.Writer, r *liteReq) {
	var req openReq
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, statusBadRequest, err.Error())

		return
	}
	if req.DestDir == "" {
		writeJSONError(w, statusBadRequest, "dest_dir is required")

		return
	}
	payload, err := openBundleFromReq(req)
	if err != nil {
		writeJSONError(w, statusBadRequest, err.Error())

		return
	}
	items, err := apply.DiffWithOptions(req.DestDir, payload, req.ShowKeys)
	if err != nil {
		writeJSONError(w, statusInternalErr, err.Error())

		return
	}
	writeJSON(w, statusOK, map[string]any{"ok": true, "items": items})
}

func (s *Server) handleUnpack(w io.Writer, r *liteReq) {
	var req openReq
	if err := decodeJSONBody(r, &req); err != nil {
		writeJSONError(w, statusBadRequest, err.Error())

		return
	}
	if req.DestDir == "" {
		writeJSONError(w, statusBadRequest, "dest_dir is required")

		return
	}
	payload, mode, err := openBundleWithMode(req)
	if err != nil {
		writeJSONError(w, statusBadRequest, err.Error())

		return
	}
	rep, err := apply.Apply(req.DestDir, payload, apply.Options{
		OnConflict:  apply.ConflictPolicy(req.OnConflict),
		MissingRepo: apply.MissingRepoPolicy(req.MissingRepo),
		DryRun:      req.DryRun,
	}, nil)
	if err != nil {
		writeJSONError(w, statusInternalErr, err.Error())

		return
	}
	stagedPath, err := writeUIStagedBundle(req, mode, rep.Staged)
	if err != nil {
		writeJSONError(w, statusInternalErr, err.Error())

		return
	}
	writeJSON(w, statusOK, map[string]any{
		"ok":            true,
		"report":        rep,
		"staged_bundle": stagedPath,
	})
}
