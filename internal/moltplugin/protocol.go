/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

// Package moltplugin implements the Molt Plugin API v1 JSON protocol for spore.
// It uses only the Go standard library so spore keeps zero dependency on molt.
package moltplugin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
)

// APIVersion is the frozen Molt executable plugin protocol version.
const APIVersion = 1

// Protocol method names sent on stdin and as argv[1].
const (
	MethodDescribe = "describe"
	MethodDetect   = "detect"
	MethodCollect  = "collect"
	MethodPlan     = "plan"
	MethodDoctor   = "doctor"
)

// Info describes the plugin to Molt.
type Info struct {
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	API          int      `json:"api"`
	Description  string   `json:"description"`
	Homepage     string   `json:"homepage,omitempty"`
	Platforms    []string `json:"platforms,omitempty"`
	Capabilities []string `json:"capabilities"`
	Priority     int      `json:"priority,omitempty"`
}

// Platform identifies the host machine running the plugin.
type Platform struct {
	OS   string `json:"os"`
	Arch string `json:"arch"`
	Home string `json:"home"`
}

// Item mirrors Molt's manifest.Item JSON shape.
type Item struct {
	ID      string            `json:"id"`
	Kind    string            `json:"kind"`
	Name    string            `json:"name"`
	Version string            `json:"version,omitempty"`
	Source  string            `json:"source,omitempty"`
	Plugin  string            `json:"plugin"`
	Include bool              `json:"include"`
	Note    string            `json:"note,omitempty"`
	Attrs   map[string]string `json:"attrs,omitempty"`
}

// Manifest carries the subset of Molt's manifest inspected by doctor.
type Manifest struct {
	Schema int    `json:"schema"`
	Items  []Item `json:"items"`
}

// Action is one proposed change returned by plan.
type Action struct {
	ID          string   `json:"id,omitempty"`
	Plugin      string   `json:"plugin"`
	ItemID      string   `json:"item_id,omitempty"`
	Type        string   `json:"type"`
	Status      string   `json:"status"`
	Description string   `json:"description"`
	Reason      string   `json:"reason,omitempty"`
	Command     []string `json:"command,omitempty"`
	Requires    []string `json:"requires,omitempty"`
}

// Finding is one diagnostic reported by doctor.
type Finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
	Fix      string `json:"fix,omitempty"`
	Plugin   string `json:"plugin,omitempty"`
	ItemID   string `json:"item_id,omitempty"`
	Location string `json:"location,omitempty"`
}

// Request is one JSON request written to the plugin's stdin by Molt.
type Request struct {
	API      int       `json:"api"`
	Method   string    `json:"method"`
	Platform Platform  `json:"platform"`
	Items    []Item    `json:"items,omitempty"`
	Manifest *Manifest `json:"manifest,omitempty"`
}

// Response is one JSON response written to stdout for Molt.
type Response struct {
	API      int       `json:"api"`
	Info     *Info     `json:"info,omitempty"`
	Detected *bool     `json:"detected,omitempty"`
	Items    []Item    `json:"items,omitempty"`
	Actions  []Action  `json:"actions,omitempty"`
	Findings []Finding `json:"findings,omitempty"`
	Error    string    `json:"error,omitempty"`
}

// Serve reads one Molt JSON request from r, dispatches it to h, and writes
// one JSON response to w. It returns an error when the response carries Error.
func Serve(ctx context.Context, r io.Reader, w io.Writer, h *Handler) error {
	var req Request
	if err := json.NewDecoder(r).Decode(&req); err != nil {
		errResp := Response{API: APIVersion, Error: "decode request: " + err.Error()}
		_ = writeResp(w, errResp) //nolint:gosec // best-effort error response

		return fmt.Errorf("decode request: %w", err)
	}
	if req.API != 0 && req.API != APIVersion {
		msg := fmt.Sprintf("unsupported plugin API version %d", req.API)
		_ = writeResp(w, Response{API: APIVersion, Error: msg}) //nolint:gosec // best-effort resp

		return fmt.Errorf("%s", msg)
	}

	resp, err := dispatch(ctx, req, h)
	if err != nil {
		errResp := Response{API: APIVersion, Error: err.Error()}
		_ = writeResp(w, errResp) //nolint:gosec // best-effort error resp

		return err
	}
	resp.API = APIVersion

	return writeResp(w, resp)
}

func dispatch(ctx context.Context, req Request, h *Handler) (Response, error) {
	switch req.Method {
	case MethodDescribe:
		info := h.Info()

		return Response{Info: &info}, nil
	case MethodDetect:
		ok := h.Detect(ctx, req)

		return Response{Detected: &ok}, nil
	case MethodCollect:
		items, err := h.Collect(ctx, req)

		return Response{Items: items}, err
	case MethodPlan:
		actions, err := h.Plan(ctx, req)

		return Response{Actions: actions}, err
	case MethodDoctor:
		findings := h.Doctor(ctx, req)

		return Response{Findings: findings}, nil
	default:
		return Response{}, fmt.Errorf("unknown method %q", req.Method)
	}
}

func writeResp(w io.Writer, resp Response) error {
	b, err := json.Marshal(resp)
	if err != nil {
		return fmt.Errorf("marshal response: %w", err)
	}
	b = append(b, '\n')
	if _, err := w.Write(b); err != nil {
		return fmt.Errorf("write response: %w", err)
	}

	return nil
}
