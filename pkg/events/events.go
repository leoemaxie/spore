/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

// Package events defines the structured NDJSON event stream and command result
// envelopes shared with molt and automation agents.
package events

import (
	"encoding/json"
	"fmt"
	"io"
	"sync/atomic"
	"time"
)

const (
	// SchemaEvent identifies a single NDJSON progress event line.
	SchemaEvent = "spore.event.v1"
	// SchemaError identifies a structured command failure envelope.
	SchemaError = "spore.error.v1"
)

// Event is one newline-delimited progress record emitted under --json-stream.
type Event struct {
	Schema string `json:"schema"`
	Seq    int64  `json:"seq"`
	Time   string `json:"time"`
	Type   string `json:"type"`
	Data   any    `json:"data,omitempty"`
}

// Envelope is the final JSON result printed by any command under --json.
type Envelope struct {
	Schema string     `json:"schema"`
	OK     bool       `json:"ok"`
	Data   any        `json:"data,omitempty"`
	Error  *ErrorBody `json:"error,omitempty"`
}

// ErrorBody carries a machine-readable failure code and suggested next step.
type ErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Next    string `json:"next,omitempty"`
}

// Emitter writes optional streaming progress events and final result envelopes.
type Emitter struct {
	w      io.Writer
	stream bool
	seq    atomic.Int64
}

// NewEmitter constructs an Emitter targeting w. When stream is false, Emit is a no-op.
func NewEmitter(w io.Writer, stream bool) *Emitter {
	return &Emitter{w: w, stream: stream}
}

// Emit writes one spore.event.v1 NDJSON line when streaming is enabled.
func (e *Emitter) Emit(eventType string, data any) {
	if e == nil || !e.stream || e.w == nil {
		return
	}
	ev := Event{
		Schema: SchemaEvent,
		Seq:    e.seq.Add(1),
		Time:   time.Now().UTC().Format(time.RFC3339),
		Type:   eventType,
		Data:   data,
	}
	_ = writeJSONLine(e.w, ev) //nolint:gosec // event streaming is best-effort
}

// WriteResult writes a successful command result envelope to w.
func WriteResult(w io.Writer, schema string, data any) error {
	return writeJSONLine(w, Envelope{Schema: schema, OK: true, Data: data})
}

// WriteError writes a structured spore.error.v1 envelope to w.
func WriteError(w io.Writer, code, message, next string) error {
	return writeJSONLine(w, Envelope{
		Schema: SchemaError,
		OK:     false,
		Error:  &ErrorBody{Code: code, Message: message, Next: next},
	})
}

func writeJSONLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal json envelope: %w", err)
	}
	b = append(b, '\n')
	if _, err := w.Write(b); err != nil {
		return fmt.Errorf("write json envelope: %w", err)
	}

	return nil
}
