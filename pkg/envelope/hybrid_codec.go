/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package envelope

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const (
	identityPrefix  = "spore-id-v1:"
	recipientPrefix = "spore-pub-v1:"
	identityRawSize = x25519KeySize + mlkem.SeedSize
	recipientRawSz  = x25519KeySize + mlkem.EncapsulationKeySize768
)

// Encode serializes the hybrid private identity to a compact single-line string.
func (id *HybridIdentity) Encode() string {
	raw := make([]byte, 0, identityRawSize)
	raw = append(raw, id.x25519.Bytes()...)
	raw = append(raw, id.mlkem.Bytes()...)
	defer clear(raw)

	return identityPrefix + base64.RawURLEncoding.EncodeToString(raw)
}

// ParseHybridIdentity decodes a string produced by HybridIdentity.Encode.
func ParseHybridIdentity(s string) (*HybridIdentity, error) {
	trimmed := strings.TrimSpace(s)
	body, ok := strings.CutPrefix(trimmed, identityPrefix)
	if !ok {
		return nil, errors.New("invalid hybrid identity prefix")
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return nil, fmt.Errorf("decode hybrid identity: %w", err)
	}
	defer clear(raw)

	if len(raw) != identityRawSize {
		return nil, errors.New("invalid hybrid identity length")
	}
	xKey, err := ecdh.X25519().NewPrivateKey(raw[:x25519KeySize])
	if err != nil {
		return nil, fmt.Errorf("parse x25519 private key: %w", err)
	}
	pqKey, err := mlkem.NewDecapsulationKey768(raw[x25519KeySize:])
	if err != nil {
		return nil, fmt.Errorf("parse ml-kem-768 seed: %w", err)
	}

	return &HybridIdentity{x25519: xKey, mlkem: pqKey}, nil
}

// Encode serializes the hybrid public recipient key to a single-line string.
func (r *HybridRecipient) Encode() string {
	raw := make([]byte, 0, recipientRawSz)
	raw = append(raw, r.x25519.Bytes()...)
	raw = append(raw, r.mlkem.Bytes()...)

	return recipientPrefix + base64.RawURLEncoding.EncodeToString(raw)
}

// ParseHybridRecipient decodes a string produced by HybridRecipient.Encode.
func ParseHybridRecipient(s string) (*HybridRecipient, error) {
	trimmed := strings.TrimSpace(s)
	body, ok := strings.CutPrefix(trimmed, recipientPrefix)
	if !ok {
		return nil, errors.New("invalid hybrid recipient prefix")
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return nil, fmt.Errorf("decode hybrid recipient: %w", err)
	}
	if len(raw) != recipientRawSz {
		return nil, errors.New("invalid hybrid recipient length")
	}
	xPub, err := ecdh.X25519().NewPublicKey(raw[:x25519KeySize])
	if err != nil {
		return nil, fmt.Errorf("parse x25519 public key: %w", err)
	}
	pqPub, err := mlkem.NewEncapsulationKey768(raw[x25519KeySize:])
	if err != nil {
		return nil, fmt.Errorf("parse ml-kem-768 key: %w", err)
	}

	return &HybridRecipient{x25519: xPub, mlkem: pqPub}, nil
}
