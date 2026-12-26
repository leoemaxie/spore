/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

// Package envelope implements the frozen SPOR v1 post-quantum encrypted bundle
// format using XChaCha20-Poly1305, Argon2id, and hybrid X25519 + ML-KEM-768.
package envelope

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"errors"
	"fmt"
)

const (
	x25519KeySize = 32
	hybridLabel   = "spore-hybrid-x25519-mlkem768-v1"
	hybridCtSize  = x25519KeySize + mlkem.CiphertextSize768
)

// HybridIdentity holds paired classical X25519 and post-quantum ML-KEM-768 keys.
type HybridIdentity struct {
	x25519 *ecdh.PrivateKey
	mlkem  *mlkem.DecapsulationKey768
}

// HybridRecipient is the public counterpart used to seal bundles for an identity.
type HybridRecipient struct {
	x25519 *ecdh.PublicKey
	mlkem  *mlkem.EncapsulationKey768
}

// GenerateHybridIdentity creates a fresh X25519 + ML-KEM-768 keypair.
func GenerateHybridIdentity() (*HybridIdentity, error) {
	xKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate x25519 key: %w", err)
	}
	pqKey, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("generate ml-kem-768 key: %w", err)
	}

	return &HybridIdentity{x25519: xKey, mlkem: pqKey}, nil
}

// Recipient returns the public encryption target for this identity.
func (id *HybridIdentity) Recipient() *HybridRecipient {
	return &HybridRecipient{
		x25519: id.x25519.PublicKey(),
		mlkem:  id.mlkem.EncapsulationKey(),
	}
}

// Encapsulate derives a 32-byte symmetric key and wire-encoded hybrid ciphertext.
func (r *HybridRecipient) Encapsulate() (sharedKey, ciphertext []byte, err error) {
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate ephemeral x25519: %w", err)
	}
	ssClassic, err := ephPriv.ECDH(r.x25519)
	if err != nil {
		return nil, nil, fmt.Errorf("x25519 key agreement: %w", err)
	}
	defer clear(ssClassic)

	ssPQ, ctPQ := r.mlkem.Encapsulate()
	defer clear(ssPQ)

	ephPub := ephPriv.PublicKey().Bytes()
	sharedKey = combineSecrets(ssPQ, ssClassic, ephPub, r.x25519.Bytes())

	ciphertext = make([]byte, 0, hybridCtSize)
	ciphertext = append(ciphertext, ephPub...)
	ciphertext = append(ciphertext, ctPQ...)

	return sharedKey, ciphertext, nil
}

// Decapsulate recovers the 32-byte symmetric key from a wire-encoded ciphertext.
func (id *HybridIdentity) Decapsulate(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != hybridCtSize {
		return nil, errors.New("invalid hybrid ciphertext length")
	}
	ephPubBytes := ciphertext[:x25519KeySize]
	ctPQ := ciphertext[x25519KeySize:]

	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
	if err != nil {
		return nil, fmt.Errorf("parse ephemeral x25519 pubkey: %w", err)
	}
	ssClassic, err := id.x25519.ECDH(ephPub)
	if err != nil {
		return nil, fmt.Errorf("x25519 decapsulation: %w", err)
	}
	defer clear(ssClassic)

	ssPQ, err := id.mlkem.Decapsulate(ctPQ)
	if err != nil {
		return nil, fmt.Errorf("ml-kem-768 decapsulation: %w", err)
	}
	defer clear(ssPQ)

	return combineSecrets(ssPQ, ssClassic, ephPubBytes, id.x25519.PublicKey().Bytes()), nil
}

// combineSecrets binds both shared secrets and the X25519 transcript into one
// 256-bit key (X-Wing combiner pattern) to prevent cross-context substitution.
func combineSecrets(ssPQ, ssClassic, ephPub, recPub []byte) []byte {
	h := sha3.New256()
	_, _ = h.Write(ssPQ)                //nolint:gosec // hash.Hash.Write never errors
	_, _ = h.Write(ssClassic)           //nolint:gosec // hash.Hash.Write never errors
	_, _ = h.Write(ephPub)              //nolint:gosec // hash.Hash.Write never errors
	_, _ = h.Write(recPub)              //nolint:gosec // hash.Hash.Write never errors
	_, _ = h.Write([]byte(hybridLabel)) //nolint:gosec // hash.Hash.Write never errors

	return h.Sum(nil)
}
