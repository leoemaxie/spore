/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package envelope

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// Magic identifies the frozen SPOR wire format header prefix.
	Magic = "SPOR"
	// FormatVersion identifies the frozen SPOR v1 wire format.
	FormatVersion  = byte(0x01)
	headerPrefixSz = 4 + 1 + 1 + 2

	// ModePassphrase seals payloads with Argon2id + XChaCha20-Poly1305.
	ModePassphrase byte = 0x01
	// ModeHybridPQ seals payloads with X25519 + ML-KEM-768 hybrid encryption.
	ModeHybridPQ byte = 0x02
	// ModeRawKey seals payloads with a caller-supplied 32-byte ephemeral key.
	ModeRawKey byte = 0x03

	argonSaltLen    = 16
	argonParamLen   = argonSaltLen + 4 + 4 + 1
	argonDefaultT   = uint32(3)
	argonDefaultMem = uint32(64 * 1024)
	argonDefaultP   = uint8(4)
	argonMaxMemKiB  = uint32(512 * 1024)
	argonMaxT       = uint32(16)
	rawKeySize      = chacha20poly1305.KeySize
)

var (
	// ErrInvalidHeader indicates a non-spore file or malformed v1 header.
	ErrInvalidHeader = errors.New("invalid spore bundle header")
	// ErrDecryptFailed indicates wrong key material or tampered ciphertext/AAD.
	ErrDecryptFailed = errors.New("decryption failed: wrong key or corrupted bundle")
)

// InspectMode validates the v1/v2 header and returns its key mode without decrypting.
func InspectMode(bundle []byte) (byte, error) {
	if len(bundle) >= 5 && bundle[4] == FormatVersionV2 {
		if _, _, _, _, _, err := parseV2Header(bundle); err != nil {
			return 0, err
		}

		return ModeHybridPQ, nil
	}
	mode, _, _, _, _, err := parseHeader(bundle)
	if err != nil {
		return 0, err
	}

	return mode, nil
}

// SealPassphrase encrypts plaintext with Argon2id + XChaCha20-Poly1305.
func SealPassphrase(plaintext, passphrase []byte) ([]byte, error) {
	if len(passphrase) == 0 {
		return nil, errors.New("passphrase must not be empty")
	}
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	params := encodeArgonParams(salt, argonDefaultT, argonDefaultMem, argonDefaultP)
	key := argon2.IDKey(passphrase, salt, argonDefaultT, argonDefaultMem, argonDefaultP, 32)
	defer clear(key)

	return sealWithKey(ModePassphrase, params, key, plaintext)
}

// SealHybridPQ encrypts plaintext for a post-quantum hybrid recipient.
func SealHybridPQ(plaintext []byte, recipient *HybridRecipient) ([]byte, error) {
	if recipient == nil {
		return nil, errors.New("recipient must not be nil")
	}
	key, ct, err := recipient.Encapsulate()
	if err != nil {
		return nil, err
	}
	defer clear(key)

	return sealWithKey(ModeHybridPQ, ct, key, plaintext)
}

// SealRawKey encrypts plaintext with a caller-supplied 32-byte ephemeral key.
func SealRawKey(plaintext, key []byte) ([]byte, error) {
	if len(key) != rawKeySize {
		return nil, errors.New("raw key must be exactly 32 bytes")
	}

	return sealWithKey(ModeRawKey, nil, key, plaintext)
}

// OpenPassphrase decrypts a passphrase-sealed bundle.
func OpenPassphrase(bundle, passphrase []byte) ([]byte, error) {
	mode, params, nonce, ct, aad, err := parseHeader(bundle)
	if err != nil {
		return nil, err
	}
	if mode != ModePassphrase || len(params) != argonParamLen {
		return nil, ErrInvalidHeader
	}
	salt, t, mem, p := decodeArgonParams(params)
	if t == 0 || t > argonMaxT || mem < 8*1024 || mem > argonMaxMemKiB || p == 0 {
		return nil, ErrInvalidHeader
	}
	key := argon2.IDKey(passphrase, salt, t, mem, p, 32)
	defer clear(key)

	return openWithKey(key, nonce, ct, aad)
}

// OpenHybridPQ decrypts a hybrid post-quantum sealed bundle (v1 or v2 multi-recipient).
func OpenHybridPQ(bundle []byte, id *HybridIdentity) ([]byte, error) {
	if id == nil {
		return nil, errors.New("identity must not be nil")
	}
	if len(bundle) >= 5 && bundle[4] == FormatVersionV2 {
		return openHybridPQV2(bundle, id)
	}
	mode, params, nonce, ct, aad, err := parseHeader(bundle)
	if err != nil {
		return nil, err
	}
	if mode != ModeHybridPQ {
		return nil, ErrInvalidHeader
	}
	key, err := id.Decapsulate(params)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	defer clear(key)

	return openWithKey(key, nonce, ct, aad)
}

// OpenRawKey decrypts a bundle sealed with a 32-byte ephemeral key.
func OpenRawKey(bundle, key []byte) ([]byte, error) {
	if len(key) != rawKeySize {
		return nil, errors.New("raw key must be exactly 32 bytes")
	}
	mode, params, nonce, ct, aad, err := parseHeader(bundle)
	if err != nil {
		return nil, err
	}
	if mode != ModeRawKey || len(params) != 0 {
		return nil, ErrInvalidHeader
	}

	return openWithKey(key, nonce, ct, aad)
}

func sealWithKey(mode byte, params, key, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("init aead: %w", err)
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	aad := buildHeader(mode, params, nonce)
	out := make([]byte, 0, len(aad)+len(plaintext)+aead.Overhead())
	out = append(out, aad...)

	return aead.Seal(out, nonce, plaintext, aad), nil
}

func openWithKey(key, nonce, ct, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("init aead: %w", err)
	}
	pt, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}

	return pt, nil
}

func buildHeader(mode byte, params, nonce []byte) []byte {
	hdr := make([]byte, headerPrefixSz+len(params)+len(nonce))
	copy(hdr[0:4], Magic)
	hdr[4] = FormatVersion
	hdr[5] = mode
	binary.BigEndian.PutUint16(hdr[6:8], uint16(len(params))) //nolint:gosec // bounded len
	copy(hdr[8:8+len(params)], params)
	copy(hdr[8+len(params):], nonce)

	return hdr
}

func parseHeader(bundle []byte) (mode byte, params, nonce, ct, aad []byte, err error) {
	minLen := headerPrefixSz + chacha20poly1305.NonceSizeX + chacha20poly1305.Overhead
	if len(bundle) < minLen || !bytes.Equal(bundle[0:4], []byte(Magic)) {
		return 0, nil, nil, nil, nil, ErrInvalidHeader
	}
	if bundle[4] != FormatVersion {
		return 0, nil, nil, nil, nil, ErrInvalidHeader
	}
	pLen := int(binary.BigEndian.Uint16(bundle[6:8]))
	aadEnd := headerPrefixSz + pLen + chacha20poly1305.NonceSizeX
	if len(bundle) < aadEnd+chacha20poly1305.Overhead {
		return 0, nil, nil, nil, nil, ErrInvalidHeader
	}
	params = bundle[headerPrefixSz : headerPrefixSz+pLen]
	nonce = bundle[headerPrefixSz+pLen : aadEnd]

	return bundle[5], params, nonce, bundle[aadEnd:], bundle[:aadEnd], nil
}

func encodeArgonParams(salt []byte, t, mem uint32, p uint8) []byte {
	b := make([]byte, argonParamLen)
	copy(b[0:argonSaltLen], salt)
	binary.BigEndian.PutUint32(b[16:20], t)
	binary.BigEndian.PutUint32(b[20:24], mem)
	b[24] = p

	return b
}

func decodeArgonParams(b []byte) (salt []byte, t, mem uint32, p uint8) {
	return b[0:argonSaltLen],
		binary.BigEndian.Uint32(b[16:20]),
		binary.BigEndian.Uint32(b[20:24]),
		b[24]
}
