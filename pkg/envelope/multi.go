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

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// FormatVersionV2 identifies the SPOR v2 multi-recipient hybrid PQ format.
	FormatVersionV2  = byte(0x02)
	maxRecipientsV2  = 64
	wrapCipherLen    = rawKeySize + chacha20poly1305.Overhead
	recipientSlotLen = hybridCtSize + chacha20poly1305.NonceSizeX + wrapCipherLen
)

// SealHybridPQMulti encrypts plaintext for one or more hybrid PQ recipients.
// Single-recipient calls emit the frozen v1 format; multi-recipient calls emit
// SPOR v2 with one wrapped DEK slot per recipient.
func SealHybridPQMulti(plaintext []byte, recipients []*HybridRecipient) ([]byte, error) {
	if len(recipients) == 0 {
		return nil, errors.New("at least one recipient is required")
	}
	if len(recipients) == 1 {
		return SealHybridPQ(plaintext, recipients[0])
	}
	if len(recipients) > maxRecipientsV2 {
		return nil, fmt.Errorf("too many recipients (max %d)", maxRecipientsV2)
	}
	dek := make([]byte, rawKeySize)
	if _, err := rand.Read(dek); err != nil {
		return nil, fmt.Errorf("generate dek: %w", err)
	}
	defer clear(dek)

	slots, err := wrapDEKForRecipients(dek, recipients)
	if err != nil {
		return nil, err
	}

	return sealV2WithDEK(len(recipients), slots, dek, plaintext)
}

func wrapDEKForRecipients(dek []byte, recipients []*HybridRecipient) ([]byte, error) {
	slots := make([]byte, 0, len(recipients)*recipientSlotLen)
	for _, rec := range recipients {
		if rec == nil {
			return nil, errors.New("recipient must not be nil")
		}
		slot, err := buildRecipientSlot(dek, rec)
		if err != nil {
			return nil, err
		}
		slots = append(slots, slot...)
	}

	return slots, nil
}

func buildRecipientSlot(dek []byte, rec *HybridRecipient) ([]byte, error) {
	kek, hybridCt, err := rec.Encapsulate()
	if err != nil {
		return nil, err
	}
	defer clear(kek)

	aead, err := chacha20poly1305.NewX(kek)
	if err != nil {
		return nil, fmt.Errorf("init wrap aead: %w", err)
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate wrap nonce: %w", err)
	}
	wrapped := aead.Seal(nil, nonce, dek, hybridCt)

	slot := make([]byte, 0, recipientSlotLen)
	slot = append(slot, hybridCt...)
	slot = append(slot, nonce...)
	slot = append(slot, wrapped...)

	return slot, nil
}

func sealV2WithDEK(count int, slots, dek, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return nil, fmt.Errorf("init payload aead: %w", err)
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate payload nonce: %w", err)
	}
	aad := make([]byte, headerPrefixSz+len(slots)+len(nonce))
	copy(aad[0:4], Magic)
	aad[4] = FormatVersionV2
	aad[5] = ModeHybridPQ
	binary.BigEndian.PutUint16(aad[6:8], uint16(count)) //nolint:gosec // bounded count
	copy(aad[8:8+len(slots)], slots)
	copy(aad[8+len(slots):], nonce)

	out := make([]byte, 0, len(aad)+len(plaintext)+aead.Overhead())
	out = append(out, aad...)

	return aead.Seal(out, nonce, plaintext, aad), nil
}

func openHybridPQV2(bundle []byte, id *HybridIdentity) ([]byte, error) {
	count, slots, nonce, ct, aad, err := parseV2Header(bundle)
	if err != nil {
		return nil, err
	}
	for i := range count {
		off := i * recipientSlotLen
		dek, ok := tryUnwrapSlot(slots[off:off+recipientSlotLen], id)
		if !ok {
			continue
		}
		defer clear(dek)

		return openWithKey(dek, nonce, ct, aad)
	}

	return nil, ErrDecryptFailed
}

func tryUnwrapSlot(slot []byte, id *HybridIdentity) ([]byte, bool) {
	hybridCt := slot[:hybridCtSize]
	nonce := slot[hybridCtSize : hybridCtSize+chacha20poly1305.NonceSizeX]
	wrapped := slot[hybridCtSize+chacha20poly1305.NonceSizeX:]

	kek, err := id.Decapsulate(hybridCt)
	if err != nil {
		return nil, false
	}
	defer clear(kek)

	dek, err := openWithKey(kek, nonce, wrapped, hybridCt)
	if err != nil || len(dek) != rawKeySize {
		clear(dek)

		return nil, false
	}

	return dek, true
}

func parseV2Header(
	bundle []byte,
) (count int, slots, nonce, ct, aad []byte, err error) {
	minLen := headerPrefixSz + recipientSlotLen + chacha20poly1305.NonceSizeX +
		chacha20poly1305.Overhead
	if len(bundle) < minLen || !bytes.Equal(bundle[0:4], []byte(Magic)) {
		return 0, nil, nil, nil, nil, ErrInvalidHeader
	}
	if bundle[4] != FormatVersionV2 || bundle[5] != ModeHybridPQ {
		return 0, nil, nil, nil, nil, ErrInvalidHeader
	}
	count = int(binary.BigEndian.Uint16(bundle[6:8]))
	if count == 0 || count > maxRecipientsV2 {
		return 0, nil, nil, nil, nil, ErrInvalidHeader
	}
	slotsLen := count * recipientSlotLen
	aadEnd := headerPrefixSz + slotsLen + chacha20poly1305.NonceSizeX
	if len(bundle) < aadEnd+chacha20poly1305.Overhead {
		return 0, nil, nil, nil, nil, ErrInvalidHeader
	}
	slots = bundle[headerPrefixSz : headerPrefixSz+slotsLen]
	nonce = bundle[headerPrefixSz+slotsLen : aadEnd]

	return count, slots, nonce, bundle[aadEnd:], bundle[:aadEnd], nil
}
