/*
Copyright (c) 2026 Emmanuel Lafenwa.
SPDX-License-Identifier: MIT
*/

package envelope_test

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/leoemaxie/spore/pkg/envelope"
)

func TestPassphraseRoundTripAndTamperRejection(t *testing.T) {
	t.Parallel()

	secret := []byte("DATABASE_URL=postgres://user:pass@localhost/db\n")
	pass := []byte("correct-horse-battery-staple")

	sealed, err := envelope.SealPassphrase(secret, pass)
	if err != nil {
		t.Fatalf("seal failed: %v", err)
	}
	if bytes.Contains(sealed, []byte("DATABASE_URL")) {
		t.Fatal("plaintext leaked into sealed bundle")
	}

	got, err := envelope.OpenPassphrase(sealed, pass)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("roundtrip mismatch: err=%v", err)
	}

	if _, err := envelope.OpenPassphrase(sealed, []byte("wrong")); !errors.Is(
		err, envelope.ErrDecryptFailed,
	) {
		t.Fatalf("expected ErrDecryptFailed, got %v", err)
	}

	// Flipping an authenticated header byte (AAD) must reject decryption.
	aadTampered := bytes.Clone(sealed)
	aadTampered[8] ^= 0x01
	if _, err := envelope.OpenPassphrase(aadTampered, pass); !errors.Is(
		err, envelope.ErrDecryptFailed,
	) {
		t.Fatalf("expected ErrDecryptFailed on AAD tamper, got %v", err)
	}

	// Flipping a ciphertext byte must reject decryption.
	ctTampered := bytes.Clone(sealed)
	ctTampered[len(ctTampered)-1] ^= 0x01
	if _, err := envelope.OpenPassphrase(ctTampered, pass); !errors.Is(
		err, envelope.ErrDecryptFailed,
	) {
		t.Fatalf("expected ErrDecryptFailed on ciphertext tamper, got %v", err)
	}
}

func TestHybridPQRoundTripCodecAndWrongIdentity(t *testing.T) {
	t.Parallel()

	alice, err := envelope.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("generate alice: %v", err)
	}
	bob, err := envelope.GenerateHybridIdentity()
	if err != nil {
		t.Fatalf("generate bob: %v", err)
	}

	recParsed, err := envelope.ParseHybridRecipient(alice.Recipient().Encode())
	if err != nil {
		t.Fatalf("parse recipient: %v", err)
	}
	idParsed, err := envelope.ParseHybridIdentity(alice.Encode())
	if err != nil {
		t.Fatalf("parse identity: %v", err)
	}

	payload := []byte("STRIPE_SECRET=sk_live_example\n")
	sealed, err := envelope.SealHybridPQ(payload, recParsed)
	if err != nil {
		t.Fatalf("seal hybrid: %v", err)
	}

	got, err := envelope.OpenHybridPQ(sealed, idParsed)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("hybrid roundtrip failed: err=%v", err)
	}

	if _, err := envelope.OpenHybridPQ(sealed, bob); !errors.Is(err, envelope.ErrDecryptFailed) {
		t.Fatalf("wrong identity must fail, got %v", err)
	}
}

func TestHybridPQMultiRecipientRoundTripAndTamper(t *testing.T) {
	t.Parallel()

	alice, err := envelope.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := envelope.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	backup, err := envelope.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	eve, err := envelope.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}

	payload := []byte("MULTI_SECRET=top_secret_v2\n")
	sealed, err := envelope.SealHybridPQMulti(payload, []*envelope.HybridRecipient{
		alice.Recipient(), bob.Recipient(), backup.Recipient(),
	})
	if err != nil {
		t.Fatalf("SealHybridPQMulti: %v", err)
	}
	if sealed[4] != envelope.FormatVersionV2 {
		t.Fatalf("expected v2 header, got 0x%x", sealed[4])
	}
	if mode, err := envelope.InspectMode(sealed); err != nil || mode != envelope.ModeHybridPQ {
		t.Fatalf("InspectMode got %x err=%v", mode, err)
	}
	for name, id := range map[string]*envelope.HybridIdentity{
		"alice": alice, "bob": bob, "backup": backup,
	} {
		got, err := envelope.OpenHybridPQ(sealed, id)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("%s failed to open multi-recipient bundle: err=%v", name, err)
		}
	}
	if _, err := envelope.OpenHybridPQ(sealed, eve); !errors.Is(err, envelope.ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed for unauthorized identity, got %v", err)
	}
	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := envelope.OpenHybridPQ(tampered, alice); !errors.Is(
		err, envelope.ErrDecryptFailed,
	) {
		t.Fatalf("expected ErrDecryptFailed on tampered v2 ciphertext, got %v", err)
	}
}

func TestRawKeyRoundTripAndFreezeContract(t *testing.T) {
	t.Parallel()

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("rand key: %v", err)
	}
	payload := []byte("API_KEY=ephemeral\n")
	sealed, err := envelope.SealRawKey(payload, key)
	if err != nil {
		t.Fatalf("seal raw: %v", err)
	}
	mode, err := envelope.InspectMode(sealed)
	if err != nil || mode != envelope.ModeRawKey {
		t.Fatalf("inspect mode got %x, err=%v", mode, err)
	}
	got, err := envelope.OpenRawKey(sealed, key)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("raw roundtrip failed: err=%v", err)
	}

	raw, err := os.ReadFile("testdata/wire.v1.json")
	if err != nil {
		t.Fatalf("read wire freeze fixture: %v", err)
	}
	var spec struct {
		Magic      string `json:"magic"`
		Version    byte   `json:"version"`
		Passphrase byte   `json:"mode_passphrase"`
		HybridPQ   byte   `json:"mode_hybrid_pq"`
		RawKey     byte   `json:"mode_raw_key"`
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatalf("unmarshal wire fixture: %v", err)
	}
	if spec.Magic != envelope.Magic || spec.Version != envelope.FormatVersion ||
		spec.Passphrase != envelope.ModePassphrase ||
		spec.HybridPQ != envelope.ModeHybridPQ ||
		spec.RawKey != envelope.ModeRawKey {
		t.Fatal("SPOR v1 wire constants drifted from frozen testdata/wire.v1.json")
	}
}
