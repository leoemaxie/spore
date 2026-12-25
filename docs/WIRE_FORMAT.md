# Wire Format (`SPOR\x01` & `SPOR\x02`)

All bundle metadata and `.env` bytes live inside one XChaCha20-Poly1305 payload.

## SPOR v1 (`0x01`, Frozen)

```text
Offset  Size      Field
0       4 bytes   Magic ("SPOR")
4       1 byte    Version (0x01)
5       1 byte    KeyMode (0x01=Passphrase, 0x02=HybridPQ, 0x03=RawKey)
6       2 bytes   KeyParamsLen (big-endian uint16)
8       N bytes   KeyParams
8+N     24 bytes  XChaCha20-Poly1305 Nonce
32+N    M+16 B    Ciphertext || Poly1305 Tag
```

The full header (`0 .. 32+N`) is passed as AEAD AAD.

### Key Modes

- `0x01` Passphrase: `salt(16B) || time(4B) || memKiB(4B) || threads(1B)`
- `0x02` Hybrid PQ: `ephX25519Pub(32B) || mlkem768Ciphertext(1088B)`
- `0x03` Raw Key: empty `KeyParams`; 32-byte key supplied via `--key-env`.

## SPOR v2 (`0x02`, Multi-Recipient Hybrid PQ)

```text
Offset  Size      Field
0       4 bytes   Magic ("SPOR")
4       1 byte    Version (0x02)
5       1 byte    KeyMode (0x02=HybridPQ)
6       2 bytes   RecipientCount (big-endian uint16, 1..64)
8       K*1192 B  Wrapped DEK Slots
8+S     24 bytes  Payload XChaCha20-Poly1305 Nonce
32+S    M+16 B    Payload Ciphertext || Poly1305 Tag
```

Each 1192-byte slot is `ephX25519Pub(32B) || mlkem768Ciphertext(1088B) || wrapNonce(24B) || wrappedDEK(32+16B)` where `wrappedDEK` seals the 32-byte random DEK under the recipient's hybrid shared secret with `hybridCt` as AAD. The full v2 header (`0 .. 32+S`) is authenticated as payload AEAD AAD.
