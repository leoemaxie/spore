# Wire Format (`SPOR\x01`)

All bundle metadata and `.env` bytes live inside one XChaCha20-Poly1305 payload.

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

## Key Modes

- `0x01` Passphrase: `salt(16B) || time(4B) || memKiB(4B) || threads(1B)`
- `0x02` Hybrid PQ: `ephX25519Pub(32B) || mlkem768Ciphertext(1088B)`
- `0x03` Raw Key: empty `KeyParams`; 32-byte key supplied via `--key-env`.
