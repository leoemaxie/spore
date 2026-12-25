# Security

`spore` moves live credentials (`.env` files). Post-quantum confidentiality,
filesystem confinement, and zero secret exposure in logs or structured output
are non-negotiable invariants.

## Threat Model

The primary long-term adversary is **Harvest Now, Decrypt Later (HNDL)**: an
attacker who copies a `.spore` bundle from a USB drive, cloud sync folder, or
transfer channel today and stores it until a cryptographically relevant quantum
computer exists.

Secondary adversaries include untrusted or tampered bundles attempting path
traversal (`../`), symlink escape, decompression bombs, or silent overwrites.

## Cryptographic Primitives

| Layer | Primitive | Rationale |
| :--- | :--- | :--- |
| Payload AEAD | XChaCha20-Poly1305 (256-bit key, 192-bit nonce) | >=128-bit post-quantum security; random 192-bit nonce avoids reuse risk. |
| Passphrase KDF | Argon2id (`t=3`, `m=64 MiB`, `p=4`, 16B salt) | Memory-hard brute-force resistance producing a 256-bit key. |
| Public-Key KEM | Hybrid X25519 + ML-KEM-768 (FIPS 203, Go stdlib) | X-Wing-style SHA3-256 combiner: holds if either ECDH or ML-KEM holds. |
| Compression | Bounded `compress/gzip` inside AEAD (64 MiB cap) | Hides metadata and bounds memory against decompression bombs. |

## Non-Negotiable Invariants

1. **Zero plaintext temp files:** Packing and unpacking occur strictly in memory.
2. **Immediate key zeroization:** Derived keys, shared secrets, and passphrases
   are wiped with `clear()` right after cipher initialization.
3. **Path traversal confinement:** Every restore target is verified inside
   `--dest`; symlinks are never followed during scan or write.
4. **Atomic least-privilege writes:** Restored files and backups are written to
   a sibling temp file with `0600` mode, synced, and renamed.
5. **No secret values in JSON or logs:** Structured output only ever carries
   file paths, hashes, conflict states, and variable key names.

## Reporting a Vulnerability

Report security issues privately via GitHub Security Advisories on this repo.
