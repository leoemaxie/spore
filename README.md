# spore

Move your `.env` tree across machines in one step—preserving folder structure,
git-repo anchors, and post-quantum confidentiality.

`spore` scans a workspace for `.env*` files, seals them verbatim inside a
single encrypted `.spore` bundle, and replants them safely on the target
machine. Works standalone or as an optional companion invoked by `molt`.

## Security at a Glance

- **Post-quantum hybrid encryption:** X25519 + ML-KEM-768 (FIPS 203) public-key
  mode, Argon2id (`64 MiB`) passphrase mode, or 32-byte ephemeral key mode,
  sealing payloads with 256-bit XChaCha20-Poly1305.
- **Zero metadata leakage:** Filenames, directory trees, and repo remotes live
  entirely inside the AEAD ciphertext.
- **Verbatim preservation:** Comments, multiline private keys, and quoting move
  byte-for-byte without re-serialization.
- **Safe by default:** Skips `.env.example`, `node_modules`, and `.git`; never
  silently overwrites differing `.env` files; writes atomically with `0600`.

## Quick Start (v0.1)

```bash
# Pack a workspace into an encrypted single-file bundle
spore pack ~/dev -o dev.spore

# Generate a post-quantum hybrid keypair (X25519 + ML-KEM-768)
spore keygen -o ~/.spore/identity.key
spore pack ~/dev -o dev.spore --recipient-file ~/.spore/identity.key.pub

# Inspect paths & variable names (never prints secret values)
spore inspect dev.spore --keys

# Preview drift before writing anything
spore diff dev.spore --dest ~/dev

# Restore on the target machine (matches git remotes first, then relative tree)
spore unpack dev.spore --dest ~/dev
```

## Integrating with `molt`

```bash
spore pack ~/dev --stdout --key-env SPORE_KEY --json-stream
spore unpack --stdin --dest ~/dev --key-env SPORE_KEY --missing-repo=stage --json-stream
```

## Development

```bash
go mod tidy
make check
make build
```

See `AGENTS.md`, `SECURITY.md`, and `docs/` before making changes.
