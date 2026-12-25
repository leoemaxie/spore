# spore

[![CI](https://github.com/leoemaxie/spore/actions/workflows/ci.yml/badge.svg)](https://github.com/leoemaxie/spore/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.24-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Move your `.env` tree across machines in one step—preserving folder structure,
git-repo anchors, and post-quantum confidentiality.

`spore` scans a workspace for `.env*` files, seals them verbatim inside a
single encrypted `.spore` bundle, and replants them safely on the target
machine. Works standalone (CLI or local web UI) or as an optional companion
invoked by [`molt`](https://github.com/leoemaxie/molt).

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

## Install

```bash
go install -trimpath -ldflags="-s -w" github.com/leoemaxie/spore/cmd/spore@latest
```

> Always target the `./cmd/spore` package (not `./cmd/spore/main.go`) so Go
> installs the binary as `spore` / `spore.exe` instead of `main.exe`.

## Quick Start (v0.1)

```bash
# Pack a workspace into an encrypted single-file bundle
spore pack ~/dev -o dev.spore

# Non-interactive passphrase via environment variable
SPORE_PASS="correct-horse-battery" spore pack ~/dev -o dev.spore --passphrase-env SPORE_PASS

# Generate a post-quantum hybrid keypair (X25519 + ML-KEM-768)
spore keygen -o ~/.spore/identity.key
spore pack ~/dev -o dev.spore --recipient-file ~/.spore/identity.key.pub

# Inspect paths & variable names (never prints secret values)
spore inspect dev.spore --keys

# Preview drift before writing anything
spore diff dev.spore --dest ~/dev

# Restore on the target machine (matches git remotes first, then relative tree)
spore unpack dev.spore --dest ~/dev

# Stage uncloned git repos into a separate encrypted bundle instead of creating dirs
spore unpack dev.spore --dest ~/dev --missing-repo=stage --stage-out pending.spore
```

## Local Web GUI

Run `spore ui` (or double-click `spore.exe` on Windows / Finder on macOS) to
launch the loopback-only, token-authenticated local web UI in your browser:

```bash
spore ui              # binds 127.0.0.1:0 and opens your browser
spore ui --no-open    # print authenticated URL without launching browser
```

Set `SPORE_NO_UI=1` to disable automatic GUI launch when invoked without a terminal.

## Integrating with [`molt`](https://github.com/leoemaxie/molt)

```bash
spore pack ~/dev --stdout --key-env SPORE_KEY --json-stream
spore unpack --stdin --dest ~/dev --key-env SPORE_KEY --missing-repo=stage --stage-out pending.spore --json-stream
```

## Development

```bash
go mod tidy
make check
make build
make install
```

See [AGENTS.md](AGENTS.md), [SECURITY.md](SECURITY.md), and [docs/](docs/) before making changes.
