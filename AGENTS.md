# AGENTS.md

Engineering rules for humans and coding agents working on `spore`.

## Non-Negotiable Boundaries

- Never log, print, or serialize raw `.env` values to stdout, stderr, or JSON.
- Never write unencrypted secret payloads to temporary files.
- Never parse and re-serialize `.env` files on pack/unpack; store bytes verbatim.
- Never break frozen contracts in `pkg/envelope`, `pkg/manifest`, or `pkg/events`.

## Dependency Direction

Strictly acyclic:
`cmd/spore -> internal/cli -> internal/{ui,scan,bundle,anchor,apply,platform} -> pkg/{envelope,manifest,events}`

- `pkg/*` must never import `internal/*`.
- OS-specific code belongs exclusively in `internal/platform`.
- Only two direct third-party modules are allowed: `golang.org/x/crypto` and
  `golang.org/x/term`.

## Hard Code Budgets (enforced by `make check`)

- Max **50 lines** and **35 statements** per function (`funlen`).
- Max **250 lines** per production `.go` file; **350 lines** per `*_test.go`.
- Max **100 characters** per line (`lll`).
- Cyclomatic <= 10, cognitive <= 12, nesting <= 3, no `init()`.
- Every `.go` file begins with the MIT license header (verified by `filecheck`).

## Testing Philosophy

High signal, zero bloat. Every test must prove a dangerous-to-regress invariant:
1. Crypto roundtrips, tamper/AAD rejection, wrong-key rejection.
2. Path traversal rejection, symlink refusal, `0600` mode, non-destructive conflicts.
3. Contract freeze tests in `pkg/envelope` and `pkg/manifest`.
4. One real end-to-end `pack -> inspect -> diff -> unpack` flow on `t.TempDir()`.
