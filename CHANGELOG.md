# Changelog

All notable changes to Grace are documented here. Grace is pre-1.0; see [SECURITY.md](SECURITY.md) for supported versions and [RELEASING.md](RELEASING.md) for the release process.

## Unreleased (post-v0.5.3 hardening, working tree)

### Fixed
- **TTY/ANSI detection (P0):** `cli.is_tty()`, `cli.color_enabled()` and `cli_ansi_wrap` now use fd-level native `isatty` equivalents (stdin fd 0 / stdout fd 1) instead of `TERM` heuristics. Piped input under `TERM=xterm-256color` is no longer misclassified as interactive, so `bootstrap/build.sh --verify` passes on common terminals. Added `grace_term_color_enabled` for Linux, macOS, Windows and web runtimes and a real Windows `grace_term_is_tty`.
- **Runtime trap diagnostics (P0):** assertion, index-out-of-bounds, precondition, `@budget`, and let-else traps now include `file:line` via `grace_trap_at`; line indexes are prebuilt once at lowering entry to avoid O(N) source rescans.
- **Inline dependency manifest parsing:** single-line `deps: { "alias": Dep { ... } }` is now normalized and parsed like expanded manifests.

### Security
- **Per-dependency FFI enforcement (P0):** `Dep.ffi` `.Deny` / `.SandboxWasm` / `.TrustedNative([...])` is now enforced against `extern` declarations in that dependency's modules and intersected with the root `ffi:` policy.
- **Dependency capability and transitive grants (P0):** `Dep.caps` restricts ambient effects of a direct dependency; structured `grants: [Grant { via: [...], caps: [...], ffi: ... }]` restricts transitive dependencies, intersected with root `caps`/`ffi`, failing closed when a transitive alias has no matching grant. Transitive aliases must be declared in a root `Grant.via` with the current module-key scheme.
- **Specification alignment:** `GRACE.md` and `DESIGN.md` now consistently document `SecureMap`/`--checked-arith` as opt-in in v0.5.3; `docs/guide-build.md` adds a production hardening checklist.

### Tooling & CI
- **`grace lsp` v0.2.0:** added `textDocument/formatting`, `documentSymbol`, `definition` and `hover` alongside existing diagnostics; covered by `tools/lsp_smoke.py`, now part of `tools/ci_check.sh`.
- **Windows CI & target execution:** `.github/workflows/ci.yml` adds `windows-2022` to the verify and target-execution matrices and checks `site/app.grace`; `tools/verify_target_run.sh` executes native Windows PE binaries on Windows hosts.
- **Governance & releases:** restored `.github/workflows/release.yml` for tag-triggered reproducible 8-target builds with SHA-256 checksums; added `SECURITY.md`, `CONTRIBUTING.md`, and this changelog.

### Tests
- Added `tests/cli_tty_tests.grace`, `tests/pkg_dep_grants_tests.grace`, `tests/pkg_grants_transitive_tests.grace`, `tests/trap_location_tests.grace`.
- Full verification: 147 test suites / 905 cases passing, `stage2 == stage3`, quality gate and cross-target format checks green.

## v0.5.3 (2027-01-01)

Self-hosted compiler with direct x86-64/ARM64/Wasm32 code generation and ELF/Mach-O/PE/WebAssembly output without an external C toolchain. Highlights from the release commit: `include_bytes`, C ABI struct-by-value, ELF `.o`/`.a` static linking and Linux x86-64 `.so` emission, `std.term`, `std.wasm_sandbox`, pure-Grace TLS 1.3 and HTTP/2, DBM static verification, algebraic effects, capability-scoped handlers, and 6 SHA-256-verified bootstrap seeds. See [DESIGN.md](DESIGN.md) and [GRACE.md](GRACE.md) for the full feature status.
