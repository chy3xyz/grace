# Changelog

All notable changes to Grace are documented here. Grace is pre-1.0; see [SECURITY.md](SECURITY.md) for supported versions and [RELEASING.md](RELEASING.md) for the local release process.

## Unreleased (post-v0.5.5 hardening)

### Fixed
- **TTY/ANSI detection:** `cli.is_tty()`, `cli.color_enabled()` and `cli_ansi_wrap` probe stdout (fd 1) via native `isatty` equivalents instead of `TERM` heuristics, while `examples/cli_grep_tool.grace` checks stdin via `term.is_tty_fd(0)`. Added `grace_term_color_enabled` across Linux, macOS, Windows and web runtimes (`NO_COLOR` checked before `FORCE_COLOR`/`CLICOLOR_FORCE`), with env lookups guarded by `grace_cap_env_check` so color helpers degrade gracefully under `with env.allow_keys(...)`.
- **Runtime trap diagnostics:** assertion, index-out-of-bounds, division-by-zero, `--checked-arith` / `@overflow(trap)` overflow, precondition, `@budget`, and let-else traps now include `file:line` via `grace_trap_at`; line indexes are prebuilt once at lowering entry to avoid O(N) source rescans.
- **Win64 indirect `extern "C" fn` calls:** `compiler/x64_isel.grace` now marshals indirect `extern "C" fn(...)` calls (`MOP_CALL_IND`) using the Microsoft x64 ABI on Windows targets (including shadow space, pointer-passed 16B structs, and hidden `RCX` sret returns), matching `compiler/pe_linker.grace`'s Win64 callback trampolines.
- **Strict manifest AST parsing:** `compiler/pkg.grace` parses `package.grace` / `workspace.grace` into a token-level AST (nested comments, escapes, optional commas, `package "name" { ... }` and lowercase `package { ... }` / `workspace { ... }` compatibility) shared by `pkg_read_deps`, `pkg_read_dep_grants`, `pkg_read_ffi_policy`, `pkg_read_caps`, `pkg_read_grants`, `pkg_read_entry`, and `pkg_read_libs`; malformed manifests now fail closed with `error[manifest_parse]` in `check`, `run` and `build` instead of silently disabling permission checks or dropping `libs:`. Also fixes parallel `refs` vector alignment when mixing `path` and `git` dependencies.
- **Trap source context:** compiler-injected trap locations now include the offending source line (`file:line | <snippet>`, capped at 100 bytes) with zero runtime cost.

### Security
- **Module-origin tracking & fail-closed dependency grants:** module discovery records whether each non-std module is a root-package module, a direct dependency (alias), or a transitive dependency (full `a/b` chain). Root-package submodules (`src/*.grace`) are governed only by root `caps`/`test_caps` and `with` handlers, while transitive dependencies without a matching root `Grant { via: [...] }` fail closed (`caps: []`, `ffi: .Deny`).
- **Per-dependency `Dep.ffi` & `Dep.caps` enforcement:** omitted `Dep.ffi` defaults to `.Deny`; root and dependency `TrustedNative([...])` allowlists are intersected independently across all linked libraries (rejecting empty allowlists `[]` and unannotated `extern "C"` blocks without a library name). `grace audit` now reports `TrustedNative([...])` libraries, `(unconstrained)` omitted `Dep.caps`, and `[GRANT]` entries; `grace lint` and `grace lsp` also apply `package.grace` policy.
- **Specification alignment:** `GRACE.md` and `DESIGN.md` document `SecureMap` and `--checked-arith` as opt-in in v0.5.5; `docs/guide-build.md` and `docs/guide-packages.md` add a production hardening checklist and least-privilege dependency grant documentation.

### Tooling & CI
- **`grace lsp` v0.2.0:** tracks open documents per URI (`Dict`), applies `package.grace` policy to diagnostics, and adds `textDocument/formatting`, `documentSymbol`, `definition` and `hover` (handling `static mut`, `extern "C" fn`, percent-decoded/Windows URIs, and skipping `build/`/`.git/`/`.grace_deps/`); covered by `tools/lsp_smoke.py` in `tools/ci_check.sh`.
- **Windows CI & cross-platform tests:** `.github/workflows/ci.yml` adds `windows-2022` to the verify and target-execution matrices and checks `site/app.grace`; `tools/verify_target_run.sh` skips Linux Docker targets on Windows/non-Linux Docker engines and executes native Windows PE binaries; cross-platform tests use `lldiv`, `sys.temp_dir()`, and OS guards for POSIX-only APIs.
- **Governance:** added `SECURITY.md`, `CONTRIBUTING.md`, and this changelog (preserving local release packaging per `RELEASING.md`).

### Production guardrails (design-law alignment)
- **Manifest-level `arith: .Trap`:** `grace run` / `grace build` enable checked integer overflow when declared in `package.grace`, without imposing the cost on programs that explicitly opt for `.Wrap` (Zero Silent Cost).
- **Manifest-level `hash: .Secure`:** the checker rejects unkeyed `HashMap`/`Map`/`HashSet`/`Set` constructors in user modules with `error[insecure_hash_default]`, directing them to `SecureMap`/`SecureSet`.
- **`grace audit --strict-prod`:** enforces explicit `caps`, `ffi`, `arith: .Trap`, `hash: .Secure`, and explicit `caps`/`ffi` on every direct dependency; `tools/security_baseline.sh` runs a reproducible TLS/crypto/SQLite/guardrail gate plus seeded `--crypto-audit` differential fuzzing and is wired into `tools/ci_check.sh`. `SECURITY.md` documents the current OCSP/CRL revocation gap and an explicit, cost-honest design path consistent with Grace's design laws.

### Tests
- Added `tests/cli_tty_tests.grace`, `tests/pkg_dep_grants_tests.grace`, `tests/pkg_grants_transitive_tests.grace`, `tests/trap_location_tests.grace`, and `tests/prod_guardrails_tests.grace`, and expanded `tools/lsp_smoke.py`.

## v0.5.5 (2027-01-01)

- Direct static `.o`/`.obj`/`.a`/`.lib` object and archive linking across Linux/Android ARM64 ELF, macOS/iOS Mach-O (ARM64 & x64), and Windows PE/COFF (x64 & ARM64) with `{target}` path substitution and Win64 1..16B struct-by-value / callback trampolines.
- CLI `--help` usage output and strict unexpected-argument validation for `grace install`, `grace pkg`, `grace web`, and `grace doc`.
- Post-tag fixes on `master`: Windows `rt_windows`/`rt_web` process, env, `self_exe`, and `grace_term_is_tty` implementations (#41); Darwin and WinARM64 TLS restoration on C-ABI callbacks (#42).

## v0.5.4 (2027-01-01)

- Bounded `fs.read_head(path, max_bytes)` prefix reads, `Sqlite.open_snapshot(path)` read-only snapshots, faster B-tree loading, incremental in-place B-tree `INSERT` patching, deferred WAL publish fsync under `synchronous=NORMAL`, and serialized `PRAGMA journal_mode=WAL` transitions.
- Fixed plain-struct stack escape on calls/method receivers/`match` arms, `Vec[T]` struct field index element type checking, and site spec heading anchors.

## v0.5.3 (2027-01-01)

Self-hosted compiler with direct x86-64/ARM64/Wasm32 code generation and ELF/Mach-O/PE/WebAssembly output without an external C toolchain. Highlights from the release commit: `include_bytes`, C ABI struct-by-value, ELF `.o`/`.a` static linking and Linux x86-64 `.so` emission, `std.term`, `std.wasm_sandbox`, pure-Grace TLS 1.3 and HTTP/2, DBM static verification, algebraic effects, capability-scoped handlers, and 6 SHA-256-verified bootstrap seeds. See [DESIGN.md](DESIGN.md) and [GRACE.md](GRACE.md) for the full feature status.
