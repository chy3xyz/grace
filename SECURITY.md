# Security Policy

## Supported versions

| Version | Status | Security fixes |
| --- | --- | --- |
| `0.5.x` (current) | Beta | Latest patch release only |
| `< 0.5` | Unsupported | No |

Grace is pre-1.0. APIs, defaults and manifests may still change between minor releases; production users should pin the exact compiler version and bootstrap seed hash in `bootstrap/SHA256SUMS`.

## Reporting a vulnerability

Please **do not open a public issue** for a security vulnerability.

Use GitHub's private vulnerability reporting on this repository (**Security → Advisories → Report a vulnerability**). Include:

- affected version / commit and target platform;
- a minimal reproducer (`.grace` source, `package.grace`, CLI flags);
- expected vs. actual behavior and security impact (e.g. memory corruption, capability escalation, FFI bypass, verification unsoundness).

We will acknowledge reports within 7 days and coordinate disclosure and a fix before publishing an advisory. Reports about compiler miscompilation that can break memory or capability isolation are treated as security issues.

## Hardening guidance for production builds

Grace v0.5.5 optimizes for raw speed by default. Apply all of the following for services that accept untrusted input (see [docs/guide-build.md](docs/guide-build.md) and [docs/guide-packages.md](docs/guide-packages.md)):

1. Set `arith: .Trap` in `package.grace` (`grace run` / `grace build` / `grace test` / `grace web build` auto-enable checked arithmetic), or pass `--checked-arith` / annotate sensitive scopes with `@overflow(trap)`; signed integer overflow wraps by default in v0.5.5.
2. Set `hash: .Secure` in `package.grace` (statically rejects unkeyed `std.collections` hash containers—`HashMap`, `HashSet`, `StrMap`, `Dict`, `Map[K, V]`, `Set[T]`, `IndexMap[K, V]`, `IndexSet[T]`—in user modules with `error[insecure_hash_default]`), and use `std.collections.SecureMap` (keyed SipHash-1-3, `i64 -> i64`), ordered `std.collections_ext.BTreeMap`/`BTreeSet`, or `std.hash.siphash13_bytes` for attacker-controlled keys.
3. Declare `caps:` and `test_caps:`, and set `ffi: .Deny` or `ffi: .SandboxWasm` in `package.grace`. Restrict each dependency with `Dep { ..., caps: [...], ffi: ... }` (omitted `Dep.ffi` defaults to `.Deny`) and grant any required transitive dependency permissions via `grants: [Grant { via: [...], caps: [...], ffi: ... }]`. `package.grace` and `workspace.grace` are parsed with a strict token-level AST parser and schema validator; unknown/duplicate/conflicting fields, invalid value kinds/enum variants, and syntax errors fail closed with `error[manifest_parse]`.
4. Attenuate ambient effects with `with fs.scoped_dir(...)`, `with env.allow_keys([...])`, `with proc.allow_bins([...])` and `with net.allow_hosts([...])`.
5. Run `grace audit <file> --strict-ffi --strict-prod` and `grace pkg verify` in CI, and gate releases on `sh bootstrap/build.sh --verify`, `sh tools/ci_check.sh` and `sh tools/security_baseline.sh`. The security baseline runs focused TLS/crypto/SQLite/guardrail suites plus a seeded differential crypto fuzz against Python oracles; it is a reproducible regression gate, **not** a substitute for an external audit.

## Known security limitations in v0.5.5

- **No independent cryptographic audit.** The pure-Grace TLS 1.3/X.509 stack, SQLite-compatible engine and cryptographic primitives have not been externally audited; do not treat them as certified for high-assurance deployments. `tools/security_baseline.sh` and `tools/diff_fuzz.py --crypto-audit` provide reproducible self-checks (vectors, SQLite CLI interop and seeded differential fuzzing), not third-party assurance.
- **No certificate revocation checking (OCSP/CRL).** `std.tls.TlsConfig` verifies chain signatures, validity periods and hostname/SANs, but does not fetch OCSP responses, check CRLs, or process TLS stapled OCSP responses. See the feasibility assessment below.
- **No memory-safety sanitizers, DWARF or symbolized stack unwinding.** ASan/UBSan/TSan and coverage tooling are not implemented; runtime traps report `kind`, message and `file:line | <source line>` (source snippet captured at compile time, zero runtime cost). Trap stack unwinding is compile-time opt-in via `backtrace: .OnTrap` in `package.grace`; the default `.None` links zero backtrace code or strings (Zero Silent Cost) and never reads the environment or frame pointers even if `GRACE_BACKTRACE=1` is set. With `.OnTrap`, standard frame pointers are preserved on arm64 and x64, and traps check `GRACE_BACKTRACE=1` (exact value `"1"`, case-insensitive key on Windows, gated by `env.allow_keys` / `grace_cap_env_check`) to emit a bounded, unsymbolized frame-pointer chain of hex return addresses (max 32 frames; unavailable on wasm32).
- **Grant chains are still path-alias based.** `package.grace` / `workspace.grace` use a strict token-level AST parser (unknown/duplicate fields and syntax errors fail closed via `error[manifest_parse]`), and transitive dependencies fail closed with `caps: []` and `ffi: .Deny` unless matched by an explicit root `Grant { via: [...], ... }`. Under `grace audit --strict-prod`, every granted path's root dependency must be content-pinned in `grace.lock` (matching installed digest) and git dependencies must pin a 40-character commit SHA (`error[grant_lock_attestation]`); deeper path segments are matched by alias chain rather than cryptographic per-hop attestation, so re-audit after changing a transitive dependency source.
- **Trusted native FFI is outside Grace's memory safety.** `extern (trusted: native)` links directly to C ABI libraries; use `extern (sandbox: wasm)` / `std.wasm_sandbox.WasmSandbox` for untrusted native code.
- **Release binaries are checksummed and attested, but not code-signed/notarized.** Each release ships `SHA256SUMS.txt`, `sbom.spdx.json` (SPDX 2.3) and `PROVENANCE.json`; detached signatures (`SHA256SUMS.txt.sig`, covering `SHA256SUMS.txt` and its archive digests) are produced only when a signing key is explicitly configured (`PROVENANCE.json` and `sbom.spdx.json` are verified for consistency against `SHA256SUMS.txt` rather than separately signed). Verify with `python3 tools/release_attest.py verify --dist <dir> --require-signature --verify-cmd "gpg --verify {sig} {file}"` when a signature is distributed, and check `bootstrap/SHA256SUMS` before executing downloaded compilers.

## Certificate revocation checking: feasibility assessment

Current state: `std.tls` parses X.509 DER/PEM and verifies signatures against a CA pool, validity windows and SAN/hostname matching, but has no OCSP responder client, CRL parser, or TLS 1.3 `status_request` extension handling. A revoked-but-unexpired certificate is therefore accepted.

Enabling revocation silently would violate Grace's design law **"Zero Silent Cost, Zero Silent Danger"**: OCSP/CRL adds external network I/O, latency, availability coupling and privacy leakage (client IP and queried host to the CA) and has historically been soft-fail by default in browsers. The orthogonal, explicit design path is:

1. Add a manifest-level `revocation:` policy on `TlsConfig` / `package.grace`: `.None` (default, zero cost), `.OCSPStapling` (server-provided response only, fail closed if absent when required), `.OCSP` / `.CRL` (explicit responder fetches gated by `net.allow_hosts` and bounded by `timeout_ms`).
2. Parse and verify RFC 6960 OCSP responses (signature, responder delegation, `nextUpdate`, nonce when requested) and RFC 5280 CRLs (issuer signature, `thisUpdate`/`nextUpdate`, revoked serials, delta CRLs), reusing the existing pure-Grace RSA/ECDSA/Ed25519 and DER primitives in `std.crypto` / `std.tls`.
3. Bound response/caches in `std.collections.SecureMap` with TTLs and explicit soft-fail vs hard-fail semantics; never degrade `.OCSPStapling` into an implicit live lookup.
4. Validate against RFC 6960 / RFC 5280 test vectors and a local OCSP/CRL responder in `tests/tls_net_tests.grace` before enabling for production manifests.

Interim production mitigations: prefer short-lived certificates, pin CAs via `TlsConfig.with_ca`, restrict egress with `with net.allow_hosts([...])`, use mTLS, or terminate TLS at an external gateway with enforced revocation checking.
