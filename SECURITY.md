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

Grace v0.5.7 optimizes for raw speed by default. Apply all of the following for services that accept untrusted input (see [docs/guide-build.md](docs/guide-build.md) and [docs/guide-packages.md](docs/guide-packages.md)):

1. Set `arith: .Trap` in `package.grace` (`grace run` / `grace build` / `grace test` / `grace web build` auto-enable checked arithmetic), or pass `--checked-arith` / annotate sensitive scopes with `@overflow(trap)`; signed integer overflow wraps by default in v0.5.7.
2. Set `hash: .Secure` in `package.grace` (statically rejects unkeyed `std.collections` hash containers—`HashMap`, `HashSet`, `StrMap`, `Dict`, `Map[K, V]`, `Set[T]`, `IndexMap[K, V]`, `IndexSet[T]`—in user modules with `error[insecure_hash_default]`), and use `std.collections.SecureMap` (keyed SipHash-1-3, `i64 -> i64`), ordered `std.collections_ext.BTreeMap`/`BTreeSet`, or `std.hash.siphash13_bytes` for attacker-controlled keys.
3. Declare `caps:` and `test_caps:`, and set `ffi: .Deny` or `ffi: .SandboxWasm` in `package.grace`. Restrict each dependency with `Dep { ..., caps: [...], ffi: ... }` (omitted `Dep.ffi` defaults to `.Deny`) and grant any required transitive dependency permissions via `grants: [Grant { via: [...], caps: [...], ffi: ... }]`. `package.grace` and `workspace.grace` are parsed with a strict token-level AST parser and schema validator; unknown/duplicate/conflicting fields, invalid value kinds/enum variants, and syntax errors fail closed with `error[manifest_parse]`.
4. Attenuate ambient effects with `with fs.scoped_dir(...)`, `with env.allow_keys([...])`, `with proc.allow_bins([...])` and `with net.allow_hosts([...])`.
5. Run `grace audit <file> --strict-ffi --strict-prod` and `grace pkg verify` in CI, and gate releases on `sh bootstrap/build.sh --verify`, `sh tools/ci_check.sh` and `sh tools/security_baseline.sh`. The security baseline runs focused TLS/crypto/SQLite/guardrail suites plus a seeded differential crypto fuzz against Python oracles; it is a reproducible regression gate, **not** a substitute for an external audit.

## Known security limitations in v0.5.7

- **No independent cryptographic audit.** The pure-Grace TLS 1.3/X.509 stack, SQLite-compatible engine and cryptographic primitives have not been externally audited; do not treat them as certified for high-assurance deployments. `tools/security_baseline.sh` and `tools/diff_fuzz.py --crypto-audit` provide reproducible self-checks (vectors, SQLite CLI interop and seeded differential fuzzing), not third-party assurance.
- **Leaf-only OCSP stapling; no active OCSP/CRL responder fetches or CRL parsing.** `std.tls.TlsConfig` verifies chain signatures, validity periods and hostname/SANs, and offers an explicit zero-default-cost `RevocationPolicy`: `.None` (default, no revocation work or network I/O) and `.OCSPStapling` (only a fresh, valid RFC 6960 response stapled by the server in the leaf TLS 1.3 Certificate entry via RFC 6066 `status_request`, verified fail-closed with no implicit live lookup). Scope limitations of `.OCSPStapling`: leaf certificate only (no RFC 6961 `status_request_v2` multi-stapling for intermediate CAs), no revocation check on delegated OCSP responder certificates (prefer short-lived delegated responder certificates), and zero clock-skew tolerance (`thisUpdate <= now <= nextUpdate` and `producedAt <= now` are enforced strictly). Active `.OCSP` / `.CRL` queries and CRL parsing are not implemented. See the feasibility assessment below.
- **No memory-safety sanitizers, DWARF or symbolized stack unwinding.** ASan/UBSan/TSan and coverage tooling are not implemented; runtime traps report `kind`, message and `file:line | <source line>` (source snippet captured at compile time, zero runtime cost). Trap stack unwinding is compile-time opt-in via `backtrace: .OnTrap` in `package.grace`; the default `.None` links zero backtrace code or strings (Zero Silent Cost) and never reads the environment or frame pointers even if `GRACE_BACKTRACE=1` is set. With `.OnTrap`, standard frame pointers are preserved on arm64 and x64, and traps check `GRACE_BACKTRACE=1` (exact value `"1"`, case-insensitive key on Windows, gated by `env.allow_keys` / `grace_cap_env_check`) to emit a bounded, unsymbolized frame-pointer chain of hex return addresses (max 32 frames; unavailable on wasm32).
- **Grant chains are path-alias based with per-hop lock attestation.** `package.grace` / `workspace.grace` use a strict token-level AST parser (unknown/duplicate fields and syntax errors fail closed via `error[manifest_parse]`), and transitive dependencies fail closed with `caps: []` and `ffi: .Deny` unless matched by an explicit root `Grant { via: [...], ... }`. Under `grace audit --strict-prod`, every hop of a granted path must be declared in its parent manifest, content-pinned in `grace.lock` under the slash-chain alias (e.g. `foreign/trans/leaf`) with a matching installed sha256 digest, and git dependencies must pin a 40-character commit SHA, otherwise `error[grant_lock_attestation]` with `hint[grant_lock_attestation]` (`grace pkg lock`). Re-audit after changing a transitive dependency source; the `Grant.via` alias chain itself is declared in the root manifest rather than derived cryptographically from each module's import graph.
- **Trusted native FFI is outside Grace's memory safety.** `extern (trusted: native)` links directly to C ABI libraries; use `extern (sandbox: wasm)` / `std.wasm_sandbox.WasmSandbox` for untrusted native code.
- **Release binaries are checksummed and attested, but not code-signed/notarized by default.** Each release ships `SHA256SUMS.txt`, `sbom.spdx.json` (SPDX 2.3) and `PROVENANCE.json`; detached signatures are produced only when a signing key and explicit `--sign-cmd` are configured (`--sign-targets all` signs every artifact into `signatures/`, `--require-signature` fails closed without a matching signature and verification command, and `verify` enforces full artifact coverage, digest binding and rejects stray `.sig` files). Verify with `python3 tools/release_attest.py verify --dist <dir> --require-signature --verify-cmd "gpg --verify {sig} {file}"` when a signature is distributed, and check `bootstrap/SHA256SUMS` before executing downloaded compilers. Platform code signing / notarization (macOS `codesign`/`notarytool`, Windows `signtool`) requires maintainer secrets and explicit opt-in; see `RELEASING.md`.

## Certificate revocation checking: feasibility assessment

Current state: `std.tls` parses X.509 DER/PEM and verifies signatures against a CA pool, validity windows and SAN/hostname matching, plus an **explicit opt-in `RevocationPolicy`**: `.None` (default) or `.OCSPStapling` (`TlsConfig.with_revocation(RevocationPolicy.OCSPStapling)`). In `.OCSPStapling` mode the client sends TLS 1.3 `status_request` (RFC 6066 §8 / RFC 8446 §4.4.2.1), the server staples an RFC 6960 response in the leaf CertificateEntry (`TlsServerConfig.with_ocsp_staple`), and `verify_ocsp_response` checks responseStatus, responseType, CertID, responder signature/delegation, critical extensions, freshness (strict, no clock-skew tolerance) and certStatus using pure-Grace DER/crypto primitives. Scope is leaf-only (no RFC 6961 intermediate multi-stapling and no responder-certificate revocation checks). Missing, malformed, untrusted, stale or non-`good` responses fail closed (`ocsp_no_response`, `ocsp_cert_revoked`, `ocsp_bad_signature`, `ocsp_expired`, `ocsp_responder_untrusted`, `ocsp_unsupported_critical_ext`, ...). With `.None` (default) a revoked-but-unexpired certificate is still accepted.

Enabling revocation silently would violate Grace's design law **"Zero Silent Cost, Zero Silent Danger"**: OCSP/CRL adds external network I/O, latency, availability coupling and privacy leakage (client IP and queried host to the CA) and has historically been soft-fail by default in browsers. The orthogonal, explicit design path is:

1. **Implemented (partial):** `TlsConfig.revocation` / `with_revocation` with `.None` (default, zero cost) and `.OCSPStapling` (server-provided response only, fail closed if absent or invalid). **Remaining:** manifest-level `revocation:` field and `.OCSP` / `.CRL` active responder fetches gated by `net.allow_hosts` and bounded by `timeout_ms`.
2. **Implemented (partial):** RFC 6960 OCSP response parsing and verification (signature, responder delegation, `nextUpdate`, CertID, certStatus), reusing pure-Grace RSA/ECDSA/Ed25519 and DER primitives. **Remaining:** RFC 5280 CRL parsing (issuer signature, `thisUpdate`/`nextUpdate`, revoked serials, delta CRLs) and responses that omit `nextUpdate`.
3. **Remaining:** bounded response/caches in `std.collections.SecureMap` with TTLs and explicit soft-fail vs hard-fail semantics for active `.OCSP`/`.CRL` fetching; `.OCSPStapling` must never degrade into an implicit live lookup.
4. **Implemented (partial):** RFC 6960 good/CA-signed/byKey/SHA-256/revoked/unknown/bad-signature vectors and TLS 1.3 stapling handshake branches in `tests/tls_revocation_tests.grace`; **remaining:** RFC 5280 CRL vectors and a local active OCSP/CRL responder.

Interim production mitigations: prefer short-lived certificates, pin CAs via `TlsConfig.with_ca`, restrict egress with `with net.allow_hosts([...])`, use mTLS, or terminate TLS at an external gateway with enforced revocation checking.
