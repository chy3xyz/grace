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

1. Compile with `--checked-arith` (or annotate sensitive scopes with `@overflow(trap)`); signed integer overflow wraps by default in v0.5.5.
2. Use `std.collections.SecureMap` / `SecureSet` for attacker-controlled keys; the default `Map` / `HashMap` / `Set` use unkeyed hashing.
3. Declare `caps:` and `test_caps:`, and set `ffi: .Deny` or `ffi: .SandboxWasm` in `package.grace`. Restrict each dependency with `Dep { ..., caps: [...], ffi: ... }` (omitted `Dep.ffi` defaults to `.Deny`) and grant any required transitive dependency permissions via `grants: [Grant { via: [...], caps: [...], ffi: ... }]`.
4. Attenuate ambient effects with `with fs.scoped_dir(...)`, `with env.allow_keys([...])`, `with proc.allow_bins([...])` and `with net.allow_hosts([...])`.
5. Run `grace audit <file> --strict-ffi` and `grace pkg verify` in CI, and gate releases on `sh bootstrap/build.sh --verify` and `sh tools/ci_check.sh`.

## Known security limitations in v0.5.5

- **No independent cryptographic audit.** The pure-Grace TLS 1.3/X.509 stack, SQLite-compatible engine and cryptographic primitives have not been externally audited; do not treat them as certified for high-assurance deployments.
- **No memory-safety sanitizers or DWARF/stack unwinding.** ASan/UBSan/TSan and coverage tooling are not implemented; runtime traps report `kind`, message and `file:line`, but not a full call stack.
- **Manifest parsing is line-oriented.** `package.grace` and `grants:` are parsed by a lightweight block-aware scanner rather than a full AST; complex nested manifest expressions may not be interpreted as intended. Transitive dependencies fail closed with no ambient capabilities and `ffi: .Deny` unless matched by an explicit root `Grant { via: [...], ... }`.
- **Trusted native FFI is outside Grace's memory safety.** `extern (trusted: native)` links directly to C ABI libraries; use `extern (sandbox: wasm)` / `std.wasm_sandbox.WasmSandbox` for untrusted native code.
- **Release binaries are checksummed but not code-signed/notarized.** Verify `SHA256SUMS.txt` and the bootstrap seed hashes in `bootstrap/SHA256SUMS` before executing downloaded compilers.
