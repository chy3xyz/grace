# Grace Compiler Verification & Fuzzing Tools

This directory contains standalone verification tooling for the Grace compiler and standard library.

## `diff_fuzz.py` — Blood-Style Differential Fuzzer & Crypto Audit

[`diff_fuzz.py`](diff_fuzz.py) generates deterministic, well-typed random Grace programs from a typed intermediate AST and cross-checks four independent execution paths:

1. **Exact Python Reference Interpreter** — executes the generated AST with exact two's-complement signed (`i8`..`i64`) and unsigned (`u8`..`u64`) semantics, IEEE-754 `f64` bit checks (`std.math.f64_to_bits`), `bool`, control flow, structs, tuples, `Vec`, closures, and `const`/`comptime` expressions while tracking integer overflow.
2. **Grace `-O0`** — unoptimized native compilation.
3. **Grace `--release` (`-O3`)** — full MIR optimization pipeline (`instcombine`, `gvn`, `licm`, `dom_simplify`, `lower_const_div`, `if_convert`, `tco`, `loop_unroll`, `iv_sr`, `autovec`, etc.).
4. **Grace `--checked-arith`** — verified under both `-O0 --checked-arith` and `--release --checked-arith` whenever the Python reference oracle confirms zero arithmetic overflow occurred.

Zero external Python dependencies are required (Python 3.9+ standard library only).

### Prerequisites

Build the native Grace compiler if `./build/grace` is not present:

```sh
sh bootstrap/build.sh
```

### Usage

```sh
# Run 100 randomized programs in parallel across all language/optimizer modes
python3 tools/diff_fuzz.py --grace ./build/grace --count 100 --seed 42 --jobs 4

# Large fuzz campaign with automatic AST shrinking and failure saving
python3 tools/diff_fuzz.py --grace ./build/grace --count 500 --seed 1 --jobs 8 \
    --shrink --save-failures /tmp/grace-fuzz-failures

# Target a specific subsystem
python3 tools/diff_fuzz.py --grace ./build/grace --mode narrow --count 200 --seed 1000 --jobs 4
python3 tools/diff_fuzz.py --grace ./build/grace --mode unsigned --count 200 --seed 1000 --jobs 4
python3 tools/diff_fuzz.py --grace ./build/grace --mode opt --count 200 --seed 1000 --jobs 4

# Replay curated compiler regression seeds (optionally shrink them)
python3 tools/diff_fuzz.py --grace ./build/grace --regression-seeds --jobs 4

# Differential audit of std.crypto / std.crypto_pure / std.hash (lengths 0..4096B)
python3 tools/diff_fuzz.py --grace ./build/grace --crypto-audit --seed 42
```

### CLI Options

| Flag | Default | Description |
| --- | --- | --- |
| `--grace PATH` | `./build/grace` | Path to the Grace compiler binary |
| `--count N` | `50` | Number of random programs to generate and verify |
| `--seed S` | `42` | Deterministic base PRNG seed (program `i` uses `seed + i`) |
| `--jobs J` | `1` | Parallel worker processes (`ProcessPoolExecutor`) |
| `--mode MODE` | `all` | Generator profile: `all`, `arith`, `narrow`, `unsigned`, `control`, `aggregates`, `opt` |
| `--shrink` | off | Automatically delta-shrink failing ASTs to minimal reproducers |
| `--save-failures DIR` | none | Write minimal `.grace` reproducer + `.diff.txt` summary for each failure |
| `--proofs` | off | Fuzz the static prover instead, same as running `proof_fuzz.py` |
| `--regression-seeds` | off | Replay curated regression seeds for known compiler bugs |
| `--crypto-audit` | off | Audit `std.crypto`, `std.crypto_pure`, and `std.hash` against Python oracles on 0..4096B payloads |
| `-v`, `--verbose` | off | Print per-case PASS/FAIL lines and timings |

### Modes

- **`all`** — Cycles across all specialized profiles plus combined kitchen-sink programs.
- **`arith`** — Mixed `i8`..`i64`, `u8`..`u64`, and dyadic `f64` arithmetic, shifts, bitwise ops, safe dynamic & constant div/mod, comparisons, and `const`/`comptime`.
- **`narrow`** — Width-wrapping arithmetic, sign/zero-extension casts, sign-boundary comparisons, dominator range guards (`dom_try_narrow_elim`), and narrow fields/Vecs (`i8`, `u8`, `i16`, `u16`, `i32`, `u32`).
- **`unsigned`** — High-bit-set `u64`/`u32`/`u16`/`u8` comparisons, unsigned div/rem, logical right shifts (`>>`), and compound assignments (`/=`, `%=`, `>>=`).
- **`control`** — Nested `if`/`else`, bounded `while` loops with `break`/`continue`, `match` (single, OR `a | b`, inclusive ranges `a..=b`), short-circuit `&&`/`||`, and recursion/tail-calls (`become`).
- **`aggregates`** — Structs, nested tuples and destructuring, `Vec[i64]`/`Vec[i32]`/`Vec[u8]` indexing/mutations/reductions, closures, higher-order function pointers, and `const`/`comptime`.
- **`opt`** — Patterns tailored to exercise `-O3` MIR optimization passes (`opt_lower_const_div`, `opt_dom_simplify`, `opt_iv_sr`, `opt_mod_iv_sr`, `opt_licm`, `opt_loop_unroll`, `opt_tco_to_loop`, `opt_accum_tco`, `opt_if_convert`, `opt_autovec_reduce`, `opt_vec_buf_sroa`).

### `--crypto-audit` Coverage

Compiles a Grace audit binary at both `-O0` and `--release` and runs 80 randomized payloads spanning **0..4096 bytes** (explicitly covering all block and chunk boundaries: `0..4`, `7..8`, `15..17`, `31..33`, `54..57`, `63..65`, `111..112`, `118..120`, `127..129`, `255..256`, `511..512`, `1023..1025`, `2047..2048`, `3072`, `4095..4096`) with randomized keys (0..200B) and AADs:

- **Hashes (`hashlib` oracle + jagged streaming equivalence):** SHA-1, SHA-256 (+ `Sha256`), SHA-384 (+ `Sha512.new_384`), SHA-512 (+ `Sha512`), MD5, BLAKE2b-512, BLAKE3 (+ `Blake3` streaming).
- **MACs & KDFs (`hmac`/`hashlib`/RFC oracles):** HMAC-SHA256/384/512, HKDF-SHA256/384, PBKDF2-HMAC-SHA256, Poly1305.
- **AEAD:** ChaCha20-Poly1305 (exact RFC 8439 Python oracle + open round-trip), AES-128-GCM & AES-256-GCM (seal/open round-trip, tamper rejection, and `-O0` vs `--release` tag identity).
- **Non-cryptographic (`std.hash` exact Python oracles):** FNV-1a 64-bit, hardware Castagnoli CRC-32C, SipHash-1-3, WyHash.

### Failure Classifications

- `OPT_MISCOMPILE` — `-O0` matches Python oracle, but `--release` (`-O3`) diverges.
- `CODEGEN_MISCOMPILE` — `-O0` and `--release` agree, but diverge from Python exact semantics.
- `TRIPLE_DIVERGENCE` — Python oracle, `-O0`, and `--release` all disagree.
- `CHECKED_ARITH_FALSE_TRAP` / `CHECKED_ARITH_DIVERGENCE` — Overflow-free program trapped or diverged under `--checked-arith`.
- `COMPILE_FAIL_*` / `RUNTIME_CRASH_*` — Compiler error/ICE or runtime crash/signal (e.g., `SIGSEGV`) under a given build configuration.

## `proof_fuzz.py` — Attacking the Static Prover

The prover ([`compiler/relprove.grace`](../compiler/relprove.grace)) removes bounds, division and contract checks it can show are redundant. A wrong proof removes a check that was needed, so [`proof_fuzz.py`](proof_fuzz.py) tries to provoke one. It generates functions that index containers behind guards that are *almost* right, and disturbs the facts between the guard and the use: shadowed names, early exits, loops that may not run, aliases, `mut` helpers, closures, `defer`, globals, narrow and unsigned integers.

Each program is built twice, with `--verify-proofs` (proved checks stay and trap with `proof_violation`) and as a normal optimized build. A `proof_violation` or a difference between the two is a compiler bug.

```sh
python3 tools/proof_fuzz.py --count 200 --seed 1
python3 tools/proof_fuzz.py --seed 17 --print      # show the program for one seed
```

| Flag | Default | Description |
| --- | --- | --- |
| `--grace PATH` | `./build/grace` | Path to the Grace compiler binary |
| `--count N` | `50` | Programs to generate |
| `--seed S` | `1` | Base seed (program `i` uses `seed + i`) |
| `--jobs J` | half the CPUs | Parallel workers |
| `--functions N` | `12` | Functions per program |
| `--inputs N` | `14` | Argument sets per function |
| `--save-failures DIR` | none | Keep failing programs |
| `--print` | off | Print the program for `--seed` and exit |
| `--show-rejected` | off | Show programs the compiler rejected |

The fixed cases live in `tests/prover_holes.grace` (proofs that must fail), `tests/prover_aliases.txt` (ways to change a container under another name) and `tests/prover_tests.grace` (also proofs that must succeed). `grace opt-check` does the corresponding job for the optimizer, on any Grace file: see [docs/guide-build.md](../docs/guide-build.md).

## Additional Verification Scripts

- **`ci_check.sh`** — Runs `grace fmt --check`, `grace lint`, `grace audit --strict-ffi`, `lsp_smoke.py`, `diff_fuzz.py`, `proof_fuzz.py`, `grace opt-check`, `security_baseline.sh`, and `release_attest.py selftest` across compiler and stdlib sources. `FUZZ_COUNT` and `PROOF_FUZZ_COUNT` set the number of programs.
- **`security_baseline.sh`** — Reproducible security gate for TLS/crypto/SQLite/manifest guardrails: runs the focused regression suites, seeded `--crypto-audit` differential fuzzing (1852 checks across `-O0`, `--release` and Python oracles), and `grace audit <file> --strict-ffi --strict-prod` against a full production manifest.
- **`verify_cross.sh`** — Cross-compiles the compiler across all native targets (Linux/macOS/iOS/Android/Windows x64 & ARM64), standalone `wasm32`, and full-stack `--target web`, verifying output formats with `file`.
- **`verify_target_run.sh`** — Executes a probe binary on available real runtimes (`macos-arm64`, `macos-x64` via Rosetta 2, `linux-x64`/`linux-arm64`/`android-arm64` via Docker, and `ios-sim` via `xcrun simctl`).
- **`lsp_smoke.py`** — End-to-end JSON-RPC 2.0 smoke test for `grace lsp` over stdio (diagnostics, incremental sync, completion, rename, formatting, symbols, definition, hover).
- **`release_attest.py`** — Deterministic release attestation: generates `SHA256SUMS.txt`, SPDX 2.3 `sbom.spdx.json` and `PROVENANCE.json`, with explicit `--require-signature` / `--sign-cmd` / `--verify-cmd` and `verify` consistency checks (stdlib only).
