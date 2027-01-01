# Contributing to Grace

Grace is self-hosted: the compiler in `compiler/` is written in Grace and builds native binaries without an external C compiler or linker. Almost all development can be done with the checked-in bootstrap seed.

## Local setup

```sh
sh bootstrap/build.sh                     # verify seed SHA-256 and build ./build/grace
sh bootstrap/build.sh --verify            # self-compilation fixed point + full host test suite
./build/grace check site/app.grace        # embedded specification docs
sh tools/ci_check.sh                      # fmt, lint, audit --strict-ffi, LSP smoke, diff-fuzz
sh tools/verify_cross.sh                  # all target executable formats
sh tools/verify_target_run.sh             # execute binaries on available targets
```

`bootstrap/build.sh --verify` verifies `stage2 == stage3` byte-for-byte, so any change to the compiler or embedded stdlib must reach a self-hosting fixed point. `tools/ci_check.sh` also runs `tools/lsp_smoke.py` and `tools/diff_fuzz.py`.

## Where code lives

| Area | Files |
| --- | --- |
| Front end | `compiler/lexer.grace`, `compiler/parser.grace`, `compiler/ast.grace` |
| Semantic verification | `compiler/checker.grace`, `compiler/mono.grace`, `compiler/effects_lower.grace` |
| Lowering and codegen | `compiler/mir_lower.grace`, `compiler/x64_isel.grace`, `compiler/arm64_isel.grace`, `compiler/*_linker.grace` |
| Runtime and stdlib | `std/rt_*.grace`, `std/*.grace`, embedded by `compiler/embedded.grace` |
| CLI, packages, tooling | `compiler/main.grace`, `compiler/pkg.grace`, `compiler/fmt_lint_lsp.grace` |
| Tests | `tests/*_tests.grace` (run with `./build/grace test <file>`) |

After editing `std/` or `runtime/`, rebuild `./build/grace` before testing via imports, because the stdlib is embedded.

## Documentation sync is mandatory

See [AGENTS.md](AGENTS.md). Whenever a change affects language design, grammar, semantics, memory/ABI layout, ownership, effects, verification, packages/capabilities, FFI, stdlib laws, targets, caches, compiler pipeline or CLI, update the corresponding sections of `GRACE.md`, `DESIGN.md`, `docs/`, `STDLIB.md` and `README.md` in the **same change**. Keep `./build/grace check site/app.grace` passing (balanced headings/code fences and valid relative links).

## Formatting and tests

- Run `./build/grace fmt <file>` on files you touch. `tools/ci_check.sh` currently exempts `compiler/checker.grace`, `compiler/mir_lower.grace` and `compiler/parser.grace` from whole-file formatting because their upstream baseline is not fmt-clean; avoid introducing new formatting drift there.
- Add a focused regression test under `tests/` for every bug fix and a negative test for every new diagnostic or capability check. For CLI/subprocess tests, set `GRACE_TEST_BIN="$PWD/build/grace"`.
- Tests that spawn servers use loopback ports; do not assume writable global paths. Clean up temp directories with `defer`.

## Pull request checklist

- [ ] `sh bootstrap/build.sh --verify` passes (including the TERM/NO_COLOR CLI smoke test)
- [ ] `sh tools/ci_check.sh` and `./build/grace check site/app.grace` pass
- [ ] `sh tools/verify_cross.sh` passes for changed codegen/target code
- [ ] Specification and guide docs updated for any user-visible behavior change
- [ ] Regression tests added or updated
- [ ] No bootstrap seeds updated without a documented, reproducible seed refresh (see [RELEASING.md](RELEASING.md))

## Security issues

Do not file public issues for vulnerabilities; follow [SECURITY.md](SECURITY.md).

## Releases

See [RELEASING.md](RELEASING.md) for the local release checklist and `.github/workflows/release.yml` for the tag-triggered reproducible release build.
