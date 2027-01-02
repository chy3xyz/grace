#!/usr/bin/env python3
"""Explicit per-file FFI/capability baseline gate for `std/rt_*.grace`.

Why this exists
---------------
`std/rt_*.grace` are trusted host-ABI platform runtimes. Their `extern "C"`
blocks declare raw C entry points, and a few functions declare `with` effect
sets. Excluding the whole directory from static auditing created a blind spot:
a new native symbol or capability effect could be added without review.

This tool replaces blanket exclusion with an **explicit, fail-closed, auditable
baseline** (`tools/rt_ffi_baseline.json`) listing every allowed `extern "C"`
symbol, every `extern` block header (ABI, tier, library), every C-ABI exported
Grace function, every `extern struct`, and every `with` effect term, per file.

Design law compliance ("Zero Silent Cost, Zero Silent Danger")
--------------------------------------------------------------
- No implicit global slowdown: plain stdlib Python only, runs once per CI job.
- No silent skips: every `std/rt_*.grace` must appear in the baseline; every
  `extern` / `with` token in the source must be parsed; unknown syntax,
  missing baseline entries and unknown effects fail closed.
- No implicit trust expansion: add/remove/change any symbol, effect or block
  header only by explicitly regenerating and reviewing the baseline with
  `python3 tools/rt_ffi_audit.py update-baseline`.
- No network I/O, no environment-dependent behavior.

Usage
-----
  python3 tools/rt_ffi_audit.py                 # verify all std/rt_*.grace
  python3 tools/rt_ffi_audit.py update-baseline # regenerate baseline explicitly
  python3 tools/rt_ffi_audit.py selftest        # verify tamper/add/remove/effect gates
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path

SCHEMA = "grace-rt-ffi-baseline/v1"
SCHEMA_VERSION = 1
DEFAULT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASELINE = Path(__file__).resolve().parent / "rt_ffi_baseline.json"
RT_GLOB = "rt_*.grace"
RT_DIR = "std"
EFFECT_TERM_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*(?:\([^)]*\))?$")

TOKEN_RE = re.compile(
    r"""
    (?P<ws>[ \t\r\n]+)
    |(?P<linecomment>//[^\n]*)
    |(?P<blockcomment>/\*.*?\*/)
    |(?P<str>"(?:\\.|[^"\\])*")
    |(?P<char>'(?:\\.|[^'\\])*')
    |(?P<ident>[A-Za-z_][A-Za-z0-9_]*)
    |(?P<num>0[xX][0-9a-fA-F_]+|[0-9][0-9a-fA-F_]*)
    |(?P<punct>[{}()\[\];:+.,=<>!&|*/%^~?@#$-])
    """,
    re.S | re.X,
)


class AuditError(Exception):
    def __init__(self, code: str, message: str, location: str = ""):
        super().__init__(message)
        self.code = code
        self.message = message
        self.location = location


def tokenize(src: str, rel_path: str) -> list[tuple[str, str, int]]:
    """Return (kind, text, line) tokens, discarding whitespace and comments."""
    tokens: list[tuple[str, str, int]] = []
    line = 1
    pos = 0
    n = len(src)
    while pos < n:
        m = TOKEN_RE.match(src, pos)
        if m is None:
            raise AuditError(
                "lex_error",
                f"unrecognized source character {src[pos]!r}",
                f"{rel_path}:{line}",
            )
        kind = m.lastgroup
        text = m.group()
        pos = m.end()
        newlines = text.count("\n")
        if kind in ("ws", "linecomment", "blockcomment"):
            line += newlines
            continue
        tokens.append((kind, text, line))
        line += newlines
    return tokens


def match_close(tokens: list[tuple[str, str, int]], start: int, opener: str, closer: str, rel_path: str) -> int:
    depth = 0
    for k in range(start, len(tokens)):
        t = tokens[k][1]
        if t == opener:
            depth += 1
        elif t == closer:
            depth -= 1
            if depth == 0:
                return k
    raise AuditError(
        "unbalanced_delimiter",
        f"unclosed `{opener}` starting at token {start}",
        f"{rel_path}:{tokens[start][2] if start < len(tokens) else 1}",
    )


def stmt_start(prev: tuple[str, str, int] | None, line: int) -> bool:
    if prev is None:
        return True
    if prev[2] < line:
        return True
    return prev[0] == "punct" and prev[1] in ("{", "}", ";")


def normalize_effect_expr(parts: list[str]) -> str:
    out = ""
    for tok in parts:
        if tok == "+":
            out = out.rstrip() + " + "
            continue
        if tok in (".", "(", ")", ",", "[", "]"):
            out += tok
            continue
        if out and out[-1] not in (".", "(", "[", " ", "+"):
            out += " "
        out += tok
    return out.strip()


def parse_rt_file(path: Path, rel_path: str) -> dict:
    src = path.read_text(encoding="utf-8")
    tokens = tokenize(src, rel_path)
    blocks: list[dict] = []
    symbols: dict[str, int] = {}
    fn_defs: dict[str, int] = {}
    structs: dict[str, int] = {}
    effect_terms: dict[str, int] = {}
    unparsed_effects: list[dict] = []
    blanked_ranges: list[tuple[int, int]] = []
    extern_tokens = 0
    with_tokens = 0

    i = 0
    while i < len(tokens):
        kind, text, line = tokens[i]
        if kind == "ident" and text == "extern":
            extern_tokens += 1
            if not stmt_start(tokens[i - 1] if i > 0 else None, line):
                i += 1
                continue
            j = i + 1
            tier = "default"
            library = None
            abi = None
            if j < len(tokens) and tokens[j][1] == "(":
                close = match_close(tokens, j, "(", ")", rel_path)
                blanked_ranges.append((j, close + 1))
                inner = [t[1] for t in tokens[j + 1 : close]]
                tier = ":".join(inner).strip()
                if tier == "":
                    tier = "empty"
                j = close + 1
            if j < len(tokens) and tokens[j][1] == "[":
                close = match_close(tokens, j, "[", "]", rel_path)
                library = "".join(t[1] for t in tokens[j + 1 : close])
                j = close + 1
            if j < len(tokens) and tokens[j][0] == "str":
                abi = tokens[j][1][1:-1]
                j += 1

            if j < len(tokens) and tokens[j][1] == "struct":
                if j + 1 >= len(tokens) or tokens[j + 1][0] != "ident":
                    raise AuditError("unparsed_extern", "extern struct without identifier", f"{rel_path}:{line}")
                name = tokens[j + 1][1]
                if name in structs:
                    raise AuditError("duplicate_struct", f"duplicate extern struct `{name}`", f"{rel_path}:{line}")
                structs[name] = line
                i = j + 2
                continue

            if j < len(tokens) and tokens[j][1] == "{":
                close = match_close(tokens, j, "{", "}", rel_path)
                block_syms: dict[str, int] = {}
                k = j + 1
                while k < close:
                    prev = tokens[k - 1] if k > 0 else None
                    if (
                        tokens[k][0] == "ident"
                        and tokens[k][1] == "fn"
                        and (
                            stmt_start(prev, tokens[k][2])
                            or (prev is not None and prev[1] == "pub")
                            or (prev is not None and prev[2] < tokens[k][2])
                        )
                    ):
                        if k + 1 >= close or tokens[k + 1][0] != "ident":
                            raise AuditError(
                                "unparsed_extern",
                                "extern fn without identifier",
                                f"{rel_path}:{tokens[k][2]}",
                            )
                        name = tokens[k + 1][1]
                        sym_line = tokens[k][2]
                        if name in block_syms:
                            raise AuditError(
                                "duplicate_extern_symbol",
                                f"duplicate extern symbol `{name}` in the same file",
                                f"{rel_path}:{sym_line}",
                            )
                        block_syms[name] = sym_line
                        k += 2
                    else:
                        k += 1
                for name, sym_line in block_syms.items():
                    if name in symbols:
                        raise AuditError(
                            "duplicate_extern_symbol",
                            f"duplicate extern symbol `{name}` in the same file",
                            f"{rel_path}:{sym_line}",
                        )
                    symbols[name] = sym_line
                blocks.append(
                    {
                        "line": line,
                        "abi": abi,
                        "tier": tier,
                        "library": library,
                    }
                )
                i = close + 1
                continue

            if j < len(tokens) and tokens[j][1] == "fn":
                if j + 1 >= len(tokens) or tokens[j + 1][0] != "ident":
                    raise AuditError("unparsed_extern", "extern fn without identifier", f"{rel_path}:{line}")
                name = tokens[j + 1][1]
                k = j + 2
                depth = 0
                is_def = False
                while k < len(tokens):
                    tk = tokens[k][1]
                    if tk == "(":
                        depth += 1
                    elif tk == ")":
                        depth -= 1
                    elif depth == 0 and tk in ("{", ";"):
                        is_def = tk == "{"
                        break
                    k += 1
                target = fn_defs if is_def else symbols
                if name in target:
                    raise AuditError(
                        "duplicate_extern_symbol",
                        f"duplicate C-ABI declaration `{name}`",
                        f"{rel_path}:{line}",
                    )
                target[name] = line
                blocks.append({"line": line, "abi": abi, "tier": tier, "library": library,
                               "kind": "fn_def" if is_def else "fn_decl"})
                i = k + 1
                continue

            raise AuditError(
                "unparsed_extern",
                f"unsupported extern header near `{tokens[j][1] if j < len(tokens) else 'EOF'}`",
                f"{rel_path}:{line}",
            )

        if kind == "ident" and text == "with":
            with_tokens += 1
            if any(a <= i < b for a, b in blanked_ranges):
                i += 1
                continue
            parts: list[str] = []
            k = i + 1
            prev_token: tuple[str, str, int] | None = tokens[i]
            while k < len(tokens):
                tkind, ttext, tline = tokens[k]
                if ttext in ("{", ";"):
                    break
                if parts and tline > prev_token[2] and parts[-1] != "+":
                    break
                parts.append(ttext)
                prev_token = tokens[k]
                k += 1
            expr = normalize_effect_expr(parts)
            if not expr:
                raise AuditError("unparsed_effect", "empty `with` clause", f"{rel_path}:{line}")
            for term in [t.strip() for t in expr.split(" + ")]:
                if not EFFECT_TERM_RE.match(term):
                    unparsed_effects.append({"line": line, "expr": expr, "term": term})
                elif term in effect_terms:
                    raise AuditError("duplicate_effect", f"duplicate effect term `{term}`", f"{rel_path}:{line}")
                else:
                    effect_terms[term] = line
            i += 1
            continue

        i += 1

    return {
        "extern_blocks": blocks,
        "extern_c_symbols": symbols,
        "extern_c_fn_defs": fn_defs,
        "extern_structs": structs,
        "effect_terms": effect_terms,
        "unparsed_effects": unparsed_effects,
        "counts": {"extern": extern_tokens, "with": with_tokens},
    }


def rt_paths(root: Path) -> list[Path]:
    return sorted((root / RT_DIR).glob(RT_GLOB))


def rel(posix_path: str) -> str:
    return f"{RT_DIR}/{posix_path}"


def build_baseline(root: Path) -> dict:
    files: dict[str, dict] = {}
    vocab: set[str] = set()
    for p in rt_paths(root):
        parsed = parse_rt_file(p, rel(p.name))
        if parsed["unparsed_effects"]:
            raise AuditError(
                "unparsed_effect",
                f"cannot parse effect term {parsed['unparsed_effects']}",
                rel(p.name) + ":1",
            )
        files[rel(p.name)] = {k: parsed[k] for k in
                              ("extern_blocks", "extern_c_symbols", "extern_c_fn_defs",
                               "extern_structs", "effect_terms")}
        vocab.update(parsed["effect_terms"].keys())
    return {
        "schema": SCHEMA,
        "version": SCHEMA_VERSION,
        "allowed_effect_terms": sorted(vocab),
        "files": files,
    }


def validate_baseline(data: object, location: str) -> dict:
    if not isinstance(data, dict):
        raise AuditError("baseline_invalid", "baseline root must be a JSON object", location)
    if data.get("schema") != SCHEMA or data.get("version") != SCHEMA_VERSION:
        raise AuditError("baseline_invalid", "unsupported baseline schema/version", location)
    vocab = data.get("allowed_effect_terms")
    files = data.get("files")
    if not isinstance(vocab, list) or any(not isinstance(t, str) for t in vocab):
        raise AuditError("baseline_invalid", "`allowed_effect_terms` must be a list of strings", location)
    if not isinstance(files, dict):
        raise AuditError("baseline_invalid", "`files` must be an object", location)
    for name, entry in files.items():
        if not re.fullmatch(r"std/rt_[A-Za-z0-9_]+\.grace", name):
            raise AuditError("baseline_invalid", f"unexpected baseline file key `{name}`", location)
        if not isinstance(entry, dict):
            raise AuditError("baseline_invalid", f"entry for `{name}` must be an object", location)
        for key in ("extern_blocks", "extern_c_symbols", "extern_c_fn_defs",
                    "extern_structs", "effect_terms"):
            if key not in entry or not isinstance(entry[key], (dict, list)):
                raise AuditError("baseline_invalid", f"`{name}.{key}` missing or wrong type", location)
        for key in ("extern_c_symbols", "extern_c_fn_defs", "extern_structs", "effect_terms"):
            if not isinstance(entry[key], dict):
                raise AuditError("baseline_invalid", f"`{name}.{key}` must be an object", location)
            for k, v in entry[key].items():
                if not isinstance(k, str) or not isinstance(v, int):
                    raise AuditError("baseline_invalid", f"`{name}.{key}` must map string to line number", location)
        if not isinstance(entry["extern_blocks"], list):
            raise AuditError("baseline_invalid", f"`{name}.extern_blocks` must be a list", location)
    return data


def load_baseline(path: Path) -> dict:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise AuditError("baseline_missing", f"cannot read baseline: {exc}", str(path)) from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AuditError("baseline_invalid", f"malformed JSON: {exc.msg} at line {exc.lineno}", str(path)) from exc
    return validate_baseline(data, str(path))


def compare(baseline: dict, root: Path) -> list[dict]:
    validate_baseline(baseline, "baseline.json")
    diffs: list[dict] = []

    def add(code: str, loc: str, detail: str):
        diffs.append({"code": code, "location": loc, "detail": detail})

    vocab = set(baseline["allowed_effect_terms"])
    actual_paths = {rel(p.name): p for p in rt_paths(root)}
    base_files = baseline["files"]
    for name in sorted(set(actual_paths) | set(base_files)):
        if name not in actual_paths:
            add("rt_file_removed", f"{name}:0", "baseline entry has no corresponding source file")
            continue
        if name not in base_files:
            add("rt_file_added", f"{name}:1", "source file has no baseline entry (run update-baseline after review)")
            continue
        cur = parse_rt_file(actual_paths[name], name)
        base = base_files[name]

        for u in cur["unparsed_effects"]:
            add("unparsed_effect", f"{name}:{u['line']}", f"cannot parse effect term `{u['term']}` in `{u['expr']}`")

        # extern block headers (ABI / tier / library / line)
        def header_key(b: dict) -> tuple:
            return (b.get("line"), b.get("abi"), b.get("tier"), b.get("library"), b.get("kind", "block"))

        cur_headers = [header_key(b) for b in cur["extern_blocks"]]
        base_headers = [header_key(b) for b in base["extern_blocks"]]
        for h in cur_headers:
            if h not in base_headers:
                add("extern_block_added", f"{name}:{h[0]}",
                    f"extern header abi={h[1]} tier={h[2]} library={h[3]} kind={h[4]}")
        for h in base_headers:
            if h not in cur_headers:
                add("extern_block_removed", f"{name}:{h[0]}",
                    f"baseline extern header abi={h[1]} tier={h[2]} library={h[3]} kind={h[4]}")

        for label, cur_map, base_map in (
            ("extern_c_symbol", cur["extern_c_symbols"], base["extern_c_symbols"]),
            ("extern_c_fn_def", cur["extern_c_fn_defs"], base["extern_c_fn_defs"]),
            ("extern_struct", cur["extern_structs"], base["extern_structs"]),
            ("effect", cur["effect_terms"], base["effect_terms"]),
        ):
            for sym, line in sorted(cur_map.items(), key=lambda kv: (kv[1], kv[0])):
                if sym not in base_map:
                    code = "unknown_effect" if label == "effect" and sym not in vocab else f"{label}_added"
                    add(code, f"{name}:{line}", f"`{sym}` is not in the baseline")
            for sym, line in sorted(base_map.items(), key=lambda kv: (kv[1], kv[0])):
                if sym not in cur_map:
                    add(f"{label}_removed", f"{name}:{line}",
                        f"baseline `{sym}` (line {line}) is no longer present in source")
        for term, line in sorted(cur["effect_terms"].items(), key=lambda kv: (kv[1], kv[0])):
            if term not in vocab:
                add("unknown_effect", f"{name}:{line}",
                    f"effect `{term}` is not in `allowed_effect_terms`")

    # The vocabulary must equal the union of per-file effects (no stale / hidden terms).
    union_effects: set[str] = set()
    for entry in base_files.values():
        union_effects.update(entry["effect_terms"].keys())
    for term in sorted(vocab - union_effects):
        add("unknown_effect", f"{DEFAULT_BASELINE.name}:0",
            f"allowed_effect_terms contains unused term `{term}`")
    for term in sorted(union_effects - vocab):
        add("unknown_effect", f"{DEFAULT_BASELINE.name}:0",
            f"baseline effect `{term}` is missing from allowed_effect_terms")
    return diffs


def render_diffs(diffs: list[dict]) -> str:
    lines = [f"FAIL: {len(diffs)} baseline discrepancy(ies):"]
    for d in diffs:
        lines.append(f"  {d['location']}: {d['code']}: {d['detail']}")
    lines.append("Review and explicitly regenerate with: python3 tools/rt_ffi_audit.py update-baseline")
    return "\n".join(lines)


def check(root: Path, baseline_path: Path) -> int:
    try:
        baseline = load_baseline(baseline_path)
        diffs = compare(baseline, root)
    except AuditError as exc:
        loc = f" ({exc.location})" if exc.location else ""
        print(f"FAIL: {exc.code}{loc}: {exc.message}", file=sys.stderr)
        return 1
    if diffs:
        print(render_diffs(diffs), file=sys.stderr)
        return 1
    n_files = len(baseline["files"])
    n_syms = sum(len(e["extern_c_symbols"]) for e in baseline["files"].values())
    n_effects = sum(len(e["effect_terms"]) for e in baseline["files"].values())
    print(f"rt_ffi_audit ok: {n_files} rt files, {n_syms} extern C symbols, "
          f"{n_effects} with effect term(s), baseline {baseline_path}")
    return 0


def selftest() -> int:
    """Exercise tamper / added symbol / removed symbol / unknown effect / header drift gates."""
    base_baseline = load_baseline(DEFAULT_BASELINE)

    def add_symbol(root: Path):
        p = root / "std" / "rt_ui_browser.grace"
        s = p.read_text(encoding="utf-8")
        s = s.replace('    fn grace_js_dark() -> i64\n',
                      '    fn grace_js_dark() -> i64\n    fn zz_selftest_probe() -> i64\n', 1)
        p.write_text(s, encoding="utf-8")

    def remove_symbol(root: Path):
        p = root / "std" / "rt_ui_browser.grace"
        s = p.read_text(encoding="utf-8")
        s = s.replace('    fn grace_js_dark() -> i64\n', '', 1)
        p.write_text(s, encoding="utf-8")

    def add_unknown_effect(root: Path):
        p = root / "std" / "rt_ui_browser.grace"
        s = p.read_text(encoding="utf-8")
        s = s.replace('pub fn grace_nui_app_is_ssr(a: NuiApp) -> bool { a.ssr }',
                      'pub fn grace_nui_app_is_ssr(a: NuiApp) -> bool with zz.UnknownCap { a.ssr }', 1)
        p.write_text(s, encoding="utf-8")

    def change_header(root: Path):
        p = root / "std" / "rt_ui_browser.grace"
        s = p.read_text(encoding="utf-8")
        s = s.replace('extern "C" {', 'extern (trusted: native) "C" {', 1)
        p.write_text(s, encoding="utf-8")

    def add_file(root: Path):
        (root / "std" / "rt_selftest_probe.grace").write_text("pub fn probe() {}\n", encoding="utf-8")

    def tamper_baseline(baseline: dict):
        syms = baseline["files"]["std/rt_ui_browser.grace"]["extern_c_symbols"]
        del syms["grace_js_dark"]

    def inject_baseline_symbol(baseline: dict):
        baseline["files"]["std/rt_ui_browser.grace"]["extern_c_symbols"]["zz_phantom"] = 12

    def invalid_baseline(baseline: dict):
        baseline["version"] = 999

    cases = [
        ("clean tree matches baseline", None, None, None, True),
        ("added extern C symbol fails closed", add_symbol, None, "extern_c_symbol_added", False),
        ("removed extern C symbol fails closed", remove_symbol, None, "extern_c_symbol_removed", False),
        ("unknown with effect fails closed", add_unknown_effect, None, "unknown_effect", False),
        ("extern header tier drift fails closed", change_header, None, "extern_block_added", False),
        ("unbaselined rt file fails closed", add_file, None, "rt_file_added", False),
        ("tampered baseline (missing symbol) fails closed", None, tamper_baseline, "extern_c_symbol_added", False),
        ("tampered baseline (phantom symbol) fails closed", None, inject_baseline_symbol, "extern_c_symbol_removed", False),
        ("tampered baseline (bad schema version) fails closed", None, invalid_baseline, "baseline_invalid", False),
    ]
    print("==> rt_ffi_audit selftest")
    ok = True
    for name, msrc, mbase, code, expect_pass in cases:
        with tempfile.TemporaryDirectory(prefix="grace-rt-ffi-selftest-") as td:
            root = Path(td)
            (root / "std").mkdir()
            for p in rt_paths(DEFAULT_ROOT):
                (root / "std" / p.name).write_text(p.read_text(encoding="utf-8"), encoding="utf-8")
            baseline = json.loads(json.dumps(base_baseline))
            if msrc:
                msrc(root)
            if mbase:
                mbase(baseline)
            bpath = root / "baseline.json"
            bpath.write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf-8")
            try:
                diffs = compare(baseline, root)
            except AuditError as exc:
                diffs = [{"code": exc.code, "location": exc.location, "detail": exc.message}]
            passed = (not diffs) if expect_pass else (code is not None and any(d["code"] == code for d in diffs))
            if passed:
                print(f"  PASS {name}")
            else:
                print(f"  FAIL {name}: expected {'clean' if expect_pass else code}, got {diffs[:3]}",
                      file=sys.stderr)
                ok = False
    # Also exercise load_baseline() malformed-JSON detection.
    with tempfile.TemporaryDirectory(prefix="grace-rt-ffi-selftest-") as td:
        bad = Path(td) / "bad.json"
        bad.write_text("{not json", encoding="utf-8")
        try:
            load_baseline(bad)
            print("  FAIL malformed baseline JSON accepted", file=sys.stderr)
            ok = False
        except AuditError as exc:
            if exc.code == "baseline_invalid":
                print("  PASS malformed baseline JSON fails closed")
            else:
                print(f"  FAIL malformed baseline JSON: {exc.code}", file=sys.stderr)
                ok = False
    if not ok:
        return 1
    print("rt_ffi_audit selftest ok")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=DEFAULT_ROOT, help="repository root (default: parent of tools/)")
    ap.add_argument("--baseline", type=Path, default=DEFAULT_BASELINE, help="baseline JSON path")
    sub = ap.add_subparsers(dest="command")
    sub.add_parser("update-baseline", help="explicitly regenerate the baseline from current sources")
    sub.add_parser("selftest", help="verify tamper/add/remove/unknown-effect gates")
    args = ap.parse_args(argv)
    if args.command == "selftest":
        return selftest()
    if args.command == "update-baseline":
        try:
            data = build_baseline(args.root)
        except AuditError as exc:
            print(f"FAIL: {exc.code} ({exc.location}): {exc.message}", file=sys.stderr)
            return 1
        args.baseline.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"updated {args.baseline} ({len(data['files'])} files)")
        return 0
    return check(args.root, args.baseline)


if __name__ == "__main__":
    sys.exit(main())
