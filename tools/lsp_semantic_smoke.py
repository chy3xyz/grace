#!/usr/bin/env python3
"""Smoke test for `grace lsp --semantic` (opt-in cross-package semantic LSP).

Builds canonical `module.name` declarations from real Grace ASTs and `use` edges.
Verifies cross-package definition/references/rename, alias and qualifier
resolution, ambiguity fail-closed, UTF-16 columns, incremental didChange, and
API tier/deprecation metadata in workspace/symbol. Zero cost in default mode.
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_GRACE = (
    ROOT / "build/grace.exe"
    if os.name == "nt" and (ROOT / "build/grace.exe").is_file()
    else ROOT / "build/grace"
)
GRACE = os.environ.get("GRACE", str(_DEFAULT_GRACE))


def frame(obj):
    body = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def read_frames(stream):
    while True:
        headers = {}
        while True:
            line = stream.readline()
            if not line:
                return
            if line in (b"\r\n", b"\n"):
                break
            key, _, value = line.decode("ascii").partition(":")
            headers[key.strip().lower()] = value.strip()
        length = int(headers.get("content-length", "0"))
        if length <= 0:
            continue
        yield json.loads(stream.read(length).decode("utf-8"))


def main():
    if not os.path.isfile(GRACE) or not os.access(GRACE, os.X_OK):
        print(f"error: {GRACE} not found; run 'sh bootstrap/build.sh' first", file=sys.stderr)
        return 1

    proc = subprocess.Popen(
        [GRACE, "lsp", "--semantic"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=ROOT,
    )
    messages = read_frames(proc.stdout)

    def send(obj):
        proc.stdin.write(frame(obj))
        proc.stdin.flush()

    def next_response(expected_id):
        for msg in messages:
            if msg.get("id") == expected_id:
                return msg
        raise RuntimeError(f"no response for id={expected_id}")

    send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}})
    init = next_response(1)
    caps = init.get("result", {}).get("capabilities", {})
    assert init.get("result", {}).get("serverInfo", {}).get("version") == "0.5.0", init
    assert caps.get("experimental", {}).get("semanticCrossPackage") is True, caps
    print("ok: --semantic advertised cross-package capability")

    with tempfile.TemporaryDirectory(prefix="grace_lsp_sem_") as td:
        pkg = Path(td)
        (pkg / "package.grace").write_text('Package {\n    name: "semtest"\n}\n')
        lib = pkg / "lib.grace"
        other = pkg / "other.grace"
        main_f = pkg / "main.grace"
        ambig = pkg / "ambig.grace"

        lib_src = (
            "@experimental\n"
            "pub fn shared_helper(x: i64) -> i64 { x + 1 }\n"
            "@deprecated(\"use shared_v2\")\n"
            "pub fn old_helper(x: i64) -> i64 { x }\n"
            "pub fn dup_name() -> i64 { 1 }\n"
        )
        lib.write_text(lib_src)
        other_src = (
            "pub fn dup_name() -> i64 { 2 }\n"
            "pub fn unrelated() -> i64 { 3 }\n"
        )
        other.write_text(other_src)
        main_src = (
            "use lib.shared_helper\n"
            "use lib.{old_helper as legacy_helper}\n"
            "pub fn dup_name() -> i64 { 3 }\n"
            "fn main() -> i64 {\n"
            "    // 注释 shared_helper\n"
            "    let s = \"shared_helper\"\n"
            "    let a = shared_helper(1)\n"
            "    let b = legacy_helper(2)\n"
            "    let c = lib.shared_helper(3)\n"
            "    a + b + c\n"
            "}\n"
        )
        main_f.write_text(main_src)
        ambig_src = "fn main() -> i64 {\n    dup_name()\n}\n"
        ambig.write_text(ambig_src)

        uris = {}
        for name, path, src in (
            ("lib", lib, lib_src),
            ("other", other, other_src),
            ("main", main_f, main_src),
            ("ambig", ambig, ambig_src),
        ):
            u = path.as_uri()
            uris[name] = u
            send({
                "jsonrpc": "2.0", "method": "textDocument/didOpen",
                "params": {"textDocument": {"uri": u, "languageId": "grace",
                                            "version": 1, "text": src}},
            })
            for msg in messages:
                if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == u:
                    break
            else:
                raise RuntimeError(f"no diagnostics published for {name}")

        def definition(rid, uri, pos):
            send({"jsonrpc": "2.0", "id": rid, "method": "textDocument/definition",
                  "params": {"textDocument": {"uri": uri}, "position": pos}})
            return next_response(rid).get("result")

        def references(rid, uri, pos, include_decl):
            send({"jsonrpc": "2.0", "id": rid, "method": "textDocument/references",
                  "params": {"textDocument": {"uri": uri}, "position": pos,
                             "context": {"includeDeclaration": include_decl}}})
            return next_response(rid).get("result")

        def rename(rid, uri, pos, new_name):
            send({"jsonrpc": "2.0", "id": rid, "method": "textDocument/rename",
                  "params": {"textDocument": {"uri": uri}, "position": pos,
                             "newName": new_name}})
            return next_response(rid).get("result")

        def ws_symbols(rid, query):
            send({"jsonrpc": "2.0", "id": rid, "method": "workspace/symbol",
                  "params": {"query": query}})
            return next_response(rid).get("result")

        def norm_uri(u):
            return u.replace("file:///private/var/", "file:///var/")

        def loc_tuples(locs):
            return sorted((norm_uri(loc["uri"]), loc["range"]["start"]["line"],
                           loc["range"]["start"]["character"],
                           loc["range"]["end"]["character"]) for loc in (locs or []))

        # Direct symbol import resolves across file boundary to lib.grace.
        d = definition(10, uris["main"], {"line": 6, "character": 14})
        assert d and d["uri"] == uris["lib"] and d["range"]["start"] == {"line": 1, "character": 7}, d
        # Qualifier form resolves to the same canonical declaration.
        dq = definition(11, uris["main"], {"line": 8, "character": 20})
        assert dq and dq["uri"] == uris["lib"] and dq["range"]["start"] == {"line": 1, "character": 7}, dq
        # Aliased symbol import (`use lib.{old_helper=legacy_helper}`) resolves to lib.old_helper.
        da = definition(12, uris["main"], {"line": 7, "character": 14})
        assert da and da["uri"] == uris["lib"] and da["range"]["start"] == {"line": 3, "character": 7}, da
        print("ok: cross-package definition via direct import, qualifier and alias")

        expected_refs = sorted([
            (uris["lib"], 1, 7, 20),
            (uris["main"], 0, 8, 21),
            (uris["main"], 6, 12, 25),
            (uris["main"], 8, 16, 29),
        ])
        refs = references(13, uris["lib"], {"line": 1, "character": 10}, True)
        assert loc_tuples(refs) == expected_refs, f"unexpected semantic references: {loc_tuples(refs)}"
        refs_no_decl = references(14, uris["main"], {"line": 6, "character": 14}, False)
        assert loc_tuples(refs_no_decl) == expected_refs[1:], loc_tuples(refs_no_decl)
        print("ok: cross-package references resolved canonical key and excluded comments/strings")

        ren = rename(15, uris["main"], {"line": 6, "character": 14}, "shared_v2")
        changes = {norm_uri(k): v for k, v in (ren.get("changes", {}) if ren else {}).items()}
        assert set(changes) == {uris["lib"], uris["main"]}, changes
        assert len(changes[uris["lib"]]) == 1 and len(changes[uris["main"]]) == 3, changes
        assert all(ed["newText"] == "shared_v2" for eds in changes.values() for ed in eds)
        print("ok: cross-package rename rewrote declaration, import and all qualified/unqualified uses")

        # Ambiguous `dup_name` is declared in lib, other AND main; without a
        # disambiguating import or qualifier, no location may be fabricated.
        amb_def = definition(16, uris["ambig"], {"line": 1, "character": 6})
        assert amb_def is None, f"ambiguous symbol must fail closed: {amb_def}"
        print("ok: ambiguous unqualified symbol failed closed (no fabricated definition)")

        # API tier and deprecation metadata propagate into workspace/symbol detail.
        syms = ws_symbols(17, "shared_helper")
        assert len(syms) == 1 and syms[0]["name"] == "lib.shared_helper" and "[experimental]" in syms[0]["detail"], syms
        old = ws_symbols(18, "old_helper")
        assert len(old) == 1 and "(deprecated)" in old[0]["detail"], old
        print("ok: workspace/symbol exposed canonical module.name with tier and deprecation")

        # Incremental didChange must update semantic resolution immediately.
        new_main = main_src.replace("shared_helper(1)", "shared_helper(1) + shared_helper(9)")
        send({
            "jsonrpc": "2.0", "method": "textDocument/didChange",
            "params": {"textDocument": {"uri": uris["main"], "version": 2},
                       "contentChanges": [{"text": new_main}]},
        })
        for msg in messages:
            if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == uris["main"]:
                break
        refs_after = references(19, uris["lib"], {"line": 1, "character": 10}, False)
        assert len(refs_after) == 4, loc_tuples(refs_after)
        print("ok: incremental didChange refreshed semantic references")

        # UTF-16 columns on a line with CJK + emoji must match semantic references.
        utf16 = pkg / "utf16.grace"
        utf16_src = (
            "use lib.shared_helper\n"
            "fn main() -> i64 {\n"
            "    let s = \"中文😀\"; lib.shared_helper(7)\n"
            "}\n"
        )
        utf16.write_text(utf16_src)
        utf16_uri = utf16.as_uri()
        send({
            "jsonrpc": "2.0", "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": utf16_uri, "languageId": "grace",
                                        "version": 1, "text": utf16_src}},
        })
        for msg in messages:
            if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == utf16_uri:
                break
        u16_refs = references(20, utf16_uri, {"line": 2, "character": 26}, False)
        assert (norm_uri(utf16_uri), 2, 24, 37) in loc_tuples(u16_refs), loc_tuples(u16_refs)
        print("ok: UTF-16 semantic reference columns handled CJK + emoji")

    send({"jsonrpc": "2.0", "id": 2, "method": "shutdown", "params": None})
    assert next_response(2).get("result") is None
    send({"jsonrpc": "2.0", "method": "exit", "params": None})
    proc.stdin.close()
    rc = proc.wait(timeout=10)
    assert rc == 0, f"lsp exited with {rc}: {proc.stderr.read().decode(errors='replace')}"
    print("grace lsp --semantic smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
