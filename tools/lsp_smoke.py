#!/usr/bin/env python3
"""Smoke test for the built-in `grace lsp` JSON-RPC 2.0 server.

Exercises initialize, textDocument/didOpen diagnostics (clean and failing
sources), shutdown, and exit over stdio with Content-Length framing.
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


def frame(obj, compact=True, ensure_ascii=False):
    if compact:
        body = json.dumps(obj, separators=(",", ":"), ensure_ascii=ensure_ascii).encode("utf-8")
    else:
        body = json.dumps(obj, ensure_ascii=ensure_ascii).encode("utf-8")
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
        [GRACE, "lsp"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=ROOT,
    )
    messages = read_frames(proc.stdout)

    def send(obj, compact=True, ensure_ascii=False):
        proc.stdin.write(frame(obj, compact=compact, ensure_ascii=ensure_ascii))
        proc.stdin.flush()

    def next_response(expected_id):
        for msg in messages:
            if msg.get("id") == expected_id:
                return msg
        raise RuntimeError(f"no response for id={expected_id}")

    send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {}}})
    init = next_response(1)
    caps = init.get("result", {}).get("capabilities", {})
    assert caps.get("textDocumentSync") == 2, f"unexpected capabilities: {caps}"
    assert caps.get("completionProvider", {}).get("triggerCharacters") == [".", ":"], f"unexpected capabilities: {caps}"
    assert caps.get("renameProvider") is True, f"unexpected capabilities: {caps}"
    assert init.get("result", {}).get("serverInfo", {}).get("version") == "0.3.0", f"unexpected serverInfo: {init}"
    assert caps.get("documentFormattingProvider") is True, f"unexpected capabilities: {caps}"
    for key in ("documentSymbolProvider", "definitionProvider", "hoverProvider"):
        assert caps.get(key) is True, f"unexpected capabilities: {caps}"
    print("ok: initialize advertised capabilities (sync=2, completion, rename)")

    clean_uri = "file:///tmp/grace_lsp_clean.grace"
    clean_src = (
        "static mut COUNTER: i64 = 0\n"
        "extern \"C\" fn c_add(a: i64, b: i64) -> i64 { a + b }\n"
        "fn helper(x: i64) -> i64 {\n"
        "    let local_only = 1\n"
        "    let _ = \"\"\"\n"
        "fn fake_in_str() {}\n"
        "\"\"\"\n"
        "    /*\n"
        "fn fake_comment() {}\n"
        "    */\n"
        "    x + local_only\n"
        "}\n"
        "\n"
        "fn main() {\n"
        "    println(helper(c_add(COUNTER, 41)))\n"
        "}\n"
    )
    send({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": clean_uri, "languageId": "grace", "version": 1,
                                    "text": clean_src}},
    })
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == clean_uri:
            assert msg["params"]["diagnostics"] == [], f"unexpected diagnostics: {msg}"
            break
    else:
        raise RuntimeError("no diagnostics published for clean source")
    print("ok: clean source published 0 diagnostics")

    doc_syms = {
        "jsonrpc": "2.0", "id": 3, "method": "textDocument/documentSymbol",
        "params": {"textDocument": {"uri": clean_uri}},
    }
    send(doc_syms)
    syms = next_response(3).get("result", [])
    assert [s["name"] for s in syms] == ["COUNTER", "c_add", "helper", "main"], f"unexpected symbols: {syms}"
    assert syms[0]["selectionRange"]["start"]["character"] == len("static mut "), f"bad static mut col: {syms[0]}"
    assert syms[1]["selectionRange"]["start"]["character"] == len('extern "C" fn '), f"bad extern fn col: {syms[1]}"
    print("ok: documentSymbol parsed static mut, extern C fn, and ignored body/comment decls")

    def_pos = {"line": 14, "character": 14}
    send({"jsonrpc": "2.0", "id": 4, "method": "textDocument/definition",
          "params": {"textDocument": {"uri": clean_uri}, "position": def_pos}})
    defn = next_response(4).get("result")
    assert defn and defn["range"]["start"]["line"] == 2 and defn["range"]["start"]["character"] == 3, f"unexpected definition: {defn}"
    send({"jsonrpc": "2.0", "id": 5, "method": "textDocument/hover",
          "params": {"textDocument": {"uri": clean_uri}, "position": def_pos}})
    hover = next_response(5).get("result", {})
    assert "fn helper" in hover.get("contents", {}).get("value", ""), f"unexpected hover: {hover}"
    print("ok: definition and hover resolved symbol")

    # Null definition/hover on blank line must return valid JSON with result: null
    blank_pos = {"line": 12, "character": 0}
    send({"jsonrpc": "2.0", "id": 7, "method": "textDocument/definition",
          "params": {"textDocument": {"uri": clean_uri}, "position": blank_pos}})
    null_def = next_response(7)
    assert null_def.get("result") is None, f"expected null definition: {null_def}"
    send({"jsonrpc": "2.0", "id": 8, "method": "textDocument/hover",
          "params": {"textDocument": {"uri": clean_uri}, "position": blank_pos}})
    null_hover = next_response(8)
    assert null_hover.get("result") is None, f"expected null hover: {null_hover}"
    print("ok: null hover and definition returned valid JSON")

    # Formatting an open buffer that SHRINKS in line count must replace the full
    # original range without leaving duplicated trailing lines.
    def apply_text_edits(text, edits):
        lines = text.splitlines(keepends=True)
        def utf16_to_py_idx(line_str, u16_col):
            u = 0
            for idx, ch in enumerate(line_str):
                if u >= u16_col:
                    return idx
                u += 2 if ord(ch) > 0xFFFF else 1
            return len(line_str)
        def offset(pos):
            ln, ch = pos["line"], pos["character"]
            base = sum(len(lines[i]) for i in range(min(ln, len(lines))))
            if ln < len(lines):
                return base + utf16_to_py_idx(lines[ln], ch)
            return base + ch
        for ed in reversed(edits):
            s = offset(ed["range"]["start"])
            e = offset(ed["range"]["end"])
            text = text[:s] + ed["newText"] + text[e:]
        return text

    shrink_uri = "file:///tmp/grace_lsp_shrink.grace"
    shrink_src = "fn a() -> i64 {\n    1   \n}\n\n\n\n\nfn b() -> i64 {\n    2\n}\n"
    expected_fmt = "fn a() -> i64 {\n    1\n}\n\n\nfn b() -> i64 {\n    2\n}\n"
    send({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": shrink_uri, "languageId": "grace", "version": 1,
                                    "text": shrink_src}},
    })
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == shrink_uri:
            break
    send({"jsonrpc": "2.0", "id": 9, "method": "textDocument/formatting",
          "params": {"textDocument": {"uri": shrink_uri}, "options": {"tabSize": 4, "insertSpaces": True}}})
    shrink_edits = next_response(9).get("result")
    assert shrink_edits and len(shrink_edits) == 1, f"unexpected shrink formatting edits: {shrink_edits}"
    applied = apply_text_edits(shrink_src, shrink_edits)
    assert applied == expected_fmt, f"formatting duplicated/corrupted text:\nGOT: {applied!r}\nEXP: {expected_fmt!r}"
    print("ok: documentFormatting shrank buffer cleanly without trailing duplication")

    # Requesting documentSymbol for an earlier open URI must still use that URI's buffer
    send({"jsonrpc": "2.0", "id": 10, "method": "textDocument/documentSymbol",
          "params": {"textDocument": {"uri": clean_uri}}})
    syms_again = next_response(10).get("result", [])
    assert [s["name"] for s in syms_again] == ["COUNTER", "c_add", "helper", "main"], f"multi-doc symbols mixed up: {syms_again}"
    print("ok: multi-document buffer map preserved earlier document")

    real_file = ROOT / "examples" / "cli_grep_tool.grace"
    real_uri = real_file.as_uri()
    send({"jsonrpc": "2.0", "id": 6, "method": "textDocument/formatting",
          "params": {"textDocument": {"uri": real_uri}, "options": {"tabSize": 4, "insertSpaces": True}}})
    edits = next_response(6).get("result")
    assert edits and len(edits) == 1 and len(edits[0]["newText"]) > 0, f"unexpected formatting: {edits}"
    print("ok: documentFormatting returned full-document edit")

    bad_uri = "file:///tmp/grace_lsp_bad.grace"
    send({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": bad_uri, "languageId": "grace", "version": 1,
                                    "text": "fn main() {\n    let x: i64 = \"not an int\"\n}\n"}},
    })
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == bad_uri:
            assert len(msg["params"]["diagnostics"]) > 0, "expected diagnostics for invalid source"
            break
    else:
        raise RuntimeError("no diagnostics published for invalid source")
    print("ok: invalid source published diagnostics")

    # Malformed package.grace must publish a manifest_parse diagnostic on EVERY
    # edit (never suppressed forever in a long-lived LSP), and clear once fixed.
    with tempfile.TemporaryDirectory(prefix="grace_lsp_pkg_") as td:
        td_p = Path(td)
        (td_p / "src").mkdir()
        pkg_file = td_p / "package.grace"
        src_file = td_p / "src" / "main.grace"
        pkg_file.write_text('Package {\n    name: "app"\n    arith: .Bogus\n}\n')
        src_text = "fn main() -> i64 { 0 }\n"
        src_file.write_text(src_text)
        pkg_uri = src_file.as_uri()
        for ver in (1, 2):
            method = "textDocument/didOpen" if ver == 1 else "textDocument/didChange"
            if ver == 1:
                params = {"textDocument": {"uri": pkg_uri, "languageId": "grace", "version": ver, "text": src_text}}
            else:
                params = {"textDocument": {"uri": pkg_uri, "version": ver}, "contentChanges": [{"text": src_text}]}
            send({"jsonrpc": "2.0", "method": method, "params": params})
            for msg in messages:
                if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == pkg_uri:
                    diags = msg["params"]["diagnostics"]
                    assert any("manifest_parse" in d.get("message", "") for d in diags), (
                        f"expected manifest_parse on ver={ver}, got: {diags}"
                    )
                    break
            else:
                raise RuntimeError(f"no diagnostics published for invalid manifest ver={ver}")
        pkg_file.write_text('Package {\n    name: "app"\n    arith: .Trap\n}\n')
        send({"jsonrpc": "2.0", "method": "textDocument/didChange",
              "params": {"textDocument": {"uri": pkg_uri, "version": 3},
                         "contentChanges": [{"text": src_text}]}})
        for msg in messages:
            if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == pkg_uri:
                assert msg["params"]["diagnostics"] == [], f"manifest_parse did not clear: {msg}"
                break
        else:
            raise RuntimeError("no diagnostics published after fixing manifest")
    print("ok: invalid manifest published manifest_parse repeatedly and cleared when fixed")

    # Incremental sync (textDocumentSync=2), completion and rename.
    incr_uri = "file:///tmp/grace_lsp_incr.grace"
    incr_src = (
        "// 注释 alpha\n"
        "fn alpha() -> i64 {\n"
        "    let tag = \"alpha\"\n"
        "    1\n"
        "}\n"
    )
    send({
        "jsonrpc": "2.0", "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": incr_uri, "languageId": "grace", "version": 1,
                                    "text": incr_src}},
    })
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == incr_uri:
            assert not any(d.get("severity") == 1 for d in msg["params"]["diagnostics"]), msg
            break
    else:
        raise RuntimeError("no diagnostics published for incremental source")

    # Replace byte `1` at line 3 col 4..5 with `42` (UTF-16 <-> byte conversion
    # must handle the non-ASCII comment on line 0 without shifting later lines).
    send({
        "jsonrpc": "2.0", "method": "textDocument/didChange",
        "params": {"textDocument": {"uri": incr_uri, "version": 2},
                   "contentChanges": [{"range": {"start": {"line": 3, "character": 4},
                                                 "end": {"line": 3, "character": 5}},
                                       "text": "42"}]},
    })
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == incr_uri:
            assert not any(d.get("severity") == 1 for d in msg["params"]["diagnostics"]), msg
            break
    else:
        raise RuntimeError("no diagnostics published after incremental edit")
    incr_syms = {"jsonrpc": "2.0", "id": 11, "method": "textDocument/documentSymbol",
                 "params": {"textDocument": {"uri": incr_uri}}}
    send(incr_syms)
    assert [s["name"] for s in next_response(11).get("result", [])] == ["alpha"], (
        "incremental buffer state diverged"
    )
    print("ok: incremental didChange preserved UTF-8 offsets and buffer state")

    send({"jsonrpc": "2.0", "id": 12, "method": "textDocument/completion",
          "params": {"textDocument": {"uri": incr_uri},
                     "position": {"line": 4, "character": 0}}})
    labels = [it["label"] for it in next_response(12).get("result", [])]
    assert "alpha" in labels and "fn" in labels, f"unexpected completions: {labels}"
    send({"jsonrpc": "2.0", "id": 13, "method": "textDocument/completion",
          "params": {"textDocument": {"uri": incr_uri},
                     "position": {"line": 1, "character": 6}}})
    prefix_labels = [it["label"] for it in next_response(13).get("result", [])]
    assert prefix_labels == ["alpha"], f"unexpected prefix completions: {prefix_labels}"
    print("ok: completion returned keywords, declarations and prefix matches")

    send({"jsonrpc": "2.0", "id": 14, "method": "textDocument/rename",
          "params": {"textDocument": {"uri": incr_uri},
                     "position": {"line": 1, "character": 3}, "newName": "beta"}})
    ren = next_response(14).get("result", {})
    edits = ren.get("changes", {}).get(incr_uri, [])
    assert len(edits) == 1, f"rename touched comments/strings or missed occurrences: {edits}"
    assert edits[0]["range"]["start"] == {"line": 1, "character": 3}, f"bad rename range: {edits}"
    assert apply_text_edits(incr_src.replace("    1\n", "    42\n"), edits) == (
        "// 注释 alpha\nfn beta() -> i64 {\n    let tag = \"alpha\"\n    42\n}\n"
    ), "rename corrupted comments or strings"
    send({"jsonrpc": "2.0", "id": 15, "method": "textDocument/rename",
          "params": {"textDocument": {"uri": incr_uri},
                     "position": {"line": 1, "character": 3}, "newName": "9bad"}})
    bad_ren = next_response(15)
    assert bad_ren.get("error", {}).get("code") == -32602, f"expected invalid rename error: {bad_ren}"
    print("ok: rename skipped strings/comments and rejected invalid identifier")

    # 1. Regression: rename must ignore triple-quoted strings, NOT skip code after
    #    multi-line `/* ... */` comments, and reject numeric literals, keywords, and
    #    cursor-inside-string/comment rename targets.
    edge_uri = "file:///tmp/grace_lsp_edges.grace"
    edge_src = (
        "fn alpha() -> i64 {\n"
        "    let s = \"\"\"\n"
        "alpha inside triple string\n"
        "\"\"\"\n"
        "    /*\n"
        "    alpha inside block comment\n"
        "    */\n"
        "    let _ = \"中文😀\"; alpha()\n"
        "    let n = 123\n"
        "    n\n"
        "}\n"
        "fn also() -> i64 { 0 }\n"
    )
    # Use spaced JSON (`compact=False`) AND `\uXXXX` escapes (`ensure_ascii=True`)!
    send({
        "jsonrpc": "2.0", "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": edge_uri, "languageId": "grace", "version": 1,
                                    "text": edge_src}},
    }, compact=False, ensure_ascii=True)
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == edge_uri:
            break
    else:
        raise RuntimeError("no diagnostics published for spaced/unicode didOpen")

    # Line 7: `    let _ = "中文😀"; alpha()`
    # UTF-16 column of `alpha`: len("    let _ = \"") (13) + 1(中) + 1(文) + 2(😀) + len("\"; ") (3) = 20.
    u16_alpha_col = 20
    send({"jsonrpc": "2.0", "id": 16, "method": "textDocument/definition",
          "params": {"textDocument": {"uri": edge_uri},
                     "position": {"line": 7, "character": u16_alpha_col + 2}}}, compact=False)
    edef = next_response(16).get("result")
    assert edef and edef["range"]["start"] == {"line": 0, "character": 3}, f"UTF-16 definition failed: {edef}"
    send({"jsonrpc": "2.0", "id": 17, "method": "textDocument/hover",
          "params": {"textDocument": {"uri": edge_uri},
                     "position": {"line": 7, "character": u16_alpha_col + 2}}}, compact=False)
    ehov = next_response(17).get("result", {})
    assert "fn alpha" in ehov.get("contents", {}).get("value", ""), f"UTF-16 hover failed: {ehov}"

    # Mid-word completion at `al|pha` (UTF-16 col 22 on line 7 -> prefix "al") must return BOTH `alpha` and `also`!
    send({"jsonrpc": "2.0", "id": 18, "method": "textDocument/completion",
          "params": {"textDocument": {"uri": edge_uri},
                     "position": {"line": 7, "character": u16_alpha_col + 2}}}, compact=False)
    mid_labels = [it["label"] for it in next_response(18).get("result", [])]
    assert "alpha" in mid_labels and "also" in mid_labels, f"mid-word UTF-16 completion failed: {mid_labels}"
    print("ok: UTF-16 definition, hover, and mid-word completion (`al|pha`) succeeded")

    # Rename from UTF-16 offset after non-ASCII + emoji: must rename BOTH line 0 AND line 7
    # (after multi-line `/* ... */`), while skipping `"""..."""` (line 2) and `/* ... */` (line 5)!
    send({"jsonrpc": "2.0", "id": 19, "method": "textDocument/rename",
          "params": {"textDocument": {"uri": edge_uri},
                     "position": {"line": 7, "character": u16_alpha_col + 1},
                     "newName": "gamma"}}, compact=False)
    eren = next_response(19).get("result", {})
    eedits = eren.get("changes", {}).get(edge_uri, [])
    assert len(eedits) == 2, f"expected 2 rename edits (decl + call after block comment), got: {eedits}"
    assert eedits[0]["range"]["start"] == {"line": 0, "character": 3}, eedits
    assert eedits[1]["range"]["start"] == {"line": 7, "character": u16_alpha_col}, eedits
    renamed_src = apply_text_edits(edge_src, eedits)
    assert "alpha inside triple string" in renamed_src, renamed_src
    assert "alpha inside block comment" in renamed_src, renamed_src
    assert 'let _ = "中文😀"; gamma()' in renamed_src, renamed_src
    print("ok: rename skipped triple-string/block-comment and renamed UTF-16 call after block comment")

    # Reject renaming numeric literal (`123`), keyword target (`fn`), keyword newName (`fn`),
    # and cursors inside triple string, block comment, regular string (`"alpha"`), and line comment (`// 注释 alpha`)!
    reject_cases = [
        (20, edge_uri, {"line": 8, "character": 13}, "num_lit", "numeric literal 123"),
        (21, edge_uri, {"line": 0, "character": 0}, "my_fn", "keyword target fn"),
        (22, edge_uri, {"line": 0, "character": 3}, "fn", "keyword newName fn"),
        (23, edge_uri, {"line": 2, "character": 2}, "gamma", "cursor inside triple string"),
        (24, edge_uri, {"line": 5, "character": 6}, "gamma", "cursor inside block comment"),
        (25, incr_uri, {"line": 2, "character": 16}, "gamma", "cursor inside regular string"),
        (26, incr_uri, {"line": 0, "character": 7}, "gamma", "cursor inside line comment"),
    ]
    for rid, target_uri, pos, new_nm, desc in reject_cases:
        send({"jsonrpc": "2.0", "id": rid, "method": "textDocument/rename",
              "params": {"textDocument": {"uri": target_uri}, "position": pos, "newName": new_nm}}, compact=False)
        r = next_response(rid)
        assert r.get("error", {}).get("code") == -32602, f"expected -32602 for {desc}, got: {r}"
    print("ok: rename rejected numeric literal, keywords, and string/comment cursor positions")

    # 2. Regression: reversed JSON key order (`contentChanges` before `textDocument`,
    #    `text` before `range`), spaced JSON + `\uXXXX` escapes, and >64 incremental edits (70 edits)!
    rev_uri = "file:///tmp/grace_lsp_rev.grace"
    rev_src = "fn init_fn() -> i64 { 0 }\n"
    send({
        "jsonrpc": "2.0", "method": "textDocument/didOpen",
        "params": {"textDocument": {"uri": rev_uri, "languageId": "grace", "version": 1,
                                    "text": rev_src}},
    }, compact=False)
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == rev_uri:
            break
    # Reversed key order: contentChanges BEFORE textDocument, text BEFORE range; 70 incremental edits!
    # Edit 0 inserts a Unicode comment `// 注释\n` encoded via `\uXXXX` (`ensure_ascii=True`).
    # Edit 1 replaces `init_fn` on line 1 with `f` (len 1), then 68 edits append `a` one char at a time -> `f` + 68*'a' (69 chars).
    changes = [
        {"text": "// 注释\n", "range": {"start": {"line": 0, "character": 0}, "end": {"line": 0, "character": 0}}},
        {"text": "f", "range": {"start": {"line": 1, "character": 3}, "end": {"line": 1, "character": 10}}},
    ]
    for k in range(68):
        col = 4 + k
        changes.append({
            "text": "a",
            "range": {"start": {"line": 1, "character": col}, "end": {"line": 1, "character": col}},
        })
    assert len(changes) == 70
    send({
        "jsonrpc": "2.0", "method": "textDocument/didChange",
        "params": {
            "contentChanges": changes,
            "textDocument": {"version": 2, "uri": rev_uri},
        },
    }, compact=False, ensure_ascii=True)
    for msg in messages:
        if msg.get("method") == "textDocument/publishDiagnostics" and msg.get("params", {}).get("uri") == rev_uri:
            assert msg["params"]["diagnostics"] == [], f"unexpected diagnostics after 70 edits: {msg}"
            break
    else:
        raise RuntimeError("no diagnostics published after reversed-key 70-edit didChange")
    send({"jsonrpc": "2.0", "id": 27, "method": "textDocument/documentSymbol",
          "params": {"textDocument": {"uri": rev_uri}}}, compact=False)
    rev_syms = next_response(27).get("result", [])
    expected_name = "f" + ("a" * 68)
    assert [s["name"] for s in rev_syms] == [expected_name], f"70 edits / reversed key order failed: {rev_syms}"
    print("ok: reversed key order, spaced JSON, \\uXXXX escapes, and 70 incremental edits preserved buffer")

    send({"jsonrpc": "2.0", "id": 2, "method": "shutdown", "params": None})
    assert next_response(2).get("result") is None, "unexpected shutdown result"
    send({"jsonrpc": "2.0", "method": "exit", "params": None})
    proc.stdin.close()
    rc = proc.wait(timeout=10)
    assert rc == 0, f"lsp exited with {rc}: {proc.stderr.read().decode(errors='replace')}"
    print("ok: shutdown and exit completed")
    print("grace lsp smoke test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
