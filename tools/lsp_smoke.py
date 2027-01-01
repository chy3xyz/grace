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
        [GRACE, "lsp"],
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
        def offset(pos):
            ln, ch = pos["line"], pos["character"]
            return sum(len(lines[i]) for i in range(min(ln, len(lines)))) + ch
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
