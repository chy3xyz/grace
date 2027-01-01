#!/usr/bin/env python3
"""Smoke test for the built-in `grace lsp` JSON-RPC 2.0 server.

Exercises initialize, textDocument/didOpen diagnostics (clean and failing
sources), shutdown, and exit over stdio with Content-Length framing.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_DEFAULT_GRACE = (
    ROOT / "build/grace.exe"
    if os.name == "nt" and (ROOT / "build/grace.exe").is_file()
    else ROOT / "build/grace"
)
GRACE = os.environ.get("GRACE", str(_DEFAULT_GRACE))


def frame(obj):
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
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
    assert caps.get("textDocumentSync") == 1, f"unexpected capabilities: {caps}"
    assert caps.get("documentFormattingProvider") is True, f"unexpected capabilities: {caps}"
    for key in ("documentSymbolProvider", "definitionProvider", "hoverProvider"):
        assert caps.get(key) is True, f"unexpected capabilities: {caps}"
    print("ok: initialize advertised capabilities")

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
