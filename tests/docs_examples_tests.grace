// tests/docs_examples_tests.grace — documentation regression gate for the
// AI-facing guides (docs/guide-ai.md, docs/from-rust-zig.md):
//   - every ```grace code fence is a complete program that passes `grace check`
//   - every `grace <command>` mentioned in those guides is listed by `grace --help`
//     (the runtime `grace trap [...]` prefix is not a command)
//
// When adding a guide to gate_docs(), make sure all of its ```grace blocks are
// self-contained programs; keep fences standalone so this gate can check them.

use std.fs
use std.str
use std.sys

fn grace_bin() -> str with fs.Read {
    fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
}

fn gate_docs() -> StrVec {
    var docs = StrVec.new()
    docs.push("docs/guide-ai.md")
    docs.push("docs/from-rust-zig.md")
    docs
}

fn extract_grace_blocks(src: str, mut out: StrVec) {
    let lines = str.lines(src)
    var in_block = false
    var buf = ""
    for line in lines {
        let t = str.trim(line)
        if !in_block {
            if t == "```grace" {
                in_block = true
                buf = ""
            }
        } else if t == "```" {
            out.push(buf)
            in_block = false
        } else {
            buf = buf + line + "\n"
        }
    }
}

fn referenced_commands(src: str, mut out: StrVec) {
    let marker = "`grace "
    let n = str.len(src)
    var at = 0
    while true {
        let i = str.find_from(src, marker, at)
        if i < 0 { break }
        let start = i + str.len(marker)
        let rest = str.slice(src, start, n)
        var en = 0
        while en < str.len(rest) {
            let c = str.byte_at(rest, en)
            let is_word = (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 45
            if !is_word { break }
            en = en + 1
        }
        if en > 0 {
            let word = str.slice(rest, 0, en)
            if word != "trap" && !str.starts_with(word, "-") {
                out.push(word)
            }
        }
        at = start
    }
}

fn help_commands(gbin: str, mut out: StrVec) with fs.Read {
    var argv = StrVec.new()
    argv.push(gbin)
    argv.push("--help")
    let rc = sys.exec_capture(argv)
    assert rc == 0, sys.last_stderr()
    let lines = str.lines(sys.last_stdout())
    for line in lines {
        // Command entries are indented with exactly two spaces; deeper
        // indentation holds option descriptions.
        if str.starts_with(line, "  ") && !str.starts_with(line, "   ") {
            let t = str.trim(line)
            let sp = str.find(t, " ")
            let word = if sp < 0 { t } else { str.slice(t, 0, sp) }
            if !str.starts_with(word, "-") {
                out.push(word)
            }
        }
    }
}

test "grace code fences in the AI guides pass grace check" {
    let gbin = grace_bin()
    let dir = fs.path_join(sys.temp_dir(), "grace_docs_gate_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    var total = 0
    for doc in gate_docs() {
        let src = fs.read_text(doc)
        var blocks = StrVec.new()
        extract_grace_blocks(src, mut blocks)
        assert blocks.len() > 0, "no ```grace blocks found in " + doc
        var idx = 0
        while idx < blocks.len() {
            let f = fs.path_join(dir, "block_" + str.from_i64(total) + ".grace")
            let _ = fs.write_text(f, blocks.get(idx))
            var argv = StrVec.new()
            argv.push(gbin)
            argv.push("check")
            argv.push(f)
            let rc = sys.exec_capture(argv)
            assert rc == 0, doc + ": grace block #" + str.from_i64(idx + 1) + " fails grace check:\n" + sys.last_stderr()
            total = total + 1
            idx = idx + 1
        }
    }
    assert total >= 9, "expected the AI guides to contain grace examples"
}

test "every grace command mentioned in the AI guides exists in grace --help" {
    let gbin = grace_bin()
    var help = StrVec.new()
    help_commands(gbin, mut help)
    var checked = 0
    for doc in gate_docs() {
        let src = fs.read_text(doc)
        var cmds = StrVec.new()
        referenced_commands(src, mut cmds)
        var i = 0
        while i < cmds.len() {
            let cmd = cmds.get(i)
            var found = false
            var j = 0
            while j < help.len() {
                if help.get(j) == cmd { found = true }
                j = j + 1
            }
            assert found, doc + " mentions `grace " + cmd + "` but `grace --help` has no such command"
            checked = checked + 1
            i = i + 1
        }
    }
    assert checked > 0, "expected the AI guides to mention grace commands"
}
