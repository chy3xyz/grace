// tests/trap_location_tests.grace — Runtime traps carry source `file:line`.

use std.fs
use std.str
use std.sys

fn grace_bin() -> str with fs.Read {
    fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
}

struct RunRes {
    exit_code: i64,
    stderr: str,
}

fn run_src(gbin: str, dir: str, name: str, code: str) -> RunRes with fs.Read + fs.Write {
    let path = fs.path_join(dir, name)
    let _ = fs.write_text(path, code)
    var argv = StrVec.new()
    argv.push(gbin)
    argv.push("run")
    argv.push(path)
    let rc = sys.exec_capture(argv)
    RunRes { exit_code: rc, stderr: sys.last_stderr() }
}

test "runtime traps report source file and line" {
    let dir = fs.path_join(sys.temp_dir(), "grace_trap_loc_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()

    let oob = run_src(gbin, dir, "oob.grace",
        "fn main() -> i64 {\n" +
        "    var v = Vec.new()\n" +
        "    v.push(1)\n" +
        "    println(v[5])\n" +
        "    0\n" +
        "}\n")
    assert oob.exit_code == 101, oob.stderr
    assert str.contains(oob.stderr, "grace trap [index_oob]"), oob.stderr
    assert str.contains(oob.stderr, "oob.grace:4"), oob.stderr
    assert str.contains(oob.stderr, "(at "), oob.stderr
    assert str.contains(oob.stderr, "println(v[5])"), oob.stderr

    let asp = run_src(gbin, dir, "assert.grace",
        "fn main() -> i64 {\n" +
        "    assert 1 == 2\n" +
        "    0\n" +
        "}\n")
    assert asp.exit_code == 101, asp.stderr
    assert str.contains(asp.stderr, "grace trap [assertion_failed]"), asp.stderr
    assert str.contains(asp.stderr, "assert.grace:2"), asp.stderr

    let div0 = run_src(gbin, dir, "div0.grace",
        "fn divide(a: i64, b: i64) -> i64 {\n" +
        "    a / b\n" +
        "}\n" +
        "fn main() -> i64 {\n" +
        "    println(divide(10, 0))\n" +
        "    0\n" +
        "}\n")
    assert div0.exit_code == 101, div0.stderr
    assert str.contains(div0.stderr, "grace trap [div_by_zero]"), div0.stderr
    assert str.contains(div0.stderr, "div0.grace:2"), div0.stderr

    // Checked-arithmetic overflow trap also reports exact file:line
    let ovf_path = fs.path_join(dir, "ovf.grace")
    let _ = fs.write_text(ovf_path,
        "fn add1(x: i64) -> i64 {\n" +
        "    x + 1\n" +
        "}\n" +
        "fn main() -> i64 {\n" +
        "    println(add1(9223372036854775807))\n" +
        "    0\n" +
        "}\n")
    var ovf_argv = StrVec.new()
    ovf_argv.push(gbin)
    ovf_argv.push("run")
    ovf_argv.push("--checked-arith")
    ovf_argv.push(ovf_path)
    let ovf_rc = sys.exec_capture(ovf_argv)
    let ovf_err = sys.last_stderr()
    assert ovf_rc == 101, ovf_err
    assert str.contains(ovf_err, "grace trap [overflow]"), ovf_err
    assert str.contains(ovf_err, "ovf.grace:2"), ovf_err
}

fn is_valid_utf8(s: str) -> bool {
    let n = str.len(s)
    var i: i64 = 0
    while i < n {
        let b0 = str.byte_at(s, i)
        if b0 < 0x80 {
            i += 1
        } else if (b0 & 0xE0) == 0xC0 {
            if i + 1 >= n { return false }
            let b1 = str.byte_at(s, i + 1)
            if (b1 & 0xC0) != 0x80 { return false }
            if b0 < 0xC2 { return false }
            i += 2
        } else if (b0 & 0xF0) == 0xE0 {
            if i + 2 >= n { return false }
            let b1 = str.byte_at(s, i + 1)
            let b2 = str.byte_at(s, i + 2)
            if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 { return false }
            i += 3
        } else if (b0 & 0xF8) == 0xF0 {
            if i + 3 >= n { return false }
            let b1 = str.byte_at(s, i + 1)
            let b2 = str.byte_at(s, i + 2)
            let b3 = str.byte_at(s, i + 3)
            if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80 { return false }
            i += 4
        } else {
            return false
        }
    }
    true
}

test "trap snippets handle no trailing newline, deep indentation, and multi-byte UTF-8 truncation" {
    let dir = fs.path_join(sys.temp_dir(), "grace_trap_edge_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()

    // 1. Single-line file WITHOUT trailing newline: exact snippet, zero stray bytes / no OOB
    let single_line = "fn main() -> i64 { assert 1 == 2; 0 }"
    let r_nonl = run_src(gbin, dir, "nonl.grace", single_line)
    assert r_nonl.exit_code == 101, r_nonl.stderr
    assert str.contains(r_nonl.stderr, "nonl.grace:1 | fn main() -> i64 { assert 1 == 2; 0 })"), r_nonl.stderr

    // 2. Deeply indented line (>120 leading spaces) still produces the offending snippet
    var indent = StringBuilder.with_capacity(180)
    indent.push_str("fn main() -> i64 {\n")
    var sp: i64 = 0
    while sp < 140 { indent.push_byte(32); sp += 1 }
    indent.push_str("assert 3 == 4\n    0\n}\n")
    let r_ind = run_src(gbin, dir, "indented.grace", indent.finish())
    assert r_ind.exit_code == 101, r_ind.stderr
    assert str.contains(r_ind.stderr, "indented.grace:2 | assert 3 == 4)"), r_ind.stderr

    // 3. >100-byte line containing multi-byte UTF-8 chars truncates cleanly on a UTF-8 boundary
    let utf8_src = "fn main() -> i64 {\n" +
        "    assert 1 == 2, \"€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€€\"\n" +
        "    0\n" +
        "}\n"
    let r_utf8 = run_src(gbin, dir, "utf8.grace", utf8_src)
    assert r_utf8.exit_code == 101, r_utf8.stderr
    assert str.contains(r_utf8.stderr, "utf8.grace:2 | assert 1 == 2, "), r_utf8.stderr
    assert is_valid_utf8(r_utf8.stderr), "trap diagnostic stderr contained invalid UTF-8 bytes"
}
