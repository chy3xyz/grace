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
