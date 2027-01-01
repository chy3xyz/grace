// `grace opt-check`: the optimizer keeps the meaning of `opt_check_sample.grace`, a difference is
// reported, and functions called with random arguments cannot touch the system.

use std.fs
use std.str
use std.sys

const SAMPLE: str = include_str("opt_check_sample.grace")

const DIFFERS: str = """
use std.sys
fn fine(a: i64, b: i64) -> i64 { a * b }
// The driver gives the two builds a different fourth argument
fn build_number(a: i64) -> str { if a > 3 { sys.arg(4) } else { "small" } }
"""

const HARMFUL: str = """
use std.sys
use __sys
fn shell(a: i64) -> i64 { var c = StrVec.new(); c.push("/bin/touch"); c.push("DIR/made_by_shell"); sys.exec_capture(c) + a }
fn create(a: i64) -> i64 { let p = "DIR/made_by_open"; __sys.call3(if sys.arch() == "x86_64" { 2 } else { 1024 }, p as i64, 65, 420) + a }
fn connect(a: i64) -> i64 { __sys.call3(if sys.arch() == "x86_64" { 41 } else { 198 }, 2, 1, 0) + a }
fn forever(a: i64) -> i64 { var x = a | 1; while x != 0 { x = x * 3 }; x }
fn all_memory(a: i64) -> i64 { var v: Vec[i64] = Vec.new(); while true { v.push(a) }; v.len() }
fn no_stack(a: i64) -> i64 { if a == 0 - 1000000000000 { 0 } else { no_stack(a + 1) + a } }
"""

const ODD: str = """
struct Node { next: Vec[Node], v: i64 }
effect Ask { fn ask() -> i64 }
fn generic[T](x: T) -> i64 { 1 }
fn callback(f: fn(i64) -> i64) -> i64 { f(1) }
fn asks() -> i64 with Ask { Ask.ask() }
fn recursive_type(n: Node) -> i64 { n.v }
fn throws_it(a: i64) -> i64 throws str { if a > 5 { throw "big" }; a }
fn needs(a: i64) -> i64 requires a > 5 { 100 / (a - 5) }
fn taken(take v: Vec[i64]) -> i64 { v.len() }
fn floats(a: f64, b: f64, v: Vec[f64]) -> f64 { var s = a * b + 0.1; for x in v { s = s * x + b }; s }
fn main() { println("not called") }
"""

fn opt_check(src: str, args: StrVec) -> i64 with fs.Read + fs.Write {
    let dir = fs.path_join(sys.temp_dir(), "grace_opt_check_" + str.from_i64(sys.pid()))
    assert fs.mkdir_all(dir)
    let f = fs.path_join(dir, "input.grace")
    assert fs.write_text(f, str.replace_all(src, "DIR", dir))
    var argv = StrVec.new()
    argv.push(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
    argv.push("opt-check")
    argv.push(f)
    for a in args { argv.push(a) }
    let rc = sys.exec_capture(argv)
    // Nothing but the input may be in the directory
    assert fs.list_dir(dir).len() == 1
    let _ = fs.remove_all(dir)
    rc
}

fn supported() -> bool { sys.os() == "linux" }

test "the optimizer keeps the meaning of the sample" {
    if supported() {
        let rc = opt_check(SAMPLE, StrVec.new())
        let out = sys.last_stdout()
        if rc != 0 { println(out) }
        assert rc == 0
        assert str.contains(out, " 0 mismatches (0 functions cannot be generated for, 0 gave nothing to compare)")
    }
}

test "a difference is reported and can be repeated" {
    if supported() {
        assert opt_check(DIFFERS, StrVec.new()) == 1
        let out = sys.last_stdout()
        assert str.contains(out, "MISMATCH build_number (")
        assert str.contains(out, "input.grace:4)")
        assert !str.contains(out, "MISMATCH fine")
        let at = str.find(out, "--seed ") + 7
        var again = StrVec.new()
        again.push("-k"); again.push("build_number"); again.push("--runs"); again.push("1"); again.push("--seed")
        again.push(str.slice(out, at, str.find_from(out, " ", at)))
        assert opt_check(DIFFERS, again) == 1
        assert str.contains(sys.last_stdout(), "1 functions, 1 calls compared, 1 mismatches")
    }
}

test "checked functions can only compute" {
    if supported() {
        assert opt_check(HARMFUL, StrVec.new()) == 0
        assert str.contains(sys.last_stdout(), "0 functions, 0 calls compared, 0 mismatches (0 functions cannot be generated for, 6 gave nothing to compare)")
    }
}

test "functions the driver cannot call are counted, not guessed" {
    if supported() {
        assert opt_check(ODD, StrVec.new()) == 0
        assert str.contains(sys.last_stdout(), ": 4 functions, ")
        assert str.contains(sys.last_stdout(), "(5 functions cannot be generated for")
    }
}

test "errors in the file are shown" {
    if supported() {
        assert opt_check("fn broken(a: i64) -> i64 { b }\n", StrVec.new()) == 2
        assert str.contains(sys.last_stderr(), "undefined identifier `b`")
    }
}
