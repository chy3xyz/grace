// tests/trap_backtrace_tests.grace — Explicit opt-in trap backtrace diagnostics.
// Default traps must remain byte-for-byte identical; GRACE_BACKTRACE=1 appends
// a bounded, validated frame-pointer return-address chain (no fabricated names).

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

fn run_src(gbin: str, dir: str, name: str, code: str, bt: str) -> RunRes with fs.Read + fs.Write {
    let path = fs.path_join(dir, name)
    let _ = fs.write_text(path, code)
    var argv = StrVec.new()
    argv.push(gbin)
    argv.push("run")
    argv.push("--checked-arith")
    argv.push(path)
    var cmd = sys.Command.from_argv(argv)
    cmd.env_clear()
    cmd.env("GRACE_NO_CACHE", "1")
    if str.len(bt) > 0 { cmd.env("GRACE_BACKTRACE", bt) }
    cmd.stdout(sys.STDIO_NULL)
    cmd.stderr(sys.STDIO_PIPE)
    var child = cmd.spawn()
    assert child.is_valid()
    var out = Bytes.new()
    while true {
        let _ = child.poll_stderr(5000)
        let chunk = child.read_stderr(4096)
        if chunk.len() == 0 { break }
        out.push_bytes(chunk)
    }
    let rc = child.wait()
    child.close_pipes()
    RunRes { exit_code: rc, stderr: out.to_str() }
}

fn frame_lines(err: str) -> i64 {
    let lines = str.split(err, "\n")
    var n: i64 = 0
    var i: i64 = 0
    while i < lines.len() {
        if str.starts_with(lines.get(i), "  #") { n += 1 }
        i += 1
    }
    n
}

fn is_hex_addr_line(line: str) -> bool {
    if !str.starts_with(line, "  #") { return false }
    let pos = str.find(line, " 0x")
    if pos < 0 { return false }
    let hex = str.slice(line, pos + 3, str.len(line))
    if str.len(hex) != 16 { return false }
    var i: i64 = 0
    while i < 16 {
        let c = str.byte_at(hex, i)
        let ok = (c >= 48 && c <= 57) || (c >= 97 && c <= 102)
        if !ok { return false }
        i += 1
    }
    true
}

fn trap_src() -> str {
    "fn inner(x: i64) -> i64 {\n" +
    "    10 / x\n" +
    "}\n" +
    "fn middle(x: i64) -> i64 {\n" +
    "    inner(x)\n" +
    "}\n" +
    "fn main() -> i64 {\n" +
    "    println(middle(0))\n" +
    "    0\n" +
    "}\n"
}

test "trap backtrace is opt-in and keeps default output unchanged" {
    let dir = fs.path_join(sys.temp_dir(), "grace_bt_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    let code = trap_src()

    let def = run_src(gbin, dir, "div.grace", code, "")
    assert def.exit_code == 101, def.stderr
    assert str.eq(def.stderr, "grace trap [div_by_zero]: division by zero (at " +
        fs.path_join(dir, "div.grace") + ":2 | 10 / x)\n"), def.stderr
    assert !str.contains(def.stderr, "grace backtrace"), def.stderr

    let off = run_src(gbin, dir, "div.grace", code, "0")
    assert off.exit_code == 101, off.stderr
    assert !str.contains(off.stderr, "grace backtrace"), off.stderr
    assert str.eq(off.stderr, def.stderr), off.stderr
}

test "GRACE_BACKTRACE=1 prints validated return-address frames" {
    let dir = fs.path_join(sys.temp_dir(), "grace_bt_on_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()

    let on = run_src(gbin, dir, "div.grace", trap_src(), "1")
    assert on.exit_code == 101, on.stderr
    assert str.contains(on.stderr, "grace trap [div_by_zero]"), on.stderr
    assert str.contains(on.stderr, "grace backtrace (GRACE_BACKTRACE=1"), on.stderr
    let lines = str.split(on.stderr, "\n")
    assert frame_lines(on.stderr) >= 3, on.stderr
    var i: i64 = 0
    while i < lines.len() {
        if str.starts_with(lines.get(i), "  #") {
            assert is_hex_addr_line(lines.get(i)), lines.get(i)
        }
        i += 1
    }
    // No fabricated Grace symbol names; only raw return addresses.
    assert !str.contains(on.stderr, "inner("), on.stderr
    assert !str.contains(on.stderr, "middle("), on.stderr
}

test "deep recursion truncates the frame chain without a secondary crash" {
    let dir = fs.path_join(sys.temp_dir(), "grace_bt_deep_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()

    let deep = "fn rec(n: i64) -> i64 {\n" +
        "    if n <= 0 { return 10 / 0 }\n" +
        "    1 + rec(n - 1)\n" +
        "}\n" +
        "fn main() -> i64 {\n" +
        "    println(rec(64))\n" +
        "    0\n" +
        "}\n"
    let on = run_src(gbin, dir, "deep.grace", deep, "1")
    assert on.exit_code == 101, on.stderr
    assert str.contains(on.stderr, "grace trap [div_by_zero]"), on.stderr
    assert str.contains(on.stderr, "truncated at 32 frames"), on.stderr
    assert frame_lines(on.stderr) == 32, on.stderr
    let lines = str.split(on.stderr, "\n")
    var i: i64 = 0
    while i < lines.len() {
        if str.starts_with(lines.get(i), "  #") {
            assert is_hex_addr_line(lines.get(i)), lines.get(i)
        }
        i += 1
    }
}

test "env.allow_keys attenuation gates GRACE_BACKTRACE" {
    let dir = fs.path_join(sys.temp_dir(), "grace_bt_cap_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()

    let code = "use std.sys\n" +
        "fn inner(x: i64) -> i64 {\n" +
        "    10 / x\n" +
        "}\n" +
        "fn main() -> i64 {\n" +
        "    with env.allow_keys([\"SAFE_ONLY\"]) {\n" +
        "        println(inner(0))\n" +
        "    }\n" +
        "    0\n" +
        "}\n"
    let blocked = run_src(gbin, dir, "cap.grace", code, "1")
    assert blocked.exit_code == 101, blocked.stderr
    assert str.contains(blocked.stderr, "grace trap [div_by_zero]"), blocked.stderr
    assert !str.contains(blocked.stderr, "grace backtrace"), blocked.stderr
}
