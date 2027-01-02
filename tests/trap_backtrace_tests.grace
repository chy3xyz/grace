// tests/trap_backtrace_tests.grace — Compile-time opt-in trap backtrace diagnostics.
// `backtrace: .None` (default) links zero backtrace code/strings, so even
// GRACE_BACKTRACE=1 cannot emit frames. `backtrace: .OnTrap` links the bounded
// frame-pointer chain, activated at runtime by GRACE_BACKTRACE=1 (gated by
// env.allow_keys / grace_cap_env_check).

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

fn run_src_mode(
    gbin: str, dir: str, name: str, code: str, bt: str, manifest: str, release: bool
) -> RunRes with fs.Read + fs.Write {
    let path = fs.path_join(dir, name)
    let _ = fs.write_text(path, code)
    if str.len(manifest) > 0 {
        let _ = fs.write_text(fs.path_join(dir, "package.grace"), manifest)
    }
    let bin = fs.path_join(dir, if release { "prog_rel" } else { "prog_dev" })
    let _ = fs.remove(bin)
    let _ = fs.remove(bin + ".exe")
    let cache_dir = fs.path_join(dir, "cache")
    let _ = fs.mkdir_all(cache_dir)

    var argv = StrVec.new()
    argv.push(gbin)
    argv.push("build")
    if release { argv.push("--release") }
    argv.push("--checked-arith")
    argv.push(path)
    argv.push("-o")
    argv.push(bin)
    // Build with inherited OS environment (preserving TEMP/LOCALAPPDATA/USERPROFILE
    // on Windows so grace never falls back to C:\WINDOWS\grace-cache) plus an explicit
    // writable cache directory, and only clear the environment when running the binary.
    var bcmd = sys.Command.from_argv(argv)
    bcmd.env("GRACE_NO_CACHE", "1")
    bcmd.env("GRACE_CACHE_DIR", cache_dir)
    bcmd.stdout(sys.STDIO_NULL)
    bcmd.stderr(sys.STDIO_PIPE)
    var bchild = bcmd.spawn()
    assert bchild.is_valid()
    var bout = Bytes.new()
    while true {
        let _ = bchild.poll_stderr(5000)
        let chunk = bchild.read_stderr(4096)
        if chunk.len() == 0 { break }
        bout.push_bytes(chunk)
    }
    let brc = bchild.wait()
    bchild.close_pipes()
    if brc != 0 { return RunRes { exit_code: brc, stderr: bout.to_str() } }

    let run_bin = if fs.is_file(bin + ".exe") { bin + ".exe" } else { bin }
    var rargv = StrVec.new()
    rargv.push(run_bin)
    var rcmd = sys.Command.from_argv(rargv)
    rcmd.env_clear()
    if str.len(bt) > 0 { rcmd.env("GRACE_BACKTRACE", bt) }
    rcmd.stdout(sys.STDIO_NULL)
    rcmd.stderr(sys.STDIO_PIPE)
    var rchild = rcmd.spawn()
    assert rchild.is_valid()
    var rout = Bytes.new()
    while true {
        let _ = rchild.poll_stderr(5000)
        let chunk = rchild.read_stderr(4096)
        if chunk.len() == 0 { break }
        rout.push_bytes(chunk)
    }
    let rrc = rchild.wait()
    rchild.close_pipes()
    RunRes { exit_code: rrc, stderr: rout.to_str() }
}

fn run_src(gbin: str, dir: str, name: str, code: str, bt: str, manifest: str) -> RunRes with fs.Read + fs.Write {
    run_src_mode(gbin, dir, name, code, bt, manifest, false)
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

fn is_hex_prefix(line: str) -> bool {
    if !str.starts_with(line, "  #") { return false }
    let pos = str.find(line, " 0x")
    if pos < 0 { return false }
    let hex = str.slice(line, pos + 3, str.len(line))
    if str.len(hex) < 16 { return false }
    var i: i64 = 0
    while i < 16 {
        let c = str.byte_at(hex, i)
        let ok = (c >= 48 && c <= 57) || (c >= 97 && c <= 102)
        if !ok { return false }
        i += 1
    }
    true
}

fn is_hex_addr_line(line: str) -> bool {
    if !is_hex_prefix(line) { return false }
    let pos = str.find(line, " 0x")
    str.len(line) == pos + 3 + 16
}

fn is_symbolized_line(line: str) -> bool {
    if !is_hex_prefix(line) { return false }
    if !str.contains(line, " (+0x") || !str.ends_with(line, ")") { return false }
    let pos = str.find(line, " 0x")
    let after = str.slice(line, pos + 20, str.len(line))
    let sp = str.find(after, " (+0x")
    if sp <= 0 { return false }
    let name = str.slice(after, 0, sp)
    if !str.contains(name, ".") || str.contains(name, " ") { return false }
    let delta = str.slice(after, sp + 5, str.len(after) - 1)
    str.len(delta) >= 1
}

fn supports_symbol_bt() -> bool {
    let os = sys.os()
    let arch = sys.arch()
    str.eq(os, "macos") || str.eq(os, "ios") ||
        (str.eq(os, "linux") && str.eq(arch, "x86_64"))
}

fn binary_has_symtab(dir: str) -> bool with fs.Read {
    let bin = fs.path_join(dir, if fs.is_file(fs.path_join(dir, "prog_dev.exe")) {
        "prog_dev.exe"
    } else { "prog_dev" })
    let data = fs.read_bytes(bin)
    let magic = 0x3154424543415247 // "GRACEBT1" little-endian
    var off = data.find_byte(71, 0)
    while off >= 0 && off + 40 <= data.len() {
        if data.read_u64_le(off) == magic {
            // The bare magic also appears as an immediate in `rt_bt_symtab`
            // code on every target. Require the structural invariants of a real
            // 48-byte header so targets without symbolized backtraces (e.g. PE)
            // are not misreported as carrying a symbol table.
            let count = data.read_u64_le(off + 16) & 0xFFFFFFFF
            let esz = data.read_u64_le(off + 20) & 0xFFFFFFFF
            let eoff = data.read_u64_le(off + 24)
            let soff = data.read_u64_le(off + 32)
            if count >= 1 && count <= 100000 && esz == 16 && eoff == 48 &&
               soff >= 48 + count * 16 && soff <= 268435456 {
                return true
            }
        }
        off = data.find_byte(71, off + 1)
    }
    false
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

fn fresh_dir(tag: str) -> str with fs.Write {
    let dir = fs.path_join(sys.temp_dir(), "grace_bt_" + tag + "_" + str.from_i64(sys.pid()))
    let _ = fs.mkdir_all(dir)
    dir
}

test "default manifest links no backtrace support even with GRACE_BACKTRACE=1" {
    let dir = fresh_dir("default")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let code = trap_src()
    let default_manifest = "Package {\n    name: \"bt_default\"\n    backtrace: .None\n}\n"

    let def = run_src(gbin, dir, "div.grace", code, "", default_manifest)
    assert def.exit_code == 101, def.stderr
    assert str.eq(def.stderr, "grace trap [div_by_zero]: division by zero (at " +
        fs.path_join(dir, "div.grace") + ":2 | 10 / x)\n"), def.stderr
    assert !str.contains(def.stderr, "grace backtrace"), def.stderr
    // Zero Silent Cost: no symbol table, anchor, or backtrace strings in `.None`.
    assert !binary_has_symtab(dir), "default build linked a symbol table"

    let on_env = run_src(gbin, dir, "div.grace", code, "1", default_manifest)
    assert on_env.exit_code == 101, on_env.stderr
    assert str.eq(on_env.stderr, def.stderr), on_env.stderr

    // An absent `backtrace` field defaults to `.None`.
    let _ = fs.remove(fs.path_join(dir, "package.grace"))
    let absent = run_src(gbin, dir, "div.grace", code, "1", "")
    assert absent.exit_code == 101, absent.stderr
    assert str.eq(absent.stderr, def.stderr), absent.stderr
}

test "backtrace: .OnTrap with GRACE_BACKTRACE=1 prints validated symbolized frames" {
    let dir = fresh_dir("on")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let manifest = "Package {\n    name: \"bt_on\"\n    backtrace: .OnTrap\n}\n"

    // .OnTrap alone is not enough: runtime activation still requires GRACE_BACKTRACE=1.
    let off = run_src(gbin, dir, "div.grace", trap_src(), "", manifest)
    assert off.exit_code == 101, off.stderr
    assert !str.contains(off.stderr, "grace backtrace"), off.stderr
    let off0 = run_src(gbin, dir, "div.grace", trap_src(), "0", manifest)
    assert off0.exit_code == 101, off0.stderr
    assert str.eq(off0.stderr, off.stderr), off0.stderr
    // Exact "1" only: prefixes like "10" or "1foo" must fail closed.
    let off10 = run_src(gbin, dir, "div.grace", trap_src(), "10", manifest)
    assert off10.exit_code == 101, off10.stderr
    assert str.eq(off10.stderr, off.stderr), off10.stderr
    let off1foo = run_src(gbin, dir, "div.grace", trap_src(), "1foo", manifest)
    assert off1foo.exit_code == 101, off1foo.stderr
    assert str.eq(off1foo.stderr, off.stderr), off1foo.stderr

    let on = run_src(gbin, dir, "div.grace", trap_src(), "1", manifest)
    assert on.exit_code == 101, on.stderr
    assert str.contains(on.stderr, "grace trap [div_by_zero]"), on.stderr
    assert str.contains(on.stderr, "grace backtrace (GRACE_BACKTRACE=1"), on.stderr
    let lines = str.split(on.stderr, "\n")
    assert frame_lines(on.stderr) >= 3, on.stderr
    var sym_frames: i64 = 0
    var i: i64 = 0
    while i < lines.len() {
        if str.starts_with(lines.get(i), "  #") {
            assert is_hex_addr_line(lines.get(i)) || is_symbolized_line(lines.get(i)), lines.get(i)
            if is_symbolized_line(lines.get(i)) { sym_frames += 1 }
        }
        i += 1
    }
    if supports_symbol_bt() {
        assert binary_has_symtab(dir), "expected compact symbol table in .OnTrap image"
        assert str.contains(on.stderr, "symbolized)"), on.stderr
        assert sym_frames >= 3, on.stderr
        assert str.contains(on.stderr, "main.inner (+0x"), on.stderr
        assert str.contains(on.stderr, "main.middle (+0x"), on.stderr
        assert str.contains(on.stderr, "main.main (+0x"), on.stderr
        assert str.contains(on.stderr, "std.rt_alloc.grace_trap_bt_at (+0x"), on.stderr
    } else {
        assert !binary_has_symtab(dir), "unexpected symbol table on this target"
        assert str.contains(on.stderr, "unsymbolized return addresses"), on.stderr
        assert sym_frames == 0, on.stderr
    }
}

test "deep recursion truncates the frame chain without a secondary crash" {
    let dir = fresh_dir("deep")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let manifest = "Package {\n    name: \"bt_deep\"\n    backtrace: .OnTrap\n}\n"

    let deep = "fn rec(n: i64) -> i64 {\n" +
        "    if n <= 0 { return 10 / 0 }\n" +
        "    1 + rec(n - 1)\n" +
        "}\n" +
        "fn main() -> i64 {\n" +
        "    println(rec(64))\n" +
        "    0\n" +
        "}\n"
    let on = run_src(gbin, dir, "deep.grace", deep, "1", manifest)
    assert on.exit_code == 101, on.stderr
    assert str.contains(on.stderr, "grace trap [div_by_zero]"), on.stderr
    assert str.contains(on.stderr, "truncated at 32 frames"), on.stderr
    assert frame_lines(on.stderr) == 32, on.stderr
    let lines = str.split(on.stderr, "\n")
    var rec_frames: i64 = 0
    var i: i64 = 0
    while i < lines.len() {
        if str.starts_with(lines.get(i), "  #") {
            assert is_hex_addr_line(lines.get(i)) || is_symbolized_line(lines.get(i)), lines.get(i)
            if str.contains(lines.get(i), "main.rec (+0x") { rec_frames += 1 }
        }
        i += 1
    }
    if supports_symbol_bt() { assert rec_frames >= 10, on.stderr }
}

test "env.allow_keys attenuation gates GRACE_BACKTRACE" {
    let dir = fresh_dir("cap")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let manifest = "Package {\n    name: \"bt_cap\"\n    backtrace: .OnTrap\n}\n"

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
    let blocked = run_src(gbin, dir, "cap.grace", code, "1", manifest)
    assert blocked.exit_code == 101, blocked.stderr
    assert str.contains(blocked.stderr, "grace trap [div_by_zero]"), blocked.stderr
    assert !str.contains(blocked.stderr, "grace backtrace"), blocked.stderr
}

test "invalid backtrace manifest policy fails closed" {
    let dir = fresh_dir("invalid")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let manifest = "Package {\n    name: \"bt_bad\"\n    backtrace: .Always\n}\n"
    let bad = run_src(gbin, dir, "div.grace", trap_src(), "1", manifest)
    assert bad.exit_code != 101, bad.stderr
    assert str.contains(bad.stderr, "manifest_parse"), bad.stderr
}

test "release 6-arg GPR-pressure caller with backtrace: .OnTrap never SIGSEGVs" {
    let dir = fresh_dir("gpr6")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let manifest = "Package {\n    name: \"bt_gpr6\"\n    backtrace: .OnTrap\n}\n"

    // 6 live integer values across a call under --release would allocate RBP as
    // a 6th callee-saved GPR unless frame pointers are preserved for .OnTrap.
    let code = "use __cpu\n" +
        "fn sink(x: i64) -> i64 {\n" +
        "    if x == 0 { return 10 / x }\n" +
        "    x + 1\n" +
        "}\n" +
        "fn six_live(a: i64, b: i64, c: i64, d: i64, e: i64, f: i64) -> i64 {\n" +
        "    let r = sink(a - a)\n" +
        "    a + b + c + d + e + f + r\n" +
        "}\n" +
        "fn main() -> i64 {\n" +
        "    let sp = __cpu.stack_ptr()\n" +
        "    let bad_fp = sp + 16384\n" +
        "    println(six_live(bad_fp, bad_fp + 8, bad_fp + 16, bad_fp + 24, bad_fp + 32, bad_fp + 40))\n" +
        "    0\n" +
        "}\n"
    let res = run_src_mode(gbin, dir, "gpr6.grace", code, "1", manifest, true)
    assert res.exit_code == 101, res.stderr
    assert str.contains(res.stderr, "grace trap [div_by_zero]"), res.stderr
    assert str.contains(res.stderr, "grace backtrace (GRACE_BACKTRACE=1"), res.stderr
    assert frame_lines(res.stderr) >= 2, res.stderr
}

test "return addresses outside the image stay plain hex with no fabricated names" {
    let dir = fresh_dir("unmatched")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let manifest = "Package {\n    name: \"bt_unmatched\"\n    backtrace: .OnTrap\n}\n"
    let code = "use __mem\n" +
        "extern \"C\" {\n" +
        "    fn qsort(base: i64, nmemb: i64, size: i64, cmp: extern \"C\" fn(i64, i64) -> i64)\n" +
        "}\n" +
        "extern \"C\" fn bad_cmp(a: i64, b: i64) -> i64 {\n" +
        "    10 / 0\n" +
        "}\n" +
        "fn main() -> i64 {\n" +
        "    let arr = __mem.stack_alloc(16)\n" +
        "    qsort(arr, 2, 8, bad_cmp)\n" +
        "    0\n" +
        "}\n"
    let res = run_src(gbin, dir, "qsort.grace", code, "1", manifest)
    assert res.exit_code == 101, res.stderr
    assert str.contains(res.stderr, "grace trap [div_by_zero]"), res.stderr
    let lines = str.split(res.stderr, "\n")
    var hex_frames: i64 = 0
    var sym_frames: i64 = 0
    var i: i64 = 0
    while i < lines.len() {
        if str.starts_with(lines.get(i), "  #") {
            assert is_hex_addr_line(lines.get(i)) || is_symbolized_line(lines.get(i)), lines.get(i)
            if is_hex_addr_line(lines.get(i)) { hex_frames += 1 }
            if is_symbolized_line(lines.get(i)) { sym_frames += 1 }
        }
        i += 1
    }
    if supports_symbol_bt() {
        assert str.contains(res.stderr, "main.bad_cmp (+0x"), res.stderr
        assert sym_frames >= 2, res.stderr
        // The return address inside libSystem's qsort is not in our symbol table.
        assert hex_frames >= 1, res.stderr
    }
}

test "trap inside 64 KiB fiber stack unwinds safely without faulting" {
    let dir = fresh_dir("fiber")
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let manifest = "Package {\n    name: \"bt_fiber\"\n    backtrace: .OnTrap\n}\n"

    let code = "use std.task\n" +
        "fn boom(x: i64) -> i64 {\n" +
        "    10 / x\n" +
        "}\n" +
        "fn main() -> i64 {\n" +
        "    let v = with task.deterministic(1) {\n" +
        "        task.scope[i64](|mut s| {\n" +
        "            let t = s.spawn[i64](move || boom(0))\n" +
        "            t.join()\n" +
        "        })\n" +
        "    }\n" +
        "    println(v)\n" +
        "    0\n" +
        "}\n"
    let res = run_src_mode(gbin, dir, "fiber.grace", code, "1", manifest, true)
    assert res.exit_code == 101, res.stderr
    assert str.contains(res.stderr, "grace trap [div_by_zero]"), res.stderr
    assert str.contains(res.stderr, "grace backtrace (GRACE_BACKTRACE=1"), res.stderr
    assert frame_lines(res.stderr) >= 2, res.stderr
}
