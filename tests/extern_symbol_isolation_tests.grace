// Compile-time metadata for `extern "C"` declarations must be isolated per
// declaring module and disjoint from Grace functions of the same raw name,
// while still emitting the raw C link symbol in MOP_CALL_EXT and diagnostics.

use std.fs
use std.str
use std.sys
use std.wasm_sandbox.{WasmSandbox}

struct P { a: i64, b: i64 }

static mut g_drops: i64 = 0

struct Guard { id: i64 }

impl Guard {
    fn __drop(mut self) {
        g_drops += 1
    }
}

// Same raw names as POSIX/Darwin libc `read`, `write`, `close` (declared in
// `std/rt_darwin_fs.grace`), but Grace functions with different arities,
// return kinds (`str`, `f64`), and RAII `__drop` struct returns.
@noinline fn read(p: P) -> str { "read:" + str.from_i64(p.a + p.b) }
@noinline fn write(x: f64) -> f64 { x * 2.0 + 0.5 }
@noinline fn close(x: i64) -> Guard { Guard { id: x } }

fn grace_bin() -> str with fs.Read {
    let fallback = if str.eq(sys.os(), "windows") { "./build/grace.exe" } else { "./build/grace" }
    fs.abs_path(sys.env("GRACE_TEST_BIN") ?? fallback)
}

fn exe_path(dir: str, stem: str) -> str {
    let name = if str.eq(sys.os(), "windows") { stem + ".exe" } else { stem }
    fs.path_join(dir, name)
}

fn run_grace_build(src: str, extra: StrVec, out: str) -> i64 with fs.Read {
    var argv = StrVec.new()
    argv.push(grace_bin())
    argv.push("build")
    argv.push(src)
    for a in extra { argv.push(a) }
    argv.push("-o")
    argv.push(out)
    sys.exec_capture(argv)
}

test "Grace functions with C symbol names keep return kind, f64 ABI, and RAII drop" {
    let s = read(P { a: 20, b: 22 })
    assert s == "read:42" && s.len() == 7

    let w = write(3.5)
    assert w + 1.0 == 8.5

    g_drops = 0
    {
        let g = close(99)
        assert g.id == 99
    }
    assert g_drops == 1
}

test "stdlib extern C read/write/close still link to libc and keep their arity" {
    let base = fs.path_join(sys.temp_dir(), "grace_extern_iso_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)
    let path = fs.path_join(base, "payload.txt")
    assert fs.write_text(path, "extern C read/write")
    assert fs.read_text(path) == "extern C read/write"
}

test "Grace read/write/close collide cleanly with another module's extern C decls on every OS" {
    let base = fs.path_join(sys.temp_dir(), "grace_extern_iso_posix_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)

    assert fs.write_text(fs.path_join(base, "c_posix.grace"),
        "extern \"C\" {\n" +
        "    pub fn read(fd: i64, buf: i64, len: i64) -> i64\n" +
        "    pub fn write(fd: i64, buf: i64, len: i64) -> i64\n" +
        "    pub fn close(fd: i32) -> i32\n" +
        "}\n")
    let main_src = fs.path_join(base, "main.grace")
    assert fs.write_text(main_src,
        "use std.str\n" +
        "use c_posix\n" +
        "struct P { a: i64, b: i64 }\n" +
        "static mut g_drops: i64 = 0\n" +
        "struct Guard { id: i64 }\n" +
        "impl Guard { fn __drop(mut self) { g_drops += 1 } }\n" +
        "@noinline fn read(p: P) -> str { \"read:\" + str.from_i64(p.a + p.b) }\n" +
        "@noinline fn write(x: f64) -> f64 { x * 2.0 + 0.5 }\n" +
        "@noinline fn close(x: i64) -> Guard { Guard { id: x } }\n" +
        "fn main() {\n" +
        "    let s = read(P { a: 20, b: 22 })\n" +
        "    assert s == \"read:42\" && s.len() == 7\n" +
        "    let w = write(3.5)\n" +
        "    assert w + 1.0 == 8.5\n" +
        "    {\n" +
        "        let g = close(17)\n" +
        "        assert g.id == 17\n" +
        "    }\n" +
        "    assert g_drops == 1\n" +
        "}\n")

    let bin = exe_path(base, "posix_iso")
    assert run_grace_build(main_src, StrVec.new(), bin) == 0
    var rargv = StrVec.new()
    rargv.push(bin)
    assert sys.exec_capture(rargv) == 0
}

test "qualified and aliased extern C strtod returns f64 with and without colliding Grace fn" {
    let base = fs.path_join(sys.temp_dir(), "grace_extern_iso_strtod_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)

    assert fs.write_text(fs.path_join(base, "c_math.grace"),
        "extern \"C\" {\n" +
        "    pub fn strtod(s: str, endp: i64) -> f64\n" +
        "}\n")

    // Case 1: qualified call without any Grace collision.
    let q_src = fs.path_join(base, "main_q.grace")
    assert fs.write_text(q_src,
        "use c_math\n" +
        "fn main() {\n" +
        "    let v = c_math.strtod(\"3.25\", 0)\n" +
        "    assert v + 0.75 == 4.0\n" +
        "}\n")
    let q_bin = exe_path(base, "strtod_q")
    assert run_grace_build(q_src, StrVec.new(), q_bin) == 0
    var qargv = StrVec.new()
    qargv.push(q_bin)
    assert sys.exec_capture(qargv) == 0

    // Case 2: colliding Grace `fn strtod(x: i64) -> str`, qualified `c_math.strtod`,
    // and aliased `use c_math.{strtod as my_strtod}` in the same program.
    let c_src = fs.path_join(base, "main_col.grace")
    assert fs.write_text(c_src,
        "use std.str\n" +
        "use c_math\n" +
        "use c_math.{strtod as my_strtod}\n" +
        "@noinline fn strtod(x: i64) -> str { \"grace:\" + str.from_i64(x) }\n" +
        "fn main() {\n" +
        "    let s = strtod(7)\n" +
        "    assert s == \"grace:7\" && s.len() == 7\n" +
        "    let q = c_math.strtod(\"2.5\", 0)\n" +
        "    assert q + 1.5 == 4.0\n" +
        "    let a = my_strtod(\"6.25\", 0)\n" +
        "    assert a * 2.0 == 12.5\n" +
        "}\n")
    let c_mir = fs.path_join(base, "strtod_col.mir")
    var mflags = StrVec.new()
    mflags.push("--emit-mir")
    assert run_grace_build(c_src, mflags, c_mir) == 0
    let mir = fs.read_text(c_mir)
    assert str.contains(mir, "extern @strtod")
    assert str.contains(mir, "call_ext @strtod(")
    assert !str.contains(mir, "c_math__strtod")

    let c_bin = exe_path(base, "strtod_col")
    assert run_grace_build(c_src, StrVec.new(), c_bin) == 0
    var cargv = StrVec.new()
    cargv.push(c_bin)
    assert sys.exec_capture(cargv) == 0
}

test "extern C returning extern C fn(f64) -> f64 keeps float ABI in MIR" {
    let base = fs.path_join(sys.temp_dir(), "grace_extern_iso_cfn_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)

    assert fs.write_text(fs.path_join(base, "c_fp.grace"),
        "extern \"C\" {\n" +
        "    pub fn get_fp() -> extern \"C\" fn(f64) -> f64\n" +
        "}\n")
    let src = fs.path_join(base, "main.grace")
    assert fs.write_text(src,
        "use c_fp\n" +
        "use c_fp.{get_fp as c_get_fp}\n" +
        "@noinline fn get_fp(x: i64) -> i64 { x + 1 }\n" +
        "fn main() {\n" +
        "    let f1 = c_fp.get_fp()\n" +
        "    let r1 = f1(2.5)\n" +
        "    let f2 = c_get_fp()\n" +
        "    let r2 = f2(3.5)\n" +
        "    let g = get_fp(41)\n" +
        "    assert r1 + r2 + (g as f64) > 0.0\n" +
        "}\n")

    let mir_path = fs.path_join(base, "cfn.mir")
    var flags = StrVec.new()
    flags.push("--emit-mir")
    assert run_grace_build(src, flags, mir_path) == 0
    let mir = fs.read_text(mir_path)
    assert str.contains(mir, "extern @get_fp")
    assert !str.contains(mir, "c_fp__get_fp")
    assert str.contains(mir, "call_ext @get_fp()")
    assert str.contains(mir, "call @get_fp(")
    assert str.contains(mir, ":f64 = call_ind ")
    assert !str.contains(mir, ":i64 = call_ind ")
    assert str.contains(mir, "fadd ")
}

test "two modules declaring same extern C symbol with different signatures do not clobber each other" {
    let base = fs.path_join(sys.temp_dir(), "grace_extern_iso_dualsig_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)

    assert fs.write_text(fs.path_join(base, "c_sig_a.grace"),
        "use __mem\n" +
        "extern \"C\" {\n" +
        "    pub fn memcpy(dst: i64, src: str, n: i64) -> i64\n" +
        "    pub fn strtoll(s: str, endp: i64, base: i32) -> i64\n" +
        "}\n" +
        "pub fn copy_raw() -> u8 {\n" +
        "    let buf = __mem.stack_alloc(8)\n" +
        "    __mem.store_u8(buf, 0)\n" +
        "    let _ = memcpy(buf, \"Z\", 1)\n" +
        "    __mem.load_u8(buf)\n" +
        "}\n" +
        "pub fn parse_raw() -> i64 { strtoll(\"1234\", 0, 10) }\n")

    assert fs.write_text(fs.path_join(base, "c_sig_b.grace"),
        "extern \"C\" {\n" +
        "    pub fn memcpy(mut dst: u8, src: str, n: i64) -> i64\n" +
        "    pub fn strtoll(s: str, mut endp: i64, base: i32) -> i64\n" +
        "}\n" +
        "pub fn copy_mut() -> u8 {\n" +
        "    var ch: u8 = 0\n" +
        "    let _ = memcpy(mut ch, \"A\", 1)\n" +
        "    ch\n" +
        "}\n" +
        "pub fn parse_mut() -> (i64, i64) {\n" +
        "    var ep: i64 = 0\n" +
        "    let v = strtoll(\"567xyz\", mut ep, 10)\n" +
        "    (v, ep)\n" +
        "}\n")

    let src = fs.path_join(base, "main.grace")
    assert fs.write_text(src,
        "use __mem\n" +
        "use c_sig_a\n" +
        "use c_sig_b\n" +
        "fn main() {\n" +
        "    assert c_sig_a.copy_raw() == 90\n" +
        "    assert c_sig_b.copy_mut() == 65\n" +
        "    assert c_sig_a.parse_raw() == 1234\n" +
        "    let (v, ep) = c_sig_b.parse_mut()\n" +
        "    assert v == 567 && ep != 0\n" +
        "    let buf = __mem.stack_alloc(8)\n" +
        "    __mem.store_u8(buf, 0)\n" +
        "    let _ = c_sig_a.memcpy(buf, \"K\", 1)\n" +
        "    assert __mem.load_u8(buf) == 75\n" +
        "    var ch: u8 = 0\n" +
        "    let _ = c_sig_b.memcpy(mut ch, \"Q\", 1)\n" +
        "    assert ch == 81\n" +
        "}\n")

    let mir_path = fs.path_join(base, "dualsig.mir")
    var mflags = StrVec.new()
    mflags.push("--emit-mir")
    assert run_grace_build(src, mflags, mir_path) == 0
    let mir = fs.read_text(mir_path)
    assert str.contains(mir, "extern @memcpy")
    assert str.contains(mir, "extern @strtoll")
    assert !str.contains(mir, "c_sig_a__memcpy")
    assert !str.contains(mir, "c_sig_b__memcpy")
    assert !str.contains(mir, "c_sig_a__strtoll")
    assert !str.contains(mir, "c_sig_b__strtoll")

    let bin = exe_path(base, "dualsig")
    assert run_grace_build(src, StrVec.new(), bin) == 0
    var rargv = StrVec.new()
    rargv.push(bin)
    assert sys.exec_capture(rargv) == 0
}

test "same-arity collision (abs), struct-by-value (div/lldiv), and varargs (snprintf)" {
    let base = fs.path_join(sys.temp_dir(), "grace_extern_iso_abi_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)

    assert fs.write_text(fs.path_join(base, "c_std.grace"),
        "pub extern \"C\" struct DivT { pub quot: i32, pub rem: i32 }\n" +
        "pub extern \"C\" struct LDivT { pub quot: i64, pub rem: i64 }\n" +
        "extern \"C\" {\n" +
        "    pub fn abs(x: i32) -> i32\n" +
        "    pub fn div(numer: i32, denom: i32) -> DivT\n" +
        "    pub fn lldiv(numer: i64, denom: i64) -> LDivT\n" +
        "}\n")

    let abi_src = fs.path_join(base, "abi_main.grace")
    assert fs.write_text(abi_src,
        "use std.str\n" +
        "use c_std\n" +
        "@noinline fn abs(x: i32) -> i32 { x + 1000 }\n" +
        "@noinline fn div(a: i32, b: i32) -> str { str.from_i64(a as i64) + \"/\" + str.from_i64(b as i64) }\n" +
        "@noinline fn lldiv(a: i64, b: i64) -> i64 { a - b }\n" +
        "fn main() {\n" +
        "    assert abs(-7) == 993\n" +
        "    assert c_std.abs(-7) == 7\n" +
        "    let ds = div(17, 5)\n" +
        "    assert ds == \"17/5\"\n" +
        "    let cd = c_std.div(17, 5)\n" +
        "    assert cd.quot == 3 && cd.rem == 2\n" +
        "    assert lldiv(100, 7) == 93\n" +
        "    let cld = c_std.lldiv(1000000000007, 1000)\n" +
        "    assert cld.quot == 1000000000 && cld.rem == 7\n" +
        "}\n")
    let abi_bin = exe_path(base, "abi_iso")
    assert run_grace_build(abi_src, StrVec.new(), abi_bin) == 0
    var aargv = StrVec.new()
    aargv.push(abi_bin)
    assert sys.exec_capture(aargv) == 0

    // Variadic C call (`snprintf`) colliding with Grace `fn snprintf(x: i64) -> str`.
    assert fs.write_text(fs.path_join(base, "c_fmt.grace"),
        "extern \"C\" {\n" +
        "    pub fn snprintf(buf: i64, size: i64, fmt: str, ...) -> i64\n" +
        "}\n")
    let var_src = fs.path_join(base, "var_main.grace")
    assert fs.write_text(var_src,
        "use __mem\n" +
        "use std.str\n" +
        "use c_fmt\n" +
        "@noinline fn snprintf(x: i64) -> str { \"grace_snprintf:\" + str.from_i64(x) }\n" +
        "fn main() {\n" +
        "    let gs = snprintf(9)\n" +
        "    assert gs == \"grace_snprintf:9\" && gs.len() == 16\n" +
        "    let buf = __mem.stack_alloc(128)\n" +
        "    let n = c_fmt.snprintf(buf, 128, \"n=%d f=%.1f\", 7, 3.5)\n" +
        "    assert n == 9\n" +
        "    assert __mem.load_u8(buf) == 110\n" +
        "    assert __mem.load_u8(buf + 2) == 55\n" +
        "    assert __mem.load_u8(buf + 6) == 51\n" +
        "}\n")

    let var_mir = fs.path_join(base, "var_iso.mir")
    var mflags = StrVec.new()
    mflags.push("--emit-mir")
    assert run_grace_build(var_src, mflags, var_mir) == 0
    let vmir = fs.read_text(var_mir)
    assert str.contains(vmir, "extern @snprintf")
    assert str.contains(vmir, "call_ext @snprintf(")
    assert str.contains(vmir, "call @snprintf(")
    assert !str.contains(vmir, "c_fmt__snprintf")

    // POSIX libc exports `snprintf`; Windows UCRT inlines it over `__stdio_common_vsprintf`.
    if !str.eq(sys.os(), "windows") {
        let var_bin = exe_path(base, "var_iso")
        assert run_grace_build(var_src, StrVec.new(), var_bin) == 0
        var vargv = StrVec.new()
        vargv.push(var_bin)
        assert sys.exec_capture(vargv) == 0
    }
}

test "wasm32 Grace fn grace_js_write does not collide with rt_web extern C grace_js_write" {
    let base = fs.path_join(sys.temp_dir(), "grace_extern_iso_wasm_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)

    let src = fs.path_join(base, "wasm_iso.grace")
    assert fs.write_text(src,
        "use std.str\n" +
        "@noinline fn grace_js_write(x: i64) -> str { \"wasm:\" + str.from_i64(x) }\n" +
        "fn main() { println(grace_js_write(7)) }\n")

    let mir_path = fs.path_join(base, "wasm_iso.mir")
    var mflags = StrVec.new()
    mflags.push("--target")
    mflags.push("wasm32")
    mflags.push("--emit-mir")
    assert run_grace_build(src, mflags, mir_path) == 0
    let mir = fs.read_text(mir_path)
    assert str.contains(mir, "grace_println_str")
    assert !str.contains(mir, "grace_println_i64")
    assert str.contains(mir, "extern @grace_js_write")
    assert str.contains(mir, "call_ext @grace_js_write(")

    let wasm_path = fs.path_join(base, "wasm_iso.wasm")
    var wflags = StrVec.new()
    wflags.push("--target")
    wflags.push("wasm32")
    assert run_grace_build(src, wflags, wasm_path) == 0
    var sb = WasmSandbox.load(fs.read_bytes(wasm_path))
    let _ = sb.call("main", [])
    assert !sb.trapped()
    assert sb.output() == "wasm:7\n"
}

test "arity errors are still reported for both signatures" {
    let gbin = grace_bin()
    let base = fs.path_join(sys.temp_dir(), "grace_extern_iso_chk_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)

    let user_src = fs.path_join(base, "user_arity.grace")
    assert fs.write_text(user_src,
        "struct P { a: i64, b: i64 }\n" +
        "fn read(p: P) -> str { \"ok\" }\n" +
        "fn main() { let _ = read(1, 2, 3) }\n")
    var uargv = StrVec.new()
    uargv.push(gbin)
    uargv.push("check")
    uargv.push(user_src)
    assert sys.exec_capture(uargv) != 0
    assert str.contains(sys.last_stderr(), "arity_mismatch")

    let c_src = fs.path_join(base, "c_arity.grace")
    assert fs.write_text(c_src,
        "extern \"C\" { fn read(fd: i64, buf: i64, len: i64) -> i64 }\n" +
        "fn main() { let _ = read(1) }\n")
    var cargv = StrVec.new()
    cargv.push(gbin)
    cargv.push("check")
    cargv.push(c_src)
    assert sys.exec_capture(cargv) != 0
    assert str.contains(sys.last_stderr(), "arity_mismatch")

    assert fs.write_text(fs.path_join(base, "c_mod.grace"),
        "extern \"C\" { pub fn read(fd: i64, buf: i64, len: i64) -> i64 }\n")
    let q_src = fs.path_join(base, "q_arity.grace")
    assert fs.write_text(q_src,
        "use c_mod\n" +
        "fn main() { let _ = c_mod.read(1) }\n")
    var qargv = StrVec.new()
    qargv.push(gbin)
    qargv.push("check")
    qargv.push(q_src)
    assert sys.exec_capture(qargv) != 0
    assert str.contains(sys.last_stderr(), "arity_mismatch")
    assert !str.contains(sys.last_stderr(), "c_mod__read")
}
