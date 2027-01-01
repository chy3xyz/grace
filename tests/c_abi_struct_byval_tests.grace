// tests/c_abi_struct_byval_tests.grace — End-to-end tests for C ABI integer
// struct pass-by-value & return-by-value (1..16 bytes) across:
//   - `extern "C" { fn ... }` (direct libc `div`/`lldiv` and compiled C shared libs)
//   - Defined `extern "C" fn ... { ... }` (`FN_C_ABI`)
//   - Indirect `extern "C" fn(...) -> Struct` pointers & struct callback fields
//   - SysV AMD64 (`R9`) and AAPCS64 (`X7`) 9..16B non-splitting ABI rules

use std.str
use std.fs
use std.io
use std.sys
use std.time

extern "C" struct DivT {
    quot: i32,
    rem: i32,
}

extern "C" struct LDivT {
    quot: i64,
    rem: i64,
}

extern "C" struct Tiny1 {
    a: u8,
}

@packed
extern "C" struct Odd3 {
    a: u8,
    b: u8,
    c: u8,
}

extern "C" struct Pair32 {
    lo: i32,
    hi: i32,
}

extern "C" struct Triple32 {
    a: i32,
    b: i32,
    c: i32,
}

@packed
extern "C" struct Odd13 {
    a: i64,
    b: i32,
    c: u8,
}

extern "C" struct JSValue {
    u: i64,
    tag: i64,
}

extern "C" struct NestedPair {
    pair: Pair32,
    tag: i64,
}

struct Handler {
    call: extern "C" fn(i64, JSValue, i32, i64) -> JSValue,
}

extern "C" {
    fn div(numer: i32, denom: i32) -> DivT
    fn lldiv(numer: i64, denom: i64) -> LDivT
}

extern "C" fn echo_tiny1(v: Tiny1, delta: u8) -> Tiny1 {
    Tiny1 { a: v.a + delta }
}

extern "C" fn echo_odd3(v: Odd3) -> Odd3 {
    Odd3 { a: v.c, b: v.b + 1, c: v.a }
}

extern "C" fn swap_pair32(v: Pair32) -> Pair32 {
    Pair32 { lo: v.hi, hi: v.lo }
}

extern "C" fn shift_triple32(v: Triple32) -> Triple32 {
    Triple32 { a: v.b + 1, b: v.c + 2, c: v.a + 3 }
}

extern "C" fn bump_odd13(v: Odd13) -> Odd13 {
    Odd13 { a: v.a + 100, b: v.b - 5, c: v.c + 1 }
}

extern "C" fn combine_js(a: JSValue, b: JSValue) -> JSValue {
    JSValue { u: a.u + b.u, tag: (a.tag ^ b.tag) + 1 }
}

extern "C" fn take_at_5_ints(
    a: i64, b: i64, c: i64, d: i64, e: i64, v: JSValue, after: i64,
) -> JSValue {
    let sum = a + b + c + d + e + after
    JSValue { u: v.u + sum, tag: v.tag * 10 + after }
}

extern "C" fn take_at_7_ints(
    a: i64, b: i64, c: i64, d: i64, e: i64, f: i64, g: i64, v: JSValue, after: i64,
) -> JSValue {
    let sum = a + b + c + d + e + f + g + after
    JSValue { u: v.u + sum, tag: v.tag * 100 + after }
}

extern "C" fn take_mixed_fp(f0: f64, a: i64, v: JSValue, f1: f64, b: i64) -> JSValue {
    let bonus: i64 = (f0 + f1) as i64
    JSValue { u: v.u + a + b + bonus, tag: v.tag + 7 }
}

extern "C" fn my_js_cfunc(ctx: i64, this_val: JSValue, argc: i32, argv: i64) -> JSValue {
    JSValue { u: this_val.u + ctx + argv, tag: this_val.tag + (argc as i64) }
}

extern "C" fn early_ret_nested(n: NestedPair, flip: bool) -> NestedPair {
    if flip {
        return NestedPair { pair: Pair32 { lo: n.pair.hi, hi: n.pair.lo }, tag: -n.tag }
    }
    NestedPair { pair: Pair32 { lo: n.pair.lo + 1, hi: n.pair.hi + 2 }, tag: n.tag + 3 }
}

extern "C" fn passthrough_js(v: JSValue) -> JSValue {
    combine_js(v, JSValue { u: 10, tag: 2 })
}

test "libc div (8B) and lldiv (16B) return C structs by value" {
    let d = div(17, 5)
    assert d.quot == 3
    assert d.rem == 2

    let dneg = div(-23, 4)
    assert dneg.quot == -5
    assert dneg.rem == -3

    // `lldiv` uses 64-bit `long long` on both LP64 (Linux/macOS) and LLP64 (Windows).
    let ld = lldiv(1000000000007, 1000)
    assert ld.quot == 1000000000
    assert ld.rem == 7

    let ld2 = lldiv(-9876543210123, 97)
    assert ld2.quot == -101820033094
    assert ld2.rem == -5
}

test "defined extern C fn passes and returns 1B..16B structs including non-splitting boundaries" {
    let t1 = echo_tiny1(Tiny1 { a: 40 }, 2)
    assert t1.a == 42

    let o3 = echo_odd3(Odd3 { a: 11, b: 22, c: 33 })
    assert o3.a == 33
    assert o3.b == 23
    assert o3.c == 11

    let p = swap_pair32(Pair32 { lo: -7, hi: 123456 })
    assert p.lo == 123456
    assert p.hi == -7

    let tr = shift_triple32(Triple32 { a: 10, b: 20, c: 30 })
    assert tr.a == 21
    assert tr.b == 32
    assert tr.c == 13

    let o13 = bump_odd13(Odd13 { a: 9000000000000, b: -50, c: 200 })
    assert o13.a == 9000000000100
    assert o13.b == -55
    assert o13.c == 201

    let c = combine_js(JSValue { u: 1000, tag: 6 }, JSValue { u: 234, tag: 3 })
    assert c.u == 1234
    assert c.tag == 6

    // Exercises SysV AMD64 R9 non-splitting (5th GPR + 16B struct + trailing scalar in R9)
    let r5 = take_at_5_ints(1, 2, 3, 4, 5, JSValue { u: 100, tag: 9 }, 7)
    assert r5.u == 122
    assert r5.tag == 97

    // Exercises AAPCS64 X7 non-splitting (7th GPR + 16B struct + trailing scalar on stack)
    let r7 = take_at_7_ints(1, 2, 3, 4, 5, 6, 7, JSValue { u: 500, tag: 4 }, 9)
    assert r7.u == 537
    assert r7.tag == 409

    // Mixed FP and integer args must not disturb GPR slot accounting
    let rm = take_mixed_fp(10.0, 2, JSValue { u: 30, tag: 5 }, 4.0, 6)
    assert rm.u == 52
    assert rm.tag == 12

    // Nested inline extern "C" struct + early return + direct call passthrough
    let nf = early_ret_nested(NestedPair { pair: Pair32 { lo: 3, hi: 9 }, tag: 11 }, true)
    assert nf.pair.lo == 9 && nf.pair.hi == 3 && nf.tag == -11
    let nk = early_ret_nested(NestedPair { pair: Pair32 { lo: 3, hi: 9 }, tag: 11 }, false)
    assert nk.pair.lo == 4 && nk.pair.hi == 11 && nk.tag == 14

    let pt = passthrough_js(JSValue { u: 90, tag: 5 })
    assert pt.u == 100 && pt.tag == 8
}

test "indirect extern C fn pointers and struct fields pass and return 16B structs" {
    let cb: extern "C" fn(i64, JSValue, i32, i64) -> JSValue = my_js_cfunc
    let res = cb(100, JSValue { u: 20, tag: 3 }, 4, 500)
    assert res.u == 620
    assert res.tag == 7

    let h = Handler { call: my_js_cfunc }
    let res2 = h.call(1000, JSValue { u: 55, tag: -2 }, 5, 45)
    assert res2.u == 1100
    assert res2.tag == 3
}

fn test_grace_bin() -> str {
    sys.env("GRACE_TEST_BIN") ?? "./build/grace"
}

fn find_c_compiler() -> str {
    var args = StrVec.new()
    args.push("cc")
    args.push("--version")
    if sys.exec_capture(args) == 0 { return "cc" }
    ""
}

test "live C shared library round-trip matches host C compiler ABI (O0 and O3)" {
    // POSIX `.so`/`.dylib` dynamic shared library linking is Unix-only; Windows
    // uses static COFF `.obj`/`.lib` linking (covered in cross_static_link_tests).
    if str.eq(sys.os(), "windows") { return }
    let cc = find_c_compiler()
    if str.len(cc) == 0 { return }

    let tmp = fs.path_join(
        sys.temp_dir(),
        "grace_cabi_" + str.from_i64(sys.pid()) + "_" + str.from_i64(time.now_ns()),
    )
    assert fs.mkdir_all(tmp)

    let c_src = """#include <stdint.h>

typedef struct { uint8_t a; } Tiny1;
typedef struct __attribute__((packed)) { uint8_t a, b, c; } Odd3;
typedef struct { int32_t lo, hi; } Pair32;
typedef struct { int32_t a, b, c; } Triple32;
typedef struct __attribute__((packed)) { int64_t a; int32_t b; uint8_t c; } Odd13;
typedef struct { int64_t u; int64_t tag; } JSValue;

typedef JSValue (*JSCFunction)(int64_t ctx, JSValue this_val, int32_t argc, int64_t argv);
typedef JSValue (*Take5Fn)(int64_t, int64_t, int64_t, int64_t, int64_t, JSValue, int64_t);
typedef JSValue (*Take7Fn)(int64_t, int64_t, int64_t, int64_t, int64_t, int64_t, int64_t, JSValue, int64_t);

Tiny1 c_tiny1(Tiny1 v, uint8_t d) { return (Tiny1){ (uint8_t)(v.a + d) }; }
Odd3 c_odd3(Odd3 v) { return (Odd3){ v.c, (uint8_t)(v.b + 1), v.a }; }
Pair32 c_pair32(Pair32 v) { return (Pair32){ v.hi, v.lo }; }
Triple32 c_triple32(Triple32 v) { return (Triple32){ v.b + 1, v.c + 2, v.a + 3 }; }
Odd13 c_odd13(Odd13 v) { return (Odd13){ v.a + 100, v.b - 5, (uint8_t)(v.c + 1) }; }
JSValue c_combine(JSValue a, JSValue b) { return (JSValue){ a.u + b.u, (a.tag ^ b.tag) + 1 }; }

JSValue c_take_at_5(int64_t a, int64_t b, int64_t c, int64_t d, int64_t e, JSValue v, int64_t after) {
    int64_t sum = a + b + c + d + e + after;
    return (JSValue){ v.u + sum, v.tag * 10 + after };
}

JSValue c_take_at_7(int64_t a, int64_t b, int64_t c, int64_t d, int64_t e, int64_t f, int64_t g, JSValue v, int64_t after) {
    int64_t sum = a + b + c + d + e + f + g + after;
    return (JSValue){ v.u + sum, v.tag * 100 + after };
}

JSValue c_invoke_js(JSCFunction fn, int64_t ctx, JSValue tv, int32_t argc, int64_t argv) {
    return fn(ctx, tv, argc, argv);
}

JSValue c_invoke_take5(Take5Fn fn, JSValue v, int64_t after) {
    return fn(1, 2, 3, 4, 5, v, after);
}

JSValue c_invoke_take7(Take7Fn fn, JSValue v, int64_t after) {
    return fn(1, 2, 3, 4, 5, 6, 7, v, after);
}
"""
    let c_path = fs.path_join(tmp, "cabi_helper.c")
    assert fs.write_text(c_path, c_src)

    let is_mac = str.eq(sys.os(), "macos")
    let lib_path = fs.path_join(tmp, if is_mac { "libcabi_helper.dylib" } else { "libcabi_helper.so" })

    var cc_args = StrVec.new()
    cc_args.push(cc)
    if is_mac {
        cc_args.push("-dynamiclib")
        cc_args.push("-install_name")
        cc_args.push(lib_path)
    } else {
        cc_args.push("-shared")
        cc_args.push("-fPIC")
    }
    cc_args.push("-O2")
    cc_args.push("-o")
    cc_args.push(lib_path)
    cc_args.push(c_path)
    let cc_rc = sys.exec_capture(cc_args)
    assert cc_rc == 0

    let g_src = "extern \"C\" struct Tiny1 { a: u8 }\n" +
        "@packed\nextern \"C\" struct Odd3 { a: u8, b: u8, c: u8 }\n" +
        "extern \"C\" struct Pair32 { lo: i32, hi: i32 }\n" +
        "extern \"C\" struct Triple32 { a: i32, b: i32, c: i32 }\n" +
        "@packed\nextern \"C\" struct Odd13 { a: i64, b: i32, c: u8 }\n" +
        "extern \"C\" struct JSValue { u: i64, tag: i64 }\n\n" +
        "@link(\"" + lib_path + "\")\n" +
        "extern \"C\" {\n" +
        "    fn c_tiny1(v: Tiny1, d: u8) -> Tiny1\n" +
        "    fn c_odd3(v: Odd3) -> Odd3\n" +
        "    fn c_pair32(v: Pair32) -> Pair32\n" +
        "    fn c_triple32(v: Triple32) -> Triple32\n" +
        "    fn c_odd13(v: Odd13) -> Odd13\n" +
        "    fn c_combine(a: JSValue, b: JSValue) -> JSValue\n" +
        "    fn c_take_at_5(a: i64, b: i64, c: i64, d: i64, e: i64, v: JSValue, after: i64) -> JSValue\n" +
        "    fn c_take_at_7(a: i64, b: i64, c: i64, d: i64, e: i64, f: i64, g: i64, v: JSValue, after: i64) -> JSValue\n" +
        "    fn c_invoke_js(cb: extern \"C\" fn(i64, JSValue, i32, i64) -> JSValue, ctx: i64, tv: JSValue, argc: i32, argv: i64) -> JSValue\n" +
        "    fn c_invoke_take5(cb: extern \"C\" fn(i64, i64, i64, i64, i64, JSValue, i64) -> JSValue, v: JSValue, after: i64) -> JSValue\n" +
        "    fn c_invoke_take7(cb: extern \"C\" fn(i64, i64, i64, i64, i64, i64, i64, JSValue, i64) -> JSValue, v: JSValue, after: i64) -> JSValue\n" +
        "}\n\n" +
        "extern \"C\" fn g_js_cb(ctx: i64, tv: JSValue, argc: i32, argv: i64) -> JSValue {\n" +
        "    JSValue { u: tv.u + ctx * 2 + argv, tag: tv.tag - (argc as i64) }\n" +
        "}\n\n" +
        "extern \"C\" fn g_take5(a: i64, b: i64, c: i64, d: i64, e: i64, v: JSValue, after: i64) -> JSValue {\n" +
        "    JSValue { u: v.u + a + b + c + d + e + after, tag: v.tag * 10 + after }\n" +
        "}\n\n" +
        "extern \"C\" fn g_take7(a: i64, b: i64, c: i64, d: i64, e: i64, f: i64, g: i64, v: JSValue, after: i64) -> JSValue {\n" +
        "    JSValue { u: v.u + a + b + c + d + e + f + g + after, tag: v.tag * 100 + after }\n" +
        "}\n\n" +
        "fn main() {\n" +
        "    let t1 = c_tiny1(Tiny1 { a: 40 }, 2)\n" +
        "    assert t1.a == 42\n" +
        "    let o3 = c_odd3(Odd3 { a: 11, b: 22, c: 33 })\n" +
        "    assert o3.a == 33 && o3.b == 23 && o3.c == 11\n" +
        "    let p = c_pair32(Pair32 { lo: -7, hi: 123456 })\n" +
        "    assert p.lo == 123456 && p.hi == -7\n" +
        "    let tr = c_triple32(Triple32 { a: 10, b: 20, c: 30 })\n" +
        "    assert tr.a == 21 && tr.b == 32 && tr.c == 13\n" +
        "    let o13 = c_odd13(Odd13 { a: 9000000000000, b: -50, c: 200 })\n" +
        "    assert o13.a == 9000000000100 && o13.b == -55 && o13.c == 201\n" +
        "    let cb = c_combine(JSValue { u: 1000, tag: 6 }, JSValue { u: 234, tag: 3 })\n" +
        "    assert cb.u == 1234 && cb.tag == 6\n" +
        "    let r5 = c_take_at_5(1, 2, 3, 4, 5, JSValue { u: 100, tag: 9 }, 7)\n" +
        "    assert r5.u == 122 && r5.tag == 97\n" +
        "    let r7 = c_take_at_7(1, 2, 3, 4, 5, 6, 7, JSValue { u: 500, tag: 4 }, 9)\n" +
        "    assert r7.u == 537 && r7.tag == 409\n" +
        "    let jres = c_invoke_js(g_js_cb, 50, JSValue { u: 7, tag: 20 }, 3, 9)\n" +
        "    assert jres.u == 116 && jres.tag == 17\n" +
        "    let cb5 = c_invoke_take5(g_take5, JSValue { u: 100, tag: 9 }, 7)\n" +
        "    assert cb5.u == 122 && cb5.tag == 97\n" +
        "    let cb7 = c_invoke_take7(g_take7, JSValue { u: 500, tag: 4 }, 9)\n" +
        "    assert cb7.u == 537 && cb7.tag == 409\n" +
        "}\n"

    let g_path = fs.path_join(tmp, "cabi_client.grace")
    assert fs.write_text(g_path, g_src)

    var mode = 0
    while mode < 2 {
        let out_bin = fs.path_join(tmp, if mode == 0 { "client_o0" } else { "client_o3" })
        var bargs = StrVec.new()
        bargs.push(test_grace_bin())
        bargs.push("build")
        bargs.push(g_path)
        bargs.push("-o")
        bargs.push(out_bin)
        if mode == 1 { bargs.push("--release") }
        let brc = sys.exec_capture(bargs)
        if brc != 0 {
            io.eprintln(sys.last_stdout())
            io.eprintln(sys.last_stderr())
        }
        assert brc == 0

        var rargs = StrVec.new()
        rargs.push(out_bin)
        let rrc = sys.exec_capture(rargs)
        if rrc != 0 {
            io.eprintln(sys.last_stdout())
            io.eprintln(sys.last_stderr())
        }
        assert rrc == 0
        mode += 1
    }

    let _ = fs.remove_all(tmp)
}

test "C values narrower than a register ignore the bits above them (O0 and O3)" {
    if str.eq(sys.os(), "windows") { return }
    let cc = find_c_compiler()
    if str.len(cc) == 0 { return }
    let tmp = fs.path_join(
        sys.temp_dir(),
        "grace_cnarrow_" + str.from_i64(sys.pid()) + "_" + str.from_i64(time.now_ns()),
    )
    assert fs.mkdir_all(tmp)

    // Wider C types put known garbage above each value, which the C ABI allows.
    // The object has no read-only data of its own, so the linker must still keep Grace's.
    let c_path = fs.path_join(tmp, "narrow.c")
    assert fs.write_text(c_path, """typedef long long W;
#define HIGH 0x2BCDEF1234567800LL
W r_false(void) { return HIGH; }
W r_true(void) { return HIGH | 1; }
W r_u8(void) { return HIGH | 200; }
W r_i8(void) { return HIGH | 0xFB; }
W r_u16(void) { return 0x2BCDEF125555C350LL; }
W r_i16(void) { return 0x2BCDEF125555FFFBLL; }
W r_u32(void) { return 0x2BCDEF12EE6B2800LL; }
W r_i32(void) { return 0x2BCDEF12FFFFFFFBLL; }
void fill(void **p) { p[0] = r_false; p[1] = r_true; p[2] = r_u8; p[3] = r_i32; }
W call_back(W (*f)(W, W, W, W, W)) { return f(HIGH, r_i32(), r_u8(), r_u32(), r_i16()); }
""")
    let obj = fs.path_join(tmp, "narrow.o")
    var cc_args = StrVec.new()
    for a in [cc, "-O1", "-w", "-c", c_path, "-o", obj] { cc_args.push(a) }
    assert sys.exec_capture(cc_args) == 0

    let g_path = fs.path_join(tmp, "client.grace")
    assert fs.write_text(g_path, "@link(\"" + obj + "\")\n" + """extern "C" {
    fn r_false() -> bool
    fn r_true() -> bool
    fn r_u8() -> u8
    fn r_i8() -> i8
    fn r_u16() -> u16
    fn r_i16() -> i16
    fn r_u32() -> u32
    fn r_i32() -> i32
    fn fill(p: i64)
    fn call_back(f: extern "C" fn(bool, i32, u8, u32, i16) -> i64) -> i64
}
extern "C" struct Fns {
    no: extern "C" fn() -> bool,
    yes: extern "C" fn() -> bool,
    byte: extern "C" fn() -> u8,
    int: extern "C" fn() -> i32,
}
extern "C" fn no() -> bool { false }
extern "C" fn byte() -> u8 { 0 }
extern "C" fn int() -> i32 { 0 }
extern "C" fn back(b: bool, i: i32, u: u8, w: u32, s: i16) -> i64 {
    assert !b && i == -5 && u == 200 && w == 4000000000 && s == -5
    7
}
fn main() {
    assert !r_false() && r_true() && r_true() == true
    assert (r_u8() as i64) == 200 && (r_i8() as i64) == -5
    assert (r_u16() as i64) == 50000 && (r_i16() as i64) == -5
    assert (r_u32() as i64) == 4000000000 && (r_i32() as i64) == -5 && r_i32() < 0
    let f = Fns { no: no, yes: no, byte: byte, int: int }
    fill(f as i64)
    assert !f.no() && f.yes() && (f.byte() as i64) == 200 && (f.int() as i64) == -5
    assert call_back(back) == 7
    println("text kept")
}
""")
    for mode in ["--debug", "--release"] {
        let out_bin = fs.path_join(tmp, "client" + mode)
        var bargs = StrVec.new()
        for a in [test_grace_bin(), "build", g_path, "-o", out_bin] { bargs.push(a) }
        if mode == "--release" { bargs.push(mode) }
        let brc = sys.exec_capture(bargs)
        if brc != 0 { io.eprintln(sys.last_stdout() + sys.last_stderr()) }
        assert brc == 0
        var rargs = StrVec.new()
        rargs.push(out_bin)
        let rrc = sys.exec_capture(rargs)
        if rrc != 0 { io.eprintln(sys.last_stderr()) }
        assert rrc == 0
        assert sys.last_stdout() == "text kept\n"
    }
    let _ = fs.remove_all(tmp)
}

fn wrap_lldiv(n: i64, d: i64) -> LDivT {
    lldiv(n, d)
}

fn wrap_div(n: i32, d: i32) -> DivT {
    div(n, d)
}

fn wrap_cfunc_ind(f: extern "C" fn(i64, JSValue, i32, i64) -> JSValue, u: i64, tag: i64) -> JSValue {
    f(10, JSValue { u: u, tag: tag }, 2, 5)
}

fn clobber_stack(depth: i64) -> i64 {
    if depth <= 0 { return 1 }
    var a = depth * 3 + 7
    var b = depth * 5 + 11
    a + b + clobber_stack(depth - 1)
}

test "C ABI struct return escapes cleanly from Grace wrappers and survives loops/discards" {
    let r1 = wrap_lldiv(10000000007, 100)
    let r2 = wrap_div(123, 10)
    let r3 = wrap_cfunc_ind(my_js_cfunc, 1000, 7)
    // Clobber stack frames deeply to catch any dangling stack allocation.
    let c = clobber_stack(32)
    assert c > 0
    assert r1.quot == 100000000 && r1.rem == 7
    assert r2.quot == 12 && r2.rem == 3
    assert r3.u == 1015 && r3.tag == 9

    // Discarded 9..16B struct return must preserve pair-ret slot across the call.
    let _ = lldiv(55, 6)
    let h = Handler { call: my_js_cfunc }
    let _ = (h.call)(1, JSValue { u: 2, tag: 3 }, 4, 5)

    // Loop pushing returned C-ABI structs must yield distinct non-aliasing slots.
    var items = Vec[LDivT].new()
    var i: i64 = 1
    while i <= 8 {
        items.push(wrap_lldiv(i * 100 + i, 10))
        i += 1
    }
    assert clobber_stack(16) > 0
    i = 1
    while i <= 8 {
        let it = items[i - 1]
        assert it.quot == i * 10 && it.rem == i
        i += 1
    }
}
