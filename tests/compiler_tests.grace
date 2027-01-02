// tests/compiler_tests.grace — Self-Hosted Language Semantics, DBM Verification,
// Tail Calls, Niche Enums, Arena Bump, Error Handling, and Negative Safety Checks.

use std.str
use std.fs
use std.sys
use std.collections.{StrMap}
use compiler.embedded.{embedded_std_names, embedded_has_std, embedded_std_source}

const BASE_OFFSET: i64 = 100
static mut g_counter: i64 = 0

comptime fn ct_square(x: i64) -> i64 { x * x }
comptime fn ct_fact(n: i64) -> i64 {
    if n <= 1 { return 1 }
    n * ct_fact(n - 1)
}
const CT_ENABLED: bool = 1 < 2
const CT_N: i64 = ct_square(7)
const CT_FACT6: i64 = ct_fact(6)
const CT_ANSWER: i64 = comptime { 6 * 7 }
const CT_LOOP_SUM: i64 = comptime {
    var s: i64 = 0
    var i: i64 = 1
    while i <= 10 { s += i; i += 1 }
    s
}
const CT_NAME: str = "ab" + "cd"
static mut g_ct_rate: f64 = 0.25 + 0.75
static mut g_ct_greet: str = "hi" + "!"

fn issue8_pair(i: i64) -> ((i64, f64), i64) { ((i, 1.5), 5) }
fn issue8_deep() -> (((i64, f64), bool), f64) { (((7, 1.5), true), 3.25) }
fn issue8_plus_f64(x: f64) -> f64 { x + 0.5 }
fn issue8_plus_f32(x: f32) -> f32 { x + 1.0 }
fn issue8_take_u8(x: u8) -> i64 { x as i64 }
fn issue8_ret_u8(x: i64) -> u8 { x }
fn issue8_is_nonzero(d: i64) -> bool
    requires d != 0
{
    d != 0
}
fn issue8_make_f64_vec() -> Vec[f64] {
    var v = Vec.new()
    v.push(1.5)
    v.push(2.5)
    v
}

struct Point {
    x: i64,
    y: i64,
}

impl Point {
    fn sum(self) -> i64 {
        self.x + self.y
    }
}

enum Tree {
    Leaf,
    Node(Tree, Tree),
}

enum Op {
    Zero,
    Add(i64, i64),
    Neg(i64),
}

fn build_tree(d: i64) -> Tree {
    if d <= 0 { return Tree.Leaf }
    Tree.Node(build_tree(d - 1), build_tree(d - 1))
}

fn count_tree(t: Tree) -> i64 {
    match t {
        .Leaf => 1,
        .Node(l, r) => 1 + count_tree(l) + count_tree(r),
    }
}

fn eval_op(op: Op) -> i64 {
    match op {
        .Zero => 0,
        .Add(a, b) => a + b,
        .Neg(x) => -x,
    }
}

// Guaranteed O(1)-stack tail call via `become` (`musttail call fastcc`)
fn tail_sum(n: i64, acc: i64) -> i64 {
    if n <= 0 { return acc }
    become tail_sum(n - 1, acc + n)
}

fn safe_div(a: i64, b: i64) -> i64 throws i64 {
    if b == 0 { throw 404 }
    a / b
}

fn caller_try(a: i64, b: i64) -> i64 throws i64 {
    let q = safe_div(a, b)?
    q * 2
}

test "const, static mut, structs, impl, short-circuit, interp strings" {
    g_counter = 0
    g_counter += BASE_OFFSET
    assert g_counter == 100

    let p = Point { x: 17, y: 25 }
    assert p.x == 17 && p.y == 25
    assert p.sum() == 42

    // Short-circuit && and || must not evaluate RHS when determined
    let zero: i64 = 0
    assert !(zero != 0 && (10 / zero) == 1)
    assert zero == 0 || (10 / zero) == 1

    let name = "Grace"
    let ver: i64 = 2026
    let msg = "Hello $name ${ver + 1} $$ok"
    assert str.eq(msg, "Hello Grace 2027 $$ok")
}

test "niche-optimized recursive enum with Arena bump + tagged multi-variant enum" {
    with Arena.new() {
        let t = build_tree(10)
        assert count_tree(t) == 2047
    }
    assert eval_op(Op.Zero) == 0
    assert eval_op(Op.Add(19, 23)) == 42
    assert eval_op(Op.Neg(7)) == -7
}

test "guaranteed become tail calls (1,000,000 deep with O(1) stack)" {
    let s = tail_sum(1_000_000, 0)
    assert s == 500000500000
}

test "typed throws, try ?, and catch" {
    let ok_val = caller_try(20, 4) catch _ => -1
    assert ok_val == 10
    let err_val = caller_try(20, 0) catch e => e
    assert err_val == 404
}

test "DBM proved bounds and div0 loops" {
    var v = Vec.with_capacity(64)
    for i in 0..64 { v.push(i * 3) }
    var total: i64 = 0
    for i in 0..v.len() {
        total += v[i]
    }
    assert total == 6048

    var d: i64 = 7
    var q: i64 = 0
    if d != 0 {
        q = 49 / d
    }
    assert q == 7
}

fn check_must_fail(grace_bin: str, tag: str, src: str, expected_code: str) -> bool with fs.Read + fs.Write {
    let fpath = fs.path_join(sys.temp_dir(), str.concat("grace_neg_", str.concat(tag, ".grace")))
    let _ = fs.write_text(fpath, src)
    var argv = StrVec.with_capacity(3)
    argv.push(grace_bin)
    argv.push("check")
    argv.push(fpath)
    let rc = sys.exec_capture(argv)
    let err = sys.last_stderr()
    let _ = fs.remove(fpath)
    rc != 0 && str.contains(err, expected_code)
}

test "negative compiler safety diagnostics (immutability, move, must, escape, borrow, effects, modules, types, regex, sql, void html)" {
    let gbin = sys.env("GRACE_TEST_BIN")
    if str.len(gbin) == 0 { return }

    assert check_must_fail(gbin, "immut", "fn f() { let x = 1; x = 2 }", "cannot_mutate_immutable")
    assert check_must_fail(gbin, "mut_ref", "fn f() { var x = 1; let &r = x; r = 2 }", "cannot_mutate_ref")
    assert check_must_fail(gbin, "move", "fn eat(take x: i64) -> i64 { x }\nfn f() { let a = 5; let _ = eat(take a); println(a) }", "use_after_move")
    assert check_must_fail(gbin, "must", "must fn token() -> i64 { 1 }\nfn f() { token() }", "unused_must")
    assert check_must_fail(gbin, "escape", "fn bad() -> ref i64 { let x = 1; let &r = x; return r }", "dangling_ref_escape")
    assert check_must_fail(gbin, "borrow", "fn swap(mut a: i64, mut b: i64) {}\nfn f() { var x = 1; swap(mut x, mut x) }", "conflicting_mut_borrow")
    assert check_must_fail(gbin, "effect", "use std.fs\nfn pure_fn() -> str { fs.read_text(\"a\") }", "unhandled_effect")
    assert check_must_fail(gbin, "unimp_fs", "fn f() -> str { fs.read_text(\"a\") }", "undefined_name")
    assert check_must_fail(gbin, "undef_var", "fn f() -> i64 { nope_var + 1 }", "undefined_name")
    assert check_must_fail(gbin, "undef_fn", "fn f() { nope_fn(1) }", "undefined_function")
    assert check_must_fail(gbin, "arity", "fn add(a: i64, b: i64) -> i64 { a + b }\nfn f() { let _ = add(1) }", "arity_mismatch")
    assert check_must_fail(gbin, "type_add", "fn f() { let _ = 1 + \"abc\" }", "type_mismatch")
    assert check_must_fail(gbin, "type_let", "fn f() { let x: i64 = \"hi\" }", "type_mismatch")
    assert check_must_fail(gbin, "bad_item", "use std.math.{does_not_exist}\nfn f() {}", "unknown_module_item")
    assert check_must_fail(gbin, "unimp_cli", "fn f() { let _ = Cli.new(\"a\", \"1\", \"d\") }", "undefined_name")
    assert check_must_fail(gbin, "unimp_map", "fn f() { let _ = HashMap.new() }", "undefined_name")
    assert check_must_fail(gbin, "unimp_re", "fn f() { let _ = Regex.compile(\"a+\") }", "undefined_name")
    assert check_must_fail(gbin, "unimp_http", "fn f() { let _ = HttpServer.new() }", "undefined_name")
    assert check_must_fail(gbin, "unimp_req_ty", "fn f(r: Request) -> Response { r }", "undefined_type")
    assert check_must_fail(gbin, "user_rt", "fn f() -> i64 { __rt.str_len(\"hi\") }", "undefined_name")
    assert check_must_fail(gbin, "regex", "fn f() { let _ = re\"[unclosed\" }", "invalid_regex")
    assert check_must_fail(gbin, "sql", "fn f(u: str) { let _ = sql\"SELECT * FROM t WHERE name='$$u'\" }", "sql_injection")
    assert check_must_fail(gbin, "void", "fn f() -> str { html { br { \"oops\" } } }", "void_html_children")
    // Issue #1 soundness regression diagnostics (active-borrow UAF & struct literal/field typing)
    assert check_must_fail(gbin, "vec_uaf", "fn f() { var v = Vec.new(); v.push(1); let &e = v[0]; v.push(2); println(e) }", "borrow_conflict")
    assert check_must_fail(gbin, "vec_uaf_mut", "fn f() { var v = Vec.new(); v.push(1); var &e = mut v[0]; v.push(2); e = 9 }", "borrow_conflict")
    assert check_must_fail(gbin, "vec_uaf_loop", "fn f() { var v = Vec.new(); v.push(1); let &e = v[0]; for k in 0..10 { println(e); v.push(k) } }", "borrow_conflict")
    assert check_must_fail(gbin, "struct_lit_ty", "struct U { pub name: str, pub n: i64 }\nfn f() { let _ = U { name: 42, n: \"abc\" } }", "type_mismatch")
    assert check_must_fail(gbin, "struct_fld_asgn", "struct U { pub name: str, pub n: i64 }\nfn f() { var u = U { name: \"ok\", n: 1 }; u.name = 42 }", "type_mismatch")
    assert check_must_fail(gbin, "struct_unk_fld", "struct U { pub name: str }\nfn f() { let _ = U { name: \"ok\", extra: 1 } }", "unknown_field")
    assert check_must_fail(gbin, "struct_miss_fld", "struct U { pub name: str, pub n: i64 }\nfn f() { let _ = U { name: \"ok\" } }", "missing_field")
    assert check_must_fail(gbin, "struct_dup_fld", "struct U { pub name: str }\nfn f() { let _ = U { name: \"a\", name: \"b\" } }", "duplicate_field")

    // Issue #8 regression diagnostics (requires contracts, embedded NUL, Vec mismatch, const_eval, traps)
    assert check_must_fail(gbin, "req_zero", "fn nz(d: i64) -> bool requires d != 0 { d != 0 }\npub fn main() -> i64 { println(nz(0)); 0 }", "precondition_violated")
    assert check_must_fail(gbin, "req_false", "fn nz(d: i64) -> bool requires 0 != 0 { d != 0 }\npub fn main() -> i64 { println(nz(3)); 0 }", "precondition_violated")
    assert check_must_fail(gbin, "req_clamp", "use std.math\npub fn main() -> i64 { println(math.clamp(5, 10, 0)); 0 }", "precondition_violated")
    assert check_must_fail(gbin, "req_mth", "struct S { x: i64 }\nimpl S { fn f(self, d: i64) -> i64 requires d != 0 { self.x / d } }\npub fn main() -> i64 { let s = S { x: 4 }; println(s.f(0)); 0 }", "precondition_violated")
    assert check_must_fail(gbin, "nul_esc", "pub fn main() -> i64 { let s = \"a\\0b\"; println(s); 0 }", "embedded_nul")
    assert check_must_fail(gbin, "nul_hex", "pub fn main() -> i64 { let s = \"a\\x00b\"; println(s); 0 }", "embedded_nul")
    assert check_must_fail(gbin, "nul_uni", "pub fn main() -> i64 { let s = \"a\\u{0}b\"; println(s); 0 }", "embedded_nul")
    assert check_must_fail(gbin, "nul_cstr", "pub fn main() -> i64 { let s = c\"a\\0b\"; println(s); 0 }", "embedded_nul")
    assert check_must_fail(gbin, "nul_interp", "pub fn main() -> i64 { let x = 1; let s = \"a\\0$${x}\"; println(s); 0 }", "embedded_nul")
    assert check_must_fail(gbin, "vec_f64_into_i64", "pub fn main() -> i64 { var a = Vec[i64].new(); a.push(1.5); 0 }", "type_mismatch")
    assert check_must_fail(gbin, "vec_mixed", "pub fn main() -> i64 { var a = Vec.new(); a.push(1); a.push(1.5); 0 }", "type_mismatch")

    // Uncalled unsatisfiable `requires` and dynamic unproved call must report 0 proved preconditions
    assert check_stdout_contains(gbin, "req_uncalled", "fn nz(d: i64) -> bool requires 0 != 0 { d != 0 }\npub fn main() -> i64 { 0 }", "0 preconditions")
    assert check_stdout_contains(gbin, "req_dyn_0", "fn z() -> i64 { 0 }\nfn nz(d: i64) -> bool requires d != 0 { d != 0 }\npub fn main() -> i64 { println(nz(z())); 0 }", "0 preconditions")
    assert check_stdout_contains(gbin, "req_ok_1", "fn nz(d: i64) -> bool requires d != 0 { d != 0 }\npub fn main() -> i64 { println(nz(3)); 0 }", "1 preconditions")

    // Unsupported const/static initializers must fail compilation instead of silently returning 0
    assert build_must_fail(gbin, "const_div0", "const BAD: i64 = 1 / 0\npub fn main() -> i64 { println(BAD); 0 }", "const_eval")
    assert build_must_fail(gbin, "const_impure", "fn rt() -> i64 { println(\"hi\"); 1 }\nconst BAD: i64 = rt()\npub fn main() -> i64 { println(BAD); 0 }", "const_eval")

    // Dynamic and indirect `requires` violations must trap at runtime; `--checked-arith` must trap on u8/u64 overflow
    assert build_run_must_trap(gbin, "req_dyn_trap", "fn z() -> i64 { 0 }\nfn nz(d: i64) -> bool requires d != 0 { d != 0 }\npub fn main() -> i64 { println(nz(z())); 0 }", false, "precondition_failed")
    assert build_run_must_trap(gbin, "req_ind_trap", "fn nz(d: i64) -> bool requires d != 0 { d != 0 }\npub fn main() -> i64 { let f: fn(i64) -> bool = nz; println(f(0)); 0 }", false, "precondition_failed")
    assert build_run_must_trap(gbin, "u8_ovf_trap", "pub fn main() -> i64 { let a: u8 = 255; let b: u8 = 1; let c: u8 = a + b; println(c as i64); 0 }", true, "overflow")
    assert build_run_must_trap(gbin, "u64_ovf_trap", "pub fn main() -> i64 { let a: u64 = 0xFFFFFFFFFFFFFFFF; let b: u64 = 1; let c: u64 = a + b; println(c as i64); 0 }", true, "overflow")
}

fn check_stdout_contains(grace_bin: str, tag: str, src: str, needle: str) -> bool with fs.Read + fs.Write {
    let fpath = fs.path_join(sys.temp_dir(), str.concat("grace_chk_", str.concat(tag, ".grace")))
    let _ = fs.write_text(fpath, src)
    var argv = StrVec.with_capacity(3)
    argv.push(grace_bin)
    argv.push("check")
    argv.push(fpath)
    let rc = sys.exec_capture(argv)
    let out = sys.last_stdout()
    let _ = fs.remove(fpath)
    rc == 0 && str.contains(out, needle)
}

fn build_must_fail(grace_bin: str, tag: str, src: str, expected_code: str) -> bool with fs.Read + fs.Write {
    let fpath = fs.path_join(sys.temp_dir(), str.concat("grace_bfail_", str.concat(tag, ".grace")))
    let opath = fs.path_join(sys.temp_dir(), str.concat("grace_bfail_", tag))
    let _ = fs.write_text(fpath, src)
    var argv = StrVec.with_capacity(6)
    argv.push(grace_bin)
    argv.push("build")
    argv.push(fpath)
    argv.push("-O0")
    argv.push("-o")
    argv.push(opath)
    let rc = sys.exec_capture(argv)
    let err = sys.last_stderr()
    let _ = fs.remove(fpath)
    let _ = fs.remove(opath)
    rc != 0 && str.contains(err, expected_code)
}

fn build_run_must_trap(grace_bin: str, tag: str, src: str, checked: bool, expected_trap: str) -> bool with fs.Read + fs.Write {
    let fpath = fs.path_join(sys.temp_dir(), str.concat("grace_trap_", str.concat(tag, ".grace")))
    let opath = fs.path_join(sys.temp_dir(), str.concat("grace_trap_", tag))
    let _ = fs.write_text(fpath, src)
    var argv = StrVec.with_capacity(7)
    argv.push(grace_bin)
    argv.push("build")
    argv.push(fpath)
    argv.push("-O0")
    if checked { argv.push("--checked-arith") }
    argv.push("-o")
    argv.push(opath)
    let brc = sys.exec_capture(argv)
    let _ = fs.remove(fpath)
    if brc != 0 {
        let _ = fs.remove(opath)
        return false
    }
    var rargv = StrVec.with_capacity(1)
    rargv.push(opath)
    let rrc = sys.exec_capture(rargv)
    let err = sys.last_stderr()
    let _ = fs.remove(opath)
    rrc != 0 && str.contains(err, expected_trap)
}

test "issue #8: comptime/const/static eval, unsigned & narrow ints, f64/f32 indirect calls, nested tuples, Vec inference" {
    // 1. Constant evaluation & static initialization
    assert CT_ENABLED
    assert CT_N == 49
    assert CT_FACT6 == 720
    assert CT_ANSWER == 42
    assert CT_LOOP_SUM == 55
    assert CT_NAME == "abcd"
    assert g_ct_greet == "hi!"
    assert g_ct_rate == 1.0
    g_ct_rate += 0.5
    assert g_ct_rate == 1.5
    let m_ct = match "abcd" {
        CT_NAME => true,
        _ => false,
    }
    assert m_ct

    // 2. Satisfied `requires` contract
    assert issue8_is_nonzero(3)

    // 3. Unsigned u64 comparisons, division, remainder, and logical shift
    let ux: u64 = 0x8000000000000000
    let uy: u64 = 2
    assert(ux > uy && uy < ux && ux >= uy && uy <= ux)
    assert(((ux / uy) as i64) == 4611686018427387904)
    assert(((ux >> 1) as i64) == 4611686018427387904)
    assert(((ux % 3) as i64) == 2)
    var ux_mut: u64 = 0x8000000000000000
    ux_mut /= 2
    assert((ux_mut as i64) == 4611686018427387904)
    ux_mut = 0x8000000000000000
    ux_mut >>= 1
    assert((ux_mut as i64) == 4611686018427387904)

    // 4. Narrow integer widths wrap cleanly within range in default mode
    let a8: u8 = 255
    let b8: u8 = 1
    let c8: u8 = a8 + b8
    assert((c8 as i64) == 0)
    let d8: u8 = (0 as u8) - (1 as u8)
    assert((d8 as i64) == 255)
    let s8: i8 = (127 as i8) + (1 as i8)
    assert((s8 as i64) == -128)
    let u16v: u16 = (65535 as u16) + (1 as u16)
    assert((u16v as i64) == 0)
    let i16v: i16 = (32767 as i16) + (1 as i16)
    assert((i16v as i64) == -32768)
    let u32v: u32 = (0xFFFFFFFF as u32) + (1 as u32)
    assert((u32v as i64) == 0)
    let i32v: i32 = (0x7FFFFFFF as i32) + (1 as i32)
    assert((i32v as i64) == -2147483648)
    let big_u8: i64 = 256
    assert(issue8_take_u8(big_u8) == 0)
    assert((issue8_ret_u8(257) as i64) == 1)
    assert('\0' == 0 && b'\0' == 0)

    // 5. Indirect calls returning f64/f32, closures, fn refs, and f32 formatting
    let offset: f64 = 0.5
    let f_ann: fn(f64) -> f64 = |x: f64| x + offset
    let f_inf = |x: f64| x + offset
    let f_ref: fn(f64) -> f64 = issue8_plus_f64
    let f_ref_inf = issue8_plus_f64
    let f_32: fn(f32) -> f32 = issue8_plus_f32
    assert(f_ann(2.0) == 2.5)
    assert(f_inf(2.0) == 2.5)
    assert(f_ref(2.0) == 2.5)
    assert(f_ref_inf(2.0) == 2.5)
    assert(f_32(1.5) == 2.5)
    let tf: (i64, fn(f64) -> f64) = (1, issue8_plus_f64)
    assert((tf.1)(2.0) == 2.5)
    let x32: f32 = 1.5
    assert(str.eq("${issue8_plus_f32(x32)}", "2.5"))

    // 6. Nested tuple destructuring, chained projection, and match arms
    let (inner, last) = issue8_pair(3)
    assert(inner.0 == 3 && inner.1 == 1.5 && last == 5)
    let dt = issue8_deep()
    assert(((dt.0).0).1 == 1.5 && dt.1 == 3.25)
    let ((p_in, flag), tail) = issue8_deep()
    assert(p_in.0 == 7 && p_in.1 == 1.5 && flag && tail == 3.25)
    let mv = match issue8_deep() {
        (((a, b), true), c) => b + c,
        _ => 0.0,
    }
    assert(mv == 4.75)

    // 7. Bare Vec.new() infers f64 element type from push
    var va = Vec.new()
    va.push(1.5)
    va.push(2.5)
    var vb = Vec[f64].new()
    vb.push(1.5)
    vb.push(2.5)
    assert((va[0] + va[1]) == 4.0 && (vb[0] + vb[1]) == 4.0)
    let vh = issue8_make_f64_vec()
    assert((vh[0] + vh[1]) == 4.0)
}

test "embedded_std_names stays in sync with embedded_std_source and std/*.grace" {
    let names = embedded_std_names()
    assert(names.len() > 0)
    var seen = StrMap.with_capacity(names.len() * 2)
    var i: i64 = 0
    while i < names.len() {
        let name = names.get(i)
        assert(str.len(name) > 0)
        assert(!seen.contains(name))
        seen.insert(name, 1)
        assert(embedded_has_std(name))
        assert(str.len(embedded_std_source(name)) > 0)
        i += 1
    }
    if fs.is_dir("std") {
        let entries = fs.list_dir("std")
        var std_count: i64 = 0
        var j: i64 = 0
        while j < entries.len() {
            let entry = entries.get(j)
            if str.ends_with(entry, ".grace") {
                let stem = str.slice(entry, 0, str.len(entry) - 6)
                assert(embedded_has_std(stem))
                assert(seen.contains(stem))
                std_count += 1
            }
            j += 1
        }
        assert(std_count == names.len())
    }
}
