// compiler/opt_check.grace — `grace opt-check`: does the optimizer keep the program's meaning?
//
// Every function of the given file whose parameters can be made up from nothing is called with
// generated arguments, once in an unoptimized and once in an optimized build. Results, changed
// arguments, printed output and traps have to be the same. This checks the output of the whole
// back half of the compiler (MIR passes, register allocation, instruction selection) on the
// user's own code. It is testing, not proof: it can only find a difference on inputs it tried.
//
//   1. Parse the file and write a driver in Grace: a generator and a digest per type, and one
//      function per checked function. It is appended to the source, so private items are in reach.
//   2. Build that at -O0 and at --release (without fused multiply-add, which changes rounding). A line the checker rejects (ownership rules we did not
//      foresee) is dropped and the build repeated.
//   3. Run both in a child process that cannot do anything but compute: a seccomp filter kills it
//      on any system call other than memory management, writing to stdout / stderr and exiting.
//      Calling somebody's `delete(path: str)` with random strings is therefore harmless.

use std.str
use std.io
use std.fs
use std.sys
use compiler.ast.*
use compiler.parser.parse_single_file
use compiler.native.{native_compile, native_tmp}
use compiler.native_target.native_host
use compiler.mir_opt.g_opt_no_fma

const OC_TEST: str = "grace opt-check driver"
const OC_MARK: str = "@@opt-check input "
const OC_DONE: str = "@@opt-check done "
const OC_MAX_BAD: i64 = 12    // calls of one function that do not return, each costs a process
const OC_MAX_TRIES: i64 = 4   // differences to confirm per function
const OC_MAX_ROUNDS: i64 = 20 // builds while dropping generated code the checker rejects

// Type classes the driver can generate and digest
const OT_INT: i64    = 1
const OT_BOOL: i64   = 2
const OT_STR: i64    = 3
const OT_BYTES: i64  = 4
const OT_VEC: i64    = 5
const OT_OPT: i64    = 6
const OT_TUPLE: i64  = 7
const OT_STRUCT: i64 = 8
const OT_ENUM: i64   = 9
const OT_STRVEC: i64 = 10
const OT_FLOAT: i64  = 11

// Generated lines the compiler did not accept, by `OptCheck.line_name`
static mut g_oc_bad: StrVec = 0

fn oc_is_bad(name: str) -> bool {
    for b in g_oc_bad { if b == name { return true } }
    false
}

struct OptCheck {
    root: i64,
    src: str,
    only: str,
    // distinct types, by source text; `ty_ok` is 0 while being built or when unsupported
    ty_text: StrVec,
    ty_kind: Vec[i64],
    ty_node: Vec[i64],
    ty_ok: Vec[i64],
    ty_subs: StrVec, // space separated ids of the component types
    fns: Vec[i64],   // NK_FN nodes
    owner: StrVec,   // impl target, or ""
    skipped: i64,
    lines: StrVec,
    line_name: StrVec,
}

// The fixed part of the driver. `__o_r` is an LCG; integers are mostly small or near a power of
// two, lengths are mostly short but sometimes long enough for the vectorized loops.
const OC_PRELUDE: str = r#"
use __sys
use __mem
use std.sys as __o_sys
use std.math as __o_math
static mut __o_s: i64 = 0
static mut __o_h: i64 = 0
@noinline fn __o_r() -> i64 { __o_s = __o_s * 6364136223846793005 + 1442695040888963407; (__o_s >> 29) & 0xFFFFFFFF }
@noinline fn __o_mix(v: i64) { __o_h = (__o_h ^ v) * 0x100000001B3; __o_h = __o_h ^ ((__o_h >> 31) & 0x1FFFFFFFF) }
@noinline fn __o_int() -> i64 { let k = __o_r() % 16; if k < 7 { return __o_r() % 12 }; if k < 9 { return __o_r() % 100 }; if k == 9 { return 0 - __o_r() % 10 }; if k == 10 { return (1 << (__o_r() % 64)) - __o_r() % 3 }; if k == 11 { return 0 - (1 << (__o_r() % 64)) }; if k == 12 { return __o_r() % 70000 }; (__o_r() << 32) ^ __o_r() }
@noinline fn __o_flt() -> f64 { let k = __o_r() % 16; if k < 6 { return ((__o_r() % 2001 - 1000) as f64) / 8.0 }; if k < 9 { return (__o_r() % 100) as f64 }; if k == 9 { return 0.0 - 0.0 }; if k == 10 { return __o_math.f64_from_bits(0x7FF0000000000000 | (__o_r() % 2 << 63)) }; if k == 11 { return __o_math.f64_from_bits(0x7FF8000000000000) }; if k == 12 { return __o_math.f64_from_bits((__o_r() << 32) ^ __o_r()) }; (__o_r() as f64) / 3.0e9 }
@noinline fn __o_hf(x: f64) { __o_mix(if x != x { 1 } else { __o_math.f64_to_bits(x) }) }
@noinline fn __o_len() -> i64 { let k = __o_r() % 10; if k == 0 { return 0 }; if k < 7 { return __o_r() % 9 }; if k < 9 { return __o_r() % 40 }; __o_r() % 200 }
@noinline fn __o_bytes() -> Bytes { var b = Bytes.new(); let n = __o_len(); let m = __o_r() % 3; for _i in 0..n { b.push(if m == 0 { 97 + __o_r() % 3 } else if m == 1 { 32 + __o_r() % 95 } else { 48 + __o_r() % 10 }) }; b }
@noinline fn __o_str() -> str { __o_bytes().to_str() }
@noinline fn __o_hb(b: Bytes) { __o_mix(b.len()); for _i in 0..b.len() { __o_mix(b[_i] as i64) } }
@noinline fn __o_hs(s: str) { __o_hb(Bytes.from_str(s)) }
fn __o_bpf(b: Bytes, i: i64, code: i64, jt: i64, jf: i64, k: i64) { __mem.store_i64(__mem.load_i64(b as i64, 0), i * 8, code | (jt << 16) | (jf << 24) | (k << 32)) }
fn __o_clock() { var t = Bytes.zeroed(32); let tp = __mem.load_i64(t as i64, 0); __mem.store_i64(tp, 24, 100000); let _ = __sys.call3(if __o_arm() { 103 } else { 38 }, 1, tp, 0) }
fn __o_confine(stack: i64) -> bool { let arm = __o_arm(); var lim = Bytes.zeroed(16); let lp = __mem.load_i64(lim as i64, 0); let pr = if arm { 261 } else { 302 }; __mem.store_i64(lp, 0, 0); __mem.store_i64(lp, 8, 0); let _ = __sys.call4(pr, 0, 4, lp, 0); __mem.store_i64(lp, 0, 1); __mem.store_i64(lp, 8, 2); let _ = __sys.call4(pr, 0, 0, lp, 0); __mem.store_i64(lp, 0, 536870912); __mem.store_i64(lp, 8, 536870912); let _ = __sys.call4(pr, 0, 9, lp, 0); let _ = __sys.call4(pr, 0, 3, 0, lp); __mem.store_i64(lp, 0, stack << 20); let _ = __sys.call4(pr, 0, 3, lp, 0); let ok = if arm { [93, 94, 103, 113, 124, 132, 134, 135, 139, 214, 215, 216, 222, 226, 233] } else { [9, 10, 11, 12, 13, 14, 15, 24, 25, 28, 38, 60, 131, 228, 231] }; var p = Bytes.zeroed(512); __o_bpf(p, 0, 0x20, 0, 0, 4); __o_bpf(p, 1, 0x15, 1, 0, if arm { 0xC00000B7 } else { 0xC000003E }); __o_bpf(p, 2, 0x06, 0, 0, 0x80000000); __o_bpf(p, 3, 0x20, 0, 0, 0); var n: i64 = 4; for nr in ok { __o_bpf(p, n, 0x15, 0, 1, nr); __o_bpf(p, n + 1, 0x06, 0, 0, 0x7FFF0000); n += 2 }; __o_bpf(p, n, 0x15, 1, 0, if arm { 64 } else { 1 }); __o_bpf(p, n + 1, 0x06, 0, 0, 0x80000000); __o_bpf(p, n + 2, 0x20, 0, 0, 16); __o_bpf(p, n + 3, 0x25, 1, 0, 2); __o_bpf(p, n + 4, 0x06, 0, 0, 0x7FFF0000); __o_bpf(p, n + 5, 0x06, 0, 0, 0x80000000); n += 6; var h = Bytes.zeroed(16); let hp = __mem.load_i64(h as i64, 0); __mem.store_i64(hp, 0, n); __mem.store_i64(hp, 8, __mem.load_i64(p as i64, 0)); let pc = if arm { 167 } else { 157 }; if __sys.call5(pc, 4, 0, 0, 0, 0) != 0 || __sys.call5(pc, 38, 1, 0, 0, 0) != 0 { return false }; __sys.call3(pc, 22, 2, hp) == 0 }
"#

fn oc_type_name(n: i64) -> str {
    if n < 0 || g_n_kind[n] != NK_TY_PATH { return "" }
    sym_str(g_n_sym0[n])
}

fn oc_node_text(c: OptCheck, n: i64) -> str { str.trim(str.slice(c.src, g_n_start[n], g_n_end[n])) }

// Non-generic struct / enum / alias declared in the file itself
fn oc_find_decl(c: OptCheck, name: str) -> i64 {
    for i in 0..ast_clen(c.root) {
        let it = ast_child(c.root, i)
        let k: i64 = g_n_kind[it]
        if (k == NK_STRUCT || k == NK_ENUM || k == NK_TYPE_ALIAS) && str.eq(sym_str(g_n_sym0[it]), name) { return it }
    }
    -1
}

fn oc_is_int(s: str) -> bool {
    s == "i64" || s == "i32" || s == "i16" || s == "i8" || s == "u64" || s == "u32" || s == "u16" || s == "u8"
}

// Id of the type written at node `n`, -1 when the driver cannot make values of it
fn oc_type(mut c: OptCheck, n: i64, depth: i64) -> i64 {
    if n < 0 || depth > 6 { return -1 }
    let text = oc_node_text(c, n)
    for i in 0..c.ty_text.len() {
        // A type that is still being built contains itself: no finite value to generate
        if c.ty_text.get(i) == text { return if c.ty_ok[i] != 0 { i } else { -1 } }
    }
    let id = c.ty_text.len()
    c.ty_text.push(text)
    c.ty_kind.push(0)
    c.ty_node.push(n)
    c.ty_ok.push(0)
    c.ty_subs.push("")
    if oc_is_bad("type " + text) { return -1 }
    let k: i64 = g_n_kind[n]
    var kind: i64 = 0
    var subs = ""
    if k == NK_TY_OPT {
        kind = OT_OPT
        let s = oc_type(mut c, g_n_i0[n], depth + 1)
        if s < 0 { return -1 }
        subs = str.from_i64(s)
    } else if k == NK_TY_TUPLE {
        kind = OT_TUPLE
        for i in 0..ast_clen(n) {
            let s = oc_type(mut c, ast_child(n, i), depth + 1)
            if s < 0 { return -1 }
            subs = subs + (if i > 0 { " " } else { "" }) + str.from_i64(s)
        }
        if ast_clen(n) < 2 { return -1 }
    } else if k == NK_TY_PATH {
        let name = oc_type_name(n)
        let args = ast_clen(n)
        let decl = oc_find_decl(c, name)
        if decl >= 0 {
            c.ty_node[id] = decl
            if args > 0 || !oc_plain_decl(c, decl) { return -1 }
            if g_n_kind[decl] == NK_TYPE_ALIAS { return -1 }
            kind = if g_n_kind[decl] == NK_STRUCT { OT_STRUCT } else { OT_ENUM }
            for i in 0..ast_clen(decl) {
                let ch = ast_child(decl, i)
                if kind == OT_STRUCT {
                    if g_n_kind[ch] != NK_FIELD { continue }
                    let s = oc_type(mut c, g_n_i0[ch], depth + 1)
                    if s < 0 { return -1 }
                    subs = subs + " " + str.from_i64(s)
                } else if g_n_kind[ch] == NK_VARIANT {
                    for j in 0..ast_clen(ch) {
                        let s = oc_type(mut c, g_n_i0[ast_child(ch, j)], depth + 1)
                        if s < 0 { return -1 }
                        subs = subs + " " + str.from_i64(s)
                    }
                }
            }
        }
        else if oc_is_int(name) { kind = OT_INT }
        else if name == "f64" || name == "f32" { kind = OT_FLOAT }
        else if name == "bool" { kind = OT_BOOL }
        else if name == "str" { kind = OT_STR }
        else if name == "Bytes" { kind = OT_BYTES }
        else if name == "StrVec" { kind = OT_STRVEC }
        else if (name == "Vec" || name == "Option") && args == 1 {
            kind = if name == "Vec" { OT_VEC } else { OT_OPT }
            let s = oc_type(mut c, ast_child(n, 0), depth + 1)
            if s < 0 { return -1 }
            subs = str.from_i64(s)
        }
    }
    if kind == 0 { return -1 }
    c.ty_kind[id] = kind
    c.ty_subs.set(id, str.trim(subs))
    c.ty_ok[id] = 1
    oc_emit_type(mut c, id)
    id
}

// Declarations with type parameters, or with a destructor we would have to satisfy, are left out
fn oc_plain_decl(c: OptCheck, decl: i64) -> bool {
    let head = str.slice(c.src, g_n_start[decl], g_n_end[decl])
    let name = sym_str(g_n_sym0[decl])
    let at = str.find(head, name)
    if at < 0 { return false }
    let rest = str.trim(str.slice(head, at + str.len(name), str.len(head)))
    !str.starts_with(rest, "[") && !str.starts_with(rest, "<")
}

fn oc_line(mut c: OptCheck, name: str, text: str) {
    c.lines.push(text)
    c.line_name.push(name)
}

fn oc_gen(id: str) -> str { "__o_g" + id + "()" }

fn oc_emit_type(mut c: OptCheck, id: i64) {
    let t = c.ty_text.get(id)
    let k: i64 = c.ty_kind[id]
    let n: i64 = c.ty_node[id]
    let subs = str.split(c.ty_subs.get(id), " ")
    let s0 = if subs.len() > 0 { subs.get(0) } else { "" }
    var g = ""
    var d = ""
    if k == OT_INT { g = "__o_int() as " + t; d = "__o_mix(x as i64)" }
    else if k == OT_FLOAT { g = "__o_flt() as " + t; d = "__o_hf(x as f64)" }
    else if k == OT_BOOL { g = "__o_r() % 2 == 1"; d = "__o_mix(if x { 1 } else { 0 })" }
    else if k == OT_STR { g = "__o_str()"; d = "__o_hs(x)" }
    else if k == OT_BYTES { g = "__o_bytes()"; d = "__o_hb(x)" }
    else if k == OT_STRVEC {
        g = "var v = StrVec.new(); for _i in 0..__o_r() % 6 { v.push(__o_str()) }; v"
        d = "__o_mix(x.len()); for _i in 0..x.len() { __o_hs(x.get(_i)) }"
    } else if k == OT_VEC {
        g = "var v: " + t + " = Vec.new(); let n = __o_len(); for _i in 0..n { v.push(" + oc_gen(s0) + ") }; v"
        d = "__o_mix(x.len()); for _i in 0..x.len() { __o_d" + s0 + "(x[_i]) }"
    } else if k == OT_OPT {
        // `T?` is Option[T] as well
        let o = if g_n_kind[n] == NK_TY_OPT { "Option[" + c.ty_text.get(str.parse_i64_or(s0, 0)) + "]" } else { t }
        g = "if __o_r() % 3 == 0 { " + o + ".None } else { " + o + ".Some(" + oc_gen(s0) + ") }"
        d = "match x { .Some(y) => { __o_mix(1); __o_d" + s0 + "(y) }, .None => { __o_mix(0) } }"
    } else if k == OT_TUPLE {
        for i in 0..subs.len() {
            g = g + (if i > 0 { ", " } else { "(" }) + oc_gen(subs.get(i))
            d = d + "__o_d" + subs.get(i) + "(x." + str.from_i64(i) + "); "
        }
        g = g + ")"
    } else if k == OT_STRUCT {
        g = t + " { "
        var at: i64 = 0
        for i in 0..ast_clen(n) {
            let f = ast_child(n, i)
            if g_n_kind[f] != NK_FIELD { continue }
            let fnm = sym_str(g_n_sym0[f])
            g = g + (if at > 0 { ", " } else { "" }) + fnm + ": " + oc_gen(subs.get(at))
            d = d + "__o_d" + subs.get(at) + "(x." + fnm + "); "
            at += 1
        }
        g = g + " }"
    } else if k == OT_ENUM {
        var at: i64 = 0
        var nv: i64 = 0
        for i in 0..ast_clen(n) { if g_n_kind[ast_child(n, i)] == NK_VARIANT { nv += 1 } }
        g = "let k = __o_r() % " + str.from_i64(nv) + "; "
        d = "match x { "
        var vi: i64 = 0
        for i in 0..ast_clen(n) {
            let v = ast_child(n, i)
            if g_n_kind[v] != NK_VARIANT { continue }
            let vn = sym_str(g_n_sym0[v])
            var make = ""
            var pat = ""
            var body = "__o_mix(" + str.from_i64(vi) + "); "
            for j in 0..ast_clen(v) {
                make = make + (if j > 0 { ", " } else { "" }) + oc_gen(subs.get(at))
                pat = pat + (if j > 0 { ", " } else { "" }) + "y" + str.from_i64(j)
                body = body + "__o_d" + subs.get(at) + "(y" + str.from_i64(j) + "); "
                at += 1
            }
            if ast_clen(v) > 0 { make = "(" + make + ")"; pat = "(" + pat + ")" }
            let value = t + "." + vn + make
            g = g + (if vi + 1 < nv { "if k == " + str.from_i64(vi) + " { return " + value + " }; " } else { value })
            d = d + "." + vn + pat + " => { " + body + "}, "
            vi += 1
        }
        d = d + "}"
    }
    let ids = str.from_i64(id)
    oc_line(mut c, "type " + t, "@noinline fn __o_g" + ids + "() -> " + t + " { " + g + " }")
    oc_line(mut c, "type " + t, "@noinline fn __o_d" + ids + "(x: " + t + ") { " + d + " }")
}

// Queue one function if we can call it; the driver line is named after its index in `fns`
fn oc_function(mut c: OptCheck, f: i64, owner: str) {
    let name = sym_str(g_n_sym0[f])
    if g_n_i2[f] < 0 || (g_n_i0[f] & (FN_COMPTIME | FN_EXTERN | FN_SERVER | FN_VARIADIC | FN_C_ABI)) != 0 || name == "main" || str.starts_with(name, "__") { c.skipped += 1; return }
    if str.len(c.only) > 0 && !str.contains(if str.len(owner) > 0 { owner + "." + name } else { name }, c.only) { return }
    let id = str.from_i64(c.fns.len())
    if oc_is_bad(owner + "." + name) { c.skipped += 1; return }
    // Type parameters sit between the name and the parameter list
    let text = str.slice(c.src, g_n_start[f], g_n_end[f])
    let at = str.find(text, "fn " + name)
    if at < 0 || str.byte_at(text + " ", at + 3 + str.len(name)) != 40 { c.skipped += 1; return }
    var make = ""
    var args = ""
    var after = ""
    var call = if str.len(owner) > 0 { owner + "." + name } else { name }
    var np: i64 = 0
    for i in 0..ast_clen(f) {
        let p = ast_child(f, i)
        let k: i64 = g_n_kind[p]
        if k == NK_CLAUSE_REQ || k == NK_CLAUSE_ENS { continue }
        if k != NK_PARAM { c.skipped += 1; return } // effects need a handler
        let pi = str.from_i64(i)
        var ty = -1
        if g_n_i2[p] != 0 {
            ty = oc_named_type(mut c, owner)
        } else {
            var tn: i64 = g_n_i1[p]
            if tn >= 0 && g_n_kind[tn] == NK_TY_REF { tn = g_n_i1[tn] }
            ty = oc_type(mut c, tn, 0)
        }
        if ty < 0 { c.skipped += 1; return }
        let md: i64 = g_n_i0[p]
        make = make + "var a" + pi + " = __o_g" + str.from_i64(ty) + "(); "
        if g_n_i2[p] != 0 { call = "a" + pi + "." + name }
        else {
            args = args + (if np > 0 { ", " } else { "" }) + (if md == PM_MUT { "mut " } else if md == PM_TAKE { "take " } else { "" }) + "a" + pi
            np += 1
        }
        if md != PM_TAKE { after = after + "; __o_d" + str.from_i64(ty) + "(a" + pi + ")" }
    }
    var rn: i64 = g_n_i1[f]
    if rn >= 0 && g_n_kind[rn] == NK_TY_REF { rn = g_n_i1[rn] }
    var result = call + "(" + args + ")"
    if g_n_i3[f] >= 0 { result = "(" + result + ") catch { __o_mix(77); return }" }
    if rn >= 0 && g_n_kind[rn] != NK_TY_UNIT {
        let rt = oc_type(mut c, rn, 0)
        if rt < 0 { c.skipped += 1; return }
        result = "let r = " + result + "; __o_d" + str.from_i64(rt) + "(r)"
    }
    // Inputs depend on the name, not the position, so that `-k` repeats them
    var salt: i64 = 7
    for b in Bytes.from_str(owner + "." + name) { salt = (salt * 31 + b as i64) % 1000003 }
    oc_line(mut c, owner + "." + name, "@noinline fn __o_f" + id + "() { __o_s += " + str.from_i64(salt * 104729) + "; " + make + result + after + " }")
    c.fns.push(f)
    c.owner.push(owner)
}

// `self`: the type is only ever written as a name
fn oc_named_type(mut c: OptCheck, name: str) -> i64 {
    for i in 0..c.ty_text.len() { if c.ty_text.get(i) == name { return if c.ty_ok[i] != 0 { i } else { -1 } } }
    // Borrow a type node that says the same thing, if any function mentions the type by name
    for n in 0..g_n_kind.len() {
        if g_n_kind[n] == NK_TY_PATH && ast_clen(n) == 0 && oc_type_name(n) == name && oc_node_text(c, n) == name { return oc_type(mut c, n, 0) }
    }
    -1
}

fn oc_collect(path: str, take src: str, take only: str) -> OptCheck {
    let root = parse_single_file(path, src)
    var c = OptCheck {
        root: root, src: src, only: only,
        ty_text: StrVec.new(), ty_kind: Vec.new(), ty_node: Vec.new(), ty_ok: Vec.new(), ty_subs: StrVec.new(),
        fns: Vec.new(), owner: StrVec.new(), skipped: 0, lines: StrVec.new(), line_name: StrVec.new(),
    }
    if diag_error_count() > 0 { return c }
    for i in 0..ast_clen(root) {
        let it = ast_child(root, i)
        if g_n_kind[it] == NK_FN { oc_function(mut c, it, "") }
        else if g_n_kind[it] == NK_IMPL && g_n_sym1[it] <= 0 {
            let owner = sym_str(g_n_sym0[it])
            let d = oc_find_decl(c, owner)
            for j in 0..ast_clen(it) {
                if g_n_kind[ast_child(it, j)] != NK_FN { continue }
                if d >= 0 && oc_plain_decl(c, d) { oc_function(mut c, ast_child(it, j), owner) } else { c.skipped += 1 }
            }
        }
    }
    c
}

// The driver text, and the number of its first per-function line
struct OcSource { text: str, first: i64 }

fn oc_source(c: OptCheck) -> OcSource {
    let arm = str.contains(sys.arch(), "arm") || str.contains(sys.arch(), "aarch")
    let head = c.src + OC_PRELUDE + "fn __o_arm() -> bool { " + (if arm { "true" } else { "false" }) + " }\n"
    var first: i64 = 1
    for b in Bytes.from_str(head) { if b == 10 { first += 1 } }
    var out = StrVec.new()
    out.push(head)
    for l in c.lines { out.push(l + "\n") }
    out.push("fn __o_num(i: i64) -> i64 { var v: i64 = 0; for b in Bytes.from_str(__o_sys.arg(i)) { v = v * 10 + (b as i64) - 48 }; v }\n")
    out.push("@noinline fn __o_call(k: i64) { ")
    for i in 0..c.fns.len() { out.push("if k == " + str.from_i64(i) + " { __o_f" + str.from_i64(i) + "() }; ") }
    out.push("}\n")
    out.push("test \"" + OC_TEST + "\" { let k = __o_num(1); let to = __o_num(3); assert __o_confine(__o_num(4)); for s in __o_num(2)..to { __o_s = (s + 1) * 7919; __o_h = 0; __o_clock(); println(\"" + OC_MARK + "\$s\"); __o_call(k); println(\"" + OC_DONE + "\$__o_h\") } }\n")
    OcSource { text: out.join(""), first: first }
}

// How one call ended
const OE_NONE: i64  = 0 // not run
const OE_OK: i64    = 1
const OE_TRAP: i64  = 2
const OE_CRASH: i64 = 3 // killed by a signal: bad memory access, or out of stack
const OE_LIMIT: i64 = 4 // out of time or memory
const OE_IO: i64    = 5 // tried a system call
const OE_BROKEN: i64 = 6 // the input breaks a promise made with std.hint.assume: nothing is guaranteed

struct OcRun {
    end: Vec[i64],
    text: StrVec, // printed output and digest, or the trap message
}

// Calls function `k` on inputs from..to. A call that does not return ends the process; the next
// process continues behind it.
fn oc_run(bin: str, k: i64, from: i64, to: i64, stack: i64) -> OcRun {
    var r = OcRun { end: Vec.new(), text: StrVec.new() }
    var at = from
    var bad: i64 = 0
    while at < to && bad < OC_MAX_BAD {
        var argv = StrVec.new()
        argv.push(bin)
        argv.push(str.from_i64(k))
        argv.push(str.from_i64(at))
        argv.push(str.from_i64(to))
        argv.push(str.from_i64(stack))
        let rc = sys.exec_capture(argv)
        let err = sys.last_stderr()
        let calls = str.split(sys.last_stdout(), OC_MARK)
        // calls[0] is what was printed before the first input
        for i in 1..calls.len() {
            let t = calls.get(i)
            if str.contains(t, OC_DONE) {
                r.end.push(OE_OK)
                r.text.push(t)
                at += 1
            } else {
                let trap = str.find(err, "grace trap [")
                var e = OE_CRASH
                if trap >= 0 { e = if str.contains(err, "[oom]") { OE_LIMIT } else if str.contains(err, "[assumption_failed]") { OE_BROKEN } else { OE_TRAP } }
                else if rc == 128 + 9 || rc == 128 + 24 || rc == 128 + 26 { e = OE_LIMIT }
                else if rc == 128 + 31 { e = OE_IO }
                r.end.push(e)
                r.text.push(t + (if trap >= 0 { str.slice(err, trap, str.len(err)) } else { "" }))
                at += 1
                // Running into a limit takes a tenth of a second and up
                bad += if e == OE_LIMIT { OC_MAX_BAD / 2 } else { 1 }
            }
        }
        if calls.len() < 2 { break }
    }
    r
}

fn oc_end(r: OcRun, i: i64) -> i64 { if i < r.end.len() { r.end[i] } else { OE_NONE } }

// Only what both builds are obliged to agree on. Running out of time, memory or stack at -O0 says
// nothing, neither does a limit reached in the other build.
fn oc_comparable(a: i64, b: i64) -> bool {
    (a == OE_OK || a == OE_TRAP) && b != OE_NONE && b != OE_LIMIT
}

fn oc_differs(a: OcRun, b: OcRun, i: i64) -> bool {
    if !oc_comparable(oc_end(a, i), oc_end(b, i)) { return false }
    a.end[i] != b.end[i] || a.text.get(i) != b.text.get(i)
}

fn oc_describe(r: OcRun, i: i64) -> str {
    let e = oc_end(r, i)
    if e == OE_CRASH { return "crashed" }
    if e == OE_IO { return "made a system call" }
    let t = r.text.get(i)
    if e == OE_TRAP { return str.trim(str.slice(t, str.find(t, "grace trap ["), str.len(t))) }
    let printed = str.trim(str.slice(t, str.find(t, "\n"), str.find(t, OC_DONE)))
    (if str.len(printed) > 0 { "printed `" + printed + "`, " } else { "" }) + "returned, digest of result and arguments " + str.trim(str.slice(t, str.find(t, OC_DONE) + str.len(OC_DONE), str.find_from(t, "\n", str.find(t, OC_DONE))))
}

fn oc_cleanup(a: str, b: str) with fs.Write {
    let _ = fs.remove(a)
    let _ = fs.remove(b)
}

/// Check one file. `runs` inputs per function starting at `seed`; `only` restricts to functions
/// whose name contains it; `keep` is a path to save the generated driver to, or "".
/// Returns 0 when nothing differed, 1 on a difference, 2 when the file could not be checked.
pub fn opt_check_file(path: str, dir: str, runs: i64, seed: i64, only: str, keep: str) -> i64 with fs.Read + fs.Write {
    if sys.os() != "linux" { io.eprintln("error: opt-check needs the Linux system call filter (seccomp)"); return 2 }
    let src = fs.read_text(path)
    let b0 = native_tmp(dir)
    let b3 = native_tmp(dir)
    let _ = sys.set_env("GRACE_TEST_FILTER", OC_TEST)
    let _ = sys.set_env("GRACE_NO_CACHE", "1")
    defer {
        let _ = sys.unset_env("GRACE_TEST_FILTER")
        let _ = sys.unset_env("GRACE_NO_CACHE")
    }
    g_oc_bad = StrVec.new()
    var names = StrVec.new()
    var wheres = StrVec.new()
    var skipped: i64 = 0
    var full = ""
    var built = false
    for _round in 0..OC_MAX_ROUNDS {
        diag_clear()
        let c = oc_collect(path, str.concat(src, ""), str.concat(only, ""))
        if diag_error_count() > 0 { io.eprint(diag_render_all(src, path)); return 2 }
        names = StrVec.new()
        wheres = StrVec.new()
        for i in 0..c.fns.len() {
            let o = c.owner.get(i)
            names.push((if str.len(o) > 0 { o + "." } else { "" }) + sym_str(g_n_sym0[c.fns[i]]))
            wheres.push(ast_format_loc(g_n_start[c.fns[i]]))
        }
        skipped = c.skipped
        if c.fns.len() == 0 { break }
        let s = oc_source(c)
        full = s.text
        g_diag_quiet = 1
        built = native_compile(path, full, b0, 0, false, true, false, false, native_host(), "native")
        g_diag_quiet = 0
        if built { break }
        // Drop the generated lines the compiler complained about and try again
        let before = g_oc_bad.len()
        for ln in diag_error_lines(path) {
            let i = ln - s.first
            if i >= 0 && i < c.line_name.len() && !oc_is_bad(c.line_name.get(i)) { g_oc_bad.push(c.line_name.get(i)) }
        }
        if g_oc_bad.len() == before { io.eprint(diag_render_all(full, path)); return 2 }
    }
    diag_clear()
    if names.len() == 0 {
        println("$path: nothing to check, no function can be called with generated arguments")
        return 0
    }
    if built {
        g_opt_no_fma = 1
        built = native_compile(path, full, b3, 3, false, true, false, false, native_host(), "native")
        g_opt_no_fma = 0
    }
    if !built {
        oc_cleanup(b0, b3)
        io.eprintln("error: could not build the opt-check driver for $path")
        return 2
    }
    if str.len(keep) > 0 { let _ = fs.write_text(keep, full) }
    var wrong: i64 = 0
    var compared: i64 = 0
    var checked: i64 = 0
    var silent: i64 = 0
    for k in 0..names.len() {
        let a = oc_run(b0, k, seed, seed + runs, 24)
        var some = false
        for e in a.end { if e == OE_OK || e == OE_TRAP { some = true } }
        if !some { silent += 1; continue }
        let b = oc_run(b3, k, seed, seed + a.end.len(), 96)
        var here: i64 = 0
        var tries: i64 = 0
        for i in 0..a.end.len() {
            if oc_comparable(oc_end(a, i), oc_end(b, i)) { here += 1 }
            if tries >= OC_MAX_TRIES || !oc_differs(a, b, i) { continue }
            // Globals can carry over from earlier inputs, and results can depend on addresses or
            // the clock. Only a difference that a fresh process repeats is reported.
            tries += 1
            let s = seed + i
            let a1 = oc_run(b0, k, s, s + 1, 24)
            let a2 = oc_run(b0, k, s, s + 1, 24)
            let o1 = oc_run(b3, k, s, s + 1, 96)
            let o2 = oc_run(b3, k, s, s + 1, 96)
            if oc_end(a1, 0) != oc_end(a2, 0) || a1.text.get(0) != a2.text.get(0) { continue }
            if oc_end(o1, 0) != oc_end(o2, 0) || o1.text.get(0) != o2.text.get(0) { continue }
            if !oc_differs(a1, o1, 0) { continue }
            wrong += 1
            println("MISMATCH " + names.get(k) + " (" + wheres.get(k) + ") on input " + str.from_i64(s))
            println("    -O0:       " + oc_describe(a1, 0))
            println("    --release: " + oc_describe(o1, 0))
            println("    again:     grace opt-check $path -k " + names.get(k) + " --seed " + str.from_i64(s) + " --runs 1")
            break
        }
        compared += here
        if here > 0 { checked += 1 } else { silent += 1 }
    }
    oc_cleanup(b0, b3)
    if wrong > 0 && str.contains(src, "use __mem") {
        println("note: $path reads memory through __mem. An input that breaks an assumption of that code (a length field larger than its buffer) also shows up as a mismatch")
    }
    println("$path: " + str.from_i64(checked) + " functions, " + str.from_i64(compared) + " calls compared, " + str.from_i64(wrong) + " mismatches (" + str.from_i64(skipped) + " functions cannot be generated for, " + str.from_i64(silent) + " gave nothing to compare)")
    if wrong > 0 { 1 } else { 0 }
}
