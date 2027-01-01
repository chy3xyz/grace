//! Grace v0.5.0 Wave 3 Tests:
//! - Conditional-Drop linearity propagation in generics (`Option[Must]`, `Wrapper[Must]`, `Vec[Must]`, `for take`)
//! - Caller-passed arenas (`mut arena: Arena`, `of(arena)`, `origin a`, `.alloc`, `.reset`, `.bytes_used`)
//! - Polonius early-return & mutual-exclusion branch loans
//! - Temporary `mut` holes (`take x.f` + refill `x.f = new_val`)
//! - Storable callable qualifiers (`own fn`, `ref fn of(x)`, `once fn`)
//! - Post-monomorphization generic `comptime for Type.fields(T)` reflection
//! - Extra `@derive(Ord, Hash, Display, Pack, SoA, Abi.C)`, `@tag_literal`, `@budget`, `.rodata` `re"...".is_match`

use std.prelude.{Option}
use std.str
use std.fs
use std.sys

// ---------------------------------------------------------------------------
// 1. Conditional-Drop Linearity Propagation & `for take`
// ---------------------------------------------------------------------------
must struct MustTok {
    pub id: i64,
}

impl MustTok {
    pub fn close(take self) -> i64 {
        self.id
    }
}

struct WrapMust[T] {
    pub inner: T,
}

impl[T] WrapMust[T] {
    pub fn unwrap_inner(take self) -> T {
        self.inner
    }
}

test "conditional-Drop linearity in generics and consuming for take" {
    // 1. Generic wrapper inherits linearity and unwraps cleanly
    let w = WrapMust[MustTok] { inner: MustTok { id: 10 } }
    let t = w.unwrap_inner()
    assert t.close() == 10

    // 2. Option[MustTok] inherits linearity and consumes via match
    let opt = Option[MustTok].Some(MustTok { id: 22 })
    let v = match opt {
        .Some(tok) => tok.close(),
        .None => 0,
    }
    assert v == 22

    // 3. Vec[MustTok] consumed element-by-element with `for take`
    var toks = Vec[MustTok].new()
    toks.push(MustTok { id: 3 })
    toks.push(MustTok { id: 4 })
    toks.push(MustTok { id: 5 })
    var total: i64 = 0
    for take tk in toks {
        total += tk.close()
    }
    assert total == 12
}

// ---------------------------------------------------------------------------
// 2. First-Class Caller-Passed Arenas (`mut arena: Arena`, `of(arena)`, `origin a`)
// ---------------------------------------------------------------------------
struct ANode {
    pub val: i64,
    pub tag: i64,
}

fn make_in_arena[origin a](mut arena: Arena, v: i64) -> ANode of(arena) {
    arena.alloc(ANode { val: v, tag: 7 })
}

test "first-class caller-passed arenas, reset, bytes_used, and provenance" {
    var scene = Arena.with_capacity(4096)
    let n1: ANode of(scene) = make_in_arena(mut scene, 42)
    let n2: ANode of(scene) = make_in_arena(mut scene, 100)
    assert n1.val == 42 && n1.tag == 7
    assert n2.val == 100 && n2.tag == 7
    assert scene.bytes_used() >= 32

    var frame = Arena.new()
    let f1 = frame.alloc(ANode { val: 9, tag: 1 })
    assert f1.val == 9
    assert frame.bytes_used() >= 16
    frame.reset()
    assert frame.bytes_used() == 0
    let f2 = frame.alloc(ANode { val: 88, tag: 2 })
    assert f2.val == 88 && f2.tag == 2
}

// ---------------------------------------------------------------------------
// 3. Polonius Branch Loans, Temporary `mut` Holes & Storable Callables
// ---------------------------------------------------------------------------
fn polonius_early_return(mut v: Vec[i64], flag: bool) -> i64 {
    let ref r = v
    if flag {
        // `r` is used AFTER this `if`, yet this branch unconditionally returns!
        v.push(99)
        return 99
    }
    r[0]
}

fn polonius_mutually_exclusive(mut v: Vec[i64], do_push: bool) -> i64 {
    let ref r = v
    if do_push {
        // `r` is only used in `else`, which cannot be reached from `then`!
        v.push(77)
        return v.len()
    } else {
        return r[0]
    }
}

struct StrPair {
    pub a: str,
    pub b: str,
}

fn run_own(f: own fn(i64) -> i64, x: i64) -> i64 { f(x) }
fn run_once(f: once fn(i64) -> i64, x: i64) -> i64 { f(x) }

fn make_ref_fn(base: Vec[i64]) -> ref fn(i64) -> i64 of(base) {
    |i| base[i]
}

test "Polonius branch loans, temporary mut holes, and storable callable qualifiers" {
    var v = Vec[i64].new()
    v.push(11)
    assert polonius_early_return(mut v, false) == 11
    assert polonius_early_return(mut v, true) == 99
    assert v.len() == 2
    assert polonius_mutually_exclusive(mut v, false) == 11
    assert polonius_mutually_exclusive(mut v, true) == 3

    // Temporary `mut` hole: move out `p.a`, read sibling `p.b`, refill `p.a`, then read whole `p`!
    var p = StrPair { a: "hello", b: "grace" }
    let old_a = take p.a
    let keep_b = p.b
    p.a = "world"
    assert str.eq(old_a, "hello")
    assert str.eq(keep_b, "grace")
    assert str.eq(p.a, "world") && str.eq(p.b, "grace")

    // Storable callables: own fn, ref fn of(x), once fn
    let k: i64 = 30
    let f_own: own fn(i64) -> i64 = move |x| x + k
    assert run_own(f_own, 12) == 42

    let f_once: once fn(i64) -> i64 = |x| x * 3
    assert f_once(7) == 21
    assert run_once(|x| x + 1, 9) == 10

    let rf = make_ref_fn(v)
    assert rf(0) == 11
}

// ---------------------------------------------------------------------------
// 4. Post-Mono Generic `comptime for`, Extra `@derive`, `@tag_literal`, `.rodata` Regex & `@budget`
// ---------------------------------------------------------------------------
@derive(Eq, Ord, Hash, Display, Pack, Abi.C)
struct ScoreRec {
    pub rank: i64,
    pub pts: i64,
}

@derive(SoA)
struct Particle {
    pub x: f64,
    pub y: f64,
    pub id: i64,
    pub name: str,
}

struct Rect3 {
    pub w: i64,
    pub h: i64,
    pub d: i64,
    pub label: str,
}

fn sum_i64_fields[T](val: T) -> i64 {
    var total: i64 = 0
    comptime for f in Type.fields(T) {
        comptime if f.type_name == "i64" {
            total += val.(f)
        }
    }
    total
}

@tag_literal("hex")
pub fn parse_hex_lit(raw: str) -> i64 {
    let b = Bytes.from_str(raw)
    var acc: i64 = 0
    var i: i64 = 0
    while i < b.len() {
        let c = b[i]
        var d: i64 = 0
        if c >= 48 && c <= 57 { d = c - 48 }
        else if c >= 97 && c <= 102 { d = 10 + c - 97 }
        else if c >= 65 && c <= 70 { d = 10 + c - 65 }
        acc = (acc << 4) | d
        i += 1
    }
    acc
}

@budget(max_steps: 50)
fn bounded_sum(n: i64) -> i64 {
    var s: i64 = 0
    var i: i64 = 0
    while i < n {
        s += i
        i += 1
    }
    s
}

test "post-mono generic comptime for, extra derives, SoA, @tag_literal, .rodata regex, and @budget" {
    // 1. Generic `comptime for Type.fields(T)` across two distinct structs!
    let sr = ScoreRec { rank: 3, pts: 100 }
    let r3 = Rect3 { w: 4, h: 5, d: 6, label: "box" }
    assert sum_i64_fields[ScoreRec](sr) == 103
    assert sum_i64_fields[Rect3](r3) == 15

    // 2. @derive(Eq, Ord, Hash, Display, Pack, Abi.C)
    let a = ScoreRec { rank: 1, pts: 50 }
    let b = ScoreRec { rank: 1, pts: 90 }
    let a2 = ScoreRec { rank: 1, pts: 50 }
    assert a.eq(a2)
    assert a < b
    assert b > a
    assert a <= a2
    assert a.cmp(b) == -1
    assert a.hash() == a2.hash()
    assert a.hash() != b.hash()
    assert str.contains(a.to_str(), "ScoreRec")

    // 3. @derive(SoA) synthesized ParticleSoA container
    var ps = ParticleSoA.new()
    ps.push(Particle { x: 1.5, y: 2.5, id: 10, name: "alpha" })
    ps.push(Particle { x: 3.0, y: 4.0, id: 20, name: "beta" })
    assert ps.len() == 2
    assert ps.id[0] == 10 && ps.id[1] == 20
    let p1 = ps.get(1)
    assert p1.id == 20 && str.eq(p1.name, "beta") && p1.x == 3.0

    // 4. Custom @tag_literal("hex")
    let hx = hex"dead"
    assert hx == 0xdead

    // 5. Compile-time `.rodata` precompiled regex DFA/NFA `re"...".is_match(s)`
    assert re"^[a-z]+[0-9]+$".is_match("grace050")
    assert !re"^[a-z]+[0-9]+$".is_match("123grace")
    assert !re"^[a-z]+[0-9]+$".is_match("grace")
    assert re"^(cat|dog)$".is_match("dog")
    assert !re"^(cat|dog)$".is_match("bird")
    assert re"\d{1}".is_match("a9b") || re"\d+".is_match("a9b")
    assert !re"^\d+$".is_match("abc")

    // 6. @budget(max_steps: 50) within limit
    assert bounded_sum(10) == 45
}

// ---------------------------------------------------------------------------
// 5. Negative Compile-Time & Runtime Diagnostics for Wave 3
// ---------------------------------------------------------------------------
fn must_fail_check(bin: str, tag: str, src: str, expected: str) -> bool with fs.Write {
    let p = fs.path_join(sys.temp_dir(), str.concat("grace_w3_neg_", str.concat(str.from_i64(sys.pid()), str.concat("_", str.concat(tag, ".grace")))))
    defer { let _ = fs.remove(p) }
    fs.write_text(p, src)
    var args = StrVec.new()
    args.push(bin); args.push("check"); args.push(p)
    let _ = sys.exec_capture(args)
    let out = str.concat(sys.last_stdout(), sys.last_stderr())
    str.contains(out, expected)
}

test "negative diagnostics for Wave 3 (linear Vec, arena escape, mut holes, callables, @budget trap)" {
    let eb = sys.env("GRACE_TEST_BIN")
    let bin = if str.len(eb) > 0 { eb } else { "./build/grace" }

    // 1. Vec[MustTok].clear() rejected with cannot_drop_must
    assert must_fail_check(bin, "vec_clear_must",
        "must struct M { pub x: i64 }\nfn main() {\n    var v = Vec[M].new()\n    v.push(M { x: 1 })\n    v.clear()\n}\n",
        "cannot_drop_must")

    // 2. Unconsumed Vec[MustTok] rejected with unconsumed_must
    assert must_fail_check(bin, "vec_drop_must",
        "must struct M { pub x: i64 }\nfn main() {\n    var v = Vec[M].new()\n    v.push(M { x: 1 })\n}\n",
        "unconsumed_must")

    // 3. Returning local arena allocation rejected with dangling_ref_escape
    assert must_fail_check(bin, "arena_escape",
        "struct N { pub x: i64 }\nfn bad() -> N {\n    var a = Arena.new()\n    a.alloc(N { x: 1 })\n}\nfn main() {}\n",
        "dangling_ref_escape")

    // 4. Returning wrong arena parameter rejected with provenance_mismatch
    assert must_fail_check(bin, "arena_mismatch",
        "struct N { pub x: i64 }\nfn bad(mut scene: Arena, mut frame: Arena) -> N of(scene) {\n    frame.alloc(N { x: 1 })\n}\nfn main() {}\n",
        "provenance_mismatch")

    // 5. Unrefilled temporary mut hole on `mut` borrow param rejected with partial_move_hole
    assert must_fail_check(bin, "hole_exit",
        "struct P { pub a: str, pub b: str }\nfn leak_hole(mut p: P) {\n    let _ = take p.a\n}\nfn main() { var p = P { a: \"x\", b: \"y\" }; leak_hole(mut p) }\n",
        "partial_move_hole")

    // 6. Reading moved-out field hole rejected with use_after_move
    assert must_fail_check(bin, "hole_read",
        "struct P { pub a: str, pub b: str }\nfn main() {\n    var p = P { a: \"x\", b: \"y\" }\n    let _ = take p.a\n    let _ = p.a\n    p.a = \"z\"\n}\n",
        "use_after_move")

    // 7. `own fn` borrowing outer local without `move` rejected with own_fn_borrows_local
    assert must_fail_check(bin, "own_fn_borrow",
        "fn main() {\n    let s = Vec[i64].new()\n    let f: own fn(i64) -> i64 = |i| s[i]\n    let _ = f(0)\n}\n",
        "own_fn_borrows_local")

    // 8. Calling `once fn` twice rejected with use_after_move
    assert must_fail_check(bin, "once_fn_twice",
        "fn main() {\n    let f: once fn(i64) -> i64 = |x| x + 1\n    let _ = f(1)\n    let _ = f(2)\n}\n",
        "use_after_move")

    // 9. @budget(max_steps: 5) traps at runtime when loop exceeds 5 iterations!
    let bp = fs.path_join(sys.temp_dir(), str.concat("grace_w3_neg_budget_", str.concat(str.from_i64(sys.pid()), ".grace")))
    defer { let _ = fs.remove(bp) }
    fs.write_text(bp, "@budget(max_steps: 5)\nfn spin() -> i64 {\n    var i: i64 = 0\n    while i < 100 { i += 1 }\n    i\n}\nfn main() { println(spin()) }\n")
    var bargs = StrVec.new()
    bargs.push(bin); bargs.push("run"); bargs.push(bp)
    let _ = sys.exec_capture(bargs)
    let bout = str.concat(sys.last_stdout(), sys.last_stderr())
    assert str.contains(bout, "budget_exceeded")
}
