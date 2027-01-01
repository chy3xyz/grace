// The static prover: what it must never prove (`prover_holes.grace`), and what it must.

use std.fs
use std.str
use std.sys

const HOLES: str = include_str("prover_holes.grace")

fn grace_bin() -> str { sys.env("GRACE_TEST_BIN") ?? "./build/grace" }

fn run3(a: str, b: str, c: str) -> i64 {
    var argv = StrVec.new()
    argv.push(a)
    if str.len(b) > 0 { argv.push(b) }
    if str.len(c) > 0 { argv.push(c) }
    sys.exec_capture(argv)
}

fn build(src: str, out: str, level: str, verify: bool) -> bool {
    var argv = StrVec.new()
    argv.push(grace_bin())
    argv.push("build")
    argv.push(src)
    argv.push(level)
    if verify { argv.push("--verify-proofs") }
    argv.push("-o")
    argv.push(out)
    sys.exec_capture(argv) == 0
}

fn work_dir(name: str) -> str with fs.Write {
    let d = fs.path_join(sys.temp_dir(), "grace_prover_" + name + "_" + str.from_i64(sys.pid()))
    assert fs.mkdir_all(d)
    d
}

fn expected_trap(name: str) -> str {
    if str.ends_with(name, "_div") || name == "narrow_cast" { return "[div_by_zero]" }
    if str.starts_with(name, "zero_iterations_req") || str.starts_with(name, "requires_") { return "[precondition_failed]" }
    "[index_oob]"
}

test "invalidated checks still trap, in every build" {
    let names = ["shadow_vec", "shadow_index", "shadow_in_loop", "shadow_pattern", "shadow_requires",
        "shadow_hides_change", "zero_iterations", "zero_iterations_div", "break_before_check",
        "zero_iterations_requires", "requires_through_pointer", "alias", "same_argument", "callee",
        "field", "field_aliases_local", "field_argument", "global", "trait_method", "closure_clears", "closure_runs_later",
        "defer", "handler", "pop", "reassign", "loop_shrinks", "both_branches", "length_copy",
        "wrapping_offset", "runs_below_zero", "narrow_cast", "own_loop_pop", "own_loop_callee", "catch",
        "catch_var_div", "effect_before_defer", "global_before_defer", "alias_grows", "callee_grows",
        "own_closure_clears", "maybe_empty_pop"]
    let base = work_dir("holes")
    defer { let _ = fs.remove_all(base) }
    let src = fs.path_join(base, "holes.grace")
    assert fs.write_text(src, HOLES)
    for mode in 0..3 {
        let bin = fs.path_join(base, "holes" + str.from_i64(mode))
        assert build(src, bin, if mode == 0 { "-O0" } else { "--release" }, mode == 2)
        for name in names {
            let rc = run3(bin, name, "")
            let err = sys.last_stderr()
            assert(rc != 0, name + " must trap")
            assert(str.contains(err, expected_trap(name)), name + ": " + err)
        }
    }
}

// --- a second name for the same vector ------------------------------------------------
const ALIASES: str = include_str("prover_aliases.txt")

const OWN: str = "var v: Vec[i64] = Vec.new(); v.push(1); v.push(2); "

// Where the change happens relative to the check
fn local_case(form: i64, setup: str, change: str) -> str {
    let guard = "if i >= 0 && i < v.len() { "
    if form == 0 { return OWN + setup + "; " + guard + change + "; return v[i] }; 0" }
    if form == 1 { return OWN + setup + "; var s: i64 = 0; " + guard + "for _k in 0..2 { s += v[i]; " + change + " } }; s" }
    if form == 2 { return OWN + setup + "; " + guard + "if yes() { " + change + " }; return v[i] }; 0" }
    OWN + guard + setup + "; " + change + "; return v[i] }; 0"
}

fn field_change(form: i64) -> str {
    if form == 0 { return "b.FIELD.clear()" }
    if form == 1 { return "b.wipe()" }
    if form == 2 { return "wipe_FIELD(mut b)" }
    "for _k in 0..2 { s += w[i]; b.wipe() }"
}

test "a vector emptied under another name still traps" {
    let d = work_dir("alias")
    defer { let _ = fs.remove_all(d) }
    let cut = str.find(ALIASES, "// ---")
    assert cut > 0
    var src = StrVec.new()
    var pick = StrVec.new()
    var names = StrVec.new()
    src.push(str.slice(ALIASES, 0, cut))
    for line in str.lines(str.slice(ALIASES, cut, str.len(ALIASES))) {
        let col = str.split(line + " ## ", " ## ")
        if col.len() < 4 { continue }
        for form in 0..4 {
            let name = col[0] + "_" + col[1] + "_" + str.from_i64(form)
            var body = ""
            if col[0] == "local" { body = local_case(form, col[2], col[3]) }
            else {
                let uses = str.contains(col[2], "return ")
                if uses && form > 0 { continue }
                let own = "struct OWNER { FIELD: Vec[i64] }\nimpl OWNER { @noinline fn wipe(mut self) { self.FIELD.clear() } }\n"
                src.push(str.replace_all(str.replace_all(own + "@noinline fn wipe_FIELD(mut b: OWNER) { b.FIELD.clear() }\n" + col[3] + "\n", "OWNER", "B_" + name), "FIELD", "f_" + name))
                body = "var b = OWNER { FIELD: Vec.new() }; b.FIELD.push(1); b.FIELD.push(2); var s: i64 = 0; " + col[2]
                if !uses { body = body + "; if i >= 0 && i < w.len() { " + field_change(form) + "; return s + w[i] }" }
                body = str.replace_all(str.replace_all(body + "; 0", "OWNER", "B_" + name), "FIELD", "f_" + name)
            }
            src.push("@noinline\nfn t_" + name + "(i: i64) -> i64 { " + body + " }\n")
            pick.push("    if name == \"" + name + "\" { return t_" + name + "(1) }\n")
            names.push(name)
        }
    }
    src.push("fn run(name: str) -> i64 {\n" + pick.join("") + "    0\n}\npub fn main() -> i64 { let _ = run(sys.arg(1)); 0 }\n")
    assert names.len() > 350
    let f = fs.path_join(d, "a.grace")
    assert fs.write_text(f, src.join(""))
    for mode in 0..2 {
        let bin = fs.path_join(d, "a" + str.from_i64(mode))
        assert(build(f, bin, "--release", mode == 1), sys.last_stderr())
        for name in names {
            let rc = run3(bin, name, "")
            assert(rc != 0 && str.contains(sys.last_stderr(), "[index_oob]"), name + ": " + sys.last_stderr())
        }
    }
}

// Number of proofs of `kind` ("bounds", "div0", ...) that `grace check` reports
fn proofs(base: str, src: str, kind: str) -> i64 with fs.Write {
    let f = fs.path_join(base, "p.grace")
    assert fs.write_text(f, src)
    assert(run3(grace_bin(), "check", f) == 0, sys.last_stderr())
    let out = sys.last_stdout()
    let end = str.find(out, " " + kind)
    assert end > 0
    var i = end
    while i > 0 && str.byte_at(out, i - 1) >= 48 && str.byte_at(out, i - 1) <= 57 { i -= 1 }
    str.parse_i64_or(str.slice(out, i, end), -1)
}

test "index proofs: guards, relations and offsets" {
    let d = work_dir("index")
    defer { let _ = fs.remove_all(d) }
    assert proofs(d, "fn f(v: Vec[i64], i: i64) -> i64 { if i >= 0 && i < v.len() { v[i] } else { 0 } }\nfn main() { let _ = f([1], 0) }\n", "bounds") == 1
    assert proofs(d, "fn f(v: Vec[i64], i: i64) -> i64 { if i < 0 || i >= v.len() { return 0 }; v[i] }\nfn main() { let _ = f([1], 0) }\n", "bounds") == 1
    // a <= b and b < len
    assert proofs(d, "fn f(v: Vec[i64], a: i64, b: i64) -> i64 { if a >= 0 && a <= b && b < v.len() { v[a] + v[b] } else { 0 } }\nfn main() { let _ = f([1], 0, 0) }\n", "bounds") == 2
    // i > 0 gives i - 1
    assert proofs(d, "fn f(v: Vec[i64], i: i64) -> i64 { if i > 0 && i < v.len() { v[i] - v[i - 1] } else { 0 } }\nfn main() { let _ = f([1], 0) }\n", "bounds") == 2
    // room for a fixed-size record, written so that it cannot wrap
    assert proofs(d, "fn f(v: Vec[i64], at: i64) -> i64 { if at >= 0 && at <= v.len() - 4 { v[at] + v[at + 3] } else { 0 } }\nfn main() { let _ = f([1], 0) }\n", "bounds") == 2
    // equal lengths
    assert proofs(d, "fn f(v: Vec[i64], w: Vec[i64]) -> i64 { if v.len() != w.len() { return 0 }; var s: i64 = 0; for i in 0..v.len() { s += v[i] * w[i] }; s }\nfn main() { let _ = f([1], [2]) }\n", "bounds") == 2
    // a local copy of the length, and a shadowing name that is checked again
    assert proofs(d, "fn f(v: Vec[i64]) -> i64 { let n = v.len(); var s: i64 = 0; var i: i64 = 0; while i < n { s += v[i]; i += 1 }; s }\nfn main() { let _ = f([1]) }\n", "bounds") == 1
    assert proofs(d, "fn f(v: Vec[i64], w: Vec[i64], i: i64) -> i64 { if i >= 0 && i < v.len() { let v = w; if i < v.len() { return v[i] } }; 0 }\nfn main() { let _ = f([1], [2], 0) }\n", "bounds") == 1
}

test "loop proofs: search, reverse and unrolled loops" {
    let d = work_dir("loops")
    defer { let _ = fs.remove_all(d) }
    assert proofs(d, "fn f(v: Vec[i64], x: i64) -> i64 { var lo: i64 = 0; var hi = v.len(); while lo < hi { let mid = lo + (hi - lo) / 2; if v[mid] < x { lo = mid + 1 } else { hi = mid } }; lo }\nfn main() { let _ = f([1], 0) }\n", "bounds") == 1
    assert proofs(d, "fn f(v: Vec[i64]) -> i64 { var s: i64 = 0; var i = v.len() - 1; while i >= 0 { s += v[i]; i -= 1 }; s }\nfn main() { let _ = f([1]) }\n", "bounds") == 1
    assert proofs(d, "fn f(v: Vec[i64]) -> i64 { var s: i64 = 0; var i: i64 = 0; while i <= v.len() - 4 { s += v[i] + v[i + 1] + v[i + 2] + v[i + 3]; i += 4 }; while i < v.len() { s += v[i]; i += 1 }; s }\nfn main() { let _ = f([1]) }\n", "bounds") == 5
    // the loop changes other containers, and a helper only reads this one
    assert proofs(d, "fn g(v: Vec[i64]) -> i64 { v.len() }\nfn f(v: Vec[i64]) -> i64 { var out: Vec[i64] = Vec.new(); var s: i64 = 0; for i in 0..v.len() { out.push(g(v)); s += v[i] }; s + out.len() }\nfn main() { let _ = f([1]) }\n", "bounds") == 1
}

test "division and contract proofs" {
    let d = work_dir("contracts")
    defer { let _ = fs.remove_all(d) }
    assert proofs(d, "fn f(x: i64, y: i64) -> i64 { if x >= 0 && x < y { 100 / (y - x) } else { 0 } }\nfn main() { let _ = f(1, 2) }\n", "div0") == 1
    assert proofs(d, "fn n(x: i64) -> i64 ensures result > 0 { if x > 0 { x } else { 1 } }\nfn f(x: i64) -> i64 { 100 / n(x) }\nfn main() { let _ = f(1) }\n", "div0") == 1
    assert proofs(d, "fn q(a: i64, b: i64) -> i64 requires b > 0 { a / b }\nfn f(x: i64) -> i64 { if x > 3 { q(1, x - 3) } else { 0 } }\nfn main() { let _ = f(5) }\n", "preconditions") == 1
    // both operands in the top half of u64, and a cast that loses every set bit
    assert proofs(d, "fn f(x: u64) -> u64 requires x > 0 { x }\nfn main() { let _ = f(9223372036854775807u64 + 1u64) }\n", "preconditions") == 1
}

test "a `defer` body is judged by the values it will see, not the ones at its declaration" {
    let d = work_dir("defer")
    defer { let _ = fs.remove_all(d) }
    let q = "fn q(a: i64, b: i64) -> i64 requires b != 0 { a / b }\n"
    assert proofs(d, q + "fn main() { var b: i64 = 0; defer { println(q(10, b)) }; b = 5 }\n", "preconditions") == 0
    assert proofs(d, q + "fn main() { var b: i64 = 0; defer { if b > 0 { println(q(10, b)) } else { b = 2 } }; b = 5 }\n", "preconditions") == 0
    // a `let` cannot change
    assert fs.write_text(fs.path_join(d, "bad.grace"), q + "fn main() { let b: i64 = 0; defer { println(q(10, b)) } }\n")
    assert run3(grace_bin(), "check", fs.path_join(d, "bad.grace")) != 0
    assert str.contains(sys.last_stderr(), "precondition_violated")
}

test "--verify-proofs accepts a correct program and changes nothing" {
    let d = work_dir("keep")
    defer { let _ = fs.remove_all(d) }
    let src = fs.path_join(d, "ok.grace")
    assert fs.write_text(src, "use std.str\nfn sq(x: i64) -> i64 requires x > 0 ensures result > 0 { if x < 1000 { x * x } else { 1 } }\n" +
        "fn main() {\n    let v: Vec[i64] = [3, 4, 5]\n    var s: i64 = 0\n    for i in 0..v.len() { s += v[i] / sq(i + 1) }\n" +
        "    let t = \"grace\"\n    for i in 0..str.len(t) { s += str.byte_at(t, i) }\n    println(s)\n}\n")
    let a = fs.path_join(d, "a")
    let b = fs.path_join(d, "b")
    assert build(src, a, "--release", false)
    assert build(src, b, "--release", true)
    assert run3(a, "", "") == 0
    let want = sys.last_stdout() + ""
    assert(run3(b, "", "") == 0, sys.last_stderr())
    assert sys.last_stdout() == want
}

test "a nested match is not mistaken for a trailing closure" {
    let x: i64 = 1
    var r: i64 = 0
    match x {
        1 => {
            match x + 1 {
                2 => { r = 7 },
                _ => { r = 8 },
            }
        },
        _ => { r = 9 },
    }
    assert r == 7
}
