// Programs the static prover must NOT prove safe.
//
// Every `hole_*` function checks an index or a divisor, then makes the check worthless
// before using it. Each one has to trap. `tests/prover_tests.grace` builds this file with
// and without `--verify-proofs` and runs every case; the first argument selects one.

use std.prelude.{Option}
use std.sys
use std.str

fn mk(n: i64) -> Vec[i64] {
    var v: Vec[i64] = Vec.new()
    for k in 0..n { v.push(k + 1) }
    v
}

// --- the checked name means something else later ---------------------------
@noinline
fn hole_shadow_vec(i: i64) -> i64 {
    let v = mk(3)
    if i >= 0 && i < v.len() {
        let v: Vec[i64] = Vec.new()
        return v[i]
    }
    0
}

@noinline
fn hole_shadow_index(i: i64, j: i64) -> i64 {
    let v = mk(3)
    if i >= 0 && i < v.len() {
        let i = j
        return v[i]
    }
    0
}

@noinline
fn hole_shadow_in_loop() -> i64 {
    let v = mk(3)
    var s: i64 = 0
    for i in 0..v.len() {
        let v: Vec[i64] = Vec.new()
        s += v[i]
    }
    s
}

@noinline
fn hole_shadow_pattern(v: Vec[i64], o: Option[Vec[i64]], i: i64) -> i64 {
    if i >= 0 && i < v.len() {
        match o {
            .Some(v) => { return v[i] },
            .None => { return 0 },
        }
    }
    0
}

@noinline
fn hole_shadow_requires(v: Vec[i64], i: i64) -> i64 requires i >= 0 && i < v.len() {
    let v: Vec[i64] = Vec.new()
    v[i]
}

// A nested binding of the same name must not hide the loop's own change of `i`
@noinline
fn hole_shadow_hides_change(i0: i64) -> i64 {
    let v = mk(3)
    var i = i0
    var s: i64 = 0
    if i >= 0 && i < v.len() {
        for k in 0..3 {
            s += v[i]
            if k == 0 { let i: i64 = 5; s += i }
            i = i + 1000000000
        }
    }
    s
}

// --- the check did not run --------------------------------------------------
@noinline
fn hole_zero_iterations(i: i64, n: i64) -> i64 {
    let v = mk(3)
    if i < 0 { return 0 }
    for _k in 0..n { if i >= v.len() { return 0 } }
    v[i]
}

@noinline
fn hole_zero_iterations_div(d: i64, n: i64) -> i64 {
    for _k in 0..n { if d == 0 { return 0 } }
    100 / d
}

@noinline
fn hole_break_before_check(i: i64, n: i64) -> i64 {
    let v = mk(3)
    if i < 0 { return 0 }
    loop {
        if n == 0 { break }
        if i >= v.len() { return 0 }
    }
    v[i]
}

@noinline
fn divide(a: i64, d: i64) -> i64 requires d != 0 { a / d }

@noinline
fn hole_zero_iterations_requires(d: i64, n: i64) -> i64 {
    for _k in 0..n { if d == 0 { return 0 } }
    divide(100, d)
}

@noinline
fn call_it(g: fn(i64, i64) -> i64, d: i64) -> i64 { g(10, d) }

@noinline
fn hole_requires_through_pointer() -> i64 { divide(10, 5) + call_it(divide, 0) }

// --- the vector changes under another name ----------------------------------
@noinline
fn hole_alias(mut v: Vec[i64], i: i64) -> i64 {
    var w = v
    if i >= 0 && i < v.len() { let _ = w.pop(); return v[i] }
    0
}

@noinline
fn hole_same_argument(mut a: Vec[i64], b: Vec[i64], i: i64) -> i64 {
    if i >= 0 && i < b.len() { a.clear(); return b[i] }
    0
}

@noinline
fn shrink(mut v: Vec[i64]) { v.clear() }

@noinline
fn hole_callee(mut v: Vec[i64], i: i64) -> i64 requires i >= 0 && i < v.len() {
    shrink(mut v)
    v[i]
}

struct Bag { items: Vec[i64] }

@noinline
fn shrink_bag(mut b: Bag) { b.items.clear() }

@noinline
fn hole_field(i: i64) -> i64 {
    var b = Bag { items: mk(3) }
    if i >= 0 && i < b.items.len() { shrink_bag(mut b); return b.items[i] }
    0
}

// The field holds somebody else's vector, and only the callee resizes it
@noinline
fn hole_field_aliases_local(i: i64) -> i64 {
    var v = mk(3)
    var b = Bag { items: v }
    if i >= 0 && i < v.len() { shrink(mut b.items); return v[i] }
    0
}

@noinline
fn read_after(mut b: Bag, v: Vec[i64], i: i64) -> i64 {
    if i >= 0 && i < v.len() { b.items.clear(); return v[i] }
    0
}

@noinline
fn hole_field_argument(i: i64) -> i64 {
    var b = Bag { items: mk(3) }
    read_after(mut b, b.items, i)
}

static mut g_items: Vec[i64] = 0

@noinline
fn drop_global() { g_items.clear() }

@noinline
fn hole_global(i: i64) -> i64 {
    g_items = mk(3)
    if i >= 0 && i < g_items.len() { drop_global(); return g_items[i] }
    0
}

trait Wipe { fn wipe(mut self) }
impl Wipe for Bag { fn wipe(mut self) { self.items.clear() } }

@noinline
fn hole_trait_method(i: i64) -> i64 {
    var b = Bag { items: mk(3) }
    var s: i64 = 0
    if i >= 0 && i < b.items.len() {
        for _k in 0..2 { s += b.items[i]; b.wipe() }
    }
    s
}

// --- code that runs at another time -----------------------------------------
@noinline
fn hole_closure_clears(mut v: Vec[i64], i: i64) -> i64 {
    let g = || { v.clear() }
    if i >= 0 && i < v.len() { g(); return v[i] }
    0
}

@noinline
fn hole_closure_runs_later(mut v: Vec[i64], i: i64) -> i64 {
    if i >= 0 && i < v.len() {
        let g = || v[i]
        v.clear()
        return g()
    }
    0
}

@noinline
fn hole_defer(i: i64) -> i64 {
    let v = mk(3)
    var j = i
    if j >= 0 && j < v.len() {
        defer { println(v[j]) }
        j = 1000000000
    }
    0
}

effect Tick { sync fn tick() }

@noinline
fn work() with { Tick } { Tick.tick() }

@noinline
fn hole_handler(i: i64) -> i64 {
    var v = mk(3)
    handle {
        if i >= 0 && i < v.len() { work(); return v[i] }
        0
    } with Tick { sync fn tick() { v.clear() } }
}

// --- the length changes between check and use -------------------------------
@noinline
fn hole_pop(mut v: Vec[i64], i: i64) -> i64 {
    if i >= 0 && i < v.len() { let _ = v.pop(); return v[i] }
    0
}

@noinline
fn hole_reassign(i: i64) -> i64 {
    var v = mk(3)
    if i >= 0 && i < v.len() { v = Vec.new(); return v[i] }
    0
}

@noinline
fn hole_loop_shrinks() -> i64 {
    var v = mk(3)
    var s: i64 = 0
    for i in 0..v.len() { s += v[i]; let _ = v.pop() }
    s
}

@noinline
fn hole_both_branches(c: bool) -> i64 {
    var v = mk(4)
    if c { let _ = v.pop(); let _ = v.pop() } else { let _ = v.pop(); let _ = v.pop() }
    v[3]
}

@noinline
fn hole_length_copy(i: i64) -> i64 {
    let v = mk(3)
    var n = v.len()
    n += 100
    if i >= 0 && i < n { return v[i] }
    0
}

// --- nobody else knows the vector, so only this function can change it -------
@noinline
fn own3() -> i64 { 3 }

@noinline
fn hole_own_loop_pop(i: i64) -> i64 {
    var v: Vec[i64] = Vec.new()
    v.push(1)
    v.push(2)
    var s: i64 = 0
    if i >= 0 && i < v.len() {
        for _k in 0..own3() { s += v[i]; let _ = v.pop() }
    }
    s
}

@noinline
fn hole_own_loop_callee(i: i64) -> i64 {
    var v: Vec[i64] = Vec.new()
    v.push(1)
    v.push(2)
    var s: i64 = 0
    if i >= 0 && i < v.len() {
        for _k in 0..own3() { s += v[i]; shrink(mut v) }
    }
    s
}

@noinline
fn fail_after_pop(mut v: Vec[i64], x: i64) -> i64 throws str {
    let _ = v.pop()
    if x > 0 { throw "no" }
    x
}

@noinline
fn hole_catch(i: i64) -> i64 {
    var v: Vec[i64] = Vec.new()
    v.push(1)
    v.push(2)
    v.push(3)
    if i >= 0 && i < v.len() {
        return fail_after_pop(mut v, i) catch { v[i] }
    }
    0
}

@noinline
fn hole_catch_var(i: i64) -> i64 {
    var d: i64 = 7
    var v: Vec[i64] = Vec.new()
    v.push(1)
    let r: i64 = ({ d = i - 2; fail_after_pop(mut v, i)? }) catch { 100 / d }
    r
}

@noinline
fn shrink_then_defer(mut v: Vec[i64]) {
    v.clear()
    defer { println("bye") }
}

@noinline
fn hole_effect_before_defer(mut v: Vec[i64], i: i64) -> i64 {
    var w = v
    if i >= 0 && i < v.len() { shrink_then_defer(mut w); return v[i] }
    0
}

@noinline
fn clear_global_then_defer() {
    g_items.clear()
    defer { println("bye") }
}

@noinline
fn hole_global_before_defer(i: i64) -> i64 {
    let v = mk(3)
    g_items = v
    if i >= 0 && i < v.len() { clear_global_then_defer(); return v[i] }
    0
}

@noinline
fn hole_alias_grows(mut v: Vec[i64], t: Vec[i64]) -> i64 {
    var w = v
    if v.len() < 1 || v.len() != t.len() { return 0 }
    w.push(1)
    t[v.len() - 1]
}

@noinline
fn hole_callee_grows(t: Vec[i64]) -> i64 {
    let v = mk(3)
    g_items = v
    if v.len() < 1 || v.len() != t.len() { return 0 }
    grow_global()
    t[v.len() - 1]
}

@noinline
fn grow_global() { g_items.push(1) }

@noinline
fn hole_own_closure_clears(i: i64) -> i64 {
    var v: Vec[i64] = Vec.new()
    v.push(1)
    v.push(2)
    let g = || { v.clear() }
    if i >= 0 && i < v.len() { g(); return v[i] }
    0
}

@noinline
fn hole_maybe_empty_pop(mut v: Vec[i64], i: i64) -> i64 {
    let n = v.len()
    let _ = v.pop()
    if i >= 0 && i < n { return v[i] }
    0
}

// --- arithmetic -------------------------------------------------------------
@noinline
fn hole_wrapping_offset(at: i64) -> i64 {
    let v = mk(3)
    if at >= 0 && at + 4 <= v.len() { return v[at + 3] }
    0
}

@noinline
fn hole_runs_below_zero() -> i64 {
    let v = mk(3)
    var i: i64 = 2
    var s: i64 = 0
    while i < v.len() { s += v[i]; i -= 1 }
    s
}

@noinline
fn hole_narrow_cast(x: i64) -> i64 {
    if x > 0 { return 100 / ((x as u8) as i64) }
    0
}

pub fn main() -> i64 {
    let huge: i64 = 9223372036854775807
    var v = mk(3)
    let empty: Option[Vec[i64]] = Option[Vec[i64]].Some(mk(0))
    let name = sys.arg(1)
    let r = if name == "shadow_vec" { hole_shadow_vec(2) }
        else if name == "shadow_index" { hole_shadow_index(2, 99) }
        else if name == "shadow_in_loop" { hole_shadow_in_loop() }
        else if name == "shadow_pattern" { hole_shadow_pattern(v, empty, 2) }
        else if name == "shadow_requires" { hole_shadow_requires(v, 1) }
        else if name == "shadow_hides_change" { hole_shadow_hides_change(2) }
        else if name == "zero_iterations" { hole_zero_iterations(1000000000, 0) }
        else if name == "zero_iterations_div" { hole_zero_iterations_div(0, 0) }
        else if name == "break_before_check" { hole_break_before_check(1000000000, 0) }
        else if name == "zero_iterations_requires" { hole_zero_iterations_requires(0, 0) }
        else if name == "requires_through_pointer" { hole_requires_through_pointer() }
        else if name == "alias" { hole_alias(mut v, 2) }
        else if name == "same_argument" { hole_same_argument(mut v, v, 2) }
        else if name == "callee" { hole_callee(mut v, 2) }
        else if name == "field" { hole_field(2) }
        else if name == "field_aliases_local" { hole_field_aliases_local(2) }
        else if name == "field_argument" { hole_field_argument(2) }
        else if name == "global" { hole_global(2) }
        else if name == "trait_method" { hole_trait_method(2) }
        else if name == "closure_clears" { hole_closure_clears(mut v, 2) }
        else if name == "closure_runs_later" { hole_closure_runs_later(mut v, 2) }
        else if name == "defer" { hole_defer(2) }
        else if name == "handler" { hole_handler(2) }
        else if name == "pop" { hole_pop(mut v, 2) }
        else if name == "reassign" { hole_reassign(2) }
        else if name == "loop_shrinks" { hole_loop_shrinks() }
        else if name == "both_branches" { hole_both_branches(v.len() == 3) }
        else if name == "length_copy" { hole_length_copy(50) }
        else if name == "wrapping_offset" { hole_wrapping_offset(huge - 1) }
        else if name == "runs_below_zero" { hole_runs_below_zero() }
        else if name == "narrow_cast" { hole_narrow_cast(256) }
        else if name == "own_loop_pop" { hole_own_loop_pop(1) }
        else if name == "own_loop_callee" { hole_own_loop_callee(1) }
        else if name == "catch" { hole_catch(2) }
        else if name == "catch_var_div" { hole_catch_var(2) }
        else if name == "effect_before_defer" { hole_effect_before_defer(mut v, 2) }
        else if name == "global_before_defer" { hole_global_before_defer(2) }
        else if name == "alias_grows" { hole_alias_grows(mut v, mk(3)) }
        else if name == "callee_grows" { hole_callee_grows(mk(3)) }
        else if name == "own_closure_clears" { hole_own_closure_clears(1) }
        else if name == "maybe_empty_pop" { hole_maybe_empty_pop(mut v, 2) }
        else { println("unknown case"); 0 }
    println("survived " + str.from_i64(r))
    0
}
