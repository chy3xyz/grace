use std.fs
use std.str
use std.sys

// Regression tests for:
// 1. Container refinement length bounds (static interval checks + DBM prover
//    soundness across mutations, aliasing, loops, calls, and MIR alias unwrap).
// 2. Race-freedom and !Send capture analysis across thread.spawn, ThreadPool,
//    thread.Scope.spawn, and TaskScope.spawn (including indirect callees,
//    closure variables, cross-module static mut, lexical/closure exclusive locks,
//    shadowing, Copy scalars, and move || transfers).
// 3. Reserved free-function `take` diagnostic (`owner_sym == 0` only).

fn check_snippet(dir: str, name: str, source: str) -> i64 with fs.Write {
    let path = fs.path_join(dir, name + ".grace")
    assert fs.write_text(path, source)
    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"
    var argv = StrVec.new()
    argv.push(grace_bin)
    argv.push("check")
    argv.push(path)
    sys.exec_capture(argv)
}

fn run_snippet(dir: str, name: str, source: str, opt: str) -> i64 with fs.Write {
    run_snippet_args(dir, name, source, opt, "")
}

fn run_snippet_args(dir: str, name: str, source: str, opt1: str, opt2: str) -> i64 with fs.Write {
    let path = fs.path_join(dir, name + ".grace")
    assert fs.write_text(path, source)
    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"
    var argv = StrVec.new()
    argv.push(grace_bin)
    argv.push("run")
    if str.len(opt1) > 0 { argv.push(opt1) }
    if str.len(opt2) > 0 { argv.push(opt2) }
    argv.push(path)
    sys.exec_capture(argv)
}

fn test_dir(tag: str) -> str with fs.Write {
    let base = fs.path_join(sys.temp_dir(), "grace_p1_" + tag + "_" + str.from_i64(sys.pid()))
    let _ = fs.remove_all(base)
    assert fs.mkdir_all(base)
    base
}

// ---------------------------------------------------------------------------
// 1. Container refinement length bounds & DBM soundness
// ---------------------------------------------------------------------------

test "container refinement rejects empty constructors and zeroed(0)" {
    let base = test_dir("empty_ctors")
    defer { let _ = fs.remove_all(base) }

    assert check_snippet(base, "empty_vec",
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "fn main() { let b: NonEmpty = Vec[i64].new()\n println(b.len()) }\n") != 0
    assert sys.last_stderr().contains("refinement_violated")

    assert check_snippet(base, "cap_vec",
        "type NonEmpty = { v: Vec[i64] | v.len() >= 1 }\n" +
        "fn main() { let b: NonEmpty = Vec[i64].with_capacity(16)\n println(b.len()) }\n") != 0
    assert sys.last_stderr().contains("refinement_violated")

    assert check_snippet(base, "zeroed_0",
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "fn main() { let b: NonEmpty = Vec[i64].zeroed(0)\n println(b.len()) }\n") != 0
    assert sys.last_stderr().contains("refinement_violated")

    assert check_snippet(base, "zeroed_neg",
        "type NonEmpty = { v: Bytes | v.len() > 0 }\n" +
        "fn main() { let b: NonEmpty = Bytes.zeroed(-5)\n println(b.len()) }\n") != 0
    assert sys.last_stderr().contains("refinement_violated")

    assert check_snippet(base, "not_is_empty",
        "type NonEmpty = { v: Vec[i64] | !v.is_empty() }\n" +
        "fn main() { let b: NonEmpty = Vec[i64].new()\n println(b.len()) }\n") != 0
    assert sys.last_stderr().contains("refinement_violated")

    assert check_snippet(base, "std_hashmap_empty",
        "use std.collections.{HashMap}\n" +
        "type NonEmptyMap = { m: HashMap | m.len() > 0 }\n" +
        "fn main() { let m: NonEmptyMap = HashMap.new()\n println(m.len()) }\n") != 0
    assert sys.last_stderr().contains("refinement_violated")
}

test "container refinement upper bounds, negated predicates, zeroed(n), and user T.new" {
    let base = test_dir("upper_and_ctors")
    defer { let _ = fs.remove_all(base) }

    // Exact length [3, 3] violates `v.len() <= 1` on const array
    assert check_snippet(base, "const_small_bad",
        "type Small = { v: [i64; 3] | v.len() <= 1 }\n" +
        "const ARR: Small = [1, 2, 3]\n" +
        "fn main() { println(ARR.len()) }\n") != 0
    assert sys.last_stderr().contains("refinement_violated")

    // Negated refinements on [1, 2, 3] are proved valid
    assert check_snippet(base, "const_not_small_ok",
        "type NotSmall = { v: [i64; 3] | !(v.len() <= 1) }\n" +
        "type NotLt2 = { v: [i64; 3] | !(v.len() < 2) }\n" +
        "const A1: NotSmall = [1, 2, 3]\n" +
        "const A2: NotLt2 = [1, 2, 3]\n" +
        "fn main() { println(A1.len() + A2.len()) }\n") == 0

    // Positive Vec.zeroed(16) and Bytes.zeroed(8) are accepted and proved
    assert check_snippet(base, "zeroed_pos_ok",
        "type NonEmptyV = { v: Vec[i64] | v.len() > 0 }\n" +
        "type NonEmptyB = { b: Bytes | b.len() >= 8 }\n" +
        "fn main() {\n" +
        "  let v: NonEmptyV = Vec[i64].zeroed(16)\n" +
        "  let b: NonEmptyB = Bytes.zeroed(8)\n" +
        "  println(v.len() + b.len())\n" +
        "}\n") == 0

    // Arbitrary user T.new(...) must NEVER be misclassified as 0-length
    assert run_snippet(base, "user_new_ok",
        "struct NonEmptyBuf { n: i64 }\n" +
        "impl NonEmptyBuf {\n" +
        "  pub fn new(n: i64) -> NonEmptyBuf { NonEmptyBuf { n: n } }\n" +
        "  pub fn len(self) -> i64 { self.n }\n" +
        "}\n" +
        "type PosBuf = { b: NonEmptyBuf | b.len() > 0 }\n" +
        "fn main() { let b: PosBuf = NonEmptyBuf.new(5); println(b.len()) }\n", "-O2") == 0
    assert sys.last_stdout().contains("5")

    // Inverted predicate (`v.len() <= 0` / `v.len() < 1`) means empty, not non-empty;
    // and unrelated receiver (`other.len() > 0`) must not claim bounds on `v`.
    assert run_snippet(base, "empty_str_pred",
        "type EmptyStr = { s: str | s.len() <= 0 }\n" +
        "type LtOneStr = { s: str | s.len() < 1 }\n" +
        "fn main() {\n" +
        "  let a: EmptyStr = \"\"\n" +
        "  let b: LtOneStr = a\n" +
        "  println(b.len())\n" +
        "}\n", "-O2") == 0
}

test "container refinement DBM invalidates on clear, pop, loops, calls, and aliasing" {
    let base = test_dir("dbm_invalid")
    defer { let _ = fs.remove_all(base) }

    // 1. Direct clear() invalidates NonEmpty -> runtime trap at -O2
    assert run_snippet(base, "mut_clear_trap",
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "fn main() { var b: NonEmpty = [1, 2, 3]; b.clear(); let c: NonEmpty = b; println(c.len()) }\n",
        "-O2") != 0
    assert sys.last_stderr().contains("refinement_failed")

    // 2. Direct clear() allows Empty refinement without false compile error
    assert run_snippet(base, "mut_clear_empty_ok",
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "type Empty = { v: Vec[i64] | v.len() == 0 }\n" +
        "fn main() { var b: NonEmpty = [1, 2, 3]; b.clear(); let e: Empty = b; println(e.len()) }\n",
        "-O2") == 0
    assert sys.last_stdout().contains("0")

    // 3. Alias mutation (`a.clear()` after `let b: NonEmpty = a`) invalidates `b` -> traps at -O2
    assert run_snippet(base, "alias_clear_trap",
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "fn main() { var a = [1, 2, 3]; let b: NonEmpty = a; a.clear(); let c: NonEmpty = b; println(c.len()) }\n",
        "-O2") != 0
    assert sys.last_stderr().contains("refinement_failed")

    // 4. Alias mutation allows Empty refinement without false compile error
    assert run_snippet(base, "alias_clear_empty_ok",
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "type Empty = { v: Vec[i64] | v.len() == 0 }\n" +
        "fn main() { var a = [1, 2, 3]; let b: NonEmpty = a; a.clear(); let e: Empty = b; println(e.len()) }\n",
        "-O2") == 0

    // 5. pop() emptying a 1-element vector invalidates NonEmpty -> traps at -O2
    assert run_snippet(base, "pop_trap",
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "fn main() { var b: NonEmpty = [7]; let _ = b.pop(); let c: NonEmpty = b; println(c.len()) }\n",
        "-O2") != 0
    assert sys.last_stderr().contains("refinement_failed")

    // 6. Loop shrinking invalidates NonEmpty -> traps at -O2
    assert run_snippet(base, "loop_shrink_trap",
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "@noinline fn count() -> i64 { 2 }\n" +
        "fn main() {\n" +
        "  var b: NonEmpty = [1, 2]\n" +
        "  var i = 0\n" +
        "  while i < count() { let _ = b.pop(); i += 1 }\n" +
        "  let c: NonEmpty = b\n" +
        "  println(c.len())\n" +
        "}\n", "-O2") != 0
    assert sys.last_stderr().contains("refinement_failed")

    // 7. Mut call invalidates NonEmpty -> traps at -O2
    assert run_snippet(base, "mut_call_trap",
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "@noinline fn wipe(mut v: Vec[i64]) { v.clear() }\n" +
        "fn main() { var b: NonEmpty = [1, 2]; wipe(mut b); let c: NonEmpty = b; println(c.len()) }\n",
        "-O2") != 0
    assert sys.last_stderr().contains("refinement_failed")

    // 8. Sound DBM bounds discharge: unmutated refined local elides b[0], mutated does NOT
    assert check_snippet(base, "bounds_elide_ok",
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "fn head(x: Vec[i64]) -> i64 { let b: NonEmpty = x; b[0] }\n" +
        "fn main() { println(head([42, 99])) }\n") == 0
    assert sys.last_stdout().contains("1 bounds")

    assert check_snippet(base, "bounds_mut_kept",
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "fn bad(x: Vec[i64]) -> i64 { var b: NonEmpty = x; b.clear(); b[0] }\n" +
        "fn main() { println(bad([42, 99])) }\n") == 0
    assert sys.last_stdout().contains("0 bounds")
    assert run_snippet(base, "bounds_mut_trap",
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "fn bad(x: Vec[i64]) -> i64 { var b: NonEmpty = x; b.clear(); b[0] }\n" +
        "fn main() { println(bad([42, 99])) }\n", "-O2") != 0
    assert sys.last_stderr().contains("index_oob")
}

test "refined container aliases lower at runtime and integer refinements remain intact" {
    let base = test_dir("refine_runtime")
    defer { let _ = fs.remove_all(base) }

    assert run_snippet(base, "refine_runtime",
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "fn take_nonempty(x: NonEmpty) -> i64 { x.len() }\n" +
        "fn main() {\n" +
        "  let b: NonEmpty = [1, 2, 3]\n" +
        "  assert take_nonempty(b) == 3\n" +
        "  var a = Vec[i64].new()\n" +
        "  a.push(7)\n" +
        "  if a.len() > 0 { let c: NonEmpty = a\n assert take_nonempty(c) == 1 }\n" +
        "  println(\"refine_runtime ok\")\n" +
        "}\n", "--checked-arith") == 0
    assert sys.last_stdout().contains("refine_runtime ok")

    assert run_snippet(base, "alias_cold",
        "type Names = Vec[i64]\n" +
        "@cold\n" +
        "fn first_len(x: Names) -> i64 { x.len() }\n" +
        "fn main() { println(first_len([1, 2, 3])) }\n", "-O2") == 0
    assert sys.last_stdout().contains("3")

    assert check_snippet(base, "int_refine",
        "type P = { p: i64 | p > 0 }\n" +
        "fn inc(p: P) -> P { let q: P = p + 1\n q }\n" +
        "fn main() { let a: P = 3\n println(inc(a)) }\n") == 0
}

test "aliased refined zeroed and self-assignment trap refinement_failed under --release --verify-proofs" {
    let base = test_dir("refine_unbox_self_assign")
    defer { let _ = fs.remove_all(base) }

    // 1. Aliased refined container initialized from runtime Vec.zeroed(0) must NOT skip
    //    runtime refinement check via stack unboxing (no SIGSEGV / proof_violation).
    let zeroed_src =
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "@noinline fn zero() -> i64 { 0 }\n" +
        "fn main() {\n" +
        "  let v: NonEmpty = Vec[i64].zeroed(zero())\n" +
        "  println(v[0])\n" +
        "}\n"
    assert run_snippet_args(base, "zeroed_dyn_def", zeroed_src, "", "") != 0
    assert sys.last_stderr().contains("refinement_failed")
    assert !sys.last_stderr().contains("proof_violation")

    assert run_snippet_args(base, "zeroed_dyn_rel_vp", zeroed_src, "--release", "--verify-proofs") != 0
    assert sys.last_stderr().contains("refinement_failed")
    assert !sys.last_stderr().contains("proof_violation")

    // 2. Nested refined alias (`SmallNonEmpty` over `NonEmpty`) unwraps base_ty in ml_emit_refined_check
    //    and traps `refinement_failed` even when the outer predicate (`v.len() < 10`) is statically proved.
    let nested_src =
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "type SmallNonEmpty = { v: NonEmpty | v.len() < 10 }\n" +
        "fn main() {\n" +
        "  let v: SmallNonEmpty = Vec[i64].zeroed(0)\n" +
        "  println(v[0])\n" +
        "}\n"
    assert run_snippet_args(base, "nested_rel", nested_src, "--release", "") != 0
    assert sys.last_stderr().contains("refinement_failed")
    assert !sys.last_stderr().contains("proof_violation")

    assert run_snippet_args(base, "nested_rel_vp", nested_src, "--release", "--verify-proofs") != 0
    assert sys.last_stderr().contains("refinement_failed")
    assert !sys.last_stderr().contains("proof_violation")

    // 3. Self-assignment `b = take b` and `b = b` after `b.clear()` must NOT skip runtime refinement check.
    let self_take_src =
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "@noinline fn flag() -> bool { true }\n" +
        "fn main() {\n" +
        "  var b: NonEmpty = [1, 2]\n" +
        "  if flag() { b.clear() }\n" +
        "  b = take b\n" +
        "  println(b[0])\n" +
        "}\n"
    assert run_snippet_args(base, "self_take_rel", self_take_src, "--release", "") != 0
    assert sys.last_stderr().contains("refinement_failed")
    assert !sys.last_stderr().contains("proof_violation")

    assert run_snippet_args(base, "self_take_rel_vp", self_take_src, "--release", "--verify-proofs") != 0
    assert sys.last_stderr().contains("refinement_failed")
    assert !sys.last_stderr().contains("proof_violation")

    let self_plain_src =
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "@noinline fn flag() -> bool { true }\n" +
        "fn main() {\n" +
        "  var b: NonEmpty = [1, 2]\n" +
        "  if flag() { b.clear() }\n" +
        "  b = b\n" +
        "  println(b[0])\n" +
        "}\n"
    assert run_snippet_args(base, "self_plain_rel_vp", self_plain_src, "--release", "--verify-proofs") != 0
    assert sys.last_stderr().contains("refinement_failed")
    assert !sys.last_stderr().contains("proof_violation")

    // 4. Positive case: valid refined zeroed(3) and non-cleared self-assign succeed under --release --verify-proofs.
    let pos_src =
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "type SmallNonEmpty = { v: NonEmpty | v.len() < 10 }\n" +
        "@noinline fn three() -> i64 { 3 }\n" +
        "@noinline fn flag() -> bool { false }\n" +
        "fn main() {\n" +
        "  let v: SmallNonEmpty = Vec[i64].zeroed(three())\n" +
        "  assert v.len() == 3\n" +
        "  var b: NonEmpty = [10, 20]\n" +
        "  if flag() { b.clear() }\n" +
        "  b = take b\n" +
        "  b = b\n" +
        "  println(b[0] + v[0])\n" +
        "}\n"
    assert run_snippet_args(base, "refine_pos_rel_vp", pos_src, "--release", "--verify-proofs") == 0
    assert sys.last_stdout().contains("10")
}

// ---------------------------------------------------------------------------
// 2. Race freedom: zero false positives on idiomatic Grace
// ---------------------------------------------------------------------------

test "race freedom allows Copy scalars, move ||, RwLock.write, lexical locks, and shadowing" {
    let base = test_dir("race_fp")
    defer { let _ = fs.remove_all(base) }

    // 1. Copy scalar `var i` in while loop across TaskScope.spawn and thread.Scope.spawn
    assert check_snippet(base, "fp_copy_loop",
        "use std.task\nuse std.thread\n" +
        "fn main() {\n" +
        "  let r = task.scope[i64](|mut s| {\n" +
        "    var acc = 0\n" +
        "    var i = 0\n" +
        "    while i < 3 {\n" +
        "      let t = s.spawn[i64](|| { i + 1 })\n" +
        "      acc += t.join()\n" +
        "      i += 1\n" +
        "    }\n" +
        "    acc\n" +
        "  })\n" +
        "  thread.scope(|s| {\n" +
        "    var j = 0\n" +
        "    while j < 3 { let _ = s.spawn(|| { let _ = j + 1 }); j += 1 }\n" +
        "  })\n" +
        "  println(r)\n" +
        "}\n") == 0

    // 2. `move ||` ownership transfer into TaskScope.spawn
    assert check_snippet(base, "fp_move_closure",
        "use std.task\n" +
        "fn main() {\n" +
        "  var out = Vec[i64].new()\n" +
        "  let r = with task.multi_thread() {\n" +
        "    task.scope[i64](|mut s| {\n" +
        "      let t = s.spawn[i64](move || { out.push(1); out.len() })\n" +
        "      t.join()\n" +
        "    })\n" +
        "  }\n" +
        "  println(r)\n" +
        "}\n") == 0

    // 3. Monomorphized RwLock.write(|mut _x| ...) + AtomicI64 + Mutex.with_lock
    assert check_snippet(base, "fp_rwlock_write",
        "use std.thread\nuse std.sync.{AtomicI64, Mutex, RwLock}\n" +
        "static g_atomic: AtomicI64 = AtomicI64.new(0)\n" +
        "static mut g_counter: i64 = 0\n" +
        "static g_lock: Mutex[i64] = Mutex[i64].new(0)\n" +
        "static g_rw: RwLock[i64] = RwLock[i64].new(0)\n" +
        "fn main() {\n" +
        "  var t1 = thread.spawn(|| -> i64 { g_atomic.fetch_add(1) })\n" +
        "  var t2 = thread.spawn(|| -> i64 { g_lock.with_lock(|mut _x| { g_counter += 1; 0 }) })\n" +
        "  var t3 = thread.spawn(|| -> i64 { g_rw.write(|mut _x| { g_counter += 1; 0 }) })\n" +
        "  let _ = t1.join() + t2.join() + t3.join()\n" +
        "}\n") == 0

    // 4. Lexical guards (`let g = lock.lock(); ...; g.unlock()`, `write_lock`, `try_lock` + `is_locked`, `RawMutex`)
    assert check_snippet(base, "fp_lexical_lock",
        "use std.thread\nuse std.sync.{Mutex, RwLock, RawMutex}\n" +
        "static mut g_counter: i64 = 0\n" +
        "static g_lock: Mutex[i64] = Mutex[i64].new(0)\n" +
        "static g_rw: RwLock[i64] = RwLock[i64].new(0)\n" +
        "static g_raw: RawMutex = RawMutex.new()\n" +
        "fn main() {\n" +
        "  var t1 = thread.spawn(|| -> i64 {\n" +
        "    var g = g_lock.lock()\n" +
        "    g_counter += 1\n" +
        "    g.unlock()\n" +
        "    0\n" +
        "  })\n" +
        "  var t2 = thread.spawn(|| -> i64 {\n" +
        "    var g = g_rw.write_lock()\n" +
        "    g_counter += 1\n" +
        "    g.unlock()\n" +
        "    0\n" +
        "  })\n" +
        "  var t3 = thread.spawn(|| -> i64 {\n" +
        "    var g = g_lock.try_lock()\n" +
        "    if g.is_locked() { g_counter += 1 }\n" +
        "    0\n" +
        "  })\n" +
        "  var t4 = thread.spawn(|| -> i64 {\n" +
        "    g_raw.lock()\n" +
        "    defer { g_raw.unlock() }\n" +
        "    g_counter += 1\n" +
        "    0\n" +
        "  })\n" +
        "  let _ = t1.join() + t2.join() + t3.join() + t4.join()\n" +
        "}\n") == 0

    // 5. Shadowed locals (`let`, `for`, `match`, tuple destructuring) do not trigger static_mut_data_race
    assert check_snippet(base, "fp_shadowing",
        "use std.thread\n" +
        "enum Boxed { Some(i64), None }\n" +
        "static mut g_val: i64 = 0\n" +
        "fn main() {\n" +
        "  let g_val = 42\n" +
        "  var t1 = thread.spawn(|| -> i64 { g_val + 1 })\n" +
        "  let _ = t1.join()\n" +
        "}\n" +
        "fn other() {\n" +
        "  var t2 = thread.spawn(|| -> i64 {\n" +
        "    let opt = Boxed.Some(7)\n" +
        "    var s = 0\n" +
        "    for g_val in 0..4 { s += g_val }\n" +
        "    s += match opt { .Some(g_val) => g_val, .None => 0 }\n" +
        "    let (g_val, _) = (10, 20)\n" +
        "    s + g_val\n" +
        "  })\n" +
        "  let _ = t2.join()\n" +
        "}\n") == 0

    // 6. Deterministic tasks, Shared[Mutex].get().with_lock, and genuine Mutex wrappers remain accepted
    assert check_snippet(base, "fp_det_and_mutex",
        "use std.task\nuse std.thread\nuse std.sync.{Mutex, Shared}\n" +
        "static mut g_shared_cnt: i64 = 0\n" +
        "fn main() {\n" +
        "  var out = Vec[i64].new()\n" +
        "  let r1 = with task.deterministic(7) {\n" +
        "    task.scope[i64](|mut s| {\n" +
        "      let t = s.spawn[i64](|| { out.push(1); out.len() })\n" +
        "      t.join()\n" +
        "    })\n" +
        "  }\n" +
        "  var mu = Mutex[Vec[i64]].new(Vec[i64].new())\n" +
        "  let r2 = with task.multi_thread() {\n" +
        "    task.scope[i64](|mut s| {\n" +
        "      let t = s.spawn[i64](|| { mu.with_lock(|mut v| { v.push(1); v.len() }) })\n" +
        "      t.join()\n" +
        "    })\n" +
        "  }\n" +
        "  let sm = Shared[Mutex[i64]].new(Mutex[i64].new(0))\n" +
        "  let sm1 = sm.clone()\n" +
        "  var th = thread.spawn(move || -> i64 { sm1.get().with_lock(|mut _x| { g_shared_cnt += 1; 0 }) })\n" +
        "  println(r1 + r2 + th.join())\n" +
        "}\n") == 0

    // 7. Payloadless `copy enum` (and plain payloadless `enum`) are Copy captures under `||` and `move ||`
    assert check_snippet(base, "fp_copy_enum",
        "use std.task\nuse std.thread\n" +
        "copy enum Mode { Fast, Slow }\n" +
        "enum PlainTag { A, B }\n" +
        "fn main() {\n" +
        "  var m = Mode.Fast\n" +
        "  var p = PlainTag.A\n" +
        "  let r = task.scope[i64](|mut s| {\n" +
        "    let t1 = s.spawn[i64](|| { match m { .Fast => 1, .Slow => 2 } })\n" +
        "    let t2 = s.spawn[i64](move || { match m { .Fast => 3, .Slow => 4 } })\n" +
        "    let t3 = s.spawn[i64](|| { match p { .A => 5, .B => 6 } })\n" +
        "    let t4 = s.spawn[i64](move || { match p { .A => 7, .B => 8 } })\n" +
        "    t1.join() + t2.join() + t3.join() + t4.join()\n" +
        "  })\n" +
        "  var th = thread.spawn(|| -> i64 { match m { .Fast => 9, .Slow => 10 } })\n" +
        "  println(r + th.join())\n" +
        "}\n") == 0
}

// ---------------------------------------------------------------------------
// 3. Race freedom: zero bypasses on unsynchronized concurrent accesses
// ---------------------------------------------------------------------------

test "race freedom catches default task.scope, thread.Scope.spawn, loop, handlers, and indirect callees" {
    let base = test_dir("race_bypasses")
    defer { let _ = fs.remove_all(base) }

    // 1. Plain `task.scope` (runs on real OS threads by default without `with task.deterministic`)
    assert check_snippet(base, "plain_task_scope_bad",
        "use std.task\n" +
        "fn main() {\n" +
        "  var out = Vec[i64].new()\n" +
        "  let r = task.scope[i64](|mut s| {\n" +
        "    let t = s.spawn[i64](|| { out.push(1); out.len() })\n" +
        "    t.join()\n" +
        "  })\n" +
        "  println(r)\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("captured_mut_data_race")

    // 2. `std.thread.Scope.spawn` rejects captured mut and static mut
    assert check_snippet(base, "thread_scope_mut_bad",
        "use std.thread\n" +
        "fn main() {\n" +
        "  var out = Vec[i64].new()\n" +
        "  thread.scope(|s| { let _ = s.spawn(|| { out.push(1) }) })\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("captured_mut_data_race")

    assert check_snippet(base, "thread_scope_static_bad",
        "use std.thread\n" +
        "static mut g_counter: i64 = 0\n" +
        "fn main() {\n" +
        "  thread.scope(|s| { let _ = s.spawn(|| { g_counter += 1 }) })\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("static_mut_data_race")

    // 3. `NK_LOOP` inside thread.spawn
    assert check_snippet(base, "loop_static_bad",
        "use std.thread\n" +
        "static mut g_counter: i64 = 0\n" +
        "fn main() {\n" +
        "  var t = thread.spawn(|| -> i64 { loop { g_counter += 1; break }; 0 })\n" +
        "  let _ = t.join()\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("static_mut_data_race")

    // 4. Cross-module `static mut` (`state.g_shared`)
    let state_path = fs.path_join(base, "state.grace")
    assert fs.write_text(state_path, "pub static mut g_shared: i64 = 0\n")
    assert check_snippet(base, "cross_mod_static_bad",
        "use std.thread\nuse state\n" +
        "fn main() {\n" +
        "  var t = thread.spawn(|| -> i64 { state.g_shared += 1; 0 })\n" +
        "  let _ = t.join()\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("static_mut_data_race")

    // 5. Indirect named fn callee & closure variable
    assert check_snippet(base, "indirect_fn_bad",
        "use std.thread\n" +
        "static mut g_counter: i64 = 0\n" +
        "fn bump() -> i64 { g_counter += 1; g_counter }\n" +
        "fn main() { var t = thread.spawn(bump); let _ = t.join() }\n") != 0
    assert sys.last_stderr().contains("static_mut_data_race")

    assert check_snippet(base, "closure_var_bad",
        "use std.task\n" +
        "fn main() {\n" +
        "  var out = Vec[i64].new()\n" +
        "  let cl = || -> i64 { out.push(1); out.len() }\n" +
        "  let r = task.scope[i64](|mut s| { let t = s.spawn[i64](cl); t.join() })\n" +
        "  println(r)\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("captured_mut_data_race")

    // 6. Handler expressions in `NK_WITH` and `NK_HANDLE`
    assert check_snippet(base, "with_handler_expr_bad",
        "use std.thread\n" +
        "effect Ask { sync fn ask() -> i64 }\n" +
        "handler Fixed(v: i64) for Ask { sync fn ask() -> i64 { v } }\n" +
        "static mut g_counter: i64 = 0\n" +
        "fn main() {\n" +
        "  var t = thread.spawn(|| -> i64 { with Fixed(g_counter) { Ask.ask() } })\n" +
        "  let _ = t.join()\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("static_mut_data_race")

    assert check_snippet(base, "handle_body_bad",
        "use std.thread\n" +
        "effect Ping { sync fn ping() -> i64 }\n" +
        "static mut g_counter: i64 = 0\n" +
        "fn main() {\n" +
        "  var t = thread.spawn(|| -> i64 {\n" +
        "    handle { Ping.ping() } with Ping { sync fn ping() -> i64 { g_counter += 1; g_counter } }\n" +
        "  })\n" +
        "  let _ = t.join()\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("static_mut_data_race")

    // 7. `!Send` LockGuard captured into `TaskScope.spawn`
    assert check_snippet(base, "task_scope_nonsend_bad",
        "use std.task\nuse std.sync.{Mutex}\n" +
        "fn main() {\n" +
        "  let m = Mutex[i64].new(1)\n" +
        "  var g = m.lock()\n" +
        "  let r = task.scope[i64](|mut s| {\n" +
        "    let t = s.spawn[i64](|| { g.get() })\n" +
        "    t.join()\n" +
        "  })\n" +
        "  println(r)\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("non_send_capture")
}

test "race freedom rejects RwLock.read/try_read, fake sync structs, post-unlock, and downgrade races" {
    let base = test_dir("race_fake_locks")
    defer { let _ = fs.remove_all(base) }

    // 1. Shared RwLock.try_read and RwLock.read do NOT serialize concurrent writes
    assert check_snippet(base, "rw_try_read_bad",
        "use std.thread\nuse std.sync.{RwLock}\n" +
        "static mut g_counter: i64 = 0\n" +
        "static g_rw: RwLock[i64] = RwLock[i64].new(0)\n" +
        "fn main() {\n" +
        "  var t = thread.spawn(|| -> i64 { let _ = g_rw.try_read(|_x| { g_counter += 1 }); 0 })\n" +
        "  let _ = t.join()\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("static_mut_data_race")

    assert check_snippet(base, "rw_read_bad",
        "use std.thread\nuse std.sync.{RwLock}\n" +
        "static mut g_counter: i64 = 0\n" +
        "static g_rw: RwLock[i64] = RwLock[i64].new(0)\n" +
        "fn main() {\n" +
        "  var t = thread.spawn(|| -> i64 { g_rw.read(|_x| { g_counter += 1; 0 }) })\n" +
        "  let _ = t.join()\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("static_mut_data_race")

    // 2. Fake user structs named Shared*/Mutex*/Once* and arbitrary .read/.with_lock methods
    assert check_snippet(base, "fake_shared_bad",
        "use std.task\n" +
        "struct SharedFake { v: i64 }\n" +
        "fn main() {\n" +
        "  var f = SharedFake { v: 0 }\n" +
        "  let r = task.scope[i64](|mut s| {\n" +
        "    let t = s.spawn[i64](|| { f.v += 1; f.v })\n" +
        "    t.join()\n" +
        "  })\n" +
        "  println(r)\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("captured_mut_data_race")

    assert check_snippet(base, "fake_method_bad",
        "use std.thread\n" +
        "static mut g_counter: i64 = 0\n" +
        "struct FakeLock { x: i64 }\n" +
        "impl FakeLock { pub fn with_lock(self, f: fn()) { f() } pub fn read(self, f: fn()) { f() } }\n" +
        "fn main() {\n" +
        "  let fl = FakeLock { x: 0 }\n" +
        "  var t = thread.spawn(|| -> i64 { fl.with_lock(|| { g_counter += 1 }); 0 })\n" +
        "  let _ = t.join()\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("static_mut_data_race")

    // 3. Access after g.unlock() or WriteGuard.downgrade() is unguarded
    assert check_snippet(base, "post_unlock_bad",
        "use std.thread\nuse std.sync.{Mutex}\n" +
        "static mut g_counter: i64 = 0\n" +
        "static g_lock: Mutex[i64] = Mutex[i64].new(0)\n" +
        "fn main() {\n" +
        "  var t = thread.spawn(|| -> i64 {\n" +
        "    var g = g_lock.lock()\n" +
        "    g.unlock()\n" +
        "    g_counter += 1\n" +
        "    0\n" +
        "  })\n" +
        "  let _ = t.join()\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("static_mut_data_race")

    assert check_snippet(base, "post_try_unlock_bad",
        "use std.thread\nuse std.sync.{Mutex}\n" +
        "static mut g_counter: i64 = 0\n" +
        "static g_lock: Mutex[i64] = Mutex[i64].new(0)\n" +
        "fn main() {\n" +
        "  var t = thread.spawn(|| -> i64 {\n" +
        "    var g = g_lock.try_lock()\n" +
        "    if g.is_locked() { g.unlock(); g_counter += 1 }\n" +
        "    0\n" +
        "  })\n" +
        "  let _ = t.join()\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("static_mut_data_race")

    assert check_snippet(base, "post_downgrade_bad",
        "use std.thread\nuse std.sync.{RwLock}\n" +
        "static mut g_counter: i64 = 0\n" +
        "static g_rw: RwLock[i64] = RwLock[i64].new(0)\n" +
        "fn main() {\n" +
        "  var t = thread.spawn(|| -> i64 {\n" +
        "    var g = g_rw.write_lock()\n" +
        "    let rg = g.downgrade()\n" +
        "    g_counter += 1\n" +
        "    let _ = rg.get()\n" +
        "    0\n" +
        "  })\n" +
        "  let _ = t.join()\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("static_mut_data_race")

    // 4. Fresh thread-local Mutex created inside the spawned thread does not synchronize static mut
    assert check_snippet(base, "local_mutex_bad",
        "use std.thread\nuse std.sync.{Mutex}\n" +
        "static mut g_counter: i64 = 0\n" +
        "fn main() {\n" +
        "  var t = thread.spawn(|| -> i64 {\n" +
        "    let local_m = Mutex[i64].new(0)\n" +
        "    local_m.with_lock(|mut _x| { g_counter += 1; 0 })\n" +
        "  })\n" +
        "  let _ = t.join()\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("static_mut_data_race")

    // 5. Thread-local Mutex returned from a struct literal / struct method does NOT synchronize static mut
    assert check_snippet(base, "factory_mutex_bad",
        "use std.thread\nuse std.sync.{Mutex}\n" +
        "static mut g_counter: i64 = 0\n" +
        "struct Factory { x: i64 }\n" +
        "impl Factory { pub fn fresh(self) -> Mutex[i64] { Mutex[i64].new(self.x) } }\n" +
        "fn main() {\n" +
        "  var t = thread.spawn(|| -> i64 {\n" +
        "    Factory { x: 0 }.fresh().with_lock(|mut _x| { g_counter += 1; 0 })\n" +
        "  })\n" +
        "  let _ = t.join()\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("static_mut_data_race")

    assert check_snippet(base, "captured_factory_mutex_bad",
        "use std.thread\nuse std.sync.{Mutex}\n" +
        "static mut g_counter: i64 = 0\n" +
        "struct Factory { x: i64 }\n" +
        "impl Factory { pub fn fresh(self) -> Mutex[i64] { Mutex[i64].new(self.x) } }\n" +
        "fn main() {\n" +
        "  let f = Factory { x: 0 }\n" +
        "  var t = thread.spawn(|| -> i64 {\n" +
        "    f.fresh().with_lock(|mut _x| { g_counter += 1; 0 })\n" +
        "  })\n" +
        "  let _ = t.join()\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("static_mut_data_race")

    // 6. 2-hop container alias (`let b = a; let c = b`) is still a mutable shared capture
    assert check_snippet(base, "two_hop_alias_bad",
        "use std.task\n" +
        "fn main() {\n" +
        "  var a = Vec[i64].new()\n" +
        "  let b = a\n" +
        "  let c = b\n" +
        "  let r = task.scope[i64](|mut s| {\n" +
        "    let t = s.spawn[i64](|| { c.len() })\n" +
        "    t.join()\n" +
        "  })\n" +
        "  println(r)\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("captured_mut_data_race")

    // 7. Reassigning a held lexical guard to `try_lock()` drops the old guard without guaranteeing lock
    assert check_snippet(base, "reassign_guard_bad",
        "use std.thread\nuse std.sync.{Mutex}\n" +
        "static mut g_counter: i64 = 0\n" +
        "static g_lock: Mutex[i64] = Mutex[i64].new(0)\n" +
        "fn main() {\n" +
        "  var t = thread.spawn(|| -> i64 {\n" +
        "    var g = g_lock.lock()\n" +
        "    g = g_lock.try_lock()\n" +
        "    g_counter += 1\n" +
        "    0\n" +
        "  })\n" +
        "  let _ = t.join()\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("static_mut_data_race")

    // 8. Closure created under a lock and invoked after unlock must not inherit lock protection
    assert check_snippet(base, "closure_under_lock_bad",
        "use std.thread\nuse std.sync.{Mutex}\n" +
        "static mut g_counter: i64 = 0\n" +
        "static g_lock: Mutex[i64] = Mutex[i64].new(0)\n" +
        "fn main() {\n" +
        "  var t = thread.spawn(|| -> i64 {\n" +
        "    var g = g_lock.lock()\n" +
        "    let f = || { g_counter += 1 }\n" +
        "    g.unlock()\n" +
        "    f()\n" +
        "    0\n" +
        "  })\n" +
        "  let _ = t.join()\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("static_mut_data_race")

    assert check_snippet(base, "closure_under_with_lock_bad",
        "use std.thread\nuse std.sync.{Mutex}\n" +
        "static mut g_counter: i64 = 0\n" +
        "static g_lock: Mutex[i64] = Mutex[i64].new(0)\n" +
        "fn main() {\n" +
        "  var t = thread.spawn(|| -> i64 {\n" +
        "    let f = g_lock.with_lock(|mut _x| { || { g_counter += 1 } })\n" +
        "    f()\n" +
        "    0\n" +
        "  })\n" +
        "  let _ = t.join()\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("static_mut_data_race")

    // 9. Wrapped / conditional / match / take spawn arguments cannot bypass race or !Send checks
    assert check_snippet(base, "spawn_block_wrap_bad",
        "use std.task\n" +
        "fn main() {\n" +
        "  var out = Vec[i64].new()\n" +
        "  let r = task.scope[i64](|mut s| {\n" +
        "    let t = s.spawn[i64]({ || { out.push(1); out.len() } })\n" +
        "    t.join()\n" +
        "  })\n" +
        "  println(r)\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("captured_mut_data_race")

    assert check_snippet(base, "spawn_if_wrap_bad",
        "use std.task\n" +
        "fn main() {\n" +
        "  var out = Vec[i64].new()\n" +
        "  let cond = true\n" +
        "  let r = task.scope[i64](|mut s| {\n" +
        "    let t = s.spawn[i64](if cond { || { out.push(1); out.len() } } else { || { 0 } })\n" +
        "    t.join()\n" +
        "  })\n" +
        "  println(r)\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("captured_mut_data_race")

    assert check_snippet(base, "spawn_match_wrap_bad",
        "use std.task\n" +
        "fn main() {\n" +
        "  var out = Vec[i64].new()\n" +
        "  let cond = true\n" +
        "  let r = task.scope[i64](|mut s| {\n" +
        "    let t = s.spawn[i64](match cond { true => || { out.push(1); out.len() }, false => || { 0 } })\n" +
        "    t.join()\n" +
        "  })\n" +
        "  println(r)\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("captured_mut_data_race")

    assert check_snippet(base, "spawn_take_wrap_bad",
        "use std.task\n" +
        "fn main() {\n" +
        "  var out = Vec[i64].new()\n" +
        "  let cl = || -> i64 { out.push(1); out.len() }\n" +
        "  let r = task.scope[i64](|mut s| {\n" +
        "    let t = s.spawn[i64](take cl)\n" +
        "    t.join()\n" +
        "  })\n" +
        "  println(r)\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("captured_mut_data_race")

    assert check_snippet(base, "spawn_block_nonsend_bad",
        "use std.task\nuse std.sync.{Mutex}\n" +
        "fn main() {\n" +
        "  let m = Mutex[i64].new(1)\n" +
        "  var g = m.lock()\n" +
        "  let r = task.scope[i64](|mut s| {\n" +
        "    let t = s.spawn[i64]({ || { g.get() } })\n" +
        "    t.join()\n" +
        "  })\n" +
        "  println(r)\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("non_send_capture")

    // 10. Aliased `use std.task as t; with t.deterministic(7)` does not activate sim_is_active(),
    //     so checker must keep race checks active.
    assert check_snippet(base, "aliased_task_det_bad",
        "use std.task as t\n" +
        "fn main() {\n" +
        "  var out = Vec[i64].new()\n" +
        "  let r = with t.deterministic(7) {\n" +
        "    t.scope[i64](|mut s| {\n" +
        "      let h = s.spawn[i64](|| { out.push(1); out.len() })\n" +
        "      h.join()\n" +
        "    })\n" +
        "  }\n" +
        "  println(r)\n" +
        "}\n") != 0
    assert sys.last_stderr().contains("captured_mut_data_race")
}

// ---------------------------------------------------------------------------
// 4. Reserved `take` keyword diagnostic (free/extern only; member methods ok)
// ---------------------------------------------------------------------------

test "reserved take keyword rejects free/extern fn take but allows member methods" {
    let base = test_dir("kw_take")
    defer { let _ = fs.remove_all(base) }

    assert check_snippet(base, "kw_take_fn",
        "fn take(x: i64) -> i64 { x + 1 }\n" +
        "fn main() { println(take(41)) }\n") != 0
    assert sys.last_stderr().contains("reserved_keyword_fn_name")

    assert check_snippet(base, "kw_take_extern",
        "extern \"C\" {\n" +
        "  fn take(x: i64) -> i64\n" +
        "}\n" +
        "fn main() { println(0) }\n") != 0
    assert sys.last_stderr().contains("reserved_keyword_fn_name")

    // Impl/trait methods named `take` remain valid and callable as `b.take()`
    assert run_snippet(base, "kw_take_method_ok",
        "trait Takeable { fn take(self) -> i64 }\n" +
        "struct Box { v: i64 }\n" +
        "impl Takeable for Box { pub fn take(self) -> i64 { self.v } }\n" +
        "fn main() { let b = Box { v: 42 }; println(b.take()) }\n", "-O2") == 0
    assert sys.last_stdout().contains("42")
}
