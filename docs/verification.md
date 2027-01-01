# Static Verification, DBM Prover & Contracts

Grace’s compiler uses an Octagon / Difference-Bound Matrix (DBM) verifier to track relationships between values. It runs as part of semantic checking and needs no external solver.

The verifier records where it has proved an index is in bounds or a divisor is nonzero. When the compiler lowers those expressions to Grace’s intermediate representation (MIR), it can omit the corresponding runtime branches and traps. Other checks remain in place.

## 1. What the DBM Verifier Proves Automatically

1. **Index bounds** can follow from loop ranges, branch conditions and preconditions. For `v[i]`, the verifier looks for `0 <= i < v.len()`.
2. **Nonzero divisors** can follow from comparisons such as `d != 0` or `d > 0`. These facts apply to `a / d` and `a % d`.
3. **Function contracts** express preconditions with `requires` and postconditions with `ensures`. See `std.math` and `std.mem` for examples.
4. **Guard facts** come from supported comparisons in `check cond else ...` or `assert cond`. They apply on paths where the condition holds. Later mutations can invalidate them.

## 2. Inspecting Proofs Live (`grace check` & `grace build`)

Save the next example as `app.grace`. Use `grace check` for proof counts and `--emit-mir` to inspect the generated code.

```bash
grace check app.grace
grace build app.grace --emit-mir -o app.mir
grace build app.grace --release -o app
```

The check summary reports checked functions, bounds, nonzero divisors (`div0`), preconditions and refinements. These counts include checked dependencies. In `app.mir`, look for `@safe_get` and `@checked_div` to see how the compiler uses the preconditions below. A regular build reports the target, optimization level and elapsed time.

After parsing, `grace check` can reuse statistics from a previous diagnostic-free check of the same inputs. Set `GRACE_NO_CACHE=1` to rerun the verifier. Native builds always perform semantic checks before looking up the executable.

## 3. Preconditions (`requires`), Postconditions (`ensures`) & `check`

Declare relational contracts right on function signatures using `requires` and `ensures`. At untrusted boundaries, use `check cond else return/throw` to validate once at runtime and hand the proven fact to the DBM verifier for all remaining statements in the block:

```grace
use std.math
use std.mem

// Precondition injects `idx >= 0 && idx < v.len()` -> `v[idx]` bounds check elided!
fn safe_get(v: Vec[i64], idx: i64) -> i64
    requires idx >= 0 && idx < v.len()
{
    v[idx]
}

// Precondition injects `d != 0` -> `a / d` division-by-zero check elided!
fn checked_div(a: i64, d: i64) -> i64
    requires d != 0
{
    a / d
}

fn average(v: Vec[i64]) -> i64 {
    let n = v.len()
    check n > 0 else return 0  // Runtime check once; DBM now knows `n > 0`!

    var sum: i64 = 0
    for i in 0..n {
        sum += v[i]            // DBM proves `0 <= i < v.len()` -> bounds check elided!
    }
    sum / n                    // DBM proves `n > 0` -> div0 check elided!
}

fn main() -> i64 {
    var xs = Vec.with_capacity(4)
    xs.push(10); xs.push(20); xs.push(30); xs.push(40)

    assert safe_get(xs, 2) == 30
    assert checked_div(42, 6) == 7
    assert average(xs) == 25

    // Stdlib functions also carry DBM contracts:
    assert math.div_ceil(10, 3) == 4    // requires a >= 0 && b > 0
    assert math.clamp(99, 0, 10) == 10  // requires lo <= hi
    assert mem.align_up(13, 8) == 16    // requires align > 0
    0
}
```

### Guarding With `if` and `while`

Relational guards inside `if` and `while` narrow DBM facts strictly inside the guarded branch and never leak outside:

```grace
fn safe_ratio(num: i64, den: i64) -> i64 {
    if den != 0 {
        return num / den // DBM proves `den != 0` -> div0 check elided
    }
    0
}

fn sum_prefix(v: Vec[i64], limit: i64) -> i64 {
    var i: i64 = 0
    var acc: i64 = 0
    while i < v.len() && i < limit {
        acc += v[i]      // DBM proves `0 <= i < v.len()` -> bounds check elided
        i += 1
    }
    acc
}

fn main() -> i64 {
    var v = Vec.new()
    v.push(4); v.push(5); v.push(6)
    assert safe_ratio(20, 4) == 5
    assert safe_ratio(20, 0) == 0
    assert sum_prefix(v, 2) == 9
    0
}
```

## 4. Sound Flow-Sensitive Proof Invalidation

A proof depends on the values and collection lengths used to establish it. The verifier invalidates affected facts when control flow or mutations can change them.

1. **Length-shrinking mutations:** Calling `v.clear()`, `v.pop()`, or a `mut self` method immediately invalidates any prior `i < v.len()` fact.
2. **Variable & compound mutations:** Writing `d = 0` or `d -= 5` inside `if d != 0 { ... }` immediately invalidates `d != 0`.
3. **Mutable aliases (`var &r = mut d`):** Mutating `r = 0` invalidates DBM facts on the aliased variable `d`.
4. **Branch joins (`if` / `else` / `match` / `catch`):** Facts and constant values after branches are the **intersection** of all paths — a fact invalidated or assigned conflicting constants across branches is never resurrected after the join.
5. **Loop back-edges (`for` / `while` / `loop`):** Before checking a loop body, Grace pre-scans mutations inside the body so `v.clear()` after `v[i]` in a loop never produces a stale bounds proof on the next iteration, and only preserves non-negative index facts across small bounded increments (`i += k` inside a length-bounded loop).
6. **Integer width, signedness & cast soundness:** Preconditions (`requires`), postconditions (`ensures`), and refinement predicates respect each integer type’s bit width and signedness (`i8`–`i64`, `u8`–`u64`), apply explicit `as` cast truncation/extension, and refuse to fold overflowing arithmetic or narrow/sign-changing value assumptions. Whenever a condition cannot be proved soundly, the verifier falls back to unknown and retains the runtime trap (`precondition_failed`, `refinement_failed`, `index_oob`, or `div_by_zero`).

## 5. Checked Integer Arithmetic (`--checked-arith`)

Release builds keep bounds and division-by-zero checks unless the verifier proves them redundant. Pass `--checked-arith` to enable additional signed overflow traps.

```bash
grace build app.grace --release --checked-arith -o app
grace run app.grace --checked-arith
```

## 6. Refined Types (Language Spec)

In the [Grace Language Specification](../grammar.html) (Section 9) and [Architecture Spec](../spec.html) (Pillar 5), the DBM verifier also extends to **statically verified refined types**:

```grace
// Spec syntax (GRACE.md Section 9)
pub type NonEmpty[T] = Vec[T] where self.len() > 0
pub type Percent = u8 where self <= 100
```

The specification describes a static proof at construction time and fallible constructors such as `Percent.try_new(n)` for runtime values. The examples above use the implemented `requires` and `check` forms for these constraints.

## 7. P1 Prototypes: Container Length Lower Bounds & Race Freedom

Two static analyses extend Pillar 5 and Pillar 2 without adding an SMT solver or Rust-style `Send`/`Sync` trait calculus:

- **Container refinement length lower bounds** (`compiler/checker.grace`, `tests/p1_refinement_race_tests.grace`): for a refined container type such as `{ v: Vec[i64] | v.len() > 0 }`, the predicate's bound variable is substituted into the receiver of a zero-argument `.len()` call, and `len OP literal` comparisons are evaluated against static length bounds (`0` for `new`/`with_capacity`/empty array literals, `>= 1` for array literals and values already bound to a `len > 0` refinement). Statically empty constructions are rejected at `grace check` with `refinement_violated`; unprovable lengths remain `REQ_UNKNOWN` and are never falsely rejected. **Runtime enforcement:** named refined container aliases (`type NonEmpty = { v: Vec[T] | v.len() > 0 }`) now unwrap through `ml_unwrap_type_alias` in MIR kind/mty/velem/type-tag inference, so `.len()` predicates lower and execute at runtime (`refinement_failed` trap on violation) in addition to the static `refinement_violated` check. **Keyword diagnostic:** earlier "missing nested call" / "inline folding" reports were traced to a single root cause: `take` is a reserved unary ownership operator (`'take' UnaryExpr`), while `p_ident_sym` also accepts keywords in declaration position. A declaration `fn take(...)` was therefore accepted silently, yet every `take(x)` call parsed as `UOP_TAKE(x)` and discarded the user function without a diagnostic. Since v0.5.5 parser hardening, `parse_fn_item` rejects `fn take` with `error[reserved_keyword_fn_name]` (fail-closed). Ordinary nested calls such as `println(first_len([1, 2, 3]))` parse and lower correctly regardless of blank lines, `@cold`, or callee body size.
- **Race freedom for mutable statics and captured aliases** (`compiler/checker.grace`, `tests/p1_refinement_race_tests.grace`): detached OS thread closures (`thread.spawn`, `ThreadPool.submit`/`try_submit`) already undergo structural `!Send` capture checking; the prototype extends that scan via `g_global_mut` to reject unsynchronized `static mut` access with `static_mut_data_race`. Under `with task.multi_thread()`, `TaskScope.spawn` closures additionally reject unsynchronized captured outer mutable bindings (`LF_MUT`) with `captured_mut_data_race`. Accesses inside `Mutex.with_lock` / `try_with_lock` and `RwLock.read|write|try_read|try_write` closures are synchronized; `Mutex`/`RwLock`/`AtomicI64`/`AtomicBool`/`Shared` and other `std.sync` wrappers are exempt; deterministic `task.scope`/`task.deterministic` executions remain single-threaded and unaffected. **Prototype boundary:** `task.multi_thread()` without `task.scope` and higher-order alias graphs are not yet analyzed.

> Try the live interactive Wasm32 DBM verifier right on the [Grace homepage](../index.html#proved) to see how `0 <= i < n` and `d != 0` affect check elimination.

Next: explore explicit capabilities, custom effects, and deterministic concurrency in [Algebraic Effects, Errors & Deterministic Concurrency](./effects.html).
