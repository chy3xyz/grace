# Static Verification, DBM Prover & Contracts

Grace’s compiler includes a relational prover ([compiler/relprove.grace](../compiler/relprove.grace)). For every integer value and container length it tracks a range and a set of difference bounds (`a - b <= k`), the kind of fact a Difference-Bound Matrix (DBM) holds. It runs as part of semantic checking and needs no external solver and no annotations.

The prover records where an index is certainly in bounds or a divisor is certainly nonzero. When the compiler lowers those expressions to Grace’s intermediate representation (MIR), it omits the corresponding runtime branches and traps. Anything the prover cannot show keeps its check, so a missing proof costs a compare-and-branch, never safety.

## 1. What the DBM Verifier Proves Automatically

1. **Index bounds** follow from loop ranges, branch conditions, preconditions and arithmetic. For `v[i]` the prover needs `0 <= i < v.len()`. This covers `Vec`, `Bytes`, `str` bytes, `const` tables, `Bytes.read_*`/`write_*`, and SIMD loads and stores.
2. **Nonzero divisors** follow from comparisons such as `d != 0` or `d > 0`, and from relations: `x < y` makes `y - x` a safe divisor. These facts apply to `a / d` and `a % d`.
3. **Function contracts** express preconditions with `requires` and postconditions with `ensures`. A caller may rely on a callee’s `ensures`, because it is either proved or checked at run time. See `std.math` and `std.mem` for examples.
4. **Guard facts** come from comparisons in `if`, `while`, `match` guards, `check cond else ...` and `assert cond`. They apply on paths where the condition holds.

Facts combine. All of these are proved:

```grace
fn gap(v: Vec[i64], a: i64, b: i64) -> i64 {
    if a >= 0 && a <= b && b < v.len() { return v[b] - v[a] } // a <= b < len
    0
}

fn lower_bound(v: Vec[i64], x: i64) -> i64 {
    var lo: i64 = 0
    var hi = v.len()
    while lo < hi {
        let mid = lo + (hi - lo) / 2   // lo <= mid < hi
        if v[mid] < x { lo = mid + 1 } else { hi = mid }
    }
    lo
}

fn dot(a: Vec[i64], b: Vec[i64]) -> i64 {
    if a.len() != b.len() { return 0 }
    var sum: i64 = 0
    for i in 0..a.len() { sum += a[i] * b[i] } // equal lengths
    sum
}

fn main() -> i64 {
    let v: Vec[i64] = [1, 3, 5, 7]
    assert gap(v, 1, 3) == 4
    assert lower_bound(v, 5) == 2
    assert dot(v, v) == 84
    0
}
```

### Write offsets so they cannot wrap

Integer arithmetic wraps by default, and the prover respects that. `at + 4 <= v.len()` does **not** make `v[at + 3]` safe: with `at` near the top of `i64`, `at + 4` wraps to a negative number and the test passes. Move the constant to the side that is known to be small:

```grace
fn record(v: Vec[i64], at: i64) -> i64 {
    if at >= 0 && at <= v.len() - 4 {
        return v[at] + v[at + 3] // both proved
    }
    0
}

fn main() -> i64 {
    let v: Vec[i64] = [1, 2, 3, 4]
    assert record(v, 0) == 5
    assert record(v, 1) == 0
    0
}
```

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

## 4. When a Proof Stops Holding

Facts belong to *values*, not to names. Shadowing `v` or `i` with a new `let` starts from nothing, and the old binding’s facts stay with the old binding. Facts are dropped when control flow or a mutation can change what they describe.

1. **Length changes:** `v.pop()`, `v.clear()`, reassignment and the like replace the length of `v`. `v.push(x)` keeps every index that was valid before.
2. **Variable & compound mutations:** `d = 0` or `d -= 5` gives `d` a new value; what was known about the old one no longer applies to `d`.
3. **Aliases and callees:** A `Vec` is a handle, so a resize is visible through every other name for it. The prover works out which functions can resize a container they did not create, including through closures, effect handlers, trait objects, globals and destructors, and drops the lengths those calls could change. A struct field that only ever holds a fresh container, and is never handed out, cannot be affected through another name.
4. **Closures, `defer` and `var &r = mut d`:** Variables they change are not tracked at all, and their bodies start with no facts about values that can change before they run.
5. **Branch joins (`if` / `else` / `match` / `catch`):** Only what holds on every path survives. A loop body may run zero times, so a check inside it proves nothing after it.
6. **Loops (`for` / `while` / `loop`):** The prover guesses relations that hold on entry and keeps those that still hold after the body, until the set is stable.
7. **Integer width, signedness & cast soundness:** Preconditions (`requires`), postconditions (`ensures`), and refinement predicates respect each integer type’s bit width and signedness (`i8`–`i64`, `u8`–`u64`), apply explicit `as` cast truncation/extension, and refuse to fold overflowing arithmetic or narrow/sign-changing value assumptions. Whenever a condition cannot be proved soundly, the verifier falls back to unknown and retains the runtime trap (`precondition_failed`, `refinement_failed`, `index_oob`, or `div_by_zero`).

### What is trusted

Raw memory code (`std.mem`, `__mem`) is outside the language’s guarantees. The prover assumes it does not change a container’s length by writing to its header. A container shared between threads must be protected by a lock, as it must be anyway.

### Checking the prover (`--verify-proofs`)

`grace build`, `run` and `test` accept `--verify-proofs`. It keeps every check the prover would have removed, and makes those checks trap with `proof_violation` if one ever fails. That would be a compiler bug: please report it.

```bash
grace test app_tests.grace --verify-proofs
```

`tools/proof_fuzz.py` uses this mode to attack the prover with random programs. See [tools/README.md](../tools/README.md).

The prover only decides which checks are needed. To look for mistakes in the optimizer that runs after it, use [`grace opt-check`](./guide-build.md#checking-the-optimizer-on-your-code-grace-opt-check).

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
