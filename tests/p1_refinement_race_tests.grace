use std.fs
use std.str
use std.sys

// Prototype P1: static enforcement of container refinement length lower
// bounds and race freedom for mutable statics in detached thread closures.
// The snippets are checked via `grace check` subprocesses so that the test
// file itself does not embed a refined container predicate in MIR lowering.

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

fn run_snippet(dir: str, name: str, source: str) -> i64 with fs.Write {
    let path = fs.path_join(dir, name + ".grace")
    assert fs.write_text(path, source)
    let grace_bin = sys.env("GRACE_TEST_BIN") ?? "./build/grace"
    var argv = StrVec.new()
    argv.push(grace_bin)
    argv.push("run")
    argv.push("--checked-arith")
    argv.push(path)
    sys.exec_capture(argv)
}

fn test_dir() -> str with fs.Write {
    let base = fs.path_join(sys.temp_dir(), "grace_p1_refine_race_" + str.from_i64(sys.pid()))
    assert fs.mkdir_all(base)
    base
}

test "container refinement rejects an empty Vec constructor" {
    let base = test_dir()
    defer { let _ = fs.remove_all(base) }
    let rc = check_snippet(base, "empty_vec",
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "fn main() { let b: NonEmpty = Vec[i64].new()\n println(b.len()) }\n")
    assert rc != 0
    assert sys.last_stderr().contains("refinement_violated")
}

test "container refinement rejects with_capacity as length zero" {
    let base = test_dir()
    defer { let _ = fs.remove_all(base) }
    let rc = check_snippet(base, "capacity_vec",
        "type NonEmpty = { v: Vec[i64] | v.len() >= 1 }\n" +
        "fn main() { let b: NonEmpty = Vec[i64].with_capacity(16)\n println(b.len()) }\n")
    assert rc != 0
    assert sys.last_stderr().contains("refinement_violated")
}

test "container refinement accepts non-empty values and propagates proofs" {
    let base = test_dir()
    defer { let _ = fs.remove_all(base) }
    let rc = check_snippet(base, "nonempty_ok",
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "fn take_nonempty(x: NonEmpty) -> bool { x.len() > 0 }\n" +
        "fn main() { let b: NonEmpty = [1, 2, 3]\n assert take_nonempty(b) }\n")
    assert rc == 0
}

test "detached thread closure rejects unsynchronized static mut" {
    let base = test_dir()
    defer { let _ = fs.remove_all(base) }
    let rc = check_snippet(base, "race_bad",
        "use std.thread\n" +
        "static mut g_counter: i64 = 0\n" +
        "fn main() {\n" +
        "  var t = thread.spawn(|| { g_counter += 1 })\n" +
        "  let _ = t.join()\n" +
        "}\n")
    assert rc != 0
    assert sys.last_stderr().contains("static_mut_data_race")
}

test "detached thread closure accepts AtomicI64 and Mutex.with_lock" {
    let base = test_dir()
    defer { let _ = fs.remove_all(base) }
    let rc1 = check_snippet(base, "race_atomic",
        "use std.thread\nuse std.sync.{AtomicI64}\n" +
        "static g_atomic: AtomicI64 = AtomicI64.new(0)\n" +
        "fn main() {\n" +
        "  var t = thread.spawn(|| { let _ = g_atomic.fetch_add(1) })\n" +
        "  let _ = t.join()\n" +
        "}\n")
    assert rc1 == 0
    let rc2 = check_snippet(base, "race_lock",
        "use std.thread\nuse std.sync.{Mutex}\n" +
        "static mut g_counter: i64 = 0\n" +
        "static g_lock: Mutex[i64] = Mutex[i64].new(0)\n" +
        "fn main() {\n" +
        "  var t = thread.spawn(|| { g_lock.with_lock(|mut x| { g_counter += 1 }) })\n" +
        "  let _ = t.join()\n" +
        "}\n")
    assert rc2 == 0
}

test "integer refinement and contract checks remain intact" {
    let base = test_dir()
    defer { let _ = fs.remove_all(base) }
    let rc = check_snippet(base, "int_refine",
        "type P = { p: i64 | p > 0 }\n" +
        "fn inc(p: P) -> P { let q: P = p + 1\n q }\n" +
        "fn main() { let a: P = 3\n println(inc(a)) }\n")
    assert rc == 0
}

test "multi_thread TaskScope.spawn rejects captured mutable alias" {
    let base = test_dir()
    defer { let _ = fs.remove_all(base) }
    let rc = check_snippet(base, "mt_bad",
        "use std.task\n" +
        "fn main() {\n" +
        "  var out = Vec[i64].new()\n" +
        "  let r = with task.multi_thread() {\n" +
        "    task.scope[i64](|mut s| {\n" +
        "      let t = s.spawn[i64](|| { out.push(1); out.len() })\n" +
        "      t.join()\n" +
        "    })\n" +
        "  }\n" +
        "  println(r)\n" +
        "}\n")
    assert rc != 0
    assert sys.last_stderr().contains("captured_mut_data_race")
}

test "deterministic tasks and Mutex-guarded aliases are exempt" {
    let base = test_dir()
    defer { let _ = fs.remove_all(base) }
    let rc1 = check_snippet(base, "mt_det",
        "use std.task\n" +
        "fn main() {\n" +
        "  var out = Vec[i64].new()\n" +
        "  let r = with task.deterministic(7) {\n" +
        "    task.scope[i64](|mut s| {\n" +
        "      let t = s.spawn[i64](|| { out.push(1); out.len() })\n" +
        "      t.join()\n" +
        "    })\n" +
        "  }\n" +
        "  println(r)\n" +
        "}\n")
    assert rc1 == 0
    let rc2 = check_snippet(base, "mt_lock",
        "use std.task\nuse std.sync.{Mutex}\n" +
        "fn main() {\n" +
        "  var out = Mutex[Vec[i64]].new(Vec[i64].new())\n" +
        "  let r = with task.multi_thread() {\n" +
        "    task.scope[i64](|mut s| {\n" +
        "      let t = s.spawn[i64](|| { out.with_lock(|mut v| { v.push(1); v.len() }) })\n" +
        "      t.join()\n" +
        "    })\n" +
        "  }\n" +
        "  println(r)\n" +
        "}\n")
    assert rc2 == 0
}

test "refined container predicates pass MIR lowering at runtime" {
    let base = test_dir()
    defer { let _ = fs.remove_all(base) }
    let rc = run_snippet(base, "refine_runtime",
        "type NonEmpty = { v: Vec[i64] | v.len() > 0 }\n" +
        "fn take_nonempty(x: NonEmpty) -> i64 { x.len() }\n" +
        "fn main() {\n" +
        "  let b: NonEmpty = [1, 2, 3]\n" +
        "  assert take_nonempty(b) == 3\n" +
        "  var a = Vec[i64].new()\n" +
        "  a.push(7)\n" +
        "  if a.len() > 0 { let c: NonEmpty = a\n assert take_nonempty(c) == 1 }\n" +
        "  println(\"refine_runtime ok\")\n" +
        "}\n")
    assert rc == 0
    assert sys.last_stdout().contains("refine_runtime ok")
}

test "named container aliases resolve .len in MIR lowering" {
    let base = test_dir()
    defer { let _ = fs.remove_all(base) }
    let rc = run_snippet(base, "alias_cold",
        "type Names = Vec[i64]\n" +
        "@cold\n" +
        "fn first_len(x: Names) -> i64 { x.len() }\n" +
        "fn main() { println(first_len([1, 2, 3])) }\n")
    assert rc == 0
    assert sys.last_stdout().contains("3")
}

test "reserved take keyword cannot silently hijack a function call" {
    let base = test_dir()
    defer { let _ = fs.remove_all(base) }
    let rc = check_snippet(base, "kw_take_fn",
        "fn take(x: i64) -> i64 { x + 1 }\n" +
        "fn main() { println(take(41)) }\n")
    assert rc != 0
    assert sys.last_stderr().contains("reserved_keyword_fn_name")

    let rc2 = check_snippet(base, "kw_take_method",
        "struct Box { v: i64 }\n" +
        "impl Box { pub fn take(self) -> i64 { self.v } }\n")
    assert rc2 != 0
    assert sys.last_stderr().contains("reserved_keyword_fn_name")
}
