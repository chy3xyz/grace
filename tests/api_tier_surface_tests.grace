// tests/api_tier_surface_tests.grace — `@stable` / `@experimental` / `@internal`
// fail-closed attributes and the machine-readable `grace api surface` / `grace api diff`
// contract (docs/api-stability.md §2–§5, GRACE.md §3.2).
//
// Zero Silent Cost / Zero Silent Danger: tier attributes and snapshots add zero
// runtime cost, warnings never block compilation, invalid tier attributes fail
// closed, and `--strict` refuses breaking changes to Stable API items.

use std.fs
use std.str
use std.sys

fn api_bin() -> str {
    let b = sys.env("GRACE_TEST_BIN")
    if str.len(b) > 0 { b } else { "./build/grace" }
}

fn api_work_dir(name: str) -> str with fs.Write {
    let d = fs.path_join(sys.temp_dir(), "grace_api_tier_" + name + "_" + str.from_i64(sys.pid()))
    assert fs.mkdir_all(d)
    d
}

fn api_run(args: StrVec) -> i64 {
    var argv = StrVec.new()
    argv.push(api_bin())
    for a in args { argv.push(a) }
    sys.exec_capture(argv)
}

fn api_out() -> str {
    sys.last_stdout() + sys.last_stderr()
}

fn api_count(haystack: str, needle: str) -> i64 {
    var cnt: i64 = 0
    var pos: i64 = 0
    let nlen = str.len(needle)
    while nlen > 0 {
        let hit = str.find_from(haystack, needle, pos)
        if hit < 0 { break }
        cnt += 1
        pos = hit + nlen
    }
    cnt
}

const BASE_SRC = "@stable\npub fn stable_fn() -> i64 { 1 }\n@experimental\npub fn exp_fn() -> i64 { 2 }\n@internal\npub fn int_fn() -> i64 { 3 }\npub fn caller() -> i64 { stable_fn() + exp_fn() + int_fn() }\n"

test "API tier attributes warn at use sites without blocking check" {
    let d = api_work_dir("warnings")
    let path = fs.path_join(d, "tiers.grace")
    assert fs.write_text(path, BASE_SRC)
    let rc = api_run(["check", path])
    let out = api_out()
    assert(rc == 0, "expected check exit 0:\n" + out)
    assert(api_count(out, "warning[experimental_api]") == 1, "one experimental warning:\n" + out)
    assert(api_count(out, "warning[internal_api]") == 1, "one internal warning:\n" + out)
    assert(str.contains(out, "exp_fn is @experimental"), "experimental name in warning")
    assert(str.contains(out, "int_fn is @internal"), "internal name in warning")
    assert(!str.contains(out, "warning[experimental_api]: stable_fn"), "stable_fn has no warning")
    assert(str.contains(out, "tiers.grace:7:"), "exact use-site line reported")
}

test "API tier attributes work on structs, methods and consts" {
    let d = api_work_dir("items")
    let path = fs.path_join(d, "items.grace")
    let src = "@experimental\npub struct Exp { pub x: i64 }\n@stable\npub struct Ok { pub y: i64 }\n@internal\npub const INTERNAL_C: i64 = 7\nimpl Ok {\n    @experimental\n    pub fn new_exp(self) -> i64 { self.y }\n}\npub fn use_all() -> i64 {\n    let a = Exp { x: 1 }\n    let b = Ok { y: 2 }\n    b.new_exp() + INTERNAL_C + a.x\n}\n"
    assert fs.write_text(path, src)
    let rc = api_run(["check", path])
    let out = api_out()
    assert(rc == 0, "expected check exit 0:\n" + out)
    assert(api_count(out, "warning[experimental_api]") == 2, "two experimental use warnings:\n" + out)
    assert(api_count(out, "warning[internal_api]") == 1, "one internal const warning:\n" + out)
}

test "invalid API tier attributes fail closed with error[api_tier_attr]" {
    let d = api_work_dir("errors")
    var i = 0
    let cases = [
        "@!stable\npub fn f() {}\n",
        "@stable\n@experimental\npub fn f() {}\n",
        "@experimental\n@experimental\npub fn f() {}\n",
        "@stable(\"x\")\npub fn f() {}\n",
        "pub struct S {\n    @internal\n    pub x: i64\n}\n"
    ]
    while i < cases.len() {
        let path = fs.path_join(d, "bad_" + str.from_i64(i) + ".grace")
        assert fs.write_text(path, cases[i])
        let rc = api_run(["check", path])
        let out = api_out()
        assert(rc != 0, "case " + str.from_i64(i) + " must fail closed")
        assert(str.contains(out, "error[api_tier_attr]"), "case " + str.from_i64(i) + " must report api_tier_attr:\n" + out)
        i += 1
    }
}

test "grace api surface emits sorted canonical JSONL with tier and deprecated metadata" {
    let d = api_work_dir("surface")
    let path = fs.path_join(d, "mod_a.grace")
    let src = "@deprecated(\"use stable_fn\")\n@stable\npub fn old_fn() -> i64 { 1 }\n@experimental\npub fn exp_fn() -> i64 { 2 }\npub fn stable_fn() -> i64 { 3 }\n"
    assert fs.write_text(path, src)
    let out_file = fs.path_join(d, "surface.jsonl")
    let rc = api_run(["api", "surface", d, "--out", out_file])
    assert(rc == 0, "surface exit 0: " + api_out())
    let text = fs.read_text(out_file)
    let lines = str.split(text, "\n")
    var count = 0
    var prev = ""
    var li = 0
    while li < lines.len() {
        let ln = str.trim(lines.get(li))
        if str.len(ln) > 0 {
            assert(str.starts_with(ln, "{\"module\":"), "canonical JSONL line")
            assert(str.contains(ln, "\"tier\":"), "tier field present")
            assert(str.contains(ln, "\"deprecated\":"), "deprecated field present")
            if str.len(prev) > 0 { assert(str.cmp(prev, ln) < 0, "deterministic sorted order") }
            prev = ln
            count += 1
        }
        li += 1
    }
    assert(count == 3, "three public items: " + text)
    assert(str.contains(text, "\"name\":\"exp_fn\",\"signature\":\"pub fn exp_fn() -> i64\",\"tier\":\"experimental\",\"deprecated\":false"), "experimental item metadata")
    assert(str.contains(text, "\"name\":\"old_fn\",\"signature\":\"pub fn old_fn() -> i64\",\"tier\":\"stable\",\"deprecated\":true"), "deprecated stable item metadata")
    assert(str.contains(text, "\"module\":\"mod_a\""), "module derived from path")
}

test "grace api diff --strict blocks Stable breaks and allows Experimental churn" {
    let d = api_work_dir("diff")
    let old_dir = fs.path_join(d, "before")
    let new_dir = fs.path_join(d, "after")
    assert fs.mkdir_all(old_dir)
    assert fs.mkdir_all(new_dir)
    let old_path = fs.path_join(old_dir, "api.grace")
    let new_path = fs.path_join(new_dir, "api.grace")
    let old_src = "@stable\npub fn stable_fn() -> i64 { 1 }\n@experimental\npub fn exp_fn() -> i64 { 2 }\n"
    let new_src = "@stable\npub fn stable_fn() -> str { \"x\" }\n"
    assert fs.write_text(old_path, old_src)
    assert fs.write_text(new_path, new_src)
    let old_snap = fs.path_join(d, "before.jsonl")
    let new_snap = fs.path_join(d, "after.jsonl")
    assert api_run(["api", "surface", old_path, "--out", old_snap]) == 0
    assert api_run(["api", "surface", new_path, "--out", new_snap]) == 0

    assert api_run(["api", "diff", old_snap, old_snap, "--strict"]) == 0, "identical snapshots are clean"

    let rc_loose = api_run(["api", "diff", old_snap, new_snap])
    let out_loose = api_out()
    assert(rc_loose == 0, "non-strict diff is informational:\n" + out_loose)
    assert(str.contains(out_loose, "- removed [experimental]"), "experimental removal reported")

    let rc_strict = api_run(["api", "diff", old_snap, new_snap, "--strict"])
    let out_strict = api_out()
    assert(rc_strict != 0, "strict diff fails on Stable signature change")
    assert(str.contains(out_strict, "error[api_surface_diff]: ~ changed [stable]"), "stable breaking diagnostic")

    let bad_snap = fs.path_join(d, "bad.jsonl")
    assert fs.write_text(bad_snap, "not json\n")
    assert api_run(["api", "diff", bad_snap, old_snap]) != 0, "malformed snapshot fails closed"
    assert(str.contains(api_out(), "error[api_surface_parse]"), "malformed snapshot diagnostic")
}
