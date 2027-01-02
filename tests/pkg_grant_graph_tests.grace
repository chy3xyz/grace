// tests/pkg_grant_graph_tests.grace — cross-checks root `Grant { via: [...] }`
// declarations against the real `use` import graph of root and dependency
// sources (fail-closed `error[grant_graph_mismatch]`), orthogonal to per-hop
// `grace.lock` attestation.

use std.fs
use std.str
use std.sys
use compiler.pkg.{pkg_ast_grant_graph_gaps, pkg_ast_load}

fn grace_bin() -> str with fs.Read {
    fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
}

struct CmdRes {
    code: i64,
    out: str,
    err: str,
}

fn run_cmd(gbin: str, cwd: str, cache: str, args: StrVec) -> CmdRes with fs.Read + fs.Write {
    let old_cwd = sys.cwd()
    let had_cache = sys.has_env("GRACE_CACHE_DIR")
    let old_cache = sys.env("GRACE_CACHE_DIR")
    let _ = sys.chdir(cwd)
    let _ = sys.set_env("GRACE_CACHE_DIR", cache)
    var argv = StrVec.new()
    argv.push(gbin)
    var i: i64 = 0
    while i < args.len() {
        argv.push(args.get(i))
        i += 1
    }
    let rc = sys.exec_capture(argv)
    let out = sys.last_stdout()
    let err = sys.last_stderr()
    let _ = sys.chdir(old_cwd)
    if had_cache { let _ = sys.set_env("GRACE_CACHE_DIR", old_cache) }
    else { let _ = sys.unset_env("GRACE_CACHE_DIR") }
    CmdRes { code: rc, out: out, err: err }
}

fn pkg_args(sub: str, strict: bool) -> StrVec {
    var a = StrVec.new()
    a.push("pkg")
    a.push(sub)
    if strict { a.push("--grant-graph") }
    a
}

fn audit_args() -> StrVec {
    var a = StrVec.new()
    a.push("audit")
    a.push("src/main.grace")
    a.push("--strict-prod")
    a
}

fn gap_count(app: str) -> i64 with fs.Read {
    pkg_ast_grant_graph_gaps(pkg_ast_load(app), app).len()
}

fn setup_chain(
    base: str, root_use: str, foreign_use: str, via: str
) with fs.Write {
    let app = fs.path_join(base, "app")
    let foreign = fs.path_join(base, "foreign")
    let trans = fs.path_join(base, "trans")
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.mkdir_all(fs.path_join(foreign, "src"))
    let _ = fs.mkdir_all(fs.path_join(trans, "src"))
    let _ = fs.mkdir_all(fs.path_join(base, "cache"))
    var grants = ""
    if str.len(via) > 0 {
        grants = "    grants: [Grant { via: [" + via + "], caps: [.FsRead], ffi: .Deny }]\n"
    }
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: { \"foreign\": Dep { path: \"../foreign\", caps: [], ffi: .Deny } }\n" +
        grants + "}\n")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"),
        root_use + "fn main() -> i64 { 0 }\n")
    let _ = fs.write_text(fs.path_join(foreign, "package.grace"),
        "Package {\n    name: \"foreign\"\n    version: \"0.1.0\"\n" +
        "    deps: { \"trans\": Dep { path: \"../trans\", caps: [], ffi: .Deny } }\n}\n")
    let _ = fs.write_text(fs.path_join(foreign, "src/lib.grace"),
        foreign_use + "pub fn a() -> i64 { 1 }\n")
    let _ = fs.write_text(fs.path_join(trans, "package.grace"),
        "Package { name: \"trans\"\n    version: \"0.1.0\"\n    deps: {} }\n")
    let _ = fs.write_text(fs.path_join(trans, "src/lib.grace"),
        "pub fn b() -> i64 { 2 }\n")
}

test "Grant.via declared but never imported fails closed under strict graph check" {
    let base = fs.path_join(sys.temp_dir(), "grace_graph_unused_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let app = fs.path_join(base, "app")
    let cache = fs.path_join(base, "cache")
    let gbin = grace_bin()
    setup_chain(base, "use foreign\n", "use trans\n", "\"foreign/trans\"")
    assert gap_count(app) == 0

    let r_lock = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_lock.code == 0, str.concat(r_lock.err, r_lock.out)
    let r_ok = run_cmd(gbin, app, cache, pkg_args("verify", true))
    assert r_ok.code == 0, str.concat(r_ok.err, r_ok.out)

    // Root declares `foreign` but never imports it: unused root hop.
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"), "fn main() -> i64 { 0 }\n")
    assert gap_count(app) == 1
    let r_strict = run_cmd(gbin, app, cache, pkg_args("verify", true))
    assert r_strict.code != 0, r_strict.out
    assert str.contains(r_strict.err, "error[grant_graph_mismatch]"), r_strict.err
    assert str.contains(r_strict.err, "hint[grant_graph_mismatch]"), r_strict.err
    assert str.contains(r_strict.err, "never imported"), r_strict.err
    assert str.contains(r_strict.err, "foreign"), r_strict.err
    assert str.contains(r_strict.err, "use foreign"), r_strict.err
    let r_lockstrict = run_cmd(gbin, app, cache, pkg_args("lock", true))
    assert r_lockstrict.code != 0, r_lockstrict.out
    assert str.contains(r_lockstrict.err, "error[grant_graph_mismatch]"), r_lockstrict.err
    assert str.contains(r_lockstrict.err, "hint[grant_graph_mismatch]"), r_lockstrict.err
    // Coverage-only default verify still passes: no ungranted actual imports.
    assert run_cmd(gbin, app, cache, pkg_args("verify", false)).code == 0

    // Root imports `foreign`, but `foreign` never imports `trans`: unused deeper hop.
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"), "use foreign\nfn main() -> i64 { 0 }\n")
    let _ = fs.write_text(fs.path_join(base, "foreign/src/lib.grace"), "pub fn a() -> i64 { 1 }\n")
    assert gap_count(app) == 1
    let r_relock1 = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_relock1.code == 0, str.concat(r_relock1.err, r_relock1.out)
    let r_deep = run_cmd(gbin, app, cache, pkg_args("verify", true))
    assert r_deep.code != 0, r_deep.out
    assert str.contains(r_deep.err, "error[grant_graph_mismatch]"), r_deep.err
    assert str.contains(r_deep.err, "foreign/trans"), r_deep.err
    assert str.contains(r_deep.err, "never imported"), r_deep.err
    assert str.contains(r_deep.err, "use trans"), r_deep.err

    // Re-adding `use trans` restores the valid topology.
    let _ = fs.write_text(fs.path_join(base, "foreign/src/lib.grace"),
        "use trans\npub fn a() -> i64 { 1 }\n")
    let r_relock = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_relock.code == 0, str.concat(r_relock.err, r_relock.out)
    assert gap_count(app) == 0
    assert run_cmd(gbin, app, cache, pkg_args("verify", true)).code == 0
}

test "actual transitive import without Grant.via fails closed in pkg verify and pkg lock" {
    let base = fs.path_join(sys.temp_dir(), "grace_graph_uncovered_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let app = fs.path_join(base, "app")
    let cache = fs.path_join(base, "cache")
    let gbin = grace_bin()
    setup_chain(base, "use foreign\n", "use trans\n", "\"foreign/trans\"")
    assert gap_count(app) == 0
    let r_lock = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_lock.code == 0, str.concat(r_lock.err, r_lock.out)
    assert run_cmd(gbin, app, cache, pkg_args("verify", true)).code == 0

    // Remove the grant while the real `use trans` edge stays: uncovered import.
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: { \"foreign\": Dep { path: \"../foreign\", caps: [], ffi: .Deny } }\n}\n")
    assert gap_count(app) == 1
    let r_verify = run_cmd(gbin, app, cache, pkg_args("verify", false))
    assert r_verify.code != 0, r_verify.out
    assert str.contains(r_verify.err, "error[grant_graph_mismatch]"), r_verify.err
    assert str.contains(r_verify.err, "hint[grant_graph_mismatch]"), r_verify.err
    assert str.contains(r_verify.err, "actual import of transitive dependency `foreign/trans`"), r_verify.err
    assert str.contains(r_verify.err, "no matching Grant.via"), r_verify.err
    assert str.contains(r_verify.err, "foreign") && str.contains(r_verify.err, "lib.grace"), r_verify.err
    let r_lockstrict = run_cmd(gbin, app, cache, pkg_args("verify", true))
    assert r_lockstrict.code != 0, r_lockstrict.out
    assert str.contains(r_lockstrict.err, "error[grant_graph_mismatch]"), r_lockstrict.err
    let r_lockfail = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_lockfail.code != 0, r_lockfail.out
    assert str.contains(r_lockfail.err, "error[grant_graph_mismatch]"), r_lockfail.err

    // Adding the exact-chain grant back repairs the graph.
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: { \"foreign\": Dep { path: \"../foreign\", caps: [], ffi: .Deny } }\n" +
        "    grants: [Grant { via: [\"foreign\", \"trans\"], caps: [.FsRead], ffi: .Deny }]\n}\n")
    assert gap_count(app) == 0
    let r_relock = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_relock.code == 0, str.concat(r_relock.err, r_relock.out)
    assert run_cmd(gbin, app, cache, pkg_args("verify", true)).code == 0
}

test "comments, strings, std and local submodules never create bogus import edges" {
    let base = fs.path_join(sys.temp_dir(), "grace_graph_fp_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let app = fs.path_join(base, "app")
    let cache = fs.path_join(base, "cache")
    let gbin = grace_bin()
    setup_chain(base,
        "// use foreign\n/* use trans */\nuse std.str\nlet doc = \"use foreign \\(str.from_i64(1))\"\nuse foreign.{a}\n",
        "use std.str\nuse helper\nuse trans.*\n",
        "\"foreign/trans\"")
    let _ = fs.write_text(fs.path_join(base, "foreign/src/helper.grace"),
        "pub fn h() -> i64 { 9 }\n")
    assert gap_count(app) == 0
    let r_lock = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_lock.code == 0, str.concat(r_lock.err, r_lock.out)
    assert run_cmd(gbin, app, cache, pkg_args("verify", true)).code == 0

    // A comment-only `use foreign` is NOT an import: unused grant must fail.
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"),
        "// use foreign\n/*\nuse foreign\n*/\nlet s = \"use foreign\"\nfn main() -> i64 { 0 }\n")
    assert gap_count(app) == 1
    let r_comment = run_cmd(gbin, app, cache, pkg_args("verify", true))
    assert r_comment.code != 0, r_comment.out
    assert str.contains(r_comment.err, "error[grant_graph_mismatch]"), r_comment.err
    assert str.contains(r_comment.err, "never imported"), r_comment.err
}

test "per-hop lock attestation and import graph checks are orthogonal" {
    let base = fs.path_join(sys.temp_dir(), "grace_graph_lock_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let app = fs.path_join(base, "app")
    let cache = fs.path_join(base, "cache")
    let gbin = grace_bin()
    setup_chain(base, "use foreign\n", "use trans\n", "\"foreign/trans\"")
    let r_lock = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_lock.code == 0, str.concat(r_lock.err, r_lock.out)
    assert run_cmd(gbin, app, cache, pkg_args("verify", true)).code == 0
    assert run_cmd(gbin, app, cache, audit_args()).code == 0

    // Drift a transitive source: graph stays valid, lock attestation fails closed.
    let _ = fs.write_text(fs.path_join(base, "trans/src/lib.grace"), "pub fn b() -> i64 { 22 }\n")
    assert gap_count(app) == 0
    let r_audit = run_cmd(gbin, app, cache, audit_args())
    assert r_audit.code != 0, r_audit.out
    assert str.contains(r_audit.err, "error[grant_lock_attestation]"), r_audit.err
    assert str.contains(r_audit.err, "content digest differs"), r_audit.err
    let r_verify = run_cmd(gbin, app, cache, pkg_args("verify", false))
    assert r_verify.code != 0, r_verify.out
    assert str.contains(r_verify.err, "lockfile integrity mismatch"), r_verify.err

    let r_relock = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_relock.code == 0, str.concat(r_relock.err, r_relock.out)
    assert run_cmd(gbin, app, cache, pkg_args("verify", true)).code == 0
    assert run_cmd(gbin, app, cache, audit_args()).code == 0
}

test "simple projects with no grants or only direct imports have zero gaps" {
    let base = fs.path_join(sys.temp_dir(), "grace_graph_simple_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    let app = fs.path_join(base, "app")
    let dep = fs.path_join(base, "dep")
    let cache = fs.path_join(base, "cache")
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.mkdir_all(fs.path_join(dep, "src"))
    let _ = fs.mkdir_all(cache)
    let _ = fs.write_text(fs.path_join(dep, "package.grace"),
        "Package { name: \"dep\"\n    version: \"0.1.0\"\n    deps: {} }\n")
    let _ = fs.write_text(fs.path_join(dep, "src/lib.grace"), "pub fn x() -> i64 { 7 }\n")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"),
        "use std.str\n// use dep\nlet s = \"use dep\"\nfn main() -> i64 { 0 }\n")
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n    deps: {}\n}\n")
    assert gap_count(app) == 0
    let gbin = grace_bin()
    let r_lock = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_lock.code == 0, str.concat(r_lock.err, r_lock.out)
    assert run_cmd(gbin, app, cache, pkg_args("verify", true)).code == 0

    // A direct import governed by Dep.caps needs no Grant.via.
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"), "use dep\nfn main() -> i64 { dep.x() }\n")
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n" +
        "    deps: { \"dep\": Dep { path: \"../dep\", caps: [], ffi: .Deny } }\n}\n")
    assert gap_count(app) == 0
    let r_lock2 = run_cmd(gbin, app, cache, pkg_args("lock", false))
    assert r_lock2.code == 0, str.concat(r_lock2.err, r_lock2.out)
    assert run_cmd(gbin, app, cache, pkg_args("verify", true)).code == 0
}
