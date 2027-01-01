// tests/prod_guardrails_tests.grace — production guardrails aligned with
// Grace's "Zero Silent Danger" law: strict manifest AST, explicit arith/hash
// policies, and `grace audit --strict-prod`.

use std.fs
use std.str
use std.sys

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

fn mk_args(a: str, b: str) -> StrVec {
    var v = StrVec.new()
    v.push(a)
    if str.len(b) > 0 { v.push(b) }
    v
}

fn setup_app(dir: str, manifest: str, src: str) with fs.Write {
    let _ = fs.mkdir_all(fs.path_join(dir, "src"))
    let _ = fs.mkdir_all(fs.path_join(dir, "cache"))
    let _ = fs.write_text(fs.path_join(dir, "package.grace"), manifest)
    let _ = fs.write_text(fs.path_join(dir, "src/main.grace"), src)
}

test "malformed manifest fails closed instead of silently granting full authority" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_prod_badmanifest_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    setup_app(dir,
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    unknown_ambient_field: true\n}\n",
        "fn main() -> i64 { 0 }\n")

    let r = run_cmd(gbin, dir, cache, mk_args("check", "src/main.grace"))
    assert r.code != 0, r.err
    assert str.contains(r.err, "manifest_parse"), r.err
}

test "manifest arith: .Trap enables checked integer overflow" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_prod_arith_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    let src = "fn main() -> i64 {\n    var x: i64 = 9223372036854775807\n    x += 1\n    0\n}\n"
    setup_app(dir,
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    arith: .Trap\n}\n",
        src)
    let r_trap = run_cmd(gbin, dir, cache, mk_args("run", "src/main.grace"))
    assert r_trap.code != 0, r_trap.err
    assert str.contains(r_trap.err, "overflow"), r_trap.err
    assert str.contains(r_trap.err, "src/main.grace:"), r_trap.err

    let _ = fs.write_text(fs.path_join(dir, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    arith: .Wrap\n}\n")
    let r_wrap = run_cmd(gbin, dir, cache, mk_args("run", "src/main.grace"))
    assert r_wrap.code == 0, r_wrap.err
}

test "manifest hash: .Secure rejects unkeyed HashMap constructors" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_prod_hash_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    let manifest = "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    hash: .Secure\n}\n"
    setup_app(dir, manifest,
        "use std.collections.HashMap\nfn main() -> i64 { let _ = HashMap.new(); 0 }\n")
    let r_bad = run_cmd(gbin, dir, cache, mk_args("check", "src/main.grace"))
    assert r_bad.code != 0, r_bad.err
    assert str.contains(r_bad.err, "insecure_hash_default"), r_bad.err

    let _ = fs.write_text(fs.path_join(dir, "src/main.grace"),
        "use std.collections.SecureMap\nfn main() -> i64 { let _ = SecureMap.new(); 0 }\n")
    let r_ok = run_cmd(gbin, dir, cache, mk_args("check", "src/main.grace"))
    assert r_ok.code == 0, r_ok.err
}

test "grace audit --strict-prod enforces explicit production guardrails" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_prod_audit_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    let good = "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n    deps: {}\n}\n"
    setup_app(dir, good, "fn main() -> i64 { 0 }\n")

    var audit_args = StrVec.new()
    audit_args.push("audit")
    audit_args.push("src/main.grace")
    audit_args.push("--strict-prod")
    let r_ok = run_cmd(gbin, dir, cache, audit_args)
    assert r_ok.code == 0, str.concat(r_ok.err, r_ok.out)
    assert str.contains(r_ok.out, "arith: .Trap"), r_ok.out
    assert str.contains(r_ok.out, "hash: .Secure"), r_ok.out

    let _ = fs.write_text(fs.path_join(dir, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n}\n")
    let r_bad = run_cmd(gbin, dir, cache, audit_args)
    assert r_bad.code != 0, r_bad.out
    assert str.contains(r_bad.err, "strict_prod"), r_bad.err
}

test "legacy lowercase package manifest parses and malformed manifests fail closed in run/build" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_prod_legacy_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    setup_app(dir,
        "package {\n    name: \"legacy\"\n    version: \"0.1.0\"\n    libs: [\"libm.so.6\"],\n}\n",
        "fn main() -> i64 { 42 }\n")
    let r_ok = run_cmd(gbin, dir, cache, mk_args("check", "src/main.grace"))
    assert r_ok.code == 0, str.concat(r_ok.err, r_ok.out)
    assert !str.contains(r_ok.err, "manifest_parse"), r_ok.err

    let _ = fs.write_text(fs.path_join(dir, "package.grace"),
        "package {\n    name: \"legacy\"\n    unknown_field: 1\n}\n")
    let r_run = run_cmd(gbin, dir, cache, mk_args("run", "src/main.grace"))
    assert r_run.code != 0, r_run.out
    assert str.contains(r_run.err, "manifest_parse"), r_run.err
    let r_build = run_cmd(gbin, dir, cache, mk_args("build", "src/main.grace"))
    assert r_build.code != 0, r_build.out
    assert str.contains(r_build.err, "manifest_parse"), r_build.err
}
