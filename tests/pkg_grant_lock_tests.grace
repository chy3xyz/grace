// tests/pkg_grant_lock_tests.grace — P1 supply-chain attestation between
// `Grant { via: [...] }` and `grace.lock`, plus pinned git revisions.

use std.fs
use std.str
use std.sys
use std.crypto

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

fn dir_digest(dir: str) -> str with fs.Read {
    let files = fs.walk_dir(dir)
    var sb = StringBuilder.with_capacity(256)
    var i: i64 = 0
    while i < files.len() {
        let f = files.get(i)
        if str.ends_with(f, ".grace") {
            let rel = str.slice(f, str.len(dir) + 1, str.len(f))
            sb.push_str(rel)
            sb.push_byte(10)
            sb.push_str(crypto.sha256_str(fs.read_text(f)))
            sb.push_byte(10)
        }
        i += 1
    }
    crypto.sha256_str(sb.finish())
}

fn lock_line(alias: str, kind: str, spec: str, gref: str, rev: str, digest: str) -> str {
    var sb = StringBuilder.with_capacity(128)
    sb.push_str(alias); sb.push_byte(9)
    sb.push_str(kind); sb.push_byte(9)
    sb.push_str(spec); sb.push_byte(9)
    sb.push_str(gref); sb.push_byte(9)
    sb.push_str(rev); sb.push_byte(9)
    sb.push_str("sha256:")
    sb.push_str(digest)
    sb.finish()
}

fn audit_args() -> StrVec {
    var a = StrVec.new()
    a.push("audit")
    a.push("src/main.grace")
    a.push("--strict-prod")
    a
}

fn setup(dir: str, manifest: str) with fs.Write {
    let _ = fs.mkdir_all(fs.path_join(dir, "src"))
    let _ = fs.mkdir_all(fs.path_join(dir, "cache"))
    let _ = fs.mkdir_all(fs.path_join(dir, "foreign/src"))
    let _ = fs.write_text(fs.path_join(dir, "package.grace"), manifest)
    let _ = fs.write_text(fs.path_join(dir, "src/main.grace"), "fn main() -> i64 { 0 }\n")
    let _ = fs.write_text(fs.path_join(dir, "foreign/package.grace"), "Package { name: \"foreign\" }\n")
    let _ = fs.write_text(fs.path_join(dir, "foreign/src/lib.grace"), "pub fn ping() -> i64 { 7 }\n")
}

test "Grant.via requires content-pinned lockfile attestation and detects digest drift" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_grant_lock_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    let manifest = "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n    deps: {\n        \"foreign\": Dep { path: \"./foreign\", caps: [], ffi: .Deny }\n    }\n    grants: [Grant { via: [\"foreign/trans\"], caps: [.FsRead], ffi: .Deny }]\n}\n"
    setup(dir, manifest)
    let aa = audit_args()
    let lpath = fs.path_join(dir, "grace.lock")

    // No lockfile -> fail closed.
    let r_nolock = run_cmd(gbin, dir, cache, aa)
    assert r_nolock.code != 0, r_nolock.out
    assert str.contains(r_nolock.err, "grant_lock_attestation"), r_nolock.err

    // Lockfile without sha256 digest -> fail closed.
    let _ = fs.write_text(lpath, "foreign\tpath\t./foreign\t\tmain\n")
    let r_nodig = run_cmd(gbin, dir, cache, aa)
    assert r_nodig.code != 0, r_nodig.out
    assert str.contains(r_nodig.err, "grant_lock_attestation"), r_nodig.err
    assert str.contains(r_nodig.err, "sha256"), r_nodig.err

    // Correctly pinned lockfile -> pass.
    let digest = dir_digest(fs.path_join(dir, "foreign"))
    let _ = fs.write_text(lpath, str.concat(lock_line("foreign", "path", "./foreign", "", "main", digest), "\n"))
    let r_ok = run_cmd(gbin, dir, cache, aa)
    assert r_ok.code == 0, str.concat(r_ok.err, r_ok.out)

    // Drift in dependency source -> fail closed on digest mismatch.
    let _ = fs.write_text(fs.path_join(dir, "foreign/src/lib.grace"), "pub fn ping() -> i64 { 8 }\n")
    let r_drift = run_cmd(gbin, dir, cache, aa)
    assert r_drift.code != 0, r_drift.out
    assert str.contains(r_drift.err, "grant_lock_attestation"), r_drift.err
    assert str.contains(r_drift.err, "content digest differs"), r_drift.err
}

test "git dependencies must pin a full 40-character commit SHA under strict-prod" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_git_pin_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let gbin = grace_bin()
    let cache = fs.path_join(dir, "cache")
    let aa = audit_args()
    let sha40 = "0123456789abcdef0123456789abcdef01234567"

    let short_manifest = "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n    deps: {\n        \"extra\": Dep { git: \"https://example.com/grace/extra.git\", rev: \"9f8e7d6c\", caps: [], ffi: .Deny }\n    }\n}\n"
    setup(dir, short_manifest)
    let r_short = run_cmd(gbin, dir, cache, aa)
    assert r_short.code != 0, r_short.out
    assert str.contains(r_short.err, "grant_lock_attestation"), r_short.err
    assert str.contains(r_short.err, "non-pinned rev"), r_short.err

    let pinned_manifest = str.concat(
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    arith: .Trap\n    hash: .Secure\n    deps: {\n        \"extra\": Dep { git: \"https://example.com/grace/extra.git\", rev: \"",
        str.concat(sha40, "\", caps: [], ffi: .Deny }\n    }\n}\n"))

    let _ = fs.write_text(fs.path_join(dir, "package.grace"), pinned_manifest)
    let r_pin = run_cmd(gbin, dir, cache, aa)
    assert r_pin.code == 0, str.concat(r_pin.err, r_pin.out)
}
