// tests/pkg_dep_grants_tests.grace — Per-dependency `ffi:` grants are enforced
// by the checker and intersected with the root manifest policy.

use std.fs
use std.str
use std.sys

fn grace_bin() -> str with fs.Read {
    fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
}

struct CheckRes {
    exit_code: i64,
    stderr: str,
}

fn run_check(gbin: str, cwd: str, cache: str, entry: str) -> CheckRes with fs.Read + fs.Write {
    let old_cwd = sys.cwd()
    let had_cache = sys.has_env("GRACE_CACHE_DIR")
    let old_cache = sys.env("GRACE_CACHE_DIR")
    let _ = sys.chdir(cwd)
    let _ = sys.set_env("GRACE_CACHE_DIR", cache)
    var argv = StrVec.new()
    argv.push(gbin)
    argv.push("check")
    argv.push(entry)
    let rc = sys.exec_capture(argv)
    let err = sys.last_stderr()
    let _ = sys.chdir(old_cwd)
    if had_cache { let _ = sys.set_env("GRACE_CACHE_DIR", old_cache) }
    else { let _ = sys.unset_env("GRACE_CACHE_DIR") }
    CheckRes { exit_code: rc, stderr: err }
}

fn setup(dir: str, dep_grant: str, root_policy: str, dep_src: str) with fs.Write {
    let dep = fs.path_join(dir, "foreign")
    let app = fs.path_join(dir, "app")
    let _ = fs.mkdir_all(fs.path_join(dep, "src"))
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.write_text(fs.path_join(dep, "package.grace"),
        "Package {\n    name: \"foreign\"\n    version: \"0.1.0\"\n    entry: \"src/lib.grace\"\n    deps: {}\n}\n")
    let _ = fs.write_text(fs.path_join(dep, "src/lib.grace"), dep_src)
    let root_ffi = if str.len(root_policy) > 0 { str.concat("    ffi: ", str.concat(root_policy, "\n")) } else { "" }
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        root_ffi +
        "    deps: {\n        \"foreign\": Dep { path: \"../foreign\", " + dep_grant + " }\n    }\n}\n")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"),
        "use foreign\nfn main() -> i64 { foreign.ping() }\n")
}

test "per-dep ffi grants enforce Deny, SandboxWasm and TrustedNative allowlists" {
    let dir = fs.path_join(sys.temp_dir(), "grace_dep_grants_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let app = fs.path_join(dir, "app")
    let cache = fs.path_join(dir, "cache")
    let gbin = grace_bin()

    let native_lib = "extern (trusted: native) \"libc\" {\n    fn getpid() -> i64\n}\npub fn ping() -> i64 { 7 }\n"

    setup(dir, "ffi: .Deny", "", native_lib)
    let r_deny = run_check(gbin, app, cache, "src/main.grace")
    assert r_deny.exit_code != 0, r_deny.stderr
    assert str.contains(r_deny.stderr, "ffi_policy_denied"), r_deny.stderr

    setup(dir, "ffi: .SandboxWasm", "", native_lib)
    let r_sandbox = run_check(gbin, app, cache, "src/main.grace")
    assert r_sandbox.exit_code != 0, r_sandbox.stderr
    assert str.contains(r_sandbox.stderr, "ffi_policy_denied"), r_sandbox.stderr

    let sandbox_lib = "extern (sandbox: wasm) \"plugin\" {\n    fn calc(x: i64) -> i64\n}\npub fn ping() -> i64 { 7 }\n"
    setup(dir, "ffi: .SandboxWasm", "", sandbox_lib)
    assert run_check(gbin, app, cache, "src/main.grace").exit_code == 0

    setup(dir, "ffi: .TrustedNative([\"m\"])", "", native_lib)
    let r_lib = run_check(gbin, app, cache, "src/main.grace")
    assert r_lib.exit_code != 0, r_lib.stderr
    assert str.contains(r_lib.stderr, "ffi_policy_denied"), r_lib.stderr

    setup(dir, "ffi: .TrustedNative([\"libc\"])", "", native_lib)
    assert run_check(gbin, app, cache, "src/main.grace").exit_code == 0

    // Root policy and per-dep grants intersect: root .Deny cannot be escalated.
    setup(dir, "ffi: .TrustedNative([\"libc\"])", ".Deny", native_lib)
    let r_intersect = run_check(gbin, app, cache, "src/main.grace")
    assert r_intersect.exit_code != 0, r_intersect.stderr
    assert str.contains(r_intersect.stderr, "ffi_policy_denied"), r_intersect.stderr
}
