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

    // Root TrustedNative(["libc", "libssl"]) + dep TrustedNative(["m"]) must
    // intersect and reject dep's `extern (trusted: native) "libc"`.
    setup(dir, "ffi: .TrustedNative([\"m\"])", ".TrustedNative([\"libc\", \"libssl\"])", native_lib)
    let r_tn_inter = run_check(gbin, app, cache, "src/main.grace")
    assert r_tn_inter.exit_code != 0, r_tn_inter.stderr
    assert str.contains(r_tn_inter.stderr, "ffi_policy_denied"), r_tn_inter.stderr
    assert str.contains(r_tn_inter.stderr, "foreign"), r_tn_inter.stderr

    // Empty TrustedNative([]) must reject any native library.
    setup(dir, "ffi: .TrustedNative([])", ".TrustedNative([\"libc\"])", native_lib)
    let r_empty_dep = run_check(gbin, app, cache, "src/main.grace")
    assert r_empty_dep.exit_code != 0, r_empty_dep.stderr
    assert str.contains(r_empty_dep.stderr, "ffi_policy_denied"), r_empty_dep.stderr

    setup(dir, "ffi: .TrustedNative([\"libc\"])", ".TrustedNative([])", native_lib)
    let r_empty_root = run_check(gbin, app, cache, "src/main.grace")
    assert r_empty_root.exit_code != 0, r_empty_root.stderr
    assert str.contains(r_empty_root.stderr, "ffi_policy_denied"), r_empty_root.stderr

    // Unannotated `extern "C"` without a library name must be rejected under TrustedNative(...).
    let unannot_lib = "extern \"C\" {\n    fn getpid() -> i64\n}\npub fn ping() -> i64 { 7 }\n"
    setup(dir, "ffi: .TrustedNative([\"libc\"])", ".TrustedNative([\"libc\"])", unannot_lib)
    let r_unannot = run_check(gbin, app, cache, "src/main.grace")
    assert r_unannot.exit_code != 0, r_unannot.stderr
    assert str.contains(r_unannot.stderr, "ffi_policy_denied"), r_unannot.stderr
}

test "single-line deps manifest enforces Dep.caps and Dep.ffi and deps: {} does not hide root ffi" {
    let dir = fs.path_join(sys.temp_dir(), "grace_singleline_deps_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let dep = fs.path_join(dir, "dep")
    let app = fs.path_join(dir, "app")
    let cache = fs.path_join(dir, "cache")
    let gbin = grace_bin()
    let _ = fs.mkdir_all(fs.path_join(dep, "src"))
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.write_text(fs.path_join(dep, "package.grace"),
        "Package {\n    name: \"dep\"\n    version: \"0.1.0\"\n    entry: \"src/lib.grace\"\n    deps: {}\n}\n")
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: [.FsRead]\n" +
        "    deps: { \"dep\": Dep { path: \"../dep\", caps: [], ffi: .Deny } }\n}\n")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"),
        "use dep\nfn main() -> i64 { 0 }\n")

    // Single-line dep caps: [] rejects fs.Read in dep.
    let _ = fs.write_text(fs.path_join(dep, "src/lib.grace"),
        "use std.fs\npub fn r() with fs.Read { let _ = fs.read_text(\"x\") }\n")
    let r_cap = run_check(gbin, app, cache, "src/main.grace")
    assert r_cap.exit_code != 0, r_cap.stderr
    assert str.contains(r_cap.stderr, "undeclared_capability"), r_cap.stderr

    // Single-line dep ffi: .Deny rejects extern in dep.
    let _ = fs.write_text(fs.path_join(dep, "src/lib.grace"),
        "extern (trusted: native) \"libc\" {\n    fn getpid() -> i64\n}\npub fn r() -> i64 { 1 }\n")
    let r_ffi = run_check(gbin, app, cache, "src/main.grace")
    assert r_ffi.exit_code != 0, r_ffi.stderr
    assert str.contains(r_ffi.stderr, "ffi_policy_denied"), r_ffi.stderr

    // Single-line `deps: {}` followed by root `ffi: .Deny` must still enforce root `ffi: .Deny`.
    let app2 = fs.path_join(dir, "app2")
    let _ = fs.mkdir_all(fs.path_join(app2, "src"))
    let _ = fs.write_text(fs.path_join(app2, "package.grace"),
        "Package {\n    name: \"app2\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    deps: {}\n    ffi: .Deny\n}\n")
    let _ = fs.write_text(fs.path_join(app2, "src/main.grace"),
        "extern (trusted: native) \"libc\" {\n    fn getpid() -> i64\n}\nfn main() -> i64 { 0 }\n")
    let r_after_empty = run_check(gbin, app2, cache, "src/main.grace")
    assert r_after_empty.exit_code != 0, r_after_empty.stderr
    assert str.contains(r_after_empty.stderr, "ffi_policy_denied"), r_after_empty.stderr
}
