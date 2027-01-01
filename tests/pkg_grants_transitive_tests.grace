// tests/pkg_grants_transitive_tests.grace — `Dep.caps` and structured
// `grants: [Grant { via: [...], caps: [...], ffi: ... }]` are enforced by
// the checker, and cannot escalate beyond the root `caps` allowlist.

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

fn setup(
    dir: str, dep_caps: str, trans_caps: str, trans_ffi: str,
    direct_src: str, trans_src: str,
) with fs.Write {
    let app = fs.path_join(dir, "app")
    let foreign = fs.path_join(dir, "foreign")
    let trans = fs.path_join(dir, "trans")
    let _ = fs.mkdir_all(fs.path_join(app, "src"))
    let _ = fs.mkdir_all(fs.path_join(foreign, "src"))
    let _ = fs.mkdir_all(fs.path_join(trans, "src"))
    let _ = fs.write_text(fs.path_join(app, "package.grace"),
        "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n" +
        "    caps: [.FsRead, .FsWrite]\n" +
        "    deps: {\n        \"foreign\": Dep { path: \"../foreign\", caps: [" + dep_caps + "] }\n    }\n" +
        "    grants: [\n        Grant { via: [\"foreign\", \"trans\"], caps: [" + trans_caps + "], ffi: " + trans_ffi + " }\n    ]\n}\n")
    let _ = fs.write_text(fs.path_join(app, "src/main.grace"),
        "use foreign\nfn main() -> i64 { 0 }\n")
    let _ = fs.write_text(fs.path_join(foreign, "package.grace"),
        "Package {\n    name: \"foreign\"\n    version: \"0.1.0\"\n    entry: \"src/lib.grace\"\n" +
        "    deps: { \"trans\": Dep { path: \"../trans\" } }\n}\n")
    let _ = fs.write_text(fs.path_join(foreign, "src/lib.grace"), direct_src)
    let _ = fs.write_text(fs.path_join(trans, "package.grace"),
        "Package {\n    name: \"trans\"\n    version: \"0.1.0\"\n    entry: \"src/lib.grace\"\n    deps: {}\n}\n")
    let _ = fs.write_text(fs.path_join(trans, "src/lib.grace"), trans_src)
}

test "Dep.caps restricts a direct dependency's ambient effects" {
    let dir = fs.path_join(sys.temp_dir(), "grace_dep_caps_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let app = fs.path_join(dir, "app")
    let cache = fs.path_join(dir, "cache")
    let gbin = grace_bin()
    let src = "use std.fs\npub fn read_it() with fs.Read {\n    let _ = fs.read_text(\"x\")\n}\n"

    setup(dir, "", ".FsRead", ".Deny", src, "pub fn ping() -> i64 { 7 }\n")
    let denied = run_check(gbin, app, cache, "src/main.grace")
    assert denied.exit_code != 0, denied.stderr
    assert str.contains(denied.stderr, "undeclared_capability"), denied.stderr

    setup(dir, ".FsRead", ".FsRead", ".Deny", src, "pub fn ping() -> i64 { 7 }\n")
    assert run_check(gbin, app, cache, "src/main.grace").exit_code == 0
}

test "Grant.via restricts transitive dependency capabilities and FFI" {
    let dir = fs.path_join(sys.temp_dir(), "grace_via_grants_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let app = fs.path_join(dir, "app")
    let cache = fs.path_join(dir, "cache")
    let gbin = grace_bin()
    let direct = "use std.fs\nuse trans\npub fn read_it() with fs.Read + fs.Write {\n    let _ = fs.read_text(\"x\")\n    trans.probe()\n}\n"
    let trans_read = "use std.fs\npub fn probe() with fs.Read {\n    let _ = fs.read_text(\"x\")\n}\n"
    let trans_write = "use std.fs\npub fn probe() with fs.Write {\n    let _ = fs.write_text(\"x\", \"y\")\n}\n"

    setup(dir, ".FsRead, .FsWrite", ".FsRead", ".Deny", direct, trans_read)
    assert run_check(gbin, app, cache, "src/main.grace").exit_code == 0

    setup(dir, ".FsRead, .FsWrite", ".FsRead", ".Deny", direct, trans_write)
    let denied = run_check(gbin, app, cache, "src/main.grace")
    assert denied.exit_code != 0, denied.stderr
    assert str.contains(denied.stderr, "undeclared_capability"), denied.stderr

    setup(dir, ".FsRead, .FsWrite", ".FsRead, .FsWrite", ".Deny", direct, trans_write)
    assert run_check(gbin, app, cache, "src/main.grace").exit_code == 0

    let trans_ffi = "extern (trusted: native) \"libc\" {\n    fn getpid() -> i64\n}\npub fn probe() -> i64 { 7 }\n"
    setup(dir, ".FsRead, .FsWrite", ".FsRead", ".Deny", direct, trans_ffi)
    let ffi_denied = run_check(gbin, app, cache, "src/main.grace")
    assert ffi_denied.exit_code != 0, ffi_denied.stderr
    assert str.contains(ffi_denied.stderr, "ffi_policy_denied"), ffi_denied.stderr

    setup(dir, ".FsRead, .FsWrite", ".FsRead", ".TrustedNative([\"libc\"])", direct, trans_ffi)
    assert run_check(gbin, app, cache, "src/main.grace").exit_code == 0
}
