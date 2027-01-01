// tests/stdlib_signature_tests.grace — "Zero Silent Danger" guard for body-less
// stdlib declarations: their NK_PARAM signatures must be enforced by the checker.
// Passing an integer where a `str` pointer is expected previously compiled cleanly
// and segfaulted at runtime (rc=139) when the raw integer was dereferenced.

use std.fs
use std.str
use std.sys

fn grace_bin() -> str with fs.Read {
    fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
}

fn run_tool(gbin: str, dir: str, mode: str, src: str) -> (i64, str, str) with fs.Read + fs.Write {
    let f = fs.path_join(dir, "probe.grace")
    let _ = fs.write_text(f, src)
    var argv = StrVec.new()
    argv.push(gbin)
    argv.push(mode)
    argv.push(f)
    let rc = sys.exec_capture(argv)
    (rc, sys.last_stdout(), sys.last_stderr())
}

test "body-less Dict.set enforces str -> str signature" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_sig_dict_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    let bad_val = "use std.collections.{Dict}\nfn main() { var d = Dict.with_capacity(8); d.set(\"k\", 1); println(d.len()) }\n"
    let bad_key = "use std.collections.{Dict}\nfn main() { var d = Dict.with_capacity(8); d.set(1, \"v\"); println(d.len()) }\n"
    let r1 = run_tool(gbin, dir, "check", bad_val)
    assert r1.0 != 0, str.concat("expected type_mismatch for integer dict value: ", r1.1)
    assert str.contains(r1.2, "type_mismatch"), r1.2
    let r2 = run_tool(gbin, dir, "check", bad_key)
    assert r2.0 != 0, str.concat("expected type_mismatch for integer dict key: ", r2.1)
    assert str.contains(r2.2, "type_mismatch"), r2.2
    let ok = run_tool(gbin, dir, "run", "use std.collections.{Dict}\nfn main() { var d = Dict.with_capacity(8); d.set(\"k\", \"1\"); println(d.len()) }\n")
    assert ok.0 == 0, str.concat(ok.1, ok.2)
    assert str.contains(ok.1, "1"), ok.1
}

test "body-less StrMap.insert and StrVec.push enforce str arguments" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_sig_strmap_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    let bad_map = "use std.collections.{StrMap}\nfn main() { var m = StrMap.with_capacity(8); m.insert(1, 2); println(m.len()) }\n"
    let r1 = run_tool(gbin, dir, "check", bad_map)
    assert r1.0 != 0, str.concat("expected type_mismatch for integer StrMap key: ", r1.1)
    assert str.contains(r1.2, "type_mismatch"), r1.2
    let bad_vec = "fn main() { var v = StrVec.with_capacity(8); v.push(1); println(v.len()) }\n"
    let r2 = run_tool(gbin, dir, "check", bad_vec)
    assert r2.0 != 0, str.concat("expected type_mismatch for integer StrVec element: ", r2.1)
    assert str.contains(r2.2, "type_mismatch"), r2.2
    let ok = run_tool(gbin, dir, "run", "use std.collections.{StrMap}\nfn main() { var m = StrMap.with_capacity(8); m.insert(\"k\", 2); var v = StrVec.with_capacity(8); v.push(\"k\"); println(m.get_or(\"k\", 0) + v.len()) }\n")
    assert ok.0 == 0, str.concat(ok.1, ok.2)
    assert str.contains(ok.1, "3"), ok.1
}
