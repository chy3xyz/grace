// Compile-time metadata for `extern "C"` declarations must be isolated from
// Grace functions of the same raw name: an empty module prefix (main module)
// gives Grace functions the same interned name as the C linker symbol, while
// the C declaration still has to emit the real C symbol name.

use std.fs
use std.str
use std.sys

struct P { a: i64, b: i64 }

// Same raw names as libc `read` / `write` (3 i64 params -> i64), but Grace
// functions with 1 param and a different return type.
@noinline fn read(p: P) -> str { "read:" + str.from_i64(p.a + p.b) }
@noinline fn write(p: P) -> str { "write:" + str.from_i64(p.a * p.b) }

test "Grace functions with C symbol names keep their own arity and return type" {
    assert str.eq(read(P { a: 20, b: 22 }), "read:42")
    assert str.eq(write(P { a: 6, b: 7 }), "write:42")
}

test "stdlib extern C read/write still link to libc and keep their arity" {
    let base = fs.path_join(sys.temp_dir(), "grace_extern_iso_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)
    let path = fs.path_join(base, "payload.txt")
    assert fs.write_text(path, "extern C read/write")
    assert fs.read_text(path) == "extern C read/write"
}

test "arity errors are still reported for both signatures" {
    let gbin = fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
    let base = fs.path_join(sys.temp_dir(), "grace_extern_iso_chk_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(base) }
    assert fs.mkdir_all(base)

    let user_src = fs.path_join(base, "user_arity.grace")
    assert fs.write_text(user_src,
        "struct P { a: i64, b: i64 }\n" +
        "fn read(p: P) -> str { \"ok\" }\n" +
        "fn main() { let _ = read(1, 2, 3) }\n")
    var uargv = StrVec.new()
    uargv.push(gbin)
    uargv.push("check")
    uargv.push(user_src)
    assert sys.exec_capture(uargv) != 0
    assert str.contains(sys.last_stderr(), "arity_mismatch")

    let c_src = fs.path_join(base, "c_arity.grace")
    assert fs.write_text(c_src,
        "extern \"C\" { fn read(fd: i64, buf: i64, len: i64) -> i64 }\n" +
        "fn main() { let _ = read(1) }\n")
    var cargv = StrVec.new()
    cargv.push(gbin)
    cargv.push("check")
    cargv.push(c_src)
    assert sys.exec_capture(cargv) != 0
    assert str.contains(sys.last_stderr(), "arity_mismatch")
}
