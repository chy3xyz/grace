// Function pointers with `fn(T)` type borrow their arguments. Binding a callable
// with a `take` parameter to such a type used to compile cleanly and trap at
// runtime with `grace_free` double free when the caller dropped the same value.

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

const HEAD: str = "use std.bytes\nstruct Boxed { ok: bool, data: Bytes }\nstruct Svc { cb: fn(Bytes) -> Bytes }\nfn take_data(take b: Bytes) -> Bytes { b }\nfn borrow_data(b: Bytes) -> Bytes { var out = Bytes.new(); out.push_bytes(b); out }\n"

test "fn pointer rejects take parameter in struct field, call argument and let binding" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_fnptr_take_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()

    let in_field = HEAD + "fn main() { var svc = Svc { cb: take_data } }\n"
    let r1 = run_tool(gbin, dir, "check", in_field)
    assert r1.0 != 0, "expected rejection for struct field"
    assert str.contains(r1.2, "fn_ptr_take_param"), r1.2

    let in_arg = HEAD + "fn reg(cb: fn(Bytes) -> Bytes) {}\nfn main() { reg(take_data) }\n"
    let r2 = run_tool(gbin, dir, "check", in_arg)
    assert r2.0 != 0, "expected rejection for call argument"
    assert str.contains(r2.2, "fn_ptr_take_param"), r2.2

    let in_let = HEAD + "fn main() { let cb: fn(Bytes) -> Bytes = take_data }\n"
    let r3 = run_tool(gbin, dir, "check", in_let)
    assert r3.0 != 0, "expected rejection for let binding"
    assert str.contains(r3.2, "fn_ptr_take_param"), r3.2
}

test "borrowed fn pointer callback and direct take call run without double free" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_fnptr_ok_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()

    let via_ptr = HEAD + "fn main() { var svc = Svc { cb: borrow_data }; var bx = Boxed { ok: true, data: Bytes.from_str(\"hello\") }; let out = svc.cb(bx.data); println(out.to_str()) }\n"
    let r1 = run_tool(gbin, dir, "run", via_ptr)
    assert r1.0 == 0, str.concat(r1.1, r1.2)
    assert str.contains(r1.1, "hello"), r1.1

    let direct = HEAD + "fn main() { var bx = Boxed { ok: true, data: Bytes.from_str(\"direct\") }; let out = take_data(bx.data); println(out.to_str()) }\n"
    let r2 = run_tool(gbin, dir, "run", direct)
    assert r2.0 == 0, str.concat(r2.1, r2.2)
    assert str.contains(r2.1, "direct"), r2.1
}
