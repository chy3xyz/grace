// tests/post_v05_diagnostics_tests.grace — P2 "Zero Silent Danger" guard:
// post-v0.5 language features must fail with explicit diagnostics instead of
// being silently degraded or discarded by the v0.5 parser/checker.

use std.fs
use std.str
use std.sys

fn grace_bin() -> str with fs.Read {
    fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
}

fn check_src(gbin: str, dir: str, src: str) -> (i64, str, str) with fs.Read + fs.Write {
    let f = fs.path_join(dir, "probe.grace")
    let _ = fs.write_text(f, src)
    var argv = StrVec.new()
    argv.push(gbin)
    argv.push("check")
    argv.push(f)
    let rc = sys.exec_capture(argv)
    (rc, sys.last_stdout(), sys.last_stderr())
}

test "post-v0.5 scalar type annotations are rejected instead of silently degrading to i64" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_p2_scalar_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    var cases = StrVec.new()
    cases.push("i128")
    cases.push("u128")
    cases.push("f16")
    var i: i64 = 0
    while i < cases.len() {
        let ty = cases.get(i)
        let src = str.concat(str.concat("fn main() -> i64 { let _x: ", ty), " = 1; 0 }\n")
        let r = check_src(gbin, dir, src)
        assert r.0 != 0, str.concat("expected rejection for: ", src)
        assert str.contains(r.2, "post_v05_scalar_type"), r.2
        assert str.contains(r.2, ty), r.2
        i += 1
    }
    let ok = check_src(gbin, dir, "use std.math\nfn main() -> i64 { let _x: i64 = math.f16_to_f32(0x3C00) as i64; 0 }\n")
    assert ok.0 == 0, str.concat(ok.1, ok.2)
}

test "const generic parameters fail closed instead of being discarded" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_p2_constgen_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    let r = check_src(gbin, dir, "fn id[T, const N](x: T) -> T { x }\nfn main() -> i64 { 0 }\n")
    assert r.0 != 0, r.1
    assert str.contains(r.2, "post_v05_const_generics"), r.2
}

test "associated types in traits and impls fail closed instead of being skipped" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_p2_assoc_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    let r_trait = check_src(gbin, dir,
        "trait Iter { type Item; fn next(self) -> i64 }\nfn main() -> i64 { 0 }\n")
    assert r_trait.0 != 0, r_trait.1
    assert str.contains(r_trait.2, "post_v05_associated_types"), r_trait.2

    let r_impl = check_src(gbin, dir,
        "trait Iter { fn next(self) -> i64 }\nstruct C { v: i64 }\nimpl Iter for C { type Item = i64; fn next(self) -> i64 { self.v } }\nfn main() -> i64 { 0 }\n")
    assert r_impl.0 != 0, r_impl.1
    assert str.contains(r_impl.2, "post_v05_associated_types"), r_impl.2

    let ok = check_src(gbin, dir,
        "trait Iter[Item] { fn next(self) -> Item }\nstruct C { v: i64 }\nimpl Iter[i64] for C { fn next(self) -> i64 { self.v } }\nfn main() -> i64 { C { v: 7 }.next() }\n")
    assert ok.0 == 0, str.concat(ok.1, ok.2)
}
