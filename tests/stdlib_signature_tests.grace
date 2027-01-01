// tests/stdlib_signature_tests.grace — "Zero Silent Danger" guard for body-less
// stdlib declarations, UI/SIMD instance methods, ambient builtins, and `str`
// instance methods: parameter types, arities, and `Self` owner contexts must be
// enforced by the checker rather than silently compiling to runtime segfaults.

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

fn assert_check_err(gbin: str, dir: str, src: str, want_code: str, label: str) with fs.Read + fs.Write {
    let r = run_tool(gbin, dir, "check", src)
    assert r.0 != 0, str.concat(str.concat("expected ", want_code), str.concat(" for ", str.concat(label, str.concat(": ", r.1))))
    assert str.contains(r.2, want_code), str.concat(label, str.concat(": ", r.2))
}

fn assert_check_ok(gbin: str, dir: str, src: str, label: str) with fs.Read + fs.Write {
    let r = run_tool(gbin, dir, "check", src)
    assert r.0 == 0, str.concat(label, str.concat(": ", str.concat(r.1, r.2)))
}

test "body-less Dict.set enforces str -> str signature" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_sig_dict_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    let bad_val = "use std.collections.{Dict}\nfn main() { var d = Dict.with_capacity(8); d.set(\"k\", 1); println(d.len()) }\n"
    let bad_key = "use std.collections.{Dict}\nfn main() { var d = Dict.with_capacity(8); d.set(1, \"v\"); println(d.len()) }\n"
    assert_check_err(gbin, dir, bad_val, "type_mismatch", "integer dict value")
    assert_check_err(gbin, dir, bad_key, "type_mismatch", "integer dict key")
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
    assert_check_err(gbin, dir, bad_map, "type_mismatch", "integer StrMap key")
    let bad_vec = "fn main() { var v = StrVec.with_capacity(8); v.push(1); println(v.len()) }\n"
    assert_check_err(gbin, dir, bad_vec, "type_mismatch", "integer StrVec element")
    let ok = run_tool(gbin, dir, "run", "use std.collections.{StrMap}\nfn main() { var m = StrMap.with_capacity(8); m.insert(\"k\", 2); var v = StrVec.with_capacity(8); v.push(\"k\"); println(m.get_or(\"k\", 0) + v.len()) }\n")
    assert ok.0 == 0, str.concat(ok.1, ok.2)
    assert str.contains(ok.1, "3"), ok.1
}

test "i64 <-> f64 mismatch is rejected on non-UI body-less stdlib calls" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_sig_num_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    assert_check_err(gbin, dir, "use std.json.{JsonBuilder}\nfn main() { var jb = JsonBuilder.new(); jb.kv_f64(\"k\", 1) }\n", "type_mismatch", "JsonBuilder.kv_f64 int")
    assert_check_err(gbin, dir, "use std.json.{JsonBuilder}\nfn main() { var jb = JsonBuilder.new(); jb.push_f64(1) }\n", "type_mismatch", "JsonBuilder.push_f64 int")
    assert_check_err(gbin, dir, "use std.collections.{StrMap}\nfn main() { var m = StrMap.new(); m.insert(\"k\", 3.14) }\n", "type_mismatch", "StrMap.insert float")
    assert_check_err(gbin, dir, "use std.collections.{Dict}\nfn main() { let d = Dict.with_capacity(3.14); let _ = d.len() }\n", "type_mismatch", "Dict.with_capacity float")
    assert_check_err(gbin, dir, "use std.sync.{AtomicI64}\nfn main() { let a = AtomicI64.new(3.14); let _ = a.load() }\n", "type_mismatch", "AtomicI64.new float")
    assert_check_err(gbin, dir, "use std.collections.{Deque}\nfn main() { var q = Deque.new(); q.push_back(3.14) }\n", "type_mismatch", "Deque.push_back float")
    assert_check_err(gbin, dir, "use std.bits.{BitSet}\nfn main() { let b = BitSet.new(3.14); let _ = b.count() }\n", "type_mismatch", "BitSet.new float")
    assert_check_err(gbin, dir, "use std.web.{Html}\nfn main() { var h = Html.new(); h.i64(3.14) }\n", "type_mismatch", "Html.i64 float")
    assert_check_err(gbin, dir, "use std.simd.{f32x4}\nfn main() { let v = f32x4.splat(1); let _ = v }\n", "type_mismatch", "f32x4.splat int")
    assert_check_err(gbin, dir, "struct Narrow\nimpl Narrow { pub fn take_u8(self, x: u8) }\nfn f(n: Narrow) { n.take_u8(300) }\nfn main() {}\n", "int_literal_overflow", "body-less narrow-int range")
}

test "std.ui and UiNode.prop_f64 numeric coercions remain valid while invalid UI/UiNode calls fail" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_sig_ui_num_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    let valid_ui = "use std.ui.{Style, Color, Signal}\nuse std.web.{UiNode}\nfn ok_ui(n: UiNode) -> f64 {\n    let s = Style.new().p(2).bg(Color.rgba(16, 32, 64, 1))\n    let sig = Signal.new(16.0)\n    let _ = sig.add(-3.5)\n    let _ = s\n    n.prop_f64(\"opacity\", 0)\n}\nfn main() {}\n"
    assert_check_ok(gbin, dir, valid_ui, "valid std.ui and UiNode.prop_f64 coercion")
    assert_check_err(gbin, dir, "use std.web.{UiNode}\nfn f(n: UiNode) -> f64 { n.prop_f64(123, 0.0) }\nfn main() {}\n", "type_mismatch", "UiNode.prop_f64 int key")
    assert_check_err(gbin, dir, "use std.web.{UiNode}\nfn f(n: UiNode) -> UiNode { n.child(1.5) }\nfn main() {}\n", "type_mismatch", "UiNode.child float")
    assert_check_err(gbin, dir, "struct UiNode\nimpl UiNode { pub fn prop_f64(self, name: str, v: f64) -> f64 }\nfn f(u: UiNode) -> f64 { u.prop_f64(\"x\", 0) }\nfn main() {}\n", "type_mismatch", "user struct UiNode no coercion")
}

test "body-less stdlib arity mismatches are rejected and Response short overloads stay scoped" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_sig_arity_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    assert_check_err(gbin, dir, "use std.collections.{Dict}\nfn main() { let d = Dict.new(); let _ = d.get() }\n", "arity_mismatch", "Dict.get()")
    assert_check_err(gbin, dir, "use std.collections.{Dict}\nfn main() { var d = Dict.new(); d.set() }\n", "arity_mismatch", "Dict.set()")
    assert_check_err(gbin, dir, "use std.json.{JsonDoc}\nfn main() { let _ = JsonDoc.parse() }\n", "arity_mismatch", "JsonDoc.parse()")
    assert_check_err(gbin, dir, "use std.regex.{Regex}\nfn main() { let _ = Regex.compile() }\n", "arity_mismatch", "Regex.compile()")
    let valid_resp = "use std.http.{Response}\nfn ok() {\n    let _ = Response.html(\"hi\")\n    let _ = Response.html(200, \"hi\")\n    let _ = Response.text(\"hi\")\n    let _ = Response.json(\"{}\")\n    let _ = Response.redirect(\"/a\")\n    let _ = Response.redirect(\"/a\", 301)\n    let _ = Response.empty()\n    let _ = Response.empty(204)\n}\nfn main() {}\n"
    assert_check_ok(gbin, dir, valid_resp, "valid Response overloads")
    assert_check_err(gbin, dir, "use std.http.{Response}\nfn main() { let _ = Response.html() }\n", "arity_mismatch", "Response.html()")
    assert_check_err(gbin, dir, "use std.http.{Response}\nfn main() { let _ = Response.html(123) }\n", "type_mismatch", "Response.html(123)")
    assert_check_err(gbin, dir, "use std.http.{Response}\nfn main() { let _ = Response.redirect(302) }\n", "type_mismatch", "Response.redirect(302)")
    assert_check_err(gbin, dir, "use std.http.{Response}\nfn main() { let _ = Response.empty(204, 1) }\n", "arity_mismatch", "Response.empty(204, 1)")
    assert_check_err(gbin, dir, "struct Response\nimpl Response { pub fn html(status: i64, body: str) -> Response }\nfn main() { let _ = Response.html(\"hi\") }\n", "arity_mismatch", "user struct Response no short overload")
}

test "UI handle and SIMD instance methods enforce parameter types and arity" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_sig_ui_simd_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    assert_check_err(gbin, dir, "use std.ui.{Style}\nfn main() { let _ = Style.new().justify(1) }\n", "type_mismatch", "Style.justify(1)")
    assert_check_err(gbin, dir, "use std.ui.{Style}\nfn main() { let _ = Style.new().p(4).justify(1) }\n", "type_mismatch", "chained Style.justify(1)")
    assert_check_err(gbin, dir, "use std.ui.{Style}\nfn main() { let _ = Style.new().bg(123) }\n", "type_mismatch", "Style.bg(123)")
    assert_check_err(gbin, dir, "use std.ui.{App}\nfn main() { var a = App.new(\"x\"); a.set_theme(1) }\n", "type_mismatch", "App.set_theme(1)")
    assert_check_err(gbin, dir, "use std.simd.{u8x16}\nfn main() { u8x16.zero().store(1, 0) }\n", "type_mismatch", "u8x16.store(1, 0)")
    assert_check_err(gbin, dir, "use std.simd.{u8x16}\nfn main() { let _ = u8x16.zero().lane(\"bad\") }\n", "type_mismatch", "u8x16.lane(\"bad\")")
    assert_check_err(gbin, dir, "use std.simd.{u8x16}\nfn main() { u8x16.zero().store() }\n", "arity_mismatch", "u8x16.store()")
}

test "SIMD conversion return types propagate for chained, bound, and store_vec calls" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_sig_simd_conv_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    let valid_conv = "use std.str\nuse std.simd.{i32x4, f32x4, m32x4, u8x32}\nfn mask_pick_i(m: m32x4, a: i32x4, b: i32x4) -> i32x4 {\n    m.select(a, b).with_lane(0, 9)\n}\nfn mask_pick_f(m: m32x4, a: f32x4, b: f32x4) -> f32x4 {\n    m.select(a, b).with_lane(0, 9.5)\n}\nfn main() {\n    let cf = i32x4.splat(3).to_f32x4().with_lane(0, 1.5)\n    let ci = f32x4.splat(2.5).to_i32x4().with_lane(0, 7)\n    let bf = i32x4.splat(3).to_f32x4()\n    let bi = f32x4.splat(2.5).to_i32x4()\n    let bf2 = bf.with_lane(0, 1.5)\n    let bi2 = bi.with_lane(0, 7)\n    var fv = Vec[f32].zeroed(8)\n    var iv = Vec[i32].zeroed(16)\n    cf.store_vec(mut fv, 0)\n    bf2.store_vec(mut fv, 4)\n    ci.store_vec(mut iv, 0)\n    bi2.store_vec(mut iv, 4)\n    let d8 = u8x32.zero().dot_i8_vec(u8x32.zero())\n    let d8u = u8x32.zero().dot_u8_i8_vec(u8x32.zero()).with_lane(0, 5)\n    let d16 = u8x32.zero().dot_i8_vec16(u8x32.zero())\n    let d16u = u8x32.zero().dot_u8_i8_vec16(u8x32.zero()).with_lane(0, 6)\n    d8.with_lane(0, 4).store_vec(mut iv, 0)\n    d8u.store_vec(mut iv, 8)\n    d16.with_lane(0, 8).store_vec(mut iv, 0)\n    d16u.store_vec(mut iv, 0)\n    let _ = d8.to_f32x8().with_lane(0, 1.25)\n    let _ = d16.to_f32x16().with_lane(0, 2.25)\n    let _ = mask_pick_i(i32x4.splat(1).eq(i32x4.splat(1)), ci, bi2)\n    let _ = mask_pick_f(f32x4.splat(1.0).eq(f32x4.splat(1.0)), cf, bf2)\n    println(str.from_i64(iv[0]) + \",\" + str.from_i64(bi2.lane(0)) + \",\" + str.from_i64(ci.lane(1)))\n}\n"
    assert_check_ok(gbin, dir, valid_conv, "valid SIMD conversions and store_vec")
    let run_ok = run_tool(gbin, dir, "run", valid_conv)
    assert run_ok.0 == 0, str.concat(run_ok.1, run_ok.2)
    assert str.contains(run_ok.1, "6,7,2"), run_ok.1
    assert_check_err(gbin, dir, "use std.simd.{i32x4}\nfn main() { let _ = i32x4.splat(3).to_f32x4().with_lane(0, 7) }\n", "type_mismatch", "to_f32x4().with_lane int")
    assert_check_err(gbin, dir, "use std.simd.{f32x4}\nfn main() { let _ = f32x4.splat(2.5).to_i32x4().with_lane(0, 1.5) }\n", "type_mismatch", "to_i32x4().with_lane float")
    assert_check_err(gbin, dir, "use std.simd.{i32x4}\nfn main() { let f = i32x4.splat(3).to_f32x4(); var iv = Vec[i32].zeroed(4); f.store_vec(mut iv, 0) }\n", "type_mismatch", "to_f32x4().store_vec Vec[i32]")
    assert_check_err(gbin, dir, "use std.simd.{f32x4}\nfn main() { let n = f32x4.splat(2.5).to_i32x4(); var fv = Vec[f32].zeroed(4); n.store_vec(mut fv, 0) }\n", "type_mismatch", "to_i32x4().store_vec Vec[f32]")
    assert_check_err(gbin, dir, "use std.simd.{u8x32}\nfn main() { let d = u8x32.zero().dot_i8_vec(u8x32.zero()); let _ = d.with_lane(0, 1.5) }\n", "type_mismatch", "dot_i8_vec().with_lane float")
    assert_check_err(gbin, dir, "use std.simd.{u8x32}\nfn main() { let d = u8x32.zero().dot_i8_vec16(u8x32.zero()); let _ = d.with_lane(0, 1.5) }\n", "type_mismatch", "dot_i8_vec16().with_lane float")
}

test "ambient builtins and str instance methods enforce types and arity" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_sig_builtins_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    assert_check_err(gbin, dir, "fn main() { var sb = StringBuilder.new(); sb.push_str(1) }\n", "type_mismatch", "StringBuilder.push_str(1)")
    assert_check_err(gbin, dir, "fn main() { var sb = StringBuilder.new(); sb.push_slice(1, 0, 1) }\n", "type_mismatch", "StringBuilder.push_slice(1, 0, 1)")
    assert_check_err(gbin, dir, "fn main() { var sb = StringBuilder.new(); sb.push_bytes_slice(\"x\", 0, 1) }\n", "type_mismatch", "StringBuilder.push_bytes_slice str")
    assert_check_err(gbin, dir, "fn main() { var sb = StringBuilder.new(); sb.push_i64(\"1\") }\n", "type_mismatch", "StringBuilder.push_i64 str")
    assert_check_err(gbin, dir, "fn main() { var sb = StringBuilder.new(); sb.push_str() }\n", "arity_mismatch", "StringBuilder.push_str()")
    assert_check_err(gbin, dir, "fn main() { var b = Bytes.new(); b.push_str(1) }\n", "type_mismatch", "Bytes.push_str(1)")
    assert_check_err(gbin, dir, "fn main() { var b = Bytes.new(); b.push_bytes(1) }\n", "type_mismatch", "Bytes.push_bytes(1)")
    assert_check_err(gbin, dir, "fn main() { let _ = Bytes.from_str(1) }\n", "type_mismatch", "Bytes.from_str(1)")
    assert_check_err(gbin, dir, "fn main() { let _ = Bytes.from_str() }\n", "arity_mismatch", "Bytes.from_str()")
    assert_check_err(gbin, dir, "fn main() { let _ = StrVec.with_capacity(\"bad\") }\n", "type_mismatch", "StrVec.with_capacity str")
    assert_check_err(gbin, dir, "fn main() { var v = StrVec.new(); v.set(\"bad\", \"b\") }\n", "type_mismatch", "StrVec.set bad idx")
    assert_check_err(gbin, dir, "fn main() { var v = StrVec.new(); let _ = v.get(\"bad\") }\n", "type_mismatch", "StrVec.get bad idx")
    assert_check_err(gbin, dir, "fn main() { var v = StrVec.new(); let _ = v.get() }\n", "arity_mismatch", "StrVec.get()")
    assert_check_err(gbin, dir, "fn main() { var v = StrVec.new(); v.set(0) }\n", "arity_mismatch", "StrVec.set(0)")
    assert_check_err(gbin, dir, "fn main() { let _ = \"hi\".contains(1) }\n", "type_mismatch", "str.contains(1)")
    assert_check_err(gbin, dir, "fn main() { let _ = \"hi\".starts_with(1) }\n", "type_mismatch", "str.starts_with(1)")
    assert_check_err(gbin, dir, "fn main() { let _ = \"hi\".ends_with(1) }\n", "type_mismatch", "str.ends_with(1)")
    assert_check_err(gbin, dir, "fn main() { let _ = \"hi\".split(1) }\n", "type_mismatch", "str.split(1)")
    assert_check_err(gbin, dir, "fn main() { let _ = \"hi\".replace(1, \"x\") }\n", "type_mismatch", "str.replace(1, x)")
    assert_check_err(gbin, dir, "fn main() { let _ = \"hi\".find(1) }\n", "type_mismatch", "str.find(1)")
    assert_check_err(gbin, dir, "fn main() { let _ = \"hi\".slice(\"0\", 1) }\n", "type_mismatch", "str.slice(\"0\", 1)")
    assert_check_err(gbin, dir, "fn main() { let _ = \"hi\".contains() }\n", "arity_mismatch", "str.contains()")
    assert_check_err(gbin, dir, "fn main() { let _ = \"a,b\".split(\",\").join(1) }\n", "type_mismatch", "split().join(1)")
    let ok = run_tool(gbin, dir, "run", "fn main() {\n    var sb = StringBuilder.with_capacity(16)\n    sb.push_str(\"hi\")\n    sb.push_slice(\"world\", 0, 2)\n    sb.push_i64(7)\n    var b = Bytes.from_str(\"ok\")\n    b.push_str(\"!\")\n    var v = \"a,b\".split(\",\")\n    v.set(1, \"z\")\n    println(sb.finish() + \"|\" + b.to_str() + \"|\" + v.join(\"-\"))\n}\n")
    assert ok.0 == 0, str.concat(ok.1, ok.2)
    assert str.contains(ok.1, "hiwo7|ok!|a-z"), ok.1
}

test "body-less impl methods resolve Self to callee owner rather than caller Self" {
    let dir = fs.path_join(sys.temp_dir(), str.concat("grace_sig_self_", str.from_i64(sys.pid())))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    let bad_inst = "struct A\nimpl A { pub fn take_self(self, x: Self) -> i64 }\nstruct B\nimpl B { pub fn bad(self, a: A) -> i64 { a.take_self(self) } }\nfn main() {}\n"
    let bad_stat = "struct A\nimpl A { pub fn from_self(x: Self) -> i64 }\nstruct B\nimpl B { pub fn bad(self) -> i64 { A.from_self(self) } }\nfn main() {}\n"
    let ok_inst  = "struct A\nimpl A { pub fn take_self(self, x: Self) -> i64 }\nstruct B\nimpl B { pub fn ok(self, a1: A, a2: A) -> i64 { a1.take_self(a2) } }\nfn main() {}\n"
    assert_check_err(gbin, dir, bad_inst, "type_mismatch", "instance body-less Self mismatch")
    assert_check_err(gbin, dir, bad_stat, "type_mismatch", "static body-less Self mismatch")
    assert_check_ok(gbin, dir, ok_inst, "instance body-less Self valid")
}
