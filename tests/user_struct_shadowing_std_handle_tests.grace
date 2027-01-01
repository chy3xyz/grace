// Regression test: user-defined structs/enums whose names match stdlib builtin
// handle types (e.g. `Request`, `Response`, `Color`) must lower as user structs
// rather than being hijacked by `ml_lk_from_sym`.

use std.str
use std.fs
use std.io
use std.sys
use std.time
use std.http

fn test_grace_bin() -> str with fs.Read {
    let env_bin = sys.env("GRACE_TEST_BIN")
    if str.len(env_bin) > 0 { return env_bin }
    if fs.exists("build/grace") { return "build/grace" }
    "grace"
}

test "user structs named Request/Response/Color work across modules and Vec[Request]" {
    let tmp = fs.path_join(sys.temp_dir(), "grace_shadow_std_" + str.from_i64(sys.pid()) + "_" + str.from_i64(time.now_ns()))
    let _ = fs.mkdir_all(fs.path_join(tmp, "sub"))

    let m_src =
        "use std.str\n" +
        "pub struct Header { pub name: str, pub value: str }\n" +
        "pub struct Request {\n" +
        "    pub method: str,\n" +
        "    pub url: str,\n" +
        "    pub headers: Vec[Header],\n" +
        "}\n" +
        "pub struct Response {\n" +
        "    pub status: i64,\n" +
        "    pub body: str,\n" +
        "}\n" +
        "pub enum Color { Red, Green, Blue }\n" +
        "pub fn default_request(take url: str) -> Request {\n" +
        "    Request { method: \"GET\", url: take url, headers: Vec.new() }\n" +
        "}\n" +
        "pub fn make_response(code: i64, take body: str) -> Response {\n" +
        "    Response { status: code, body: take body }\n" +
        "}\n"
    assert fs.write_text(fs.path_join(tmp, "sub/custom_http.grace"), m_src)

    let main_src =
        "use std.str\n" +
        "use sub.custom_http\n" +
        "use sub.custom_http.{Color}\n" +
        "fn main() {\n" +
        "    var req = custom_http.default_request(\"https://example.com\")\n" +
        "    req.method = \"POST\"\n" +
        "    req.headers.push(custom_http.Header { name: \"X-Test\", value: \"1\" })\n" +
        "    assert str.eq(req.method, \"POST\")\n" +
        "    assert req.headers.len() == 1\n" +
        "    assert str.eq(req.headers[0].value, \"1\")\n" +
        "    var batch: Vec[custom_http.Request] = Vec.new()\n" +
        "    batch.push(req)\n" +
        "    assert batch.len() == 1 && str.eq(batch[0].url, \"https://example.com\")\n" +
        "    let resp = custom_http.make_response(201, \"created\")\n" +
        "    assert resp.status == 201 && str.eq(resp.body, \"created\")\n" +
        "    let c = Color.Green\n" +
        "    let n = match c { Color.Red => 1, Color.Green => 2, Color.Blue => 3 }\n" +
        "    assert n == 2\n" +
        "}\n"
    let main_p = fs.path_join(tmp, "main.grace")
    assert fs.write_text(main_p, main_src)

    let out_bin = fs.path_join(tmp, if str.eq(sys.os(), "windows") { "app.exe" } else { "app" })
    var bargs = StrVec.new()
    bargs.push(test_grace_bin())
    bargs.push("build")
    bargs.push(main_p)
    bargs.push("-o")
    bargs.push(out_bin)
    bargs.push("--release")
    let brc = sys.exec_capture(bargs)
    if brc != 0 {
        io.eprintln(sys.last_stdout())
        io.eprintln(sys.last_stderr())
    }
    assert brc == 0

    var rargs = StrVec.new()
    rargs.push(out_bin)
    let rrc = sys.exec_capture(rargs)
    if rrc != 0 {
        io.eprintln(sys.last_stdout())
        io.eprintln(sys.last_stderr())
    }
    assert rrc == 0
    let _ = fs.remove_all(tmp)

    // Real std.http.Response handle still works normally.
    let real_resp = http.Response.text(200, "ok")
    let _ = real_resp
}
