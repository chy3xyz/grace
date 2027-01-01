// tests/http_limits_tests.grace — Explicit opt-in HttpServer resource limits
// (`HttpServer.with_limits` + `ServerLimits`). Default servers keep existing
// behavior; configured limits fail closed with an explicit HTTP status and/or
// stderr diagnostic, and never silently truncate or queue.

use std.str
use std.http
use std.http.{HttpServer, Request, Response, ServerLimits, HttpClient}
use std.net.{TcpStream}
use std.tls.{TlsConfig, TlsStream}
use std.time

fn http_limits_repeat(ch: i64, count: i64) -> str {
    var sb = StringBuilder.with_capacity(count)
    var i: i64 = 0
    while i < count { sb.push_byte(ch); i += 1 }
    sb.finish()
}

fn http_limits_raw_request(port: i64, payload: str) -> str {
    var cli = TcpStream.connect("127.0.0.1", port)
    defer { cli.close() }
    cli.set_timeout_ms(3000)
    if !cli.write_all(Bytes.from_str(payload)) { return "" }
    var resp = Bytes.new()
    // Short rejection responses may arrive in multiple segments on Windows;
    // accumulate until EOF/timeout rather than assuming a single recv returns all.
    var i: i64 = 0
    while i < 32 && resp.len() < 4096 {
        let n = cli.read_into(mut resp, 4096 - resp.len())
        if n <= 0 { break }
        i += 1
    }
    resp.to_str()
}

fn http_limits_hold_open(port: i64) -> TcpStream {
    var cli = TcpStream.connect("127.0.0.1", port)
    cli.set_timeout_ms(3000)
    assert cli.write_all(Bytes.from_str("GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")), "keep-alive request sent"
    var resp = Bytes.new()
    let n = cli.read_into(mut resp, 4096)
    assert n > 0 && str.starts_with(resp.to_str(), "HTTP/1.1 200 "), "keep-alive connection established"
    cli
}

test "HttpServer.with_limits with zeroed ServerLimits preserves default behavior" {
    let empty = ServerLimits.new()
    assert empty.max_body_bytes == 0 && empty.max_header_bytes == 0, "default body/header limits unset"
    assert empty.read_timeout_ms == 0 && empty.max_connections == 0, "default timeout/connection limits unset"

    var srv = HttpServer.new()
    srv.workers(1)
    srv.with_limits(empty)
    srv.get("/ok", |_req: Request| -> Response { Response.text(200, "ok") })
    srv.post("/echo", |req: Request| -> Response { Response.text(200, req.body()) })

    let port = srv.start_bg(0)
    assert port > 0, "default server bound"
    defer { srv.stop() }
    let base = "http://127.0.0.1:" + str.from_i64(port)

    let cli = HttpClient.new()
    let ok = cli.get(base + "/ok")
    assert ok.status() == 200 && str.eq(ok.body(), "ok"), "default GET unchanged"

    // A 4 KiB header block is above any opt-in small limit but below the
    // existing 64 KiB hard cap, so it must still succeed by default.
    let pad = http_limits_repeat(65, 4096)
    let r_big_hdr = cli.request("GET", base + "/ok", "", "", "X-Pad: " + pad + "\r\n")
    assert r_big_hdr.status() == 200, "default header cap unchanged"

    let r_body = cli.post(base + "/echo", http_limits_repeat(66, 4096), "text/plain")
    assert r_body.status() == 200 && str.len(r_body.body()) == 4096, "default body limit unchanged"
}

test "HttpServer.with_limits max_body_bytes returns 413 on overflow and passes in-limit bodies" {
    var srv = HttpServer.new()
    srv.workers(1)
    srv.with_limits(ServerLimits {
        max_body_bytes: 2048,
        max_header_bytes: 0,
        read_timeout_ms: 0,
        max_connections: 0,
    })
    srv.post("/echo", |req: Request| -> Response { Response.text(200, req.body()) })

    let port = srv.start_bg(0)
    assert port > 0, "body-limited server bound"
    defer { srv.stop() }
    let base = "http://127.0.0.1:" + str.from_i64(port)

    let cli = HttpClient.new()
    let ok = cli.post(base + "/echo", http_limits_repeat(65, 1500), "text/plain")
    assert ok.status() == 200 && str.len(ok.body()) == 1500, "body within max_body_bytes passes"

    let bad = cli.post(base + "/echo", http_limits_repeat(65, 4096), "text/plain")
    assert bad.status() == 413, "body over max_body_bytes returns 413 (no silent truncation)"
}

test "HttpServer.with_limits max_header_bytes returns 431 on overflow and passes in-limit headers" {
    var srv = HttpServer.new()
    srv.workers(1)
    srv.with_limits(ServerLimits {
        max_body_bytes: 0,
        max_header_bytes: 512,
        read_timeout_ms: 3000,
        max_connections: 0,
    })
    srv.get("/ok", |_req: Request| -> Response { Response.text(200, "ok") })

    let port = srv.start_bg(0)
    assert port > 0, "header-limited server bound"
    defer { srv.stop() }
    let base = "http://127.0.0.1:" + str.from_i64(port)

    let cli = HttpClient.new()
    assert cli.get(base + "/ok").status() == 200, "normal request passes max_header_bytes"
    let ok_pad = cli.request("GET", base + "/ok", "", "", "X-Pad: " + http_limits_repeat(65, 300) + "\r\n")
    assert ok_pad.status() == 200, "header within max_header_bytes passes"

    let over_complete = http_limits_raw_request(port,
        "GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: " + http_limits_repeat(65, 600) + "\r\nConnection: close\r\n\r\n")
    assert str.starts_with(over_complete, "HTTP/1.1 431 "), "oversized header returns 431"
    assert str.contains(over_complete, "Request Header Fields Too Large"), "431 reason phrase"

    let over_incomplete = http_limits_raw_request(port,
        "GET /ok HTTP/1.1\r\nX-Pad: " + http_limits_repeat(65, 600))
    assert str.starts_with(over_incomplete, "HTTP/1.1 431 "), "oversized incomplete header returns 431"
}

test "HttpServer.with_limits read_timeout_ms closes slow clients while passing normal requests" {
    var srv = HttpServer.new()
    srv.workers(1)
    srv.with_limits(ServerLimits {
        max_body_bytes: 0,
        max_header_bytes: 0,
        read_timeout_ms: 250,
        max_connections: 0,
    })
    srv.get("/ok", |_req: Request| -> Response { Response.text(200, "ok") })

    let port = srv.start_bg(0)
    assert port > 0, "read-timeout server bound"
    defer { srv.stop() }
    let base = "http://127.0.0.1:" + str.from_i64(port)

    let cli = HttpClient.new()
    assert cli.get(base + "/ok").status() == 200, "normal request passes read_timeout_ms"

    // Trickle partial headers faster than the idle deadline but slower than the
    // per-request deadline: the server must still close the connection.
    var slow = TcpStream.connect("127.0.0.1", port)
    defer { slow.close() }
    slow.set_timeout_ms(250)
    assert slow.write_all(Bytes.from_str("GET /ok HTTP/1.1\r\nX-Slow: ")), "slow client connected"
    var resp = Bytes.new()
    var closed = false
    var i: i64 = 0
    while i < 20 && !closed {
        if slow.poll_readable(120) {
            let n = slow.read_into(mut resp, 256)
            if n == 0 { closed = true; break }
        }
        if !slow.write_all(Bytes.from_str("a\r\n")) { closed = true; break }
        i += 1
    }
    assert closed, "slowloris client rejected by read_timeout_ms"
}

test "HttpServer.with_limits max_connections rejects excess peers with 503 and admits freed slots" {
    var srv = HttpServer.new()
    srv.workers(1)
    srv.with_limits(ServerLimits {
        max_body_bytes: 0,
        max_header_bytes: 0,
        read_timeout_ms: 5000,
        max_connections: 2,
    })
    srv.get("/ok", |_req: Request| -> Response { Response.text(200, "ok") })

    let port = srv.start_bg(0)
    assert port > 0, "connection-limited server bound"
    defer { srv.stop() }

    var c1 = http_limits_hold_open(port)
    defer { c1.close() }
    var c2 = http_limits_hold_open(port)
    defer { c2.close() }

    let rejected = http_limits_raw_request(port,
        "GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    assert str.starts_with(rejected, "HTTP/1.1 503 "), "connection cap returns 503 immediately"
    assert str.contains(rejected, "connection limit reached"), "503 diagnostic body"

    c1.close()
    var admitted = ""
    var i: i64 = 0
    while i < 20 && !str.starts_with(admitted, "HTTP/1.1 200 ") {
        admitted = http_limits_raw_request(port,
            "GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        if str.starts_with(admitted, "HTTP/1.1 503 ") { time.sleep_ms(100) }
        i += 1
    }
    assert str.starts_with(admitted, "HTTP/1.1 200 "), "freed connection slot admits new peer"
}

test "HttpServer.with_limits applies to TLS HTTP/2 requests" {
    let cert_pem =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBSTCB/KADAgECAhRWgX0UYJ0w3LzThheyj8FR1QErkzAFBgMrZXAwFDESMBAG\n" +
        "A1UEAwwJbG9jYWxob3N0MCAXDTI2MTIyOTExMzMxNloYDzIxMjYxMjA1MTEzMzE2\n" +
        "WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwKjAFBgMrZXADIQDEBhcutipO432F+Yrk\n" +
        "rjIELkc+Da7GodV4J+UeRmZp1qNeMFwwHQYDVR0OBBYEFOiaR2pf9yNlKoAyA52u\n" +
        "HjWvQjEKMCoGA1UdEQQjMCGCCWxvY2FsaG9zdIIOKi5leGFtcGxlLnRlc3SHBH8A\n" +
        "AAEwDwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQBnaUQZLrxVe8g59BT+ZoFEqk6Y\n" +
        "zXvTYTZyuWBbicEiemimArXOzSICrID1MxB5VCTyU2/15SINPMfZ0RysUhoL\n" +
        "-----END CERTIFICATE-----\n"
    let key_pem =
        "-----BEGIN PRIVATE KEY-----\n" +
        "MC4CAQAwBQYDK2VwBCIEIIb++6SAQwPrBv2IxPLMh8bR1kr+7XDS5cIeRly9Aev1\n" +
        "-----END PRIVATE KEY-----\n"

    var srv = HttpServer.new()
    srv.workers(1)
    srv.with_limits(ServerLimits {
        max_body_bytes: 2048,
        max_header_bytes: 512,
        read_timeout_ms: 2000,
        max_connections: 2,
    })
    srv.get("/ok", |_req: Request| -> Response { Response.text(200, "ok") })
    srv.post("/echo", |req: Request| -> Response { Response.text(200, req.body()) })
    assert srv.tls_pem(cert_pem, key_pem), "TLS enabled with limits"

    let port = srv.start_bg(0)
    assert port > 0, "TLS server bound with limits"
    defer { srv.stop() }
    let base = "https://localhost:" + str.from_i64(port)

    let cli = HttpClient.new().with_ca_pem(cert_pem).with_http2(true)
    let ok = cli.post(base + "/echo", http_limits_repeat(65, 1000), "text/plain")
    assert ok.status() == 200 && str.len(ok.body()) == 1000, "H2 body within max_body_bytes"
    let big = cli.post(base + "/echo", http_limits_repeat(65, 4096), "text/plain")
    assert big.status() == 413, "H2 body over max_body_bytes returns 413"

    let big_hdr_cli = HttpClient.new().with_ca_pem(cert_pem).with_http2(true)
        .with_header("X-Pad", http_limits_repeat(65, 600))
    let r431 = big_hdr_cli.get(base + "/ok")
    assert r431.status() == 431, "H2 header over max_header_bytes returns 431"

    // Pseudo-headers like `:path` must be accounted against max_header_bytes.
    let long_path = "/" + http_limits_repeat(97, 2000)
    let r_path = cli.get(base + long_path)
    assert r_path.status() == 431, "H2 oversized :path returns 431 (not 200 OK)"
}

test "HttpServer.with_limits read_timeout_ms resists HOL Slowloris, reaps <1000ms, and resets on pipelining" {
    // 1. Slowloris HOL queue bypass: active keep-alive buddy at HW_HEAD must
    //    never shield a slowloris connection behind it.
    var srv = HttpServer.new()
    srv.workers(1)
    srv.with_limits(ServerLimits {
        max_body_bytes: 0,
        max_header_bytes: 0,
        read_timeout_ms: 250,
        max_connections: 0,
    })
    srv.get("/ok", |_req: Request| -> Response { Response.text(200, "ok") })
    let port = srv.start_bg(0)
    assert port > 0, "HOL test server bound"
    defer { srv.stop() }

    var buddy = http_limits_hold_open(port)
    defer { buddy.close() }

    var slow = TcpStream.connect("127.0.0.1", port)
    defer { slow.close() }
    slow.set_timeout_ms(200)
    let t0 = time.ns_to_millis(time.now_ns())
    assert slow.write_all(Bytes.from_str("GET /ok HTTP/1.1\r\nX-Slow: ")), "slowloris started"

    var slow_closed = false
    var resp = Bytes.new()
    var i: i64 = 0
    while i < 15 && !slow_closed {
        time.sleep_ms(80)
        // Refresh the keep-alive buddy so an active idle connection stays live.
        if i % 2 == 0 {
            let _ = buddy.write_all(Bytes.from_str("GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"))
            var bresp = Bytes.new()
            let _ = buddy.read_into(mut bresp, 4096)
        }
        if slow.poll_readable(10) {
            let n = slow.read_into(mut resp, 256)
            if n <= 0 { slow_closed = true; break }
        }
        if !slow.write_all(Bytes.from_str("a\r\n")) { slow_closed = true; break }
        i += 1
    }
    let hol_ms = time.ns_to_millis(time.now_ns()) - t0
    assert slow_closed && hol_ms < 1000, "HOL slowloris closed promptly near 250ms"

    // 2. Dynamic poll timeout: read_timeout_ms = 50 must reap promptly (< 600ms, not 1000ms).
    var srv50 = HttpServer.new()
    srv50.workers(1)
    srv50.with_limits(ServerLimits {
        max_body_bytes: 0,
        max_header_bytes: 0,
        read_timeout_ms: 50,
        max_connections: 0,
    })
    srv50.get("/ok", |_req: Request| -> Response { Response.text(200, "ok") })
    let port50 = srv50.start_bg(0)
    assert port50 > 0, "50ms server bound"
    defer { srv50.stop() }

    var idle = TcpStream.connect("127.0.0.1", port50)
    defer { idle.close() }
    idle.set_timeout_ms(1500)
    let t_idle0 = time.ns_to_millis(time.now_ns())
    var ibuf = Bytes.new()
    let inr = idle.read_into(mut ibuf, 256)
    let idle_ms = time.ns_to_millis(time.now_ns()) - t_idle0
    assert inr == 0 && idle_ms < 600, "50ms idle timeout reaped promptly without 1000ms poll stall"

    // 3. Pipelined HTTP/1.1 request gets a fresh HC_START deadline.
    var srv_pipe = HttpServer.new()
    srv_pipe.workers(1)
    srv_pipe.with_limits(ServerLimits {
        max_body_bytes: 0,
        max_header_bytes: 0,
        read_timeout_ms: 400,
        max_connections: 0,
    })
    srv_pipe.get("/ok", |_req: Request| -> Response { Response.text(200, "ok") })
    let port_pipe = srv_pipe.start_bg(0)
    assert port_pipe > 0, "pipeline server bound"
    defer { srv_pipe.stop() }

    var pcli = TcpStream.connect("127.0.0.1", port_pipe)
    defer { pcli.close() }
    pcli.set_timeout_ms(2000)
    assert pcli.write_all(Bytes.from_str("GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\n")), "pipe req1 start"
    time.sleep_ms(220)
    // Complete req1 AND start pipelined req2 in the same write.
    assert pcli.write_all(Bytes.from_str("\r\nGET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nX-P2: ")), "pipe req1 end + req2 start"
    var presp1 = Bytes.new()
    let pn1 = pcli.read_into(mut presp1, 4096)
    assert pn1 > 0 && str.starts_with(presp1.to_str(), "HTTP/1.1 200 "), "pipelined req1 succeeded"
    // Wait 240ms: total elapsed since req1 start is >460ms (>400ms), but req2 got a fresh 400ms budget!
    time.sleep_ms(240)
    assert pcli.write_all(Bytes.from_str("ok\r\nConnection: close\r\n\r\n")), "pipe req2 finish"
    var presp2 = Bytes.new()
    var pi: i64 = 0
    while pi < 16 && presp2.len() < 4096 {
        let pn2 = pcli.read_into(mut presp2, 4096 - presp2.len())
        if pn2 <= 0 { break }
        pi += 1
    }
    assert str.starts_with(presp2.to_str(), "HTTP/1.1 200 "), "pipelined req2 got fresh deadline"
}

test "HttpServer.with_limits TLS Slowloris read_timeout_ms and TLS max_connections no plaintext 503" {
    let cert_pem =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBSTCB/KADAgECAhRWgX0UYJ0w3LzThheyj8FR1QErkzAFBgMrZXAwFDESMBAG\n" +
        "A1UEAwwJbG9jYWxob3N0MCAXDTI2MTIyOTExMzMxNloYDzIxMjYxMjA1MTEzMzE2\n" +
        "WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwKjAFBgMrZXADIQDEBhcutipO432F+Yrk\n" +
        "rjIELkc+Da7GodV4J+UeRmZp1qNeMFwwHQYDVR0OBBYEFOiaR2pf9yNlKoAyA52u\n" +
        "HjWvQjEKMCoGA1UdEQQjMCGCCWxvY2FsaG9zdIIOKi5leGFtcGxlLnRlc3SHBH8A\n" +
        "AAEwDwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQBnaUQZLrxVe8g59BT+ZoFEqk6Y\n" +
        "zXvTYTZyuWBbicEiemimArXOzSICrID1MxB5VCTyU2/15SINPMfZ0RysUhoL\n" +
        "-----END CERTIFICATE-----\n"
    let key_pem =
        "-----BEGIN PRIVATE KEY-----\n" +
        "MC4CAQAwBQYDK2VwBCIEIIb++6SAQwPrBv2IxPLMh8bR1kr+7XDS5cIeRly9Aev1\n" +
        "-----END PRIVATE KEY-----\n"

    // 1. TLS HTTP/1.1 Slowloris: trickling 1 byte every 100ms against 250ms limit must close near 250ms.
    var srv_tls = HttpServer.new()
    srv_tls.workers(1)
    srv_tls.with_limits(ServerLimits {
        max_body_bytes: 0,
        max_header_bytes: 0,
        read_timeout_ms: 250,
        max_connections: 0,
    })
    srv_tls.get("/ok", |_req: Request| -> Response { Response.text(200, "ok") })
    assert srv_tls.tls_pem(cert_pem, key_pem), "TLS slowloris server enabled"
    let tport = srv_tls.start_bg(0)
    assert tport > 0, "TLS slowloris server bound"
    defer { srv_tls.stop() }

    let tcfg = TlsConfig.with_ca(cert_pem, "http/1.1")
    var ts = TlsStream.connect_config("localhost", tport, tcfg)
    assert ts.is_valid(), "TLS slowloris client connected"
    defer { ts.close() }
    let t0 = time.ns_to_millis(time.now_ns())
    assert ts.write_str("GET /ok HTTP/1.1\r\nX-Slow: "), "TLS slowloris header start"
    var tls_closed = false
    var ti: i64 = 0
    while ti < 15 && !tls_closed {
        time.sleep_ms(100)
        if !ts.write_str("a") { tls_closed = true; break }
        if ts.sock.poll_readable(10) {
            var rbuf = Bytes.new()
            let nr = ts.read_into(mut rbuf, 256)
            if nr <= 0 { tls_closed = true; break }
        }
        ti += 1
    }
    let tls_ms = time.ns_to_millis(time.now_ns()) - t0
    assert tls_closed && tls_ms < 1000, "TLS slowloris closed promptly near 250ms"

    // 2. TLS max_connections overflow must NEVER write plaintext HTTP/1.1 503.
    var srv_cap = HttpServer.new()
    srv_cap.workers(1)
    srv_cap.with_limits(ServerLimits {
        max_body_bytes: 0,
        max_header_bytes: 0,
        read_timeout_ms: 2000,
        max_connections: 1,
    })
    srv_cap.get("/ok", |_req: Request| -> Response { Response.text(200, "ok") })
    assert srv_cap.tls_pem(cert_pem, key_pem), "TLS cap server enabled"
    let cport = srv_cap.start_bg(0)
    assert cport > 0, "TLS cap server bound"
    defer { srv_cap.stop() }

    // Hold slot 1 in the event loop without triggering the blocking TLS handshake yet.
    var hold = TcpStream.connect("127.0.0.1", cport)
    defer { hold.close() }
    time.sleep_ms(40)
    var excess = TcpStream.connect("127.0.0.1", cport)
    defer { excess.close() }
    excess.set_timeout_ms(1000)
    var ebuf = Bytes.new()
    var ei: i64 = 0
    while ei < 8 && ebuf.len() < 1024 {
        let en = excess.read_into(mut ebuf, 1024 - ebuf.len())
        if en <= 0 { break }
        ei += 1
    }
    assert ebuf.len() == 0 && !str.contains(ebuf.to_str(), "HTTP/1.1"), "TLS max_connections closed without plaintext 503"
}

test "HttpServer.with_limits clamps negative values fail-closed to safe floors" {
    var srv = HttpServer.new()
    srv.workers(1)
    srv.with_limits(ServerLimits {
        max_body_bytes: -1,
        max_header_bytes: -1,
        read_timeout_ms: -1,
        max_connections: -1,
    })
    srv.get("/ok", |_req: Request| -> Response { Response.text(200, "ok") })
    srv.post("/echo", |req: Request| -> Response { Response.text(200, req.body()) })
    let port = srv.start_bg(0)
    assert port > 0, "negative-clamped server bound"
    defer { srv.stop() }
    let base = "http://127.0.0.1:" + str.from_i64(port)

    let cli = HttpClient.new()
    // max_body_bytes: -1 clamped to 1024 -> 2048 bytes returns 413.
    assert cli.post(base + "/echo", http_limits_repeat(65, 2048), "text/plain").status() == 413, "negative max_body clamped to 1024"
    // max_header_bytes: -1 clamped to 256 -> 400 bytes returns 431.
    let r431 = http_limits_raw_request(port,
        "GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Pad: " + http_limits_repeat(65, 320) + "\r\nConnection: close\r\n\r\n")
    assert str.starts_with(r431, "HTTP/1.1 431 "), "negative max_header clamped to 256"
    // max_connections: -1 clamped to 1 -> 2nd concurrent connection returns 503.
    var c1 = http_limits_hold_open(port)
    defer { c1.close() }
    let r503 = http_limits_raw_request(port, "GET /ok HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    assert str.starts_with(r503, "HTTP/1.1 503 "), "negative max_connections clamped to 1"
}
