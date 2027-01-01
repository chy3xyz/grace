//! Pure-Grace RFC 6455 WebSockets (`std.ws`) with Hardware SIMD Masking.
//!
//! Zero external dependencies. Supports both plaintext `ws://` (`TcpStream`) and
//! encrypted `wss://` (`TlsStream` over pure-Grace TLS 1.3), client & server:
//! - Hardware-accelerated `u8x32` SIMD masking/unmasking (AVX2 / 2x NEON, 32 B/iter)
//! - RFC 6455 §1.3 `Sec-WebSocket-Key` / `Sec-WebSocket-Accept` SHA-1 handshake
//! - Full 7-bit, 16-bit, and 64-bit payload length framing
//! - Fragmented message (`FIN=0` + `CONTINUATION`) reassembly
//! - Automatic `Pong` replies to incoming `Ping` frames (including mid-fragmentation)
//! - Clean `Close` frame handshake with status code and UTF-8 reason

use std.str
use std.bits
use std.simd.{u8x32}
use std.enc
use std.crypto
use std.net.{TcpStream}
use std.tls.{TlsConfig, TlsStream}

pub const WS_OP_CONT: i64   = 0
pub const WS_OP_TEXT: i64   = 1
pub const WS_OP_BINARY: i64 = 2
pub const WS_OP_CLOSE: i64  = 8
pub const WS_OP_PING: i64   = 9
pub const WS_OP_PONG: i64   = 10

const WS_MAGIC_GUID: str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
const WS_DEFAULT_MAX_MSG: i64 = 16777216 // 16 MiB

/// Computes the RFC 6455 `Sec-WebSocket-Accept` header value for `sec_ws_key`.
pub fn compute_accept_key(sec_ws_key: str) -> str {
    let joined = str.concat(str.trim(sec_ws_key), WS_MAGIC_GUID)
    let digest = crypto.sha1_raw(Bytes.from_str(joined))
    enc.base64_encode_bytes(digest)
}

/// Applies RFC 6455 4-byte XOR masking in-place over `buf[off..off+len]`
/// using portable 256-bit `u8x32` hardware SIMD (32 bytes per instruction).
pub fn mask_bytes(mut buf: Bytes, off: i64, len: i64, m0: i64, m1: i64, m2: i64, m3: i64) {
    if len <= 0 || off < 0 || off + len > buf.len() { return }
    let b0 = m0 & 255
    let b1 = m1 & 255
    let b2 = m2 & 255
    let b3 = m3 & 255

    var i: i64 = 0
    if len >= 32 {
        var m32 = Bytes.with_capacity(32)
        var r: i64 = 0
        while r < 8 {
            m32.push(b0); m32.push(b1); m32.push(b2); m32.push(b3)
            r += 1
        }
        let mv = u8x32.load(m32, 0)
        while i + 32 <= len {
            let v = u8x32.load(buf, off + i) ^ mv
            v.store(mut buf, off + i)
            i += 32
        }
    }
    while i < len {
        let r = i & 3
        var mk = b0
        if r == 1 { mk = b1 }
        else if r == 2 { mk = b2 }
        else if r == 3 { mk = b3 }
        buf[off + i] = buf[off + i] ^ mk
        i += 1
    }
}

/// Decoded WebSocket message returned by `WsConn.recv()`.
pub struct WsMessage {
    pub kind: i64,
    pub text: str,
    pub data: Bytes,
    pub close_code: i64,
    pub ok: bool,
}

impl WsMessage {
    pub fn is_valid(self) -> bool { self.ok }
    pub fn is_text(self) -> bool { self.ok && self.kind == WS_OP_TEXT }
    pub fn is_binary(self) -> bool { self.ok && self.kind == WS_OP_BINARY }
    pub fn is_close(self) -> bool { self.kind == WS_OP_CLOSE }
    pub fn is_ping(self) -> bool { self.ok && self.kind == WS_OP_PING }
    pub fn is_pong(self) -> bool { self.ok && self.kind == WS_OP_PONG }
}

fn ws_msg_eof(code: i64, reason: str) -> WsMessage {
    WsMessage {
        kind: WS_OP_CLOSE,
        text: str.concat(reason, ""),
        data: Bytes.new(),
        close_code: code,
        ok: false,
    }
}

// --- URL & Header helpers ---

struct WsUrl {
    pub ok: bool,
    pub is_tls: bool,
    pub host: str,
    pub port: i64,
    pub path: str,
    pub host_hdr: str,
}

fn ws_parse_url(url: str) -> WsUrl {
    var is_tls = false
    var rest = url
    if str.starts_with(url, "wss://") {
        is_tls = true
        rest = str.slice(url, 6, str.len(url))
    } else if str.starts_with(url, "ws://") {
        is_tls = false
        rest = str.slice(url, 5, str.len(url))
    } else if str.starts_with(url, "https://") {
        is_tls = true
        rest = str.slice(url, 8, str.len(url))
    } else if str.starts_with(url, "http://") {
        is_tls = false
        rest = str.slice(url, 7, str.len(url))
    } else {
        return WsUrl { ok: false, is_tls: false, host: "", port: 0, path: "/", host_hdr: "" }
    }

    var slash = str.find(rest, "/")
    let qm = str.find(rest, "?")
    if qm >= 0 && (slash < 0 || qm < slash) { slash = qm }

    var authority = rest
    var path: str = "/"
    if slash >= 0 {
        authority = str.slice(rest, 0, slash)
        path = str.slice(rest, slash, str.len(rest))
        if str.starts_with(path, "?") { path = str.concat("/", path) }
    }
    if str.len(authority) == 0 {
        return WsUrl { ok: false, is_tls: false, host: "", port: 0, path: "/", host_hdr: "" }
    }

    var host = authority
    var port: i64 = if is_tls { 443 } else { 80 }
    var custom_port = false
    if str.starts_with(authority, "[") {
        let rb = str.find(authority, "]")
        if rb > 1 {
            host = str.slice(authority, 1, rb)
            if rb + 1 < str.len(authority) && str.byte_at(authority, rb + 1) == 58 {
                port = str.parse_i64_or(str.slice(authority, rb + 2, str.len(authority)), 0)
                custom_port = true
            }
        }
    } else {
        let colon = str.rfind(authority, ":")
        if colon > 0 {
            host = str.slice(authority, 0, colon)
            port = str.parse_i64_or(str.slice(authority, colon + 1, str.len(authority)), 0)
            custom_port = true
        }
    }
    if port <= 0 || port > 65535 {
        return WsUrl { ok: false, is_tls: false, host: "", port: 0, path: "/", host_hdr: "" }
    }
    var host_hdr = host
    if (is_tls && port != 443) || (!is_tls && port != 80) || custom_port {
        if (is_tls && port != 443) || (!is_tls && port != 80) {
            host_hdr = str.concat(host, str.concat(":", str.from_i64(port)))
        }
    }
    WsUrl {
        ok: true,
        is_tls: is_tls,
        host: str.concat(host, ""),
        port: port,
        path: str.concat(path, ""),
        host_hdr: str.concat(host_hdr, ""),
    }
}

fn ws_find_header_value(raw_headers: str, target_lower: str) -> str {
    let lines = str.split(raw_headers, "\n")
    var i: i64 = 0
    while i < lines.len() {
        let line = str.trim(lines.get(i))
        let colon = str.find(line, ":")
        if colon > 0 {
            let k = str.to_lower(str.trim(str.slice(line, 0, colon)))
            if str.eq(k, target_lower) {
                return str.trim(str.slice(line, colon + 1, str.len(line)))
            }
        }
        i += 1
    }
    ""
}

fn ws_find_crlfcrlf(buf: Bytes) -> i64 {
    let n = buf.len()
    var i: i64 = 0
    while i + 3 < n {
        if buf[i] == 13 && buf[i + 1] == 10 && buf[i + 2] == 13 && buf[i + 3] == 10 {
            return i
        }
        i += 1
    }
    -1
}

/// Active RFC 6455 WebSocket connection (client or server, `ws://` or `wss://`).
pub struct WsConn {
    pub is_tls: bool,
    pub is_client: bool,
    pub tcp: TcpStream,
    pub tls: TlsStream,
    pub rx: Bytes,
    pub ok: bool,
    pub closed: bool,
    pub close_code: i64,
    pub max_msg_bytes: i64,
    pub err: str,
}

fn ws_empty_tls() -> TlsStream {
    TlsStream {
        sock: TcpStream.from_fd(-1),
        ok: false,
        eof: true,
        cipher: 0,
        alpn_proto: "",
        peer_cn: "",
        err: "",
        rx_wire: Bytes.new(),
        rx_app: Bytes.new(),
        hs_buf: Bytes.new(),
        tx_inner: Bytes.new(),
        tx_hdr: Bytes.new(),
        tx_ct: Bytes.new(),
        tx_wire: Bytes.new(),
        rx_aad: Bytes.new(),
        rx_ct: Bytes.new(),
        rx_inner: Bytes.new(),
        nonce_buf: Bytes.new(),
        r_secret: Bytes.new(),
        w_secret: Bytes.new(),
        r_key: Bytes.new(),
        r_iv: Bytes.new(),
        w_key: Bytes.new(),
        w_iv: Bytes.new(),
        r_seq: 0,
        w_seq: 0,
        encrypted_r: false,
        encrypted_w: false,
        read_deadline_ms: 0,
    }
}

fn ws_failed(err: str) -> WsConn {
    WsConn {
        is_tls: false,
        is_client: true,
        tcp: TcpStream.from_fd(-1),
        tls: ws_empty_tls(),
        rx: Bytes.new(),
        ok: false,
        closed: true,
        close_code: 1006,
        max_msg_bytes: WS_DEFAULT_MAX_MSG,
        err: str.concat(err, ""),
    }
}

fn ws_raw_write(mut c: WsConn, buf: Bytes) -> bool {
    if c.is_tls {
        return c.tls.write_all(buf)
    }
    c.tcp.write_all(buf)
}

fn ws_raw_read_more(mut c: WsConn, max_n: i64) -> i64 {
    if c.is_tls {
        return c.tls.read_into(mut c.rx, max_n)
    }
    c.tcp.read_into(mut c.rx, max_n)
}

fn ws_ensure_rx(mut c: WsConn, need: i64) -> bool {
    while c.rx.len() < need {
        let want = if need - c.rx.len() > 8192 { need - c.rx.len() } else { 8192 }
        let n = ws_raw_read_more(mut c, want)
        if n <= 0 {
            if n < 0 { c.err = "ws_io_read_error" }
            c.closed = true
            return false
        }
    }
    true
}

fn ws_send_frame(mut c: WsConn, opcode: i64, payload: Bytes, off: i64, plen: i64) -> bool {
    if !c.ok || c.closed { return false }
    if plen < 0 || off < 0 || off + plen > payload.len() { return false }
    var hdr_len: i64 = 2
    if plen >= 65536 { hdr_len += 8 }
    else if plen >= 126 { hdr_len += 2 }
    if c.is_client { hdr_len += 4 }

    var frame = Bytes.with_capacity(hdr_len + plen)
    frame.push(0x80 | (opcode & 15))
    let mask_bit = if c.is_client { 0x80 } else { 0 }
    if plen < 126 {
        frame.push(mask_bit | plen)
    } else if plen < 65536 {
        frame.push(mask_bit | 126)
        frame.push_u16_be(plen)
    } else {
        frame.push(mask_bit | 127)
        frame.push_u64_be(plen)
    }

    if c.is_client {
        let mk = crypto.random_bytes(4)
        let m0 = mk[0]; let m1 = mk[1]; let m2 = mk[2]; let m3 = mk[3]
        frame.push(m0); frame.push(m1); frame.push(m2); frame.push(m3)
        let poff = frame.len()
        if plen > 0 {
            frame.push_bytes_slice(payload, off, plen)
            mask_bytes(mut frame, poff, plen, m0, m1, m2, m3)
        }
    } else if plen > 0 {
        frame.push_bytes_slice(payload, off, plen)
    }
    ws_raw_write(mut c, frame)
}

impl WsConn {
    /// Wraps an already-upgraded plaintext TCP fd as a `WsConn`.
    pub fn from_raw_fd(fd: i64, is_client: bool, initial_rx: Bytes) -> WsConn {
        var rx = Bytes.with_capacity(4096 + initial_rx.len())
        if initial_rx.len() > 0 { rx.push_bytes(initial_rx) }
        WsConn {
            is_tls: false,
            is_client: is_client,
            tcp: TcpStream.from_fd(fd),
            tls: ws_empty_tls(),
            rx: rx,
            ok: fd >= 0,
            closed: fd < 0,
            close_code: 0,
            max_msg_bytes: WS_DEFAULT_MAX_MSG,
            err: "",
        }
    }

    /// Wraps an already-upgraded `TlsStream` as a `WsConn`.
    pub fn from_tls(take stream: TlsStream, is_client: bool, initial_rx: Bytes) -> WsConn {
        var rx = Bytes.with_capacity(4096 + initial_rx.len())
        if initial_rx.len() > 0 { rx.push_bytes(initial_rx) }
        let valid = stream.is_valid()
        WsConn {
            is_tls: true,
            is_client: is_client,
            tcp: TcpStream.from_fd(-1),
            tls: stream,
            rx: rx,
            ok: valid,
            closed: !valid,
            close_code: 0,
            max_msg_bytes: WS_DEFAULT_MAX_MSG,
            err: "",
        }
    }

    /// Returns `true` if the WebSocket connection is open and ready for I/O.
    pub fn is_open(self) -> bool { self.ok && !self.closed }

    /// Returns the last error description (empty if healthy).
    pub fn last_error(self) -> str { str.concat(self.err, "") }

    /// Returns the underlying OS socket file descriptor.
    pub fn fd(self) -> i64 {
        if self.is_tls { return self.tls.fd() }
        self.tcp.fd
    }

    /// Sends a UTF-8 text WebSocket message.
    pub fn send_text(mut self, msg: str) -> bool {
        let b = Bytes.from_str(msg)
        ws_send_frame(mut self, WS_OP_TEXT, b, 0, b.len())
    }

    /// Sends a binary WebSocket message.
    pub fn send_binary(mut self, data: Bytes) -> bool {
        ws_send_frame(mut self, WS_OP_BINARY, data, 0, data.len())
    }

    /// Sends a WebSocket Ping control frame (payload <= 125 bytes).
    pub fn send_ping(mut self, payload: Bytes) -> bool {
        var n = payload.len()
        if n > 125 { n = 125 }
        ws_send_frame(mut self, WS_OP_PING, payload, 0, n)
    }

    /// Sends a WebSocket Pong control frame (payload <= 125 bytes).
    pub fn send_pong(mut self, payload: Bytes) -> bool {
        var n = payload.len()
        if n > 125 { n = 125 }
        ws_send_frame(mut self, WS_OP_PONG, payload, 0, n)
    }

    /// Receives the next complete WebSocket message (reassembling fragmented frames
    /// and automatically responding to `Ping` frames with `Pong`).
    pub fn recv(mut self) -> WsMessage {
        if !self.ok || self.closed { return ws_msg_eof(self.close_code, "") }

        var frag_op: i64 = -1
        var accum = Bytes.new()

        while true {
            if !ws_ensure_rx(mut self, 2) {
                return ws_msg_eof(1006, "")
            }
            let b0 = self.rx[0]
            let b1 = self.rx[1]
            let fin = (b0 & 0x80) != 0
            let op = b0 & 0x0f
            let masked = (b1 & 0x80) != 0
            var plen = b1 & 0x7f
            var hdr_len: i64 = 2

            if plen == 126 {
                if !ws_ensure_rx(mut self, 4) { return ws_msg_eof(1006, "") }
                plen = self.rx.read_u16_be(2)
                hdr_len = 4
            } else if plen == 127 {
                if !ws_ensure_rx(mut self, 10) { return ws_msg_eof(1006, "") }
                plen = self.rx.read_u64_be(2)
                if plen < 0 { self.err = "ws_invalid_frame_len"; self.closed = true; return ws_msg_eof(1002, "") }
                hdr_len = 10
            }

            if plen > self.max_msg_bytes || accum.len() + plen > self.max_msg_bytes {
                self.err = "ws_message_too_large"
                self.close_with(1009, "message too large")
                return ws_msg_eof(1009, "message too large")
            }

            var m0: i64 = 0; var m1: i64 = 0; var m2: i64 = 0; var m3: i64 = 0
            if masked {
                if !ws_ensure_rx(mut self, hdr_len + 4) { return ws_msg_eof(1006, "") }
                m0 = self.rx[hdr_len]
                m1 = self.rx[hdr_len + 1]
                m2 = self.rx[hdr_len + 2]
                m3 = self.rx[hdr_len + 3]
                hdr_len += 4
            } else if !self.is_client {
                // RFC 6455 §5.1: server MUST close connection upon receiving unmasked client frame
                self.err = "ws_unmasked_client_frame"
                self.close_with(1002, "unmasked frame")
                return ws_msg_eof(1002, "unmasked frame")
            }

            if !ws_ensure_rx(mut self, hdr_len + plen) {
                return ws_msg_eof(1006, "")
            }

            var payload = Bytes.with_capacity(plen)
            if plen > 0 {
                payload.push_bytes_slice(self.rx, hdr_len, plen)
                if masked {
                    mask_bytes(mut payload, 0, plen, m0, m1, m2, m3)
                }
            }
            self.rx.shift_front(hdr_len + plen)

            // Control frames (may appear interleaved inside fragmented messages per RFC 6455 §5.4)
            if op == WS_OP_PING {
                let _ = ws_send_frame(mut self, WS_OP_PONG, payload, 0, payload.len())
                continue
            }
            if op == WS_OP_PONG {
                continue
            }
            if op == WS_OP_CLOSE {
                var code: i64 = 1000
                var reason: str = ""
                if payload.len() >= 2 {
                    code = payload.read_u16_be(0)
                    if payload.len() > 2 {
                        reason = payload.slice_str(2, payload.len() - 2)
                    }
                }
                self.close_code = code
                if !self.closed {
                    var reply = Bytes.with_capacity(2)
                    reply.push_u16_be(code)
                    let _ = ws_send_frame(mut self, WS_OP_CLOSE, reply, 0, 2)
                }
                self.closed = true
                return ws_msg_eof(code, reason)
            }

            // Data frames (TEXT, BINARY, CONT)
            if op == WS_OP_TEXT || op == WS_OP_BINARY {
                if fin && frag_op < 0 {
                    var txt: str = ""
                    if op == WS_OP_TEXT { txt = payload.to_str() }
                    return WsMessage {
                        kind: op,
                        text: txt,
                        data: payload,
                        close_code: 0,
                        ok: true,
                    }
                }
                frag_op = op
                accum.clear()
                accum.push_bytes(payload)
            } else if op == WS_OP_CONT {
                if frag_op < 0 {
                    self.err = "ws_unexpected_continuation"
                    self.close_with(1002, "unexpected continuation")
                    return ws_msg_eof(1002, "unexpected continuation")
                }
                accum.push_bytes(payload)
                if fin {
                    let final_op = frag_op
                    var txt: str = ""
                    if final_op == WS_OP_TEXT { txt = accum.to_str() }
                    return WsMessage {
                        kind: final_op,
                        text: txt,
                        data: accum,
                        close_code: 0,
                        ok: true,
                    }
                }
            } else {
                self.err = "ws_unknown_opcode"
                self.close_with(1002, "unknown opcode")
                return ws_msg_eof(1002, "unknown opcode")
            }
        }
        ws_msg_eof(1006, "")
    }

    /// Sends a WebSocket Close frame with `code` (e.g. `1000`) and `reason`, then closes the transport.
    pub fn close_with(mut self, code: i64, reason: str) {
        if self.ok && !self.closed {
            var payload = Bytes.with_capacity(2 + str.len(reason))
            payload.push_u16_be(code)
            if str.len(reason) > 0 { payload.push_str(reason) }
            let _ = ws_send_frame(mut self, WS_OP_CLOSE, payload, 0, payload.len())
            self.close_code = code
        }
        self.closed = true
        self.ok = false
        if self.is_tls { self.tls.close() } else { self.tcp.close() }
    }

    /// Cleanly closes the WebSocket connection with normal closure code `1000`.
    pub fn close(mut self) {
        self.close_with(1000, "")
    }
}

// ===========================================================================
// Public Client & Server Constructors
// ===========================================================================

/// Connects to a `ws://` or `wss://` endpoint with custom headers and `TlsConfig`.
pub fn connect_config(url: str, headers_raw: str, tls_cfg: TlsConfig) -> WsConn {
    let u = ws_parse_url(url)
    if !u.ok { return ws_failed("ws_invalid_url") }

    var conn = ws_failed("")
    conn.is_tls = u.is_tls
    conn.is_client = true
    conn.ok = false
    conn.closed = false

    if u.is_tls {
        var cfg = tls_cfg
        cfg.alpn_csv = "http/1.1"
        let ts = TlsStream.connect_config(u.host, u.port, cfg)
        if !ts.is_valid() {
            return ws_failed(str.concat("ws_tls_failed:", ts.last_error()))
        }
        conn.tls = ts
    } else {
        let sock = TcpStream.connect_timeout(u.host, u.port, tls_cfg.timeout_ms)
        if !sock.is_valid() {
            return ws_failed("ws_tcp_connect_failed")
        }
        conn.tcp = sock
    }
    conn.ok = true

    // Generate 16-byte CSPRNG Sec-WebSocket-Key (RFC 6455 §4.1)
    let key_b64 = enc.base64_encode_bytes(crypto.random_bytes(16))
    let expected_accept = compute_accept_key(key_b64)

    var sb = StringBuilder.with_capacity(512)
    sb.push_str("GET "); sb.push_str(u.path); sb.push_str(" HTTP/1.1\r\n")
    sb.push_str("Host: "); sb.push_str(u.host_hdr); sb.push_str("\r\n")
    sb.push_str("Upgrade: websocket\r\n")
    sb.push_str("Connection: Upgrade\r\n")
    sb.push_str("Sec-WebSocket-Key: "); sb.push_str(key_b64); sb.push_str("\r\n")
    sb.push_str("Sec-WebSocket-Version: 13\r\n")
    if str.len(headers_raw) > 0 {
        sb.push_str(headers_raw)
        if !str.ends_with(headers_raw, "\r\n") { sb.push_str("\r\n") }
    }
    sb.push_str("\r\n")

    if !ws_raw_write(mut conn, Bytes.from_str(sb.finish())) {
        conn.close()
        return ws_failed("ws_handshake_write_failed")
    }

    // Read HTTP 101 Switching Protocols response headers
    var hdr_end: i64 = -1
    while hdr_end < 0 {
        if conn.rx.len() > 65536 {
            conn.close()
            return ws_failed("ws_response_headers_too_large")
        }
        let n = ws_raw_read_more(mut conn, 4096)
        if n <= 0 {
            conn.close()
            return ws_failed("ws_handshake_eof")
        }
        hdr_end = ws_find_crlfcrlf(conn.rx)
    }

    let hdr_str = conn.rx.slice_str(0, hdr_end)
    conn.rx.shift_front(hdr_end + 4)

    let first_nl = str.find(hdr_str, "\r\n")
    let status_line = if first_nl > 0 { str.slice(hdr_str, 0, first_nl) } else { hdr_str }
    if !str.contains(status_line, " 101") {
        conn.close()
        return ws_failed(str.concat("ws_handshake_rejected:", status_line))
    }

    let got_accept = ws_find_header_value(hdr_str, "sec-websocket-accept")
    if !str.eq(got_accept, expected_accept) {
        conn.close()
        return ws_failed("ws_bad_accept_key")
    }
    conn
}

/// Connects to a `ws://` or `wss://` endpoint with default OS Root CA verification.
pub fn connect(url: str) -> WsConn {
    connect_config(url, "", TlsConfig.with_alpn("http/1.1"))
}

/// Connects to a `ws://` or `wss://` endpoint with extra HTTP headers (e.g. `"Authorization: Bearer ..."`).
pub fn connect_with_headers(url: str, headers_raw: str) -> WsConn {
    connect_config(url, headers_raw, TlsConfig.with_alpn("http/1.1"))
}

/// Builds the HTTP `101 Switching Protocols` response string for a client's `Sec-WebSocket-Key`.
pub fn build_upgrade_response(sec_ws_key: str) -> str {
    let accept = compute_accept_key(sec_ws_key)
    var sb = StringBuilder.with_capacity(192)
    sb.push_str("HTTP/1.1 101 Switching Protocols\r\n")
    sb.push_str("Upgrade: websocket\r\n")
    sb.push_str("Connection: Upgrade\r\n")
    sb.push_str("Sec-WebSocket-Accept: "); sb.push_str(accept); sb.push_str("\r\n\r\n")
    sb.finish()
}

/// Completes a server-side RFC 6455 WebSocket upgrade on a plaintext `TcpStream`.
pub fn accept_tcp(sock: TcpStream, sec_ws_key: str, initial_rx: Bytes) -> WsConn {
    if !sock.is_valid() || str.len(str.trim(sec_ws_key)) == 0 {
        return ws_failed("ws_missing_key")
    }
    let resp = build_upgrade_response(sec_ws_key)
    if !sock.write_all(Bytes.from_str(resp)) {
        return ws_failed("ws_upgrade_write_failed")
    }
    WsConn.from_raw_fd(sock.fd, false, initial_rx)
}

/// Completes a server-side RFC 6455 WebSocket upgrade on a `TlsStream` (`wss://`).
pub fn accept_tls(take stream: TlsStream, sec_ws_key: str, initial_rx: Bytes) -> WsConn {
    if !stream.is_valid() || str.len(str.trim(sec_ws_key)) == 0 {
        return ws_failed("ws_missing_key")
    }
    let resp = build_upgrade_response(sec_ws_key)
    if !stream.write_str(resp) {
        return ws_failed("ws_upgrade_write_failed")
    }
    WsConn.from_tls(stream, false, initial_rx)
}
