//! Pure-Grace HTTP/2 (`std.h2`) — RFC 9113 Binary Framing + RFC 7541 HPACK & Huffman.
//!
//! Zero external dependencies. Works over pure-Grace TLS 1.3 ALPN `"h2"` (`TlsStream`)
//! and cleartext HTTP/2 prior-knowledge `h2c` (`TcpStream`), for both clients and servers:
//! - Complete RFC 7541 HPACK: all 61 static table entries, dynamic table eviction,
//!   prefix varint codec, and mathematically verified Appendix B canonical Huffman codec
//! - Complete RFC 9113 framing: `DATA`, `HEADERS`, `PRIORITY`, `RST_STREAM`, `SETTINGS` (+ACK),
//!   `PING` (+ACK), `GOAWAY`, `WINDOW_UPDATE`, `CONTINUATION`, `PADDED` stripping
//! - Automatic connection & stream flow-control `WINDOW_UPDATE`
//! - True multiplexed `H2Client` (`send_request` / `recv_response` / `request`)
//! - Multiplexed `H2ServerConn` (`accept_tls` / `accept_tcp` / `read_request` / `send_response`)

use std.str
use std.bits
use std.enc
use std.time
use std.net.{TcpStream}
use std.tls.{TlsConfig, TlsStream}

pub const H2_DATA: i64          = 0
pub const H2_HEADERS: i64       = 1
pub const H2_PRIORITY: i64      = 2
pub const H2_RST_STREAM: i64    = 3
pub const H2_SETTINGS: i64      = 4
pub const H2_PUSH_PROMISE: i64  = 5
pub const H2_PING: i64          = 6
pub const H2_GOAWAY: i64        = 7
pub const H2_WINDOW_UPDATE: i64 = 8
pub const H2_CONTINUATION: i64  = 9

pub const H2_FLAG_END_STREAM: i64  = 0x01
pub const H2_FLAG_ACK: i64         = 0x01
pub const H2_FLAG_END_HEADERS: i64 = 0x04
pub const H2_FLAG_PADDED: i64      = 0x08
pub const H2_FLAG_PRIORITY: i64    = 0x20

const H2_PREFACE: str = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// ===========================================================================
// 1. RFC 7541 Appendix B Canonical Huffman Codec (All 256 Bytes + EOS)
// ===========================================================================

// Exact 257 canonical bit-lengths (symbols 0..255 + EOS=256) from RFC 7541 Appendix B.
// Kraft sum == 2^30; uniquely defines every code bit-for-bit.
const HUFF_LENS_HEX: str = "0d171c1c1c1c1c1c1c181e1c1c1e1c1c1c1c1c1c1c1c1e1c1c1c1c1c1c1c1c1c060a0a0c0d06080b0a0a080b080606060505050606060606060607080f060c0a0d06070707070707070707070707070707070707070707070807080d130d0e060f05060506050606060507070606060506070605050607070707070f0b0e0d1c141614141616161716171717171718171818161718171717171516171617171816151416161717151716161815161717151516151716171714161616171616171a1a1413161716191a1a1a1b1b1a181913151a1b1b1a1b1815151a1a1c1b1b1b14181415161515171616191918181a171a1b1a1a1b1b1b1b1b1c1b1b1b1b1b1a1e"

static mut g_huff_ready: i64 = 0
static mut g_huff_code: Vec = 0
static mut g_huff_len: Vec = 0
static mut g_huff_left: Vec = 0
static mut g_huff_right: Vec = 0
static mut g_huff_sym: Vec = 0

fn huff_ensure_init() {
    if g_huff_ready != 0 { return }
    let lens = enc.hex_decode(HUFF_LENS_HEX)
    g_huff_code = Vec.zeroed(257)
    g_huff_len = Vec.zeroed(257)
    g_huff_left = Vec.with_capacity(520)
    g_huff_right = Vec.with_capacity(520)
    g_huff_sym = Vec.with_capacity(520)
    // Root node 0
    g_huff_left.push(-1); g_huff_right.push(-1); g_huff_sym.push(-1)

    var code: i64 = 0
    var prev_l: i64 = 0
    var bit_len: i64 = 5
    while bit_len <= 30 {
        var any = false
        var s: i64 = 0
        while s < 257 {
            if lens[s] == bit_len { any = true; break }
            s += 1
        }
        if any {
            code = code << (bit_len - prev_l)
            prev_l = bit_len
            s = 0
            while s < 257 {
                if lens[s] == bit_len {
                    g_huff_code[s] = code
                    g_huff_len[s] = bit_len
                    // Insert symbol into binary decoding trie
                    var node: i64 = 0
                    var b: i64 = bit_len - 1
                    while b >= 0 {
                        let bit = (code >> b) & 1
                        var nxt = if bit == 0 { g_huff_left[node] } else { g_huff_right[node] }
                        if nxt < 0 {
                            nxt = g_huff_sym.len()
                            g_huff_left.push(-1); g_huff_right.push(-1); g_huff_sym.push(-1)
                            if bit == 0 { g_huff_left[node] = nxt } else { g_huff_right[node] = nxt }
                        }
                        node = nxt
                        b -= 1
                    }
                    g_huff_sym[node] = s
                    code += 1
                }
                s += 1
            }
        }
        bit_len += 1
    }
    g_huff_ready = 1
}

/// Encodes raw bytes with RFC 7541 Appendix B canonical Huffman coding.
pub fn huffman_encode(data: Bytes) -> Bytes {
    huff_ensure_init()
    let n = data.len()
    var out = Bytes.with_capacity(n + 4)
    var acc: i64 = 0
    var nbits: i64 = 0
    var i: i64 = 0
    while i < n {
        let sym = data[i]
        let c = g_huff_code[sym]
        let l = g_huff_len[sym]
        acc = (acc << l) | c
        nbits += l
        while nbits >= 8 {
            nbits -= 8
            out.push(bits.lshr(acc, nbits) & 255)
        }
        i += 1
    }
    if nbits > 0 {
        let pad = (1 << (8 - nbits)) - 1
        out.push(((acc << (8 - nbits)) | pad) & 255)
    }
    out
}

/// Decodes RFC 7541 Appendix B Huffman-coded bytes into `out`. Returns `false` on invalid EOS/padding.
pub fn huffman_decode_into(src: Bytes, off: i64, len: i64, mut out: Bytes) -> bool {
    huff_ensure_init()
    if off < 0 || len < 0 || off + len > src.len() { return false }
    var node: i64 = 0
    var depth: i64 = 0
    var ones_only = true
    var i: i64 = 0
    while i < len {
        let byte = src[off + i]
        var bit_i: i64 = 7
        while bit_i >= 0 {
            let bit = (byte >> bit_i) & 1
            if bit == 0 { ones_only = false }
            let nxt = if bit == 0 { g_huff_left[node] } else { g_huff_right[node] }
            if nxt < 0 { return false }
            node = nxt
            depth += 1
            let sym = g_huff_sym[node]
            if sym >= 0 {
                if sym == 256 { return false } // EOS must never appear in stream
                out.push(sym)
                node = 0
                depth = 0
                ones_only = true
            }
            bit_i -= 1
        }
        i += 1
    }
    // RFC 7541 §5.2: trailing padding must be <= 7 bits and all 1s (prefix of EOS)
    if depth > 7 || !ones_only { return false }
    true
}

// ===========================================================================
// 2. RFC 7541 HPACK Static & Dynamic Table Codec
// ===========================================================================

static mut g_static_ready: i64 = 0
static mut g_static_k: StrVec = 0
static mut g_static_v: StrVec = 0

fn hpack_add_static(k: str, v: str) {
    g_static_k.push(k); g_static_v.push(v)
}

fn hpack_ensure_static() {
    if g_static_ready != 0 { return }
    g_static_k = StrVec.with_capacity(62)
    g_static_v = StrVec.with_capacity(62)
    hpack_add_static("", "") // index 0 unused (1-based indexing)
    hpack_add_static(":authority", "")                   // 1
    hpack_add_static(":method", "GET")                   // 2
    hpack_add_static(":method", "POST")                  // 3
    hpack_add_static(":path", "/")                       // 4
    hpack_add_static(":path", "/index.html")             // 5
    hpack_add_static(":scheme", "http")                  // 6
    hpack_add_static(":scheme", "https")                 // 7
    hpack_add_static(":status", "200")                   // 8
    hpack_add_static(":status", "204")                   // 9
    hpack_add_static(":status", "206")                   // 10
    hpack_add_static(":status", "304")                   // 11
    hpack_add_static(":status", "400")                   // 12
    hpack_add_static(":status", "404")                   // 13
    hpack_add_static(":status", "500")                   // 14
    hpack_add_static("accept-charset", "")               // 15
    hpack_add_static("accept-encoding", "gzip, deflate") // 16
    hpack_add_static("accept-language", "")              // 17
    hpack_add_static("accept-ranges", "")                // 18
    hpack_add_static("accept", "")                       // 19
    hpack_add_static("access-control-allow-origin", "")  // 20
    hpack_add_static("age", "")                          // 21
    hpack_add_static("allow", "")                        // 22
    hpack_add_static("authorization", "")                // 23
    hpack_add_static("cache-control", "")                // 24
    hpack_add_static("content-disposition", "")          // 25
    hpack_add_static("content-encoding", "")             // 26
    hpack_add_static("content-language", "")             // 27
    hpack_add_static("content-length", "")               // 28
    hpack_add_static("content-location", "")             // 29
    hpack_add_static("content-range", "")                // 30
    hpack_add_static("content-type", "")                 // 31
    hpack_add_static("cookie", "")                       // 32
    hpack_add_static("date", "")                         // 33
    hpack_add_static("etag", "")                         // 34
    hpack_add_static("expect", "")                       // 35
    hpack_add_static("expires", "")                      // 36
    hpack_add_static("from", "")                         // 37
    hpack_add_static("host", "")                         // 38
    hpack_add_static("if-match", "")                     // 39
    hpack_add_static("if-modified-since", "")            // 40
    hpack_add_static("if-none-match", "")                // 41
    hpack_add_static("if-range", "")                     // 42
    hpack_add_static("if-unmodified-since", "")          // 43
    hpack_add_static("last-modified", "")                // 44
    hpack_add_static("link", "")                         // 45
    hpack_add_static("location", "")                     // 46
    hpack_add_static("max-forwards", "")                 // 47
    hpack_add_static("proxy-authenticate", "")           // 48
    hpack_add_static("proxy-authorization", "")          // 49
    hpack_add_static("range", "")                        // 50
    hpack_add_static("referer", "")                      // 51
    hpack_add_static("refresh", "")                      // 52
    hpack_add_static("retry-after", "")                  // 53
    hpack_add_static("server", "")                       // 54
    hpack_add_static("set-cookie", "")                   // 55
    hpack_add_static("strict-transport-security", "")    // 56
    hpack_add_static("transfer-encoding", "")            // 57
    hpack_add_static("user-agent", "")                   // 58
    hpack_add_static("vary", "")                         // 59
    hpack_add_static("via", "")                          // 60
    hpack_add_static("www-authenticate", "")             // 61
    g_static_ready = 1
}

/// Pre-initializes RFC 7541 HPACK static and Huffman lookup tables (safe to call before spawning threads).
pub fn warmup() {
    huff_ensure_init()
    hpack_ensure_static()
}

/// Stateful RFC 7541 HPACK encoder/decoder context with dynamic table.
pub struct HpackCtx {
    pub dyn_k: StrVec,   // stored oldest..newest (index 62 is dyn_k.len() - 1)
    pub dyn_v: StrVec,
    pub dyn_size: i64,
    pub max_size: i64,
}

impl HpackCtx {
    pub fn new(max_table_size: i64) -> HpackCtx {
        hpack_ensure_static()
        HpackCtx {
            dyn_k: StrVec.with_capacity(32),
            dyn_v: StrVec.with_capacity(32),
            dyn_size: 0,
            max_size: max_table_size,
        }
    }

    fn evict_to(mut self, limit: i64) {
        if self.dyn_size <= limit { return }
        var drop_n: i64 = 0
        let total = self.dyn_k.len()
        while drop_n < total && self.dyn_size > limit {
            let esz = str.len(self.dyn_k.get(drop_n)) + str.len(self.dyn_v.get(drop_n)) + 32
            self.dyn_size -= esz
            drop_n += 1
        }
        if drop_n > 0 {
            var nk = StrVec.with_capacity(total - drop_n + 8)
            var nv = StrVec.with_capacity(total - drop_n + 8)
            var i = drop_n
            while i < total {
                nk.push(self.dyn_k.get(i))
                nv.push(self.dyn_v.get(i))
                i += 1
            }
            self.dyn_k = take nk
            self.dyn_v = take nv
        }
    }

    pub fn set_max_size(mut self, new_max: i64) {
        self.max_size = new_max
        self.evict_to(new_max)
    }

    pub fn insert_dynamic(mut self, k: str, v: str) {
        let esz = str.len(k) + str.len(v) + 32
        if esz > self.max_size {
            self.dyn_k.clear()
            self.dyn_v.clear()
            self.dyn_size = 0
            return
        }
        self.evict_to(self.max_size - esz)
        self.dyn_k.push(k)
        self.dyn_v.push(v)
        self.dyn_size += esz
    }

    fn get_name(self, idx: i64) -> str {
        if idx >= 1 && idx <= 61 { return g_static_k.get(idx) }
        let di = self.dyn_k.len() - 1 - (idx - 62)
        if di >= 0 && di < self.dyn_k.len() { return self.dyn_k.get(di) }
        ""
    }

    fn get_val(self, idx: i64) -> str {
        if idx >= 1 && idx <= 61 { return g_static_v.get(idx) }
        let di = self.dyn_v.len() - 1 - (idx - 62)
        if di >= 0 && di < self.dyn_v.len() { return self.dyn_v.get(di) }
        ""
    }

    fn has_index(self, idx: i64) -> bool {
        if idx >= 1 && idx <= 61 { return true }
        let di = idx - 62
        di >= 0 && di < self.dyn_k.len()
    }
}

fn hpack_encode_int(mut out: Bytes, prefix_bits: i64, first_mask: i64, val: i64) {
    let max_p = (1 << prefix_bits) - 1
    if val < max_p {
        out.push(first_mask | val)
        return
    }
    out.push(first_mask | max_p)
    var rem = val - max_p
    while rem >= 128 {
        out.push((rem & 127) | 128)
        rem = rem >> 7
    }
    out.push(rem)
}

// Decodes HPACK prefix integer at `src[pos]`. Writes `[val, next_pos]` into `res`.
fn hpack_decode_int(src: Bytes, pos: i64, end: i64, prefix_bits: i64, mut res: Vec) -> bool {
    if pos >= end { return false }
    let max_p = (1 << prefix_bits) - 1
    var val = src[pos] & max_p
    var p = pos + 1
    if val < max_p {
        res[0] = val; res[1] = p
        return true
    }
    var m: i64 = 0
    while p < end {
        let b = src[p]; p += 1
        if m > 49 { return false } // guard integer overflow
        val += (b & 127) << m
        m += 7
        if (b & 128) == 0 {
            res[0] = val; res[1] = p
            return true
        }
    }
    false
}

fn hpack_encode_str(mut out: Bytes, s: str, use_huffman: bool) {
    let raw = Bytes.from_str(s)
    if use_huffman && raw.len() >= 2 {
        let huf = huffman_encode(raw)
        if huf.len() < raw.len() {
            hpack_encode_int(mut out, 7, 0x80, huf.len())
            out.push_bytes(huf)
            return
        }
    }
    hpack_encode_int(mut out, 7, 0x00, raw.len())
    out.push_bytes(raw)
}

// Decodes HPACK string literal at `src[pos]`. Returns next pos, or -1 on error.
fn hpack_decode_str(src: Bytes, pos: i64, end: i64, mut str_out: Bytes) -> i64 {
    if pos >= end { return -1 }
    let is_huf = (src[pos] & 0x80) != 0
    var r = Vec.zeroed(2)
    if !hpack_decode_int(src, pos, end, 7, mut r) { return -1 }
    let slen = r[0]
    let p = r[1]
    if slen < 0 || p + slen > end { return -1 }
    str_out.clear()
    if is_huf {
        if !huffman_decode_into(src, p, slen, mut str_out) { return -1 }
    } else if slen > 0 {
        str_out.push_bytes_slice(src, p, slen)
    }
    p + slen
}

/// Encodes a single header `(name, value)` into `out` using static + dynamic table + Huffman.
pub fn hpack_encode_header(mut ctx: HpackCtx, mut out: Bytes, name: str, val: str, index: bool) {
    hpack_ensure_static()
    var name_idx: i64 = 0
    // 1. Check static table for exact match or name match
    var i: i64 = 1
    while i <= 61 {
        if str.eq(g_static_k.get(i), name) {
            if str.eq(g_static_v.get(i), val) {
                hpack_encode_int(mut out, 7, 0x80, i)
                return
            }
            if name_idx == 0 { name_idx = i }
        }
        i += 1
    }
    // 2. Check dynamic table for exact match or name match
    let dlen = ctx.dyn_k.len()
    var di: i64 = dlen - 1
    while di >= 0 {
        let hidx = 62 + (dlen - 1 - di)
        if str.eq(ctx.dyn_k.get(di), name) {
            if str.eq(ctx.dyn_v.get(di), val) {
                hpack_encode_int(mut out, 7, 0x80, hidx)
                return
            }
            if name_idx == 0 { name_idx = hidx }
        }
        di -= 1
    }
    // 3. Literal header field (with or without incremental indexing)
    if index {
        hpack_encode_int(mut out, 6, 0x40, name_idx)
        if name_idx == 0 { hpack_encode_str(mut out, name, true) }
        hpack_encode_str(mut out, val, true)
        ctx.insert_dynamic(name, val)
    } else {
        hpack_encode_int(mut out, 4, 0x00, name_idx)
        if name_idx == 0 { hpack_encode_str(mut out, name, true) }
        hpack_encode_str(mut out, val, true)
    }
}

/// Decodes an HPACK header block fragment into parallel `keys_out` and `vals_out` `StrVec`s.
pub fn hpack_decode_block(mut ctx: HpackCtx, block: Bytes, mut keys_out: StrVec, mut vals_out: StrVec) -> bool {
    hpack_ensure_static()
    let end = block.len()
    var pos: i64 = 0
    var r = Vec.zeroed(2)
    var sbuf = Bytes.with_capacity(128)

    while pos < end {
        let b = block[pos]
        if (b & 0x80) != 0 {
            // Indexed Header Field (1xxxxxxx)
            if !hpack_decode_int(block, pos, end, 7, mut r) { return false }
            let idx = r[0]; pos = r[1]
            if !ctx.has_index(idx) { return false }
            keys_out.push(ctx.get_name(idx))
            vals_out.push(ctx.get_val(idx))
        } else if (b & 0xC0) == 0x40 {
            // Literal Header Field with Incremental Indexing (01xxxxxx)
            if !hpack_decode_int(block, pos, end, 6, mut r) { return false }
            let idx = r[0]; pos = r[1]
            var k: str = ""
            if idx == 0 {
                pos = hpack_decode_str(block, pos, end, mut sbuf)
                if pos < 0 { return false }
                k = sbuf.to_str()
            } else {
                if !ctx.has_index(idx) { return false }
                k = ctx.get_name(idx)
            }
            pos = hpack_decode_str(block, pos, end, mut sbuf)
            if pos < 0 { return false }
            let v = sbuf.to_str()
            ctx.insert_dynamic(k, v)
            keys_out.push(k)
            vals_out.push(v)
        } else if (b & 0xE0) == 0x20 {
            // Dynamic Table Size Update (001xxxxx)
            if !hpack_decode_int(block, pos, end, 5, mut r) { return false }
            pos = r[1]
            ctx.set_max_size(r[0])
        } else {
            // Literal Without Indexing (0000xxxx) or Never Indexed (0001xxxx)
            if !hpack_decode_int(block, pos, end, 4, mut r) { return false }
            let idx = r[0]; pos = r[1]
            var k: str = ""
            if idx == 0 {
                pos = hpack_decode_str(block, pos, end, mut sbuf)
                if pos < 0 { return false }
                k = sbuf.to_str()
            } else {
                if !ctx.has_index(idx) { return false }
                k = ctx.get_name(idx)
            }
            pos = hpack_decode_str(block, pos, end, mut sbuf)
            if pos < 0 { return false }
            let v = sbuf.to_str()
            keys_out.push(k)
            vals_out.push(v)
        }
    }
    true
}

// ===========================================================================
// 3. Shared HTTP/2 Transport Framing Helpers
// ===========================================================================

fn h2_append_frame(mut out: Bytes, ftype: i64, flags: i64, sid: i64, payload: Bytes, off: i64, plen: i64) {
    out.push_u24_be(plen)
    out.push(ftype & 255)
    out.push(flags & 255)
    out.push_u32_be(sid & 0x7fffffff)
    if plen > 0 { out.push_bytes_slice(payload, off, plen) }
}

fn h2_build_window_update(sid: i64, inc: i64) -> Bytes {
    var b = Bytes.with_capacity(13)
    b.push_u24_be(4)
    b.push(H2_WINDOW_UPDATE)
    b.push(0)
    b.push_u32_be(sid & 0x7fffffff)
    b.push_u32_be(inc & 0x7fffffff)
    b
}

fn h2_build_settings_ack() -> Bytes {
    var b = Bytes.with_capacity(9)
    b.push_u24_be(0)
    b.push(H2_SETTINGS)
    b.push(H2_FLAG_ACK)
    b.push_u32_be(0)
    b
}

// ===========================================================================
// 4. Multiplexed HTTP/2 Client (`H2Client`)
// ===========================================================================

/// HTTP/2 response returned by `H2Client.request` or `H2Client.recv_response`.
pub struct H2Response {
    pub stream_id: i64,
    pub status: i64,
    pub headers_raw: str,
    pub body: Bytes,
    pub ok: bool,
    pub err: str,
}

impl H2Response {
    pub fn is_ok(self) -> bool { self.ok && self.status >= 200 && self.status < 300 }
    pub fn body_str(self) -> str { self.body.to_str() }

    /// Case-insensitive header lookup on the decoded HTTP/2 response headers.
    pub fn header(self, name: str) -> str {
        let target = str.to_lower(name)
        let lines = str.split(self.headers_raw, "\n")
        var i: i64 = 0
        while i < lines.len() {
            let ln = str.trim(lines.get(i))
            let col = str.find(ln, ":")
            if col > 0 {
                let k = str.to_lower(str.trim(str.slice(ln, 0, col)))
                if str.eq(k, target) {
                    return str.trim(str.slice(ln, col + 1, str.len(ln)))
                }
            }
            i += 1
        }
        ""
    }
}

fn h2_resp_err(sid: i64, err: str) -> H2Response {
    H2Response { stream_id: sid, status: 0, headers_raw: "", body: Bytes.new(), ok: false, err: str.concat(err, "") }
}

/// Multiplexed HTTP/2 client connection over TLS 1.3 ALPN `"h2"` or cleartext `h2c`.
pub struct H2Client {
    pub is_tls: bool,
    pub tcp: TcpStream,
    pub tls: TlsStream,
    pub rx: Bytes,
    pub enc_ctx: HpackCtx,
    pub dec_ctx: HpackCtx,
    pub next_stream_id: i64,
    pub peer_max_frame: i64,
    pub conn_send_win: i64,
    pub peer_init_win: i64,
    pub live_streams: i64,
    pub ok: bool,
    pub closed: bool,
    pub err: str,
    // Multiplexed per-stream state tables (reclaimed in O(1) as streams complete!)
    pub st_ids: Vec,
    pub st_status: Vec,
    pub st_done: Vec,        // 0 = open, 1 = complete, 2 = reset
    pub st_send_win: Vec,
    pub st_hdrs: StrVec,
    pub st_body_off: Vec,    // kept for struct compatibility; bodies stored in st_body_pool
    pub st_chunk_sid: Vec,
    pub st_chunk_off: Vec,
    pub st_chunk_len: Vec,
    pub st_body_pool: Bytes,
}

fn h2_client_failed(err: str) -> H2Client {
    H2Client {
        is_tls: false,
        tcp: TcpStream.from_fd(-1),
        tls: TlsStream.empty(),
        rx: Bytes.new(),
        enc_ctx: HpackCtx.new(4096),
        dec_ctx: HpackCtx.new(4096),
        next_stream_id: 1,
        peer_max_frame: 16384,
        conn_send_win: 65535,
        peer_init_win: 65535,
        live_streams: 0,
        ok: false,
        closed: true,
        err: str.concat(err, ""),
        st_ids: Vec.new(),
        st_status: Vec.new(),
        st_done: Vec.new(),
        st_send_win: Vec.new(),
        st_hdrs: StrVec.new(),
        st_body_off: Vec.new(),
        st_chunk_sid: Vec.new(),
        st_chunk_off: Vec.new(),
        st_chunk_len: Vec.new(),
        st_body_pool: Bytes.new(),
    }
}

fn h2c_write(mut c: H2Client, b: Bytes) -> bool {
    if c.is_tls { return c.tls.write_all(b) }
    c.tcp.write_all(b)
}

fn h2c_ensure_rx(mut c: H2Client, need: i64) -> bool {
    while c.rx.len() < need {
        let want = if need - c.rx.len() > 16384 { need - c.rx.len() } else { 16384 }
        let n = if c.is_tls { c.tls.read_into(mut c.rx, want) } else { c.tcp.read_into(mut c.rx, want) }
        if n <= 0 {
            if n < 0 { c.err = "h2_read_error" }
            c.closed = true
            return false
        }
    }
    true
}

fn h2c_find_slot(c: H2Client, sid: i64) -> i64 {
    var i: i64 = 0
    while i < c.st_ids.len() {
        if c.st_ids[i] == sid { return i }
        i += 1
    }
    -1
}

fn h2c_stream_slot(mut c: H2Client, sid: i64) -> i64 {
    let existing = h2c_find_slot(c, sid)
    if existing >= 0 { return existing }
    let idx = c.st_ids.len()
    c.st_ids.push(sid)
    c.st_status.push(0)
    c.st_done.push(0)
    c.st_send_win.push(c.peer_init_win)
    c.st_hdrs.push("")
    c.live_streams += 1
    idx
}

fn h2c_compact_chunks(mut c: H2Client) {
    if c.st_ids.len() == 0 {
        c.st_chunk_sid.clear()
        c.st_chunk_off.clear()
        c.st_chunk_len.clear()
        c.st_body_pool.clear()
        return
    }
    let total_chunks = c.st_chunk_sid.len()
    if total_chunks == 0 { return }
    var live_cnt: i64 = 0
    var live_bytes: i64 = 0
    var i: i64 = 0
    while i < total_chunks {
        if c.st_chunk_sid[i] > 0 {
            live_cnt += 1
            live_bytes += c.st_chunk_len[i]
        }
        i += 1
    }
    if live_cnt == 0 {
        c.st_chunk_sid.clear()
        c.st_chunk_off.clear()
        c.st_chunk_len.clear()
        c.st_body_pool.clear()
        return
    }
    if live_cnt * 2 <= total_chunks || c.st_body_pool.len() - live_bytes >= 65536 {
        var npool = Bytes.with_capacity(live_bytes)
        var w: i64 = 0
        i = 0
        while i < total_chunks {
            let csid = c.st_chunk_sid[i]
            if csid > 0 {
                let clen = c.st_chunk_len[i]
                let noff = npool.len()
                npool.push_bytes_slice(c.st_body_pool, c.st_chunk_off[i], clen)
                c.st_chunk_sid[w] = csid
                c.st_chunk_off[w] = noff
                c.st_chunk_len[w] = clen
                w += 1
            }
            i += 1
        }
        while c.st_chunk_sid.len() > w {
            let _ = c.st_chunk_sid.pop()
            let _ = c.st_chunk_off.pop()
            let _ = c.st_chunk_len.pop()
        }
        c.st_body_pool.clear()
        c.st_body_pool.push_bytes(npool)
    }
}

fn h2c_reclaim_slot(mut c: H2Client, slot: i64) {
    let last = c.st_ids.len() - 1
    if slot >= 0 && slot <= last {
        if slot != last {
            c.st_ids[slot] = c.st_ids[last]
            c.st_status[slot] = c.st_status[last]
            c.st_done[slot] = c.st_done[last]
            c.st_send_win[slot] = c.st_send_win[last]
            c.st_hdrs.set(slot, c.st_hdrs.get(last))
        }
        let _ = c.st_ids.pop()
        let _ = c.st_status.pop()
        let _ = c.st_done.pop()
        let _ = c.st_send_win.pop()
        let _ = c.st_hdrs.pop()
        if c.live_streams > 0 { c.live_streams -= 1 }
    }
    h2c_compact_chunks(mut c)
}

fn h2c_send_preface(mut c: H2Client) -> bool {
    var buf = Bytes.with_capacity(64)
    buf.push_str(H2_PREFACE)
    // Client SETTINGS: ENABLE_PUSH=0, INITIAL_WINDOW_SIZE=1MiB, MAX_FRAME_SIZE=16384
    var sp = Bytes.with_capacity(18)
    sp.push_u16_be(2); sp.push_u32_be(0)       // ENABLE_PUSH = 0
    sp.push_u16_be(4); sp.push_u32_be(1048576) // INITIAL_WINDOW_SIZE = 1 MiB
    sp.push_u16_be(5); sp.push_u32_be(16384)   // MAX_FRAME_SIZE = 16 KiB
    h2_append_frame(mut buf, H2_SETTINGS, 0, 0, sp, 0, sp.len())
    // Connection-level WINDOW_UPDATE (+983041 -> 1 MiB total receive window)
    let wu = h2_build_window_update(0, 983041)
    buf.push_bytes(wu)
    h2c_write(mut c, buf)
}

// Reads and dispatches ONE incoming HTTP/2 frame (coalescing CONTINUATION if HEADERS).
fn h2c_pump_one(mut c: H2Client) -> bool {
    if !h2c_ensure_rx(mut c, 9) { return false }
    let flen = (c.rx[0] << 16) | (c.rx[1] << 8) | c.rx[2]
    let ftype = c.rx[3]
    let flags = c.rx[4]
    let sid = c.rx.read_u32_be(5) & 0x7fffffff
    if flen > 16777215 { c.err = "h2_frame_too_large"; c.closed = true; return false }
    if !h2c_ensure_rx(mut c, 9 + flen) { return false }

    var payload = Bytes.with_capacity(flen)
    if flen > 0 { payload.push_bytes_slice(c.rx, 9, flen) }
    c.rx.shift_front(9 + flen)

    if ftype == H2_SETTINGS {
        if (flags & H2_FLAG_ACK) == 0 {
            var p: i64 = 0
            while p + 6 <= payload.len() {
                let id = payload.read_u16_be(p)
                let v = payload.read_u32_be(p + 2)
                if id == 1 {
                    c.enc_ctx.set_max_size(v)
                } else if id == 4 {
                    if v > 2147483647 {
                        c.err = "h2_window_overflow"
                        c.closed = true
                        return false
                    }
                    let delta = v - c.peer_init_win
                    c.peer_init_win = v
                    var si: i64 = 0
                    while si < c.st_send_win.len() {
                        c.st_send_win[si] += delta
                        if c.st_send_win[si] > 2147483647 {
                            c.err = "h2_window_overflow"
                            c.closed = true
                            return false
                        }
                        si += 1
                    }
                } else if id == 5 && v >= 16384 && v <= 16777215 {
                    c.peer_max_frame = v
                }
                p += 6
            }
            let _ = h2c_write(mut c, h2_build_settings_ack())
        }
        return true
    }
    if ftype == H2_PING {
        if (flags & H2_FLAG_ACK) == 0 && payload.len() == 8 {
            var pong = Bytes.with_capacity(17)
            h2_append_frame(mut pong, H2_PING, H2_FLAG_ACK, 0, payload, 0, 8)
            let _ = h2c_write(mut c, pong)
        }
        return true
    }
    if ftype == H2_GOAWAY {
        c.closed = true
        return false
    }
    if ftype == H2_WINDOW_UPDATE {
        if payload.len() != 4 {
            c.err = "h2_bad_window_update"
            c.closed = true
            return false
        }
        let inc = payload.read_u32_be(0) & 0x7fffffff
        if inc == 0 {
            if sid == 0 {
                c.err = "h2_zero_window_update"
                c.closed = true
                return false
            }
            let slot = h2c_find_slot(c, sid)
            if slot >= 0 { c.st_done[slot] = 2 }
            return true
        }
        if sid == 0 {
            c.conn_send_win += inc
            if c.conn_send_win > 2147483647 {
                c.err = "h2_window_overflow"
                c.closed = true
                return false
            }
        } else {
            let slot = h2c_find_slot(c, sid)
            if slot >= 0 {
                c.st_send_win[slot] += inc
                if c.st_send_win[slot] > 2147483647 {
                    c.st_done[slot] = 2
                }
            }
        }
        return true
    }
    if ftype == H2_PRIORITY {
        return true
    }
    if ftype == H2_RST_STREAM && sid > 0 {
        let slot = h2c_stream_slot(mut c, sid)
        c.st_done[slot] = 2
        return true
    }
    if ftype == H2_HEADERS && sid > 0 {
        var hblock = Bytes.with_capacity(payload.len())
        var off: i64 = 0
        var pad_len: i64 = 0
        if (flags & H2_FLAG_PADDED) != 0 && payload.len() >= 1 {
            pad_len = payload[0]; off += 1
        }
        if (flags & H2_FLAG_PRIORITY) != 0 { off += 5 }
        let usable = payload.len() - off - pad_len
        if usable > 0 { hblock.push_bytes_slice(payload, off, usable) }

        var end_hdrs = (flags & H2_FLAG_END_HEADERS) != 0
        let end_stream = (flags & H2_FLAG_END_STREAM) != 0
        while !end_hdrs {
            if !h2c_ensure_rx(mut c, 9) { return false }
            let clen = (c.rx[0] << 16) | (c.rx[1] << 8) | c.rx[2]
            let ctype = c.rx[3]
            let cflags = c.rx[4]
            if ctype != H2_CONTINUATION || !h2c_ensure_rx(mut c, 9 + clen) { return false }
            if clen > 0 { hblock.push_bytes_slice(c.rx, 9, clen) }
            c.rx.shift_front(9 + clen)
            end_hdrs = (cflags & H2_FLAG_END_HEADERS) != 0
        }

        var ks = StrVec.with_capacity(16)
        var vs = StrVec.with_capacity(16)
        if !hpack_decode_block(mut c.dec_ctx, hblock, mut ks, mut vs) {
            c.err = "h2_hpack_decode_failed"
            c.closed = true
            return false
        }
        let slot = h2c_stream_slot(mut c, sid)
        var sb = StringBuilder.with_capacity(256)
        let prev = c.st_hdrs.get(slot)
        if str.len(prev) > 0 { sb.push_str(prev) }
        var i: i64 = 0
        while i < ks.len() {
            let k = ks.get(i)
            let v = vs.get(i)
            if str.eq(k, ":status") {
                c.st_status[slot] = str.parse_i64_or(v, 0)
            } else {
                sb.push_str(k); sb.push_str(": "); sb.push_str(v); sb.push_str("\r\n")
            }
            i += 1
        }
        c.st_hdrs.set(slot, sb.finish())
        if end_stream { c.st_done[slot] = 1 }
        return true
    }
    if ftype == H2_DATA && sid > 0 {
        var off: i64 = 0
        var pad_len: i64 = 0
        if (flags & H2_FLAG_PADDED) != 0 && payload.len() >= 1 {
            pad_len = payload[0]; off += 1
        }
        let dlen = payload.len() - off - pad_len
        let slot = h2c_stream_slot(mut c, sid)
        if dlen > 0 {
            let poff = c.st_body_pool.len()
            c.st_body_pool.push_bytes_slice(payload, off, dlen)
            c.st_chunk_sid.push(sid)
            c.st_chunk_off.push(poff)
            c.st_chunk_len.push(dlen)
        }
        // Replenish connection & stream flow control windows immediately
        if flen > 0 {
            var wu = Bytes.with_capacity(26)
            wu.push_bytes(h2_build_window_update(0, flen))
            if (flags & H2_FLAG_END_STREAM) == 0 {
                wu.push_bytes(h2_build_window_update(sid, flen))
            }
            let _ = h2c_write(mut c, wu)
        }
        if (flags & H2_FLAG_END_STREAM) != 0 { c.st_done[slot] = 1 }
        return true
    }
    true
}

impl H2Client {
    /// Wraps an already-negotiated TLS 1.3 ALPN `"h2"` stream and sends the HTTP/2 preface.
    pub fn from_tls(take stream: TlsStream) -> H2Client {
        if !stream.is_valid() { return h2_client_failed("h2_invalid_tls") }
        var c = h2_client_failed("")
        c.is_tls = true
        c.tls = stream
        c.ok = true
        c.closed = false
        if !h2c_send_preface(mut c) {
            c.close()
            return h2_client_failed("h2_preface_write_failed")
        }
        c
    }

    /// Wraps a plaintext `TcpStream` using HTTP/2 prior knowledge (`h2c`).
    pub fn from_tcp(take sock: TcpStream) -> H2Client {
        if !sock.is_valid() { return h2_client_failed("h2_invalid_tcp") }
        var c = h2_client_failed("")
        c.is_tls = false
        c.tcp = sock
        c.ok = true
        c.closed = false
        if !h2c_send_preface(mut c) {
            c.close()
            return h2_client_failed("h2_preface_write_failed")
        }
        c
    }

    /// Connects to `host:port` over TLS 1.3 with ALPN `"h2"` and custom `TlsConfig`.
    pub fn connect_config(host: str, port: i64, tls_cfg: TlsConfig) -> H2Client {
        var cfg = tls_cfg
        cfg.alpn_csv = "h2"
        let ts = TlsStream.connect_config(host, port, cfg)
        if !ts.is_valid() {
            return h2_client_failed(str.concat("h2_tls_failed:", ts.last_error()))
        }
        if str.len(ts.alpn()) > 0 && !str.eq(ts.alpn(), "h2") {
            var tmp = ts; tmp.close()
            return h2_client_failed("h2_alpn_not_negotiated")
        }
        H2Client.from_tls(ts)
    }

    /// Connects to `host:port` over TLS 1.3 ALPN `"h2"` with default OS Root CAs.
    pub fn connect(host: str, port: i64) -> H2Client {
        H2Client.connect_config(host, port, TlsConfig.with_alpn("h2"))
    }

    /// Connects to `host:port` over cleartext HTTP/2 (`h2c`).
    pub fn connect_h2c(host: str, port: i64) -> H2Client {
        let sock = TcpStream.connect_timeout(host, port, 15000)
        if !sock.is_valid() { return h2_client_failed("h2c_connect_failed") }
        H2Client.from_tcp(sock)
    }

    pub fn is_valid(self) -> bool { self.ok && !self.closed }
    pub fn last_error(self) -> str { str.concat(self.err, "") }

    /// Sends a multiplexed HTTP/2 request without waiting for the response.
    /// Returns the assigned odd `stream_id` (> 0), or `-1` on error.
    pub fn send_request(mut self, method: str, path: str, authority: str, headers_raw: str, body: Bytes) -> i64 {
        if !self.ok || self.closed { return -1 }
        let sid = self.next_stream_id
        self.next_stream_id += 2
        let slot = h2c_stream_slot(mut self, sid)

        var hblock = Bytes.with_capacity(256)
        let scheme = if self.is_tls { "https" } else { "http" }
        hpack_encode_header(mut self.enc_ctx, mut hblock, ":method", method, true)
        hpack_encode_header(mut self.enc_ctx, mut hblock, ":scheme", scheme, true)
        hpack_encode_header(mut self.enc_ctx, mut hblock, ":authority", authority, true)
        hpack_encode_header(mut self.enc_ctx, mut hblock, ":path", path, true)
        hpack_encode_header(mut self.enc_ctx, mut hblock, "user-agent", "Grace/0.3.1", true)

        if str.len(headers_raw) > 0 {
            let lines = str.split(headers_raw, "\n")
            var li: i64 = 0
            while li < lines.len() {
                let ln = str.trim(lines.get(li))
                let col = str.find(ln, ":")
                if col > 0 {
                    let k = str.to_lower(str.trim(str.slice(ln, 0, col)))
                    let v = str.trim(str.slice(ln, col + 1, str.len(ln)))
                    if str.len(k) > 0 && !str.eq(k, "host") && !str.eq(k, "connection") && !str.eq(k, "transfer-encoding") {
                        let do_idx = !str.eq(k, "authorization") && !str.eq(k, "cookie")
                        hpack_encode_header(mut self.enc_ctx, mut hblock, k, v, do_idx)
                    }
                }
                li += 1
            }
        }

        let blen = body.len()
        let swin0 = self.st_send_win[slot]
        let avail0 = if self.conn_send_win < swin0 { self.conn_send_win } else { swin0 }

        // Fast 1-write path when body is empty or fits entirely in current send windows
        if blen == 0 || blen <= avail0 {
            var wire = Bytes.with_capacity(9 + hblock.len() + 9 + blen)
            let hflags = H2_FLAG_END_HEADERS | (if blen == 0 { H2_FLAG_END_STREAM } else { 0 })
            h2_append_frame(mut wire, H2_HEADERS, hflags, sid, hblock, 0, hblock.len())
            if blen > 0 {
                var off: i64 = 0
                let maxf = self.peer_max_frame
                while off < blen {
                    var chunk = blen - off
                    if chunk > maxf { chunk = maxf }
                    let dflags = if off + chunk >= blen { H2_FLAG_END_STREAM } else { 0 }
                    h2_append_frame(mut wire, H2_DATA, dflags, sid, body, off, chunk)
                    off += chunk
                }
                self.conn_send_win -= blen
                self.st_send_win[slot] -= blen
            }
            if !h2c_write(mut self, wire) {
                self.err = "h2_send_request_failed"
                self.closed = true
                h2c_reclaim_slot(mut self, slot)
                return -1
            }
            return sid
        }

        // Flow-controlled DATA streaming: send HEADERS first, then pace DATA against WINDOW_UPDATEs
        var hwire = Bytes.with_capacity(9 + hblock.len())
        h2_append_frame(mut hwire, H2_HEADERS, H2_FLAG_END_HEADERS, sid, hblock, 0, hblock.len())
        if !h2c_write(mut self, hwire) {
            self.err = "h2_send_request_failed"
            self.closed = true
            h2c_reclaim_slot(mut self, slot)
            return -1
        }
        var off: i64 = 0
        var dfrm = Bytes.with_capacity(9 + self.peer_max_frame)
        while off < blen {
            var cur_slot = h2c_find_slot(self, sid)
            if cur_slot < 0 || self.st_done[cur_slot] == 2 { return -1 }
            var avail = if self.conn_send_win < self.st_send_win[cur_slot] { self.conn_send_win } else { self.st_send_win[cur_slot] }
            while avail <= 0 {
                if !h2c_pump_one(mut self) {
                    self.closed = true
                    return -1
                }
                cur_slot = h2c_find_slot(self, sid)
                if cur_slot < 0 || self.st_done[cur_slot] == 2 { return -1 }
                avail = if self.conn_send_win < self.st_send_win[cur_slot] { self.conn_send_win } else { self.st_send_win[cur_slot] }
            }
            var chunk = blen - off
            if chunk > self.peer_max_frame { chunk = self.peer_max_frame }
            if chunk > avail { chunk = avail }
            let dflags = if off + chunk >= blen { H2_FLAG_END_STREAM } else { 0 }
            dfrm.clear()
            h2_append_frame(mut dfrm, H2_DATA, dflags, sid, body, off, chunk)
            if !h2c_write(mut self, dfrm) {
                self.err = "h2_send_request_failed"
                self.closed = true
                return -1
            }
            self.conn_send_win -= chunk
            self.st_send_win[cur_slot] -= chunk
            off += chunk
        }
        sid
    }

    /// Waits for and returns the complete response for multiplexed stream `sid`.
    pub fn recv_response(mut self, sid: i64) -> H2Response {
        let slot = h2c_stream_slot(mut self, sid)
        while self.st_done[slot] == 0 {
            if !h2c_pump_one(mut self) { break }
        }
        let done_st = self.st_done[slot]
        if done_st != 1 {
            var ci: i64 = 0
            while ci < self.st_chunk_sid.len() {
                if self.st_chunk_sid[ci] == sid { self.st_chunk_sid[ci] = -1 }
                ci += 1
            }
            h2c_reclaim_slot(mut self, slot)
            if done_st == 2 {
                return h2_resp_err(sid, "h2_stream_reset")
            }
            let emsg = if str.len(self.err) > 0 { self.err } else { "h2_eof_before_end_stream" }
            return h2_resp_err(sid, emsg)
        }
        let status = self.st_status[slot]
        let hdrs = str.concat(self.st_hdrs.get(slot), "")
        // Reassemble this stream's body chunks in arrival order
        var total: i64 = 0
        var i: i64 = 0
        while i < self.st_chunk_sid.len() {
            if self.st_chunk_sid[i] == sid { total += self.st_chunk_len[i] }
            i += 1
        }
        var body = Bytes.with_capacity(total)
        i = 0
        while i < self.st_chunk_sid.len() {
            if self.st_chunk_sid[i] == sid {
                body.push_bytes_slice(self.st_body_pool, self.st_chunk_off[i], self.st_chunk_len[i])
                self.st_chunk_sid[i] = -1
            }
            i += 1
        }
        // Reclaim completed stream slot & compact/reset chunk pool in O(1) amortized!
        h2c_reclaim_slot(mut self, slot)
        H2Response {
            stream_id: sid,
            status: status,
            headers_raw: hdrs,
            body: body,
            ok: true,
            err: "",
        }
    }

    /// Convenience single-shot HTTP/2 request (`send_request` + `recv_response`).
    pub fn request(mut self, method: str, path: str, authority: str, headers_raw: str, body: Bytes) -> H2Response {
        let sid = self.send_request(method, path, authority, headers_raw, body)
        if sid <= 0 { return h2_resp_err(0, self.err) }
        self.recv_response(sid)
    }

    pub fn close(mut self) {
        self.ok = false
        self.closed = true
        if self.is_tls { self.tls.close() } else { self.tcp.close() }
    }
}

// ===========================================================================
// 5. Multiplexed HTTP/2 Server Connection (`H2ServerConn`)
// ===========================================================================

/// A single decoded incoming HTTP/2 request on a server connection.
pub struct H2ServerReq {
    pub stream_id: i64,
    pub method: str,
    pub path: str,
    pub authority: str,
    pub headers_raw: str,
    pub body: Bytes,
    pub ok: bool,
    pub reject_status: i64,
    pub end_stream: bool,
}

fn h2_srv_req_eof() -> H2ServerReq {
    H2ServerReq {
        stream_id: 0, method: "", path: "", authority: "", headers_raw: "",
        body: Bytes.new(), ok: false, reject_status: 0, end_stream: true,
    }
}

/// Server-side multiplexed HTTP/2 connection (over TLS 1.3 ALPN `"h2"` or cleartext `h2c`).
pub struct H2ServerConn {
    pub is_tls: bool,
    pub tcp: TcpStream,
    pub tls: TlsStream,
    pub rx: Bytes,
    pub enc_ctx: HpackCtx,
    pub dec_ctx: HpackCtx,
    pub peer_max_frame: i64,
    pub conn_send_win: i64,
    pub peer_init_win: i64,
    pub live_streams: i64,
    pub active_tx_sid: i64,
    pub active_tx_win: i64,
    pub ok: bool,
    pub closed: bool,
    pub err: str,
    // Opt-in resource limits enforced pre-buffering (0 = existing defaults)
    pub max_header_bytes: i64,
    pub max_body_bytes: i64,
    pub read_timeout_ms: i64,
    pub read_deadline_ms: i64,
    // Pending partial streams awaiting END_STREAM (reclaimed in O(1) once dispatched!)
    pub st_ids: Vec,
    pub st_done: Vec,
    pub st_send_win: Vec,
    pub st_method: StrVec,
    pub st_path: StrVec,
    pub st_auth: StrVec,
    pub st_hdrs: StrVec,
    pub st_body_bytes: Vec,
    pub st_hdr_bytes: Vec,
    pub st_reject_status: Vec,
    pub st_end_stream: Vec,
    pub st_chunk_sid: Vec,
    pub st_chunk_off: Vec,
    pub st_chunk_len: Vec,
    pub st_body_pool: Bytes,
}

fn h2_srv_failed(err: str) -> H2ServerConn {
    H2ServerConn {
        is_tls: false,
        tcp: TcpStream.from_fd(-1),
        tls: TlsStream.empty(),
        rx: Bytes.new(),
        enc_ctx: HpackCtx.new(4096),
        dec_ctx: HpackCtx.new(4096),
        peer_max_frame: 16384,
        conn_send_win: 65535,
        peer_init_win: 65535,
        live_streams: 0,
        active_tx_sid: 0,
        active_tx_win: 0,
        ok: false,
        closed: true,
        err: str.concat(err, ""),
        max_header_bytes: 0,
        max_body_bytes: 0,
        read_timeout_ms: 0,
        read_deadline_ms: 0,
        st_ids: Vec.new(),
        st_done: Vec.new(),
        st_send_win: Vec.new(),
        st_method: StrVec.new(),
        st_path: StrVec.new(),
        st_auth: StrVec.new(),
        st_hdrs: StrVec.new(),
        st_body_bytes: Vec.new(),
        st_hdr_bytes: Vec.new(),
        st_reject_status: Vec.new(),
        st_end_stream: Vec.new(),
        st_chunk_sid: Vec.new(),
        st_chunk_off: Vec.new(),
        st_chunk_len: Vec.new(),
        st_body_pool: Bytes.new(),
    }
}

fn h2s_write(mut s: H2ServerConn, b: Bytes) -> bool {
    if s.is_tls { return s.tls.write_all(b) }
    s.tcp.write_all(b)
}

fn h2s_ensure_rx(mut s: H2ServerConn, need: i64) -> bool {
    while s.rx.len() < need {
        if s.read_deadline_ms > 0 {
            let rem = s.read_deadline_ms - time.ns_to_millis(time.now_ns())
            if rem <= 0 {
                s.err = "h2s_read_timeout"
                s.closed = true
                return false
            }
            if s.is_tls { s.tls.set_read_deadline_ms(s.read_deadline_ms) }
            else { s.tcp.set_timeout_ms(rem) }
        }
        let want = if need - s.rx.len() > 16384 { need - s.rx.len() } else { 16384 }
        let n = if s.is_tls { s.tls.read_into(mut s.rx, want) } else { s.tcp.read_into(mut s.rx, want) }
        if n <= 0 {
            if s.read_deadline_ms > 0 && time.ns_to_millis(time.now_ns()) >= s.read_deadline_ms {
                s.err = "h2s_read_timeout"
            } else if s.is_tls && str.eq(s.tls.last_error(), "tls_read_timeout") {
                s.err = "h2s_read_timeout"
            }
            s.closed = true
            return false
        }
    }
    true
}

fn h2s_find_slot(s: H2ServerConn, sid: i64) -> i64 {
    var i: i64 = 0
    while i < s.st_ids.len() {
        if s.st_ids[i] == sid { return i }
        i += 1
    }
    -1
}

fn h2s_slot(mut s: H2ServerConn, sid: i64) -> i64 {
    let existing = h2s_find_slot(s, sid)
    if existing >= 0 { return existing }
    let idx = s.st_ids.len()
    s.st_ids.push(sid)
    s.st_done.push(0)
    s.st_send_win.push(s.peer_init_win)
    s.st_method.push("GET")
    s.st_path.push("/")
    s.st_auth.push("")
    s.st_hdrs.push("")
    s.st_body_bytes.push(0)
    s.st_hdr_bytes.push(0)
    s.st_reject_status.push(0)
    s.st_end_stream.push(0)
    s.live_streams += 1
    idx
}

fn h2s_compact_chunks(mut s: H2ServerConn) {
    if s.st_ids.len() == 0 {
        s.st_chunk_sid.clear()
        s.st_chunk_off.clear()
        s.st_chunk_len.clear()
        s.st_body_pool.clear()
        return
    }
    let total_chunks = s.st_chunk_sid.len()
    if total_chunks == 0 { return }
    var live_cnt: i64 = 0
    var live_bytes: i64 = 0
    var i: i64 = 0
    while i < total_chunks {
        if s.st_chunk_sid[i] > 0 {
            live_cnt += 1
            live_bytes += s.st_chunk_len[i]
        }
        i += 1
    }
    if live_cnt == 0 {
        s.st_chunk_sid.clear()
        s.st_chunk_off.clear()
        s.st_chunk_len.clear()
        s.st_body_pool.clear()
        return
    }
    if live_cnt * 2 <= total_chunks || s.st_body_pool.len() - live_bytes >= 65536 {
        var npool = Bytes.with_capacity(live_bytes)
        var w: i64 = 0
        i = 0
        while i < total_chunks {
            let csid = s.st_chunk_sid[i]
            if csid > 0 {
                let clen = s.st_chunk_len[i]
                let noff = npool.len()
                npool.push_bytes_slice(s.st_body_pool, s.st_chunk_off[i], clen)
                s.st_chunk_sid[w] = csid
                s.st_chunk_off[w] = noff
                s.st_chunk_len[w] = clen
                w += 1
            }
            i += 1
        }
        while s.st_chunk_sid.len() > w {
            let _ = s.st_chunk_sid.pop()
            let _ = s.st_chunk_off.pop()
            let _ = s.st_chunk_len.pop()
        }
        s.st_body_pool.clear()
        s.st_body_pool.push_bytes(npool)
    }
}

fn h2s_reclaim_slot(mut s: H2ServerConn, slot: i64) {
    let last = s.st_ids.len() - 1
    if slot >= 0 && slot <= last {
        if slot != last {
            s.st_ids[slot] = s.st_ids[last]
            s.st_done[slot] = s.st_done[last]
            s.st_send_win[slot] = s.st_send_win[last]
            s.st_method.set(slot, s.st_method.get(last))
            s.st_path.set(slot, s.st_path.get(last))
            s.st_auth.set(slot, s.st_auth.get(last))
            s.st_hdrs.set(slot, s.st_hdrs.get(last))
            s.st_body_bytes[slot] = s.st_body_bytes[last]
            s.st_hdr_bytes[slot] = s.st_hdr_bytes[last]
            s.st_reject_status[slot] = s.st_reject_status[last]
            s.st_end_stream[slot] = s.st_end_stream[last]
        }
        let _ = s.st_ids.pop()
        let _ = s.st_done.pop()
        let _ = s.st_send_win.pop()
        let _ = s.st_method.pop()
        let _ = s.st_path.pop()
        let _ = s.st_auth.pop()
        let _ = s.st_hdrs.pop()
        let _ = s.st_body_bytes.pop()
        let _ = s.st_hdr_bytes.pop()
        let _ = s.st_reject_status.pop()
        let _ = s.st_end_stream.pop()
        if s.live_streams > 0 { s.live_streams -= 1 }
    }
    h2s_compact_chunks(mut s)
}

fn h2s_drop_stream_chunks(mut s: H2ServerConn, sid: i64) {
    var ci: i64 = 0
    while ci < s.st_chunk_sid.len() {
        if s.st_chunk_sid[ci] == sid { s.st_chunk_sid[ci] = -1 }
        ci += 1
    }
    h2s_compact_chunks(mut s)
}

fn h2s_pump_one(mut s: H2ServerConn) -> bool {
    if !h2s_ensure_rx(mut s, 9) { return false }
    let flen = (s.rx[0] << 16) | (s.rx[1] << 8) | s.rx[2]
    let ftype = s.rx[3]
    let flags = s.rx[4]
    let sid = s.rx.read_u32_be(5) & 0x7fffffff
    let eff_hdr_lim = if s.max_header_bytes > 0 { s.max_header_bytes } else { 65536 }
    let raw_hdr_cap = eff_hdr_lim * 2 + 1024
    // Pre-buffering header block guard before reading an oversized HEADERS payload.
    if ftype == H2_HEADERS && sid > 0 && flen > raw_hdr_cap {
        let _ = s.send_response(sid, 431, "text/plain; charset=utf-8", "", Bytes.from_str("Request Header Fields Too Large\n"))
        s.send_goaway(11)
        s.err = "h2s_header_limit"
        s.closed = true
        return false
    }
    // Pre-buffering DATA guard: reject single oversized DATA frames before reading payload.
    if ftype == H2_DATA && sid > 0 && flen > 16384 {
        let eff_body_lim = if s.max_body_bytes > 0 { s.max_body_bytes } else { 16777216 }
        let slot = h2s_find_slot(s, sid)
        let prev_b = if slot >= 0 { s.st_body_bytes[slot] } else { 0 }
        let min_data = if flen > 256 { flen - 256 } else { 0 }
        if prev_b + min_data > eff_body_lim {
            let _ = s.send_response(sid, 413, "text/plain; charset=utf-8", "", Bytes.from_str("Payload Too Large\n"))
            s.send_goaway(11)
            s.err = "h2s_body_limit"
            s.closed = true
            return false
        }
    }
    if flen > 16777215 || !h2s_ensure_rx(mut s, 9 + flen) { return false }

    var payload = Bytes.with_capacity(flen)
    if flen > 0 { payload.push_bytes_slice(s.rx, 9, flen) }
    s.rx.shift_front(9 + flen)

    if ftype == H2_SETTINGS {
        if (flags & H2_FLAG_ACK) == 0 {
            var p: i64 = 0
            while p + 6 <= payload.len() {
                let id = payload.read_u16_be(p)
                let v = payload.read_u32_be(p + 2)
                if id == 1 {
                    s.enc_ctx.set_max_size(v)
                } else if id == 4 {
                    if v > 2147483647 {
                        s.err = "h2s_window_overflow"
                        s.closed = true
                        return false
                    }
                    let delta = v - s.peer_init_win
                    s.peer_init_win = v
                    if s.active_tx_sid > 0 {
                        s.active_tx_win += delta
                        if s.active_tx_win > 2147483647 {
                            s.err = "h2s_window_overflow"
                            s.closed = true
                            return false
                        }
                    }
                    var si: i64 = 0
                    while si < s.st_send_win.len() {
                        s.st_send_win[si] += delta
                        if s.st_send_win[si] > 2147483647 {
                            s.err = "h2s_window_overflow"
                            s.closed = true
                            return false
                        }
                        si += 1
                    }
                } else if id == 5 && v >= 16384 && v <= 16777215 {
                    s.peer_max_frame = v
                }
                p += 6
            }
            let _ = h2s_write(mut s, h2_build_settings_ack())
        }
        return true
    }
    if ftype == H2_PING {
        if (flags & H2_FLAG_ACK) == 0 && payload.len() == 8 {
            var pong = Bytes.with_capacity(17)
            h2_append_frame(mut pong, H2_PING, H2_FLAG_ACK, 0, payload, 0, 8)
            let _ = h2s_write(mut s, pong)
        }
        return true
    }
    if ftype == H2_GOAWAY {
        s.closed = true
        return false
    }
    if ftype == H2_WINDOW_UPDATE {
        if payload.len() != 4 {
            s.err = "h2s_bad_window_update"
            s.closed = true
            return false
        }
        let inc = payload.read_u32_be(0) & 0x7fffffff
        if inc == 0 {
            if sid == 0 {
                s.err = "h2s_zero_window_update"
                s.closed = true
                return false
            }
            return true
        }
        if sid == 0 {
            s.conn_send_win += inc
            if s.conn_send_win > 2147483647 {
                s.err = "h2s_window_overflow"
                s.closed = true
                return false
            }
        } else {
            if sid == s.active_tx_sid {
                s.active_tx_win += inc
                if s.active_tx_win > 2147483647 {
                    s.err = "h2s_stream_window_overflow"
                    s.closed = true
                    return false
                }
            }
            let slot = h2s_find_slot(s, sid)
            if slot >= 0 {
                s.st_send_win[slot] += inc
                if s.st_send_win[slot] > 2147483647 {
                    s.err = "h2s_stream_window_overflow"
                    s.closed = true
                    return false
                }
            }
        }
        return true
    }
    if ftype == H2_RST_STREAM && sid > 0 {
        if sid == s.active_tx_sid { s.active_tx_sid = -1 }
        let slot = h2s_find_slot(s, sid)
        if slot >= 0 {
            var ci: i64 = 0
            while ci < s.st_chunk_sid.len() {
                if s.st_chunk_sid[ci] == sid { s.st_chunk_sid[ci] = -1 }
                ci += 1
            }
            h2s_reclaim_slot(mut s, slot)
        }
        return true
    }
    if ftype == H2_HEADERS && sid > 0 {
        var hblock = Bytes.with_capacity(payload.len())
        var off: i64 = 0
        var pad_len: i64 = 0
        if (flags & H2_FLAG_PADDED) != 0 && payload.len() >= 1 { pad_len = payload[0]; off += 1 }
        if (flags & H2_FLAG_PRIORITY) != 0 { off += 5 }
        let usable = payload.len() - off - pad_len
        if usable > raw_hdr_cap {
            let _ = s.send_response(sid, 431, "text/plain; charset=utf-8", "", Bytes.from_str("Request Header Fields Too Large\n"))
            s.send_goaway(11)
            s.err = "h2s_header_limit"
            s.closed = true
            return false
        }
        if usable > 0 { hblock.push_bytes_slice(payload, off, usable) }

        var end_hdrs = (flags & H2_FLAG_END_HEADERS) != 0
        while !end_hdrs {
            if !h2s_ensure_rx(mut s, 9) { return false }
            let clen = (s.rx[0] << 16) | (s.rx[1] << 8) | s.rx[2]
            let ctype = s.rx[3]
            let cflags = s.rx[4]
            let csid = s.rx.read_u32_be(5) & 0x7fffffff
            if ctype != H2_CONTINUATION || csid != sid {
                s.closed = true
                return false
            }
            // Reject oversized CONTINUATION chains before reading/buffering unbounded bytes.
            if hblock.len() + clen > raw_hdr_cap {
                let _ = s.send_response(sid, 431, "text/plain; charset=utf-8", "", Bytes.from_str("Request Header Fields Too Large\n"))
                s.send_goaway(11)
                s.err = "h2s_header_limit"
                s.closed = true
                return false
            }
            if !h2s_ensure_rx(mut s, 9 + clen) { return false }
            if clen > 0 { hblock.push_bytes_slice(s.rx, 9, clen) }
            s.rx.shift_front(9 + clen)
            end_hdrs = (cflags & H2_FLAG_END_HEADERS) != 0
        }

        var ks = StrVec.with_capacity(16)
        var vs = StrVec.with_capacity(16)
        if !hpack_decode_block(mut s.dec_ctx, hblock, mut ks, mut vs) {
            s.closed = true
            return false
        }
        let slot = h2s_slot(mut s, sid)
        var sb = StringBuilder.with_capacity(256)
        let prev = s.st_hdrs.get(slot)
        if str.len(prev) > 0 { sb.push_str(prev) }
        var hdr_bytes: i64 = s.st_hdr_bytes[slot]
        var i: i64 = 0
        while i < ks.len() {
            let k = ks.get(i)
            let v = vs.get(i)
            // Account for ALL decoded headers including pseudo-headers (`:method`, `:path`, `:authority`, `:scheme`).
            hdr_bytes += str.len(k) + str.len(v) + 4
            if str.eq(k, ":method") { s.st_method.set(slot, v) }
            else if str.eq(k, ":path") { s.st_path.set(slot, v) }
            else if str.eq(k, ":authority") { s.st_auth.set(slot, v) }
            else if !str.starts_with(k, ":") {
                sb.push_str(k); sb.push_str(": "); sb.push_str(v); sb.push_str("\r\n")
            }
            i += 1
        }
        s.st_hdr_bytes[slot] = hdr_bytes
        if (flags & H2_FLAG_END_STREAM) != 0 { s.st_end_stream[slot] = 1 }
        if hdr_bytes > eff_hdr_lim {
            h2s_drop_stream_chunks(mut s, sid)
            s.st_reject_status[slot] = 431
            s.st_done[slot] = 1
            return true
        }
        s.st_hdrs.set(slot, sb.finish())
        if (flags & H2_FLAG_END_STREAM) != 0 { s.st_done[slot] = 1 }
        return true
    }
    if ftype == H2_DATA && sid > 0 {
        var off: i64 = 0
        var pad_len: i64 = 0
        if (flags & H2_FLAG_PADDED) != 0 && payload.len() >= 1 { pad_len = payload[0]; off += 1 }
        let dlen = payload.len() - off - pad_len
        let slot = h2s_find_slot(s, sid)
        if slot < 0 {
            // Stream already rejected or reclaimed; do not buffer or replenish flow-control windows.
            return true
        }
        if s.st_reject_status[slot] != 0 {
            return true
        }
        let eff_body_lim = if s.max_body_bytes > 0 { s.max_body_bytes } else { 16777216 }
        let new_total = s.st_body_bytes[slot] + (if dlen > 0 { dlen } else { 0 })
        // Enforce max_body_bytes pre-buffering BEFORE appending DATA or issuing WINDOW_UPDATE.
        if new_total > eff_body_lim {
            h2s_drop_stream_chunks(mut s, sid)
            s.st_body_bytes[slot] = new_total
            s.st_reject_status[slot] = 413
            if (flags & H2_FLAG_END_STREAM) != 0 { s.st_end_stream[slot] = 1 }
            s.st_done[slot] = 1
            return true
        }
        if dlen > 0 {
            let poff = s.st_body_pool.len()
            s.st_body_pool.push_bytes_slice(payload, off, dlen)
            s.st_chunk_sid.push(sid)
            s.st_chunk_off.push(poff)
            s.st_chunk_len.push(dlen)
            s.st_body_bytes[slot] = new_total
        }
        if flen > 0 {
            var wu = Bytes.with_capacity(26)
            wu.push_bytes(h2_build_window_update(0, flen))
            if (flags & H2_FLAG_END_STREAM) == 0 {
                wu.push_bytes(h2_build_window_update(sid, flen))
            }
            let _ = h2s_write(mut s, wu)
        }
        if (flags & H2_FLAG_END_STREAM) != 0 {
            s.st_end_stream[slot] = 1
            s.st_done[slot] = 1
        }
        return true
    }
    true
}

fn h2s_handshake(mut s: H2ServerConn) -> bool {
    if !h2s_ensure_rx(mut s, 24) {
        if str.len(s.err) == 0 { s.err = "h2s_preface_eof" }
        return false
    }
    if !s.rx.slice_eq_str(0, 24, H2_PREFACE) {
        s.err = "h2s_bad_client_preface"
        return false
    }
    s.rx.shift_front(24)

    // Send server SETTINGS + connection WINDOW_UPDATE
    var out = Bytes.with_capacity(48)
    var sp = Bytes.with_capacity(18)
    sp.push_u16_be(3); sp.push_u32_be(128)     // MAX_CONCURRENT_STREAMS = 128
    sp.push_u16_be(4); sp.push_u32_be(1048576) // INITIAL_WINDOW_SIZE = 1 MiB
    sp.push_u16_be(5); sp.push_u32_be(16384)   // MAX_FRAME_SIZE = 16 KiB
    h2_append_frame(mut out, H2_SETTINGS, 0, 0, sp, 0, sp.len())
    out.push_bytes(h2_build_window_update(0, 983041))
    h2s_write(mut s, out)
}

impl H2ServerConn {
    /// Accepts an HTTP/2 server connection over a negotiated TLS 1.3 ALPN `"h2"` stream.
    pub fn accept_tls(take stream: TlsStream) -> H2ServerConn {
        H2ServerConn.accept_tls_timeout(stream, 0)
    }

    /// Accepts an HTTP/2 server connection over TLS 1.3 with a handshake preface deadline (`0` = no deadline).
    pub fn accept_tls_timeout(take stream: TlsStream, timeout_ms: i64) -> H2ServerConn {
        if !stream.is_valid() { return h2_srv_failed("h2s_invalid_tls") }
        var s = h2_srv_failed("")
        s.is_tls = true
        s.tls = stream
        s.ok = true
        s.closed = false
        if timeout_ms > 0 {
            s.read_timeout_ms = timeout_ms
            s.read_deadline_ms = time.ns_to_millis(time.now_ns()) + timeout_ms
        }
        let ok = h2s_handshake(mut s)
        s.read_deadline_ms = 0
        if s.is_tls { s.tls.set_read_deadline_ms(0) }
        if !ok {
            let err = str.concat(s.err, "")
            s.close()
            return h2_srv_failed(err)
        }
        s
    }

    /// Configures pre-buffering header/body limits and per-request read timeout in milliseconds (`0` = defaults).
    pub fn set_limits(mut self, max_header_bytes: i64, max_body_bytes: i64, read_timeout_ms: i64) {
        self.max_header_bytes = max_header_bytes
        self.max_body_bytes = max_body_bytes
        self.read_timeout_ms = read_timeout_ms
    }

    /// Sends an HTTP/2 `RST_STREAM` frame for `stream_id` with error code `err_code`.
    pub fn send_rst_stream(mut self, stream_id: i64, err_code: i64) -> bool {
        if !self.ok || self.closed || stream_id <= 0 { return false }
        var p = Bytes.with_capacity(4)
        p.push_u32_be(err_code)
        var f = Bytes.with_capacity(13)
        h2_append_frame(mut f, H2_RST_STREAM, 0, stream_id, p, 0, 4)
        h2s_write(mut self, f)
    }

    /// Accepts an HTTP/2 cleartext (`h2c`) server connection with optional pre-read bytes.
    pub fn accept_tcp(take sock: TcpStream, initial_rx: Bytes) -> H2ServerConn {
        if !sock.is_valid() { return h2_srv_failed("h2s_invalid_tcp") }
        var s = h2_srv_failed("")
        s.is_tls = false
        s.tcp = sock
        if initial_rx.len() > 0 { s.rx.push_bytes(initial_rx) }
        s.ok = true
        s.closed = false
        if !h2s_handshake(mut s) {
            s.close()
            return h2_srv_failed(s.err)
        }
        s
    }

    pub fn is_valid(self) -> bool { self.ok && !self.closed }

    /// Reads the next complete HTTP/2 request from any multiplexed stream.
    /// Returns `!req.ok` on GOAWAY or clean connection close.
    pub fn read_request(mut self) -> H2ServerReq {
        if !self.ok || self.closed { return h2_srv_req_eof() }

        var idle_dl: i64 = 0
        var req_dl: i64 = 0
        if self.read_timeout_ms > 0 {
            let now0 = time.ns_to_millis(time.now_ns())
            idle_dl = now0 + self.read_timeout_ms
            if self.live_streams > 0 { req_dl = idle_dl }
        }

        while true {
            // 1. Check if any previously buffered stream already completed (or tripped a pre-buffer limit)
            var si: i64 = 0
            while si < self.st_ids.len() {
                if self.st_done[si] == 1 {
                    let sid = self.st_ids[si]
                    let req_method = str.concat(self.st_method.get(si), "")
                    let req_path = str.concat(self.st_path.get(si), "")
                    let req_auth = str.concat(self.st_auth.get(si), "")
                    let req_hdrs = str.concat(self.st_hdrs.get(si), "")
                    let rej = self.st_reject_status[si]
                    let es = self.st_end_stream[si] != 0
                    var total: i64 = 0
                    var ci: i64 = 0
                    while ci < self.st_chunk_sid.len() {
                        if self.st_chunk_sid[ci] == sid { total += self.st_chunk_len[ci] }
                        ci += 1
                    }
                    var body = Bytes.with_capacity(total)
                    ci = 0
                    while ci < self.st_chunk_sid.len() {
                        if self.st_chunk_sid[ci] == sid {
                            body.push_bytes_slice(self.st_body_pool, self.st_chunk_off[ci], self.st_chunk_len[ci])
                            self.st_chunk_sid[ci] = -1
                        }
                        ci += 1
                    }
                    // Reclaim completed stream slot & compact/reset chunk pool in O(1) amortized!
                    h2s_reclaim_slot(mut self, si)
                    self.read_deadline_ms = 0
                    if self.is_tls { self.tls.set_read_deadline_ms(0) }
                    return H2ServerReq {
                        stream_id: sid,
                        method: req_method,
                        path: req_path,
                        authority: req_auth,
                        headers_raw: req_hdrs,
                        body: body,
                        ok: true,
                        reject_status: rej,
                        end_stream: es,
                    }
                }
                si += 1
            }

            // 2. Pump next incoming HTTP/2 frame under the monotonic request deadline
            if self.read_timeout_ms > 0 {
                self.read_deadline_ms = if req_dl > 0 { req_dl } else { idle_dl }
            }
            if !h2s_pump_one(mut self) {
                self.read_deadline_ms = 0
                if self.is_tls { self.tls.set_read_deadline_ms(0) }
                return h2_srv_req_eof()
            }
            if req_dl == 0 && self.read_timeout_ms > 0 {
                req_dl = time.ns_to_millis(time.now_ns()) + self.read_timeout_ms
            }
        }
        self.read_deadline_ms = 0
        if self.is_tls { self.tls.set_read_deadline_ms(0) }
        h2_srv_req_eof()
    }

    /// Sends an HTTP/2 response (HPACK `HEADERS` + flow-controlled chunked `DATA` frames) on `stream_id`.
    pub fn send_response(mut self, stream_id: i64, status: i64, content_type: str, extra_headers: str, body: Bytes) -> bool {
        if !self.ok || self.closed || stream_id <= 0 { return false }
        var hblock = Bytes.with_capacity(256)
        hpack_encode_header(mut self.enc_ctx, mut hblock, ":status", str.from_i64(status), true)
        if str.len(content_type) > 0 {
            hpack_encode_header(mut self.enc_ctx, mut hblock, "content-type", content_type, true)
        }
        hpack_encode_header(mut self.enc_ctx, mut hblock, "content-length", str.from_i64(body.len()), false)
        hpack_encode_header(mut self.enc_ctx, mut hblock, "server", "Grace/0.3.1", true)

        if str.len(extra_headers) > 0 {
            let lines = str.split(extra_headers, "\n")
            var li: i64 = 0
            while li < lines.len() {
                let ln = str.trim(lines.get(li))
                let col = str.find(ln, ":")
                if col > 0 {
                    let k = str.to_lower(str.trim(str.slice(ln, 0, col)))
                    let v = str.trim(str.slice(ln, col + 1, str.len(ln)))
                    if str.len(k) > 0 && !str.eq(k, "connection") && !str.eq(k, "transfer-encoding") {
                        hpack_encode_header(mut self.enc_ctx, mut hblock, k, v, false)
                    }
                }
                li += 1
            }
        }

        let blen = body.len()
        let swin0 = self.peer_init_win
        let avail0 = if self.conn_send_win < swin0 { self.conn_send_win } else { swin0 }

        // Fast 1-write path when body is empty or fits inside current send windows
        if blen == 0 || blen <= avail0 {
            var wire = Bytes.with_capacity(9 + hblock.len() + 9 + blen)
            let hflags = H2_FLAG_END_HEADERS | (if blen == 0 { H2_FLAG_END_STREAM } else { 0 })
            h2_append_frame(mut wire, H2_HEADERS, hflags, stream_id, hblock, 0, hblock.len())
            if blen > 0 {
                var off: i64 = 0
                let maxf = self.peer_max_frame
                while off < blen {
                    var chunk = blen - off
                    if chunk > maxf { chunk = maxf }
                    let dflags = if off + chunk >= blen { H2_FLAG_END_STREAM } else { 0 }
                    h2_append_frame(mut wire, H2_DATA, dflags, stream_id, body, off, chunk)
                    off += chunk
                }
                self.conn_send_win -= blen
            }
            return h2s_write(mut self, wire)
        }

        // Flow-controlled DATA streaming respecting connection & stream WINDOW_UPDATEs
        var hwire = Bytes.with_capacity(9 + hblock.len())
        h2_append_frame(mut hwire, H2_HEADERS, H2_FLAG_END_HEADERS, stream_id, hblock, 0, hblock.len())
        if !h2s_write(mut self, hwire) { return false }

        self.active_tx_sid = stream_id
        self.active_tx_win = swin0
        var off: i64 = 0
        var dfrm = Bytes.with_capacity(9 + self.peer_max_frame)
        while off < blen {
            var avail = if self.conn_send_win < self.active_tx_win { self.conn_send_win } else { self.active_tx_win }
            while avail <= 0 {
                if !h2s_pump_one(mut self) {
                    self.active_tx_sid = 0
                    return false
                }
                if self.active_tx_sid != stream_id {
                    self.active_tx_sid = 0
                    return false
                }
                avail = if self.conn_send_win < self.active_tx_win { self.conn_send_win } else { self.active_tx_win }
            }
            var chunk = blen - off
            if chunk > self.peer_max_frame { chunk = self.peer_max_frame }
            if chunk > avail { chunk = avail }
            let dflags = if off + chunk >= blen { H2_FLAG_END_STREAM } else { 0 }
            dfrm.clear()
            h2_append_frame(mut dfrm, H2_DATA, dflags, stream_id, body, off, chunk)
            if !h2s_write(mut self, dfrm) {
                self.active_tx_sid = 0
                return false
            }
            self.conn_send_win -= chunk
            self.active_tx_win -= chunk
            off += chunk
        }
        self.active_tx_sid = 0
        true
    }

    pub fn send_goaway(mut self, err_code: i64) {
        if !self.ok || self.closed { return }
        var p = Bytes.with_capacity(8)
        p.push_u32_be(0)
        p.push_u32_be(err_code)
        var f = Bytes.with_capacity(17)
        h2_append_frame(mut f, H2_GOAWAY, 0, 0, p, 0, 8)
        let _ = h2s_write(mut self, f)
    }

    pub fn close(mut self) {
        self.ok = false
        self.closed = true
        if self.is_tls { self.tls.close() } else { self.tcp.close() }
    }
}
