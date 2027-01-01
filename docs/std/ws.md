# `std.ws`

```grace
use std.ws
```

Pure-Grace RFC 6455 WebSockets (`std.ws`) with Hardware SIMD Masking.

Zero external dependencies. Supports both plaintext `ws://` (`TcpStream`) and
encrypted `wss://` (`TlsStream` over pure-Grace TLS 1.3), client & server:
- Hardware-accelerated `u8x32` SIMD masking/unmasking (AVX2 / 2x NEON, 32 B/iter)
- RFC 6455 §1.3 `Sec-WebSocket-Key` / `Sec-WebSocket-Accept` SHA-1 handshake
- Full 7-bit, 16-bit, and 64-bit payload length framing
- Fragmented message (`FIN=0` + `CONTINUATION`) reassembly
- Automatic `Pong` replies to incoming `Ping` frames (including mid-fragmentation)
- Clean `Close` frame handshake with status code and UTF-8 reason

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/ws.grace)

## Types & Structs

### `WsMessage` · [L73](https://github.com/egoist/grace/blob/master/std/ws.grace#L73)

```grace
pub struct WsMessage {
    pub kind: i64,
    pub text: str,
    pub data: Bytes,
    pub close_code: i64,
    pub ok: bool,
}
```

Decoded WebSocket message returned by `WsConn.recv()`.

### `WsConn` · [L214](https://github.com/egoist/grace/blob/master/std/ws.grace#L214)

```grace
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
```

Active RFC 6455 WebSocket connection (client or server, `ws://` or `wss://`).

## Constants

### `WS_OP_CONT` · [L20](https://github.com/egoist/grace/blob/master/std/ws.grace#L20)

```grace
pub const WS_OP_CONT: i64   = 0
```

### `WS_OP_TEXT` · [L21](https://github.com/egoist/grace/blob/master/std/ws.grace#L21)

```grace
pub const WS_OP_TEXT: i64   = 1
```

### `WS_OP_BINARY` · [L22](https://github.com/egoist/grace/blob/master/std/ws.grace#L22)

```grace
pub const WS_OP_BINARY: i64 = 2
```

### `WS_OP_CLOSE` · [L23](https://github.com/egoist/grace/blob/master/std/ws.grace#L23)

```grace
pub const WS_OP_CLOSE: i64  = 8
```

### `WS_OP_PING` · [L24](https://github.com/egoist/grace/blob/master/std/ws.grace#L24)

```grace
pub const WS_OP_PING: i64   = 9
```

### `WS_OP_PONG` · [L25](https://github.com/egoist/grace/blob/master/std/ws.grace#L25)

```grace
pub const WS_OP_PONG: i64   = 10
```

## Functions

### `compute_accept_key` · [L31](https://github.com/egoist/grace/blob/master/std/ws.grace#L31)

```grace
pub fn compute_accept_key(sec_ws_key: str) -> str
```

Computes the RFC 6455 `Sec-WebSocket-Accept` header value for `sec_ws_key`.

### `mask_bytes` · [L39](https://github.com/egoist/grace/blob/master/std/ws.grace#L39)

```grace
pub fn mask_bytes(mut buf: Bytes, off: i64, len: i64, m0: i64, m1: i64, m2: i64, m3: i64)
```

Applies RFC 6455 4-byte XOR masking in-place over `buf[off..off+len]`
using portable 256-bit `u8x32` hardware SIMD (32 bytes per instruction).

### `connect_config` · [L575](https://github.com/egoist/grace/blob/master/std/ws.grace#L575)

```grace
pub fn connect_config(url: str, headers_raw: str, tls_cfg: TlsConfig) -> WsConn
```

Connects to a `ws://` or `wss://` endpoint with custom headers and `TlsConfig`.

### `connect` · [L658](https://github.com/egoist/grace/blob/master/std/ws.grace#L658)

```grace
pub fn connect(url: str) -> WsConn
```

Connects to a `ws://` or `wss://` endpoint with default OS Root CA verification.

### `connect_with_headers` · [L663](https://github.com/egoist/grace/blob/master/std/ws.grace#L663)

```grace
pub fn connect_with_headers(url: str, headers_raw: str) -> WsConn
```

Connects to a `ws://` or `wss://` endpoint with extra HTTP headers (e.g. `"Authorization: Bearer ..."`).

### `build_upgrade_response` · [L668](https://github.com/egoist/grace/blob/master/std/ws.grace#L668)

```grace
pub fn build_upgrade_response(sec_ws_key: str) -> str
```

Builds the HTTP `101 Switching Protocols` response string for a client's `Sec-WebSocket-Key`.

### `accept_tcp` · [L679](https://github.com/egoist/grace/blob/master/std/ws.grace#L679)

```grace
pub fn accept_tcp(sock: TcpStream, sec_ws_key: str, initial_rx: Bytes) -> WsConn
```

Completes a server-side RFC 6455 WebSocket upgrade on a plaintext `TcpStream`.

### `accept_tls` · [L691](https://github.com/egoist/grace/blob/master/std/ws.grace#L691)

```grace
pub fn accept_tls(take stream: TlsStream, sec_ws_key: str, initial_rx: Bytes) -> WsConn
```

Completes a server-side RFC 6455 WebSocket upgrade on a `TlsStream` (`wss://`).

## Methods

### `WsMessage.is_valid` · [L82](https://github.com/egoist/grace/blob/master/std/ws.grace#L82)

```grace
pub fn is_valid(self) -> bool
```

### `WsMessage.is_text` · [L83](https://github.com/egoist/grace/blob/master/std/ws.grace#L83)

```grace
pub fn is_text(self) -> bool
```

### `WsMessage.is_binary` · [L84](https://github.com/egoist/grace/blob/master/std/ws.grace#L84)

```grace
pub fn is_binary(self) -> bool
```

### `WsMessage.is_close` · [L85](https://github.com/egoist/grace/blob/master/std/ws.grace#L85)

```grace
pub fn is_close(self) -> bool
```

### `WsMessage.is_ping` · [L86](https://github.com/egoist/grace/blob/master/std/ws.grace#L86)

```grace
pub fn is_ping(self) -> bool
```

### `WsMessage.is_pong` · [L87](https://github.com/egoist/grace/blob/master/std/ws.grace#L87)

```grace
pub fn is_pong(self) -> bool
```

### `WsConn.from_raw_fd` · [L341](https://github.com/egoist/grace/blob/master/std/ws.grace#L341)

```grace
pub fn from_raw_fd(fd: i64, is_client: bool, initial_rx: Bytes) -> WsConn
```

Wraps an already-upgraded plaintext TCP fd as a `WsConn`.

### `WsConn.from_tls` · [L359](https://github.com/egoist/grace/blob/master/std/ws.grace#L359)

```grace
pub fn from_tls(take stream: TlsStream, is_client: bool, initial_rx: Bytes) -> WsConn
```

Wraps an already-upgraded `TlsStream` as a `WsConn`.

### `WsConn.is_open` · [L378](https://github.com/egoist/grace/blob/master/std/ws.grace#L378)

```grace
pub fn is_open(self) -> bool
```

Returns `true` if the WebSocket connection is open and ready for I/O.

### `WsConn.last_error` · [L381](https://github.com/egoist/grace/blob/master/std/ws.grace#L381)

```grace
pub fn last_error(self) -> str
```

Returns the last error description (empty if healthy).

### `WsConn.fd` · [L384](https://github.com/egoist/grace/blob/master/std/ws.grace#L384)

```grace
pub fn fd(self) -> i64
```

Returns the underlying OS socket file descriptor.

### `WsConn.send_text` · [L390](https://github.com/egoist/grace/blob/master/std/ws.grace#L390)

```grace
pub fn send_text(mut self, msg: str) -> bool
```

Sends a UTF-8 text WebSocket message.

### `WsConn.send_binary` · [L396](https://github.com/egoist/grace/blob/master/std/ws.grace#L396)

```grace
pub fn send_binary(mut self, data: Bytes) -> bool
```

Sends a binary WebSocket message.

### `WsConn.send_ping` · [L401](https://github.com/egoist/grace/blob/master/std/ws.grace#L401)

```grace
pub fn send_ping(mut self, payload: Bytes) -> bool
```

Sends a WebSocket Ping control frame (payload <= 125 bytes).

### `WsConn.send_pong` · [L408](https://github.com/egoist/grace/blob/master/std/ws.grace#L408)

```grace
pub fn send_pong(mut self, payload: Bytes) -> bool
```

Sends a WebSocket Pong control frame (payload <= 125 bytes).

### `WsConn.recv` · [L416](https://github.com/egoist/grace/blob/master/std/ws.grace#L416)

```grace
pub fn recv(mut self) -> WsMessage
```

Receives the next complete WebSocket message (reassembling fragmented frames
and automatically responding to `Ping` frames with `Pong`).

### `WsConn.close_with` · [L551](https://github.com/egoist/grace/blob/master/std/ws.grace#L551)

```grace
pub fn close_with(mut self, code: i64, reason: str)
```

Sends a WebSocket Close frame with `code` (e.g. `1000`) and `reason`, then closes the transport.

### `WsConn.close` · [L565](https://github.com/egoist/grace/blob/master/std/ws.grace#L565)

```grace
pub fn close(mut self)
```

Cleanly closes the WebSocket connection with normal closure code `1000`.

