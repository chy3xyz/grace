# `std.sse`

```grace
use std.sse
```

Pure-Grace WHATWG Server-Sent Events (`std.sse`) — Streaming Client & Server.

Designed for zero-latency LLM token streaming (OpenAI, Anthropic, Gemini) and
live real-time feeds over both `http://` and pure-Grace TLS 1.3 `https://`:
- Spec-compliant incremental WHATWG `SseParser` (multi-line `data:`, `event:`,
  persistent `id:`, `retry:`, comments `: ...`, `\r\n`/`\n`/`\r`, UTF-8 BOM)
- Incremental HTTP/1.1 `Transfer-Encoding: chunked` streaming decoder (delivers
  each token as soon as its TCP/TLS packet arrives without buffering the body)
- Ergonomic `sse.connect`, `sse.post_json`, `sse.request` clients
- Zero-buffering `SseWriter` server emitter over `TcpStream` or `TlsStream`

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/sse.grace)

## Types & Structs

### `SseEvent` · [L17](https://github.com/egoist/grace/blob/master/std/sse.grace#L17)

```grace
pub struct SseEvent {
    pub event: str,
    pub data: str,
    pub id: str,
    pub retry_ms: i64,
    pub ok: bool,
}
```

A single decoded Server-Sent Event.

### `SseParser` · [L40](https://github.com/egoist/grace/blob/master/std/sse.grace#L40)

```grace
pub struct SseParser {
    pub buf: Bytes,
    pub cur_event: str,
    pub cur_data: StringBuilder,
    pub has_data: bool,
    pub last_id: str,
    pub retry_ms: i64,
    pub bom_checked: bool,
}
```

Incremental WHATWG EventSource parser. Feed arbitrary byte chunks and pop events.

### `SseStream` · [L332](https://github.com/egoist/grace/blob/master/std/sse.grace#L332)

```grace
pub struct SseStream {
    pub is_tls: bool,
    pub tcp: TcpStream,
    pub tls: TlsStream,
    pub raw_rx: Bytes,
    pub parser: SseParser,
    pub status_code: i64,
    pub resp_headers: str,
    pub chunked: bool,
    pub chunk_rem: i64,      // -1 = expecting chunk size line, -2 = expecting trailing \r\n after chunk
    pub content_rem: i64,    // >= 0 if Content-Length bounded, -1 if unbounded
    pub ok: bool,
    pub eof: bool,
    pub err: str,
}
```

Live streaming SSE client over `http://` or pure-Grace TLS 1.3 `https://`.

### `SseWriter` · [L630](https://github.com/egoist/grace/blob/master/std/sse.grace#L630)

```grace
pub struct SseWriter {
    pub is_tls: bool,
    pub tcp: TcpStream,
    pub tls: TlsStream,
    pub open: bool,
}
```

Server-side Server-Sent Events writer (flushes every event immediately over TCP or TLS).

## Functions

### `request` · [L512](https://github.com/egoist/grace/blob/master/std/sse.grace#L512)

```grace
pub fn request(method: str, url: str, body: str, headers_raw: str, tls_cfg: TlsConfig) -> SseStream
```

Opens an SSE stream with arbitrary HTTP method, body, custom headers, and `TlsConfig`.

### `connect` · [L611](https://github.com/egoist/grace/blob/master/std/sse.grace#L611)

```grace
pub fn connect(url: str) -> SseStream
```

Connects to a GET SSE endpoint (`http://` or `https://`).

### `connect_with_headers` · [L616](https://github.com/egoist/grace/blob/master/std/sse.grace#L616)

```grace
pub fn connect_with_headers(url: str, headers_raw: str) -> SseStream
```

Connects to a GET SSE endpoint with custom request headers.

### `post_json` · [L621](https://github.com/egoist/grace/blob/master/std/sse.grace#L621)

```grace
pub fn post_json(url: str, json_body: str, headers_raw: str) -> SseStream
```

Sends a POST JSON request and returns an incremental SSE token stream (ideal for OpenAI/Anthropic APIs).

## Methods

### `SseEvent.is_valid` · [L27](https://github.com/egoist/grace/blob/master/std/sse.grace#L27)

```grace
pub fn is_valid(self) -> bool
```

Returns `true` if this is a real event (not stream EOF / error).

### `SseEvent.is_done` · [L30](https://github.com/egoist/grace/blob/master/std/sse.grace#L30)

```grace
pub fn is_done(self) -> bool
```

Convenience helper for OpenAI/Anthropic-style LLM streams (`data: [DONE]`).

### `SseParser.new` · [L51](https://github.com/egoist/grace/blob/master/std/sse.grace#L51)

```grace
pub fn new() -> SseParser
```

### `SseParser.feed` · [L63](https://github.com/egoist/grace/blob/master/std/sse.grace#L63)

```grace
pub fn feed(mut self, chunk: Bytes)
```

### `SseParser.feed_slice` · [L67](https://github.com/egoist/grace/blob/master/std/sse.grace#L67)

```grace
pub fn feed_slice(mut self, chunk: Bytes, off: i64, len: i64)
```

### `SseParser.feed_str` · [L71](https://github.com/egoist/grace/blob/master/std/sse.grace#L71)

```grace
pub fn feed_str(mut self, s: str)
```

### `SseParser.next_event` · [L77](https://github.com/egoist/grace/blob/master/std/sse.grace#L77)

```grace
pub fn next_event(mut self) -> SseEvent
```

Parses and returns the next complete `SseEvent`, or an invalid (`!ev.ok`)
event when more bytes must be fed.

### `SseStream.is_valid` · [L417](https://github.com/egoist/grace/blob/master/std/sse.grace#L417)

```grace
pub fn is_valid(self) -> bool
```

### `SseStream.status` · [L418](https://github.com/egoist/grace/blob/master/std/sse.grace#L418)

```grace
pub fn status(self) -> i64
```

### `SseStream.last_event_id` · [L419](https://github.com/egoist/grace/blob/master/std/sse.grace#L419)

```grace
pub fn last_event_id(self) -> str
```

### `SseStream.last_error` · [L420](https://github.com/egoist/grace/blob/master/std/sse.grace#L420)

```grace
pub fn last_error(self) -> str
```

### `SseStream.header` · [L423](https://github.com/egoist/grace/blob/master/std/sse.grace#L423)

```grace
pub fn header(self, name: str) -> str
```

Case-insensitive HTTP response header lookup (e.g. `"Content-Type"`, `"Mcp-Session-Id"`, `"Retry-After"`).

### `SseStream.poll_readable` · [L443](https://github.com/egoist/grace/blob/master/std/sse.grace#L443)

```grace
pub fn poll_readable(self, timeout_ms: i64) -> bool
```

Returns `true` if buffered bytes or socket data are ready within `timeout_ms` (enables cancellable SSE loops).

### `SseStream.read_body` · [L454](https://github.com/egoist/grace/blob/master/std/sse.grace#L454)

```grace
pub fn read_body(mut self, max_bytes: i64) -> Bytes
```

Drains the decoded HTTP response body (chunked or content-length) up to `max_bytes`.
Works for both non-2xx error bodies and non-SSE responses (e.g. JSON replies).

### `SseStream.read_body_str` · [L476](https://github.com/egoist/grace/blob/master/std/sse.grace#L476)

```grace
pub fn read_body_str(mut self, max_bytes: i64) -> str
```

Drains the decoded HTTP response body as a UTF-8 string (up to `max_bytes`).

### `SseStream.next` · [L481](https://github.com/egoist/grace/blob/master/std/sse.grace#L481)

```grace
pub fn next(mut self) -> SseEvent
```

Blocks until the next Server-Sent Event arrives (or returns `!ev.ok` on stream EOF).

### `SseStream.close` · [L504](https://github.com/egoist/grace/blob/master/std/sse.grace#L504)

```grace
pub fn close(mut self)
```

### `SseWriter.from_raw_fd` · [L667](https://github.com/egoist/grace/blob/master/std/sse.grace#L667)

```grace
pub fn from_raw_fd(fd: i64) -> SseWriter
```

Creates an `SseWriter` on a raw TCP fd and immediately emits the SSE HTTP response headers.

### `SseWriter.from_tcp` · [L679](https://github.com/egoist/grace/blob/master/std/sse.grace#L679)

```grace
pub fn from_tcp(sock: TcpStream) -> SseWriter
```

Creates an `SseWriter` on a `TcpStream` (emitting headers immediately).

### `SseWriter.from_tls` · [L684](https://github.com/egoist/grace/blob/master/std/sse.grace#L684)

```grace
pub fn from_tls(take stream: TlsStream) -> SseWriter
```

Creates an `SseWriter` on an encrypted `TlsStream` (emitting headers immediately).

### `SseWriter.is_open` · [L696](https://github.com/egoist/grace/blob/master/std/sse.grace#L696)

```grace
pub fn is_open(self) -> bool
```

### `SseWriter.send` · [L699](https://github.com/egoist/grace/blob/master/std/sse.grace#L699)

```grace
pub fn send(mut self, data: str) -> bool
```

Emits a default `message` event with `data`.

### `SseWriter.send_event` · [L707](https://github.com/egoist/grace/blob/master/std/sse.grace#L707)

```grace
pub fn send_event(mut self, event: str, data: str) -> bool
```

Emits a named event (`event: <name>\ndata: <data>\n\n`).

### `SseWriter.send_full` · [L716](https://github.com/egoist/grace/blob/master/std/sse.grace#L716)

```grace
pub fn send_full(mut self, event: str, id: str, data: str) -> bool
```

Emits a full SSE frame with event name, event id, and data payload.

### `SseWriter.send_retry` · [L726](https://github.com/egoist/grace/blob/master/std/sse.grace#L726)

```grace
pub fn send_retry(mut self, ms: i64) -> bool
```

Sends a reconnect interval hint (`retry: <ms>\n\n`).

### `SseWriter.comment` · [L733](https://github.com/egoist/grace/blob/master/std/sse.grace#L733)

```grace
pub fn comment(mut self, text: str) -> bool
```

Sends an SSE keep-alive comment (`: <text>\n\n`).

### `SseWriter.close` · [L740](https://github.com/egoist/grace/blob/master/std/sse.grace#L740)

```grace
pub fn close(mut self)
```

Closes the SSE stream cleanly.

