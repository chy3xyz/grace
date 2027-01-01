# `std.tls`

```grace
use std.tls
```

Grace 100% Pure-Grace TLS 1.3 (RFC 8446) & X.509 v3 PKI (`std.tls`).

Zero OpenSSL, zero BoringSSL, zero external C TLS libraries — works out of
the box across statically linked musl and all 8 cross-compiled targets!
- Full TLS 1.3 client & server state machines (RFC 8446)
- Cipher suites: `TLS_AES_128_GCM_SHA256` (0x1301), `TLS_AES_256_GCM_SHA384` (0x1302),
  and `TLS_CHACHA20_POLY1305_SHA256` (0x1303)
- Key exchange: `x25519` (1-RTT default) & `secp256r1` (with `HelloRetryRequest`)
- Full ASN.1 DER/PEM + X.509 v3 certificate chain, validity, BasicConstraints,
  SAN/CN wildcard hostname matching, and Ed25519 / ECDSA P-256 / ECDSA P-384 /
  RSA-PKCS1v15 / RSA-PSS signature verification
- Native SNI, ALPN (`h2`, `http/1.1`), `KeyUpdate`, `NewSessionTicket`, `close_notify`

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/tls.grace)

## Types & Structs

### `X509Cert` · [L246](https://github.com/egoist/grace/blob/master/std/tls.grace#L246)

```grace
pub struct X509Cert {
    pub valid: bool,
    pub tbs_raw: Bytes,
    pub issuer_raw: Bytes,
    pub subject_raw: Bytes,
    pub subject_hash: str,
    pub issuer_hash: str,
    pub common_name: str,
    pub san_dns: StrVec,
    pub san_ips: StrVec,
    pub not_before: i64,
    pub not_after: i64,
    pub is_ca: bool,
    pub pubkey_kind: i64,
    pub pubkey_a: Bytes, // RSA modulus `n`, or EC uncompressed point, or Ed25519 32B pub
    pub pubkey_b: Bytes, // RSA exponent `e`
    pub sig_alg: i64,
    pub sig_bytes: Bytes,
}
```

### `TlsConfig` · [L987](https://github.com/egoist/grace/blob/master/std/tls.grace#L987)

```grace
pub struct TlsConfig {
    pub verify_peer: bool,
    pub verify_hostname: bool,
    pub ca_pem: str,
    pub alpn_csv: str,
    pub timeout_ms: i64,
    pub client_cert_pem: str,
    pub client_key_pem: str,
    client_cert_err: str,
}
```

Client TLS 1.3 configuration (CA verification, hostname verification, client certificates, ALPN, timeouts).

### `TlsServerConfig` · [L1103](https://github.com/egoist/grace/blob/master/std/tls.grace#L1103)

```grace
pub struct TlsServerConfig {
    pub valid: bool,
    pub cert_der: Bytes,
    pub cert_offs: Vec,
    pub cert_lens: Vec,
    pub cert_hs_msg: Bytes,
    pub empty_hash_256: Bytes,
    pub derived_early_256: Bytes,
    pub empty_hash_384: Bytes,
    pub derived_early_384: Bytes,
    pub alpn_protos: StrVec,
    pub alpn_has_h1: bool,
    pub key_kind: i64,    // PUBKEY_ED25519 or PUBKEY_P256
    pub priv_key: Bytes,  // 32-byte Ed25519 seed or 32-byte P-256 scalar
    pub alpn_csv: str,
    pub client_ca_pem: str,
    pub request_client_cert: bool,
    pub require_client_cert: bool,
    pub client_req_ctx: Bytes,
    pub client_sig_algs: Vec,
}
```

Server TLS 1.3 configuration holding parsed PEM certificate chain and private key (Ed25519 or ECDSA P-256).

### `TlsStream` · [L1501](https://github.com/egoist/grace/blob/master/std/tls.grace#L1501)

```grace
pub struct TlsStream {
    pub sock: TcpStream,
    pub ok: bool,
    pub err: str,
    pub cipher: i64,
    pub alpn_proto: str,
    pub peer_cn: str,
    pub eof: bool,
    // Traffic keys & sequence counters
    pub r_secret: Bytes,
    pub r_key: Bytes,
    pub r_iv: Bytes,
    pub r_seq: i64,
    pub w_secret: Bytes,
    pub w_key: Bytes,
    pub w_iv: Bytes,
    pub w_seq: i64,
    pub encrypted_r: bool,
    pub encrypted_w: bool,
    // Reusable wire / plaintext & AEAD scratch buffers (zero per-record heap churn!)
    pub rx_wire: Bytes,
    pub rx_app: Bytes,
    pub hs_buf: Bytes,
    pub tx_inner: Bytes,
    pub tx_hdr: Bytes,
    pub tx_ct: Bytes,
    pub tx_wire: Bytes,
    pub rx_aad: Bytes,
    pub rx_ct: Bytes,
    pub rx_inner: Bytes,
    pub nonce_buf: Bytes,
    pub read_deadline_ms: i64,
}
```

Active TLS 1.3 encrypted connection (client or server) with reusable record buffers.

## Constants

### `CIPHER_AES_128_GCM_SHA256` · [L30](https://github.com/egoist/grace/blob/master/std/tls.grace#L30)

```grace
pub const CIPHER_AES_128_GCM_SHA256: i64       = 0x1301
```

### `CIPHER_AES_256_GCM_SHA384` · [L31](https://github.com/egoist/grace/blob/master/std/tls.grace#L31)

```grace
pub const CIPHER_AES_256_GCM_SHA384: i64       = 0x1302
```

### `CIPHER_CHACHA20_POLY1305_SHA256` · [L32](https://github.com/egoist/grace/blob/master/std/tls.grace#L32)

```grace
pub const CIPHER_CHACHA20_POLY1305_SHA256: i64 = 0x1303
```

## Functions

### `parse_x509` · [L435](https://github.com/egoist/grace/blob/master/std/tls.grace#L435)

```grace
pub fn parse_x509(der: Bytes) -> X509Cert
```

Parses an X.509 v3 DER certificate into `X509Cert`.

### `verify_hostname` · [L636](https://github.com/egoist/grace/blob/master/std/tls.grace#L636)

```grace
pub fn verify_hostname(pattern: str, host: str) -> bool
```

RFC 6125 / RFC 9525 hostname matching (exact case-insensitive or single-label left-most wildcard `*.example.com`).

### `parse_x509_pem` · [L822](https://github.com/egoist/grace/blob/master/std/tls.grace#L822)

```grace
pub fn parse_x509_pem(pem: str) -> X509Cert
```

Parses the first `CERTIFICATE` block in a PEM string into an `X509Cert`.

### `has_valid_pem_cert` · [L833](https://github.com/egoist/grace/blob/master/std/tls.grace#L833)

```grace
pub fn has_valid_pem_cert(pem: str) -> bool
```

Returns `true` iff `pem` contains at least one valid X.509 `CERTIFICATE` block and no malformed blocks.

### `verify_pem_chain` · [L849](https://github.com/egoist/grace/blob/master/std/tls.grace#L849)

```grace
pub fn verify_pem_chain(chain_pem: str, host: str, ca_pem: str) -> bool
```

Verifies a PEM certificate chain against `host` and `ca_pem` (or OS system Root CAs if `ca_pem` is empty).

### `cipher_suite_name` · [L883](https://github.com/egoist/grace/blob/master/std/tls.grace#L883)

```grace
pub fn cipher_suite_name(cipher: i64) -> str
```

### `validate_client_cert` · [L1390](https://github.com/egoist/grace/blob/master/std/tls.grace#L1390)

```grace
pub fn validate_client_cert(cfg: TlsConfig) -> str
```

Validates any client certificate & private key configured on `cfg`.
Returns `""` if no client certificate is configured or if the certificate chain and private key are valid and match.

### `connect` · [L3176](https://github.com/egoist/grace/blob/master/std/tls.grace#L3176)

```grace
pub fn connect(host: str, port: i64) -> TlsStream
```

Convenience helper: connects to `host:port` over TLS 1.3 with system CA verification.

### `connect_config` · [L3181](https://github.com/egoist/grace/blob/master/std/tls.grace#L3181)

```grace
pub fn connect_config(host: str, port: i64, cfg: TlsConfig) -> TlsStream
```

Convenience helper: connects to `host:port` over TLS 1.3 with explicit `TlsConfig`.

## Methods

### `TlsConfig.default` · [L1000](https://github.com/egoist/grace/blob/master/std/tls.grace#L1000)

```grace
pub fn default() -> TlsConfig
```

Standard secure TLS 1.3 client config (verifies system Root CAs & hostname).

### `TlsConfig.with_alpn` · [L1014](https://github.com/egoist/grace/blob/master/std/tls.grace#L1014)

```grace
pub fn with_alpn(alpn_csv: str) -> TlsConfig
```

Creates a secure TLS 1.3 client config offering ALPN protocols (e.g. `"h2,http/1.1"`).

### `TlsConfig.with_ca` · [L1028](https://github.com/egoist/grace/blob/master/std/tls.grace#L1028)

```grace
pub fn with_ca(ca_pem: str, alpn_csv: str) -> TlsConfig
```

Creates a secure TLS 1.3 client config pinned to a custom PEM CA bundle.

### `TlsConfig.insecure` · [L1042](https://github.com/egoist/grace/blob/master/std/tls.grace#L1042)

```grace
pub fn insecure() -> TlsConfig
```

Creates an insecure config skipping peer certificate verification (for local dev/tests only).

### `TlsConfig.copy` · [L1056](https://github.com/egoist/grace/blob/master/std/tls.grace#L1056)

```grace
pub fn copy(self) -> TlsConfig
```

Returns a fresh independent copy of this `TlsConfig`.

### `TlsConfig.with_client_cert_pem` · [L1070](https://github.com/egoist/grace/blob/master/std/tls.grace#L1070)

```grace
pub fn with_client_cert_pem(take self, cert_pem: str, key_pem: str) -> TlsConfig
```

Configures a client certificate chain and matching private key in PEM format (Ed25519 or ECDSA P-256).

### `TlsConfig.with_client_cert_files` · [L1079](https://github.com/egoist/grace/blob/master/std/tls.grace#L1079)

```grace
pub fn with_client_cert_files(take self, cert_path: str, key_path: str) -> TlsConfig with fs.Read
```

**Effects:** `with fs.Read`

Loads a client certificate chain and private key from regular PEM files on disk.
On Unix, the private key must be owned by the current effective UID (or root with at most `0640`) and have no group/world permissions (`0600`).

### `TlsConfig.client_cert_error` · [L1099](https://github.com/egoist/grace/blob/master/std/tls.grace#L1099)

```grace
pub fn client_cert_error(self) -> str
```

Returns any file-load error captured by `with_client_cert_files`, or `""`.

### `TlsServerConfig.from_pem` · [L1397](https://github.com/egoist/grace/blob/master/std/tls.grace#L1397)

```grace
pub fn from_pem(cert_pem: str, key_pem: str, alpn_csv: str) -> TlsServerConfig
```

Creates a TLS 1.3 server config from PEM certificate chain and PEM private key (Ed25519 or ECDSA P-256).

### `TlsServerConfig.from_pem_files` · [L1479](https://github.com/egoist/grace/blob/master/std/tls.grace#L1479)

```grace
pub fn from_pem_files(cert_path: str, key_path: str, alpn_csv: str) -> TlsServerConfig with fs.Read
```

**Effects:** `with fs.Read`

Loads a TLS 1.3 server config directly from PEM files on disk.

### `TlsServerConfig.with_client_ca` · [L1486](https://github.com/egoist/grace/blob/master/std/tls.grace#L1486)

```grace
pub fn with_client_ca(take self, ca_pem: str, required: bool) -> TlsServerConfig
```

Requests (and optionally requires) a client certificate verified against `ca_pem`.

### `TlsServerConfig.is_valid` · [L1493](https://github.com/egoist/grace/blob/master/std/tls.grace#L1493)

```grace
pub fn is_valid(self) -> bool
```

### `TlsStream.empty` · [L2908](https://github.com/egoist/grace/blob/master/std/tls.grace#L2908)

```grace
pub fn empty() -> TlsStream
```

Creates an inert, closed `TlsStream` placeholder with zero buffer pre-allocations and no handshake.

### `TlsStream.connect` · [L2943](https://github.com/egoist/grace/blob/master/std/tls.grace#L2943)

```grace
pub fn connect(host: str, port: i64) -> TlsStream
```

Connects to `host:port` using TLS 1.3 with default OS Root CA verification.

### `TlsStream.connect_config` · [L2948](https://github.com/egoist/grace/blob/master/std/tls.grace#L2948)

```grace
pub fn connect_config(host: str, port: i64, cfg: TlsConfig) -> TlsStream
```

Connects to `host:port` using TLS 1.3 with custom `TlsConfig` (ALPN, custom CA, timeout).

### `TlsStream.wrap_client` · [L2957](https://github.com/egoist/grace/blob/master/std/tls.grace#L2957)

```grace
pub fn wrap_client(take sock: TcpStream, host: str, cfg: TlsConfig) -> TlsStream
```

Performs a TLS 1.3 client handshake over an already-connected `TcpStream`.

### `TlsStream.wrap_client_bound` · [L2968](https://github.com/egoist/grace/blob/master/std/tls.grace#L2968)

```grace
pub fn wrap_client_bound(take sock: TcpStream, host: str, cfg: TlsConfig, mut endpoint: Bytes) -> TlsStream
```

Like wrap_client, with the raw RFC 5929 tls-server-end-point digest
in endpoint. The buffer is empty on failure or an unsupported signature.

### `TlsStream.accept` · [L2978](https://github.com/egoist/grace/blob/master/std/tls.grace#L2978)

```grace
pub fn accept(take sock: TcpStream, cfg: TlsServerConfig) -> TlsStream
```

Performs a TLS 1.3 server handshake over an accepted `TcpStream`.

### `TlsStream.accept_fd` · [L2987](https://github.com/egoist/grace/blob/master/std/tls.grace#L2987)

```grace
pub fn accept_fd(fd: i64, cfg: TlsServerConfig) -> TlsStream
```

High-speed server accept over raw socket `fd`, reusing thread-local recycled `TlsStream` buffers.

### `TlsStream.accept_fd_timeout` · [L2992](https://github.com/egoist/grace/blob/master/std/tls.grace#L2992)

```grace
pub fn accept_fd_timeout(fd: i64, cfg: TlsServerConfig, timeout_ms: i64) -> TlsStream
```

Server accept over raw socket `fd` with a total monotonic handshake deadline in milliseconds (`0` = no deadline).

### `TlsStream.set_read_deadline_ms` · [L3005](https://github.com/egoist/grace/blob/master/std/tls.grace#L3005)

```grace
pub fn set_read_deadline_ms(mut self, deadline_ms: i64)
```

Sets an absolute monotonic read deadline in milliseconds (`0` clears the deadline).

### `TlsStream.is_valid` · [L3009](https://github.com/egoist/grace/blob/master/std/tls.grace#L3009)

```grace
pub fn is_valid(self) -> bool
```

### `TlsStream.fd` · [L3010](https://github.com/egoist/grace/blob/master/std/tls.grace#L3010)

```grace
pub fn fd(self) -> i64
```

### `TlsStream.has_buffered` · [L3011](https://github.com/egoist/grace/blob/master/std/tls.grace#L3011)

```grace
pub fn has_buffered(self) -> bool
```

### `TlsStream.last_error` · [L3012](https://github.com/egoist/grace/blob/master/std/tls.grace#L3012)

```grace
pub fn last_error(self) -> str
```

### `TlsStream.alpn` · [L3013](https://github.com/egoist/grace/blob/master/std/tls.grace#L3013)

```grace
pub fn alpn(self) -> str
```

### `TlsStream.cipher_name` · [L3014](https://github.com/egoist/grace/blob/master/std/tls.grace#L3014)

```grace
pub fn cipher_name(self) -> str
```

### `TlsStream.peer_cn` · [L3015](https://github.com/egoist/grace/blob/master/std/tls.grace#L3015)

```grace
pub fn peer_cn(self) -> str
```

### `TlsStream.read_into` · [L3020](https://github.com/egoist/grace/blob/master/std/tls.grace#L3020)

```grace
pub fn read_into(mut self, mut buf: Bytes, max_bytes: i64) -> i64
```

Reads decrypted application bytes onto the end of `buf` (up to `max_bytes`).
Transparently handles post-handshake `NewSessionTicket` and `KeyUpdate` messages.
Returns bytes appended (> 0), `0` on clean EOF / `close_notify`, or `-1` on error.

### `TlsStream.write_all` · [L3092](https://github.com/egoist/grace/blob/master/std/tls.grace#L3092)

```grace
pub fn write_all(mut self, buf: Bytes) -> bool
```

Encrypts and writes all bytes of `buf` over the TLS 1.3 connection.

### `TlsStream.write_all_slice` · [L3099](https://github.com/egoist/grace/blob/master/std/tls.grace#L3099)

```grace
pub fn write_all_slice(mut self, buf: Bytes, off: i64, len: i64) -> bool
```

Encrypts and writes `buf[off..off+len]` over the TLS 1.3 connection.

### `TlsStream.write_str` · [L3106](https://github.com/egoist/grace/blob/master/std/tls.grace#L3106)

```grace
pub fn write_str(mut self, s: str) -> bool
```

Encrypts and writes string `s` over the TLS 1.3 connection.

### `TlsStream.close` · [L3111](https://github.com/egoist/grace/blob/master/std/tls.grace#L3111)

```grace
pub fn close(mut self)
```

Sends a TLS 1.3 `close_notify` alert (when peer hasn't closed), closes TCP, and releases record buffers.

### `TlsStream.close_and_recycle` · [L3142](https://github.com/egoist/grace/blob/master/std/tls.grace#L3142)

```grace
pub fn close_and_recycle(mut self)
```

Closes the TLS stream and returns it to the thread-local buffer recycler (for zero-alloc server loops).

