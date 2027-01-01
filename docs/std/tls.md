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
- Explicit, zero-default-cost TLS 1.3 OCSP stapling revocation policy (`RevocationPolicy`):
  `.None` (default, no network I/O) and `.OCSPStapling` (RFC 6960 response stapled in the
  Certificate entry via RFC 6066 `status_request`, verified fail-closed: no implicit live lookup)

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/tls.grace)

## Types & Structs

### `X509Cert` · [L272](https://github.com/egoist/grace/blob/master/std/tls.grace#L272)

```grace
pub struct X509Cert {
    pub valid: bool,
    pub tbs_raw: Bytes,
    pub issuer_raw: Bytes,
    pub subject_raw: Bytes,
    pub subject_hash: str,
    pub issuer_hash: str,
    pub serial_raw: Bytes,   // normalized big-endian serialNumber INTEGER contents
    pub common_name: str,
    pub san_dns: StrVec,
    pub san_ips: StrVec,
    pub not_before: i64,
    pub not_after: i64,
    pub is_ca: bool,
    pub ocsp_signing: bool,  // EKU contains id-kp-OCSPSigning (RFC 6960 §4.2.2.2)
    pub pubkey_kind: i64,
    pub pubkey_a: Bytes, // RSA modulus `n`, or EC uncompressed point, or Ed25519 32B pub
    pub pubkey_b: Bytes, // RSA exponent `e`
    pub pubkey_bits: Bytes, // subjectPublicKey BIT STRING value (for OCSP issuerKeyHash / KeyHash)
    pub sig_alg: i64,
    pub sig_bytes: Bytes,
}
```

### `OcspResult` · [L1062](https://github.com/egoist/grace/blob/master/std/tls.grace#L1062)

```grace
pub struct OcspResult {
    pub valid: bool,
    pub status: i64, // OCSP_CERT_GOOD / OCSP_CERT_REVOKED / OCSP_CERT_UNKNOWN / OCSP_CERT_NONE
    pub err: str,
    pub this_update: i64,
    pub next_update: i64,
    pub produced_at: i64,
}
```

Result of verifying a stapled RFC 6960 OCSP response. `valid` is true only for
`good`, fresh, signed responses from an authorized responder matching the leaf.

### `TlsConfig` · [L1458](https://github.com/egoist/grace/blob/master/std/tls.grace#L1458)

```grace
pub struct TlsConfig {
    pub verify_peer: bool,
    pub verify_hostname: bool,
    pub ca_pem: str,
    pub alpn_csv: str,
    pub timeout_ms: i64,
    pub client_cert_pem: str,
    pub client_key_pem: str,
    pub revocation: RevocationPolicy,
    client_cert_err: str,
}
```

Client TLS 1.3 configuration (CA verification, hostname verification, client certificates, ALPN, timeouts, revocation).
`revocation` defaults to `RevocationPolicy.None`: zero revocation work and zero extra network I/O.

### `TlsServerConfig` · [L1588](https://github.com/egoist/grace/blob/master/std/tls.grace#L1588)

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
    pub ocsp_staple: Bytes, // optional DER OCSPResponse (RFC 6960), stapled only if client requests status_request
}
```

Server TLS 1.3 configuration holding parsed PEM certificate chain and private key (Ed25519 or ECDSA P-256).

### `TlsStream` · [L2004](https://github.com/egoist/grace/blob/master/std/tls.grace#L2004)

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

## Enums

### `RevocationPolicy` · [L114](https://github.com/egoist/grace/blob/master/std/tls.grace#L114)

```grace
pub enum RevocationPolicy {
    None,
    OCSPStapling,
}
```

Explicit TLS certificate revocation policy.
`.None` (default) performs zero revocation work and adds zero network I/O.
`.OCSPStapling` accepts only a valid, fresh RFC 6960 OCSP response stapled by the
server in the TLS 1.3 Certificate entry; it fails closed and never falls back to
an implicit live OCSP/CRL lookup.

## Constants

### `CIPHER_AES_128_GCM_SHA256` · [L33](https://github.com/egoist/grace/blob/master/std/tls.grace#L33)

```grace
pub const CIPHER_AES_128_GCM_SHA256: i64       = 0x1301
```

### `CIPHER_AES_256_GCM_SHA384` · [L34](https://github.com/egoist/grace/blob/master/std/tls.grace#L34)

```grace
pub const CIPHER_AES_256_GCM_SHA384: i64       = 0x1302
```

### `CIPHER_CHACHA20_POLY1305_SHA256` · [L35](https://github.com/egoist/grace/blob/master/std/tls.grace#L35)

```grace
pub const CIPHER_CHACHA20_POLY1305_SHA256: i64 = 0x1303
```

## Functions

### `parse_x509` · [L491](https://github.com/egoist/grace/blob/master/std/tls.grace#L491)

```grace
pub fn parse_x509(der: Bytes) -> X509Cert
```

Parses an X.509 v3 DER certificate into `X509Cert`.

### `verify_hostname` · [L710](https://github.com/egoist/grace/blob/master/std/tls.grace#L710)

```grace
pub fn verify_hostname(pattern: str, host: str) -> bool
```

RFC 6125 / RFC 9525 hostname matching (exact case-insensitive or single-label left-most wildcard `*.example.com`).

### `parse_x509_pem` · [L896](https://github.com/egoist/grace/blob/master/std/tls.grace#L896)

```grace
pub fn parse_x509_pem(pem: str) -> X509Cert
```

Parses the first `CERTIFICATE` block in a PEM string into an `X509Cert`.

### `has_valid_pem_cert` · [L907](https://github.com/egoist/grace/blob/master/std/tls.grace#L907)

```grace
pub fn has_valid_pem_cert(pem: str) -> bool
```

Returns `true` iff `pem` contains at least one valid X.509 `CERTIFICATE` block and no malformed blocks.

### `verify_pem_chain` · [L923](https://github.com/egoist/grace/blob/master/std/tls.grace#L923)

```grace
pub fn verify_pem_chain(chain_pem: str, host: str, ca_pem: str) -> bool
```

Verifies a PEM certificate chain against `host` and `ca_pem` (or OS system Root CAs if `ca_pem` is empty).

### `cipher_suite_name` · [L957](https://github.com/egoist/grace/blob/master/std/tls.grace#L957)

```grace
pub fn cipher_suite_name(cipher: i64) -> str
```

### `verify_ocsp_response` · [L1151](https://github.com/egoist/grace/blob/master/std/tls.grace#L1151)

```grace
pub fn verify_ocsp_response(ocsp_der: Bytes, issuer: X509Cert, subject: X509Cert, now: i64) -> OcspResult
```

Verifies an RFC 6960 `OCSPResponse` DER for `subject` issued by `issuer` at `now` (Unix seconds).
Rejects (never silently accepts) malformed DER, non-successful status, unknown responseType,
unsupported hash/signature algorithms, untrusted responders, invalid signatures, mismatched
CertIDs, unrecognized critical extensions, missing `nextUpdate`, out-of-window times,
`revoked` and `unknown` statuses.

### `validate_client_cert` · [L1876](https://github.com/egoist/grace/blob/master/std/tls.grace#L1876)

```grace
pub fn validate_client_cert(cfg: TlsConfig) -> str
```

Validates any client certificate & private key configured on `cfg`.
Returns `""` if no client certificate is configured or if the certificate chain and private key are valid and match.

### `connect` · [L3799](https://github.com/egoist/grace/blob/master/std/tls.grace#L3799)

```grace
pub fn connect(host: str, port: i64) -> TlsStream
```

Convenience helper: connects to `host:port` over TLS 1.3 with system CA verification.

### `connect_config` · [L3804](https://github.com/egoist/grace/blob/master/std/tls.grace#L3804)

```grace
pub fn connect_config(host: str, port: i64, cfg: TlsConfig) -> TlsStream
```

Convenience helper: connects to `host:port` over TLS 1.3 with explicit `TlsConfig`.

## Methods

### `TlsConfig.default` · [L1472](https://github.com/egoist/grace/blob/master/std/tls.grace#L1472)

```grace
pub fn default() -> TlsConfig
```

Standard secure TLS 1.3 client config (verifies system Root CAs & hostname; revocation `.None`).

### `TlsConfig.with_alpn` · [L1487](https://github.com/egoist/grace/blob/master/std/tls.grace#L1487)

```grace
pub fn with_alpn(alpn_csv: str) -> TlsConfig
```

Creates a secure TLS 1.3 client config offering ALPN protocols (e.g. `"h2,http/1.1"`).

### `TlsConfig.with_ca` · [L1502](https://github.com/egoist/grace/blob/master/std/tls.grace#L1502)

```grace
pub fn with_ca(ca_pem: str, alpn_csv: str) -> TlsConfig
```

Creates a secure TLS 1.3 client config pinned to a custom PEM CA bundle.

### `TlsConfig.insecure` · [L1517](https://github.com/egoist/grace/blob/master/std/tls.grace#L1517)

```grace
pub fn insecure() -> TlsConfig
```

Creates an insecure config skipping peer certificate verification (for local dev/tests only).

### `TlsConfig.copy` · [L1532](https://github.com/egoist/grace/blob/master/std/tls.grace#L1532)

```grace
pub fn copy(self) -> TlsConfig
```

Returns a fresh independent copy of this `TlsConfig`.

### `TlsConfig.with_revocation` · [L1549](https://github.com/egoist/grace/blob/master/std/tls.grace#L1549)

```grace
pub fn with_revocation(take self, policy: RevocationPolicy) -> TlsConfig
```

Sets the explicit revocation policy. `.None` is the default (zero cost);
`.OCSPStapling` requires a valid stapled RFC 6960 response and fails closed otherwise.
Enabling `.OCSPStapling` on an insecure config is rejected (no verification to bind to).

### `TlsConfig.with_client_cert_pem` · [L1555](https://github.com/egoist/grace/blob/master/std/tls.grace#L1555)

```grace
pub fn with_client_cert_pem(take self, cert_pem: str, key_pem: str) -> TlsConfig
```

Configures a client certificate chain and matching private key in PEM format (Ed25519 or ECDSA P-256).

### `TlsConfig.with_client_cert_files` · [L1564](https://github.com/egoist/grace/blob/master/std/tls.grace#L1564)

```grace
pub fn with_client_cert_files(take self, cert_path: str, key_path: str) -> TlsConfig with fs.Read
```

**Effects:** `with fs.Read`

Loads a client certificate chain and private key from regular PEM files on disk.
On Unix, the private key must be owned by the current effective UID (or root with at most `0640`) and have no group/world permissions (`0600`).

### `TlsConfig.client_cert_error` · [L1584](https://github.com/egoist/grace/blob/master/std/tls.grace#L1584)

```grace
pub fn client_cert_error(self) -> str
```

Returns any file-load error captured by `with_client_cert_files`, or `""`.

### `TlsServerConfig.from_pem` · [L1883](https://github.com/egoist/grace/blob/master/std/tls.grace#L1883)

```grace
pub fn from_pem(cert_pem: str, key_pem: str, alpn_csv: str) -> TlsServerConfig
```

Creates a TLS 1.3 server config from PEM certificate chain and PEM private key (Ed25519 or ECDSA P-256).

### `TlsServerConfig.from_pem_files` · [L1966](https://github.com/egoist/grace/blob/master/std/tls.grace#L1966)

```grace
pub fn from_pem_files(cert_path: str, key_path: str, alpn_csv: str) -> TlsServerConfig with fs.Read
```

**Effects:** `with fs.Read`

Loads a TLS 1.3 server config directly from PEM files on disk.

### `TlsServerConfig.with_client_ca` · [L1973](https://github.com/egoist/grace/blob/master/std/tls.grace#L1973)

```grace
pub fn with_client_ca(take self, ca_pem: str, required: bool) -> TlsServerConfig
```

Requests (and optionally requires) a client certificate verified against `ca_pem`.

### `TlsServerConfig.with_ocsp_staple` · [L1984](https://github.com/egoist/grace/blob/master/std/tls.grace#L1984)

```grace
pub fn with_ocsp_staple(take self, response_der: Bytes) -> TlsServerConfig
```

Configures a DER-encoded RFC 6960 `OCSPResponse` to staple in the leaf CertificateEntry
when the client sends `status_request`. Empty `response_der` clears any staple.
Responses larger than 65527 bytes exceed the TLS 1.3 CertificateEntry u16 extension limit
and invalidate the server config.

### `TlsServerConfig.is_valid` · [L1996](https://github.com/egoist/grace/blob/master/std/tls.grace#L1996)

```grace
pub fn is_valid(self) -> bool
```

### `TlsStream.empty` · [L3531](https://github.com/egoist/grace/blob/master/std/tls.grace#L3531)

```grace
pub fn empty() -> TlsStream
```

Creates an inert, closed `TlsStream` placeholder with zero buffer pre-allocations and no handshake.

### `TlsStream.connect` · [L3566](https://github.com/egoist/grace/blob/master/std/tls.grace#L3566)

```grace
pub fn connect(host: str, port: i64) -> TlsStream
```

Connects to `host:port` using TLS 1.3 with default OS Root CA verification.

### `TlsStream.connect_config` · [L3571](https://github.com/egoist/grace/blob/master/std/tls.grace#L3571)

```grace
pub fn connect_config(host: str, port: i64, cfg: TlsConfig) -> TlsStream
```

Connects to `host:port` using TLS 1.3 with custom `TlsConfig` (ALPN, custom CA, timeout).

### `TlsStream.wrap_client` · [L3580](https://github.com/egoist/grace/blob/master/std/tls.grace#L3580)

```grace
pub fn wrap_client(take sock: TcpStream, host: str, cfg: TlsConfig) -> TlsStream
```

Performs a TLS 1.3 client handshake over an already-connected `TcpStream`.

### `TlsStream.wrap_client_bound` · [L3591](https://github.com/egoist/grace/blob/master/std/tls.grace#L3591)

```grace
pub fn wrap_client_bound(take sock: TcpStream, host: str, cfg: TlsConfig, mut endpoint: Bytes) -> TlsStream
```

Like wrap_client, with the raw RFC 5929 tls-server-end-point digest
in endpoint. The buffer is empty on failure or an unsupported signature.

### `TlsStream.accept` · [L3601](https://github.com/egoist/grace/blob/master/std/tls.grace#L3601)

```grace
pub fn accept(take sock: TcpStream, cfg: TlsServerConfig) -> TlsStream
```

Performs a TLS 1.3 server handshake over an accepted `TcpStream`.

### `TlsStream.accept_fd` · [L3610](https://github.com/egoist/grace/blob/master/std/tls.grace#L3610)

```grace
pub fn accept_fd(fd: i64, cfg: TlsServerConfig) -> TlsStream
```

High-speed server accept over raw socket `fd`, reusing thread-local recycled `TlsStream` buffers.

### `TlsStream.accept_fd_timeout` · [L3615](https://github.com/egoist/grace/blob/master/std/tls.grace#L3615)

```grace
pub fn accept_fd_timeout(fd: i64, cfg: TlsServerConfig, timeout_ms: i64) -> TlsStream
```

Server accept over raw socket `fd` with a total monotonic handshake deadline in milliseconds (`0` = no deadline).

### `TlsStream.set_read_deadline_ms` · [L3628](https://github.com/egoist/grace/blob/master/std/tls.grace#L3628)

```grace
pub fn set_read_deadline_ms(mut self, deadline_ms: i64)
```

Sets an absolute monotonic read deadline in milliseconds (`0` clears the deadline).

### `TlsStream.is_valid` · [L3632](https://github.com/egoist/grace/blob/master/std/tls.grace#L3632)

```grace
pub fn is_valid(self) -> bool
```

### `TlsStream.fd` · [L3633](https://github.com/egoist/grace/blob/master/std/tls.grace#L3633)

```grace
pub fn fd(self) -> i64
```

### `TlsStream.has_buffered` · [L3634](https://github.com/egoist/grace/blob/master/std/tls.grace#L3634)

```grace
pub fn has_buffered(self) -> bool
```

### `TlsStream.last_error` · [L3635](https://github.com/egoist/grace/blob/master/std/tls.grace#L3635)

```grace
pub fn last_error(self) -> str
```

### `TlsStream.alpn` · [L3636](https://github.com/egoist/grace/blob/master/std/tls.grace#L3636)

```grace
pub fn alpn(self) -> str
```

### `TlsStream.cipher_name` · [L3637](https://github.com/egoist/grace/blob/master/std/tls.grace#L3637)

```grace
pub fn cipher_name(self) -> str
```

### `TlsStream.peer_cn` · [L3638](https://github.com/egoist/grace/blob/master/std/tls.grace#L3638)

```grace
pub fn peer_cn(self) -> str
```

### `TlsStream.read_into` · [L3643](https://github.com/egoist/grace/blob/master/std/tls.grace#L3643)

```grace
pub fn read_into(mut self, mut buf: Bytes, max_bytes: i64) -> i64
```

Reads decrypted application bytes onto the end of `buf` (up to `max_bytes`).
Transparently handles post-handshake `NewSessionTicket` and `KeyUpdate` messages.
Returns bytes appended (> 0), `0` on clean EOF / `close_notify`, or `-1` on error.

### `TlsStream.write_all` · [L3715](https://github.com/egoist/grace/blob/master/std/tls.grace#L3715)

```grace
pub fn write_all(mut self, buf: Bytes) -> bool
```

Encrypts and writes all bytes of `buf` over the TLS 1.3 connection.

### `TlsStream.write_all_slice` · [L3722](https://github.com/egoist/grace/blob/master/std/tls.grace#L3722)

```grace
pub fn write_all_slice(mut self, buf: Bytes, off: i64, len: i64) -> bool
```

Encrypts and writes `buf[off..off+len]` over the TLS 1.3 connection.

### `TlsStream.write_str` · [L3729](https://github.com/egoist/grace/blob/master/std/tls.grace#L3729)

```grace
pub fn write_str(mut self, s: str) -> bool
```

Encrypts and writes string `s` over the TLS 1.3 connection.

### `TlsStream.close` · [L3734](https://github.com/egoist/grace/blob/master/std/tls.grace#L3734)

```grace
pub fn close(mut self)
```

Sends a TLS 1.3 `close_notify` alert (when peer hasn't closed), closes TCP, and releases record buffers.

### `TlsStream.close_and_recycle` · [L3765](https://github.com/egoist/grace/blob/master/std/tls.grace#L3765)

```grace
pub fn close_and_recycle(mut self)
```

Closes the TLS stream and returns it to the thread-local buffer recycler (for zero-alloc server loops).

