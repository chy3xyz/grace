use std.postgres.{PgConfig, PgConn, PgPool}
use std.tls.{TlsConfig, TlsStream, TlsServerConfig}
use std.net.{TcpListener}
use std.fs
use std.thread
use std.sys
use std.str

test "channel binding options follow conninfo precedence and reject unknown policies" {
    let set = sys.has_env("PGCHANNELBINDING")
    let saved = sys.env("PGCHANNELBINDING")
    defer {
        if set { let _ = sys.set_env("PGCHANNELBINDING", saved) }
        else { let _ = sys.unset_env("PGCHANNELBINDING") }
    }
    let _ = sys.unset_env("PGCHANNELBINDING")
    assert PgConfig.from_env().channel_binding == "prefer"
    assert sys.set_env("PGCHANNELBINDING", "require")
    assert PgConfig.parse("postgres://localhost/db").channel_binding == "require"
    assert PgConfig.parse("host=localhost channel_binding=disable").channel_binding == "disable"
    assert PgConfig.parse("postgres://localhost/db?channel_binding=prefer").channel_binding == "prefer"
    let bad = PgConn.connect("host=localhost password=test-only channel_binding=optional")
    assert !bad.is_valid() && !bad.is_channel_bound() && bad.last_error() == "pg_invalid_channel_binding"
    let invalid_uri = PgConfig.parse("postgres://localhost/db?channel_binding=")
    assert invalid_uri.validation_error() == "pg_invalid_channel_binding"
    let cfg = PgConfig.from_env().with_channel_binding("invalid")
    assert cfg.validation_error() == "pg_invalid_channel_binding"
}

test "required channel binding rejects disabled TLS and Unix sockets before connecting" {
    let plain = PgConn.connect("host=127.0.0.1 port=1 sslmode=disable channel_binding=require")
    assert plain.closed && !plain.is_channel_bound() && str.contains(plain.last_error(), "channel binding required")
    let local = PgConn.connect("host=/tmp/grace-no-such-pg-socket sslmode=prefer channel_binding=require")
    assert local.closed && !local.is_channel_bound() && str.contains(local.last_error(), "channel binding required")
}

test "PostgreSQL verified TLS, direct negotiation and hostname mismatch" {
    let uri = sys.env("GRACE_DB_TEST_TLS_URL")
    if str.len(uri) > 0 {
        var pg = PgConn.connect(uri + "&channel_binding=prefer")
        assert(pg.is_valid() && pg.is_tls() && pg.is_channel_bound(), pg.last_error())
        assert pg.query_i64("SELECT 77") == 77
        pg.close()
        assert !pg.is_channel_bound()
        var direct = PgConn.connect(uri + "&sslnegotiation=direct&channel_binding=require")
        assert(direct.is_valid() && direct.is_tls() && direct.is_channel_bound(), direct.last_error())
        assert direct.query_i64("SELECT 88") == 88
        direct.close()
        var disabled = PgConn.connect(uri + "&channel_binding=disable")
        assert(disabled.is_valid() && disabled.is_tls() && !disabled.is_channel_bound(), disabled.last_error())
        assert disabled.query_i64("SELECT 99") == 99
        disabled.close()
        var mismatch = PgConn.connect(str.replace_all(uri, "localhost", "127.0.0.1"))
        assert !mismatch.is_valid() && mismatch.closed
        mismatch.close()
    }
}

test "channel binding survives failover and pool checkout only on the live lease" {
    let uri = sys.env("GRACE_DB_TEST_TLS_URL")
    if uri == "" { return }
    let multi = str.replace_all(uri, "@localhost:", "@127.0.0.1:1,localhost:") + "&channel_binding=require"
    var pool = PgPool.connect(multi, 1)
    var lease = pool.acquire()
    assert(lease.is_channel_bound() && lease.cfg.channel_binding == "require", lease.last_error())
    let pid = lease.backend_pid()
    pool.release(mut lease)
    assert !lease.is_channel_bound()
    var next = pool.acquire()
    assert(next.is_channel_bound() && next.backend_pid() == pid && next.ping(), next.last_error())
    pool.release(mut next)
    pool.close_all()
    var wrong = PgConfig.parse(uri + "&channel_binding=require")
    wrong.password = "wrong-fixture-secret"
    let denied = PgConn.connect_config(wrong)
    assert denied.closed && !denied.is_channel_bound() && denied.sqlstate() == "28P01"
    assert !str.contains(denied.last_error(), wrong.password)
}

test "explicit TLS never falls back to plaintext on a non-TLS server" {
    let uri = sys.env("GRACE_DB_TEST_PLAIN_URL")
    if str.len(uri) > 0 {
        var pg = PgConn.connect_tls(str.replace_all(uri, "sslmode=disable", "sslmode=prefer"), TlsConfig.insecure())
        assert !pg.is_valid() && pg.closed
        assert str.contains(pg.last_error(), "does not support SSL")
        let optional = str.replace_all(uri, "sslmode=disable", "sslmode=prefer")
        let required = PgConn.connect(optional + "&channel_binding=require")
        assert required.closed && !required.is_channel_bound() && str.contains(required.last_error(), "channel binding required")
        var preferred = PgConn.connect(optional + "&channel_binding=prefer")
        assert(preferred.is_valid() && !preferred.is_tls() && !preferred.is_channel_bound(), preferred.last_error())
        preferred.close()
    }
}

// A TLS peer that only sends the requested authentication challenge. In
// required mode it must see a clean close without receiving a PasswordMessage.
fn pg_auth_peer(listener: TcpListener, tls_cfg: TlsServerConfig, method: i64, plus: bool, expect_plain: bool) -> i64 {
    let sock = listener.accept()
    sock.set_timeout_ms(3000)
    var srv = TlsStream.accept(sock, tls_cfg)
    defer { srv.close() }
    if !srv.is_valid() { return -1 }
    var input = Bytes.new()
    if srv.read_into(mut input, 4096) < 8 || input.read_u32_be(4) != 196608 { return -2 }
    var challenge = Bytes.new()
    challenge.push(82)
    challenge.push_u32_be(0)
    challenge.push_u32_be(method)
    if method == 5 { challenge.push_u32_be(1234) }
    if method == 10 {
        challenge.push_str("SCRAM-SHA-256")
        challenge.push(0)
        if plus { challenge.push_str("SCRAM-SHA-256-PLUS"); challenge.push(0) }
        challenge.push(0)
    }
    challenge.write_u32_be(1, challenge.len() - 1)
    if !srv.write_all(challenge) { return -3 }
    input.clear()
    let n = srv.read_into(mut input, 4096)
    if !expect_plain { return n }
    // 'p', length, mechanism and NUL, message length, then the GS2 header.
    if n < 26 || input[0] != 112 || !input.slice_eq_str(5, 13, "SCRAM-SHA-256") ||
       !input.slice_eq_str(23, 3, "y,,") { return -4 }
    0
}

fn pg_check_challenge(tls_cfg: TlsServerConfig, method: i64, plus: bool, prefer: bool) {
    var listener = TcpListener.bind("127.0.0.1", 0)
    assert listener.is_valid()
    defer { listener.close() }
    let accept_listener = TcpListener { fd: listener.fd, port: listener.port }
    var peer = thread.spawn(|| { pg_auth_peer(accept_listener, tls_cfg, method, plus, prefer) })
    assert peer.is_valid()
    let policy = if prefer { "prefer" } else { "require" }
    let uri = "postgres://fixture:test@127.0.0.1:" + str.from_i64(listener.port) +
        "/test?sslmode=require&sslnegotiation=direct&channel_binding=" + policy
    let pg = PgConn.connect_timeout(uri, 3000)
    assert(peer.join() == 0, "unexpected authentication response")
    assert !pg.is_valid() && !pg.is_channel_bound()
    if !prefer { assert(str.contains(pg.last_error(), "channel binding"), pg.last_error()) }
}

test "required binding rejects trust, unbound passwords and missing or unusable PLUS" {
    // Same public Ed25519 fixture as tls_net_tests. Its certificate has no
    // RFC 5929 endpoint digest, so PLUS cannot silently fall back to SCRAM.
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

    let tls_cfg = TlsServerConfig.from_pem(cert_pem, key_pem, "postgresql")
    assert tls_cfg.is_valid()
    pg_check_challenge(tls_cfg, 0, false, false)
    pg_check_challenge(tls_cfg, 3, false, false)
    pg_check_challenge(tls_cfg, 5, false, false)
    pg_check_challenge(tls_cfg, 10, false, false)
    pg_check_challenge(tls_cfg, 10, true, false)
    pg_check_challenge(tls_cfg, 10, false, true)
}

fn pg_kw_quote(v: str) -> str {
    "'" + str.replace_all(str.replace_all(v, "\\", "\\\\"), "'", "\\'") + "'"
}

fn pg_chmod(path: str, mode_str: str) -> bool {
    var argv = StrVec.new()
    argv.push("chmod")
    argv.push(mode_str)
    argv.push(path)
    sys.exec_argv(argv) == 0
}

test "mTLS options follow PG* env precedence, validate pairs and ignore files when sslmode=disable" {
    let s_rc = sys.has_env("PGSSLROOTCERT"); let v_rc = sys.env("PGSSLROOTCERT")
    let s_c = sys.has_env("PGSSLCERT"); let v_c = sys.env("PGSSLCERT")
    let s_k = sys.has_env("PGSSLKEY"); let v_k = sys.env("PGSSLKEY")
    defer {
        if s_rc { let _ = sys.set_env("PGSSLROOTCERT", v_rc) } else { let _ = sys.unset_env("PGSSLROOTCERT") }
        if s_c { let _ = sys.set_env("PGSSLCERT", v_c) } else { let _ = sys.unset_env("PGSSLCERT") }
        if s_k { let _ = sys.set_env("PGSSLKEY", v_k) } else { let _ = sys.unset_env("PGSSLKEY") }
    }
    let _ = sys.unset_env("PGSSLROOTCERT")
    let _ = sys.unset_env("PGSSLCERT")
    let _ = sys.unset_env("PGSSLKEY")

    assert sys.set_env("PGSSLROOTCERT", "/env/root.crt")
    assert sys.set_env("PGSSLCERT", "/env/client.crt")
    assert sys.set_env("PGSSLKEY", "/env/client.key")
    let from_env = PgConfig.from_env()
    assert from_env.is_valid()
    assert from_env.sslrootcert == "/env/root.crt" && from_env.sslcert == "/env/client.crt" && from_env.sslkey == "/env/client.key"

    let overridden = PgConfig.parse("postgres://localhost/db?sslrootcert=%2Furi%2Fca.crt&sslcert=%2Furi%2Fc.crt&sslkey=%2Furi%2Fk.key")
    assert overridden.is_valid()
    assert overridden.sslrootcert == "/uri/ca.crt" && overridden.sslcert == "/uri/c.crt" && overridden.sslkey == "/uri/k.key"

    let kw = PgConfig.parse("host=localhost sslrootcert='/kw/ca.crt' sslcert='/kw/c.crt' sslkey='/kw/k.key'")
    assert kw.is_valid() && kw.sslrootcert == "/kw/ca.crt" && kw.sslcert == "/kw/c.crt" && kw.sslkey == "/kw/k.key"
    let win_kw = PgConfig.parse("host=localhost sslcert=" + pg_kw_quote("C:\\Users\\o'connor\\client.crt") + " sslkey=" + pg_kw_quote("C:\\Users\\o'connor\\client.key"))
    assert win_kw.is_valid() && win_kw.sslcert == "C:\\Users\\o'connor\\client.crt" && win_kw.sslkey == "C:\\Users\\o'connor\\client.key"

    // Setting only one of sslcert / sslkey fails closed unless sslmode=disable
    let _ = sys.unset_env("PGSSLROOTCERT")
    let _ = sys.unset_env("PGSSLCERT")
    let _ = sys.unset_env("PGSSLKEY")
    let only_cert = PgConfig.parse("host=localhost sslcert=/tmp/c.crt sslmode=require")
    assert !only_cert.is_valid() && only_cert.validation_error() == "pg_incomplete_client_cert"
    let only_key = PgConfig.parse("host=localhost sslkey=/tmp/k.key sslmode=prefer")
    assert !only_key.is_valid() && only_key.validation_error() == "pg_incomplete_client_cert"
    let disabled_only_cert = PgConfig.parse("host=localhost sslcert=/tmp/c.crt sslmode=disable")
    assert disabled_only_cert.is_valid()

    // Programmatic builders
    let built = PgConfig.parse("host=localhost sslmode=verify-full")
        .with_sslrootcert("/tmp/ca.crt")
        .with_client_cert("/tmp/client.crt", "/tmp/client.key")
    assert built.is_valid() && built.sslrootcert == "/tmp/ca.crt" && built.sslcert == "/tmp/client.crt" && built.sslkey == "/tmp/client.key"
    let bad_pem = PgConfig.parse("host=localhost sslmode=require").with_client_cert_pem("cert-only", "")
    assert !bad_pem.is_valid() && bad_pem.validation_error() == "pg_incomplete_client_cert"
}

test "mTLS rejects unsafe key permissions and cert/key mismatch before dialing" {
    let ec_cert =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBVDCB/KADAgECAhQVyVyyu4jrzoNe+Rgr48Gjd21syzAKBggqhkjOPQQDAjAd\n" +
        "MRswGQYDVQQDDBJHcmFjZSBUZXN0IFJvb3QgQ0EwIBcNMjYxMjMwMDAxMTM3WhgP\n" +
        "MjEyNjEyMDYwMDExMzdaMBMxETAPBgNVBAMMCGdyYWNlX2VjMFkwEwYHKoZIzj0C\n" +
        "AQYIKoZIzj0DAQcDQgAEcZgfMAV9clHjBtlCY8UvLeFS2nFoo6OC2MfrjAMOAu7d\n" +
        "epVE3Cp+v1FPelUSpuQViv9AKBCAnWYWx4SzFfsN4aMiMCAwCQYDVR0TBAIwADAT\n" +
        "BgNVHSUEDDAKBggrBgEFBQcDAjAKBggqhkjOPQQDAgNHADBEAiBmzYjbZ3I8Xh0l\n" +
        "1PVeKQKJaz9+/KNidFrNiMoVOD4CWQIgaI5/xp0QWxNubmwghI6NY7eANGOil5Ef\n" +
        "ccKEoK0+VsE=\n" +
        "-----END CERTIFICATE-----\n"
    let ec_key =
        "-----BEGIN PRIVATE KEY-----\n" +
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQguo06DAndLYI9foZk\n" +
        "4RXDUahbDGda9f1aQjDobEszbaChRANCAARxmB8wBX1yUeMG2UJjxS8t4VLacWij\n" +
        "o4LYx+uMAw4C7t16lUTcKn6/UU96VRKm5BWK/0AoEICdZhbHhLMV+w3h\n" +
        "-----END PRIVATE KEY-----\n"
    let ed_key =
        "-----BEGIN PRIVATE KEY-----\n" +
        "MC4CAQAwBQYDK2VwBCIEIO1zofNqUKKUAlGWFfx302SL3OaPSytIcmDvRIZKBecM\n" +
        "-----END PRIVATE KEY-----\n"

    let tmp = fs.make_temp_dir("grace_pg_mtls_")
    assert str.len(tmp) > 0
    defer { let _ = fs.remove_all(tmp) }
    let cert_p = fs.path_join(tmp, "client.crt")
    let key_bad_perm = fs.path_join(tmp, "client_0644.key")
    let key_wrong = fs.path_join(tmp, "wrong_0600.key")
    assert fs.write_text(cert_p, ec_cert)
    assert fs.write_text(key_bad_perm, ec_key)
    assert fs.write_text(key_wrong, ed_key)

    if sys.os() != "windows" {
        assert pg_chmod(key_bad_perm, "644")
        let bad_perm = PgConn.connect("host=127.0.0.1 port=1 sslmode=require sslcert=" + pg_kw_quote(cert_p) + " sslkey=" + pg_kw_quote(key_bad_perm))
        assert !bad_perm.is_valid() && str.contains(bad_perm.last_error(), "sslkey")
        assert pg_chmod(key_wrong, "600")
    }
    let mismatch = PgConn.connect("host=127.0.0.1 port=1 sslmode=require sslcert=" + pg_kw_quote(cert_p) + " sslkey=" + pg_kw_quote(key_wrong))
    assert !mismatch.is_valid() && str.contains(mismatch.last_error(), "tls_client_key_mismatch")

    let mismatch_pem = PgConn.connect_config(
        PgConfig.parse("host=127.0.0.1 port=1 sslmode=require").with_client_cert_pem(ec_cert, ed_key)
    )
    assert !mismatch_pem.is_valid() && str.contains(mismatch_pem.last_error(), "tls_client_key_mismatch")

    let bad_root = PgConn.connect("host=127.0.0.1 port=1 sslmode=verify-full sslrootcert=" + pg_kw_quote(fs.path_join(tmp, "missing_ca.crt")))
    assert !bad_root.is_valid() && str.contains(bad_root.last_error(), "sslrootcert")
}

// Loopback PostgreSQL server requiring mutual TLS and granting AuthenticationOk only when client CN matches StartupMessage user.
fn pg_mtls_cert_peer(listener: TcpListener, tls_cfg: TlsServerConfig, expected_cn: str) -> i64 {
    let sock = listener.accept()
    sock.set_timeout_ms(3000)
    var srv = TlsStream.accept(sock, tls_cfg)
    defer { srv.close() }
    if !srv.is_valid() { return -1 }
    if srv.peer_cn() != expected_cn { return -2 }
    var input = Bytes.new()
    if srv.read_into(mut input, 4096) < 8 || input.read_u32_be(4) != 196608 { return -3 }
    var reply = Bytes.new()
    // AuthenticationOk ('R', len=8, 0) + ReadyForQuery ('Z', len=5, 'I')
    reply.push(82); reply.push_u32_be(8); reply.push_u32_be(0)
    reply.push(90); reply.push_u32_be(5); reply.push(73)
    if !srv.write_all(reply) { return -4 }
    var tail = Bytes.new()
    let _ = srv.read_into(mut tail, 16)
    0
}

test "loopback PostgreSQL direct mTLS authenticates ECDSA P-256 and Ed25519 clients" {
    let ca_pem =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBgDCCASagAwIBAgIUDz96QU4fok6bJ4K5jLVFQ9f0rUQwCgYIKoZIzj0EAwIw\n" +
        "HTEbMBkGA1UEAwwSR3JhY2UgVGVzdCBSb290IENBMCAXDTI2MTIzMDAwMTEzN1oY\n" +
        "DzIxMjYxMjA2MDAxMTM3WjAdMRswGQYDVQQDDBJHcmFjZSBUZXN0IFJvb3QgQ0Ew\n" +
        "WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARC5eKKpGp1jvNeCoBPvMuGtiTdVLl9\n" +
        "Ssm2zsexJ83QdBHKyib4yZb7TRsAcvM1DAtuRCwj5BDdL3CoZWp64hK9o0IwQDAd\n" +
        "BgNVHQ4EFgQUIWNqsRXoFe8I30hak+9zeziOpZwwDwYDVR0TAQH/BAUwAwEB/zAO\n" +
        "BgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSAAwRQIgFfvSKt5Gy+1VBQQ6hBMG\n" +
        "9EvjR8KLWGPvr4ey18YsJmUCIQD7HJalfovCfHCh8OdUUJ41RKUJx1v+DaWDK3nX\n" +
        "MXMySA==\n" +
        "-----END CERTIFICATE-----\n"
    let srv_cert =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBczCCARmgAwIBAgIUFclcsruI686DXvkYK+PBo3dtbMowCgYIKoZIzj0EAwIw\n" +
        "HTEbMBkGA1UEAwwSR3JhY2UgVGVzdCBSb290IENBMCAXDTI2MTIzMDAwMTEzN1oY\n" +
        "DzIxMjYxMjA2MDAxMTM3WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjO\n" +
        "PQIBBggqhkjOPQMBBwNCAAReMUSlKnyTQ8xy4yK8BH2zoSMsyrk76MD4vB7+X6Ey\n" +
        "RCPxFkpzIcfqrja4R3sWaxXmK0NuX709l5bNBGlv08jNoz4wPDAJBgNVHRMEAjAA\n" +
        "MBoGA1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATATBgNVHSUEDDAKBggrBgEFBQcD\n" +
        "ATAKBggqhkjOPQQDAgNIADBFAiEA2WYB4fcCjB7DbWCqfpxRbGltukJybhWJ3IuF\n" +
        "6yJ0n34CIDtUCEm1BMqbg3f1wTWCffccEKIKk1VEZLvIteJ3G/aI\n" +
        "-----END CERTIFICATE-----\n"
    let srv_key =
        "-----BEGIN PRIVATE KEY-----\n" +
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgu13Zcb0E7GZnaGpu\n" +
        "K8Y0xtkIaoQabivtEPbRQb0iWUahRANCAAReMUSlKnyTQ8xy4yK8BH2zoSMsyrk7\n" +
        "6MD4vB7+X6EyRCPxFkpzIcfqrja4R3sWaxXmK0NuX709l5bNBGlv08jN\n" +
        "-----END PRIVATE KEY-----\n"
    let ec_cert =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBVDCB/KADAgECAhQVyVyyu4jrzoNe+Rgr48Gjd21syzAKBggqhkjOPQQDAjAd\n" +
        "MRswGQYDVQQDDBJHcmFjZSBUZXN0IFJvb3QgQ0EwIBcNMjYxMjMwMDAxMTM3WhgP\n" +
        "MjEyNjEyMDYwMDExMzdaMBMxETAPBgNVBAMMCGdyYWNlX2VjMFkwEwYHKoZIzj0C\n" +
        "AQYIKoZIzj0DAQcDQgAEcZgfMAV9clHjBtlCY8UvLeFS2nFoo6OC2MfrjAMOAu7d\n" +
        "epVE3Cp+v1FPelUSpuQViv9AKBCAnWYWx4SzFfsN4aMiMCAwCQYDVR0TBAIwADAT\n" +
        "BgNVHSUEDDAKBggrBgEFBQcDAjAKBggqhkjOPQQDAgNHADBEAiBmzYjbZ3I8Xh0l\n" +
        "1PVeKQKJaz9+/KNidFrNiMoVOD4CWQIgaI5/xp0QWxNubmwghI6NY7eANGOil5Ef\n" +
        "ccKEoK0+VsE=\n" +
        "-----END CERTIFICATE-----\n"
    let ec_key_sec1 =
        "-----BEGIN EC PRIVATE KEY-----\n" +
        "MHcCAQEEILqNOgwJ3S2CPX6GZOEVw1GoWwxnWvX9WkIw6GxLM22goAoGCCqGSM49\n" +
        "AwEHoUQDQgAEcZgfMAV9clHjBtlCY8UvLeFS2nFoo6OC2MfrjAMOAu7depVE3Cp+\n" +
        "v1FPelUSpuQViv9AKBCAnWYWx4SzFfsN4Q==\n" +
        "-----END EC PRIVATE KEY-----\n"
    let ed_cert =
        "-----BEGIN CERTIFICATE-----\n" +
        "MIIBJTCBzaADAgECAhQVyVyyu4jrzoNe+Rgr48Gjd21szDAKBggqhkjOPQQDAjAd\n" +
        "MRswGQYDVQQDDBJHcmFjZSBUZXN0IFJvb3QgQ0EwIBcNMjYxMjMwMDAxMTM3WhgP\n" +
        "MjEyNjEyMDYwMDExMzdaMBMxETAPBgNVBAMMCGdyYWNlX2VkMCowBQYDK2VwAyEA\n" +
        "o4M8hwXp3ePUU5sXOqIKOayJyWv+0bjFpPqCtYEO/bCjIjAgMAkGA1UdEwQCMAAw\n" +
        "EwYDVR0lBAwwCgYIKwYBBQUHAwIwCgYIKoZIzj0EAwIDRwAwRAIgHA1arKIqEQgF\n" +
        "AhFcU1CDPJNiZwBRRGPKlD4feWllJZ0CIEZdGuOk90NPFjmgMsgnMGIxUpT6tMOj\n" +
        "c0jG9wxvuCL7\n" +
        "-----END CERTIFICATE-----\n"
    let ed_key =
        "-----BEGIN PRIVATE KEY-----\n" +
        "MC4CAQAwBQYDK2VwBCIEIO1zofNqUKKUAlGWFfx302SL3OaPSytIcmDvRIZKBecM\n" +
        "-----END PRIVATE KEY-----\n"

    let scfg = TlsServerConfig.from_pem(srv_cert, srv_key, "postgresql").with_client_ca(ca_pem, true)
    assert scfg.is_valid()

    // 1. ECDSA P-256 SEC1 via with_client_cert_pem + verify-full
    var lst1 = TcpListener.bind("127.0.0.1", 0)
    assert lst1.is_valid()
    defer { lst1.close() }
    let accept_lst1 = TcpListener { fd: lst1.fd, port: lst1.port }
    var t1 = thread.spawn(|| { pg_mtls_cert_peer(accept_lst1, scfg, "grace_ec") })
    let cfg1 = PgConfig.parse("postgres://grace_ec@localhost:" + str.from_i64(lst1.port) + "/test?sslmode=verify-full&sslnegotiation=direct")
        .with_tls(TlsConfig.with_ca(ca_pem, ""))
        .with_client_cert_pem(ec_cert, ec_key_sec1)
    var c1 = PgConn.connect_config(cfg1)
    assert(c1.is_valid() && c1.is_tls(), c1.last_error())
    c1.close()
    assert t1.join() == 0

    // 2. Ed25519 via sslrootcert + sslcert + sslkey files on disk
    let tmp = fs.make_temp_dir("grace_pg_mtls_loop_")
    assert str.len(tmp) > 0
    defer { let _ = fs.remove_all(tmp) }
    let ca_p = fs.path_join(tmp, "ca.crt")
    let cert_p = fs.path_join(tmp, "ed.crt")
    let key_p = fs.path_join(tmp, "ed.key")
    assert fs.write_text(ca_p, ca_pem) && fs.write_text(cert_p, ed_cert) && fs.write_text(key_p, ed_key)
    if sys.os() != "windows" { assert pg_chmod(key_p, "600") }

    var lst2 = TcpListener.bind("127.0.0.1", 0)
    assert lst2.is_valid()
    defer { lst2.close() }
    let accept_lst2 = TcpListener { fd: lst2.fd, port: lst2.port }
    var t2 = thread.spawn(|| { pg_mtls_cert_peer(accept_lst2, scfg, "grace_ed") })
    let uri2 = "host=localhost port=" + str.from_i64(lst2.port) +
        " user=grace_ed dbname=test sslmode=verify-full sslnegotiation=direct sslrootcert=" +
        pg_kw_quote(ca_p) + " sslcert=" + pg_kw_quote(cert_p) + " sslkey=" + pg_kw_quote(key_p)
    var c2 = PgConn.connect(uri2)
    assert(c2.is_valid() && c2.is_tls(), c2.last_error())
    c2.close()
    assert t2.join() == 0
}

test "PostgreSQL 17 live mutual TLS (P-256, Ed25519, direct, SCRAM-PLUS, sslrootcert, rejections & pool)" {
    let port = sys.env("GRACE_DB_TEST_MTLS_PORT")
    let dir = sys.env("GRACE_DB_TEST_MTLS_DIR")
    if port == "" || dir == "" { return }

    // Ensure GRACE_CA_FILE is unset so sslrootcert is truly what validates the server CA
    let had_ca = sys.has_env("GRACE_CA_FILE")
    let saved_ca = sys.env("GRACE_CA_FILE")
    let _ = sys.unset_env("GRACE_CA_FILE")
    defer {
        if had_ca { let _ = sys.set_env("GRACE_CA_FILE", saved_ca) }
    }

    let ca_p = fs.path_join(dir, "ca.crt")
    let ec_cert_p = fs.path_join(dir, "client_ec.crt")
    let ec_key_p = fs.path_join(dir, "client_ec.key")
    let ec_sec1_p = fs.path_join(dir, "client_ec_sec1.key")
    let ec_bad_perm_p = fs.path_join(dir, "client_ec_0644.key")
    let ed_cert_p = fs.path_join(dir, "client_ed.crt")
    let ed_key_p = fs.path_join(dir, "client_ed.key")
    let chain_cert_p = fs.path_join(dir, "client_chain.crt")
    let chain_key_p = fs.path_join(dir, "client_chain.key")
    let scram_pass = sys.env("GRACE_DB_TEST_MTLS_PASS")

    // 1. ECDSA P-256 client cert authentication (cert auth, no password needed!) + sslrootcert without GRACE_CA_FILE
    let ec_uri = "postgres://grace_ec@localhost:" + port + "/gracedb?sslmode=verify-full&sslrootcert=" +
        ca_p + "&sslcert=" + ec_cert_p + "&sslkey=" + ec_key_p
    var c_ec = PgConn.connect(ec_uri)
    assert(c_ec.is_valid() && c_ec.is_tls(), "ECDSA P-256 cert auth: " + c_ec.last_error())
    assert c_ec.query_str("SELECT current_user") == "grace_ec"
    assert c_ec.query_i64("SELECT 101") == 101
    c_ec.close()

    // 1b. ECDSA P-256 SEC1 key format via PgConfig builder
    var c_sec1 = PgConn.connect_config(
        PgConfig.parse("postgres://grace_ec@localhost:" + port + "/gracedb?sslmode=verify-full")
            .with_sslrootcert(ca_p)
            .with_client_cert(ec_cert_p, ec_sec1_p)
    )
    assert(c_sec1.is_valid() && c_sec1.is_tls(), "ECDSA P-256 SEC1 cert auth: " + c_sec1.last_error())
    assert c_sec1.query_str("SELECT current_user") == "grace_ec"
    c_sec1.close()

    // 1c. Client certificate chain (leaf + intermediate CA) verified against Root CA
    if fs.exists(chain_cert_p) && fs.exists(chain_key_p) {
        var c_chain = PgConn.connect(
            "postgres://grace_chain@localhost:" + port + "/gracedb?sslmode=verify-full&sslrootcert=" +
            ca_p + "&sslcert=" + chain_cert_p + "&sslkey=" + chain_key_p
        )
        assert(c_chain.is_valid() && c_chain.is_tls(), "client cert chain auth: " + c_chain.last_error())
        assert c_chain.query_str("SELECT current_user") == "grace_chain"
        c_chain.close()
    }

    // 2. Ed25519 client cert authentication (cert auth, no password needed!)
    let ed_uri = "postgres://grace_ed@localhost:" + port + "/gracedb?sslmode=verify-full&sslrootcert=" +
        ca_p + "&sslcert=" + ed_cert_p + "&sslkey=" + ed_key_p
    var c_ed = PgConn.connect(ed_uri)
    assert(c_ed.is_valid() && c_ed.is_tls(), "Ed25519 cert auth: " + c_ed.last_error())
    assert c_ed.query_str("SELECT current_user") == "grace_ed"
    assert c_ed.query_i64("SELECT 202") == 202
    c_ed.close()

    // 3. sslnegotiation=direct with mutual TLS (both P-256 and Ed25519)
    var c_dir_ec = PgConn.connect(ec_uri + "&sslnegotiation=direct")
    assert(c_dir_ec.is_valid() && c_dir_ec.is_tls(), "direct mTLS P-256: " + c_dir_ec.last_error())
    assert c_dir_ec.query_str("SELECT current_user") == "grace_ec"
    c_dir_ec.close()

    var c_dir_ed = PgConn.connect(ed_uri + "&sslnegotiation=direct")
    assert(c_dir_ed.is_valid() && c_dir_ed.is_tls(), "direct mTLS Ed25519: " + c_dir_ed.last_error())
    assert c_dir_ed.query_str("SELECT current_user") == "grace_ed"
    c_dir_ed.close()

    // 4. channel_binding=require (SCRAM-SHA-256-PLUS) combined with mutual TLS (clientcert=verify-full + scram-sha-256)
    if scram_pass != "" {
        let scram_cert_p = fs.path_join(dir, "client_scram.crt")
        let scram_key_p = fs.path_join(dir, "client_scram.key")
        let scram_uri = "postgres://grace_scram:" + scram_pass + "@localhost:" + port +
            "/gracedb?sslmode=verify-full&channel_binding=require&sslrootcert=" +
            ca_p + "&sslcert=" + scram_cert_p + "&sslkey=" + scram_key_p
        var c_scram = PgConn.connect(scram_uri)
        assert(c_scram.is_valid() && c_scram.is_tls() && c_scram.is_channel_bound(), "mTLS + SCRAM-PLUS: " + c_scram.last_error())
        assert c_scram.query_str("SELECT current_user") == "grace_scram"
        c_scram.close()

        var c_scram_dir = PgConn.connect(scram_uri + "&sslnegotiation=direct")
        assert(c_scram_dir.is_valid() && c_scram_dir.is_tls() && c_scram_dir.is_channel_bound(), "direct mTLS + SCRAM-PLUS: " + c_scram_dir.last_error())
        assert c_scram_dir.query_i64("SELECT 404") == 404
        c_scram_dir.close()
    }

    // 5. Verify sslrootcert validates against the configured CA (and overrides any cached GRACE_CA_FILE)
    let wrong_ca_p = fs.path_join(dir, "wrong_ca.crt")
    if fs.exists(wrong_ca_p) {
        let wrong_ca = PgConn.connect("postgres://grace_ec@localhost:" + port + "/gracedb?sslmode=verify-full&sslrootcert=" +
            wrong_ca_p + "&sslcert=" + ec_cert_p + "&sslkey=" + ec_key_p)
        assert !wrong_ca.is_valid() && wrong_ca.closed
    }
    if !had_ca {
        let no_ca = PgConn.connect("postgres://grace_ec@localhost:" + port + "/gracedb?sslmode=verify-full&sslcert=" + ec_cert_p + "&sslkey=" + ec_key_p)
        assert !no_ca.is_valid() && no_ca.closed
    }

    // 6. Rejection when client key has unsafe permissions (0644)
    if sys.os() != "windows" {
        let bad_perm = PgConn.connect("postgres://grace_ec@localhost:" + port + "/gracedb?sslmode=verify-full&sslrootcert=" +
            ca_p + "&sslcert=" + ec_cert_p + "&sslkey=" + ec_bad_perm_p)
        assert !bad_perm.is_valid() && bad_perm.closed && str.contains(bad_perm.last_error(), "sslkey")
    }

    // 7. Rejection when client key does not match client cert
    let mismatch = PgConn.connect("postgres://grace_ec@localhost:" + port + "/gracedb?sslmode=verify-full&sslrootcert=" +
        ca_p + "&sslcert=" + ec_cert_p + "&sslkey=" + ed_key_p)
    assert !mismatch.is_valid() && mismatch.closed && str.contains(mismatch.last_error(), "tls_client_key_mismatch")

    // 8. Rejection when server requires client cert and none is provided
    let no_cert = PgConn.connect("postgres://grace_ec@localhost:" + port + "/gracedb?sslmode=verify-full&sslrootcert=" + ca_p)
    assert !no_cert.is_valid() && no_cert.closed

    // 9. PgPool reuse with mTLS connections (both URI pool and programmatic PEM pool)
    var pool = PgPool.connect(ec_uri, 2)
    var l1 = pool.acquire()
    assert(l1.is_valid() && l1.is_tls(), "mTLS pool acquire 1: " + l1.last_error())
    let pid1 = l1.backend_pid()
    assert l1.query_str("SELECT current_user") == "grace_ec"
    pool.release(mut l1)
    assert !l1.is_valid() && l1.cfg.sslkey == "" && l1.cfg.sslcert == "" && l1.cfg.tls_cfg.client_key_pem == ""
    var l2 = pool.acquire()
    assert(l2.is_valid() && l2.is_tls() && l2.backend_pid() == pid1, "mTLS pool reused session")
    assert l2.query_i64("SELECT 909") == 909
    pool.release(mut l2)
    pool.close_all()

    let ed_cert_pem = fs.read_text(ed_cert_p)
    let ed_key_pem = fs.read_text(ed_key_p)
    var pem_pool = PgPool.connect_config(
        PgConfig.parse("postgres://grace_ed@localhost:" + port + "/gracedb?sslmode=verify-full&sslnegotiation=direct")
            .with_sslrootcert(ca_p)
            .with_client_cert_pem(ed_cert_pem, ed_key_pem),
        1
    )
    var p1 = pem_pool.acquire()
    assert(p1.is_valid() && p1.is_tls(), "mTLS PEM pool acquire: " + p1.last_error())
    let ppid = p1.backend_pid()
    assert p1.query_str("SELECT current_user") == "grace_ed"
    pem_pool.release(mut p1)
    assert !p1.is_valid() && p1.cfg.tls_cfg.client_key_pem == ""
    var p2 = pem_pool.acquire()
    assert(p2.is_valid() && p2.backend_pid() == ppid && p2.ping(), "mTLS PEM pool reuse")
    pem_pool.release(mut p2)
    pem_pool.close_all()
    println("  verified live PostgreSQL 17 mutual TLS")
}
