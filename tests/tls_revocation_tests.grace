// tests/tls_revocation_tests.grace — Explicit zero-default-cost TLS certificate revocation policy
// and RFC 6960 OCSP response verification / TLS 1.3 status_request stapling.
//
// OCSP DER vectors below were generated with OpenSSL 4.1.1 `openssl ocsp -ndays 25000` against a
// local RFC 6960 index (ECDSA P-256 CA + delegated responder with id-kp-OCSPSigning EKU),
// valid from 2027-01-01 through 2095-06-13 (certs valid through 2098) so CI stays portable
// across Linux/macOS/Windows without requiring `openssl` at test runtime.

use std.enc
use std.crypto
use std.tls
use std.tls.{TlsConfig, TlsServerConfig, TlsStream, RevocationPolicy, OcspResult}
use std.net.{TcpListener}
use std.sync.{AtomicI64}
use std.thread

const NOW: i64 = 1798820185               // inside long-lived vector validity window (2027..2095)
const LATER_NOW: i64 = 3958820185       // past OCSP nextUpdate (2095), still inside CA/resp validity (2098)
const EARLIER_NOW: i64 = 1798820124   // after CA/resp notBefore, strictly before OCSP thisUpdate
const CA_SHORT_EXPIRED: i64 = 1799020125  // past 1-day CA_SHORT notAfter, inside OCSP window

// Self-signed ECDSA P-256 CA, CN=Grace OCSP Test CA (serial 01, valid 2027..2098)
const CA_B64 = "MIIBbTCCAROgAwIBAgIBATAKBggqhkjOPQQDAjAdMRswGQYDVQQDDBJHcmFjZSBP" +
    "Q1NQIFRlc3QgQ0EwIBcNMjcwMTAxMTYxNTIzWhgPMjA5ODAzMDkxNjE1MjNaMB0x" +
    "GzAZBgNVBAMMEkdyYWNlIE9DU1AgVGVzdCBDQTBZMBMGByqGSM49AgEGCCqGSM49" +
    "AwEHA0IABEiEM0eRO+etvPfLHtTw15SSs9c3XHn2NOFIv44SAk5bT6Cyk2gWWcbv" +
    "dxTOYtOdU9Qylq7KLOku2k08D5+s6KWjQjBAMA8GA1UdEwEB/wQFMAMBAf8wDgYD" +
    "VR0PAQH/BAQDAgEGMB0GA1UdDgQWBBQOQlyt2maSpddVbALmBrR6rxHxOjAKBggq" +
    "hkjOPQQDAgNIADBFAiEAi/zglrh0E4zf1u5W70P6f/HXzhvPV3YiI0isavBv9CsC" +
    "IChWTFy31O50TX8SFnN/A/gkbE2jTeeQmMFxnsraY7cM"

// Same CA key/subject with 1-day validity (expired at CA_SHORT_EXPIRED)
const CA_SHORT_B64 = "MIIBajCCARGgAwIBAgIBATAKBggqhkjOPQQDAjAdMRswGQYDVQQDDBJHcmFjZSBP" +
    "Q1NQIFRlc3QgQ0EwHhcNMjcwMTAxMTYxNTIzWhcNMjcwMTAyMTYxNTIzWjAdMRsw" +
    "GQYDVQQDDBJHcmFjZSBPQ1NQIFRlc3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMB" +
    "BwNCAARIhDNHkTvnrbz3yx7U8NeUkrPXN1x59jThSL+OEgJOW0+gspNoFlnG73cU" +
    "zmLTnVPUMpauyizpLtpNPA+frOilo0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1Ud" +
    "DwEB/wQEAwIBBjAdBgNVHQ4EFgQUDkJcrdpmkqXXVWwC5ga0eq8R8TowCgYIKoZI" +
    "zj0EAwIDRwAwRAIgDd/9CL3SXhEn7s+77a42uFTkOMZgjbmFuETKTKsmw5ACIDvZ" +
    "egGZ8moFP3I2QXP0WR2PZkYOm9qir37uTnw4k4cW"

// ECDSA P-256 server leaf, CN=localhost, SAN DNS:localhost, serial 1001 (issued by CA)
const LEAF_B64 = "MIIBhzCCASygAwIBAgICEAEwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSR3JhY2Ug" +
    "T0NTUCBUZXN0IENBMCAXDTI3MDEwMTE2MTUyM1oYDzIwOTgwMzA5MTYxNTIzWjAU" +
    "MRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQc" +
    "7x4y6IKv0OGZyU7AI7yHlvpJMP5qk8EGnFxs+EhH0a3GvRKR8kJHrudvgz0x3jpY" +
    "okdf+FvlVciQEDaeMTSco2MwYTAJBgNVHRMEAjAAMBQGA1UdEQQNMAuCCWxvY2Fs" +
    "aG9zdDAdBgNVHQ4EFgQUuoOUkaYJ+uXFg6kAHPsZ0JN+sCMwHwYDVR0jBBgwFoAU" +
    "DkJcrdpmkqXXVWwC5ga0eq8R8TowCgYIKoZIzj0EAwIDSQAwRgIhALUZpxPPaWD6" +
    "0VNc4xPkup7hGIrDCkHl4Ny08qISSwZGAiEAkqWLE/m7Tr3rtwHxsijNEWCqHIbS" +
    "8fQ6pMZMoKIAIQY="

// ECDSA P-256 leaf with serial 9999 (unknown in OCSP index), issued by CA
const LEAF_UNKNOWN_B64 = "MIIBhzCCAS2gAwIBAgIDAJmZMAoGCCqGSM49BAMCMB0xGzAZBgNVBAMMEkdyYWNl" +
    "IE9DU1AgVGVzdCBDQTAgFw0yNzAxMDExNjE1MjNaGA8yMDk4MDMwOTE2MTUyM1ow" +
    "FDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE" +
    "HO8eMuiCr9DhmclOwCO8h5b6STD+apPBBpxcbPhIR9Gtxr0SkfJCR67nb4M9Md46" +
    "WKJHX/hb5VXIkBA2njE0nKNjMGEwCQYDVR0TBAIwADAUBgNVHREEDTALgglsb2Nh" +
    "bGhvc3QwHQYDVR0OBBYEFLqDlJGmCfrlxYOpABz7GdCTfrAjMB8GA1UdIwQYMBaA" +
    "FA5CXK3aZpKl11VsAuYGtHqvEfE6MAoGCCqGSM49BAMCA0gAMEUCIBk3xVw9ciFy" +
    "+ADk8+EhxJ6qd1GgAWgrHUJCdq73+/I9AiEAgH2sFq5HdI5POJAEZsnEywIRazPv" +
    "ET+MMVYpvVlegXM="

// ECDSA P-256 leaf with serial 0x80 (+128, DER 02 02 00 80), issued by CA
const LEAF_128_B64 = "MIIBhjCCASygAwIBAgICAIAwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSR3JhY2Ug" +
    "T0NTUCBUZXN0IENBMCAXDTI3MDEwMTE2MTUyM1oYDzIwOTgwMzA5MTYxNTIzWjAU" +
    "MRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQc" +
    "7x4y6IKv0OGZyU7AI7yHlvpJMP5qk8EGnFxs+EhH0a3GvRKR8kJHrudvgz0x3jpY" +
    "okdf+FvlVciQEDaeMTSco2MwYTAJBgNVHRMEAjAAMBQGA1UdEQQNMAuCCWxvY2Fs" +
    "aG9zdDAdBgNVHQ4EFgQUuoOUkaYJ+uXFg6kAHPsZ0JN+sCMwHwYDVR0jBBgwFoAU" +
    "DkJcrdpmkqXXVWwC5ga0eq8R8TowCgYIKoZIzj0EAwIDSAAwRQIgbHi9Upzv92Wc" +
    "WiFzQ3Ikdy802WTMbGIauU5SLKPd2NwCIQCv9eL/My+YGW5ykPcyk/088a77TZ42" +
    "Zuw2OW4PO8YCRg=="

// SEC1 EC P-256 private key matching LEAF_B64 / LEAF_UNKNOWN_B64 / LEAF_128_B64
const LEAF_KEY_B64 = "MHcCAQEEIKzMUGBE6iqzrBLWanyl5SBQyZ9HtzHacr7/VlOVCXkfoAoGCCqGSM49" +
    "AwEHoUQDQgAEHO8eMuiCr9DhmclOwCO8h5b6STD+apPBBpxcbPhIR9Gtxr0SkfJC" +
    "R67nb4M9Md46WKJHX/hb5VXIkBA2njE0nA=="

// Delegated OCSP responder certificate, EKU=id-kp-OCSPSigning, serial 2002 (issued by CA)
const RESP_B64 = "MIIBjzCCATagAwIBAgICIAIwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSR3JhY2Ug" +
    "T0NTUCBUZXN0IENBMCAXDTI3MDEwMTE2MTUyM1oYDzIwOTgwMzA5MTYxNTIzWjAf" +
    "MR0wGwYDVQQDDBRHcmFjZSBPQ1NQIFJlc3BvbmRlcjBZMBMGByqGSM49AgEGCCqG" +
    "SM49AwEHA0IABHo0T7D2ie69V2icf+m1VE5P2bNdjnsw4MI4CrzFxISrriVK2ZVQ" +
    "4snqtjtj3IuvnZ2Ix3O8eWgDFIjseCfSvW2jYjBgMAkGA1UdEwQCMAAwEwYDVR0l" +
    "BAwwCgYIKwYBBQUHAwkwHQYDVR0OBBYEFHINP0h1ND1a/wj5RhAR7yPcgaiUMB8G" +
    "A1UdIwQYMBaAFA5CXK3aZpKl11VsAuYGtHqvEfE6MAoGCCqGSM49BAMCA0cAMEQC" +
    "ICp5fhV3VBmQjiEO5HFONKsaj2CKUyOKAdC9x3bNikOBAiAE6qEV4l2iASaujb+g" +
    "qpPuoFnGPHeha+N9SMIM57pTMQ=="

// RFC 6960 BasicOCSPResponse, delegated responder (byName), SHA-1 CertID, ECDSA-SHA256, good
const OCSP_GOOD_B64 = "MIIC0goBAKCCAsswggLHBgkrBgEFBQcwAQEEggK4MIICtDCBwKEhMB8xHTAbBgNV" +
    "BAMMFEdyYWNlIE9DU1AgUmVzcG9uZGVyGA8yMDI3MDEwMTE2MTUyNVowZTBjMDsw" +
    "CQYFKw4DAhoFAAQU/RGPD8UtZOiCCbrpLpdnHoT+4rgEFA5CXK3aZpKl11VsAuYG" +
    "tHqvEfE6AgIQAYAAGA8yMDI3MDEwMTE2MTUyNVqgERgPMjA5NTA2MTMxNjE1MjVa" +
    "oSMwITAfBgkrBgEFBQcwAQIEEgQQrQAAOIvKEcQSDeMWaPIy/zAKBggqhkjOPQQD" +
    "AgNIADBFAiAOcO3B7X+YEUtvJ9reUfHu6nsmIBuBunS7Myemt3fE2wIhAPC9alu8" +
    "EFgbMr7O3dBpprq13cvDZDwoNhFoUuuUTutNoIIBlzCCAZMwggGPMIIBNqADAgEC" +
    "AgIgAjAKBggqhkjOPQQDAjAdMRswGQYDVQQDDBJHcmFjZSBPQ1NQIFRlc3QgQ0Ew" +
    "IBcNMjcwMTAxMTYxNTIzWhgPMjA5ODAzMDkxNjE1MjNaMB8xHTAbBgNVBAMMFEdy" +
    "YWNlIE9DU1AgUmVzcG9uZGVyMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEejRP" +
    "sPaJ7r1XaJx/6bVUTk/Zs12OezDgwjgKvMXEhKuuJUrZlVDiyeq2O2Pci6+dnYjH" +
    "c7x5aAMUiOx4J9K9baNiMGAwCQYDVR0TBAIwADATBgNVHSUEDDAKBggrBgEFBQcD" +
    "CTAdBgNVHQ4EFgQUcg0/SHU0PVr/CPlGEBHvI9yBqJQwHwYDVR0jBBgwFoAUDkJc" +
    "rdpmkqXXVWwC5ga0eq8R8TowCgYIKoZIzj0EAwIDRwAwRAIgKnl+FXdUGZCOIQ7k" +
    "cU40qxqPYIpTI4oB0L3Hds2KQ4ECIATqoRXiXaIBJq6Nv6Cqk+6gWcY8d6Fr431I" +
    "wgznulMx"

// RFC 6960 response signed directly by the issuing CA (no certs field), byName = CA, good
const OCSP_GOOD_CA_B64 = "MIIBNgoBAKCCAS8wggErBgkrBgEFBQcwAQEEggEcMIIBGDCBvqEfMB0xGzAZBgNV" +
    "BAMMEkdyYWNlIE9DU1AgVGVzdCBDQRgPMjAyNzAxMDExNjE1MjVaMGUwYzA7MAkG" +
    "BSsOAwIaBQAEFP0Rjw/FLWToggm66S6XZx6E/uK4BBQOQlyt2maSpddVbALmBrR6" +
    "rxHxOgICEAGAABgPMjAyNzAxMDExNjE1MjVaoBEYDzIwOTUwNjEzMTYxNTI1WqEj" +
    "MCEwHwYJKwYBBQUHMAECBBIEEK0AADiLyhHEEg3jFmjyMv8wCgYIKoZIzj0EAwID" +
    "SQAwRgIhANbk05RUyNK8JzNKBDG9eJsEgUH7iFVLux7hjBgeFFt5AiEAgmMxaAMD" +
    "2KLCAEVlHC1sXqkRRsdv2heLnpgt72HuD5Y="

// RFC 6960 response with byKey responderID (SHA-1 of responder subjectPublicKey), good
const OCSP_GOOD_KEYID_B64 = "MIICxgoBAKCCAr8wggK7BgkrBgEFBQcwAQEEggKsMIICqDCBtaIWBBRyDT9IdTQ9" +
    "Wv8I+UYQEe8j3IGolBgPMjAyNzAxMDExNjE1MjVaMGUwYzA7MAkGBSsOAwIaBQAE" +
    "FP0Rjw/FLWToggm66S6XZx6E/uK4BBQOQlyt2maSpddVbALmBrR6rxHxOgICEAGA" +
    "ABgPMjAyNzAxMDExNjE1MjVaoBEYDzIwOTUwNjEzMTYxNTI1WqEjMCEwHwYJKwYB" +
    "BQUHMAECBBIEEK0AADiLyhHEEg3jFmjyMv8wCgYIKoZIzj0EAwIDRwAwRAIgBiXb" +
    "CHpVcUIwyGNPgRwnBnTuS8VsFjH0mV4/LYiOTGkCICHEU5JkCUYaDqHQn3rglkk9" +
    "YdLBDBKOIPa6gNFtOSMNoIIBlzCCAZMwggGPMIIBNqADAgECAgIgAjAKBggqhkjO" +
    "PQQDAjAdMRswGQYDVQQDDBJHcmFjZSBPQ1NQIFRlc3QgQ0EwIBcNMjcwMTAxMTYx" +
    "NTIzWhgPMjA5ODAzMDkxNjE1MjNaMB8xHTAbBgNVBAMMFEdyYWNlIE9DU1AgUmVz" +
    "cG9uZGVyMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEejRPsPaJ7r1XaJx/6bVU" +
    "Tk/Zs12OezDgwjgKvMXEhKuuJUrZlVDiyeq2O2Pci6+dnYjHc7x5aAMUiOx4J9K9" +
    "baNiMGAwCQYDVR0TBAIwADATBgNVHSUEDDAKBggrBgEFBQcDCTAdBgNVHQ4EFgQU" +
    "cg0/SHU0PVr/CPlGEBHvI9yBqJQwHwYDVR0jBBgwFoAUDkJcrdpmkqXXVWwC5ga0" +
    "eq8R8TowCgYIKoZIzj0EAwIDRwAwRAIgKnl+FXdUGZCOIQ7kcU40qxqPYIpTI4oB" +
    "0L3Hds2KQ4ECIATqoRXiXaIBJq6Nv6Cqk+6gWcY8d6Fr431IwgznulMx"

// RFC 6960 response with SHA-256 CertID hash algorithm, good
const OCSP_SHA256_B64 = "MIIC7woBAKCCAugwggLkBgkrBgEFBQcwAQEEggLVMIIC0TCB3aEhMB8xHTAbBgNV" +
    "BAMMFEdyYWNlIE9DU1AgUmVzcG9uZGVyGA8yMDI3MDEwMTE2MTUyNVowgYEwfzBX" +
    "MA0GCWCGSAFlAwQCAQUABCDWmeKphPV8VR1e063EeSKNhM/7eXzOBOq71Q0tH7SL" +
    "UQQgAKEl5AsKNZzuA1l+36ONWBU074X0EHJN5sY6adtrHZQCAhABgAAYDzIwMjcw" +
    "MTAxMTYxNTI1WqARGA8yMDk1MDYxMzE2MTUyNVqhIzAhMB8GCSsGAQUFBzABAgQS" +
    "BBCDEcESAPj9a0EcNvViIlirMAoGCCqGSM49BAMCA0gAMEUCIQDdlfbknililnwk" +
    "GrMOwmVpwiLIbrCnZFT0Ypj0+aYULgIgcyfGgt46AvpKrU/pZUv3ooQuZcH6MMsw" +
    "nx445cyDqUWgggGXMIIBkzCCAY8wggE2oAMCAQICAiACMAoGCCqGSM49BAMCMB0x" +
    "GzAZBgNVBAMMEkdyYWNlIE9DU1AgVGVzdCBDQTAgFw0yNzAxMDExNjE1MjNaGA8y" +
    "MDk4MDMwOTE2MTUyM1owHzEdMBsGA1UEAwwUR3JhY2UgT0NTUCBSZXNwb25kZXIw" +
    "WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAR6NE+w9onuvVdonH/ptVROT9mzXY57" +
    "MODCOAq8xcSEq64lStmVUOLJ6rY7Y9yLr52diMdzvHloAxSI7Hgn0r1to2IwYDAJ" +
    "BgNVHRMEAjAAMBMGA1UdJQQMMAoGCCsGAQUFBwMJMB0GA1UdDgQWBBRyDT9IdTQ9" +
    "Wv8I+UYQEe8j3IGolDAfBgNVHSMEGDAWgBQOQlyt2maSpddVbALmBrR6rxHxOjAK" +
    "BggqhkjOPQQDAgNHADBEAiAqeX4Vd1QZkI4hDuRxTjSrGo9gilMjigHQvcd2zYpD" +
    "gQIgBOqhFeJdogEmro2/oKqT7qBZxjx3oWvjfUjCDOe6UzE="

// RFC 6960 response with certStatus = revoked (reason keyCompromise)
const OCSP_REVOKED_B64 = "MIIC6AoBAKCCAuEwggLdBgkrBgEFBQcwAQEEggLOMIICyjCB1qEhMB8xHTAbBgNV" +
    "BAMMFEdyYWNlIE9DU1AgUmVzcG9uZGVyGA8yMDI3MDEwMTE2MTUyNVowezB5MDsw" +
    "CQYFKw4DAhoFAAQU/RGPD8UtZOiCCbrpLpdnHoT+4rgEFA5CXK3aZpKl11VsAuYG" +
    "tHqvEfE6AgIQAaEWGA8yMDI3MDEwMTA4MDAwMFqgAwoBARgPMjAyNzAxMDExNjE1" +
    "MjVaoBEYDzIwOTUwNjEzMTYxNTI1WqEjMCEwHwYJKwYBBQUHMAECBBIEEK0AADiL" +
    "yhHEEg3jFmjyMv8wCgYIKoZIzj0EAwIDSAAwRQIhAO9uxqt2omu0jD+Mzqn6NqFz" +
    "u7mERCpE49jOudrbU9P+AiBlRrkx2bRabVp0hIyqwVigkjXFU7ON9YoHX4MXdqnM" +
    "eKCCAZcwggGTMIIBjzCCATagAwIBAgICIAIwCgYIKoZIzj0EAwIwHTEbMBkGA1UE" +
    "AwwSR3JhY2UgT0NTUCBUZXN0IENBMCAXDTI3MDEwMTE2MTUyM1oYDzIwOTgwMzA5" +
    "MTYxNTIzWjAfMR0wGwYDVQQDDBRHcmFjZSBPQ1NQIFJlc3BvbmRlcjBZMBMGByqG" +
    "SM49AgEGCCqGSM49AwEHA0IABHo0T7D2ie69V2icf+m1VE5P2bNdjnsw4MI4CrzF" +
    "xISrriVK2ZVQ4snqtjtj3IuvnZ2Ix3O8eWgDFIjseCfSvW2jYjBgMAkGA1UdEwQC" +
    "MAAwEwYDVR0lBAwwCgYIKwYBBQUHAwkwHQYDVR0OBBYEFHINP0h1ND1a/wj5RhAR" +
    "7yPcgaiUMB8GA1UdIwQYMBaAFA5CXK3aZpKl11VsAuYGtHqvEfE6MAoGCCqGSM49" +
    "BAMCA0cAMEQCICp5fhV3VBmQjiEO5HFONKsaj2CKUyOKAdC9x3bNikOBAiAE6qEV" +
    "4l2iASaujb+gqpPuoFnGPHeha+N9SMIM57pTMQ=="

// RFC 6960 response with certStatus = unknown (serial 9999 not in CA index)
const OCSP_UNKNOWN_B64 = "MIIC0woBAKCCAswwggLIBgkrBgEFBQcwAQEEggK5MIICtTCBwaEhMB8xHTAbBgNV" +
    "BAMMFEdyYWNlIE9DU1AgUmVzcG9uZGVyGA8yMDI3MDEwMTE2MTUyNVowZjBkMDww" +
    "CQYFKw4DAhoFAAQU/RGPD8UtZOiCCbrpLpdnHoT+4rgEFA5CXK3aZpKl11VsAuYG" +
    "tHqvEfE6AgMAmZmCABgPMjAyNzAxMDExNjE1MjVaoBEYDzIwOTUwNjEzMTYxNTI1" +
    "WqEjMCEwHwYJKwYBBQUHMAECBBIEEGBPaDdfpADYyI/2XEjynsowCgYIKoZIzj0E" +
    "AwIDSAAwRQIgVQ4KxkAQTUk6/VduC/kYaz+LghCYKIjmtcOrc7oC8boCIQD1F7ly" +
    "R7u7i6NFxqUKwoa2/kkk/kvv7093UJat3CZ4JKCCAZcwggGTMIIBjzCCATagAwIB" +
    "AgICIAIwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSR3JhY2UgT0NTUCBUZXN0IENB" +
    "MCAXDTI3MDEwMTE2MTUyM1oYDzIwOTgwMzA5MTYxNTIzWjAfMR0wGwYDVQQDDBRH" +
    "cmFjZSBPQ1NQIFJlc3BvbmRlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABHo0" +
    "T7D2ie69V2icf+m1VE5P2bNdjnsw4MI4CrzFxISrriVK2ZVQ4snqtjtj3IuvnZ2I" +
    "x3O8eWgDFIjseCfSvW2jYjBgMAkGA1UdEwQCMAAwEwYDVR0lBAwwCgYIKwYBBQUH" +
    "AwkwHQYDVR0OBBYEFHINP0h1ND1a/wj5RhAR7yPcgaiUMB8GA1UdIwQYMBaAFA5C" +
    "XK3aZpKl11VsAuYGtHqvEfE6MAoGCCqGSM49BAMCA0cAMEQCICp5fhV3VBmQjiEO" +
    "5HFONKsaj2CKUyOKAdC9x3bNikOBAiAE6qEV4l2iASaujb+gqpPuoFnGPHeha+N9" +
    "SMIM57pTMQ=="

// RFC 6960 response with corrupted ECDSA signature (`openssl ocsp -badsig`)
const OCSP_BADSIG_B64 = "MIIC0goBAKCCAsswggLHBgkrBgEFBQcwAQEEggK4MIICtDCBwKEhMB8xHTAbBgNV" +
    "BAMMFEdyYWNlIE9DU1AgUmVzcG9uZGVyGA8yMDI3MDEwMTE2MTUyNVowZTBjMDsw" +
    "CQYFKw4DAhoFAAQU/RGPD8UtZOiCCbrpLpdnHoT+4rgEFA5CXK3aZpKl11VsAuYG" +
    "tHqvEfE6AgIQAYAAGA8yMDI3MDEwMTE2MTUyNVqgERgPMjA5NTA2MTMxNjE1MjVa" +
    "oSMwITAfBgkrBgEFBQcwAQIEEgQQrQAAOIvKEcQSDeMWaPIy/zAKBggqhkjOPQQD" +
    "AgNIADBFAiBSFLCi0694LOC+FlwoesnVlteno5SdwPwU+Z59CiMKDQIhALQ8IvIl" +
    "yW59X37eMjZ533TAn+LbO3xvnQF75QN0m+oKoIIBlzCCAZMwggGPMIIBNqADAgEC" +
    "AgIgAjAKBggqhkjOPQQDAjAdMRswGQYDVQQDDBJHcmFjZSBPQ1NQIFRlc3QgQ0Ew" +
    "IBcNMjcwMTAxMTYxNTIzWhgPMjA5ODAzMDkxNjE1MjNaMB8xHTAbBgNVBAMMFEdy" +
    "YWNlIE9DU1AgUmVzcG9uZGVyMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEejRP" +
    "sPaJ7r1XaJx/6bVUTk/Zs12OezDgwjgKvMXEhKuuJUrZlVDiyeq2O2Pci6+dnYjH" +
    "c7x5aAMUiOx4J9K9baNiMGAwCQYDVR0TBAIwADATBgNVHSUEDDAKBggrBgEFBQcD" +
    "CTAdBgNVHQ4EFgQUcg0/SHU0PVr/CPlGEBHvI9yBqJQwHwYDVR0jBBgwFoAUDkJc" +
    "rdpmkqXXVWwC5ga0eq8R8TowCgYIKoZIzj0EAwIDRwAwRAIgKnl+FXdUGZCOIQ7k" +
    "cU40qxqPYIpTI4oB0L3Hds2KQ4ECIATqoRXiXaIBJq6Nv6Cqk+6gWcY8d6Fr431I" +
    "wgznulMx"

// RFC 6960 response with ecdsa-with-SHA1 signature algorithm (explicitly unsupported)
const OCSP_SHA1SIG_B64 = "MIIC0AoBAKCCAskwggLFBgkrBgEFBQcwAQEEggK2MIICsjCBwKEhMB8xHTAbBgNV" +
    "BAMMFEdyYWNlIE9DU1AgUmVzcG9uZGVyGA8yMDI3MDEwMTE2MTUyNVowZTBjMDsw" +
    "CQYFKw4DAhoFAAQU/RGPD8UtZOiCCbrpLpdnHoT+4rgEFA5CXK3aZpKl11VsAuYG" +
    "tHqvEfE6AgIQAYAAGA8yMDI3MDEwMTE2MTUyNVqgERgPMjA5NTA2MTMxNjE1MjVa" +
    "oSMwITAfBgkrBgEFBQcwAQIEEgQQrQAAOIvKEcQSDeMWaPIy/zAJBgcqhkjOPQQB" +
    "A0cAMEQCIBR8ugDocWu7BdUlpI9R4yI8/CPfUZG4LMbr+HNelUzoAiAKEmZOWXYj" +
    "9NpJfOV713Evu6vu6PDMTAm5FqGkBtvshaCCAZcwggGTMIIBjzCCATagAwIBAgIC" +
    "IAIwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSR3JhY2UgT0NTUCBUZXN0IENBMCAX" +
    "DTI3MDEwMTE2MTUyM1oYDzIwOTgwMzA5MTYxNTIzWjAfMR0wGwYDVQQDDBRHcmFj" +
    "ZSBPQ1NQIFJlc3BvbmRlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABHo0T7D2" +
    "ie69V2icf+m1VE5P2bNdjnsw4MI4CrzFxISrriVK2ZVQ4snqtjtj3IuvnZ2Ix3O8" +
    "eWgDFIjseCfSvW2jYjBgMAkGA1UdEwQCMAAwEwYDVR0lBAwwCgYIKwYBBQUHAwkw" +
    "HQYDVR0OBBYEFHINP0h1ND1a/wj5RhAR7yPcgaiUMB8GA1UdIwQYMBaAFA5CXK3a" +
    "ZpKl11VsAuYGtHqvEfE6MAoGCCqGSM49BAMCA0cAMEQCICp5fhV3VBmQjiEO5HFO" +
    "NKsaj2CKUyOKAdC9x3bNikOBAiAE6qEV4l2iASaujb+gqpPuoFnGPHeha+N9SMIM" +
    "57pTMQ=="

// RFC 6960 response signed by a CA-issued responder WITHOUT id-kp-OCSPSigning EKU
const OCSP_NOEKU_B64 = "MIICiwoBAKCCAoQwggKABgkrBgEFBQcwAQEEggJxMIICbTCBvKEdMBsxGTAXBgNV" +
    "BAMMEEdyYWNlIE9DU1AgTm9FS1UYDzIwMjcwMTAxMTYxNTI1WjBlMGMwOzAJBgUr" +
    "DgMCGgUABBT9EY8PxS1k6IIJuukul2cehP7iuAQUDkJcrdpmkqXXVWwC5ga0eq8R" +
    "8ToCAhABgAAYDzIwMjcwMTAxMTYxNTI1WqARGA8yMDk1MDYxMzE2MTUyNVqhIzAh" +
    "MB8GCSsGAQUFBzABAgQSBBCtAAA4i8oRxBIN4xZo8jL/MAoGCCqGSM49BAMCA0gA" +
    "MEUCIBy0I/IBtZ6m6+e3+4f4zwCVKfH+FonuP2f7u6d9X/uiAiEAjYTkVSB2Iykh" +
    "0CvMu0iL8u94j7/ubIoD7OFA8nMWRD2gggFUMIIBUDCCAUwwgfKgAwIBAgICIAQw" +
    "CgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSR3JhY2UgT0NTUCBUZXN0IENBMCAXDTI3" +
    "MDEwMTE2MTUyM1oYDzIwOTgwMzA5MTYxNTIzWjAbMRkwFwYDVQQDDBBHcmFjZSBP" +
    "Q1NQIE5vRUtVMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEQQ+/WRqACkfx2vUK" +
    "peMlA6/GgpIHDl4i0C4YBO4d2Jfex9F99YQzBIR/lXBercklEQNX16jKFdcnlsWo" +
    "vtqCj6MiMCAwCQYDVR0TBAIwADATBgNVHSUEDDAKBggrBgEFBQcDATAKBggqhkjO" +
    "PQQDAgNJADBGAiEA4QHvcIRM0T0Md3DoOfG2sTDwx2W0/GJXO0hBmTFD9HsCIQD3" +
    "bKwIdz94b4jRhLSPHahHHjvMBsWJLGbs1VzlFMeLyw=="

// CA-signed OCSP response with an unrecognized critical: TRUE responseExtension
const OCSP_CRIT_RESP_EXT_B64 = "MIIBKAoBAKCCASEwggEdBgkrBgEFBQcwAQEEggEOMIIBCjCBsaEfMB0xGzAZBgNV" +
    "BAMMEkdyYWNlIE9DU1AgVGVzdCBDQRgPMjAyNzAxMDExNjE1MjVaMGUwYzA7MAkG" +
    "BSsOAwIaBQAEFP0Rjw/FLWToggm66S6XZx6E/uK4BBQOQlyt2maSpddVbALmBrR6" +
    "rxHxOgICEAGAABgPMjAyNzAxMDExNjE1MjVaoBEYDzIwOTUwNjEzMTYxNTI1WqEW" +
    "MBQwEgYJKwYBBQUHMAEJAQH/BAIFADAKBggqhkjOPQQDAgNIADBFAiAL33jK/O38" +
    "+JQ4C2SGA0yCvDk7zfvj4G3bz5zngxcI0QIhAJ2Vi11BVBGTslBNVuNv9mARp+ig" +
    "uZNogKvvlN7yENXD"

// CA-signed OCSP response with an unrecognized critical: TRUE singleExtension
const OCSP_CRIT_SINGLE_EXT_B64 = "MIIBKAoBAKCCASEwggEdBgkrBgEFBQcwAQEEggEOMIIBCjCBsaEfMB0xGzAZBgNV" +
    "BAMMEkdyYWNlIE9DU1AgVGVzdCBDQRgPMjAyNzAxMDExNjE1MjVaMH0wezA7MAkG" +
    "BSsOAwIaBQAEFP0Rjw/FLWToggm66S6XZx6E/uK4BBQOQlyt2maSpddVbALmBrR6" +
    "rxHxOgICEAGAABgPMjAyNzAxMDExNjE1MjVaoBEYDzIwOTUwNjEzMTYxNTI1WqEW" +
    "MBQwEgYJKwYBBQUHMAEJAQH/BAIFADAKBggqhkjOPQQDAgNIADBFAiBAo9zM6h/B" +
    "V+8k6JX0obaJ+sDSDLM8Gl0OfqScGxMLdQIhAPfVrDLSfgayU5Lq4Pe75T9Jot/0" +
    "FpZuh4JTIq2I43eX"

// CA-signed OCSP response for positive serial +128 (DER 02 02 00 80)
const OCSP_POS_128_B64 = "MIIBDwoBAKCCAQgwggEEBgkrBgEFBQcwAQEEgfYwgfMwgZmhHzAdMRswGQYDVQQD" +
    "DBJHcmFjZSBPQ1NQIFRlc3QgQ0EYDzIwMjcwMTAxMTYxNTI1WjBlMGMwOzAJBgUr" +
    "DgMCGgUABBT9EY8PxS1k6IIJuukul2cehP7iuAQUDkJcrdpmkqXXVWwC5ga0eq8R" +
    "8ToCAgCAgAAYDzIwMjcwMTAxMTYxNTI1WqARGA8yMDk1MDYxMzE2MTUyNVowCgYI" +
    "KoZIzj0EAwIDSQAwRgIhAKC/msuBJiFnaLnrK8tqRY2WazG/C9sOkcOmqezGUrZH" +
    "AiEA4KOrKHWLqNivSsGiVLyXkujYtFgGEx2kqdpH0h24D/k="

// CA-signed OCSP response with negative DER serial -128 (DER 02 01 80)
const OCSP_NEG_128_B64 = "MIIBDQoBAKCCAQYwggECBgkrBgEFBQcwAQEEgfQwgfEwgZihHzAdMRswGQYDVQQD" +
    "DBJHcmFjZSBPQ1NQIFRlc3QgQ0EYDzIwMjcwMTAxMTYxNTI1WjBkMGIwOjAJBgUr" +
    "DgMCGgUABBT9EY8PxS1k6IIJuukul2cehP7iuAQUDkJcrdpmkqXXVWwC5ga0eq8R" +
    "8ToCAYCAABgPMjAyNzAxMDExNjE1MjVaoBEYDzIwOTUwNjEzMTYxNTI1WjAKBggq" +
    "hkjOPQQDAgNIADBFAiBZuMXJvAy0XnwhS7eUD/S8K3OHsYK5KsZYyRNI0G8IDwIh" +
    "ANFRo2x7sL0s23CoJu4gSAXClJrwTwcLbchxUZg0+DD8"

// Helper to wrap `body` with an ASN.1 DER tag and length (supports up to 64 KiB)
fn der_tlv(tag: i64, body: Bytes) -> Bytes {
    let n = body.len()
    var out = Bytes.with_capacity(n + 5)
    out.push(tag)
    if n < 0x80 {
        out.push(n)
    } else if n < 0x100 {
        out.push(0x81)
        out.push(n)
    } else {
        out.push(0x82)
        out.push((n >> 8) & 0xff)
        out.push(n & 0xff)
    }
    out.push_bytes(body)
    out
}

// Re-wraps the valid CA-signed BasicOCSPResponse body from OCSP_GOOD_CA_B64 with `n_certs`
// copies of RESP_B64 inside BasicOCSPResponse.certs [0] to exercise the DoS cert-count cap.
fn build_ocsp_with_certs(n_certs: i64) -> Bytes {
    let base = der(OCSP_GOOD_CA_B64)
    // Locate inner BasicOCSPResponse SEQUENCE inside ResponseBytes OCTET STRING (after OID ..300101)
    let oid = enc.hex_decode("06092b0601050507300101")
    let off = find_bytes(base, oid)
    assert(off >= 0, "locate basic OCSP OID")
    var p = off + oid.len()
    assert(base[p] == 0x04, "ResponseBytes response OCTET STRING")
    p += 1
    if (base[p] & 0x80) != 0 { p += 1 + (base[p] & 0x7f) } else { p += 1 }
    assert(base[p] == 0x30, "BasicOCSPResponse SEQUENCE")
    p += 1
    var blen: i64 = 0
    if (base[p] & 0x80) != 0 {
        let nb = base[p] & 0x7f
        p += 1
        var k: i64 = 0
        while k < nb { blen = (blen << 8) | base[p + k]; k += 1 }
        p += nb
    } else {
        blen = base[p]
        p += 1
    }
    let resp_der = der(RESP_B64)
    var certs_seq_body = Bytes.with_capacity(resp_der.len() * n_certs)
    var i: i64 = 0
    while i < n_certs { certs_seq_body.push_bytes(resp_der); i += 1 }
    var basic_body = Bytes.with_capacity(blen + certs_seq_body.len() + 16)
    basic_body.push_bytes_slice(base, p, blen)
    basic_body.push_bytes(der_tlv(0xa0, der_tlv(0x30, certs_seq_body)))
    let basic = der_tlv(0x30, basic_body)
    var rb_body = Bytes.with_capacity(oid.len() + basic.len() + 8)
    rb_body.push_bytes(oid)
    rb_body.push_bytes(der_tlv(0x04, basic))
    var top_body = Bytes.with_capacity(rb_body.len() + 16)
    top_body.push_bytes(enc.hex_decode("0a0100"))
    top_body.push_bytes(der_tlv(0xa0, der_tlv(0x30, rb_body)))
    der_tlv(0x30, top_body)
}

// OCSP response with trailing DER TLV inside ResponseBytes
const OCSP_TRAIL_RB_B64 = "MIIBEQoBAKCCAQowggEGBgkrBgEFBQcwAQEEgfYwgfMwgZmhHzAdMRswGQYDVQQD" +
    "DBJHcmFjZSBPQ1NQIFRlc3QgQ0EYDzIwMjcwMTAxMTYxNTI1WjBlMGMwOzAJBgUr" +
    "DgMCGgUABBT9EY8PxS1k6IIJuukul2cehP7iuAQUDkJcrdpmkqXXVWwC5ga0eq8R" +
    "8ToCAhABgAAYDzIwMjcwMTAxMTYxNTI1WqARGA8yMDk1MDYxMzE2MTUyNVowCgYI" +
    "KoZIzj0EAwIDSQAwRgIhALLxjotXMC07eYqNGDvD/j/pLnWt5Os9+LSRxbPLu1Ob" +
    "AiEAvd8IyFpatBR6sRC6CnNB1Hnm4c6e2wT8qQcS+4GVnvwFAA=="

// OCSP response with trailing DER TLV inside version [0]
const OCSP_TRAIL_VER_B64 = "MIIBFgoBAKCCAQ8wggELBgkrBgEFBQcwAQEEgf0wgfowgaCgBQIBAAUAoR8wHTEb" +
    "MBkGA1UEAwwSR3JhY2UgT0NTUCBUZXN0IENBGA8yMDI3MDEwMTE2MTUyNVowZTBj" +
    "MDswCQYFKw4DAhoFAAQU/RGPD8UtZOiCCbrpLpdnHoT+4rgEFA5CXK3aZpKl11Vs" +
    "AuYGtHqvEfE6AgIQAYAAGA8yMDI3MDEwMTE2MTUyNVqgERgPMjA5NTA2MTMxNjE1" +
    "MjVaMAoGCCqGSM49BAMCA0kAMEYCIQDtWAfyNoNxzbaUK1K5ZLo0zZy/DMLUNyoY" +
    "HKjKZtOLMQIhAMo5SPR7/ZETTc1tq6VJIakNDi+EGcJC3sUWo5NCk6KI"

// OCSP response with trailing DER TLV inside responderID byName [1]
const OCSP_TRAIL_RID_B64 = "MIIBEAoBAKCCAQkwggEFBgkrBgEFBQcwAQEEgfcwgfQwgZuhITAdMRswGQYDVQQD" +
    "DBJHcmFjZSBPQ1NQIFRlc3QgQ0EFABgPMjAyNzAxMDExNjE1MjVaMGUwYzA7MAkG" +
    "BSsOAwIaBQAEFP0Rjw/FLWToggm66S6XZx6E/uK4BBQOQlyt2maSpddVbALmBrR6" +
    "rxHxOgICEAGAABgPMjAyNzAxMDExNjE1MjVaoBEYDzIwOTUwNjEzMTYxNTI1WjAK" +
    "BggqhkjOPQQDAgNIADBFAiBNimWu32FOgyOEvzKtQab63xEm0ZAlC/lUE5yLmaMR" +
    "ywIhAI40mfMh9zDdR/bzylol3FTcXjb4gqqG6kneSY+HJ4E3"

// OCSP response with trailing DER TLV inside nextUpdate [0]
const OCSP_TRAIL_NU_B64 = "MIIBDwoBAKCCAQgwggEEBgkrBgEFBQcwAQEEgfYwgfMwgZuhHzAdMRswGQYDVQQD" +
    "DBJHcmFjZSBPQ1NQIFRlc3QgQ0EYDzIwMjcwMTAxMTYxNTI1WjBnMGUwOzAJBgUr" +
    "DgMCGgUABBT9EY8PxS1k6IIJuukul2cehP7iuAQUDkJcrdpmkqXXVWwC5ga0eq8R" +
    "8ToCAhABgAAYDzIwMjcwMTAxMTYxNTI1WqATGA8yMDk1MDYxMzE2MTUyNVoFADAK" +
    "BggqhkjOPQQDAgNHADBEAiBWe8PwxRfxe/X0flN0viRKY/MdzqEaxvr0FZL0livf" +
    "rwIga3S0dKMqrSMvsZsa+V9Js/SCaC0M0lCrphy2q63uQ4o="

// OCSP response with non-NULL parameter in CertID.hashAlgorithm
const OCSP_BAD_HASH_PARAM_B64 = "MIIBEAoBAKCCAQkwggEFBgkrBgEFBQcwAQEEgfcwgfQwgZqhHzAdMRswGQYDVQQD" +
    "DBJHcmFjZSBPQ1NQIFRlc3QgQ0EYDzIwMjcwMTAxMTYxNTI1WjBmMGQwPDAKBgUr" +
    "DgMCGgIBAAQU/RGPD8UtZOiCCbrpLpdnHoT+4rgEFA5CXK3aZpKl11VsAuYGtHqv" +
    "EfE6AgIQAYAAGA8yMDI3MDEwMTE2MTUyNVqgERgPMjA5NTA2MTMxNjE1MjVaMAoG" +
    "CCqGSM49BAMCA0kAMEYCIQCkhqWQ5g4k2BTqb0MsrLhaK/yD3lDr7yaDAqh4alk/" +
    "owIhAITvrm/3XPMgWdNQeO+62cE3Gdkp1HJW+P5oYbbMAUD9"

// CA-signed OCSP response carrying long-lived CA cert inside BasicOCSPResponse.certs
const OCSP_CA_IN_CERTS_B64 = "MIICigoBAKCCAoMwggJ/BgkrBgEFBQcwAQEEggJwMIICbDCBmaEfMB0xGzAZBgNV" +
    "BAMMEkdyYWNlIE9DU1AgVGVzdCBDQRgPMjAyNzAxMDExNjE1MjVaMGUwYzA7MAkG" +
    "BSsOAwIaBQAEFP0Rjw/FLWToggm66S6XZx6E/uK4BBQOQlyt2maSpddVbALmBrR6" +
    "rxHxOgICEAGAABgPMjAyNzAxMDExNjE1MjVaoBEYDzIwOTUwNjEzMTYxNTI1WjAK" +
    "BggqhkjOPQQDAgNJADBGAiEAlTH/b5Eo2D6J/zyWgMf+QA0SCOJd1WGvrMa1kIwy" +
    "TI8CIQC2DgqFi//9DYzvF+qvK/Rb2r8wPEucdQWVtPRO2lie+6CCAXUwggFxMIIB" +
    "bTCCAROgAwIBAgIBATAKBggqhkjOPQQDAjAdMRswGQYDVQQDDBJHcmFjZSBPQ1NQ" +
    "IFRlc3QgQ0EwIBcNMjcwMTAxMTYxNTIzWhgPMjA5ODAzMDkxNjE1MjNaMB0xGzAZ" +
    "BgNVBAMMEkdyYWNlIE9DU1AgVGVzdCBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEH" +
    "A0IABEiEM0eRO+etvPfLHtTw15SSs9c3XHn2NOFIv44SAk5bT6Cyk2gWWcbvdxTO" +
    "YtOdU9Qylq7KLOku2k08D5+s6KWjQjBAMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0P" +
    "AQH/BAQDAgEGMB0GA1UdDgQWBBQOQlyt2maSpddVbALmBrR6rxHxOjAKBggqhkjO" +
    "PQQDAgNIADBFAiEAi/zglrh0E4zf1u5W70P6f/HXzhvPV3YiI0isavBv9CsCIChW" +
    "TFy31O50TX8SFnN/A/gkbE2jTeeQmMFxnsraY7cM"

// X.509 cert with impossible calendar date (Feb 30)
const CERT_BAD_DATE_B64 = "MIIBhzCCASygAwIBAgICEAEwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSR3JhY2Ug" +
    "T0NTUCBUZXN0IENBMCAXDTI3MDIzMDEyMDAwMFoYDzIwOTgwMzA5MTYxNTIzWjAU" +
    "MRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQc" +
    "7x4y6IKv0OGZyU7AI7yHlvpJMP5qk8EGnFxs+EhH0a3GvRKR8kJHrudvgz0x3jpY" +
    "okdf+FvlVciQEDaeMTSco2MwYTAJBgNVHRMEAjAAMBQGA1UdEQQNMAuCCWxvY2Fs" +
    "aG9zdDAdBgNVHQ4EFgQUuoOUkaYJ+uXFg6kAHPsZ0JN+sCMwHwYDVR0jBBgwFoAU" +
    "DkJcrdpmkqXXVWwC5ga0eq8R8TowCgYIKoZIzj0EAwIDSQAwRgIhALUZpxPPaWD6" +
    "0VNc4xPkup7hGIrDCkHl4Ny08qISSwZGAiEAkqWLE/m7Tr3rtwHxsijNEWCqHIbS" +
    "8fQ6pMZMoKIAIQY="

// X.509 cert with out-of-range hour (25)
const CERT_BAD_HOUR_B64 = "MIIBhzCCASygAwIBAgICEAEwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSR3JhY2Ug" +
    "T0NTUCBUZXN0IENBMCAXDTI3MDEwMTI1MDAwMFoYDzIwOTgwMzA5MTYxNTIzWjAU" +
    "MRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQc" +
    "7x4y6IKv0OGZyU7AI7yHlvpJMP5qk8EGnFxs+EhH0a3GvRKR8kJHrudvgz0x3jpY" +
    "okdf+FvlVciQEDaeMTSco2MwYTAJBgNVHRMEAjAAMBQGA1UdEQQNMAuCCWxvY2Fs" +
    "aG9zdDAdBgNVHQ4EFgQUuoOUkaYJ+uXFg6kAHPsZ0JN+sCMwHwYDVR0jBBgwFoAU" +
    "DkJcrdpmkqXXVWwC5ga0eq8R8TowCgYIKoZIzj0EAwIDSQAwRgIhALUZpxPPaWD6" +
    "0VNc4xPkup7hGIrDCkHl4Ny08qISSwZGAiEAkqWLE/m7Tr3rtwHxsijNEWCqHIbS" +
    "8fQ6pMZMoKIAIQY="

fn pem_wrap(label: str, b64: str) -> str {
    "-----BEGIN " + label + "-----\n" + b64 + "\n-----END " + label + "-----\n"
}

fn der(b64: str) -> Bytes { enc.base64_decode(b64) }

fn enc_runtime_sha1(b: Bytes) -> Bytes { crypto.sha1_raw(b) }

// Finds `needle` in `hay` and returns its byte offset, or -1.
fn find_bytes(hay: Bytes, needle: Bytes) -> i64 {
    var i: i64 = 0
    while i + needle.len() <= hay.len() {
        var j: i64 = 0
        while j < needle.len() && hay[i + j] == needle[j] { j += 1 }
        if j == needle.len() { return i }
        i += 1
    }
    -1
}

fn ocsp_check(b64: str, issuer: tls.X509Cert, subject: tls.X509Cert, now: i64) -> OcspResult {
    tls.verify_ocsp_response(der(b64), issuer, subject, now)
}

fn policy_is_none(p: RevocationPolicy) -> bool {
    match p { .None => true, .OCSPStapling => false }
}

fn policy_is_stapling(p: RevocationPolicy) -> bool {
    match p { .None => false, .OCSPStapling => true }
}

fn test_server() -> TlsServerConfig {
    TlsServerConfig.from_pem(
        pem_wrap("CERTIFICATE", LEAF_B64),
        pem_wrap("EC PRIVATE KEY", LEAF_KEY_B64),
        "",
    )
}

fn stapled_server(b64: str) -> TlsServerConfig {
    test_server().with_ocsp_staple(der(b64))
}

fn unknown_serial_server() -> TlsServerConfig {
    TlsServerConfig.from_pem(
        pem_wrap("CERTIFICATE", LEAF_UNKNOWN_B64),
        pem_wrap("EC PRIVATE KEY", LEAF_KEY_B64),
        "",
    ).with_ocsp_staple(der(OCSP_UNKNOWN_B64))
}

test "TlsConfig explicit revocation policy: .None default is zero-cost, .OCSPStapling is opt-in" {
    assert(policy_is_none(TlsConfig.default().revocation), "default must be .None")
    assert(policy_is_none(TlsConfig.with_ca(pem_wrap("CERTIFICATE", CA_B64), "").revocation), "with_ca default must be .None")
    assert(policy_is_none(TlsConfig.with_alpn("h2").revocation), "with_alpn default must be .None")
    assert(policy_is_none(TlsConfig.insecure().revocation), "insecure default must be .None")
    let stapled = TlsConfig.with_ca(pem_wrap("CERTIFICATE", CA_B64), "").with_revocation(RevocationPolicy.OCSPStapling)
    assert(policy_is_stapling(stapled.revocation), "with_revocation(.OCSPStapling)")
    assert(policy_is_stapling(stapled.copy().revocation), "TlsConfig.copy preserves policy")
    assert(policy_is_none(stapled.with_revocation(RevocationPolicy.None).revocation), "with_revocation(.None) restores default")

    // Oversized OCSP staple (> 65527 bytes) must invalidate server config rather than overflow u16 extension length
    let big = Bytes.zeroed(65528)
    assert(!test_server().with_ocsp_staple(big).is_valid(), "oversized OCSP staple must be rejected")
}

test "RFC 6960 OCSP vectors (OpenSSL): good, CA-signed, byKey, SHA-256, revoked, unknown, bad signature" {
    let ca = tls.parse_x509_pem(pem_wrap("CERTIFICATE", CA_B64))
    let leaf = tls.parse_x509_pem(pem_wrap("CERTIFICATE", LEAF_B64))
    let resp = tls.parse_x509_pem(pem_wrap("CERTIFICATE", RESP_B64))
    assert(ca.valid && ca.is_ca && ca.common_name == "Grace OCSP Test CA", "CA cert parsed")
    assert(leaf.valid && !leaf.is_ca && leaf.common_name == "localhost", "leaf cert parsed")
    assert(leaf.issuer_hash == ca.subject_hash, "leaf issued by CA")
    assert(resp.valid && resp.ocsp_signing && !resp.is_ca, "delegated responder has id-kp-OCSPSigning EKU")
    assert(!leaf.ocsp_signing, "leaf lacks id-kp-OCSPSigning")

    // RFC 6960 §4.1.1 CertID inputs: SHA-1(DN DER) and SHA-1(subjectPublicKey bits)
    assert(enc.hex_encode_bytes(enc_runtime_sha1(ca.subject_raw)) == "fd118f0fc52d64e88209bae92e97671e84fee2b8", "issuerNameHash input")
    assert(enc.hex_encode_bytes(enc_runtime_sha1(ca.pubkey_bits)) == "0e425cadda6692a5d7556c02e606b47aaf11f13a", "issuerKeyHash input")
    assert(enc.hex_encode_bytes(leaf.serial_raw) == "1001", "leaf serialNumber")

    let good = ocsp_check(OCSP_GOOD_B64, ca, leaf, NOW)
    assert(good.valid && good.status == 0 && good.err == "", "delegated byName good: " + good.err)
    assert(good.this_update == 1798820125 && good.next_update == 3958820125, "RFC 6960 thisUpdate/nextUpdate")
    assert(good.produced_at == 1798820125, "RFC 6960 producedAt")

    let ca_signed = ocsp_check(OCSP_GOOD_CA_B64, ca, leaf, NOW)
    assert(ca_signed.valid && ca_signed.status == 0, "issuer-signed good: " + ca_signed.err)

    let by_key = ocsp_check(OCSP_GOOD_KEYID_B64, ca, leaf, NOW)
    assert(by_key.valid && by_key.status == 0, "byKey responderID SHA-1 KeyHash: " + by_key.err)

    let sha256_id = ocsp_check(OCSP_SHA256_B64, ca, leaf, NOW)
    assert(sha256_id.valid && sha256_id.status == 0, "SHA-256 CertID hash: " + sha256_id.err)

    let revoked = ocsp_check(OCSP_REVOKED_B64, ca, leaf, NOW)
    assert(!revoked.valid && revoked.status == 1 && revoked.err == "ocsp_cert_revoked", "revoked rejected: " + revoked.err)

    let leaf_unknown = tls.parse_x509_pem(pem_wrap("CERTIFICATE", LEAF_UNKNOWN_B64))
    assert(leaf_unknown.valid && leaf_unknown.common_name == "localhost", "unknown-serial leaf parsed")
    let unknown = ocsp_check(OCSP_UNKNOWN_B64, ca, leaf_unknown, NOW)
    assert(!unknown.valid && unknown.status == 2 && unknown.err == "ocsp_cert_unknown", "unknown rejected: " + unknown.err)
    assert(ocsp_check(OCSP_UNKNOWN_B64, ca, leaf, NOW).err == "ocsp_no_matching_cert_id", "CertID not covering leaf rejected")

    let bad_sig = ocsp_check(OCSP_BADSIG_B64, ca, leaf, NOW)
    assert(!bad_sig.valid && bad_sig.err == "ocsp_bad_signature", "bad signature rejected: " + bad_sig.err)

    let expired = ocsp_check(OCSP_GOOD_B64, ca, leaf, LATER_NOW)
    assert(!expired.valid && expired.status == 0 && expired.err == "ocsp_expired", "expired rejected: " + expired.err)

    let early = ocsp_check(OCSP_GOOD_B64, ca, leaf, EARLIER_NOW)
    assert(!early.valid && early.err == "ocsp_not_yet_valid", "not-yet-valid rejected: " + early.err)
}

test "RFC 6960 strict fail-closed parsing: status, responseType, CertID, DER, responder binding" {
    let ca = tls.parse_x509_pem(pem_wrap("CERTIFICATE", CA_B64))
    let ca_short = tls.parse_x509_pem(pem_wrap("CERTIFICATE", CA_SHORT_B64))
    let leaf = tls.parse_x509_pem(pem_wrap("CERTIFICATE", LEAF_B64))
    let leaf_128 = tls.parse_x509_pem(pem_wrap("CERTIFICATE", LEAF_128_B64))
    let resp = tls.parse_x509_pem(pem_wrap("CERTIFICATE", RESP_B64))
    let good = der(OCSP_GOOD_B64)

    // Empty / truncated DER & non-positive verification timestamp
    assert(ocsp_check("", ca, leaf, NOW).err == "ocsp_malformed_response", "empty OCSP DER")
    assert(ocsp_check(OCSP_GOOD_B64.slice(0, 16), ca, leaf, NOW).err == "ocsp_malformed_response", "truncated OCSP DER")
    assert(tls.verify_ocsp_response(good, ca, leaf, 0).err == "ocsp_bad_time", "now == 0 fails closed")
    assert(tls.verify_ocsp_response(good, ca, leaf, -1).err == "ocsp_bad_time", "now < 0 fails closed")

    // Invalid calendar dates / times in X.509 certificates must fail parsing rather than leave not_before <= 0
    assert(!tls.parse_x509(der(CERT_BAD_DATE_B64)).valid, "Feb 30 X.509 cert rejected")
    assert(!tls.parse_x509(der(CERT_BAD_HOUR_B64)).valid, "hour 25 X.509 cert rejected")

    // responseStatus ENUMERATED successful(0) -> tryLater(3)
    var bad_status = good.slice_copy(0, good.len())
    let stat_off = find_bytes(bad_status, enc.hex_decode("0a0100"))
    assert(stat_off >= 0, "locate responseStatus")
    bad_status[stat_off + 2] = 3
    assert(tls.verify_ocsp_response(bad_status, ca, leaf, NOW).err == "ocsp_bad_response_status", "non-successful responseStatus")

    // responseType OID id-pkix-ocsp-basic (..01) -> unknown (..02)
    var bad_type = good.slice_copy(0, good.len())
    let oid_off = find_bytes(bad_type, enc.hex_decode("2b0601050507300101"))
    assert(oid_off >= 0, "locate responseType OID")
    bad_type[oid_off + 8] = 2
    assert(tls.verify_ocsp_response(bad_type, ca, leaf, NOW).err == "ocsp_unsupported_response_type", "unknown responseType")

    // CertID issuerNameHash tampered -> breaks signature
    var bad_hash = good.slice_copy(0, good.len())
    let hash_off = find_bytes(bad_hash, enc.hex_decode("0414fd118f0fc52d64e88209bae92e97671e84fee2b8"))
    assert(hash_off >= 0, "locate issuerNameHash")
    bad_hash[hash_off + 2] = bad_hash[hash_off + 2] ^ 1
    assert(tls.verify_ocsp_response(bad_hash, ca, leaf, NOW).err == "ocsp_bad_signature", "issuerNameHash tamper breaks signature")

    // CertID serialNumber tampered -> breaks signature
    var bad_serial = good.slice_copy(0, good.len())
    let ser_off = find_bytes(bad_serial, enc.hex_decode("02021001"))
    assert(ser_off >= 0, "locate serialNumber")
    bad_serial[ser_off + 3] = 9
    assert(tls.verify_ocsp_response(bad_serial, ca, leaf, NOW).err == "ocsp_bad_signature", "serialNumber tamper breaks signature")

    // Negative DER serial (-128 = 0x80) must never collide with positive serial (+128 = 0x00 0x80)
    assert(leaf_128.valid && enc.hex_encode_bytes(leaf_128.serial_raw) == "80", "leaf +128 serial normalized")
    assert(ocsp_check(OCSP_POS_128_B64, ca, leaf_128, NOW).valid, "positive +128 serial accepted")
    assert(ocsp_check(OCSP_NEG_128_B64, ca, leaf_128, NOW).err == "ocsp_malformed_cert_id", "negative DER serial rejected")

    // Wrong issuer / wrong subject -> rejected
    assert(!tls.verify_ocsp_response(good, leaf, ca, NOW).valid, "wrong issuer rejected")
    assert(!tls.verify_ocsp_response(good, ca, resp, NOW).valid, "wrong subject rejected")

    // Trusted responder must be CA itself or delegated by CA: swapping issuer changes delegation chain
    let other_ca = tls.parse_x509_pem(pem_wrap("CERTIFICATE", RESP_B64))
    let r = tls.verify_ocsp_response(good, other_ca, leaf, NOW)
    assert(!r.valid, "untrusted responder chain rejected: " + r.err)

    // Expired issuer must be rejected even if BasicOCSPResponse.certs carries a longer-lived cert
    // with the same subject and public key (no is_ca_itself bypass via embedded certs)
    assert(ca_short.valid, "short-lived CA parsed")
    let exp_iss = ocsp_check(OCSP_CA_IN_CERTS_B64, ca_short, leaf, CA_SHORT_EXPIRED)
    assert(!exp_iss.valid && exp_iss.err == "ocsp_responder_untrusted", "expired issuer cannot be bypassed: " + exp_iss.err)

    // Unsupported signature algorithm (SHA-1) and responder lacking id-kp-OCSPSigning: explicit reject
    assert(ocsp_check(OCSP_SHA1SIG_B64, ca, leaf, NOW).err == "ocsp_unsupported_sig_alg", "SHA-1 OCSP signature rejected")
    assert(ocsp_check(OCSP_NOEKU_B64, ca, leaf, NOW).err == "ocsp_responder_untrusted", "responder without OCSPSigning EKU rejected")

    // Unrecognized critical: TRUE extensions in responseExtensions & singleExtensions rejected
    assert(ocsp_check(OCSP_CRIT_RESP_EXT_B64, ca, leaf, NOW).err == "ocsp_unsupported_critical_ext", "critical responseExtension rejected")
    assert(ocsp_check(OCSP_CRIT_SINGLE_EXT_B64, ca, leaf, NOW).err == "ocsp_unsupported_critical_ext", "critical singleExtension rejected")

    // BasicOCSPResponse.certs DoS cap (16 allowed, 17 rejected)
    assert(tls.verify_ocsp_response(build_ocsp_with_certs(16), ca, leaf, NOW).valid, "16 certs within DoS cap")
    assert(tls.verify_ocsp_response(build_ocsp_with_certs(17), ca, leaf, NOW).err == "ocsp_too_many_certs", "excess certs rejected")

    // Strict DER trailing-byte & hashAlgorithm parameter checks
    assert(ocsp_check(OCSP_TRAIL_RB_B64, ca, leaf, NOW).err == "ocsp_malformed_response_bytes", "trailing ResponseBytes rejected")
    assert(ocsp_check(OCSP_TRAIL_VER_B64, ca, leaf, NOW).err == "ocsp_malformed_tbs", "trailing version [0] rejected")
    assert(ocsp_check(OCSP_TRAIL_RID_B64, ca, leaf, NOW).err == "ocsp_malformed_responder_id", "trailing responderID rejected")
    assert(ocsp_check(OCSP_TRAIL_NU_B64, ca, leaf, NOW).err == "ocsp_malformed_single_response", "trailing nextUpdate [0] rejected")
    assert(ocsp_check(OCSP_BAD_HASH_PARAM_B64, ca, leaf, NOW).err == "ocsp_unsupported_hash_alg", "non-NULL hashAlgorithm param rejected")
}

fn ocsp_handshake(scfg: TlsServerConfig, ccfg: TlsConfig, expect_ok: bool, expect_err: str) {
    var lst = TcpListener.bind("127.0.0.1", 0)
    assert(lst.is_valid(), "revocation listener bind")
    defer { lst.close() }
    let accept_lst = TcpListener { fd: lst.fd, port: lst.port }
    let srv_rc = AtomicI64.new(-99)
    thread.scope(|s| {
        let _ = s.spawn(|| {
            let sock = accept_lst.accept()
            sock.set_timeout_ms(3000)
            var srv = TlsStream.accept(sock, scfg)
            defer { srv.close() }
            if !srv.is_valid() { srv_rc.store(-1); return }
            var req = Bytes.new()
            let n = srv.read_into(mut req, 64)
            if n <= 0 { srv_rc.store(-2); return }
            if !srv.write_all(Bytes.from_str("pong:" + req.to_str())) { srv_rc.store(-3); return }
            srv_rc.store(0)
        })
        var cli = TlsStream.connect_config("localhost", lst.port, ccfg)
        defer { cli.close() }
        if expect_ok {
            assert(cli.is_valid(), "OCSP stapling handshake expected success: " + cli.last_error())
            assert(cli.write_str("ping"), "OCSP stapling client write")
            var out = Bytes.new()
            let nr = cli.read_into(mut out, 128)
            assert(nr > 0 && out.to_str() == "pong:ping", "OCSP stapling application data")
        } else {
            assert(cli.last_error() == expect_err, "expected " + expect_err + ", got " + cli.last_error())
            if cli.is_valid() {
                var out = Bytes.new()
                let nr = cli.read_into(mut out, 128)
                assert(nr <= 0, "revocation-rejected client must not receive data")
            }
        }
    })
    if expect_ok { assert(srv_rc.load() == 0, "OCSP stapling server clean") }
    else { assert(srv_rc.load() != 0, "OCSP stapling server rejected") }
}

test "TLS 1.3 status_request stapling: good accepted, missing/revoked/bad-signature fail closed" {
    let ca_pem = pem_wrap("CERTIFICATE", CA_B64)
    assert(test_server().is_valid(), "server config valid")
    let stapling_cli = TlsConfig.with_ca(ca_pem, "").with_revocation(RevocationPolicy.OCSPStapling)

    // Default `.None` client: zero revocation work, no staple needed
    ocsp_handshake(test_server(), TlsConfig.with_ca(ca_pem, ""), true, "")

    // `.OCSPStapling` client without server staple -> fail closed (no implicit live lookup)
    ocsp_handshake(test_server(), stapling_cli, false, "ocsp_no_response")

    // Valid stapled RFC 6960 response -> handshake succeeds
    ocsp_handshake(stapled_server(OCSP_GOOD_B64), stapling_cli, true, "")

    // Valid issuer-signed & byKey & SHA-256 variants -> succeed
    ocsp_handshake(stapled_server(OCSP_GOOD_CA_B64), stapling_cli, true, "")
    ocsp_handshake(stapled_server(OCSP_GOOD_KEYID_B64), stapling_cli, true, "")
    ocsp_handshake(stapled_server(OCSP_SHA256_B64), stapling_cli, true, "")

    // Revoked / unknown / bad signature staples -> fail closed
    ocsp_handshake(stapled_server(OCSP_REVOKED_B64), stapling_cli, false, "ocsp_cert_revoked")
    ocsp_handshake(stapled_server(OCSP_UNKNOWN_B64), stapling_cli, false, "ocsp_no_matching_cert_id")
    ocsp_handshake(unknown_serial_server(), stapling_cli, false, "ocsp_cert_unknown")
    ocsp_handshake(stapled_server(OCSP_BADSIG_B64), stapling_cli, false, "ocsp_bad_signature")

    // Default `.None` client ignores even a revoked staple (explicit opt-in only)
    ocsp_handshake(stapled_server(OCSP_REVOKED_B64), TlsConfig.with_ca(ca_pem, ""), true, "")
}

test "OCSPStapling on insecure config fails closed before sending any handshake bytes" {
    var lst = TcpListener.bind("127.0.0.1", 0)
    assert(lst.is_valid(), "listener bind")
    defer { lst.close() }
    let bad = TlsConfig.insecure().with_revocation(RevocationPolicy.OCSPStapling)
    var cli = TlsStream.connect_config("localhost", lst.port, bad)
    defer { cli.close() }
    assert(!cli.is_valid(), "insecure + OCSPStapling rejected")
    assert(cli.last_error() == "ocsp_requires_verify_peer", "explicit diagnostic: " + cli.last_error())
}
