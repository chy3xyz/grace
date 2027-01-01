// tests/tls_revocation_tests.grace — Explicit zero-default-cost TLS certificate revocation policy
// and RFC 6960 OCSP response verification / TLS 1.3 status_request stapling.
//
// OCSP DER vectors below were generated with OpenSSL 4.1.1 `openssl ocsp` against a local
// RFC 6960 index (ECDSA P-256 CA + delegated responder with id-kp-OCSPSigning EKU),
// produced 2027-01-01 08:18:xx UTC, nextUpdate 2027-01-02 08:18:xx UTC.

use std.enc
use std.crypto
use std.tls
use std.tls.{TlsConfig, TlsServerConfig, TlsStream, RevocationPolicy, OcspResult}
use std.net.{TcpListener}
use std.thread

const NOW: i64 = 1798791600         // 2027-01-01 08:20:00 UTC — inside vector validity window
const LATER_NOW: i64 = 1798878000   // 2027-01-02 08:20:00 UTC — past nextUpdate
const EARLIER_NOW: i64 = 1798791510 // 2027-01-01 08:18:30 UTC — after responder cert notBefore, before thisUpdate

// Self-signed ECDSA P-256 CA, CN=Grace OCSP Test CA (serial 01)
const CA_B64 = "MIIBfzCCASagAwIBAgIUB8aC+yBw2f+HTjMPiLjwOPCncbAwCgYIKoZIzj0EAwIw" +
    "HTEbMBkGA1UEAwwSR3JhY2UgT0NTUCBUZXN0IENBMCAXDTI3MDEwMTA4MTgyNloYDzIxMjYxMjA4MDgxODI2" +
    "WjAdMRswGQYDVQQDDBJHcmFjZSBPQ1NQIFRlc3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQlbNzt" +
    "EleBLA3dDGB0YRGeZGFL9n0pDlWBswf1QbjI+JBSz8hl7Dw5t7CbnVBkVLgLcsk3FP3rJYMeo/+EB8CNo0Iw" +
    "QDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQU3O7mAcrO5JWuAj4eSRJaS1NzN" +
    "qgwCgYIKoZIzj0EAwIDRwAwRAIgbkEL58cdokt4MYnV78xJyJ+ZF5BEUCmia0d4fZdVfO0CIHWeeCwZSPrSw" +
    "dr/7Qp6gwxxQLSbZr1CiSahgjD40wvl"

// ECDSA P-256 server leaf, CN=localhost, SAN DNS:localhost, serial 1001 (issued by CA above)
const LEAF_B64 = "MIIBcDCCARagAwIBAgICEAEwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSR3JhY2Ug" +
    "T0NTUCBUZXN0IENBMCAXDTI3MDEwMTA4MTgyNloYDzIxMjYxMjA4MDgxODI2WjAUMRIwEAYDVQQDDAlsb2Nh" +
    "bGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATrth8Djmb1YfLS+8dGGv2khRtSmEGFr15eDpKPXAWR" +
    "PUCYGci1yH57pd6Po/7n4aY2kTnltmcGCtEvWlHocNkFo00wSzAJBgNVHRMEAjAAMB0GA1UdDgQWBBSF0GG4" +
    "Fc0FRL0P/90mzpJMEgoO3jAfBgNVHSMEGDAWgBTc7uYBys7kla4CPh5JElpLU3M2qDAKBggqhkjOPQQDAgNI" +
    "ADBFAiEA+k8eD8oXhvquM4PMC7Qul6b7IKxzGPjIMootHA0/tT8CIE4LqKYJ1P0I1V+kALEJxG0XCRb8PV8f" +
    "AGh+zSfFXkKe"

// ECDSA P-256 leaf with serial 9999 (unknown status in local OCSP index), issued by CA above
const LEAF_UNKNOWN_B64 = "MIIBRTCB7aADAgECAgMAmZkwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSR3JhY2Ug" +
    "T0NTUCBUZXN0IENBMCAXDTI3MDEwMTA4MjM1M1oYDzIxMjYxMjA4MDgyMzUzWjAU" +
    "MRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATr" +
    "th8Djmb1YfLS+8dGGv2khRtSmEGFr15eDpKPXAWRPUCYGci1yH57pd6Po/7n4aY2" +
    "kTnltmcGCtEvWlHocNkFoyMwITAJBgNVHRMEAjAAMBQGA1UdEQQNMAuCCWxvY2Fs" +
    "aG9zdDAKBggqhkjOPQQDAgNHADBEAiAbgiK3mU3F0Me+QfEYURYDoy0qiUe/fGdE" +
    "EdsmhxTC6QIgP6Ne1dDOcKSqtmOksTEkScnAjUw9OigufzILVYtDG84="

const LEAF_KEY_B64 = "MHcCAQEEIO7sYydpFN4Zx/HoMa6xRsBZTODwtkWiuTjXq966TDdfoAoGCCqGSM49" +
    "AwEHoUQDQgAE67YfA45m9WHy0vvHRhr9pIUbUphBha9eXg6Sj1wFkT1AmBnItch+e6Xej6P+5+GmNpE55bZ" +
    "nBgrRL1pR6HDZBQ=="

// Delegated OCSP responder certificate, EKU=id-kp-OCSPSigning, serial 2002 (issued by CA above)
const RESP_B64 = "MIIBkDCCATagAwIBAgICIAIwCgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSR3JhY2Ug" +
    "T0NTUCBUZXN0IENBMCAXDTI3MDEwMTA4MTgyNloYDzIxMjYxMjA4MDgxODI2WjAfMR0wGwYDVQQDDBRHcmFj" +
    "ZSBPQ1NQIFJlc3BvbmRlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABG4SHsGgpF7BYpf7b6UYB1IWe50F" +
    "hI3RL+egskmJ51OPPsPySoeJ3ssI8LwxkFMabhT+6BYCNghl+a8EEEaF7r2jYjBgMAkGA1UdEwQCMAAwEwYD" +
    "VR0lBAwwCgYIKwYBBQUHAwkwHQYDVR0OBBYEFGb2coT+4ztGzFRDCZprX4iruSSQMB8GA1UdIwQYMBaAFNzu" +
    "5gHKzuSVrgI+HkkSWktTczaoMAoGCCqGSM49BAMCA0gAMEUCIEFkmv2tjCNcHXfrm2z2aQTlpwjCBTlA0chx2" +
    "DPp0SRMAiEAx+YNsv2uAlNnrJri5MDM6JjXFIzehqvrKLvWr8BaeU0="

// RFC 6960 BasicOCSPResponse, delegated responder (byName), SHA-1 CertID, ECDSA-SHA256, good
const OCSP_GOOD_B64 = "MIIC1AoBAKCCAs0wggLJBgkrBgEFBQcwAQEEggK6MIICtjCBwKEhMB8xHTAbBgNV" +
    "BAMMFEdyYWNlIE9DU1AgUmVzcG9uZGVyGA8yMDI3MDEwMTA4MTgzOVowZTBjMDswCQYFKw4DAhoFAAQU/RGP" +
    "D8UtZOiCCbrpLpdnHoT+4rgEFNzu5gHKzuSVrgI+HkkSWktTczaoAgIQAYAAGA8yMDI3MDEwMTA4MTgzOVqg" +
    "ERgPMjAyNzAxMDIwODE4MzlaoSMwITAfBgkrBgEFBQcwAQIEEgQQfEX4uO3QO8sfPTemlWlX4zAKBggqhkjO" +
    "PQQDAgNJADBGAiEA83PDMyv4n+bhAthlOl8hClTcLbXwJBNVWHuBXO5PtO0CIQDnSxHZzA6wAJGCU796vhrp" +
    "rW1B+UUQunGQk0j987uk8KCCAZgwggGUMIIBkDCCATagAwIBAgICIAIwCgYIKoZIzj0EAwIwHTEbMBkGA1UE" +
    "AwwSR3JhY2UgT0NTUCBUZXN0IENBMCAXDTI3MDEwMTA4MTgyNloYDzIxMjYxMjA4MDgxODI2WjAfMR0wGwYD" +
    "VQQDDBRHcmFjZSBPQ1NQIFJlc3BvbmRlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABG4SHsGgpF7BYpf7" +
    "b6UYB1IWe50FhI3RL+egskmJ51OPPsPySoeJ3ssI8LwxkFMabhT+6BYCNghl+a8EEEaF7r2jYjBgMAkGA1Ud" +
    "EwQCMAAwEwYDVR0lBAwwCgYIKwYBBQUHAwkwHQYDVR0OBBYEFGb2coT+4ztGzFRDCZprX4iruSSQMB8GA1Ud" +
    "IwQYMBaAFNzu5gHKzuSVrgI+HkkSWktTczaoMAoGCCqGSM49BAMCA0gAMEUCIEFkmv2tjCNcHXfrm2z2aQTlp" +
    "wjCBTlA0chx2DPp0SRMAiEAx+YNsv2uAlNnrJri5MDM6JjXFIzehqvrKLvWr8BaeU0="

// RFC 6960 response signed directly by the issuing CA (no certs field), byName = CA, good
const OCSP_GOOD_CA_B64 = "MIIBNAoBAKCCAS0wggEpBgkrBgEFBQcwAQEEggEaMIIBFjCBvqEfMB0xGzAZBgNV" +
    "BAMMEkdyYWNlIE9DU1AgVGVzdCBDQRgPMjAyNzAxMDEwODE4MzlaMGUwYzA7MAkG" +
    "BSsOAwIaBQAEFP0Rjw/FLWToggm66S6XZx6E/uK4BBTc7uYBys7kla4CPh5JElpL" +
    "U3M2qAICEAGAABgPMjAyNzAxMDEwODE4MzlaoBEYDzIwMjcwMTAyMDgxODM5WqEj" +
    "MCEwHwYJKwYBBQUHMAECBBIEEHxF+Ljt0DvLHz03ppVpV+MwCgYIKoZIzj0EAwID" +
    "RwAwRAIgQluJp1mshIi09W060toRmqzpCW918aiOTB6czq/cUNACIG/rc+PLhGDU" +
    "Oc+ma/fwmJ0S6cXz2iW53t/JcYU9oTu8"

// RFC 6960 response with byKey responderID (SHA-1 of responder subjectPublicKey), good
const OCSP_GOOD_KEYID_B64 = "MIICyAoBAKCCAsEwggK9BgkrBgEFBQcwAQEEggKuMIICqjCBtaIWBBRm9nKE/uM7" +
    "RsxUQwmaa1+Iq7kkkBgPMjAyNzAxMDEwODE4MzlaMGUwYzA7MAkGBSsOAwIaBQAE" +
    "FP0Rjw/FLWToggm66S6XZx6E/uK4BBTc7uYBys7kla4CPh5JElpLU3M2qAICEAGA" +
    "ABgPMjAyNzAxMDEwODE4MzlaoBEYDzIwMjcwMTAyMDgxODM5WqEjMCEwHwYJKwYB" +
    "BQUHMAECBBIEEHxF+Ljt0DvLHz03ppVpV+MwCgYIKoZIzj0EAwIDSAAwRQIgbYu9" +
    "v6gL5zDkfPZBUed9NABDfYQ/v4I9RzUwPI300w0CIQDUM9/KJq+bWJxS5BTxN+HY" +
    "6hiBrZKF4ueU3xHujyayEKCCAZgwggGUMIIBkDCCATagAwIBAgICIAIwCgYIKoZI" +
    "zj0EAwIwHTEbMBkGA1UEAwwSR3JhY2UgT0NTUCBUZXN0IENBMCAXDTI3MDEwMTA4" +
    "MTgyNloYDzIxMjYxMjA4MDgxODI2WjAfMR0wGwYDVQQDDBRHcmFjZSBPQ1NQIFJl" +
    "c3BvbmRlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABG4SHsGgpF7BYpf7b6UY" +
    "B1IWe50FhI3RL+egskmJ51OPPsPySoeJ3ssI8LwxkFMabhT+6BYCNghl+a8EEEaF" +
    "7r2jYjBgMAkGA1UdEwQCMAAwEwYDVR0lBAwwCgYIKwYBBQUHAwkwHQYDVR0OBBYE" +
    "FGb2coT+4ztGzFRDCZprX4iruSSQMB8GA1UdIwQYMBaAFNzu5gHKzuSVrgI+HkkS" +
    "WktTczaoMAoGCCqGSM49BAMCA0gAMEUCIEFkmv2tjCNcHXfrm2z2aQTlpwjCBTlA" +
    "0chx2DPp0SRMAiEAx+YNsv2uAlNnrJri5MDM6JjXFIzehqvrKLvWr8BaeU0="

// RFC 6960 response with SHA-256 CertID hash algorithm, good
const OCSP_SHA256_B64 = "MIIC8QoBAKCCAuowggLmBgkrBgEFBQcwAQEEggLXMIIC0zCB3aEhMB8xHTAbBgNV" +
    "BAMMFEdyYWNlIE9DU1AgUmVzcG9uZGVyGA8yMDI3MDEwMTA4MTg1M1owgYEwfzBX" +
    "MA0GCWCGSAFlAwQCAQUABCDWmeKphPV8VR1e063EeSKNhM/7eXzOBOq71Q0tH7SL" +
    "UQQgo6vBEdIjvnWT/e5elsLX0qYvM2ETQkVGq8M7rP/p9vcCAhABgAAYDzIwMjcw" +
    "MTAxMDgxODUzWqARGA8yMDI3MDEwMjA4MTg1M1qhIzAhMB8GCSsGAQUFBzABAgQS" +
    "BBCzuM2E/I/9jCDKd64c82fQMAoGCCqGSM49BAMCA0kAMEYCIQDs5rLz6T208RX0" +
    "bgwOpdjBjvo4ZsUf5Rww4IyE8XL9owIhAMBRrIikLXUuRf7/Arb5/Qff6kvIswEp" +
    "AJ4mXrVciAnuoIIBmDCCAZQwggGQMIIBNqADAgECAgIgAjAKBggqhkjOPQQDAjAd" +
    "MRswGQYDVQQDDBJHcmFjZSBPQ1NQIFRlc3QgQ0EwIBcNMjcwMTAxMDgxODI2WhgP" +
    "MjEyNjEyMDgwODE4MjZaMB8xHTAbBgNVBAMMFEdyYWNlIE9DU1AgUmVzcG9uZGVy" +
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEbhIewaCkXsFil/tvpRgHUhZ7nQWE" +
    "jdEv56CySYnnU48+w/JKh4neywjwvDGQUxpuFP7oFgI2CGX5rwQQRoXuvaNiMGAw" +
    "CQYDVR0TBAIwADATBgNVHSUEDDAKBggrBgEFBQcDCTAdBgNVHQ4EFgQUZvZyhP7j" +
    "O0bMVEMJmmtfiKu5JJAwHwYDVR0jBBgwFoAU3O7mAcrO5JWuAj4eSRJaS1NzNqgw" +
    "CgYIKoZIzj0EAwIDSAAwRQIgQWSa/a2MI1wdd+ubbPZpBOWnCMIFOUDRyHHYM+nR" +
    "JEwCIQDH5g2y/a4CU2esmuLkwMzomNcUjN6Gq+sou9avwFp5TQ=="

// RFC 6960 response with certStatus = revoked (reason keyCompromise)
const OCSP_REVOKED_B64 = "MIIC5AoBAKCCAt0wggLZBgkrBgEFBQcwAQEEggLKMIICxjCB0aEhMB8xHTAbBgNV" +
    "BAMMFEdyYWNlIE9DU1AgUmVzcG9uZGVyGA8yMDI3MDEwMTA4MTg1NlowdjB0MDswCQYFKw4DAhoFAAQU/RGP" +
    "D8UtZOiCCbrpLpdnHoT+4rgEFNzu5gHKzuSVrgI+HkkSWktTczaoAgIQAaERGA8yMDI3MDEwMTA4MDAwMFoY" +
    "DzIwMjcwMTAxMDgxODU2WqARGA8yMDI3MDEwMjA4MTg1NlqhIzAhMB8GCSsGAQUFBzABAgQSBBB8Rfi47dA7" +
    "yx89N6aVaVfjMAoGCCqGSM49BAMCA0gAMEUCIQDBI1mLlOB/sy/RxBhmTyE3Y+MELPx+ogm0dMGOoCSOHwIg" +
    "a31sQ3gQKJBVZN22Hz4any1YmtXMUjUhqwE4GJw422OgggGYMIIBlDCCAZAwggE2oAMCAQICAiACMAoGCCqG" +
    "SM49BAMCMB0xGzAZBgNVBAMMEkdyYWNlIE9DU1AgVGVzdCBDQTAgFw0yNzAxMDEwODE4MjZaGA8yMTI2MTIwO" +
    "DA4MTgyNlowHzEdMBsGA1UEAwwUR3JhY2UgT0NTUCBSZXNwb25kZXIwWTATBgcqhkjOPQIBBggqhkjOPQMBBw" +
    "NCAARuEh7BoKRewWKX+2+lGAdSFnudBYSN0S/noLJJiedTjz7D8kqHid7LCPC8MZBTGm4U/ugWAjYIZfmvBB" +
    "BGhe69o2IwYDAJBgNVHRMEAjAAMBMGA1UdJQQMMAoGCCsGAQUFBwMJMB0GA1UdDgQWBBRm9nKE/uM7RsxUQwm" +
    "aa1+Iq7kkkDAfBgNVHSMEGDAWgBTc7uYBys7kla4CPh5JElpLU3M2qDAKBggqhkjOPQQDAgNIADBFAiBBZJr9" +
    "rYwjXB1365ts9mkE5acIwgU5QNHIcdgz6dEkTAIhAMfmDbL9rgJTZ6ya4uTAzOiY1xSM3oar6yi71q/AWnlN"

// RFC 6960 response with certStatus = unknown (serial 9999 not in CA index)
const OCSP_UNKNOWN_B64 = "MIIC1AoBAKCCAs0wggLJBgkrBgEFBQcwAQEEggK6MIICtjCBwaEhMB8xHTAbBgNV" +
    "BAMMFEdyYWNlIE9DU1AgUmVzcG9uZGVyGA8yMDI3MDEwMTA4MTg1NlowZjBkMDwwCQYFKw4DAhoFAAQU/RGP" +
    "D8UtZOiCCbrpLpdnHoT+4rgEFNzu5gHKzuSVrgI+HkkSWktTczaoAgMAmZmCABgPMjAyNzAxMDEwODE4NTZa" +
    "oBEYDzIwMjcwMTAyMDgxODU2WqEjMCEwHwYJKwYBBQUHMAECBBIEEOZ4BYvqGWnoSXiVDWBTT/EwCgYIKoZI" +
    "zj0EAwIDSAAwRQIgFJhmoUSPuy3d+Nkxc7N5CBk7kqei2YjRSBQpJO0s/tgCIQClaos5RkMBPGtmeuhqXaa/" +
    "Da8Di9PeurMLkck+yZGQGKCCAZgwggGUMIIBkDCCATagAwIBAgICIAIwCgYIKoZIzj0EAwIwHTEbMBkGA1UE" +
    "AwwSR3JhY2UgT0NTUCBUZXN0IENBMCAXDTI3MDEwMTA4MTgyNloYDzIxMjYxMjA4MDgxODI2WjAfMR0wGwYD" +
    "VQQDDBRHcmFjZSBPQ1NQIFJlc3BvbmRlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABG4SHsGgpF7BYpf7" +
    "b6UYB1IWe50FhI3RL+egskmJ51OPPsPySoeJ3ssI8LwxkFMabhT+6BYCNghl+a8EEEaF7r2jYjBgMAkGA1Ud" +
    "EwQCMAAwEwYDVR0lBAwwCgYIKwYBBQUHAwkwHQYDVR0OBBYEFGb2coT+4ztGzFRDCZprX4iruSSQMB8GA1Ud" +
    "IwQYMBaAFNzu5gHKzuSVrgI+HkkSWktTczaoMAoGCCqGSM49BAMCA0gAMEUCIEFkmv2tjCNcHXfrm2z2aQTlp" +
    "wjCBTlA0chx2DPp0SRMAiEAx+YNsv2uAlNnrJri5MDM6JjXFIzehqvrKLvWr8BaeU0="

// RFC 6960 response with corrupted ECDSA signature (`openssl ocsp -badsig`)
const OCSP_BADSIG_B64 = "MIIC0woBAKCCAswwggLIBgkrBgEFBQcwAQEEggK5MIICtTCBwKEhMB8xHTAbBgNV" +
    "BAMMFEdyYWNlIE9DU1AgUmVzcG9uZGVyGA8yMDI3MDEwMTA4MTgzOVowZTBjMDswCQYFKw4DAhoFAAQU/RGP" +
    "D8UtZOiCCbrpLpdnHoT+4rgEFNzu5gHKzuSVrgI+HkkSWktTczaoAgIQAYAAGA8yMDI3MDEwMTA4MTgzOVqg" +
    "ERgPMjAyNzAxMDIwODE4MzlaoSMwITAfBgkrBgEFBQcwAQIEEgQQfEX4uO3QO8sfPTemlWlX4zAKBggqhkjO" +
    "PQQDAgNIADBFAiBPonh1/07pBKHOd+RFrxcjGDEH8sWaDTSywuUnH5CfywIhAPFVpLnk7R7uAjZetmUskgjv" +
    "RvBK9UfbVJBnPd2v8zqqoIIBmDCCAZQwggGQMIIBNqADAgECAgIgAjAKBggqhkjOPQQDAjAdMRswGQYDVQQD" +
    "DBJHcmFjZSBPQ1NQIFRlc3QgQ0EwIBcNMjcwMTAxMDgxODI2WhgPMjEyNjEyMDgwODE4MjZaMB8xHTAbBgNV" +
    "BAMMFEdyYWNlIE9DU1AgUmVzcG9uZGVyMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEbhIewaCkXsFil/tvp" +
    "RgHUhZ7nQWEjdEv56CySYnnU48+w/JKh4neywjwvDGQUxpuFP7oFgI2CGX5rwQQRoXuvaNiMGAwCQYDVR0T" +
    "BAIwADATBgNVHSUEDDAKBggrBgEFBQcDCTAdBgNVHQ4EFgQUZvZyhP7jO0bMVEMJmmtfiKu5JJAwHwYDVR0j" +
    "BBgwFoAU3O7mAcrO5JWuAj4eSRJaS1NzNqgwCgYIKoZIzj0EAwIDSAAwRQIgQWSa/a2MI1wdd+ubbPZpBOWn" +
    "CMIFOUDRyHHYM+nRJEwCIQDH5g2y/a4CU2esmuLkwMzomNcUjN6Gq+sou9avwFp5TQ=="

// RFC 6960 response with ecdsa-with-SHA1 signature algorithm (explicitly unsupported)
const OCSP_SHA1SIG_B64 = "MIIC0goBAKCCAsswggLHBgkrBgEFBQcwAQEEggK4MIICtDCBwKEhMB8xHTAbBgNV" +
    "BAMMFEdyYWNlIE9DU1AgUmVzcG9uZGVyGA8yMDI3MDEwMTA4MjcwN1owZTBjMDsw" +
    "CQYFKw4DAhoFAAQU/RGPD8UtZOiCCbrpLpdnHoT+4rgEFNzu5gHKzuSVrgI+HkkS" +
    "WktTczaoAgIQAYAAGA8yMDI3MDEwMTA4MjcwN1qgERgPMjAyNzAxMDIwODI3MDda" +
    "oSMwITAfBgkrBgEFBQcwAQIEEgQQfEX4uO3QO8sfPTemlWlX4zAJBgcqhkjOPQQB" +
    "A0gAMEUCIQCnMuLHFMO+tShFN1bLai0nsK+psbB8UmqhY3QbTimwggIgAVh2pJYL" +
    "Sh57idMSmXS4/NkphBgbzfk12Dctu8C7JJKgggGYMIIBlDCCAZAwggE2oAMCAQIC" +
    "AiACMAoGCCqGSM49BAMCMB0xGzAZBgNVBAMMEkdyYWNlIE9DU1AgVGVzdCBDQTAg" +
    "Fw0yNzAxMDEwODE4MjZaGA8yMTI2MTIwODA4MTgyNlowHzEdMBsGA1UEAwwUR3Jh" +
    "Y2UgT0NTUCBSZXNwb25kZXIwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARuEh7B" +
    "oKRewWKX+2+lGAdSFnudBYSN0S/noLJJiedTjz7D8kqHid7LCPC8MZBTGm4U/ugW" +
    "AjYIZfmvBBBGhe69o2IwYDAJBgNVHRMEAjAAMBMGA1UdJQQMMAoGCCsGAQUFBwMJ" +
    "MB0GA1UdDgQWBBRm9nKE/uM7RsxUQwmaa1+Iq7kkkDAfBgNVHSMEGDAWgBTc7uYB" +
    "ys7kla4CPh5JElpLU3M2qDAKBggqhkjOPQQDAgNIADBFAiBBZJr9rYwjXB1365ts" +
    "9mkE5acIwgU5QNHIcdgz6dEkTAIhAMfmDbL9rgJTZ6ya4uTAzOiY1xSM3oar6yi7" +
    "1q/AWnlN"

// RFC 6960 response signed by a CA-issued responder WITHOUT id-kp-OCSPSigning EKU
const OCSP_NOEKU_B64 = "MIICigoBAKCCAoMwggJ/BgkrBgEFBQcwAQEEggJwMIICbDCBvKEdMBsxGTAXBgNV" +
    "BAMMEEdyYWNlIE9DU1AgTm9FS1UYDzIwMjcwMTAxMDgyNzA3WjBlMGMwOzAJBgUr" +
    "DgMCGgUABBT9EY8PxS1k6IIJuukul2cehP7iuAQU3O7mAcrO5JWuAj4eSRJaS1Nz" +
    "NqgCAhABgAAYDzIwMjcwMTAxMDgyNzA3WqARGA8yMDI3MDEwMjA4MjcwN1qhIzAh" +
    "MB8GCSsGAQUFBzABAgQSBBB8Rfi47dA7yx89N6aVaVfjMAoGCCqGSM49BAMCA0gA" +
    "MEUCIQDqex2ROZ9AxjVMXCWhxqGgiwEG9d7sI5rxxu1BYIT5YwIgWVxjrA/1JrHZ" +
    "ZIctTYVBhThnE3av2bADrfdc5UcAx+WgggFTMIIBTzCCAUswgfKgAwIBAgICIAQw" +
    "CgYIKoZIzj0EAwIwHTEbMBkGA1UEAwwSR3JhY2UgT0NTUCBUZXN0IENBMCAXDTI3" +
    "MDEwMTA4MjcwN1oYDzIxMjYxMjA4MDgyNzA3WjAbMRkwFwYDVQQDDBBHcmFjZSBP" +
    "Q1NQIE5vRUtVMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEwvwhpl1CLZASAwDF" +
    "Qxl0syHVHON47wIgfOQ5LqjxvWhC/nf8/eagBBvhxdltuMDxUUHCQa/Y4e8m3Tt7" +
    "yBe44KMiMCAwCQYDVR0TBAIwADATBgNVHSUEDDAKBggrBgEFBQcDATAKBggqhkjO" +
    "PQQDAgNIADBFAiEA5gUFGBsQaACtTds2JiJ6ZFxRyt4Y71mys0SvxnTzAOkCIAih" +
    "uMv8x8re5BtzLgVf8x2XNKynCNVGw8Rq46uzq5/v"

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
    assert(enc.hex_encode_bytes(enc_runtime_sha1(ca.pubkey_bits)) == "dceee601cacee495ae023e1e49125a4b537336a8", "issuerKeyHash input")
    assert(enc.hex_encode_bytes(leaf.serial_raw) == "1001", "leaf serialNumber")

    let good = ocsp_check(OCSP_GOOD_B64, ca, leaf, NOW)
    assert(good.valid && good.status == 0 && good.err == "", "delegated byName good: " + good.err)
    assert(good.this_update == 1798791519 && good.next_update == 1798877919, "RFC 6960 thisUpdate/nextUpdate")
    assert(good.produced_at == 1798791519, "RFC 6960 producedAt")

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
    let leaf = tls.parse_x509_pem(pem_wrap("CERTIFICATE", LEAF_B64))
    let resp = tls.parse_x509_pem(pem_wrap("CERTIFICATE", RESP_B64))
    let good = der(OCSP_GOOD_B64)

    // Empty / truncated DER
    assert(ocsp_check("", ca, leaf, NOW).err == "ocsp_malformed_response", "empty OCSP DER")
    assert(ocsp_check(OCSP_GOOD_B64.slice(0, 16), ca, leaf, NOW).err == "ocsp_malformed_response", "truncated OCSP DER")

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

    // CertID issuerNameHash tampered -> no matching SingleResponse
    var bad_hash = good.slice_copy(0, good.len())
    let hash_off = find_bytes(bad_hash, enc.hex_decode("0414fd118f0fc52d64e88209bae92e97671e84fee2b8"))
    assert(hash_off >= 0, "locate issuerNameHash")
    bad_hash[hash_off + 2] = bad_hash[hash_off + 2] ^ 1
    assert(tls.verify_ocsp_response(bad_hash, ca, leaf, NOW).err == "ocsp_bad_signature", "issuerNameHash tamper breaks signature")

    // CertID serialNumber tampered -> no matching SingleResponse
    var bad_serial = good.slice_copy(0, good.len())
    let ser_off = find_bytes(bad_serial, enc.hex_decode("02021001"))
    assert(ser_off >= 0, "locate serialNumber")
    bad_serial[ser_off + 3] = 9
    assert(tls.verify_ocsp_response(bad_serial, ca, leaf, NOW).err == "ocsp_bad_signature", "serialNumber tamper breaks signature")

    // Wrong issuer / wrong subject -> no matching SingleResponse
    assert(!tls.verify_ocsp_response(good, leaf, ca, NOW).valid, "wrong issuer rejected")
    assert(!tls.verify_ocsp_response(good, ca, resp, NOW).valid, "wrong subject rejected")

    // Trusted responder must be CA itself or delegated by CA: swapping issuer changes delegation chain
    let other_ca = tls.parse_x509_pem(pem_wrap("CERTIFICATE", RESP_B64))
    let r = tls.verify_ocsp_response(good, other_ca, leaf, NOW)
    assert(!r.valid, "untrusted responder chain rejected: " + r.err)

    // Unsupported signature algorithm (SHA-1) and responder lacking id-kp-OCSPSigning: explicit reject
    assert(ocsp_check(OCSP_SHA1SIG_B64, ca, leaf, NOW).err == "ocsp_unsupported_sig_alg", "SHA-1 OCSP signature rejected")
    assert(ocsp_check(OCSP_NOEKU_B64, ca, leaf, NOW).err == "ocsp_responder_untrusted", "responder without OCSPSigning EKU rejected")
}

fn ocsp_handshake(scfg: TlsServerConfig, ccfg: TlsConfig, expect_ok: bool, expect_err: str) {
    var lst = TcpListener.bind("127.0.0.1", 0)
    assert(lst.is_valid(), "revocation listener bind")
    defer { lst.close() }
    var srv_rc = Vec[i64].zeroed(1)
    srv_rc[0] = -99
    thread.scope(|s| {
        let _ = s.spawn(|| {
            let sock = lst.accept()
            sock.set_timeout_ms(3000)
            var srv = TlsStream.accept(sock, scfg)
            defer { srv.close() }
            if !srv.is_valid() { srv_rc[0] = -1; return }
            var req = Bytes.new()
            let n = srv.read_into(mut req, 64)
            if n <= 0 { srv_rc[0] = -2; return }
            if !srv.write_all(Bytes.from_str("pong:" + req.to_str())) { srv_rc[0] = -3; return }
            srv_rc[0] = 0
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
    if expect_ok { assert(srv_rc[0] == 0, "OCSP stapling server clean") }
    else { assert(srv_rc[0] != 0, "OCSP stapling server rejected") }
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
