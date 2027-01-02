// tests/sys_limits_tests.grace — Explicit opt-in process resource quotas
// (`sys.ResourceLimits` + `sys.set_resource_limits`).
//
// Zero Silent Cost / Zero Silent Danger: no OS limit is touched until the API
// is called explicitly with non-zero fields; negative values, unsupported
// platforms and failing syscalls fail closed with `false`. Assertions are
// gated on `sys.os()` rather than assuming a fixed host platform.

use std.sys
use std.sys.{ResourceLimits}
use std.str

fn sys_limits_is_posix() -> bool {
    let name = sys.os()
    name == "linux" || name == "android" || name == "macos" || name == "ios"
}

fn sys_limits_is_linux() -> bool {
    let name = sys.os()
    name == "linux" || name == "android"
}

fn sys_limits_is_unsupported() -> bool {
    let name = sys.os()
    name == "windows" || name == "web"
}

test "ResourceLimits.new leaves every quota unset and touches no OS limit" {
    let empty = ResourceLimits.new()
    assert empty.max_rss_bytes == 0, "default max_rss_bytes is 0"
    assert empty.max_cpu_seconds == 0, "default max_cpu_seconds is 0"
    assert empty.max_open_files == 0, "default max_open_files is 0"
    assert sys.set_resource_limits(empty), "all-zero limits are an explicit no-op on every platform"

    // Ordinary work still behaves normally after the no-op call.
    var items = Vec[i64].with_capacity(16)
    items.push(7)
    assert items.len() == 1 && items[0] == 7, "process can still allocate after zero limits"
}

test "negative quota values fail closed on every platform" {
    assert !sys.set_resource_limits(ResourceLimits {
        max_rss_bytes: -1, max_cpu_seconds: 0, max_open_files: 0
    }), "negative max_rss_bytes rejected"
    assert !sys.set_resource_limits(ResourceLimits {
        max_rss_bytes: 0, max_cpu_seconds: -1, max_open_files: 0
    }), "negative max_cpu_seconds rejected"
    assert !sys.set_resource_limits(ResourceLimits {
        max_rss_bytes: 0, max_cpu_seconds: 0, max_open_files: -1
    }), "negative max_open_files rejected"
    assert !sys.set_resource_limits(ResourceLimits {
        max_rss_bytes: -1, max_cpu_seconds: -1, max_open_files: -1
    }), "all-negative limits rejected"
    assert sys.set_resource_limits(ResourceLimits.new()), "negative rejections leave process intact"
}

test "unsupported platforms reject every non-zero quota without pretending success" {
    if sys_limits_is_unsupported() {
        assert !sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: 4294967296, max_cpu_seconds: 0, max_open_files: 0
        }), "unsupported memory quota returns false"
        assert !sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: 0, max_cpu_seconds: 3600, max_open_files: 0
        }), "unsupported CPU quota returns false"
        assert !sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: 0, max_cpu_seconds: 0, max_open_files: 512
        }), "unsupported fd quota returns false"
        assert !sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: 4294967296, max_cpu_seconds: 3600, max_open_files: 512
        }), "combined quota returns false on unsupported platforms"
    }
    assert sys.set_resource_limits(ResourceLimits.new()), "zero limits still succeed on unsupported platforms"
}

test "POSIX CPU and open-file quotas apply and refuse raising past the hard cap" {
    if sys_limits_is_posix() {
        assert sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: 0, max_cpu_seconds: 3600, max_open_files: 512
        }), "safe POSIX CPU + fd limits applied"
        assert !sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: 0, max_cpu_seconds: 7200, max_open_files: 0
        }), "raising CPU above lowered hard limit fails closed"
        assert !sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: 0, max_cpu_seconds: 0, max_open_files: 1024
        }), "raising fd cap above lowered hard limit fails closed"
        assert sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: 0, max_cpu_seconds: 1800, max_open_files: 256
        }), "lowering already-installed limits further succeeds"
    }
}

test "memory quota succeeds on Linux RLIMIT_AS and fails closed on macOS RLIMIT_DATA" {
    let mem = 4294967296 // 4 GiB, well above the test runner footprint
    if sys_limits_is_linux() {
        assert sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: mem, max_cpu_seconds: 0, max_open_files: 0
        }), "Linux RLIMIT_AS installed"
        assert !sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: mem * 2, max_cpu_seconds: 0, max_open_files: 0
        }), "raising RLIMIT_AS above lowered hard limit fails closed"
        // The previous test already lowered CPU/fd hard caps to 1800/256 in
        // this process; raising them back must fail closed.
        assert !sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: mem, max_cpu_seconds: 3600, max_open_files: 512
        }), "raising CPU and fd above lowered hard limits fails closed"
        assert sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: mem, max_cpu_seconds: 1800, max_open_files: 256
        }), "combined Linux quotas installed"
    } else if sys.os() == "macos" || sys.os() == "ios" {
        // Modern macOS refuses to lower RLIMIT_DATA from RLIM_INFINITY (EINVAL).
        assert !sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: mem, max_cpu_seconds: 0, max_open_files: 0
        }), "macOS RLIMIT_DATA lowering fails closed"
        assert !sys.set_resource_limits(ResourceLimits {
            max_rss_bytes: mem, max_cpu_seconds: 3600, max_open_files: 512
        }), "combined quota with unsupported memory limit fails closed"
    }
}
