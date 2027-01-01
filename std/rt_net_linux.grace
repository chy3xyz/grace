//! Linux socket, readiness and file primitives for std.rt_net_http.
//! The kernel ABI depends on the selected Linux architecture.

use std.str
use std.rt_linux.*
use std.rt_common.{rt_memchr}
use std.rt_linux_abi.*
use std.rt_alloc.{grace_calloc, grace_free, grace_realloc}

pub const OS_NET_REUSEPORT: i64 = 1
pub const OS_NET_INET6_HEADER: i64 = AF_INET6
pub const OS_NET_HAS_DNS_FALLBACK: i64 = LINUX_ANDROID
const IPPROTO_IPV6: i64 = 41
const IPV6_V6ONLY: i64 = 26
const SIOCGIFINDEX: i64 = 0x8933

// Readiness bits are the portable std.net ABI, independent of poll(2).
const NET_READABLE: i64   = 1
const NET_WRITABLE: i64   = 2
const NET_HUP: i64        = 4
const NET_ERROR: i64      = 8
const NET_WOULD_BLOCK: i64 = -2

// Linux constants specific to networking
const MSG_DONTWAIT: i64 = 0x40
const MSG_NOSIGNAL: i64 = 0x4000

const POLLIN: i64    = 0x1
const POLLOUT: i64   = 0x4
const POLLERR: i64   = 0x8
const POLLHUP: i64   = 0x10
const POLLNVAL: i64  = 0x20
const POLLRDHUP: i64 = 0x2000

const EPOLL_CLOEXEC: i64 = 0x80000
const EPOLL_CTL_ADD: i64 = 1
const EPOLL_CTL_DEL: i64 = 2
const EPOLL_CTL_MOD: i64 = 3
const EPOLLIN: i64       = 0x1
const EPOLLOUT: i64      = 0x4
const EPOLLERR: i64      = 0x8
const EPOLLHUP: i64      = 0x10
const EPOLLRDHUP: i64    = 0x2000
const EPOLLET: i64       = 0x80000000

const EFD_NONBLOCK: i64 = 0x800
const EFD_CLOEXEC: i64  = 0x80000

const MAP_POPULATE: i64 = 0x8000
const ERRNO_ETIME: i64  = 62
const SIGPIPE: i64      = 13
const SIG_IGN: i64      = 1

// io_uring UAPI
const IORING_OFF_SQ_RING: i64           = 0
const IORING_OFF_CQ_RING: i64           = 0x8000000
const IORING_OFF_SQES: i64              = 0x10000000
const IORING_SETUP_R_DISABLED: i64      = 64
const IORING_SETUP_COOP_TASKRUN: i64    = 256
const IORING_SETUP_SINGLE_ISSUER: i64   = 4096
const IORING_SETUP_DEFER_TASKRUN: i64   = 8192
const IORING_REGISTER_ENABLE_RINGS: i64 = 12
const IORING_ENTER_GETEVENTS: i64       = 1
const IORING_ENTER_EXT_ARG: i64         = 8
const IORING_FEAT_EXT_ARG: i64          = 256
const IORING_OP_POLL_ADD: i64           = 6
const IORING_OP_POLL_REMOVE: i64        = 7
const IORING_OP_TIMEOUT: i64            = 11
const IORING_OP_ASYNC_CANCEL: i64       = 14
const IORING_POLL_ADD_MULTI: i64        = 1
const IORING_ASYNC_CANCEL_ALL: i64      = 1
const IORING_CQE_F_MORE: i64            = 2

@inline
fn sys_is_err(r: i64) -> bool {
    r < 0 && r >= -4095
}

@inline
fn sys_is_eintr(r: i64) -> bool {
    r == (0 - EINTR)
}

@inline
fn sys_is_eagain(r: i64) -> bool {
    r == (0 - EAGAIN)
}

@inline
fn sys_is_einprogress(r: i64) -> bool {
    r == (0 - EINPROGRESS)
}

fn linux_net_realloc(ptr: i64, old_sz: i64, new_sz: i64) -> i64 {
    let np = grace_realloc(ptr, new_sz)
    // Newly grown fd table entries must start inactive.
    if np != 0 && new_sz > old_sz { __mem.memset(np + old_sz, 0, new_sz - old_sz) }
    np
}

static mut g_net_sigpipe: i64 = 0

// sendfile has no MSG_NOSIGNAL. Publish initialization only after the
// handler has been installed, including when multiple workers start at once.
pub fn os_net_init() {
    let state = __mem.addr_of(g_net_sigpipe)
    if __atomic.load(state) != 0 { return }
    let act = __mem.stack_alloc(32)
    __mem.memset(act, 0, 32)
    __mem.store_i64(act, 0, SIG_IGN)
    if __sys.call4(SYS_RT_SIGACTION, SIGPIPE, act, 0, 8) == 0 {
        __atomic.store(state, 1)
    }
}

pub fn os_net_socket(udp: i64, nb: i64) -> i64 {
    let kind = if udp != 0 { SOCK_DGRAM } else { SOCK_STREAM }
    let flags = if nb != 0 { SOCK_NONBLOCK | SOCK_CLOEXEC } else { SOCK_CLOEXEC }
    let fd = __sys.call3(SYS_SOCKET, AF_INET, kind | flags, 0)
    if fd < 0 { -1 } else { fd }
}

pub fn os_net_tcp6_socket(nb: i64) -> i64 {
    let flags = if nb != 0 { SOCK_NONBLOCK | SOCK_CLOEXEC } else { SOCK_CLOEXEC }
    let fd = __sys.call3(SYS_SOCKET, AF_INET6, SOCK_STREAM | flags, 0)
    if fd < 0 { -1 } else { fd }
}

pub fn os_net_udp6_socket(nb: i64) -> i64 {
    let flags = if nb != 0 { SOCK_NONBLOCK | SOCK_CLOEXEC } else { SOCK_CLOEXEC }
    let fd = __sys.call3(SYS_SOCKET, AF_INET6, SOCK_DGRAM | flags, 0)
    if fd < 0 { -1 } else { fd }
}

// Linux ifreq starts with a NUL-terminated IFNAMSIZ name and the union
// containing ifr_ifindex. Reuse the actual socket for the read-only ioctl.
pub fn os_net_scope(fd: i64, name: str) -> i64 {
    let n = str.len(name)
    if n == 0 || n >= 16 { return -1 }
    let req = __mem.stack_alloc(40)
    __mem.memset(req, 0, 40)
    __mem.memcpy(req, __mem.ptr_of(name), n)
    var rc = __sys.call3(SYS_IOCTL, fd, SIOCGIFINDEX, req)
    while sys_is_eintr(rc) { rc = __sys.call3(SYS_IOCTL, fd, SIOCGIFINDEX, req) }
    if rc < 0 { return -1 }
    __mem.load_i32(req, 16)
}

fn net_build_sockaddr_in(sa: i64, ip_net: i64, port: i64) {
    __mem.store_u16(sa, 0, AF_INET)
    __mem.store_u8(sa, 2, port >> 8)
    __mem.store_u8(sa, 3, port)
    __mem.store_u32(sa, 4, ip_net)
    __mem.store_i64(sa, 8, 0)
}

fn net_setsockopt_i32(fd: i64, level: i64, optname: i64, val: i64) -> i64 {
    let ptr = __mem.stack_alloc(4)
    __mem.store_u32(ptr, 0, val)
    __sys.call5(SYS_SETSOCKOPT, fd, level, optname, ptr, 4)
}

pub fn os_net_error(fd: i64) -> i64 {
    let p = __mem.stack_alloc(8)
    __mem.store_u32(p, 4, 4)
    if __sys.call5(SYS_GETSOCKOPT, fd, SOL_SOCKET, SO_ERROR, p, p + 4) < 0 { return -1 }
    __mem.load_u32(p, 0)
}

fn poll_ready(rev: i64) -> i64 {
    var ev: i64 = 0
    if (rev & POLLIN) != 0 { ev = ev | NET_READABLE }
    if (rev & POLLOUT) != 0 { ev = ev | NET_WRITABLE }
    if (rev & (POLLHUP | POLLRDHUP)) != 0 { ev = ev | NET_HUP }
    if (rev & POLLERR) != 0 { ev = ev | NET_ERROR }
    ev
}

pub fn os_net_poll(fd: i64, events: i64, timeout_ms: i64) -> i64 {
    var mask: i64 = 0
    if (events & NET_READABLE) != 0 { mask = mask | POLLIN }
    if (events & NET_WRITABLE) != 0 { mask = mask | POLLOUT }
    if fd < 0 { return -1 }
    let p = __mem.stack_alloc(8)
    __mem.store_u32(p, 0, fd)
    __mem.store_u16(p, 4, mask)
    let start = if timeout_ms > 0 { os_monotonic_ns() } else { 0 }
    var wait = timeout_ms
    while true {
        let r = linux_poll(p, 1, wait)
        if sys_is_eintr(r) {
            if timeout_ms >= 0 {
                let elapsed = (os_monotonic_ns() - start) / 1000000
                if elapsed >= timeout_ms { return 0 }
                wait = timeout_ms - elapsed
            }
            continue
        }
        if r < 0 { return -1 }
        if r == 0 { return 0 }
        let rev = __mem.load_u16(p, 6)
        if (rev & POLLNVAL) != 0 { return -1 }
        return poll_ready(rev)
    }
    0
}

/// Sets or clears `O_NONBLOCK` on `fd`. Returns `1` on success, `0` on failure.
pub fn os_net_nonblocking(fd: i64, nb: i64) -> i64 {
    if fd < 0 { return 0 }
    let flags = __sys.call3(SYS_FCNTL, fd, F_GETFL, 0)
    if flags < 0 { return 0 }
    let nflags = if nb != 0 { flags | O_NONBLOCK } else { flags & (~O_NONBLOCK) }
    let rc = __sys.call3(SYS_FCNTL, fd, F_SETFL, nflags)
    if rc >= 0 { 1 } else { 0 }
}

/// Enables or disables `TCP_NODELAY` on `fd`.
pub fn os_net_nodelay(fd: i64, on: i64) {
    if fd < 0 { return }
    let v = if on != 0 { 1 } else { 0 }
    let _ = net_setsockopt_i32(fd, IPPROTO_TCP, TCP_NODELAY, v)
}

/// Configures TCP keepalive options on `fd` (Linux: SO_KEEPALIVE=9, TCP_KEEPIDLE=4, TCP_KEEPINTVL=5, TCP_KEEPCNT=6).
pub fn os_net_keepalive(fd: i64, on: i64, idle: i64, interval: i64, count: i64) {
    if fd < 0 { return }
    let _ = net_setsockopt_i32(fd, SOL_SOCKET, 9, if on != 0 { 1 } else { 0 })
    if on != 0 {
        if idle > 0 { let _ = net_setsockopt_i32(fd, IPPROTO_TCP, 4, idle) }
        if interval > 0 { let _ = net_setsockopt_i32(fd, IPPROTO_TCP, 5, interval) }
        if count > 0 { let _ = net_setsockopt_i32(fd, IPPROTO_TCP, 6, count) }
    }
}

/// Non-blocking 1-byte peek to check whether peer closed the connection:
/// returns 0 if idle/alive, 1 if EOF/closed/error, 2 if unread data is waiting.
pub fn os_net_peek_status(fd: i64) -> i64 {
    if fd < 0 { return 1 }
    let rev = os_net_poll(fd, NET_READABLE, 0)
    if rev == 0 { return 0 }
    if rev < 0 || (rev & (NET_HUP | NET_ERROR)) != 0 { return 1 }
    let b = __mem.stack_alloc(1)
    // MSG_PEEK (2) | MSG_DONTWAIT (0x40)
    let rc = __sys.call6(SYS_RECVFROM, fd, b, 1, 0x42, 0, 0)
    if rc == 0 { return 1 }
    if rc > 0 { return 2 }
    if sys_is_eagain(rc) || sys_is_eintr(rc) { return 0 }
    1
}

/// Sets `SO_RCVTIMEO` and `SO_SNDTIMEO` in milliseconds on `fd`.
pub fn os_net_timeout(fd: i64, ms: i64) {
    if fd < 0 { return }
    let eff = if ms > 0 { ms } else { 0 }
    let tv = __mem.stack_alloc(16)
    __mem.store_u64(tv, 0, eff / 1000)
    __mem.store_u64(tv, 8, (eff % 1000) * 1000)
    let _ = __sys.call5(SYS_SETSOCKOPT, fd, SOL_SOCKET, SO_RCVTIMEO, tv, 16)
    let _ = __sys.call5(SYS_SETSOCKOPT, fd, SOL_SOCKET, SO_SNDTIMEO, tv, 16)
}

/// Closes socket descriptor `fd` if valid.
pub fn os_net_close(fd: i64) {
    if fd >= 0 {
        let _ = __sys.call1(SYS_CLOSE, fd)
    }
}

pub fn os_net_connect(fd: i64, ip_net: i64, port: i64) -> i64 {
    let sa = __mem.stack_alloc(16)
    net_build_sockaddr_in(sa, ip_net, port)
    let rc = __sys.call3(SYS_CONNECT, fd, sa, 16)
    if sys_is_einprogress(rc) || sys_is_eintr(rc) { return NET_WOULD_BLOCK }
    if rc < 0 { -1 } else { 0 }
}

pub fn os_net_connect6(fd: i64, sa: i64) -> i64 {
    if __mem.load_i64(sa, 8) == 0 && __mem.load_u32(sa, 16) == 0xFFFF0000 {
        if net_setsockopt_i32(fd, IPPROTO_IPV6, IPV6_V6ONLY, 0) < 0 { return -1 }
    }
    let rc = __sys.call3(SYS_CONNECT, fd, sa, 28)
    if sys_is_einprogress(rc) || sys_is_eintr(rc) { return NET_WOULD_BLOCK }
    if rc < 0 { -1 } else { 0 }
}

pub fn os_net_bind6(fd: i64, sa: i64, reuseport: i64) -> i64 {
    if net_setsockopt_i32(fd, IPPROTO_IPV6, IPV6_V6ONLY, 1) < 0 { return -1 }
    if net_setsockopt_i32(fd, SOL_SOCKET, SO_REUSEADDR, 1) < 0 { return -1 }
    if reuseport != 0 && net_setsockopt_i32(fd, SOL_SOCKET, SO_REUSEPORT, 1) < 0 { return -1 }
    if __sys.call3(SYS_BIND, fd, sa, 28) < 0 { -1 } else { 0 }
}

pub fn os_net_bind(fd: i64, ip_net: i64, port: i64, reuseport: i64) -> i64 {
    let _ = net_setsockopt_i32(fd, SOL_SOCKET, SO_REUSEADDR, 1)
    if reuseport != 0 {
        let _ = net_setsockopt_i32(fd, SOL_SOCKET, SO_REUSEPORT, 1)
    }
    let sa = __mem.stack_alloc(16)
    net_build_sockaddr_in(sa, ip_net, port)
    if __sys.call3(SYS_BIND, fd, sa, 16) < 0 { -1 } else { 0 }
}

pub fn os_net_listen(fd: i64, backlog: i64) -> i64 {
    if __sys.call2(SYS_LISTEN, fd, backlog) < 0 { -1 } else { 0 }
}

pub fn os_net_sockaddr(fd: i64, peer: i64, p: i64) -> i64 {
    __mem.store_u32(p, 28, 28)
    let op = if peer != 0 { SYS_GETPEERNAME } else { SYS_GETSOCKNAME }
    if __sys.call3(op, fd, p, p + 28) < 0 { return -1 }
    let n = __mem.load_u32(p, 28)
    if n == 16 && __mem.load_u16(p, 0) == AF_INET { return 4 }
    if n == 28 && __mem.load_u16(p, 0) == AF_INET6 { return 6 }
    -1
}

pub fn os_net_addr(fd: i64, peer: i64) -> i64 {
    let p = __mem.stack_alloc(32)
    if os_net_sockaddr(fd, peer, p) != 4 { return -1 }
    let port = (__mem.load_u8(p, 2) << 8) | __mem.load_u8(p, 3)
    __mem.load_u32(p, 4) | (port << 32)
}

// SOCK_NONBLOCK in accept4 applies only to the new socket. A try_accept
// also needs O_NONBLOCK on the listener, even with an empty accept queue.
// HTTP workers (nb == 2) already own nonblocking listeners.
pub fn os_net_accept(listen_fd: i64, nb: i64, addr: i64) -> i64 {
    os_net_accept_addr(listen_fd, nb, addr, 16)
}

pub fn os_net_accept_addr(listen_fd: i64, nb: i64, addr: i64, capacity: i64) -> i64 {
    if listen_fd < 0 { return -1 }
    var restore: i64 = -1
    if nb == 1 {
        let flags = __sys.call3(SYS_FCNTL, listen_fd, F_GETFL, 0)
        if flags < 0 { return -1 }
        if (flags & O_NONBLOCK) == 0 {
            if __sys.call3(SYS_FCNTL, listen_fd, F_SETFL, flags | O_NONBLOCK) < 0 { return -1 }
            restore = flags
        }
    }
    let flags = if nb != 0 { SOCK_CLOEXEC | SOCK_NONBLOCK } else { SOCK_CLOEXEC }
    let addr_len = if addr != 0 { addr + capacity } else { 0 }
    var fd: i64 = -1
    while true {
        if addr != 0 { __mem.store_u32(addr, capacity, capacity) }
        fd = __sys.call4(SYS_ACCEPT4, listen_fd, addr, addr_len, flags)
        if !sys_is_eintr(fd) { break }
    }
    if restore >= 0 { let _ = __sys.call3(SYS_FCNTL, listen_fd, F_SETFL, restore) }
    if sys_is_eagain(fd) { return NET_WOULD_BLOCK }
    if fd < 0 { return -1 }
    fd
}

fn net_io_result(n: i64) -> i64 {
    if n >= 0 { return n }
    if sys_is_eagain(n) { return NET_WOULD_BLOCK }
    -1
}

pub fn os_net_send(fd: i64, ptr: i64, len: i64, ip: i64, port: i64) -> i64 {
    var sa = 0
    var addr_len = 0
    if ip >= 0 {
        sa = __mem.stack_alloc(16)
        net_build_sockaddr_in(sa, ip, port)
        addr_len = 16
    }
    while true {
        let n = __sys.call6(SYS_SENDTO, fd, ptr, len, MSG_NOSIGNAL, sa, addr_len)
        if !sys_is_eintr(n) { return net_io_result(n) }
    }
    -1
}

pub fn os_net_recv(fd: i64, ptr: i64, len: i64, addr: i64, nb: i64) -> i64 {
    let flags = if nb != 0 { MSG_DONTWAIT } else { 0 }
    let addr_len = if addr != 0 { addr + 16 } else { 0 }
    while true {
        if addr != 0 { __mem.store_u32(addr, 16, 16) }
        let n = __sys.call6(SYS_RECVFROM, fd, ptr, len, flags, addr, addr_len)
        if !sys_is_eintr(n) { return net_io_result(n) }
    }
    -1
}

pub fn os_net_shutdown(fd: i64, how: i64) -> i64 {
    if __sys.call2(SYS_SHUTDOWN, fd, how) == 0 { 0 } else { -1 }
}

pub fn os_net_sendfile(out_fd: i64, in_fd: i64, count: i64) -> i64 {
    while true {
        let n = __sys.call4(SYS_SENDFILE, out_fd, in_fd, 0, count)
        if !sys_is_eintr(n) { return net_io_result(n) }
    }
    -1
}

fn net_unix_socket(path: str, timeout_ms: i64, listen: bool) -> i64 {
    let plen = str.len(path)
    if plen <= 0 || plen >= 108 { return -1 }
    let fd = __sys.call3(SYS_SOCKET, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)
    if fd < 0 { return -1 }
    if timeout_ms > 0 {
        os_net_timeout(fd, timeout_ms)
    }
    let sun = __mem.stack_alloc(110)
    __mem.store_u16(sun, 0, AF_UNIX)
    __mem.memcpy(sun + 2, __mem.ptr_of(path), plen)
    __mem.store_u8(sun, 2 + plen, 0)
    if listen {
        if __sys.call3(SYS_BIND, fd, sun, 2 + plen + 1) < 0 {
            os_net_close(fd)
            return -1
        }
        if os_net_listen(fd, 1024) < 0 {
            os_net_close(fd)
            os_net_unlink(path)
            return -1
        }
    } else if __sys.call3(SYS_CONNECT, fd, sun, 2 + plen + 1) < 0 {
        os_net_close(fd)
        return -1
    }
    fd
}

pub fn os_net_unix_connect(path: str, timeout_ms: i64) -> i64 {
    net_unix_socket(path, timeout_ms, false)
}

pub fn os_net_unix_listen(path: str) -> i64 {
    net_unix_socket(path, 0, true)
}

pub fn os_net_unlink(path: str) {
    if str.len(path) > 0 { let _ = linux_unlink(__mem.ptr_of(path)) }
}

// Resolver configuration and trust stores may follow system symlinks.
pub fn os_net_read_file(path: str) -> Bytes {
    var out = Bytes.new()
    if str.len(path) == 0 { return out }
    let fd = __sys.call4(SYS_OPENAT, AT_FDCWD, __mem.ptr_of(path), O_RDONLY | O_CLOEXEC, 0)
    if fd < 0 { return out }
    while out.len() < 67108864 {
        out.reserve(16384)
        let old_len = out.len()
        let dp = __mem.load_i64(__mem.ptr_of(out))
        let n = linux_read_retry(fd, dp + old_len, 16384)
        if n > 0 {
            out.set_len(old_len + n)
        } else {
            break
        }
    }
    let _ = __sys.call1(SYS_CLOSE, fd)
    out
}

pub fn os_net_hosts() -> Bytes {
    let b = os_net_read_file("/etc/hosts")
    if LINUX_ANDROID == 0 || b.len() > 0 { return b }
    os_net_read_file("/system/etc/hosts")
}

pub fn os_net_resolvers() -> Bytes {
    os_net_read_file("/etc/resolv.conf")
}

pub fn os_net_dns_fallback(host: str, ipv6: i64) -> Bytes {
    linux_dns_fallback(host, ipv6)
}

pub fn os_net_system_ca() -> str {
    if LINUX_ANDROID != 0 {
        let ca = linux_system_ca()
        if str.len(ca) > 0 { return ca }
    }
    var paths = StrVec.with_capacity(7)
    paths.push("/etc/ssl/certs/ca-certificates.crt")
    paths.push("/etc/pki/tls/certs/ca-bundle.crt")
    paths.push("/etc/ssl/ca-bundle.pem")
    paths.push("/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem")
    paths.push("/etc/ssl/cert.pem")
    paths.push("/usr/local/share/certs/ca-root-nss.crt")
    paths.push("/etc/certs/ca-certificates.crt")
    var i: i64 = 0
    while i < paths.len() {
        let b = os_net_read_file(paths.get(i))
        if b.len() > 0 { return b.to_str() }
        i += 1
    }
    ""
}

// Static files are different. Never follow a symlink at any step, and
// never block opening a FIFO before fstat can reject non-regular files.
const NET_IFMT: i64 = 0xF000
const NET_IFREG: i64 = 0x8000
const NET_IFDIR: i64 = 0x4000

pub fn os_net_root(path: str) -> i64 {
    let flags = O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW
    let fd = __sys.call4(SYS_OPENAT, AT_FDCWD, __mem.ptr_of(path), flags, 0)
    if fd < 0 { -1 } else { fd }
}

pub fn os_net_open_at(parent: i64, name: str, directory: i64) -> i64 {
    if parent < 0 || str.len(name) == 0 || name == "." || name == ".." ||
        rt_memchr(__mem.ptr_of(name), 47, str.len(name)) != 0 { return -1 }
    var flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW
    if directory != 0 { flags = flags | O_DIRECTORY }
    let fd = __sys.call4(SYS_OPENAT, parent, __mem.ptr_of(name), flags, 0)
    if fd == 0 - ENOENT { return -2 }
    if fd < 0 { -1 } else { fd }
}

pub fn os_net_file_size(file: i64) -> i64 {
    let p = __mem.stack_alloc(STAT_SIZE)
    if __sys.call2(SYS_FSTAT, file, p) != 0 { return -1 }
    let kind = __mem.load_u32(p, STAT_OFF_MODE) & NET_IFMT
    if kind == NET_IFDIR { return -2 }
    if kind != NET_IFREG { return -1 }
    let size = __mem.load_i64(p, STAT_OFF_SIZE)
    if size < 0 { -1 } else { size }
}

pub fn os_net_file_read(file: i64, ptr: i64, len: i64) -> i64 {
    linux_read_retry(file, ptr, len)
}

pub fn os_net_file_close(file: i64) {
    if file >= 0 { let _ = __sys.call1(SYS_CLOSE, file) }
}

// ===========================================================================
// Linux io_uring and epoll backends
// ===========================================================================

// EventLoop raw struct layout (256 bytes, allocated via `grace_calloc`)
const EL_BACKEND: i64         = 0   // 1 = io_uring, 2 = epoll
const EL_WAKE_FD: i64         = 8
const EL_EP_FD: i64           = 16
const EL_EP_EVENTS: i64       = 24
const EL_EP_CAP: i64          = 32
const EL_RING_FD: i64         = 40
const EL_SQ_RING_PTR: i64     = 48
const EL_SQ_RING_SZ: i64      = 56
const EL_CQ_RING_PTR: i64     = 64
const EL_CQ_RING_SZ: i64      = 72
const EL_SQES_PTR: i64        = 80
const EL_SQES_SZ: i64         = 88
const EL_SQ_HEAD: i64         = 96
const EL_SQ_TAIL: i64         = 104
const EL_SQ_MASK: i64         = 112
const EL_SQ_ARRAY: i64        = 120
const EL_CQ_HEAD: i64         = 128
const EL_CQ_TAIL: i64         = 136
const EL_CQ_MASK: i64         = 144
const EL_CQES: i64            = 152
const EL_SQ_PENDING: i64      = 160
const EL_FD_TAB: i64          = 168 // 16B/entry: [0]=token(8B), [8]=gen(4B), [12]=mask(1B), [13]=active(1B), [14]=armed(1B)
const EL_FD_CAP: i64          = 176
const EL_REARM_FDS: i64       = 184 // 4B/entry (i32)
const EL_REARM_LEN: i64       = 192
const EL_REARM_CAP: i64       = 200
const EL_WAKE_ARMED: i64      = 208
const EL_URING_FEATURES: i64  = 216
const EL_URING_MULTISHOT: i64 = 224
const EL_URING_DISABLED: i64  = 232
const EL_TIMEOUT_SEC: i64     = 240 // inline 16-byte kernel_timespec
const EL_TIMEOUT_NSEC: i64    = 248
const EL_URING_DEFER: i64     = 256 // 1 when IORING_SETUP_DEFER_TASKRUN is active
const EL_STRUCT_SZ: i64       = 264

const EL_FDTAB_STRIDE: i64 = 16
// x86-64 packs epoll_event, AArch64 aligns its data union to 8 bytes.
const EPOLL_EVENT_SZ: i64  = 12 + 4 * LINUX_ARM64
const EPOLL_DATA: i64      = EPOLL_EVENT_SZ - 8
const EPOLL_WAKE_TOK: i64  = -1

const URING_UD_HIGH: i64     = 1 << 63
const URING_UD_WAKE: i64     = (1 << 63) | 1
const URING_UD_TIMEOUT: i64  = (1 << 63) | 2
const URING_UD_REMOVE: i64   = (1 << 63) | 3

@inline
fn uring_poll_mask(ev: i64) -> i64 {
    var p = POLLERR | POLLHUP | POLLRDHUP
    if (ev & NET_READABLE) != 0 { p = p | POLLIN }
    if (ev & NET_WRITABLE) != 0 { p = p | POLLOUT }
    p
}

@inline
fn uring_make_ud(fd: i64, gen: i64) -> i64 {
    ((gen & 0x7FFFFFFF) << 32) | (fd & 0xFFFFFFFF)
}

fn uring_ensure_fd(el: i64, fd: i64) {
    let cap = __mem.load_i64(el, EL_FD_CAP)
    if fd < cap { return }
    var ncap = if cap > 0 { cap } else { 256 }
    while ncap <= fd {
        ncap = if ncap < 4096 { ncap * 2 } else { ncap + 4096 }
    }
    let old_tab = __mem.load_i64(el, EL_FD_TAB)
    let new_tab = linux_net_realloc(old_tab, cap * EL_FDTAB_STRIDE, ncap * EL_FDTAB_STRIDE)
    if new_tab == 0 { return }
    __mem.store_i64(el, EL_FD_TAB, new_tab)
    __mem.store_i64(el, EL_FD_CAP, ncap)
}

fn uring_push_rearm(el: i64, fd: i64) {
    let len = __mem.load_i64(el, EL_REARM_LEN)
    var cap = __mem.load_i64(el, EL_REARM_CAP)
    var arr = __mem.load_i64(el, EL_REARM_FDS)
    if len >= cap {
        let ncap = if cap > 0 { cap * 2 } else { 128 }
        arr = linux_net_realloc(arr, cap * 4, ncap * 4)
        if arr == 0 { return }
        __mem.store_i64(el, EL_REARM_FDS, arr)
        __mem.store_i64(el, EL_REARM_CAP, ncap)
        cap = ncap
    }
    __mem.store_u32(arr, len * 4, fd)
    __mem.store_i64(el, EL_REARM_LEN, len + 1)
}

fn uring_flush_sq(el: i64) -> i64 {
    let pending = __mem.load_i64(el, EL_SQ_PENDING)
    if pending == 0 { return 0 }
    __mem.store_i64(el, EL_SQ_PENDING, 0)
    let ring_fd = __mem.load_i64(el, EL_RING_FD)
    let r = __sys.call6(SYS_IO_URING_ENTER, ring_fd, pending, 0, 0, 0, 0)
    if r < 0 { return -1 }
    0
}

fn uring_cancel_ud(el: i64, ud: i64) {
    let rm = uring_get_sqe(el)
    if rm == 0 { return }
    if __mem.load_i64(el, EL_URING_DEFER) != 0 {
        // Under DEFER_TASKRUN, multishot POLL_ADD can hold pending task_work
        // where POLL_REMOVE returns -EALREADY; ASYNC_CANCEL_ALL cancels it atomically.
        __mem.store_u8(rm, 0, IORING_OP_ASYNC_CANCEL)
        __mem.store_i64(rm, 16, ud)
        __mem.store_u32(rm, 28, IORING_ASYNC_CANCEL_ALL)
        __mem.store_i64(rm, 32, URING_UD_REMOVE)
    } else {
        __mem.store_u8(rm, 0, IORING_OP_POLL_REMOVE)
        __mem.store_i64(rm, 16, ud)
        __mem.store_i64(rm, 32, URING_UD_REMOVE)
    }
}

fn uring_flush_del(el: i64) {
    if __mem.load_i64(el, EL_URING_DISABLED) != 0 { return }
    let pending = __mem.load_i64(el, EL_SQ_PENDING)
    if pending == 0 { return }
    __mem.store_i64(el, EL_SQ_PENDING, 0)
    let ring_fd = __mem.load_i64(el, EL_RING_FD)
    let _ = __sys.call6(SYS_IO_URING_ENTER, ring_fd, pending, 0, IORING_ENTER_GETEVENTS, 0, 0)
}

fn uring_get_sqe(el: i64) -> i64 {
    let sq_mask_p = __mem.load_i64(el, EL_SQ_MASK)
    let sq_head_p = __mem.load_i64(el, EL_SQ_HEAD)
    let sq_tail_p = __mem.load_i64(el, EL_SQ_TAIL)
    let sq_arr_p = __mem.load_i64(el, EL_SQ_ARRAY)
    let sqes_p = __mem.load_i64(el, EL_SQES_PTR)

    let mask = __mem.load_u32(sq_mask_p, 0)
    __atomic.fence()
    var head = __mem.load_u32(sq_head_p, 0)
    let tail = __mem.load_u32(sq_tail_p, 0)
    if ((tail - head) & 0xFFFFFFFF) >= mask + 1 {
        if uring_flush_sq(el) < 0 { return 0 }
        __atomic.fence()
        head = __mem.load_u32(sq_head_p, 0)
        if ((tail - head) & 0xFFFFFFFF) >= mask + 1 { return 0 }
    }
    let idx = tail & mask
    let sqe = sqes_p + idx * 64
    __mem.memset(sqe, 0, 64)
    __mem.store_u32(sq_arr_p, idx * 4, idx)
    __atomic.fence()
    __mem.store_u32(sq_tail_p, 0, (tail + 1) & 0xFFFFFFFF)
    __atomic.fence()
    __mem.store_i64(el, EL_SQ_PENDING, __mem.load_i64(el, EL_SQ_PENDING) + 1)
    sqe
}

fn uring_arm_fd(el: i64, fd: i64) {
    let cap = __mem.load_i64(el, EL_FD_CAP)
    if fd < 0 || fd >= cap { return }
    let e = __mem.load_i64(el, EL_FD_TAB) + fd * EL_FDTAB_STRIDE
    if __mem.load_u8(e, 13) == 0 || __mem.load_u8(e, 14) != 0 { return }
    let sqe = uring_get_sqe(el)
    if sqe == 0 { return }
    let gen = __mem.load_u32(e, 8)
    let mask = __mem.load_u8(e, 12)
    let mshot = __mem.load_i64(el, EL_URING_MULTISHOT)
    __mem.store_u8(sqe, 0, IORING_OP_POLL_ADD)
    __mem.store_u32(sqe, 4, fd)
    __mem.store_u32(sqe, 24, if mshot != 0 { IORING_POLL_ADD_MULTI } else { 0 })
    __mem.store_u32(sqe, 28, uring_poll_mask(mask))
    __mem.store_i64(sqe, 32, uring_make_ud(fd, gen))
    __mem.store_u8(e, 14, 1)
}

fn uring_arm_wake(el: i64) {
    let wake_fd = __mem.load_i64(el, EL_WAKE_FD)
    if __mem.load_i64(el, EL_WAKE_ARMED) != 0 || wake_fd < 0 { return }
    let sqe = uring_get_sqe(el)
    if sqe == 0 { return }
    __mem.store_u8(sqe, 0, IORING_OP_POLL_ADD)
    __mem.store_u32(sqe, 4, wake_fd)
    __mem.store_u32(sqe, 28, POLLIN)
    __mem.store_i64(sqe, 32, URING_UD_WAKE)
    __mem.store_i64(el, EL_WAKE_ARMED, 1)
}

fn uring_try_init_flags(el: i64, defer_worker_enable: i64) -> i64 {
    let params = __mem.stack_alloc(120)
    var rfd: i64 = -1
    var disabled: i64 = 0

    if defer_worker_enable != 0 {
        __mem.memset(params, 0, 120)
        __mem.store_u32(params, 8, IORING_SETUP_R_DISABLED | IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN)
        rfd = __sys.call2(SYS_IO_URING_SETUP, 1024, params)
        if rfd >= 0 { disabled = 1 }
    }
    if rfd < 0 {
        __mem.memset(params, 0, 120)
        __mem.store_u32(params, 8, IORING_SETUP_COOP_TASKRUN)
        rfd = __sys.call2(SYS_IO_URING_SETUP, 1024, params)
    }
    if rfd < 0 {
        __mem.memset(params, 0, 120)
        rfd = __sys.call2(SYS_IO_URING_SETUP, 1024, params)
        if rfd < 0 { return -1 }
    }

    let sq_entries = __mem.load_u32(params, 0)
    let cq_entries = __mem.load_u32(params, 4)
    let features = __mem.load_u32(params, 20)
    let sq_off_head = __mem.load_u32(params, 40)
    let sq_off_tail = __mem.load_u32(params, 44)
    let sq_off_mask = __mem.load_u32(params, 48)
    let sq_off_array = __mem.load_u32(params, 64)
    let cq_off_head = __mem.load_u32(params, 80)
    let cq_off_tail = __mem.load_u32(params, 84)
    let cq_off_mask = __mem.load_u32(params, 88)
    let cq_off_cqes = __mem.load_u32(params, 100)

    let sring_sz = sq_off_array + sq_entries * 4
    let cring_sz = cq_off_cqes + cq_entries * 16
    let sqes_sz = sq_entries * 64

    let sptr = __sys.call6(SYS_MMAP, 0, sring_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_SQ_RING)
    if sys_is_err(sptr) {
        os_net_close(rfd)
        return -1
    }
    let cptr = __sys.call6(SYS_MMAP, 0, cring_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_CQ_RING)
    if sys_is_err(cptr) {
        let _ = __sys.call2(SYS_MUNMAP, sptr, sring_sz)
        os_net_close(rfd)
        return -1
    }
    let sqes = __sys.call6(SYS_MMAP, 0, sqes_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, rfd, IORING_OFF_SQES)
    if sys_is_err(sqes) {
        let _ = __sys.call2(SYS_MUNMAP, cptr, cring_sz)
        let _ = __sys.call2(SYS_MUNMAP, sptr, sring_sz)
        os_net_close(rfd)
        return -1
    }

    __mem.store_i64(el, EL_BACKEND, 1)
    __mem.store_i64(el, EL_RING_FD, rfd)
    __mem.store_i64(el, EL_SQ_RING_PTR, sptr)
    __mem.store_i64(el, EL_SQ_RING_SZ, sring_sz)
    __mem.store_i64(el, EL_CQ_RING_PTR, cptr)
    __mem.store_i64(el, EL_CQ_RING_SZ, cring_sz)
    __mem.store_i64(el, EL_SQES_PTR, sqes)
    __mem.store_i64(el, EL_SQES_SZ, sqes_sz)
    __mem.store_i64(el, EL_SQ_HEAD, sptr + sq_off_head)
    __mem.store_i64(el, EL_SQ_TAIL, sptr + sq_off_tail)
    __mem.store_i64(el, EL_SQ_MASK, sptr + sq_off_mask)
    __mem.store_i64(el, EL_SQ_ARRAY, sptr + sq_off_array)
    __mem.store_i64(el, EL_CQ_HEAD, cptr + cq_off_head)
    __mem.store_i64(el, EL_CQ_TAIL, cptr + cq_off_tail)
    __mem.store_i64(el, EL_CQ_MASK, cptr + cq_off_mask)
    __mem.store_i64(el, EL_CQES, cptr + cq_off_cqes)
    __mem.store_i64(el, EL_URING_FEATURES, features)
    __mem.store_i64(el, EL_URING_MULTISHOT, if (features & IORING_FEAT_EXT_ARG) != 0 { 1 } else { 0 })
    __mem.store_i64(el, EL_URING_DISABLED, disabled)
    __mem.store_i64(el, EL_URING_DEFER, disabled)

    let wfd = __sys.call2(SYS_EVENTFD2, 0, EFD_NONBLOCK | EFD_CLOEXEC)
    __mem.store_i64(el, EL_WAKE_FD, if wfd >= 0 { wfd } else { -1 })
    uring_arm_wake(el)
    0
}

pub fn os_evloop_enable(el: i64) {
    if el == 0 { return }
    if LINUX_ANDROID == 0 && __mem.load_i64(el, EL_BACKEND) == 1 && __mem.load_i64(el, EL_URING_DISABLED) != 0 {
        let rfd = __mem.load_i64(el, EL_RING_FD)
        let _ = __sys.call4(SYS_IO_URING_REGISTER, rfd, IORING_REGISTER_ENABLE_RINGS, 0, 0)
        __mem.store_i64(el, EL_URING_DISABLED, 0)
    }
}

fn epoll_init(el: i64) -> i64 {
    let epfd = __sys.call1(SYS_EPOLL_CREATE1, EPOLL_CLOEXEC)
    if epfd < 0 { return -1 }
    let ep_cap: i64 = 1024
    let ep_evs = grace_calloc(1, ep_cap * EPOLL_EVENT_SZ)
    if ep_evs == 0 {
        os_net_close(epfd)
        return -1
    }
    __mem.store_i64(el, EL_BACKEND, 2)
    __mem.store_i64(el, EL_EP_FD, epfd)
    __mem.store_i64(el, EL_EP_EVENTS, ep_evs)
    __mem.store_i64(el, EL_EP_CAP, ep_cap)

    let wfd = __sys.call2(SYS_EVENTFD2, 0, EFD_NONBLOCK | EFD_CLOEXEC)
    __mem.store_i64(el, EL_WAKE_FD, if wfd >= 0 { wfd } else { -1 })
    if wfd >= 0 {
        let ev = __mem.stack_alloc(EPOLL_EVENT_SZ)
        __mem.store_i64(ev, 0, EPOLLIN | EPOLLET)
        __mem.store_u64(ev, EPOLL_DATA, EPOLL_WAKE_TOK)
        let _ = __sys.call4(SYS_EPOLL_CTL, epfd, EPOLL_CTL_ADD, wfd, ev)
    }
    0
}

pub fn os_evloop_create(backend: str, worker: i64) -> i64 {
    let el = grace_calloc(1, EL_STRUCT_SZ)
    if el == 0 { return 0 }
    __mem.store_i64(el, EL_RING_FD, -1)
    __mem.store_i64(el, EL_EP_FD, -1)
    __mem.store_i64(el, EL_WAKE_FD, -1)
    // Android's seccomp policy blocks io_uring_setup (SIGSYS); always use epoll on Android.
    if LINUX_ANDROID == 0 && !str.eq(backend, "epoll") && uring_try_init_flags(el, worker) == 0 {
        return el
    }
    if epoll_init(el) == 0 {
        return el
    }
    grace_free(el)
    0
}

/// Returns the active event loop backend name (`"io_uring"`, `"epoll"`, or `"none"`).
pub fn os_evloop_backend(el: i64) -> str {
    if el == 0 { return str.concat("none", "") }
    let bk = __mem.load_i64(el, EL_BACKEND)
    if LINUX_ANDROID == 0 && bk == 1 { return str.concat("io_uring", "") }
    if bk == 2 { return str.concat("epoll", "") }
    str.concat("unknown", "")
}

/// Registers `fd` for `events` (`NET_READABLE | NET_WRITABLE`) associated with `token`. Returns `1` on success.
pub fn os_evloop_add(el: i64, fd: i64, events: i64, token: i64) -> i64 {
    if el == 0 || fd < 0 { return 0 }
    if LINUX_ANDROID == 0 && __mem.load_i64(el, EL_BACKEND) == 1 {
        uring_ensure_fd(el, fd)
        if fd >= __mem.load_i64(el, EL_FD_CAP) { return 0 }
        let e = __mem.load_i64(el, EL_FD_TAB) + fd * EL_FDTAB_STRIDE
        if __mem.load_u8(e, 13) != 0 && __mem.load_u8(e, 14) != 0 {
            uring_cancel_ud(el, uring_make_ud(fd, __mem.load_u32(e, 8)))
        }
        let ngen = (__mem.load_u32(e, 8) + 1) & 0x7FFFFFFF
        __mem.store_i64(e, 0, token)
        __mem.store_u32(e, 8, ngen)
        __mem.store_u8(e, 12, events & 255)
        __mem.store_u8(e, 13, 1)
        __mem.store_u8(e, 14, 0)
        uring_arm_fd(el, fd)
        return 1
    }
    epoll_update(el, EPOLL_CTL_ADD, fd, events, token)
}

fn epoll_update(el: i64, op: i64, fd: i64, events: i64, token: i64) -> i64 {
    let epfd = __mem.load_i64(el, EL_EP_FD)
    var mask: i64 = EPOLLRDHUP
    if (events & NET_READABLE) != 0 { mask = mask | EPOLLIN }
    if (events & NET_WRITABLE) != 0 { mask = mask | EPOLLOUT }
    let ev = __mem.stack_alloc(EPOLL_EVENT_SZ)
    __mem.store_i64(ev, 0, mask)
    __mem.store_u64(ev, EPOLL_DATA, token)
    if __sys.call4(SYS_EPOLL_CTL, epfd, op, fd, ev) == 0 { 1 } else { 0 }
}

/// Modifies registered interest mask and `token` for `fd`. Returns `1` on success.
pub fn os_evloop_mod(el: i64, fd: i64, events: i64, token: i64) -> i64 {
    if el == 0 || fd < 0 { return 0 }
    if LINUX_ANDROID == 0 && __mem.load_i64(el, EL_BACKEND) == 1 {
        return os_evloop_add(el, fd, events, token)
    }
    epoll_update(el, EPOLL_CTL_MOD, fd, events, token)
}

/// Removes `fd` from the event loop. Returns `1` on success.
pub fn os_evloop_del(el: i64, fd: i64) -> i64 {
    if el == 0 || fd < 0 { return 0 }
    if LINUX_ANDROID == 0 && __mem.load_i64(el, EL_BACKEND) == 1 {
        let cap = __mem.load_i64(el, EL_FD_CAP)
        if fd < cap {
            let e = __mem.load_i64(el, EL_FD_TAB) + fd * EL_FDTAB_STRIDE
            if __mem.load_u8(e, 13) != 0 {
                let was_armed = __mem.load_u8(e, 14) != 0
                if was_armed {
                    uring_cancel_ud(el, uring_make_ud(fd, __mem.load_u32(e, 8)))
                }
                __mem.store_u8(e, 13, 0)
                __mem.store_u8(e, 14, 0)
                __mem.store_u32(e, 8, (__mem.load_u32(e, 8) + 1) & 0x7FFFFFFF)
                if was_armed {
                    uring_flush_del(el)
                }
            }
        }
        return 1
    }
    let epfd = __mem.load_i64(el, EL_EP_FD)
    if __sys.call4(SYS_EPOLL_CTL, epfd, EPOLL_CTL_DEL, fd, 0) == 0 { 1 } else { 0 }
}

/// Thread-safely wakes a blocked `os_evloop_poll` call via `eventfd2`.
pub fn os_evloop_wake(el: i64) {
    if el == 0 { return }
    let wfd = __mem.load_i64(el, EL_WAKE_FD)
    if wfd >= 0 {
        let one = __mem.stack_alloc(8)
        __mem.store_u64(one, 0, 1)
        while sys_is_eintr(__sys.call3(SYS_WRITE, wfd, one, 8)) {}
    }
}

fn evloop_drain_wake(wake_fd: i64) {
    if wake_fd < 0 { return }
    let tmp = __mem.stack_alloc(8)
    while sys_is_eintr(__sys.call3(SYS_READ, wake_fd, tmp, 8)) {}
}

/// Polls up to `max_events` ready events, writing parallel `tokens` and `events` into the caller's `Vec[i64]`s.
pub fn os_evloop_poll(
    el: i64, mut tokens: Vec[i64], mut events: Vec[i64], max_events: i64, timeout_ms: i64
) -> i64 {
    if el == 0 || max_events <= 0 || max_events > 0x7FFFFFFF / EPOLL_EVENT_SZ { return 0 }

    let bk = __mem.load_i64(el, EL_BACKEND)
    if LINUX_ANDROID == 0 && bk == 1 {
        // Re-arm any fds that fired during previous poll batch
        let rlen = __mem.load_i64(el, EL_REARM_LEN)
        let rarr = __mem.load_i64(el, EL_REARM_FDS)
        var ri: i64 = 0
        while ri < rlen {
            uring_arm_fd(el, __mem.load_i32(rarr, ri * 4))
            ri += 1
        }
        __mem.store_i64(el, EL_REARM_LEN, 0)
        uring_arm_wake(el)

        let cq_head_p = __mem.load_i64(el, EL_CQ_HEAD)
        let cq_tail_p = __mem.load_i64(el, EL_CQ_TAIL)
        let cq_mask_p = __mem.load_i64(el, EL_CQ_MASK)
        let cqes_p = __mem.load_i64(el, EL_CQES)
        let ring_fd = __mem.load_i64(el, EL_RING_FD)

        var head = __mem.load_u32(cq_head_p, 0)
        __atomic.fence()
        var tail = __mem.load_u32(cq_tail_p, 0)
        let has_ready = head != tail

        var to_sub = __mem.load_i64(el, EL_SQ_PENDING)
        __mem.store_i64(el, EL_SQ_PENDING, 0)
        let min_complete = if !has_ready && timeout_ms != 0 { 1 } else { 0 }
        let enter_flags = if min_complete > 0 { IORING_ENTER_GETEVENTS } else { 0 }
        let features = __mem.load_i64(el, EL_URING_FEATURES)

        if !has_ready && timeout_ms > 0 && (features & IORING_FEAT_EXT_ARG) != 0 {
            __mem.store_i64(el, EL_TIMEOUT_SEC, timeout_ms / 1000)
            __mem.store_i64(el, EL_TIMEOUT_NSEC, (timeout_ms % 1000) * 1000000)
            let arg = __mem.stack_alloc(24)
            __mem.memset(arg, 0, 16)
            __mem.store_u64(arg, 16, el + EL_TIMEOUT_SEC)
            let r = __sys.call6(
                SYS_IO_URING_ENTER, ring_fd, to_sub, 1,
                IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG, arg, 24
            )
            if r < 0 && !sys_is_eintr(r) && r != (0 - ERRNO_ETIME) {
                return 0
            }
        } else {
            if !has_ready && timeout_ms > 0 {
                let tsqe = uring_get_sqe(el)
                if tsqe != 0 {
                    __mem.store_i64(el, EL_TIMEOUT_SEC, timeout_ms / 1000)
                    __mem.store_i64(el, EL_TIMEOUT_NSEC, (timeout_ms % 1000) * 1000000)
                    __mem.store_u8(tsqe, 0, IORING_OP_TIMEOUT)
                    __mem.store_u32(tsqe, 4, -1)
                    __mem.store_i64(tsqe, 8, 1) // off = 1 completion
                    __mem.store_i64(tsqe, 16, el + EL_TIMEOUT_SEC)
                    __mem.store_u32(tsqe, 24, 1) // len = 1 timespec
                    __mem.store_i64(tsqe, 32, URING_UD_TIMEOUT)
                    to_sub += __mem.load_i64(el, EL_SQ_PENDING)
                    __mem.store_i64(el, EL_SQ_PENDING, 0)
                }
            }
            if to_sub > 0 || min_complete > 0 {
                let r = __sys.call6(SYS_IO_URING_ENTER, ring_fd, to_sub, min_complete, enter_flags, 0, 0)
                if r < 0 && !sys_is_eintr(r) && r != (0 - ERRNO_ETIME) {
                    return 0
                }
            }
        }

        // Drain CQEs from shared memory ring
        head = __mem.load_u32(cq_head_p, 0)
        __atomic.fence()
        tail = __mem.load_u32(cq_tail_p, 0)
        let mask = __mem.load_u32(cq_mask_p, 0)
        let fd_tab = __mem.load_i64(el, EL_FD_TAB)
        let fd_cap = __mem.load_i64(el, EL_FD_CAP)
        var count: i64 = 0

        while head != tail && count < max_events {
            let cqe = cqes_p + (head & mask) * 16
            let ud = __mem.load_i64(cqe, 0)
            let res = __mem.load_i32(cqe, 8)
            let cflags = __mem.load_u32(cqe, 12)
            head = (head + 1) & 0xFFFFFFFF

            if (ud & URING_UD_HIGH) != 0 {
                if ud == URING_UD_WAKE {
                    __mem.store_i64(el, EL_WAKE_ARMED, 0)
                    evloop_drain_wake(__mem.load_i64(el, EL_WAKE_FD))
                }
                continue
            }
            let fd = ud & 0xFFFFFFFF
            let gen = (ud >> 32) & 0x7FFFFFFF
            if fd < 0 || fd >= fd_cap { continue }
            let e = fd_tab + fd * EL_FDTAB_STRIDE
            if __mem.load_u8(e, 13) == 0 || __mem.load_u32(e, 8) != gen { continue }
            if res == (0 - EINVAL) && __mem.load_i64(el, EL_URING_MULTISHOT) != 0 {
                __mem.store_i64(el, EL_URING_MULTISHOT, 0)
                __mem.store_u8(e, 14, 0)
                uring_push_rearm(el, fd)
                continue
            }
            if (cflags & IORING_CQE_F_MORE) == 0 {
                __mem.store_u8(e, 14, 0)
                uring_push_rearm(el, fd)
            }
            if res < 0 { continue }
            let ev = poll_ready(res)
            if ev != 0 {
                tokens.push(__mem.load_i64(e, 0))
                events.push(ev)
                count += 1
            }
        }
        __atomic.fence()
        __mem.store_u32(cq_head_p, 0, head)
        __atomic.fence()
        return count
    }

    // Linux epoll backend
    var ep_cap = __mem.load_i64(el, EL_EP_CAP)
    var ep_evs = __mem.load_i64(el, EL_EP_EVENTS)
    if max_events > ep_cap {
        let nev = linux_net_realloc(ep_evs, ep_cap * EPOLL_EVENT_SZ, max_events * EPOLL_EVENT_SZ)
        if nev == 0 { return 0 }
        ep_evs = nev
        ep_cap = max_events
        __mem.store_i64(el, EL_EP_EVENTS, ep_evs)
        __mem.store_i64(el, EL_EP_CAP, ep_cap)
    }
    let epfd = __mem.load_i64(el, EL_EP_FD)
    let tms = if timeout_ms < 0 { -1 } else { timeout_ms }
    var n: i64 = 0
    while true {
        n = __sys.call6(SYS_EPOLL_PWAIT, epfd, ep_evs, max_events, tms, 0, 8)
        if sys_is_eintr(n) { continue }
        break
    }
    if n <= 0 { return 0 }

    var count: i64 = 0
    var i: i64 = 0
    while i < n {
        let entry = ep_evs + i * EPOLL_EVENT_SZ
        let ev_bits = __mem.load_u32(entry, 0)
        let data = __mem.load_i64(entry, EPOLL_DATA)
        if data == EPOLL_WAKE_TOK {
            evloop_drain_wake(__mem.load_i64(el, EL_WAKE_FD))
            i += 1
            continue
        }
        var ev: i64 = 0
        if (ev_bits & EPOLLIN) != 0 { ev = ev | NET_READABLE }
        if (ev_bits & EPOLLOUT) != 0 { ev = ev | NET_WRITABLE }
        if (ev_bits & (EPOLLHUP | EPOLLRDHUP)) != 0 { ev = ev | NET_HUP }
        if (ev_bits & EPOLLERR) != 0 { ev = ev | NET_ERROR }
        tokens.push(data)
        events.push(ev)
        count += 1
        i += 1
    }
    count
}

/// Closes and frees all resources associated with EventLoop `el`.
pub fn os_evloop_free(el: i64) {
    if el == 0 { return }
    let wfd = __mem.load_i64(el, EL_WAKE_FD)
    if wfd >= 0 { os_net_close(wfd) }
    let bk = __mem.load_i64(el, EL_BACKEND)
    if LINUX_ANDROID == 0 && bk == 1 {
        let sqes = __mem.load_i64(el, EL_SQES_PTR)
        if sqes != 0 { let _ = __sys.call2(SYS_MUNMAP, sqes, __mem.load_i64(el, EL_SQES_SZ)) }
        let cptr = __mem.load_i64(el, EL_CQ_RING_PTR)
        if cptr != 0 { let _ = __sys.call2(SYS_MUNMAP, cptr, __mem.load_i64(el, EL_CQ_RING_SZ)) }
        let sptr = __mem.load_i64(el, EL_SQ_RING_PTR)
        if sptr != 0 { let _ = __sys.call2(SYS_MUNMAP, sptr, __mem.load_i64(el, EL_SQ_RING_SZ)) }
        let rfd = __mem.load_i64(el, EL_RING_FD)
        if rfd >= 0 { os_net_close(rfd) }
        grace_free(__mem.load_i64(el, EL_FD_TAB))
        grace_free(__mem.load_i64(el, EL_REARM_FDS))
    } else if bk == 2 {
        let epfd = __mem.load_i64(el, EL_EP_FD)
        if epfd >= 0 { os_net_close(epfd) }
        grace_free(__mem.load_i64(el, EL_EP_EVENTS))
    }
    grace_free(el)
}
