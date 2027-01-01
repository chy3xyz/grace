// Build with --backend native --target windows-x64 and run the PE on Windows.
// The program runs itself in a pseudo console, types into it and reads the screen output.
use std.rt_os.*
use std.str
use std.sys
use std.term
use std.time
use __mem

extern "C" {
    fn CreatePipe(reader: i64, writer: i64, security: i64, size: i64) -> i64
    fn CreatePseudoConsole(size: i64, input: i64, output: i64, flags: i64, console: i64) -> i64
    fn ResizePseudoConsole(console: i64, size: i64) -> i64
    fn ClosePseudoConsole(console: i64)
    fn InitializeProcThreadAttributeList(list: i64, count: i64, flags: i64, size: i64) -> i64
    fn UpdateProcThreadAttribute(list: i64, flags: i64, key: i64, value: i64, size: i64, previous: i64, returned: i64) -> i64
    fn CreateProcessW(app: i64, cmd: i64, process_sa: i64, thread_sa: i64, inherit: i64, flags: i64, env: i64, cwd: i64, startup: i64, info: i64) -> i64
    fn WaitForSingleObject(h: i64, millis: i64) -> i64
    fn GetExitCodeProcess(h: i64, code: i64) -> i64
    fn TerminateProcess(h: i64, code: i64) -> i64
    fn PeekNamedPipe(h: i64, buf: i64, size: i64, read: i64, avail: i64, left: i64) -> i64
    fn ReadFile(h: i64, data: i64, size: i64, count: i64, overlapped: i64) -> i64
    fn WriteFile(h: i64, data: i64, size: i64, count: i64, overlapped: i64) -> i64
    fn CloseHandle(h: i64) -> i64
}

fn data(b: Bytes) -> i64 { __mem.load_i64(__mem.ptr_of(b), 0) }

// ---- Inside the console ----------------------------------------------------

fn hex(b: Bytes) -> str {
    var sb = StringBuilder.new()
    var i: i64 = 0
    while i < b.len() { sb.push_str(str.from_i64(b[i])); sb.push_byte(46); i += 1 }
    sb.finish()
}

fn raw_child() -> i64 {
    assert term.is_tty_fd(0) && term.is_tty_fd(1) && term.has_tty()
    var tty = term.Tty.open()
    assert(tty.is_open() && !tty.is_raw() && tty.enter_raw(), "raw mode")
    assert(!tty.wait(0), "no input yet")
    let t0 = time.now_ns()
    assert(!tty.wait(60), "nothing typed")
    assert(time.now_ns() - t0 >= 50_000_000, "waits for the whole timeout")

    var cap = term.StdioCapture.start()
    assert(cap.is_active() && !cap.poll(0), "capture")
    println("captured é")
    eprintln("and stderr")
    assert cap.poll(1000)
    assert(cap.read(4096).to_str() == "captured é\nand stderr\n", "captured text")
    cap.stop()

    let sz = tty.size()
    tty.write("size ${sz.cols}x${sz.rows} é🌏 ready\r\n")
    while true {
        if !tty.wait(10000) { return 3 }
        let got = tty.read(64)
        if got.len() == 0 { return 4 }
        tty.write("got " + hex(got) + "\r\n")
        if got[0] == 113 { break } // q
        if got[0] == 115 { // s
            let now = tty.size()
            tty.write("now ${now.cols}x${now.rows}\r\n")
        }
    }
    tty.close()
    println("bye ü")
    0
}

fn line_child() -> i64 {
    assert sys.sigint_enable()
    println("line ready")
    let first = sys.read_stdin_line()
    println("first [" + first + "]")
    println("second [" + sys.read_stdin_line() + "]")
    println("interrupted " + (if sys.sigint_poll() { "yes" } else { "no" }) + (if sys.sigint_poll() { " twice" } else { " once" }))
    println("end [" + sys.read_stdin_line() + "] " + (if sys.stdin_eof() { "eof" } else { "more" }))
    sys.sigint_disable()
    0
}

// ---- Outside ---------------------------------------------------------------

struct Console { hpc: i64, input: i64, output: i64, process: i64, seen: Bytes }

fn start(mode: str) -> Console {
    var in_r: i64 = 0
    var in_w: i64 = 0
    var out_r: i64 = 0
    var out_w: i64 = 0
    assert win_u32(CreatePipe(__mem.addr_of(in_r), __mem.addr_of(in_w), 0, 0)) != 0
    assert win_u32(CreatePipe(__mem.addr_of(out_r), __mem.addr_of(out_w), 0, 0)) != 0
    var hpc: i64 = 0
    assert(win_i32(CreatePseudoConsole((25 << 16) | 90, in_r, out_w, 0, __mem.addr_of(hpc))) >= 0, "pseudo console")
    let _ = CloseHandle(in_r)
    let _ = CloseHandle(out_w)
    var size: i64 = 0
    let _ = InitializeProcThreadAttributeList(0, 1, 0, __mem.addr_of(size))
    let attrs = Bytes.zeroed(size)
    assert win_u32(InitializeProcThreadAttributeList(data(attrs), 1, 0, __mem.addr_of(size))) != 0
    assert win_u32(UpdateProcThreadAttribute(data(attrs), 0, 0x20016, hpc, 8, 0, 0)) != 0
    let si = Bytes.zeroed(112)
    __mem.store_i32(data(si), 0, 112)
    __mem.store_i32(data(si), 60, 0x100) // no standard handles of ours, so it takes the console's
    __mem.store_i64(data(si), 104, data(attrs))
    let info = Bytes.zeroed(24)
    let cmd = win_utf8_to_utf16(__mem.ptr_of("\"" + sys.arg(0) + "\" " + mode))
    assert(win_u32(CreateProcessW(0, cmd, 0, 0, 0, 0x80000, 0, 0, data(si), data(info))) != 0, "start in console")
    let _ = CloseHandle(__mem.load_i64(data(info), 8))
    Console { hpc: hpc, input: in_w, output: out_r, process: __mem.load_i64(data(info), 0), seen: Bytes.new() }
}

impl Console {
    // Waits until `text` is on the screen and forgets everything up to it
    fn expect(mut self, text: str) {
        let end = time.now_ns() + 10_000_000_000
        while true {
            let all = self.seen.to_str()
            let at = str.find(all, text)
            if at >= 0 {
                self.seen = Bytes.from_str(str.slice(all, at + str.len(text), str.len(all)))
                return
            }
            var avail: i64 = 0
            let alive = win_u32(PeekNamedPipe(self.output, 0, 0, 0, __mem.addr_of(avail), 0)) != 0
            if win_u32(avail) > 0 {
                let buf = Bytes.zeroed(4096)
                var n: i64 = 0
                let _ = ReadFile(self.output, data(buf), 4096, __mem.addr_of(n), 0)
                self.seen.push_bytes_slice(buf, 0, win_u32(n))
            } else {
                if !alive || time.now_ns() > end {
                    eprintln("waiting for: " + text + "\nscreen: " + str.replace_all(all, "\x1b", "<esc>"))
                    let _ = TerminateProcess(self.process, 9)
                    assert(false, "console output")
                }
                time.sleep_ms(5)
            }
        }
    }

    fn keys(self, s: str) {
        var n: i64 = 0
        assert win_u32(WriteFile(self.input, __mem.ptr_of(s), str.len(s), __mem.addr_of(n), 0)) != 0
    }

    fn finish(self) {
        assert(win_u32(WaitForSingleObject(self.process, 10000)) == 0, "console program ends")
        var code: i64 = 0
        let _ = GetExitCodeProcess(self.process, __mem.addr_of(code))
        assert(win_u32(code) == 0, "console program succeeds")
        let _ = CloseHandle(self.process)
        let _ = CloseHandle(self.input)
        let _ = CloseHandle(self.output) // first, or closing the console may wait for a reader
        ClosePseudoConsole(self.hpc)
    }
}

fn main() -> i64 {
    if sys.arg(1) == "--raw" { return raw_child() }
    if sys.arg(1) == "--line" { return line_child() }

    var c = start("--raw")
    c.expect("size 90x25 é🌏 ready")
    c.keys("a")
    c.expect("got 97.")
    c.keys("é")
    c.expect("got 195.169.")
    c.keys("🌏")
    c.expect("240.159.140.143.")
    c.keys("\x1b[A")
    c.expect("27.91.65.")
    c.keys("\x03")
    c.expect("got 3.")
    c.keys("\r")
    c.expect("got 13.")
    assert win_i32(ResizePseudoConsole(c.hpc, (30 << 16) | 100)) >= 0
    time.sleep_ms(100)
    c.keys("s")
    c.expect("now 100x30")
    c.keys("q")
    c.expect("bye ü")
    c.finish()

    var l = start("--line")
    l.expect("line ready")
    l.keys("héllo\r")
    l.expect("first [héllo]")
    l.keys("dropped\x03")
    time.sleep_ms(200)
    l.keys("kept\r")
    l.expect("second [kept]")
    l.expect("interrupted yes once")
    l.keys("\x04")
    l.expect("end [] eof")
    l.finish()

    println("windows terminal: ok")
    0
}
