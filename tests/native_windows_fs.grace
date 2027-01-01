use std.rt_arch.{ARCH_ARM64}
// Build with --backend native --target windows-x64 and run the PE on Windows.
// The executable doubles as its child fixture, with no shell or external tools.
use std.fs
use std.sys
use std.time
use std.str
use std.term
use std.sandbox
use std.rt_fs_sys_time.{fs_temp_dir_create}

fn check_paths() {
    assert fs.path_parent("C:\\dir") == "C:\\"
    assert fs.path_parent("C:/dir/sub/") == "C:/dir"
    assert fs.path_parent("\\\\server\\share\\dir") == "\\\\server\\share\\"
    assert fs.path_join("C:\\dir", "a.txt") == "C:\\dir\\a.txt"
    assert fs.path_join("D:/other", "C:\\dir") == "C:\\dir"
    assert fs.path_stem("C:\\a.b\\.profile") == ".profile"
    assert fs.path_ext("C:\\a.b\\.profile") == ""
    assert fs.path_ext("C:\\a.b/c.tar.gz") == "gz"
    assert fs.glob_match("**/src/*.gr[a-z]ce", "C:\\a\\src\\b.grace")
    assert !fs.glob_match("*", "a\\b")
}

fn check_files(root: str) with fs.Read + fs.Write {
    let made = fs.path_join(root, "子目录\\🌏")
    assert(fs.mkdir_all(made) && fs.mkdir_all(made), "recursive mkdir")
    let dir = fs.abs_path(made) // the temp directory may have an 8.3 name
    let file = fs.path_join(dir, "a b.txt")
    assert(fs.write_text(file, "one\r\n"), "create text")
    assert(fs.append_text(file, "two\n"), "append text")
    assert(fs.is_file(file) && !fs.is_dir(file) && !fs.mkdir_all(file), "file type")
    assert(fs.file_size(file) == 9 && fs.mtime_sec(file) > 0, "metadata")
    let lines = fs.read_lines(file)
    assert(lines.len() == 2 && lines.get(0) == "one" && lines.get(1) == "two", "CRLF lines")
    let old = sys.cwd()
    assert(sys.chdir(dir) && fs.abs_path(sys.cwd()) == dir, "Unicode cwd")
    assert(fs.abs_path(".\\a b.txt") == file && fs.read_text("a b.txt") == "one\r\ntwo\n", "relative path")
    assert sys.chdir(old)
    let link = fs.path_join(dir, "hard")
    assert(fs.hard_link(file, link), "hard link")
    assert(!fs.copy_file(file, link) && fs.file_size(file) == 9, "same-file copy")
    assert fs.remove(link)
    let dest = fs.path_join(dir, "z")
    assert(fs.copy_file(file, dest) && fs.read_text(dest) == "one\r\ntwo\n", "copy")
    var data = Bytes.zeroed(131075)
    data[0] = 255
    data[131074] = 128
    assert fs.write_bytes(file, data)
    assert(fs.rename(file, dest) && !fs.exists(file), "replace existing file")
    let raw = fs.read_bytes(dest)
    assert(raw.len() == data.len() && raw.slice_eq(0, data.len(), data, 0), "binary round trip")
    assert(fs.write_text(file, "") && fs.file_size(file) == 0, "empty file")
    let entries = fs.list_dir(dir)
    assert(entries.len() == 2 && entries.get(0) == "a b.txt" && entries.get(1) == "z", "sorted names")
    let paths = fs.walk_dir(root)
    assert(paths.len() == 2 && paths.get(0) == file && paths.get(1) == dest, "sorted walk")
    let deep = fs.path_join(dir, str.repeat("abcdefghij\\", 26) + "末尾")
    assert(fs.mkdir_all(deep), "long directory path")
    let long_path = fs.path_join(deep, "🪟.txt")
    assert(fs.write_text(long_path, "text") && fs.read_text(long_path) == "text", "extended path")
    assert fs.remove_all(fs.path_join(root, "子目录") + "\\")
    assert(!fs.exists(dir) && fs.file_size(file) == -1 && fs.read_text(file) == "", "missing file")
}

fn run_child() -> i64 {
    if sys.arg(1) == "--echo" {
        assert(sys.argc() == 6 && sys.arg(2) == "" && sys.arg(3) == "hello world\\", "empty and trailing slash")
        assert(sys.arg(4) == "a\\\"b" && sys.arg(5) == "世界🌏", "quotes and Unicode")
        assert(sys.env("GRACE_WINDOWS_FS_ENV") == "环境🌏", "child environment")
        // Exceed both pipe capacities before reading stdin.
        eprint(str.repeat("err", 50000))
        print(str.repeat("out", 50000))
        assert(sys.read_stdin_line() == "input" && sys.read_stdin_bytes(3) == "abc", "shared stdin buffer")
        print(sys.read_stdin_all())
        assert(sys.stdin_eof(), "EOF")
        return 7
    }
    if sys.arg(1) == "--fail" {
        eprint("failure")
        return 13
    }
    if sys.arg(1) == "--pass" {
        eprint("ignored")
        return 0
    }
    if sys.arg(1) == "--eof" {
        assert sys.read_stdin_all() == "" && sys.stdin_eof()
        return 0
    }
    if sys.arg(1) == "--silent" { return 0 }
    if sys.arg(1) == "--spawn-check" {
        let line = sys.read_stdin_all()
        print("CWD=" + sys.cwd() + "|ENV=" + sys.env("GRACE_SPAWN_EX_VAR") + "|IN=" + line)
        eprint("|ERR_MERGED")
        return 0
    }
    if sys.arg(1) == "--spawn-tree" {
        var cmd = sys.Command.new(sys.arg(0))
        cmd.arg("--sleep-long")
        var grandchild = cmd.spawn()
        print("ready")
        return grandchild.wait()
    }
    if sys.arg(1) == "--sleep-long" {
        time.sleep_ms(30000)
        return 0
    }
    99
}

fn check_exec(root: str) with fs.Read + fs.Write {
    let exe = fs.path_join(root, "child 进程.exe")
    assert(fs.copy_file(sys.arg(0), exe) && fs.chmod_exec(exe), "executable copy")
    let key = "GRACE_WINDOWS_FS_ENV"
    assert(!sys.set_env("bad=name", "value"), "invalid key")
    assert(sys.set_env(key, "") && sys.has_env(key) && sys.env(key) == "", "empty environment variable")
    assert(sys.set_env(key, "环境🌏") && sys.env("grace_windows_fs_env") == "环境🌏", "case-insensitive lookup")
    let original = sys.env("PATH")
    assert sys.set_env("PATH", "\"" + root + "\";" + original)
    assert(sys.find_in_path("child 进程") == exe, "executable lookup")
    var argv = StrVec.new()
    argv.push("child 进程")
    argv.push("--eof")
    assert(sys.exec_capture_stdin(argv, "") == 0, "quoted PATH and immediate EOF")
    assert sys.set_env("PATH", original)
    argv.clear()
    argv.push(exe)
    argv.push("--echo")
    argv.push("")
    argv.push("hello world\\")
    argv.push("a\\\"b")
    argv.push("世界🌏")
    let payload = str.repeat("data\n", 30000)
    assert(sys.exec_capture_stdin(argv, "input\r\nabc" + payload) == 7, "capture exit status")
    assert(sys.last_stdout() == str.repeat("out", 50000) + payload, "large stdin and stdout")
    assert(sys.last_stderr() == str.repeat("err", 50000), "large stderr")
    assert sys.unset_env(key) && !sys.has_env(key)
    argv.clear()
    argv.push(exe)
    argv.push("--silent")
    assert(sys.exec_argv(argv) == 0 && sys.exec_capture(argv) == 0, "inherited stdio")
    assert(sys.last_stderr() == "" && sys.last_stdout() == "", "capture reset")
    var jobs = StrVec.new()
    jobs.push(exe + "\n--pass")
    jobs.push(exe + "\n--fail")
    jobs.push(exe + "\n--pass")
    jobs.push(exe + "\n--fail")
    assert(sys.exec_parallel(jobs, 2) == 13, "parallel status")
    assert(sys.last_stderr() == "failurefailure" && sys.last_stdout() == "", "only failed stderr")
    argv.set(0, fs.path_join(root, "missing.exe"))
    assert(sys.exec_capture(argv) == 127 && sys.last_stderr() == "", "missing executable")
}

fn check_extended(root: str) with fs.Read + fs.Write {
    // Heap-owned string returns must drop cleanly without trapping grace_free
    let self_exe = sys.self_exe()
    assert(str.len(self_exe) > 0 && fs.is_file(self_exe), "sys.self_exe returns live executable")
    assert(fs.readlink(fs.path_join(root, "nope")) == "", "fs.readlink empty owned str")
    assert(str.len(sandbox.apply_landlock(StrVec.new(), false)) > 0, "sandbox.apply_landlock owned error str")

    // Terminal helpers
    let _ = term.is_tty_fd(0)
    let sz = term.size_fd(1)
    assert(sz.cols > 0 && sz.rows > 0, "term.size_fd valid dimensions")

    // sys.env_entries() live enumeration
    assert(sys.set_env("GRACE_WIN_ENUM_TEST", "enum_val"), "set env for enum")
    let entries = sys.env_entries()
    var saw_enum = false
    var ei: i64 = 0
    while ei < entries.len() {
        if str.eq(entries.get(ei), "GRACE_WIN_ENUM_TEST=enum_val") { saw_enum = true }
        ei += 1
    }
    assert(saw_enum, "sys.env_entries enumerates live environment")
    assert(sys.unset_env("GRACE_WIN_ENUM_TEST"), "unset enum env")

    // sys.Command streaming pipes, custom env, cwd, merged stderr, poll_stdout, wait
    let sub = fs.path_join(root, "spawn_cwd")
    assert(fs.mkdir_all(sub), "create spawn cwd")
    var cmd = sys.Command.new(self_exe)
    cmd.arg("--spawn-check")
    cmd.cwd(sub)
    cmd.env("GRACE_SPAWN_EX_VAR", "win_custom_42")
    cmd.stdin(sys.STDIO_PIPE)
    cmd.stdout(sys.STDIO_PIPE)
    cmd.stderr(sys.STDIO_MERGE)
    var child = cmd.spawn()
    assert(child.is_valid(), "Command.spawn valid handle")
    assert(child.write_stdin("hello-pipe") == 10, "Child.write_stdin")
    child.close_stdin()
    var out = Bytes.new()
    while child.poll_stdout(5000) {
        let chunk = child.read_stdout(4096)
        if chunk.len() == 0 { break }
        out.push_bytes(chunk)
    }
    child.close_pipes()
    let rc = child.wait()
    let out_str = out.to_str()
    assert(rc == 0, "Child.wait exit 0")
    assert(str.contains(out_str, "ENV=win_custom_42"), "custom env passed")
    assert(str.contains(out_str, "IN=hello-pipe"), "stdin pipe delivered")
    assert(str.contains(out_str, "|ERR_MERGED"), "stderr merged into stdout")
    assert(str.contains(out_str, "spawn_cwd"), "custom cwd applied")

    // Child.try_wait + kill
    var kcmd = sys.Command.new(self_exe)
    kcmd.arg("--sleep-long")
    kcmd.stdin(sys.STDIO_NULL)
    kcmd.stdout(sys.STDIO_NULL)
    kcmd.stderr(sys.STDIO_NULL)
    var kchild = kcmd.spawn()
    assert(kchild.is_valid(), "spawn sleeper")
    assert(kchild.try_wait() == -2, "try_wait reports still running")
    assert(kchild.kill(9), "kill sleeper")
    let krc = kchild.wait()
    assert(krc != 0, "killed child non-zero exit")

    // kill_group reaches the grandchild, which holds the other end of the pipe
    var tcmd = sys.Command.new(self_exe)
    tcmd.arg("--spawn-tree")
    tcmd.stdin(sys.STDIO_NULL)
    tcmd.stdout(sys.STDIO_PIPE)
    tcmd.stderr(sys.STDIO_NULL)
    tcmd.new_session(true)
    var tchild = tcmd.spawn()
    assert(tchild.is_valid() && sys.kill(tchild.pid, 0), "spawn tree")
    assert(tchild.poll_stdout(5000) && tchild.read_stdout(64).to_str() == "ready", "grandchild started")
    assert(tchild.kill_group(9), "kill tree")
    assert(tchild.wait() != 0, "killed tree non-zero exit")
    assert(tchild.poll_stdout(5000) && tchild.read_stdout(64).len() == 0, "grandchild killed")
    tchild.close_pipes()
}

fn main() -> i64 with fs.Read + fs.Write {
    if sys.argc() > 1 { return run_child() }
    assert sys.os() == "windows" && sys.arch() == (if ARCH_ARM64 == 1 { "aarch64" } else { "x86_64" })
    assert str.len(sys.home_dir()) > 0
    assert sys.pid() > 0 && sys.cpu_count() > 0
    assert sys.arg(-1) == "" && sys.arg(sys.argc()) == ""
    let sec = time.unix_sec()
    assert sec > 0 && time.unix_ms() >= sec * 1000
    let t = time.now_ns()
    time.sleep_ms(2)
    assert t > 0 && time.now_ns() > t
    assert time.format_iso8601(-1) == "1969-12-31T23:59:59Z"
    assert time.format_http_date(0) == "Thu, 01 Jan 1970 00:00:00 GMT"
    check_paths()
    let root = fs.abs_path(fs_temp_dir_create("grace fs 测试 ")) // may have an 8.3 name
    assert(str.len(root) > 0 && fs.is_dir(root), "create temp directory")
    check_files(root)
    check_exec(root)
    check_extended(root)
    assert(fs.remove_all(root) && !fs.exists(root), "cleanup")
    println("Win64 filesystem, process and time checks passed")
    0
}
