// tests/cli_tty_tests.grace — TTY detection must use real file descriptors,
// not the TERM environment variable (bootstrap/build.sh CLI smoke regression).

use std.fs
use std.str
use std.sys
use std.cli

fn grace_bin() -> str with fs.Read {
    fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
}

fn set_env_restore(key: str, val: str, had: bool, old: str) {
    if had { let _ = sys.set_env(key, old) } else { let _ = sys.unset_env(key) }
}

test "TERM does not turn piped stdin or stdout into a terminal" {
    let had_term = sys.has_env("TERM")
    let old_term = sys.env("TERM")
    let had_nc = sys.has_env("NO_COLOR")
    let old_nc = sys.env("NO_COLOR")
    let had_fc = sys.has_env("FORCE_COLOR")
    let old_fc = sys.env("FORCE_COLOR")
    let _ = sys.set_env("TERM", "xterm-256color")
    let _ = sys.unset_env("NO_COLOR")
    let _ = sys.unset_env("FORCE_COLOR")
    defer {
        set_env_restore("TERM", "", had_term, old_term)
        set_env_restore("NO_COLOR", "", had_nc, old_nc)
        set_env_restore("FORCE_COLOR", "", had_fc, old_fc)
    }

    var argv = StrVec.new()
    argv.push(grace_bin())
    argv.push("run")
    argv.push("examples/cli_grep_tool.grace")
    argv.push("--")
    argv.push("-n")
    argv.push("grace-[a-z]+")
    let rc = sys.exec_capture_stdin(argv, "alpha\ngrace-fast\nbeta\n")
    let out = sys.last_stdout()
    assert rc == 0, out
    assert str.contains(out, "2:grace-fast"), out
    assert !str.contains(out, "\u{1b}"), "piped output must not contain ANSI escapes: " + out
}

test "NO_COLOR and FORCE_COLOR override TTY detection" {
    let had_term = sys.has_env("TERM")
    let old_term = sys.env("TERM")
    let had_nc = sys.has_env("NO_COLOR")
    let old_nc = sys.env("NO_COLOR")
    let had_fc = sys.has_env("FORCE_COLOR")
    let old_fc = sys.env("FORCE_COLOR")
    let _ = sys.set_env("TERM", "xterm-256color")
    defer {
        set_env_restore("TERM", "", had_term, old_term)
        set_env_restore("NO_COLOR", "", had_nc, old_nc)
        set_env_restore("FORCE_COLOR", "", had_fc, old_fc)
    }

    var argv = StrVec.new()
    argv.push(grace_bin())
    argv.push("run")
    argv.push("examples/cli_grep_tool.grace")
    argv.push("--")
    argv.push("-n")
    argv.push("grace-[a-z]+")

    let _ = sys.set_env("FORCE_COLOR", "1")
    let _ = sys.unset_env("NO_COLOR")
    assert sys.exec_capture_stdin(argv, "alpha\ngrace-fast\nbeta\n") == 0
    assert str.contains(sys.last_stdout(), "\u{1b}[32m2\u{1b}[0m:grace-fast"), sys.last_stdout()

    let _ = sys.unset_env("FORCE_COLOR")
    let _ = sys.set_env("NO_COLOR", "1")
    assert sys.exec_capture_stdin(argv, "alpha\ngrace-fast\nbeta\n") == 0
    assert str.contains(sys.last_stdout(), "2:grace-fast"), sys.last_stdout()
    assert !str.contains(sys.last_stdout(), "\u{1b}"), sys.last_stdout()
}

test "cli color helpers degrade gracefully under env.allow_keys" {
    var allowed = StrVec.new()
    allowed.push("GRACE_TEST_UNRELATED_KEY")
    with env.allow_keys(allowed) {
        let _ = cli.color_enabled()
        let styled = cli.red("safe")
        assert str.contains(styled, "safe"), styled
    }
}
