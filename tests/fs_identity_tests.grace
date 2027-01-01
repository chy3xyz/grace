// Two names of one file: links, junctions and, on Windows, short names and extended paths.
use std.fs
use std.str
use std.sys

fn run(a: str, b: str, c: str, d: str, e: str) -> bool {
    var v = StrVec.new()
    for s in [a, b, c, d, e] { if str.len(s) > 0 { v.push(s) } }
    sys.exec_capture(v) == 0
}

fn win() -> bool { str.eq(sys.os(), "windows") }

test "file_id and link_count see through names" {
    let dir = fs.make_temp_dir("grace_ident_")
    defer { let _ = fs.remove_all(dir) }
    let a = fs.path_join(dir, "a.txt")
    let b = fs.path_join(dir, "b.txt")
    let _ = fs.write_text(a, "a"); let _ = fs.write_text(b, "a")
    let id = fs.file_id(a)
    assert(str.len(id) > 2 && str.eq(id, fs.file_id(a)) && !str.eq(id, fs.file_id(b)))
    assert(fs.link_count(a) == 1)
    assert(str.len(fs.file_id(fs.path_join(dir, "none"))) == 0 && fs.link_count(fs.path_join(dir, "none")) == 0)
    assert(str.len(fs.file_id(dir)) > 2 && !str.eq(fs.file_id(dir), id))
    let hard = fs.path_join(dir, "hard.txt")
    let made = if win() { run("cmd", "/c", "mklink /H " + hard + " " + a, "", "") } else { run("ln", a, hard, "", "") }
    assert(made && str.eq(fs.file_id(hard), id) && fs.link_count(a) == 2)
}

test "abs_path resolves directory links, also for files that do not exist yet" {
    let dir = fs.abs_path(fs.make_temp_dir("grace_ident_"))
    defer { let _ = fs.remove_all(dir) }
    let real = fs.path_join(dir, "a_real_directory")
    let link = fs.path_join(dir, "link")
    assert(fs.mkdir_all(real))
    let _ = fs.write_text(fs.path_join(real, "f.txt"), "x")
    assert(if win() { run("cmd", "/c", "mklink /J " + link + " " + real, "", "") } else { run("ln", "-s", real, link, "") })
    assert(str.eq(fs.abs_path(fs.path_join(link, "f.txt")), fs.path_join(real, "f.txt")))
    assert(str.eq(fs.realpath(link), real))
    assert(str.eq(fs.abs_path(fs.path_join(link, "new.txt")), fs.path_join(real, "new.txt")))
    assert(str.eq(fs.file_id(link), fs.file_id(real)))
    if win() {
        assert(str.eq(fs.abs_path("\\\\?\\" + link + "\\f.txt"), fs.path_join(real, "f.txt")))
        assert(str.eq(str.to_lower(fs.abs_path(str.to_upper(link) + "\\F.TXT")), str.to_lower(fs.path_join(real, "f.txt"))))
    }
}
