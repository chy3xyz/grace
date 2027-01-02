// tests/name_suggestions_tests.grace — "did you mean" suggestions for
// unresolved names: undefined identifiers/functions, unknown methods, enum
// variants, module items and `use` imports.
//
// Rules under test:
//   - suggestions come only from names actually in scope (locals, module
//     declarations, `use` aliases/imports/globs, ambient prelude names, impl
//     methods, enum variants, public items of a foreign module)
//   - private items of another module are never suggested
//   - adjacent transpositions count as one edit (`nrom` -> `norm`)
//   - ties prefer the candidate sharing the longest prefix (`printl` -> `println`)
//   - no close candidate, or a name shorter than 3 bytes, keeps the generic help

use std.fs
use std.str
use std.sys

fn grace_bin() -> str with fs.Read {
    fs.abs_path(sys.env("GRACE_TEST_BIN") ?? "./build/grace")
}

struct ProbeResult {
    code: i64,
    out: str,
    err: str,
}

fn check_src(gbin: str, dir: str, name: str, src: str) -> ProbeResult with fs.Read + fs.Write {
    let f = fs.path_join(dir, name)
    let _ = fs.write_text(f, src)
    var argv = StrVec.new()
    argv.push(gbin)
    argv.push("check")
    argv.push(f)
    let rc = sys.exec_capture(argv)
    ProbeResult { code: rc, out: sys.last_stdout(), err: sys.last_stderr() }
}

test "did you mean suggestions cover unresolved identifiers, functions, methods and variants" {
    let dir = fs.path_join(sys.temp_dir(), "grace_suggest_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()

    // 1. Local typo -> nearest local in scope.
    let r_local = check_src(gbin, dir, "local.grace",
        "fn main() -> i64 {\n    let count = 1\n    let total = 2\n    count + tota\n}\n")
    assert r_local.code == 1, r_local.err
    assert r_local.err.contains("error[undefined_name]: undefined identifier `tota`"), r_local.err
    assert r_local.err.contains("= help: did you mean `total`?"), r_local.err
    assert !r_local.err.contains("`count`?"), r_local.err

    // 2. Module-level function typo -> declared fn; ambient prelude fn wins ties by prefix.
    let r_fn = check_src(gbin, dir, "fn.grace",
        "fn helper_name() -> i64 { 1 }\n\nfn main() -> i64 {\n    helper_nam()\n}\n")
    assert r_fn.code == 1, r_fn.err
    assert r_fn.err.contains("error[undefined_function]: undefined function `helper_nam`"), r_fn.err
    assert r_fn.err.contains("= help: did you mean `helper_name`?"), r_fn.err

    let r_builtin = check_src(gbin, dir, "builtin.grace",
        "fn main() -> i64 {\n    printl(\"hi\")\n    0\n}\n")
    assert r_builtin.code == 1, r_builtin.err
    assert r_builtin.err.contains("error[undefined_function]: undefined function `printl`"), r_builtin.err
    assert r_builtin.err.contains("= help: did you mean `println`?"), r_builtin.err

    // 3. Method typo -> impl methods of the receiver type (transposition = 1 edit).
    let r_method = check_src(gbin, dir, "method.grace",
        "struct Point {\n    pub x: i64,\n    pub y: i64,\n}\n\n" +
        "impl Point {\n    pub fn norm(self) -> i64 { self.x + self.y }\n}\n\n" +
        "fn main() -> i64 {\n    let p = Point { x: 1, y: 2 }\n    p.nrom()\n}\n")
    assert r_method.code == 1, r_method.err
    assert r_method.err.contains("error[undefined_method]: `Point` has no method `nrom`"), r_method.err
    assert r_method.err.contains("= help: did you mean `norm`?"), r_method.err

    // 4. Enum variant typo -> variants of the enum.
    let r_variant = check_src(gbin, dir, "variant.grace",
        "enum Color { Red, Green, Blue }\n\nfn main() -> i64 {\n    let c = Color.Grene\n    0\n}\n")
    assert r_variant.code == 1, r_variant.err
    assert r_variant.err.contains("error[unknown_variant]: enum `Color` has no variant `Grene`"), r_variant.err
    assert r_variant.err.contains("= help: did you mean `Green`?"), r_variant.err
}

test "did you mean suggestions honor use-imports, glob imports and module visibility" {
    let dir = fs.path_join(sys.temp_dir(), "grace_suggest_scope_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()
    assert fs.write_text(fs.path_join(dir, "helpers.grace"),
        "pub fn public_helper() -> i64 { 1 }\n\nfn hidden_helper() -> i64 { 2 }\n")

    // 1. Module-qualified access: std module item typo -> public item suggestion.
    let r_mod = check_src(gbin, dir, "mod_item.grace",
        "use std.fs\n\nfn main() -> i64 {\n    let s = fs.read_txt(\"x\")\n    str.len(s)\n}\n")
    assert r_mod.code == 1, r_mod.err
    assert r_mod.err.contains("error[unknown_module_item]: module `std.fs` has no item `read_txt`"), r_mod.err
    assert r_mod.err.contains("= help: did you mean `read_text`?"), r_mod.err

    // 2. `use std.fs.{read_txt}` (parser import binding) suggests the real item.
    let r_use = check_src(gbin, dir, "use_item.grace",
        "use std.fs.{read_txt}\n\nfn main() -> i64 { 0 }\n")
    assert r_use.code == 1, r_use.err
    assert r_use.err.contains("error[unknown_module_item]: module `std.fs` has no item `read_txt`"), r_use.err
    assert r_use.err.contains("= help: did you mean `read_text`?"), r_use.err

    // 3. Module alias typo -> the alias; aliased symbol typo -> the local alias name.
    let r_alias = check_src(gbin, dir, "alias.grace",
        "use helpers as hlp\n\nfn main() -> i64 {\n    hlpx.public_helper()\n}\n")
    assert r_alias.code == 1, r_alias.err
    assert r_alias.err.contains("error[undefined_name]: undefined identifier `hlpx`"), r_alias.err
    assert r_alias.err.contains("= help: did you mean `hlp`?"), r_alias.err

    let r_sym_alias = check_src(gbin, dir, "sym_alias.grace",
        "use std.fs.{read_text as rd}\n\nfn main() -> i64 {\n    let x = rde(\"f\")\n    str.len(x)\n}\n")
    assert r_sym_alias.code == 1, r_sym_alias.err
    assert r_sym_alias.err.contains("error[undefined_function]: undefined function `rde`"), r_sym_alias.err
    assert r_sym_alias.err.contains("= help: did you mean `rd`?"), r_sym_alias.err

    // 4. Glob imports bring the target module's public items into scope.
    let r_glob = check_src(gbin, dir, "glob.grace",
        "use std.fs.*\n\nfn main() -> i64 {\n    let x = read_txt(\"f\")\n    str.len(x)\n}\n")
    assert r_glob.code == 1, r_glob.err
    assert r_glob.err.contains("error[undefined_function]: undefined function `read_txt`"), r_glob.err
    assert r_glob.err.contains("= help: did you mean `read_text`?"), r_glob.err

    // 5. Public member of a local module is suggested; a private one is not.
    let r_pub = check_src(gbin, dir, "pub_member.grace",
        "use helpers\n\nfn main() -> i64 {\n    helpers.public_helpr()\n}\n")
    assert r_pub.code == 1, r_pub.err
    assert r_pub.err.contains("error[unknown_module_item]: module `helpers` has no item `public_helpr`"), r_pub.err
    assert r_pub.err.contains("= help: did you mean `public_helper`?"), r_pub.err

    let r_priv = check_src(gbin, dir, "priv_member.grace",
        "use helpers\n\nfn main() -> i64 {\n    helpers.hidden_helpr()\n}\n")
    assert r_priv.code == 1, r_priv.err
    assert r_priv.err.contains("error[unknown_module_item]: module `helpers` has no item `hidden_helpr`"), r_priv.err
    assert !r_priv.err.contains("did you mean"), r_priv.err
    assert !r_priv.err.contains("hidden_helper"), r_priv.err
}

test "did you mean stays silent when nothing is close" {
    let dir = fs.path_join(sys.temp_dir(), "grace_suggest_none_" + str.from_i64(sys.pid()))
    defer { let _ = fs.remove_all(dir) }
    let _ = fs.mkdir_all(dir)
    let gbin = grace_bin()

    // Far-away name keeps the generic help unchanged.
    let r_far = check_src(gbin, dir, "far.grace",
        "fn main() -> i64 {\n    let x = zzzzzqqqq\n    0\n}\n")
    assert r_far.code == 1, r_far.err
    assert r_far.err.contains("error[undefined_name]: undefined identifier `zzzzzqqqq`"), r_far.err
    assert r_far.err.contains("= help: declare it locally or import it with `use`"), r_far.err
    assert !r_far.err.contains("did you mean"), r_far.err

    // Names shorter than 3 bytes get no suggestion even when a close name exists.
    let r_short = check_src(gbin, dir, "short.grace",
        "fn main() -> i64 {\n    let ab = 1\n    ab + zz\n}\n")
    assert r_short.code == 1, r_short.err
    assert r_short.err.contains("error[undefined_name]: undefined identifier `zz`"), r_short.err
    assert !r_short.err.contains("did you mean"), r_short.err
}
