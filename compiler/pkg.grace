// compiler/pkg.grace — Grace Package Manifest (`package.grace`), Lockfile (`grace.lock`),
// Local/Git Third-Party Dependency Fetcher, and `grace add / install / remove / pkg` CLI.

use std.str
use std.io
use std.fs
use std.sys
use std.crypto
use std.collections.{Dict}
use compiler.ast.{FFI_POL_UNSPECIFIED, FFI_POL_DENY, FFI_POL_SANDBOX_WASM, FFI_POL_TRUSTED_NATIVE}
use compiler.incr_cache.{incr_blake3_str}
use compiler.gmeta.*

// ---------------------------------------------------------------------------
// Manifest Discovery & Parsing (`package.grace`)
// ---------------------------------------------------------------------------
pub fn pkg_find_root(start_path: str) -> str with fs.Read {
    var dir: str = if str.len(start_path) == 0 { sys.cwd() } else { fs.abs_path(start_path) }
    if fs.is_file(dir) { dir = fs.path_parent(dir) }

    var steps: i64 = 0
    while str.len(dir) > 0 && steps < 16 {
        if fs.is_file(fs.path_join(dir, "package.grace")) {
            return dir
        }
        let parent = fs.path_parent(dir)
        if str.len(parent) == 0 || str.eq(parent, dir) { break }
        dir = parent
        steps += 1
    }
    ""
}

/// Discovers the nearest enclosing `workspace.grace` root directory (or `""`).
pub fn pkg_find_workspace_root(start_path: str) -> str with fs.Read {
    var dir: str = if str.len(start_path) == 0 { sys.cwd() } else { fs.abs_path(start_path) }
    if fs.is_file(dir) { dir = fs.path_parent(dir) }
    var steps: i64 = 0
    while str.len(dir) > 0 && steps < 16 {
        if fs.is_file(fs.path_join(dir, "workspace.grace")) { return dir }
        let parent = fs.path_parent(dir)
        if str.len(parent) == 0 || str.eq(parent, dir) { break }
        dir = parent
        steps += 1
    }
    ""
}

/// Reads `members: ["pkg_a", "pkg_b"]` from `<ws_root>/workspace.grace`.
pub fn pkg_read_workspace_members(ws_root: str) -> StrVec with fs.Read {
    var out = StrVec.new()
    if str.len(ws_root) == 0 { return out }
    let wpath = fs.path_join(ws_root, "workspace.grace")
    if !fs.is_file(wpath) { return out }
    let lines = fs.read_text(wpath).lines()
    var in_m = false
    for ln in lines {
        let tr = ln.trim()
        var scan = ""
        if !in_m && str.starts_with(tr, "members:") {
            let lb = str.find(tr, "[")
            if lb >= 0 { scan = str.slice(tr, lb + 1, str.len(tr)); in_m = true }
        } else if in_m {
            scan = tr
        }
        if in_m && str.len(scan) > 0 {
            let rb = str.find(scan, "]")
            let chunk = if rb >= 0 { str.slice(scan, 0, rb) } else { scan }
            var pos: i64 = 0
            while pos < str.len(chunk) {
                let q1 = str.find_from(chunk, "\"", pos)
                if q1 < 0 { break }
                let q2 = str.find_from(chunk, "\"", q1 + 1)
                if q2 < 0 { break }
                let m = str.slice(chunk, q1 + 1, q2)
                if str.len(m) > 0 { out.push(m) }
                pos = q2 + 1
            }
            if rb >= 0 { in_m = false }
        }
    }
    out
}

// Strips `//` line comments outside double-quoted strings and trims whitespace.
fn pkg_strip_line_comment(line: str) -> str {
    let n = str.len(line)
    var in_str = false
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(line, i)
        if in_str {
            if c == 92 && i + 1 < n { i += 2; continue }
            if c == 34 { in_str = false }
        } else {
            if c == 34 { in_str = true }
            else if c == 47 && i + 1 < n && str.byte_at(line, i + 1) == 47 {
                return str.trim(str.slice(line, 0, i))
            }
        }
        i += 1
    }
    str.trim(line)
}

// Net count of `open_ch` minus `close_ch` outside double-quoted strings.
fn pkg_delim_delta(s: str, open_ch: i64, close_ch: i64) -> i64 {
    let n = str.len(s)
    var in_str = false
    var delta: i64 = 0
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(s, i)
        if in_str {
            if c == 92 && i + 1 < n { i += 2; continue }
            if c == 34 { in_str = false }
        } else {
            if c == 34 { in_str = true }
            else if c == open_ch { delta += 1 }
            else if c == close_ch { delta -= 1 }
        }
        i += 1
    }
    delta
}

// Finds the index of the matching `}` for the `{` at `open_pos` (quote-aware), or -1.
fn pkg_find_matching_brace(s: str, open_pos: i64) -> i64 {
    let n = str.len(s)
    var in_str = false
    var depth: i64 = 0
    var i = open_pos
    while i < n {
        let c = str.byte_at(s, i)
        if in_str {
            if c == 92 && i + 1 < n { i += 2; continue }
            if c == 34 { in_str = false }
        } else {
            if c == 34 { in_str = true }
            else if c == 123 { depth += 1 }
            else if c == 125 {
                depth -= 1
                if depth == 0 { return i }
            }
        }
        i += 1
    }
    -1
}

// Splits a single-line `deps: { ... }` inner body on top-level commas (outside
// nested `{...}`, `[...]`, and `"..."`) and pushes each trimmed entry.
fn pkg_split_top_level_commas(inner: str, mut out: StrVec) {
    let n = str.len(inner)
    var in_str = false
    var bdepth: i64 = 0
    var kdepth: i64 = 0
    var st: i64 = 0
    var i: i64 = 0
    while i < n {
        let c = str.byte_at(inner, i)
        if in_str {
            if c == 92 && i + 1 < n { i += 2; continue }
            if c == 34 { in_str = false }
        } else {
            if c == 34 { in_str = true }
            else if c == 123 { bdepth += 1 }
            else if c == 125 { bdepth -= 1 }
            else if c == 91 { kdepth += 1 }
            else if c == 93 { kdepth -= 1 }
            else if c == 44 && bdepth == 0 && kdepth == 0 {
                let seg = str.trim(str.slice(inner, st, i))
                if str.len(seg) > 0 { out.push(seg) }
                st = i + 1
            }
        }
        i += 1
    }
    let tail = str.trim(str.slice(inner, st, n))
    if str.len(tail) > 0 { out.push(tail) }
}

// Shared manifest pre-processor: strips quote-aware `//` comments and expands
// single-line `deps: { ... }` (including `deps: {}`) into multi-line form so
// all manifest readers (`deps`, `dep_grants`, `ffi`, `caps`, `grants`, `entry`,
// `libs`) share identical normalization and block-skipping semantics.
fn pkg_manifest_lines(raw: str) -> StrVec {
    var out = StrVec.with_capacity(32)
    for ln0 in raw.lines() {
        let tr0 = pkg_strip_line_comment(ln0)
        if str.len(tr0) == 0 { continue }
        if str.starts_with(tr0, "deps:") || str.starts_with(tr0, "test_deps:") {
            let ob = str.find(tr0, "{")
            if ob >= 0 {
                let cb = pkg_find_matching_brace(tr0, ob)
                if cb > ob {
                    out.push(str.slice(tr0, 0, ob + 1))
                    let inner = str.trim(str.slice(tr0, ob + 1, cb))
                    if str.len(inner) > 0 {
                        pkg_split_top_level_commas(inner, mut out)
                    }
                    out.push("}")
                    continue
                }
            }
        }
        out.push(tr0)
    }
    out
}

// Returns top-level manifest lines with `deps: { ... }`, `test_deps: { ... }`,
// and `grants: [ ... ]` blocks cleanly skipped (block-depth aware).
fn pkg_top_level_lines(raw: str) -> StrVec {
    let lines = pkg_manifest_lines(raw)
    var out = StrVec.with_capacity(lines.len())
    var skip_brace: i64 = 0
    var skip_brack: i64 = 0
    var i: i64 = 0
    while i < lines.len() {
        let tr = lines.get(i)
        if skip_brace > 0 {
            skip_brace += pkg_delim_delta(tr, 123, 125)
            if skip_brace < 0 { skip_brace = 0 }
            i += 1
            continue
        }
        if skip_brack > 0 {
            skip_brack += pkg_delim_delta(tr, 91, 93)
            if skip_brack < 0 { skip_brack = 0 }
            i += 1
            continue
        }
        if str.starts_with(tr, "deps:") || str.starts_with(tr, "test_deps:") {
            let d = pkg_delim_delta(tr, 123, 125)
            if d > 0 { skip_brace = d }
            i += 1
            continue
        }
        if str.starts_with(tr, "grants:") {
            let d = pkg_delim_delta(tr, 91, 93)
            if d > 0 { skip_brack = d }
            i += 1
            continue
        }
        out.push(tr)
        i += 1
    }
    out
}

// Shared extractor for `deps: { "alias": Dep { ... } }` entries (handles single-line
// `deps: { ... }`, single-line `Dep { ... }`, and multi-line `Dep { ... }` entries).
fn pkg_read_dep_entries(raw: str, mut out_aliases: StrVec, mut out_bodies: StrVec) {
    let lines = pkg_manifest_lines(raw)
    var deps_depth: i64 = 0
    var skip_brack: i64 = 0
    var skip_test_deps: i64 = 0
    var cur_alias = ""
    var cur_body = StringBuilder.with_capacity(128)
    var in_entry = false
    var i: i64 = 0
    while i < lines.len() {
        let tr = lines.get(i)
        if skip_brack > 0 {
            skip_brack += pkg_delim_delta(tr, 91, 93)
            if skip_brack < 0 { skip_brack = 0 }
            i += 1
            continue
        }
        if skip_test_deps > 0 {
            skip_test_deps += pkg_delim_delta(tr, 123, 125)
            if skip_test_deps < 0 { skip_test_deps = 0 }
            i += 1
            continue
        }
        if deps_depth == 0 {
            if str.starts_with(tr, "grants:") {
                let d = pkg_delim_delta(tr, 91, 93)
                if d > 0 { skip_brack = d }
            } else if str.starts_with(tr, "test_deps:") {
                let d = pkg_delim_delta(tr, 123, 125)
                if d > 0 { skip_test_deps = d }
            } else if str.starts_with(tr, "deps:") && str.find(tr, "{") >= 0 {
                deps_depth = pkg_delim_delta(tr, 123, 125)
                if deps_depth < 0 { deps_depth = 0 }
            }
            i += 1
            continue
        }
        let d = pkg_delim_delta(tr, 123, 125)
        if in_entry {
            cur_body.push_byte(32)
            cur_body.push_str(tr)
            deps_depth += d
            if deps_depth <= 1 {
                out_aliases.push(cur_alias)
                out_bodies.push(cur_body.finish())
                cur_alias = ""
                cur_body = StringBuilder.with_capacity(128)
                in_entry = false
            }
            if deps_depth < 0 { deps_depth = 0 }
            i += 1
            continue
        }
        if str.starts_with(tr, "}") {
            deps_depth += d
            if deps_depth < 0 { deps_depth = 0 }
            i += 1
            continue
        }
        if str.starts_with(tr, "\"") {
            let q2 = str.find_from(tr, "\"", 1)
            if q2 > 1 {
                let al = str.slice(tr, 1, q2)
                let bp = str.find_from(tr, "{", q2)
                if bp >= 0 {
                    let body_part = str.slice(tr, bp, str.len(tr))
                    deps_depth += d
                    if deps_depth <= 1 {
                        out_aliases.push(al)
                        out_bodies.push(body_part)
                    } else {
                        cur_alias = al
                        cur_body = StringBuilder.with_capacity(128)
                        cur_body.push_str(body_part)
                        in_entry = true
                    }
                    if deps_depth < 0 { deps_depth = 0 }
                    i += 1
                    continue
                }
            }
        }
        deps_depth += d
        if deps_depth < 0 { deps_depth = 0 }
        i += 1
    }
}

struct FfiGrantSpec {
    tier: str,
    libs_csv: str,
}

fn pkg_parse_ffi_grant_value(rhs_raw: str) -> FfiGrantSpec {
    let rhs = str.trim(rhs_raw)
    if str.starts_with(rhs, ".TrustedNative") || str.starts_with(rhs, "FfiGrant.TrustedNative") || str.starts_with(rhs, "TrustedNative") {
        var flibs = ""
        let lb = str.find(rhs, "[")
        let rb = if lb >= 0 { str.find_from(rhs, "]", lb) } else { -1 }
        if lb >= 0 && rb > lb {
            let chunk = str.slice(rhs, lb + 1, rb)
            var pos: i64 = 0
            while pos < str.len(chunk) {
                let q1 = str.find_from(chunk, "\"", pos)
                if q1 < 0 { break }
                let q2 = str.find_from(chunk, "\"", q1 + 1)
                if q2 < 0 { break }
                let lb_nm = str.trim(str.slice(chunk, q1 + 1, q2))
                if str.len(lb_nm) > 0 {
                    if str.len(flibs) > 0 { flibs = str.concat(flibs, ",") }
                    flibs = str.concat(flibs, lb_nm)
                }
                pos = q2 + 1
            }
        }
        return FfiGrantSpec { tier: "TrustedNative", libs_csv: flibs }
    }
    if str.starts_with(rhs, ".SandboxWasm") || str.starts_with(rhs, "FfiGrant.SandboxWasm") || str.starts_with(rhs, "SandboxWasm") {
        return FfiGrantSpec { tier: "SandboxWasm", libs_csv: "" }
    }
    FfiGrantSpec { tier: "Deny", libs_csv: "" }
}

/// Reads top-level `ffi: .Deny | .SandboxWasm | .TrustedNative([...])` from `<pkg_root>/package.grace`.
pub fn pkg_read_ffi_policy(pkg_root: str, mut trusted_libs: StrVec) -> i64 with fs.Read {
    if str.len(pkg_root) == 0 { return FFI_POL_UNSPECIFIED }
    let mpath = fs.path_join(pkg_root, "package.grace")
    if !fs.is_file(mpath) { return FFI_POL_UNSPECIFIED }
    let lines = pkg_top_level_lines(fs.read_text(mpath))
    var i: i64 = 0
    while i < lines.len() {
        let tr = lines.get(i)
        if str.starts_with(tr, "ffi:") {
            var rhs = str.trim(str.slice(tr, 4, str.len(tr)))
            if (str.starts_with(rhs, ".TrustedNative") || str.starts_with(rhs, "FfiGrant.TrustedNative") || str.starts_with(rhs, "TrustedNative")) &&
               str.find(rhs, "[") >= 0 && str.find(rhs, "]") < 0
            {
                var sb = StringBuilder.with_capacity(128)
                sb.push_str(rhs)
                var j = i + 1
                while j < lines.len() {
                    let nxt = lines.get(j)
                    sb.push_byte(32)
                    sb.push_str(nxt)
                    if str.find(nxt, "]") >= 0 { break }
                    j += 1
                }
                rhs = sb.finish()
            }
            if str.starts_with(rhs, ".Deny") || str.starts_with(rhs, "FfiGrant.Deny") || str.starts_with(rhs, "Deny") {
                return FFI_POL_DENY
            }
            if str.starts_with(rhs, ".SandboxWasm") || str.starts_with(rhs, "FfiGrant.SandboxWasm") || str.starts_with(rhs, "SandboxWasm") {
                return FFI_POL_SANDBOX_WASM
            }
            if str.starts_with(rhs, ".TrustedNative") || str.starts_with(rhs, "FfiGrant.TrustedNative") || str.starts_with(rhs, "TrustedNative") {
                let spec = pkg_parse_ffi_grant_value(rhs)
                if str.len(spec.libs_csv) > 0 {
                    let parts = str.split(spec.libs_csv, ",")
                    var k: i64 = 0
                    while k < parts.len() {
                        let lb_nm = str.trim(parts.get(k))
                        if str.len(lb_nm) > 0 { trusted_libs.push(lb_nm) }
                        k += 1
                    }
                }
                return FFI_POL_TRUSTED_NATIVE
            }
        }
        i += 1
    }
    FFI_POL_UNSPECIFIED
}

/// Reads per-dependency capability & FFI grants (`Dep { ..., caps: [...], ffi: ... }`).
/// `ffi_libs_csv` holds comma-separated library names for `.TrustedNative([...])` grants.
pub fn pkg_read_dep_grants(
    pkg_root: str, mut aliases: StrVec, mut caps_csv: StrVec,
    mut ffi_tiers: StrVec, mut ffi_libs_csv: StrVec,
) with fs.Read {
    if str.len(pkg_root) == 0 { return }
    let mpath = fs.path_join(pkg_root, "package.grace")
    if !fs.is_file(mpath) { return }
    var ent_aliases = StrVec.with_capacity(8)
    var ent_bodies = StrVec.with_capacity(8)
    pkg_read_dep_entries(fs.read_text(mpath), mut ent_aliases, mut ent_bodies)
    var ei: i64 = 0
    while ei < ent_aliases.len() {
        let al = ent_aliases.get(ei)
        let body = ent_bodies.get(ei)
        // `*` means `Dep.caps` was not declared (backward compatible: no
        // dep-specific capability restriction); any explicit `caps: [...]`
        // (including `[]`) produces a comma list enforced by the checker.
        var cstr = "*"
        let cp = str.find(body, "caps:")
        if cp >= 0 {
            cstr = ""
            let lb = str.find_from(body, "[", cp)
            let rb = if lb >= 0 { str.find_from(body, "]", lb) } else { -1 }
            if lb >= 0 && rb > lb {
                let parts = str.split(str.slice(body, lb + 1, rb), ",")
                var k: i64 = 0
                while k < parts.len() {
                    let tok = pkg_normalize_cap(parts.get(k))
                    if str.len(tok) > 0 {
                        if str.len(cstr) > 0 { cstr = str.concat(cstr, ",") }
                        cstr = str.concat(cstr, tok)
                    }
                    k += 1
                }
            }
        }
        var fstr = "Deny"
        var flibs = ""
        let fp = str.find(body, "ffi:")
        if fp >= 0 {
            let spec = pkg_parse_ffi_grant_value(str.slice(body, fp + 4, str.len(body)))
            fstr = spec.tier
            flibs = spec.libs_csv
        }
        aliases.push(al)
        caps_csv.push(cstr)
        ffi_tiers.push(fstr)
        ffi_libs_csv.push(flibs)
        ei += 1
    }
}

/// Reads structured top-level `grants: [Grant { via: ["a", "b"], caps: [...], ffi: ... }]`.
/// `via_csv` holds slash-joined dependency paths (`"a/b"`), `caps_csv` normalized
/// comma-separated capabilities, `ffi_tiers` the grant tier, and `ffi_libs_csv`
/// TrustedNative libraries.
pub fn pkg_read_grants(
    pkg_root: str, mut via_csv: StrVec, mut caps_csv: StrVec,
    mut ffi_tiers: StrVec, mut ffi_libs_csv: StrVec,
) with fs.Read {
    if str.len(pkg_root) == 0 { return }
    let mpath = fs.path_join(pkg_root, "package.grace")
    if !fs.is_file(mpath) { return }
    let lines = pkg_manifest_lines(fs.read_text(mpath))
    var skip_brace: i64 = 0
    var in_grants = false
    var bdepth: i64 = 0
    var gbuf = StringBuilder.with_capacity(256)
    var li: i64 = 0
    while li < lines.len() {
        let tr = lines.get(li)
        if skip_brace > 0 {
            skip_brace += pkg_delim_delta(tr, 123, 125)
            if skip_brace < 0 { skip_brace = 0 }
            li += 1
            continue
        }
        if !in_grants {
            if str.starts_with(tr, "deps:") || str.starts_with(tr, "test_deps:") {
                let d = pkg_delim_delta(tr, 123, 125)
                if d > 0 { skip_brace = d }
                li += 1
                continue
            }
            if str.starts_with(tr, "grants:") {
                let lb = str.find(tr, "[")
                if lb >= 0 {
                    let rest = str.slice(tr, lb, str.len(tr))
                    gbuf.push_str(rest)
                    gbuf.push_byte(10)
                    bdepth = pkg_delim_delta(rest, 91, 93)
                    if bdepth > 0 { in_grants = true }
                    else { break }
                }
            }
        } else {
            gbuf.push_str(tr)
            gbuf.push_byte(10)
            bdepth += pkg_delim_delta(tr, 91, 93)
            if bdepth <= 0 { break }
        }
        li += 1
    }
    let text = gbuf.finish()
    let n = str.len(text)
    if n == 0 { return }
    let lb = str.find(text, "[")
    if lb < 0 { return }
    var gend: i64 = n
    var bd: i64 = 0
    var in_s = false
    var k: i64 = lb
    while k < n {
        let bc = str.byte_at(text, k)
        if in_s {
            if bc == 92 && k + 1 < n { k += 2; continue }
            if bc == 34 { in_s = false }
        } else {
            if bc == 34 { in_s = true }
            else if bc == 91 { bd += 1 }
            else if bc == 93 {
                bd -= 1
                if bd == 0 { gend = k; break }
            }
        }
        k += 1
    }
    var i = lb + 1
    while i < gend {
        let gp = str.find_from(text, "Grant", i)
        if gp < 0 || gp >= gend { break }
        let obl = str.find_from(text, "{", gp)
        if obl < 0 || obl > gend { i = gend + 1; continue }
        let cbr = pkg_find_matching_brace(text, obl)
        if cbr < 0 || cbr > gend { i = gend + 1; continue }
        let body = str.slice(text, obl + 1, cbr)

        var via = ""
        let vp = str.find(body, "via:")
        if vp >= 0 {
            let vlb = str.find_from(body, "[", vp)
            let vrb = if vlb >= 0 { str.find_from(body, "]", vlb) } else { -1 }
            if vlb >= 0 && vrb > vlb {
                let vc = str.slice(body, vlb + 1, vrb)
                var q: i64 = 0
                while q < str.len(vc) {
                    let q1 = str.find_from(vc, "\"", q)
                    if q1 < 0 { break }
                    let q2 = str.find_from(vc, "\"", q1 + 1)
                    if q2 < 0 { break }
                    let seg = str.trim(str.slice(vc, q1 + 1, q2))
                    if str.len(seg) > 0 {
                        if str.len(via) > 0 { via = str.concat(via, "/") }
                        via = str.concat(via, seg)
                    }
                    q = q2 + 1
                }
            }
        }

        var cstr = ""
        let cp = str.find(body, "caps:")
        if cp >= 0 {
            let clb = str.find_from(body, "[", cp)
            let crb = if clb >= 0 { str.find_from(body, "]", clb) } else { -1 }
            if clb >= 0 && crb > clb {
                let parts = str.split(str.slice(body, clb + 1, crb), ",")
                var ck: i64 = 0
                while ck < parts.len() {
                    let tok = pkg_normalize_cap(parts.get(ck))
                    if str.len(tok) > 0 {
                        if str.len(cstr) > 0 { cstr = str.concat(cstr, ",") }
                        cstr = str.concat(cstr, tok)
                    }
                    ck += 1
                }
            }
        }

        var fstr = "Deny"
        var flibs = ""
        let fp = str.find(body, "ffi:")
        if fp >= 0 {
            let spec = pkg_parse_ffi_grant_value(str.slice(body, fp + 4, str.len(body)))
            fstr = spec.tier
            flibs = spec.libs_csv
        }

        if str.len(via) > 0 {
            via_csv.push(via)
            caps_csv.push(cstr)
            ffi_tiers.push(fstr)
            ffi_libs_csv.push(flibs)
        }
        i = cbr + 1
    }
}

fn pkg_extract_quoted_field(line: str, key: str) -> str {
    let needle = str.concat(key, ":")
    let pos = str.find(line, needle)
    if pos < 0 { return "" }
    let rest = str.trim(str.slice(line, pos + str.len(needle), str.len(line)))
    if !str.starts_with(rest, "\"") { return "" }
    let close = str.find_from(rest, "\"", 1)
    if close < 0 { return "" }
    str.slice(rest, 1, close)
}

fn pkg_sanitize_alias(raw: str) -> str {
    var s = raw
    if str.ends_with(s, "/") { s = str.slice(s, 0, str.len(s) - 1) }
    // Keep only final path segment
    var last_sep: i64 = -1
    var i: i64 = 0
    while i < str.len(s) {
        let c = str.byte_at(s, i)
        if c == 47 || c == 92 || c == 58 { last_sep = i }
        i += 1
    }
    if last_sep >= 0 && last_sep + 1 < str.len(s) {
        s = str.slice(s, last_sep + 1, str.len(s))
    }
    if str.ends_with(s, ".git") {
        s = str.slice(s, 0, str.len(s) - 4)
    }
    var sb = StringBuilder.with_capacity(str.len(s))
    i = 0
    while i < str.len(s) {
        let c = str.byte_at(s, i)
        if (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c == 95 {
            sb.push_byte(c)
        } else if c == 45 || c == 46 {
            sb.push_byte(95)
        }
        i += 1
    }
    let out = sb.finish()
    if str.len(out) == 0 { return "pkg" }
    out
}

pub fn pkg_read_entry(pkg_root: str) -> str with fs.Read {
    let mpath = fs.path_join(pkg_root, "package.grace")
    if !fs.is_file(mpath) { return "" }
    let lines = pkg_top_level_lines(fs.read_text(mpath))
    var i: i64 = 0
    while i < lines.len() {
        let e = pkg_extract_quoted_field(lines.get(i), "entry")
        if str.len(e) > 0 { return e }
        i += 1
    }
    ""
}

/// Parses top-level `libs: ["wayland-client", "m"]` from `<pkg_root>/package.grace`.
pub fn pkg_read_libs(pkg_root: str) -> StrVec with fs.Read {
    var out = StrVec.new()
    if str.len(pkg_root) == 0 { return out }
    let mpath = fs.path_join(pkg_root, "package.grace")
    if !fs.is_file(mpath) { return out }
    let lines = pkg_top_level_lines(fs.read_text(mpath))
    var in_libs = false
    var i: i64 = 0
    while i < lines.len() {
        let tr = lines.get(i)
        var scan = ""
        if !in_libs && str.starts_with(tr, "libs:") {
            let lb = str.find(tr, "[")
            if lb >= 0 {
                scan = str.slice(tr, lb + 1, str.len(tr))
                in_libs = true
            }
        } else if in_libs {
            scan = tr
        }
        if in_libs && str.len(scan) > 0 {
            let rb = str.find(scan, "]")
            let chunk = if rb >= 0 { str.slice(scan, 0, rb) } else { scan }
            var pos: i64 = 0
            let clen = str.len(chunk)
            while pos < clen {
                let q1 = str.find_from(chunk, "\"", pos)
                if q1 < 0 { break }
                let q2 = str.find_from(chunk, "\"", q1 + 1)
                if q2 < 0 { break }
                let name = str.slice(chunk, q1 + 1, q2)
                if str.len(name) > 0 { out.push(name) }
                pos = q2 + 1
            }
            if rb >= 0 { in_libs = false }
        }
        i += 1
    }
    out
}

fn pkg_normalize_cap(raw: str) -> str {
    var s = str.trim(raw)
    let n = str.len(s)
    if n >= 2 && str.starts_with(s, "\"") && str.ends_with(s, "\"") {
        s = str.slice(s, 1, n - 1)
    } else if str.starts_with(s, ".") {
        s = str.slice(s, 1, n)
    }
    if str.eq(s, "FsRead") || str.eq(s, "fs.Read") { return "fs.Read" }
    if str.eq(s, "FsWrite") || str.eq(s, "fs.Write") { return "fs.Write" }
    if str.eq(s, "NetListen") || str.eq(s, "net.Listen") { return "net.Listen" }
    if str.eq(s, "NetHttp") || str.eq(s, "net.Http") { return "net.Http" }
    if str.eq(s, "NetTcp") || str.eq(s, "net.Tcp") { return "net.Tcp" }
    if str.eq(s, "Clock") || str.eq(s, "time.Clock") { return "Clock" }
    if str.eq(s, "Env") || str.eq(s, "sys.Env") { return "Env" }
    s
}

fn pkg_parse_cap_chunk(chunk: str, mut out: StrVec) {
    let parts = str.split(chunk, ",")
    var i: i64 = 0
    while i < parts.len() {
        let tok = pkg_normalize_cap(parts.get(i))
        if str.len(tok) > 0 { out.push(tok) }
        i += 1
    }
}

/// Parses top-level `caps: [...]` and `test_caps: [...]` from `<pkg_root>/package.grace`.
/// Returns `true` iff the manifest explicitly declares a `caps:` list.
pub fn pkg_read_caps(pkg_root: str, mut out_caps: StrVec, mut out_test_caps: StrVec) -> bool with fs.Read {
    if str.len(pkg_root) == 0 { return false }
    let mpath = fs.path_join(pkg_root, "package.grace")
    if !fs.is_file(mpath) { return false }
    let lines = pkg_top_level_lines(fs.read_text(mpath))
    var has_caps = false
    var mode: i64 = 0 // 0=none, 1=caps, 2=test_caps
    var li: i64 = 0
    while li < lines.len() {
        let tr = lines.get(li)
        var scan = ""
        if mode == 0 && str.starts_with(tr, "caps:") {
            let lb = str.find(tr, "[")
            if lb >= 0 {
                has_caps = true
                scan = str.slice(tr, lb + 1, str.len(tr))
                mode = 1
            }
        } else if mode == 0 && str.starts_with(tr, "test_caps:") {
            let lb = str.find(tr, "[")
            if lb >= 0 {
                scan = str.slice(tr, lb + 1, str.len(tr))
                mode = 2
            }
        } else if mode != 0 {
            scan = tr
        }
        if mode != 0 {
            let rb = str.find(scan, "]")
            let chunk = if rb >= 0 { str.slice(scan, 0, rb) } else { scan }
            if str.len(chunk) > 0 {
                if mode == 1 { pkg_parse_cap_chunk(chunk, mut out_caps) }
                else { pkg_parse_cap_chunk(chunk, mut out_test_caps) }
            }
            if rb >= 0 { mode = 0 }
        }
        li += 1
    }
    has_caps
}

pub fn pkg_resolve_default_entry(cwd: str) -> str with fs.Read {
    let root = pkg_find_root(cwd)
    if str.len(root) > 0 {
        let ent = pkg_read_entry(root)
        if str.len(ent) > 0 {
            let p = fs.path_join(root, ent)
            if fs.is_file(p) { return p }
        }
        let main_p = fs.path_join(root, "src/main.grace")
        if fs.is_file(main_p) { return main_p }
    }
    if fs.is_file("src/main.grace") { return "src/main.grace" }
    ""
}

// Parses all `deps: { ... }` entries from `<pkg_root>/package.grace` into parallel vectors:
// `kinds`: "std" | "path" | "git"
// `specs`: "" | local path | git URL
// `refs`:  "" | tag/branch/rev specifier
pub fn pkg_read_deps(
    pkg_root: str,
    mut aliases: StrVec,
    mut kinds: StrVec,
    mut specs: StrVec,
    mut refs: StrVec
) with fs.Read {
    let mpath = fs.path_join(pkg_root, "package.grace")
    if !fs.is_file(mpath) { return }
    var ent_aliases = StrVec.with_capacity(8)
    var ent_bodies = StrVec.with_capacity(8)
    pkg_read_dep_entries(fs.read_text(mpath), mut ent_aliases, mut ent_bodies)
    var ei: i64 = 0
    while ei < ent_aliases.len() {
        let alias = ent_aliases.get(ei)
        let body = ent_bodies.get(ei)

        if str.find(body, ".Std") >= 0 {
            aliases.push(alias)
            kinds.push("std")
            specs.push("")
            refs.push("")
            ei += 1
            continue
        }
        let pval = pkg_extract_quoted_field(body, "path")
        if str.len(pval) > 0 {
            aliases.push(alias)
            kinds.push("path")
            specs.push(pval)
            refs.push("")
            ei += 1
            continue
        }
        let gh = pkg_extract_quoted_field(body, "github")
        var gurl = pkg_extract_quoted_field(body, "git")
        if str.len(gh) > 0 && str.len(gurl) == 0 {
            gurl = str.concat("https://github.com/", str.concat(gh, ".git"))
        }
        if str.len(gurl) > 0 {
            var gref = pkg_extract_quoted_field(body, "rev")
            if str.len(gref) == 0 { gref = pkg_extract_quoted_field(body, "tag") }
            if str.len(gref) == 0 { gref = pkg_extract_quoted_field(body, "branch") }
            aliases.push(alias)
            kinds.push("git")
            specs.push(gurl)
            refs.push(gref)
        }
        ei += 1
    }
}

// ---------------------------------------------------------------------------
// Lockfile (`grace.lock`) & Cache Path Helpers
// ---------------------------------------------------------------------------
fn pkg_lock_read(pkg_root: str) -> Dict with fs.Read {
    var pinned = Dict.new()
    let lpath = fs.path_join(pkg_root, "grace.lock")
    if !fs.is_file(lpath) { return pinned }
    let lines = fs.read_text(lpath).lines()
    for ln in lines {
        let tr = ln.trim()
        if str.len(tr) == 0 || str.starts_with(tr, "#") { continue }
        let parts = str.split(tr, "\t")
        if parts.len() >= 5 {
            let al = parts.get(0)
            let rev = parts.get(4)
            if str.len(al) > 0 && str.len(rev) > 0 {
                pinned.set(al, rev)
            }
        }
    }
    pinned
}

fn pkg_git_cache_dir_ro(alias: str, url: str, target_ref: str) -> str {
    let key = str.concat(url, str.concat("@", target_ref))
    let h = str.slice(crypto.sha256_str(key), 0, 12)
    let pdir = fs.path_join(gmeta_cache_root_ro(), "pkgs")
    fs.path_join(pdir, str.concat(alias, str.concat("-", h)))
}

fn pkg_dep_dir_ro(pkg_root: str, alias: str, kind: str, spec: str, gref: str, locked: Dict) -> str with fs.Read {
    if str.eq(kind, "path") {
        if str.starts_with(spec, "/") { return str.concat(spec, "") }
        return fs.abs_path(fs.path_join(pkg_root, spec))
    }
    if str.eq(kind, "git") {
        let pinned_rev = locked.get(alias)
        if str.len(pinned_rev) > 0 {
            let d1 = pkg_git_cache_dir_ro(alias, spec, pinned_rev)
            if fs.is_dir(d1) { return d1 }
        }
        let d2 = pkg_git_cache_dir_ro(alias, spec, gref)
        if fs.is_dir(d2) { return d2 }
        return d2
    }
    ""
}

pub struct PkgModRes {
    pub path: str,
    pub dep_alias: str,
    pub pkg_root: str,
}

// Resolves `use <pkg>` or `use <pkg>.<submod>` using the nearest `package.grace` from `from_dir`,
// recording whether it resolved via a declared `deps:` alias (non-empty `dep_alias`).
pub fn pkg_resolve_module_ex(use_path: str, from_dir: str) -> PkgModRes with fs.Read {
    let pkg_root = pkg_find_root(from_dir)
    if str.len(pkg_root) == 0 { return PkgModRes { path: "", dep_alias: "", pkg_root: "" } }

    let dot = str.find(use_path, ".")
    var head: str = use_path
    var tail: str = ""
    if dot >= 0 {
        head = str.slice(use_path, 0, dot)
        tail = str.slice(use_path, dot + 1, str.len(use_path))
    }

    // 1. Check declared dependencies in `package.grace`
    var aliases = StrVec.with_capacity(8)
    var kinds = StrVec.with_capacity(8)
    var specs = StrVec.with_capacity(8)
    var refs = StrVec.with_capacity(8)
    pkg_read_deps(pkg_root, mut aliases, mut kinds, mut specs, mut refs)

    let locked = pkg_lock_read(pkg_root)
    var i: i64 = 0
    while i < aliases.len() {
        if str.eq(aliases.get(i), head) {
            let kind = kinds.get(i)
            if str.eq(kind, "std") { return PkgModRes { path: "", dep_alias: "", pkg_root: pkg_root } }
            let dep_dir = pkg_dep_dir_ro(pkg_root, head, kind, specs.get(i), refs.get(i), locked)
            if str.len(dep_dir) == 0 || !fs.is_dir(dep_dir) {
                return PkgModRes { path: "", dep_alias: "", pkg_root: pkg_root }
            }
            if str.len(tail) == 0 {
                let dep_entry = pkg_read_entry(dep_dir)
                if str.len(dep_entry) > 0 {
                    let p0 = fs.path_join(dep_dir, dep_entry)
                    if fs.is_file(p0) { return PkgModRes { path: p0, dep_alias: head, pkg_root: pkg_root } }
                }
                let p1 = fs.path_join(dep_dir, "src/lib.grace")
                if fs.is_file(p1) { return PkgModRes { path: p1, dep_alias: head, pkg_root: pkg_root } }
                let p2 = fs.path_join(dep_dir, "lib.grace")
                if fs.is_file(p2) { return PkgModRes { path: p2, dep_alias: head, pkg_root: pkg_root } }
                let p3 = fs.path_join(dep_dir, str.concat("src/", str.concat(head, ".grace")))
                if fs.is_file(p3) { return PkgModRes { path: p3, dep_alias: head, pkg_root: pkg_root } }
                let p4 = fs.path_join(dep_dir, str.concat(head, ".grace"))
                if fs.is_file(p4) { return PkgModRes { path: p4, dep_alias: head, pkg_root: pkg_root } }
                return PkgModRes { path: "", dep_alias: "", pkg_root: pkg_root }
            }
            let rel_sl = str.replace_all(tail, ".", "/")
            let c1 = fs.path_join(dep_dir, str.concat("src/", str.concat(rel_sl, ".grace")))
            if fs.is_file(c1) { return PkgModRes { path: c1, dep_alias: head, pkg_root: pkg_root } }
            let c2 = fs.path_join(dep_dir, str.concat("src/", fs.path_join(rel_sl, "mod.grace")))
            if fs.is_file(c2) { return PkgModRes { path: c2, dep_alias: head, pkg_root: pkg_root } }
            let c3 = fs.path_join(dep_dir, str.concat(rel_sl, ".grace"))
            if fs.is_file(c3) { return PkgModRes { path: c3, dep_alias: head, pkg_root: pkg_root } }
            let c4 = fs.path_join(dep_dir, fs.path_join(rel_sl, "mod.grace"))
            if fs.is_file(c4) { return PkgModRes { path: c4, dep_alias: head, pkg_root: pkg_root } }
            return PkgModRes { path: "", dep_alias: "", pkg_root: pkg_root }
        }
        i += 1
    }

    // 2. Fallback: project-root-relative modules (`<pkg_root>/src/<mod>.grace` or `<pkg_root>/<mod>.grace`)
    let rel = str.replace_all(use_path, ".", "/")
    let s1 = fs.path_join(pkg_root, str.concat("src/", str.concat(rel, ".grace")))
    if fs.is_file(s1) { return PkgModRes { path: s1, dep_alias: "", pkg_root: pkg_root } }
    let s2 = fs.path_join(pkg_root, str.concat("src/", fs.path_join(rel, "mod.grace")))
    if fs.is_file(s2) { return PkgModRes { path: s2, dep_alias: "", pkg_root: pkg_root } }
    let s3 = fs.path_join(pkg_root, str.concat(rel, ".grace"))
    if fs.is_file(s3) { return PkgModRes { path: s3, dep_alias: "", pkg_root: pkg_root } }
    let s4 = fs.path_join(pkg_root, fs.path_join(rel, "mod.grace"))
    if fs.is_file(s4) { return PkgModRes { path: s4, dep_alias: "", pkg_root: pkg_root } }
    PkgModRes { path: "", dep_alias: "", pkg_root: pkg_root }
}

// Resolves `use <pkg>` or `use <pkg>.<submod>` using the nearest `package.grace` from `from_dir`.
// Returns full `.grace` path if resolved, else `""`.
pub fn pkg_resolve_module_path(use_path: str, from_dir: str) -> str with fs.Read {
    pkg_resolve_module_ex(use_path, from_dir).path
}

// ---------------------------------------------------------------------------
// Fetching Git Dependencies & Writing `grace.lock` / `package.grace`
// ---------------------------------------------------------------------------
fn pkg_fetch_git(alias: str, url: str, target_ref: str, locked_rev: str) -> str with fs.Read + fs.Write {
    let checkout_ref = if str.len(locked_rev) > 0 { locked_rev } else { target_ref }
    let cache_dir = pkg_git_cache_dir_ro(alias, url, checkout_ref)
    let pkgs_parent = fs.path_parent(cache_dir)
    let _ = fs.mkdir_all(pkgs_parent)

    if fs.is_dir(cache_dir) && str.len(checkout_ref) == 40 {
        var rv = StrVec.with_capacity(5)
        rv.push("git")
        rv.push("-C")
        rv.push(cache_dir)
        rv.push("rev-parse")
        rv.push("HEAD")
        if sys.exec_capture(rv) != 0 || !str.starts_with(str.trim(sys.last_stdout()), checkout_ref) {
            let _ = fs.remove_all(cache_dir)
        }
    }

    if !fs.is_dir(cache_dir) {
        var cl = StrVec.with_capacity(6)
        cl.push("git")
        cl.push("clone")
        cl.push("--quiet")
        cl.push(url)
        cl.push(cache_dir)
        let rc = sys.exec_capture(cl)
        if rc != 0 {
            io.eprintln(str.concat("error: git clone failed for `", str.concat(url, str.concat("`:\n", sys.last_stderr()))))
            return ""
        }
    }

    if str.len(checkout_ref) > 0 {
        var co = StrVec.with_capacity(6)
        co.push("git")
        co.push("-C")
        co.push(cache_dir)
        co.push("checkout")
        co.push("--quiet")
        co.push(checkout_ref)
        let rc = sys.exec_capture(co)
        if rc != 0 {
            // Try fetching tags/refs first in case cache pre-existed
            var ft = StrVec.with_capacity(5)
            ft.push("git")
            ft.push("-C")
            ft.push(cache_dir)
            ft.push("fetch")
            ft.push("--all")
            let _ = sys.exec_capture(ft)
            if sys.exec_capture(co) != 0 {
                io.eprintln(str.concat("error: git checkout `", str.concat(checkout_ref, str.concat("` failed for `", str.concat(alias, "`")))))
                return ""
            }
        }
    }

    var rp = StrVec.with_capacity(5)
    rp.push("git")
    rp.push("-C")
    rp.push(cache_dir)
    rp.push("rev-parse")
    rp.push("HEAD")
    if sys.exec_capture(rp) != 0 {
        return ""
    }
    let sha = str.trim(sys.last_stdout())
    // Also link/populate canonical commit-SHA cache dir if different
    if str.len(sha) > 0 && !str.eq(checkout_ref, sha) {
        let sha_dir = pkg_git_cache_dir_ro(alias, url, sha)
        if !fs.is_dir(sha_dir) {
            var cl2 = StrVec.with_capacity(6)
            cl2.push("git")
            cl2.push("clone")
            cl2.push("--quiet")
            cl2.push(cache_dir)
            cl2.push(sha_dir)
            if sys.exec_capture(cl2) == 0 {
                var co2 = StrVec.with_capacity(6)
                co2.push("git")
                co2.push("-C")
                co2.push(sha_dir)
                co2.push("checkout")
                co2.push("--quiet")
                co2.push(sha)
                let _ = sys.exec_capture(co2)
            }
        }
    }
    sha
}

/// Stable SHA-256 content digest over all `.grace` sources of a dependency.
fn pkg_dir_digest(dir: str) -> str with fs.Read {
    if !fs.is_dir(dir) { return "" }
    let files = fs.walk_dir(dir)
    var sb = StringBuilder.with_capacity(256)
    var i: i64 = 0
    while i < files.len() {
        let f = files.get(i)
        if str.ends_with(f, ".grace") {
            let rel = str.slice(f, str.len(dir) + 1, str.len(f))
            sb.push_str(rel)
            sb.push_byte(10)
            sb.push_str(crypto.sha256_str(fs.read_text(f)))
            sb.push_byte(10)
        }
        i += 1
    }
    crypto.sha256_str(sb.finish())
}

/// Verifies every locked dependency's content digest against `grace.lock`.
pub fn pkg_verify_lockfile(pkg_root: str) -> i64 with fs.Read {
    let lpath = fs.path_join(pkg_root, "grace.lock")
    if !fs.is_file(lpath) {
        io.eprintln("error: no grace.lock found; run `grace pkg install` first")
        return 1
    }
    let lines = fs.read_text(lpath).lines()
    var checked: i64 = 0
    for ln in lines {
        let tr = ln.trim()
        if str.len(tr) == 0 || str.starts_with(tr, "#") { continue }
        let parts = str.split(tr, "\t")
        if parts.len() < 6 { continue }
        let raw = parts.get(5)
        let expected = if str.starts_with(raw, "sha256:") { str.slice(raw, 7, str.len(raw)) } else { raw }
        if str.len(expected) == 0 { continue }
        let al = parts.get(0)
        var pinned = Dict.new()
        pinned.set(al, parts.get(4))
        let dir = pkg_dep_dir_ro(pkg_root, al, parts.get(1), parts.get(2), parts.get(3), pinned)
        let got = pkg_dir_digest(dir)
        if !str.eq(got, expected) {
            io.eprintln(str.concat("error: lockfile integrity mismatch for `", str.concat(al, "`")))
            return 1
        }
        checked += 1
    }
    println(str.concat("verified ", str.concat(str.from_i64(checked), " locked dependency(ies)")))
    0
}

fn pkg_write_lockfile(
    pkg_root: str,
    aliases: StrVec,
    kinds: StrVec,
    specs: StrVec,
    refs: StrVec,
    revs: StrVec,
    integrities: StrVec
) -> bool with fs.Write {
    var sb = StringBuilder.with_capacity(512)
    sb.push_str("# Grace lockfile v2 — auto-generated by `grace install` / `grace add`\n")
    var i: i64 = 0
    while i < aliases.len() {
        let k = kinds.get(i)
        if !str.eq(k, "std") {
            sb.push_str(aliases.get(i))
            sb.push_byte(9)
            sb.push_str(k)
            sb.push_byte(9)
            sb.push_str(specs.get(i))
            sb.push_byte(9)
            sb.push_str(refs.get(i))
            sb.push_byte(9)
            sb.push_str(revs.get(i))
            if i < integrities.len() && str.len(integrities.get(i)) > 0 {
                sb.push_byte(9)
                sb.push_str("sha256:")
                sb.push_str(integrities.get(i))
            }
            sb.push_byte(10)
        }
        i += 1
    }
    fs.write_text(fs.path_join(pkg_root, "grace.lock"), sb.finish())
}

fn pkg_upsert_manifest_dep(pkg_root: str, alias: str, dep_line: str) -> bool with fs.Read + fs.Write {
    let mpath = fs.path_join(pkg_root, "package.grace")
    let raw = fs.read_text(mpath)
    let lines = raw.lines()
    let key_prefix = str.concat("\"", str.concat(alias, "\":"))
    var out = StringBuilder.with_capacity(str.len(raw) + 128)
    var in_deps = false
    var had_deps = false
    var replaced = false

    var i: i64 = 0
    while i < lines.len() {
        let ln = lines.get(i)
        let tr = ln.trim()
        if !in_deps && str.starts_with(tr, "deps:") && str.find(tr, "{") >= 0 {
            in_deps = true
            had_deps = true
            // Handle single-line `deps: {}`
            if str.find(tr, "}") > str.find(tr, "{") {
                out.push_str("    deps: {\n")
                out.push_str("        ")
                out.push_str(dep_line)
                out.push_str("\n    }\n")
                in_deps = false
                replaced = true
                i += 1
                continue
            }
            out.push_str(ln)
            out.push_byte(10)
            i += 1
            continue
        }
        if in_deps {
            if str.starts_with(tr, key_prefix) {
                out.push_str("        ")
                out.push_str(dep_line)
                out.push_byte(10)
                replaced = true
                i += 1
                continue
            }
            if str.starts_with(tr, "}") {
                if !replaced {
                    out.push_str("        ")
                    out.push_str(dep_line)
                    out.push_byte(10)
                    replaced = true
                }
                in_deps = false
            }
        }
        out.push_str(ln)
        out.push_byte(10)
        i += 1
    }

    if !had_deps {
        // Insert a `deps: { ... }` block before the final `}`
        let text = out.finish()
        let last_brace = str.rfind(text, "}")
        if last_brace >= 0 {
            var sb = StringBuilder.with_capacity(str.len(text) + 128)
            sb.push_str(str.slice(text, 0, last_brace))
            sb.push_str("    deps: {\n        ")
            sb.push_str(dep_line)
            sb.push_str("\n    }\n}\n")
            return fs.write_text(mpath, sb.finish())
        }
        return false
    }
    fs.write_text(mpath, out.finish())
}

fn pkg_remove_manifest_dep(pkg_root: str, alias: str) -> bool with fs.Read + fs.Write {
    let mpath = fs.path_join(pkg_root, "package.grace")
    let raw = fs.read_text(mpath)
    let lines = raw.lines()
    let key_prefix = str.concat("\"", str.concat(alias, "\":"))
    var out = StringBuilder.with_capacity(str.len(raw))
    var in_deps = false
    var removed = false

    for ln in lines {
        let tr = ln.trim()
        if !in_deps && str.starts_with(tr, "deps:") && str.find(tr, "{") >= 0 {
            in_deps = true
        } else if in_deps && str.starts_with(tr, "}") {
            in_deps = false
        } else if in_deps && str.starts_with(tr, key_prefix) {
            removed = true
            continue
        }
        out.push_str(ln)
        out.push_byte(10)
    }
    if removed {
        let _ = fs.write_text(mpath, out.finish())
    }
    removed
}

// ---------------------------------------------------------------------------
// Public CLI Handlers: `grace new`, `grace add`, `grace install`, `grace remove`, `grace pkg`
// ---------------------------------------------------------------------------
pub fn cmd_pkg_new(argc: i64) -> i64 with fs.Write {
    var name: str = ""
    var is_lib = false
    var is_ws = false
    var i: i64 = 2
    while i < argc {
        let a = sys.arg(i)
        if str.eq(a, "--lib") { is_lib = true }
        else if str.eq(a, "--workspace") { is_ws = true }
        else if !str.starts_with(a, "-") && str.len(name) == 0 { name = a }
        i += 1
    }
    if str.len(name) == 0 {
        io.eprintln("usage: grace new [--lib|--workspace] <name>")
        return 1
    }
    if is_ws {
        let app_src = fs.path_join(name, "crates/app/src")
        let lib_src = fs.path_join(name, "crates/core/src")
        if !fs.mkdir_all(app_src) || !fs.mkdir_all(lib_src) {
            io.eprintln(str.concat("error: cannot create workspace ", name))
            return 1
        }
        let ws_name = pkg_sanitize_alias(name)
        var ws_m = StringBuilder.with_capacity(256)
        ws_m.push_str("Workspace {\n")
        ws_m.push_str("    name: \""); ws_m.push_str(ws_name); ws_m.push_str("\"\n")
        ws_m.push_str("    members: [\"crates/core\", \"crates/app\"]\n")
        ws_m.push_str("    shared_lock: true\n")
        ws_m.push_str("}\n")
        let _ = fs.write_text(fs.path_join(name, "workspace.grace"), ws_m.finish())
        let _ = fs.write_text(fs.path_join(name, "crates/core/package.grace"),
            "Package {\n    name: \"core\"\n    version: \"0.1.0\"\n    entry: \"src/lib.grace\"\n    caps: []\n    ffi: .Deny\n    deps: {\n        \"std\": Dep { source: .Std, caps: [] }\n    }\n}\n")
        let _ = fs.write_text(fs.path_join(lib_src, "lib.grace"),
            "pub fn greet(who: str) -> str {\n    \"hello, \" + who\n}\n")
        let _ = fs.write_text(fs.path_join(name, "crates/app/package.grace"),
            "Package {\n    name: \"app\"\n    version: \"0.1.0\"\n    entry: \"src/main.grace\"\n    caps: []\n    ffi: .Deny\n    deps: {\n        \"std\": Dep { source: .Std, caps: [] },\n        \"core\": Dep { path: \"../core\", caps: [], ffi: .Deny }\n    }\n}\n")
        let _ = fs.write_text(fs.path_join(app_src, "main.grace"),
            "use core.lib.{greet}\n\nfn main() -> i64 {\n    println(greet(\"workspace\"))\n    0\n}\n")
        println(str.concat("created Grace workspace `", str.concat(name, "` (workspace.grace + crates/core + crates/app)")))
        return 0
    }
    let src_dir = fs.path_join(name, "src")
    if !fs.mkdir_all(src_dir) {
        io.eprintln(str.concat("error: cannot create directory ", src_dir))
        return 1
    }
    let pkg_name = pkg_sanitize_alias(name)
    let entry_file = if is_lib { "src/lib.grace" } else { "src/main.grace" }

    var manifest = StringBuilder.with_capacity(256)
    manifest.push_str("Package {\n")
    manifest.push_str("    name: \"")
    manifest.push_str(pkg_name)
    manifest.push_str("\"\n")
    manifest.push_str("    version: \"0.1.0\"\n")
    manifest.push_str("    entry: \"")
    manifest.push_str(entry_file)
    manifest.push_str("\"\n")
    manifest.push_str("    deps: {\n")
    manifest.push_str("        \"std\": Dep { source: .Std, caps: [] }\n")
    manifest.push_str("    }\n")
    manifest.push_str("}\n")
    let _ = fs.write_text(fs.path_join(name, "package.grace"), manifest.finish())

    if is_lib {
        let lib_src = str.concat("//! `", str.concat(pkg_name, "` library package.\n\n/// Returns `a + b`.\npub fn add(a: i64, b: i64) -> i64 {\n    a + b\n}\n\ntest \"add works\" {\n    assert add(20, 22) == 42\n}\n"))
        let _ = fs.write_text(fs.path_join(src_dir, "lib.grace"), lib_src)
        println(str.concat("created Grace library package `", str.concat(name, "` (package.grace + src/lib.grace)")))
    } else {
        let main_src = "use std.str\n\nfn main() -> i64 {\n    println(\"Hello from Grace!\")\n    0\n}\n"
        let _ = fs.write_text(fs.path_join(src_dir, "main.grace"), main_src)
        println(str.concat("created Grace project `", str.concat(name, "` (package.grace + src/main.grace)")))
    }
    0
}

pub fn cmd_pkg_install(cwd: str) -> i64 with fs.Read + fs.Write {
    let pkg_root = pkg_find_root(cwd)
    if str.len(pkg_root) == 0 {
        io.eprintln("error: no `package.grace` found in current or parent directories")
        return 1
    }
    let existing_lock = fs.path_join(pkg_root, "grace.lock")
    if fs.is_file(existing_lock) && str.contains(fs.read_text(existing_lock), "sha256:") {
        if pkg_verify_lockfile(pkg_root) != 0 { return 1 }
    }
    var aliases = StrVec.with_capacity(8)
    var kinds = StrVec.with_capacity(8)
    var specs = StrVec.with_capacity(8)
    var refs = StrVec.with_capacity(8)
    pkg_read_deps(pkg_root, mut aliases, mut kinds, mut specs, mut refs)

    let locked = pkg_lock_read(pkg_root)
    var revs = StrVec.with_capacity(aliases.len())
    var integrities = StrVec.with_capacity(aliases.len())
    var count: i64 = 0
    var i: i64 = 0
    while i < aliases.len() {
        let al = aliases.get(i)
        let k = kinds.get(i)
        let sp = specs.get(i)
        let rf = refs.get(i)
        if str.eq(k, "std") {
            revs.push("")
            integrities.push("")
        } else if str.eq(k, "path") {
            let pdir = pkg_dep_dir_ro(pkg_root, al, k, sp, rf, locked)
            if !fs.is_dir(pdir) {
                io.eprintln(str.concat("error: path dependency `", str.concat(al, str.concat("` not found at `", str.concat(pdir, "`")))))
                return 1
            }
            revs.push("")
            integrities.push(pkg_dir_digest(pdir))
            count += 1
            println(str.concat("  path  ", str.concat(al, str.concat(" -> ", sp))))
        } else if str.eq(k, "git") {
            let pinned = locked.get(al)
            let sha = pkg_fetch_git(al, sp, rf, pinned)
            if str.len(sha) == 0 { return 1 }
            revs.push(sha)
            integrities.push(pkg_dir_digest(pkg_git_cache_dir_ro(al, sp, sha)))
            count += 1
            println(str.concat("  git   ", str.concat(al, str.concat(" @ ", str.slice(sha, 0, 10)))))
        } else {
            revs.push("")
            integrities.push("")
        }
        i += 1
    }
    if count > 0 {
        let _ = pkg_write_lockfile(pkg_root, aliases, kinds, specs, refs, revs, integrities)
    } else {
        if fs.is_file(existing_lock) { let _ = fs.remove(existing_lock) }
    }
    println(str.concat("installed ", str.concat(str.from_i64(count), " package dependency(ies)")))
    0
}

pub fn cmd_pkg_add(argc: i64, start_idx: i64) -> i64 with fs.Read + fs.Write {
    var spec: str = ""
    var alias: str = ""
    var ref_kind: str = ""
    var ref_val: str = ""

    var i: i64 = start_idx
    while i < argc {
        let a = sys.arg(i)
        if str.eq(a, "--as") {
            if i + 1 < argc { i += 1; alias = sys.arg(i) }
        } else if str.eq(a, "--tag") {
            if i + 1 < argc { i += 1; ref_kind = "tag"; ref_val = sys.arg(i) }
        } else if str.eq(a, "--branch") {
            if i + 1 < argc { i += 1; ref_kind = "branch"; ref_val = sys.arg(i) }
        } else if str.eq(a, "--rev") {
            if i + 1 < argc { i += 1; ref_kind = "rev"; ref_val = sys.arg(i) }
        } else if str.eq(a, "--path") {
            if i + 1 < argc { i += 1; spec = sys.arg(i) }
        } else if !str.starts_with(a, "-") && str.len(spec) == 0 {
            spec = a
        }
        i += 1
    }
    if str.len(spec) == 0 {
        io.eprintln("usage: grace add <path|github:owner/repo|git-url> [--as alias] [--tag v1.0 | --branch main | --rev sha]")
        return 1
    }

    let pkg_root = pkg_find_root(sys.cwd())
    if str.len(pkg_root) == 0 {
        io.eprintln("error: no `package.grace` found (run `grace new <name>` first)")
        return 1
    }
    if str.len(alias) == 0 {
        alias = pkg_sanitize_alias(spec)
    }

    var dep_line: str = ""
    let is_github = str.starts_with(spec, "github:")
    let is_git_url = str.starts_with(spec, "https://") || str.starts_with(spec, "http://") ||
        str.starts_with(spec, "git@") || str.starts_with(spec, "file://") || str.ends_with(spec, ".git")

    if is_github {
        let repo = str.slice(spec, 7, str.len(spec))
        var sb = StringBuilder.with_capacity(96)
        sb.push_str("\""); sb.push_str(alias); sb.push_str("\": Dep { github: \""); sb.push_str(repo); sb.push_str("\"")
        if str.len(ref_kind) > 0 {
            sb.push_str(", "); sb.push_str(ref_kind); sb.push_str(": \""); sb.push_str(ref_val); sb.push_str("\"")
        }
        sb.push_str(" }")
        dep_line = sb.finish()
    } else if is_git_url {
        var sb = StringBuilder.with_capacity(96)
        sb.push_str("\""); sb.push_str(alias); sb.push_str("\": Dep { git: \""); sb.push_str(spec); sb.push_str("\"")
        if str.len(ref_kind) > 0 {
            sb.push_str(", "); sb.push_str(ref_kind); sb.push_str(": \""); sb.push_str(ref_val); sb.push_str("\"")
        }
        sb.push_str(" }")
        dep_line = sb.finish()
    } else {
        let abs_p = if str.starts_with(spec, "/") { spec } else { fs.abs_path(fs.path_join(pkg_root, spec)) }
        if !fs.is_dir(abs_p) {
            io.eprintln(str.concat("error: local package path not found: `", str.concat(abs_p, "`")))
            return 1
        }
        dep_line = str.concat("\"", str.concat(alias, str.concat("\": Dep { path: \"", str.concat(spec, "\" }"))))
    }

    if !pkg_upsert_manifest_dep(pkg_root, alias, dep_line) {
        io.eprintln("error: failed to update `package.grace`")
        return 1
    }
    println(str.concat("added dependency `", str.concat(alias, "` to package.grace")))
    cmd_pkg_install(pkg_root)
}

pub fn cmd_pkg_remove(alias: str) -> i64 with fs.Read + fs.Write {
    let pkg_root = pkg_find_root(sys.cwd())
    if str.len(pkg_root) == 0 {
        io.eprintln("error: no `package.grace` found")
        return 1
    }
    if !pkg_remove_manifest_dep(pkg_root, alias) {
        io.eprintln(str.concat("error: dependency `", str.concat(alias, "` not found in package.grace")))
        return 1
    }
    println(str.concat("removed dependency `", str.concat(alias, "` from package.grace")))
    cmd_pkg_install(pkg_root)
}

pub fn cmd_pkg_list() -> i64 with fs.Read {
    let pkg_root = pkg_find_root(sys.cwd())
    if str.len(pkg_root) == 0 {
        io.eprintln("error: no `package.grace` found")
        return 1
    }
    var aliases = StrVec.with_capacity(8)
    var kinds = StrVec.with_capacity(8)
    var specs = StrVec.with_capacity(8)
    var refs = StrVec.with_capacity(8)
    pkg_read_deps(pkg_root, mut aliases, mut kinds, mut specs, mut refs)
    let locked = pkg_lock_read(pkg_root)

    var i: i64 = 0
    while i < aliases.len() {
        let al = aliases.get(i)
        let k = kinds.get(i)
        let sp = specs.get(i)
        let rf = refs.get(i)
        if str.eq(k, "std") {
            println(str.concat(al, "  [std]  embedded"))
        } else if str.eq(k, "path") {
            println(str.concat(al, str.concat("  [path]  ", sp)))
        } else if str.eq(k, "git") {
            let rev = locked.get(al)
            var line = str.concat(al, str.concat("  [git]  ", sp))
            if str.len(rf) > 0 { line = str.concat(line, str.concat(" (", str.concat(rf, ")"))) }
            if str.len(rev) > 0 { line = str.concat(line, str.concat(" @ ", str.slice(rev, 0, 10))) }
            println(line)
        }
        i += 1
    }
    0
}

pub fn cmd_pkg_lock(cwd: str) -> i64 with fs.Read + fs.Write {
    let pkg_root = pkg_find_root(cwd)
    if str.len(pkg_root) == 0 {
        io.eprintln("error: no `package.grace` found")
        return 1
    }
    var aliases = StrVec.with_capacity(8)
    var kinds = StrVec.with_capacity(8)
    var specs = StrVec.with_capacity(8)
    var refs = StrVec.with_capacity(8)
    pkg_read_deps(pkg_root, mut aliases, mut kinds, mut specs, mut refs)
    let locked = pkg_lock_read(pkg_root)
    var sb = StringBuilder.with_capacity(256)
    sb.push_str("# grace.lock v2 (BLAKE3 content-addressed lockfile)\n")
    var i: i64 = 0
    while i < aliases.len() {
        let al = aliases.get(i)
        let k = kinds.get(i)
        let sp = specs.get(i)
        let rf = refs.get(i)
        var rev = locked.get(al)
        if str.eq(k, "path") {
            let pdir = pkg_dep_dir_ro(pkg_root, al, k, sp, rf, locked)
            let pm = fs.path_join(pdir, "package.grace")
            rev = if fs.is_file(pm) { str.concat("b3:", str.slice(incr_blake3_str(fs.read_text(pm)), 0, 16)) } else { "b3:local" }
        } else if str.eq(k, "std") {
            rev = "b3:embedded-std"
        }
        sb.push_str(al); sb.push_byte(9)
        sb.push_str(k); sb.push_byte(9)
        sb.push_str(sp); sb.push_byte(9)
        sb.push_str(rf); sb.push_byte(9)
        sb.push_str(rev); sb.push_byte(10)
        i += 1
    }
    let lpath = fs.path_join(pkg_root, "grace.lock")
    let _ = fs.write_text(lpath, sb.finish())
    println(str.concat("locked ", str.concat(str.from_i64(aliases.len()), str.concat(" dependencies -> ", lpath))))
    0
}

pub fn cmd_pkg_why(dep_alias: str) -> i64 with fs.Read {
    let cwd = sys.cwd()
    let pkg_root = pkg_find_root(cwd)
    if str.len(pkg_root) == 0 {
        io.eprintln("error: no `package.grace` found")
        return 1
    }
    var al = StrVec.new()
    var caps = StrVec.new()
    var ffis = StrVec.new()
    var flibs = StrVec.new()
    pkg_read_dep_grants(pkg_root, mut al, mut caps, mut ffis, mut flibs)
    var i: i64 = 0
    while i < al.len() {
        if str.eq(al.get(i), dep_alias) {
            let cap_s = caps.get(i)
            let ffi_s = ffis.get(i)
            let ffi_fmt = if str.eq(ffi_s, "TrustedNative") {
                str.concat("TrustedNative([", str.concat(flibs.get(i), "])"))
            } else { ffi_s }
            println(str.concat(dep_alias, str.concat(" <- direct dependency of ", pkg_root)))
            if str.eq(cap_s, "*") { println("  caps: (unconstrained)") }
            else { println(str.concat("  caps: [", str.concat(cap_s, "]"))) }
            println(str.concat("  ffi:  ", ffi_fmt))
            return 0
        }
        i += 1
    }
    io.eprintln(str.concat("dependency `", str.concat(dep_alias, "` is not in package.grace")))
    1
}

/// Parses `grace install` / `grace pkg install [dir]` arguments from `arg_start`.
pub fn cmd_pkg_install_cli(argc: i64, arg_start: i64) -> i64 with fs.Read + fs.Write {
    let takes_dir = arg_start > 2
    var dir: str = ""
    var i = arg_start
    while i < argc {
        let a = sys.arg(i)
        if str.eq(a, "--help") || str.eq(a, "-h") {
            println(if takes_dir { "usage: grace pkg install [dir]" } else { "usage: grace install" })
            println("")
            println("Install & lock all dependencies from `package.grace`.")
            return 0
        }
        if !takes_dir || str.len(dir) > 0 || str.starts_with(a, "-") {
            io.eprintln(str.concat("error: unexpected install argument `", str.concat(a, "`")))
            return 1
        }
        dir = a
        i += 1
    }
    cmd_pkg_install(if str.len(dir) > 0 { dir } else { sys.cwd() })
}

fn pkg_print_usage() {
    println("usage: grace pkg <command> [args...]")
    println("")
    println("    add <spec> [flags]       Add a path, `github:owner/repo`, or git dependency")
    println("    install [dir]            Install & lock all dependencies from `package.grace`")
    println("    update                   Refresh dependencies and rewrite `grace.lock`")
    println("    lock                     Regenerate `grace.lock` with content hashes")
    println("    verify [dir]             Check dependency sources against `grace.lock`")
    println("    why <alias>              Explain why a dependency is present")
    println("    remove <alias>           Remove a dependency")
    println("    list                     List declared dependencies")
}

pub fn cmd_pkg(argc: i64) -> i64 with fs.Read + fs.Write {
    if argc < 3 {
        io.eprintln("usage: grace pkg <add|install|update|lock|verify|why|remove|list> ...")
        return 1
    }
    let sub = sys.arg(2)
    if str.eq(sub, "install") { return cmd_pkg_install_cli(argc, 3) }
    // Check before dispatch: `update` deletes `grace.lock` and ignores its arguments.
    var hi: i64 = 2
    while hi < argc {
        if str.eq(sys.arg(hi), "--help") || str.eq(sys.arg(hi), "-h") {
            pkg_print_usage()
            return 0
        }
        hi += 1
    }
    if str.eq(sub, "add") { return cmd_pkg_add(argc, 3) }
    if str.eq(sub, "verify") {
        let dir = if argc >= 4 { sys.arg(3) } else { sys.cwd() }
        let pkg_root = pkg_find_root(dir)
        if str.len(pkg_root) == 0 {
            io.eprintln("error: no `package.grace` found in current or parent directories")
            return 1
        }
        return pkg_verify_lockfile(pkg_root)
    }
    if str.eq(sub, "lock") { return cmd_pkg_lock(sys.cwd()) }
    if str.eq(sub, "update") {
        let root = pkg_find_root(sys.cwd())
        if str.len(root) > 0 {
            let lp = fs.path_join(root, "grace.lock")
            if fs.is_file(lp) { let _ = fs.remove(lp) }
        }
        let rc = cmd_pkg_install(sys.cwd())
        if rc != 0 { return rc }
        return cmd_pkg_lock(sys.cwd())
    }
    if str.eq(sub, "why") {
        if argc < 4 { io.eprintln("usage: grace pkg why <dep>"); return 1 }
        return cmd_pkg_why(sys.arg(3))
    }
    if str.eq(sub, "remove") || str.eq(sub, "rm") {
        if argc < 4 { io.eprintln("usage: grace pkg remove <alias>"); return 1 }
        return cmd_pkg_remove(sys.arg(3))
    }
    if str.eq(sub, "list") || str.eq(sub, "ls") { return cmd_pkg_list() }
    io.eprintln(str.concat("error: unknown pkg subcommand `", str.concat(sub, "`")))
    1
}
