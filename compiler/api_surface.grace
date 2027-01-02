//! compiler/api_surface.grace — Machine-readable public API surface snapshots & diffs.
//!
//! `grace api surface [path] [--out <file>] [--private]` emits canonical, sorted
//! JSON Lines: one object per public item with `module`, `kind`, `name`,
//! `signature`, `tier` and `deprecated` fields.
//!
//! `grace api diff <old> <new> [--strict]` compares two snapshots (JSONL files
//! or Grace source trees) and reports added/removed/changed/deprecated items.
//! Under `--strict`, breaking changes to `@stable` (or untagged default-Stable)
//! public items fail closed with exit 1. Experimental/internal changes are
//! informational: no silent compatibility promise is invented.

use std.str
use std.io
use std.fs
use std.sys
use std.json.{JsonDoc}
use compiler.docgen.*

const API_TIER_STABLE: str = "stable"

fn api_json_str(s: str) -> str {
    var out = StringBuilder.with_capacity(s.len() + 8)
    out.push_byte(34)
    var i: i64 = 0
    while i < str.len(s) {
        let b = str.byte_at(s, i)
        if b == 34 {
            out.push_str("\\\"")
        } else if b == 92 {
            out.push_str("\\\\")
        } else if b == 10 {
            out.push_str("\\n")
        } else if b == 13 {
            out.push_str("\\r")
        } else if b == 9 {
            out.push_str("\\t")
        } else if b < 32 {
            out.push_str("\\u00")
            let hex = "0123456789abcdef"
            out.push_byte(str.byte_at(hex, (b >> 4) & 15))
            out.push_byte(str.byte_at(hex, b & 15))
        } else {
            out.push_byte(b)
        }
        i += 1
    }
    out.push_byte(34)
    out.finish()
}

fn api_collapse_sig(s: str) -> str {
    var out = StringBuilder.with_capacity(str.len(s))
    var pending = false
    var started = false
    var i: i64 = 0
    while i < str.len(s) {
        let b = str.byte_at(s, i)
        if b == 32 || b == 9 || b == 10 || b == 13 {
            if started { pending = true }
        } else {
            if pending {
                out.push_byte(32)
                pending = false
            }
            out.push_byte(b)
            started = true
        }
        i += 1
    }
    out.finish()
}

fn api_module_name(rel: str) -> str {
    var name = rel
    if str.ends_with(name, ".grace") {
        name = str.slice(name, 0, str.len(name) - 6)
    }
    str.replace_all(name, "/", ".")
}

fn api_collect_snapshot(path: str, include_private: bool, mut lines: StrVec) -> str with fs.Read {
    var files = StrVec.with_capacity(32)
    var rels = StrVec.with_capacity(32)
    if fs.is_file(path) {
        files.push(path)
        let base = fs.path_stem(path)
        rels.push(str.concat(base, ".grace"))
    } else if fs.is_dir(path) {
        doc_collect_dir(path, include_private, mut files, mut rels)
    } else {
        return str.concat("error: cannot find `", str.concat(path, "`"))
    }
    var fi: i64 = 0
    while fi < files.len() {
        let fp = files.get(fi)
        let rel = rels.get(fi)
        let src = fs.read_text(fp)
        if str.len(src) == 0 && !fs.is_file(fp) {
            return str.concat("error: cannot read `", str.concat(fp, "`"))
        }
        var kinds = StrVec.with_capacity(16)
        var names = StrVec.with_capacity(16)
        var sigs = StrVec.with_capacity(16)
        var docs = StrVec.with_capacity(16)
        var effs = StrVec.with_capacity(16)
        var flags = Vec.with_capacity(16)
        var srclines = Vec.with_capacity(16)
        var tiers = StrVec.with_capacity(16)
        var deps = StrVec.with_capacity(16)
        let _ = doc_extract_items_with_contract(fp, src, include_private,
            mut kinds, mut names, mut sigs, mut docs, mut effs, mut flags,
            mut srclines, mut tiers, mut deps)
        let modname = api_module_name(rel)
        var i: i64 = 0
        while i < kinds.len() {
            let t = tiers.get(i)
            let tier = if str.len(t) > 0 { t } else { API_TIER_STABLE }
            let dep = str.eq(deps.get(i), "1")
            var line = StringBuilder.with_capacity(256)
            line.push_str("{\"module\":")
            line.push_str(api_json_str(modname))
            line.push_str(",\"kind\":")
            line.push_str(api_json_str(kinds.get(i)))
            line.push_str(",\"name\":")
            line.push_str(api_json_str(names.get(i)))
            line.push_str(",\"signature\":")
            line.push_str(api_json_str(api_collapse_sig(sigs.get(i))))
            line.push_str(",\"tier\":")
            line.push_str(api_json_str(tier))
            line.push_str(",\"deprecated\":")
            if dep { line.push_str("true") } else { line.push_str("false") }
            line.push_str("}")
            lines.push(line.finish())
            i += 1
        }
        fi += 1
    }
    ""
}

fn api_sort_lines(mut lines: StrVec) {
    let n = lines.len()
    var i: i64 = 0
    while i < n {
        var best = i
        var j = i + 1
        while j < n {
            if str.cmp(lines.get(j), lines.get(best)) < 0 { best = j }
            j += 1
        }
        if best != i {
            let tmp = lines.get(i)
            lines.set(i, lines.get(best))
            lines.set(best, tmp)
        }
        i += 1
    }
}

fn api_snapshot_text(path: str, include_private: bool) -> (str, str) with fs.Read {
    var lines = StrVec.with_capacity(256)
    let err = api_collect_snapshot(path, include_private, mut lines)
    if str.len(err) > 0 { return ("", err) }
    api_sort_lines(mut lines)
    var out = StringBuilder.with_capacity(lines.len() * 160)
    var i: i64 = 0
    while i < lines.len() {
        out.push_str(lines.get(i))
        out.push_byte(10)
        i += 1
    }
    (out.finish(), "")
}

// ---------------------------------------------------------------------------
// API surface diff
// ---------------------------------------------------------------------------

struct ApiEntry {
    pub module: str,
    pub kind: str,
    pub name: str,
    pub signature: str,
    pub tier: str,
    pub deprecated: bool,
}

fn api_entry_key(e: ApiEntry) -> str {
    str.concat(e.module, str.concat("|", str.concat(e.kind, str.concat("|", e.name))))
}

fn api_load_entries(arg: str, include_private: bool, mut entries: StrVec) -> str with fs.Read {
    var text: str = ""
    var from_snapshot = false
    if (str.ends_with(arg, ".jsonl") || str.ends_with(arg, ".json")) && fs.is_file(arg) {
        text = fs.read_text(arg)
        from_snapshot = true
    } else {
        let (snap, err) = api_snapshot_text(arg, include_private)
        if str.len(err) > 0 { return err }
        text = snap
        from_snapshot = true
    }
    let raw = str.split(text, "\n")
    var i: i64 = 0
    while i < raw.len() {
        let ln = str.trim(raw.get(i))
        if str.len(ln) > 0 {
            let doc = JsonDoc.parse(ln)
            let module = doc.get_str("module")
            let kind = doc.get_str("kind")
            let name = doc.get_str("name")
            let signature = doc.get_str("signature")
            if str.len(module) == 0 || str.len(kind) == 0 || str.len(name) == 0 {
                return str.concat("error[api_surface_parse]: malformed API surface line ", str.from_i64(i + 1))
            }
            var tier = doc.get_str("tier")
            if str.len(tier) == 0 { tier = API_TIER_STABLE }
            let dep = str.eq(doc.get_str("deprecated"), "true")
            let e = ApiEntry {
                module: module, kind: kind, name: name,
                signature: signature, tier: tier, deprecated: dep
            }
            var rec = StringBuilder.with_capacity(256)
            rec.push_str(api_entry_key(e))
            rec.push_byte(9)
            rec.push_str(module)
            rec.push_byte(9)
            rec.push_str(kind)
            rec.push_byte(9)
            rec.push_str(name)
            rec.push_byte(9)
            rec.push_str(tier)
            rec.push_byte(9)
            if dep { rec.push_str("1") } else { rec.push_str("0") }
            rec.push_byte(9)
            rec.push_str(signature)
            entries.push(rec.finish())
        }
        i += 1
    }
    if from_snapshot && entries.len() == 0 {
        return "error[api_surface_parse]: empty API surface snapshot"
    }
    ""
}

fn api_diff_entry_label(module: str, kind: str, name: str, tier: str) -> str {
    str.concat("[", str.concat(tier, str.concat("] ", str.concat(module, str.concat(".", str.concat(name, str.concat(" (", str.concat(kind, ")"))))))))
}

fn api_entry_field(line: str, idx: i64) -> str {
    let parts = str.split(line, "\t")
    if idx < 0 || idx >= parts.len() { return "" }
    parts.get(idx)
}

fn api_diff(old_arg: str, new_arg: str, strict: bool) -> i64 with fs.Read {
    var old_lines = StrVec.with_capacity(256)
    var new_lines = StrVec.with_capacity(256)
    let e1 = api_load_entries(old_arg, false, mut old_lines)
    if str.len(e1) > 0 { io.eprintln(e1); return 1 }
    let e2 = api_load_entries(new_arg, false, mut new_lines)
    if str.len(e2) > 0 { io.eprintln(e2); return 1 }
    api_sort_lines(mut old_lines)
    api_sort_lines(mut new_lines)

    var added: i64 = 0
    var removed: i64 = 0
    var changed: i64 = 0
    var breaking: i64 = 0

    var oi: i64 = 0
    var ni: i64 = 0
    while oi < old_lines.len() || ni < new_lines.len() {
        if oi >= old_lines.len() {
            let nl = new_lines.get(ni)
            println(str.concat("+ added ", api_diff_entry_label(api_entry_field(nl, 1), api_entry_field(nl, 2), api_entry_field(nl, 3), api_entry_field(nl, 4))))
            added += 1
            ni += 1
        } else if ni >= new_lines.len() {
            let ol = old_lines.get(oi)
            let tier = api_entry_field(ol, 4)
            let label = api_diff_entry_label(api_entry_field(ol, 1), api_entry_field(ol, 2), api_entry_field(ol, 3), tier)
            if strict && str.eq(tier, API_TIER_STABLE) {
                println(str.concat("error[api_surface_diff]: - removed ", label))
                breaking += 1
            } else {
                println(str.concat("- removed ", label))
            }
            removed += 1
            oi += 1
        } else {
            let ol = old_lines.get(oi)
            let nl = new_lines.get(ni)
            let ok = api_entry_field(ol, 0)
            let nk = api_entry_field(nl, 0)
            if str.cmp(ok, nk) < 0 {
                let tier = api_entry_field(ol, 4)
                let label = api_diff_entry_label(api_entry_field(ol, 1), api_entry_field(ol, 2), api_entry_field(ol, 3), tier)
                if strict && str.eq(tier, API_TIER_STABLE) {
                    println(str.concat("error[api_surface_diff]: - removed ", label))
                    breaking += 1
                } else {
                    println(str.concat("- removed ", label))
                }
                removed += 1
                oi += 1
            } else if str.cmp(nk, ok) < 0 {
                println(str.concat("+ added ", api_diff_entry_label(api_entry_field(nl, 1), api_entry_field(nl, 2), api_entry_field(nl, 3), api_entry_field(nl, 4))))
                added += 1
                ni += 1
            } else {
                let sig_same = str.eq(api_entry_field(ol, 6), api_entry_field(nl, 6))
                let tier_same = str.eq(api_entry_field(ol, 4), api_entry_field(nl, 4))
                let dep_same = str.eq(api_entry_field(ol, 5), api_entry_field(nl, 5))
                if !sig_same || !tier_same || !dep_same {
                    let tier = api_entry_field(ol, 4)
                    let label = api_diff_entry_label(api_entry_field(ol, 1), api_entry_field(ol, 2), api_entry_field(ol, 3), tier)
                    if !sig_same && strict && str.eq(tier, API_TIER_STABLE) {
                        println(str.concat("error[api_surface_diff]: ~ changed ", label))
                        breaking += 1
                    } else if !dep_same && str.eq(api_entry_field(nl, 5), "1") {
                        println(str.concat("~ deprecated ", label))
                    } else {
                        println(str.concat("~ changed ", label))
                    }
                    changed += 1
                }
                oi += 1
                ni += 1
            }
        }
    }
    io.eprintln(str.concat(str.concat(str.concat(str.concat(str.concat(
        "api diff: ", str.from_i64(added)), " added, "), str.from_i64(removed)),
        " removed, "), str.concat(str.concat(str.from_i64(changed), " changed, "),
        str.concat(str.from_i64(breaking), " stable-breaking"))))
    if breaking > 0 { return 1 }
    0
}

pub fn cmd_api_surface_dispatch(argc: i64) -> i64 with fs.Read + fs.Write {
    if argc < 3 {
        io.println("usage: grace api surface [path] [--out <file>] [--private]")
        io.println("       grace api diff <old.jsonl|old-path> <new.jsonl|new-path> [--strict]")
        return 1
    }
    let sub = sys.arg(2)
    if str.eq(sub, "surface") {
        var path: str = ""
        var out_path: str = ""
        var include_private = false
        var i: i64 = 3
        while i < argc {
            let a = sys.arg(i)
            if str.eq(a, "--out") || str.eq(a, "-o") {
                if i + 1 >= argc { io.eprintln("error: --out requires a path"); return 1 }
                i += 1
                out_path = sys.arg(i)
            } else if str.eq(a, "--private") {
                include_private = true
            } else if str.eq(a, "--help") || str.eq(a, "-h") {
                io.println("usage: grace api surface [path] [--out <file>] [--private]")
                return 0
            } else if str.len(path) == 0 && !str.starts_with(a, "-") {
                path = a
            } else {
                io.eprintln(str.concat("error: unexpected api surface argument `", str.concat(a, "`")))
                return 1
            }
            i += 1
        }
        if str.len(path) == 0 {
            if fs.is_dir("std") { path = "std" }
            else { path = "." }
        }
        let (snap, err) = api_snapshot_text(path, include_private)
        if str.len(err) > 0 { io.eprintln(err); return 1 }
        if str.len(out_path) > 0 {
            if !fs.write_text(out_path, snap) {
                io.eprintln(str.concat("error: cannot write `", str.concat(out_path, "`")))
                return 1
            }
            io.eprintln(str.concat("wrote ", out_path))
        } else {
            io.print(snap)
        }
        return 0
    } else if str.eq(sub, "diff") {
        if argc < 5 {
            io.eprintln("usage: grace api diff <old.jsonl|old-path> <new.jsonl|new-path> [--strict]")
            return 1
        }
        var strict = false
        var i: i64 = 5
        while i < argc {
            let a = sys.arg(i)
            if str.eq(a, "--strict") { strict = true }
            else {
                io.eprintln(str.concat("error: unexpected api diff argument `", str.concat(a, "`")))
                return 1
            }
            i += 1
        }
        return api_diff(sys.arg(3), sys.arg(4), strict)
    }
    io.eprintln(str.concat("error: unknown api subcommand `", str.concat(sub, "` (expected `surface` or `diff`)")))
    1
}
