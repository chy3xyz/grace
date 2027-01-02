//! compiler/lsp_semantic.grace — Semantic symbol index for cross-package LSP.
//!
//! Builds canonical `module.name` declarations from real Grace ASTs and
//! `use` import edges (including aliases and glob imports). Resolution is
//! deterministic, bounded, and fail-closed on ambiguity: when a name maps to
//! more than one canonical symbol without an explicit import or qualifier, no
//! location is fabricated. Zero cost outside `grace lsp`.

use std.str
use compiler.ast.*
use compiler.parser.*

// Byte offset -> 0-based line and UTF-16 column.
pub fn sem_offset_line_col(src: str, off: i64) -> (i64, i64) {
    let n = str.len(src)
    var at = off
    if at < 0 { at = 0 }
    if at > n { at = n }
    var line: i64 = 0
    var ls: i64 = 0
    var i: i64 = 0
    while i < at {
        if str.byte_at(src, i) == 10 {
            line += 1
            ls = i + 1
        }
        i += 1
    }
    var u: i64 = 0
    i = ls
    while i < at && i < n {
        let c = str.byte_at(src, i)
        if c < 128 { i += 1; u += 1 }
        else if c < 224 { i += if i + 1 < n { 2 } else { 1 }; u += 1 }
        else if c < 240 { i += if i + 2 < n { 3 } else { 1 }; u += 1 }
        else { i += if i + 3 < n { 4 } else { 1 }; u += 2 }
    }
    (line, u)
}

pub fn sem_last_segment(path: str) -> str {
    var dot: i64 = -1
    var i: i64 = 0
    while i < str.len(path) {
        if str.byte_at(path, i) == 46 { dot = i }
        i += 1
    }
    if dot >= 0 && dot + 1 < str.len(path) {
        return str.slice(path, dot + 1, str.len(path))
    }
    str.slice(path, 0, str.len(path))
}

fn sem_record(uri: str, key: str, module: str, name: str, kind: str,
              line: i64, col: i64, tier: str, deprecated: bool) -> str {
    var sb = StringBuilder.with_capacity(str.len(key) + str.len(module) + str.len(uri) + 64)
    sb.push_str(uri)
    sb.push_byte(9)
    sb.push_str(key)
    sb.push_byte(9)
    sb.push_str(module)
    sb.push_byte(9)
    sb.push_str(name)
    sb.push_byte(9)
    sb.push_str(kind)
    sb.push_byte(9)
    sb.push_i64(line)
    sb.push_byte(9)
    sb.push_i64(col)
    sb.push_byte(9)
    sb.push_str(tier)
    sb.push_byte(9)
    if deprecated { sb.push_str("1") } else { sb.push_str("0") }
    sb.finish()
}

fn sem_import_record(uri: str, local: str, module: str, symbol: str,
                     usekind: i64, aliased: bool) -> str {
    var sb = StringBuilder.with_capacity(str.len(uri) + str.len(module) + 52)
    sb.push_str(uri)
    sb.push_byte(9)
    sb.push_str(local)
    sb.push_byte(9)
    sb.push_str(module)
    sb.push_byte(9)
    sb.push_str(symbol)
    sb.push_byte(9)
    sb.push_i64(usekind)
    sb.push_byte(9)
    if aliased { sb.push_str("1") } else { sb.push_str("0") }
    sb.finish()
}

fn sem_item_kind(k: i64) -> str {
    if k == NK_FN { return "fn" }
    if k == NK_STRUCT { return "struct" }
    if k == NK_ENUM { return "enum" }
    if k == NK_TRAIT { return "trait" }
    if k == NK_EFFECT { return "effect" }
    if k == NK_CONST { return "const" }
    if k == NK_STATIC { return "static" }
    if k == NK_TYPE_ALIAS { return "type" }
    if k == NK_IMPL { return "impl" }
    if k == NK_EXTERN { return "extern" }
    ""
}

fn sem_is_ident_char(c: i64) -> bool {
    (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 95
}

fn sem_name_offset(src: str, start: i64, name: str) -> i64 {
    let n = str.len(src)
    let w = str.len(name)
    if w == 0 || start < 0 || start + w > n { return start }
    var limit = start + 160
    if limit > n - w { limit = n - w }
    var k = start
    while k <= limit {
        if str.eq(str.slice(src, k, k + w), name) &&
           (k == 0 || !sem_is_ident_char(str.byte_at(src, k - 1))) &&
           (k + w >= n || !sem_is_ident_char(str.byte_at(src, k + w))) {
            return k
        }
        k += 1
    }
    start
}

fn sem_add_node(mut syms: StrVec, uri: str, module: str, name: str, kind: str,
                node: i64, src: str) {
    if str.len(name) == 0 || str.len(kind) == 0 { return }
    let bare = sem_last_segment(name)
    let (line, col) = sem_offset_line_col(src, sem_name_offset(src, g_n_start[node], bare))
    var tier = ast_api_tier(node)
    if str.len(tier) == 0 { tier = "stable" }
    let key = str.concat(module, str.concat(".", name))
    syms.push(sem_record(uri, key, module, name, kind, line, col, tier, ast_is_deprecated(node)))
}

/// Parses `src` with the real compiler parser and appends canonical symbol and
/// import records for `module` / `uri`. Bounded to 4000 AST nodes per file.
pub fn sem_index_file(uri: str, module: str, src: str,
                      mut syms: StrVec, mut imports: StrVec) {
    if str.len(src) == 0 || str.len(uri) == 0 { return }
    let root = parse_single_file(uri, src)
    if root < 0 { return }
    let n = ast_clen(root)
    if n > 4000 { return }
    var i: i64 = 0
    while i < n {
        let it = ast_child(root, i)
        let k = g_n_kind[it]
        if k == NK_USE {
            let usekind = g_n_i0[it]
            let modpath = sym_str(g_n_sym0[it])
            let spec = sym_str(g_n_sym1[it])
            if usekind == USE_SYMBOL {
                // `use lib.{foo as bar}` encodes `symbol=alias` in sym1.
                let eq = str.find(spec, "=")
                var sym = spec
                var alias = spec
                var aliased = false
                if eq > 0 {
                    sym = str.slice(spec, 0, eq)
                    alias = str.slice(spec, eq + 1, str.len(spec))
                    aliased = true
                }
                imports.push(sem_import_record(uri, alias, modpath, sym, usekind, aliased))
            } else if usekind == USE_MODULE {
                let aliased = str.len(spec) > 0
                let alias = if aliased { spec } else { sem_last_segment(modpath) }
                imports.push(sem_import_record(uri, alias, modpath, "", usekind, aliased))
            } else if usekind == USE_AUTO {
                // Preserve `spec` (empty unless `as <alias>` was written) for sem_normalize_imports.
                imports.push(sem_import_record(uri, spec, modpath, "", usekind, str.len(spec) > 0))
            } else if usekind == USE_GLOB {
                imports.push(sem_import_record(uri, "*", modpath, "", usekind, false))
            }
            i += 1
            continue
        }
        if k == NK_IMPL {
            let target = sym_str(g_n_sym0[it])
            let mn = ast_clen(it)
            var mi: i64 = 0
            while mi < mn {
                let mf = ast_child(it, mi)
                if g_n_kind[mf] == NK_FN {
                    let mname = sym_str(g_n_sym0[mf])
                    if str.len(mname) > 0 && !str.starts_with(mname, "__") {
                        sem_add_node(mut syms, uri, module, str.concat(target, str.concat(".", mname)), "method", mf, src)
                    }
                }
                mi += 1
            }
            i += 1
            continue
        }
        if k == NK_EXTERN {
            let en = ast_clen(it)
            var ei: i64 = 0
            while ei < en {
                let ef = ast_child(it, ei)
                if g_n_kind[ef] == NK_FN {
                    sem_add_node(mut syms, uri, module, sym_str(g_n_sym0[ef]), "fn", ef, src)
                }
                ei += 1
            }
            i += 1
            continue
        }
        let kind = sem_item_kind(k)
        if str.len(kind) > 0 {
            sem_add_node(mut syms, uri, module, sym_str(g_n_sym0[it]), kind, it, src)
        }
        i += 1
    }
}

fn sem_field(rec: str, idx: i64) -> str {
    let parts = str.split(rec, "\t")
    if idx < 0 || idx >= parts.len() { return "" }
    parts.get(idx)
}

fn sem_has_key(mut syms: StrVec, key: str) -> bool {
    var i: i64 = 0
    while i < syms.len() {
        if str.eq(sem_field(syms.get(i), 1), key) { return true }
        i += 1
    }
    false
}

pub fn sem_import_info(mut imports: StrVec, uri: str, local: str) -> (str, str, i64, bool) {
    var i: i64 = 0
    while i < imports.len() {
        let rec = imports.get(i)
        if str.eq(sem_field(rec, 0), uri) && str.eq(sem_field(rec, 1), local) {
            return (sem_field(rec, 2), sem_field(rec, 3),
                    str.parse_i64_or(sem_field(rec, 4), 0),
                    str.eq(sem_field(rec, 5), "1"))
        }
        i += 1
    }
    ("", "", 0, false)
}

fn sem_known_module(mut syms: StrVec, name: str) -> str {
    var i: i64 = 0
    while i < syms.len() {
        let modname = sem_field(syms.get(i), 2)
        if str.eq(modname, name) { return modname }
        i += 1
    }
    ""
}

fn sem_resolve_impl(uri: str, module: str, word: str, qualifier: str,
                    allow_global_fallback: bool,
                    mut syms: StrVec, mut imports: StrVec) -> str {
    if str.len(word) == 0 { return "" }
    if str.len(qualifier) > 0 {
        let imp = sem_import_info(mut imports, uri, qualifier)
        if str.len(imp.0) > 0 {
            if str.len(imp.1) == 0 {
                // Module alias (`use sub2.util` or `use lib as l`): strictly target imp.0.
                let key = str.concat(imp.0, str.concat(".", word))
                if sem_has_key(mut syms, key) { return key }
                return ""
            }
            // Imported type (`use lib.Point` or `use lib.{Point as P}`): `Point.method`.
            let tkey = str.concat(imp.0, str.concat(".", str.concat(imp.1, str.concat(".", word))))
            if sem_has_key(mut syms, tkey) { return tkey }
            return ""
        }
        // Full dotted qualifier (`sub2.util.foo`, `lib.Point.origin`) or `<mod_alias>.<Type>.<m>`.
        let fdot = str.find(qualifier, ".")
        if fdot > 0 {
            let direct = str.concat(qualifier, str.concat(".", word))
            if sem_has_key(mut syms, direct) { return direct }
            let head = str.slice(qualifier, 0, fdot)
            let rest = str.slice(qualifier, fdot + 1, str.len(qualifier))
            let himp = sem_import_info(mut imports, uri, head)
            if str.len(himp.0) > 0 && str.len(himp.1) == 0 {
                let hkey = str.concat(himp.0, str.concat(".", str.concat(rest, str.concat(".", word))))
                if sem_has_key(mut syms, hkey) { return hkey }
                return ""
            }
            return ""
        }
        // Same-module type-associated method (`<module>.<qualifier>.<word>`, e.g. `Point.origin`).
        if str.len(module) > 0 {
            let mkey = str.concat(module, str.concat(".", str.concat(qualifier, str.concat(".", word))))
            if sem_has_key(mut syms, mkey) { return mkey }
        }
        // Glob-imported type-associated method (`use lib.*; Point.origin`), fail closed on ambiguity.
        var g_type_hit = ""
        var g_type_cnt: i64 = 0
        var gi: i64 = 0
        while gi < imports.len() {
            let rec = imports.get(gi)
            if str.eq(sem_field(rec, 0), uri) && str.eq(sem_field(rec, 1), "*") {
                let gtkey = str.concat(sem_field(rec, 2), str.concat(".", str.concat(qualifier, str.concat(".", word))))
                if sem_has_key(mut syms, gtkey) && !str.eq(gtkey, g_type_hit) {
                    g_type_hit = gtkey
                    g_type_cnt += 1
                    if g_type_cnt > 1 { return "" }
                }
            }
            gi += 1
        }
        if g_type_cnt == 1 { return g_type_hit }
        // Exact known module name (`lib.shared_helper`).
        let target_mod = sem_known_module(mut syms, qualifier)
        if str.len(target_mod) > 0 {
            let key = str.concat(target_mod, str.concat(".", word))
            if sem_has_key(mut syms, key) { return key }
        }
        return ""
    }

    // Explicit symbol import wins over any same-named declaration elsewhere.
    let imp = sem_import_info(mut imports, uri, word)
    if str.len(imp.0) > 0 && str.len(imp.1) > 0 {
        let key = str.concat(imp.0, str.concat(".", imp.1))
        if sem_has_key(mut syms, key) { return key }
        return ""
    }

    // Local module declaration before any glob/global fallback.
    if str.len(module) > 0 {
        let local_key = str.concat(module, str.concat(".", word))
        if sem_has_key(mut syms, local_key) { return local_key }
    }

    // Glob-imported modules in this file; fail closed on double-glob ambiguity (`use a.*; use b.*`).
    var glob_hit = ""
    var glob_cnt: i64 = 0
    var gi: i64 = 0
    while gi < imports.len() {
        let rec = imports.get(gi)
        if str.eq(sem_field(rec, 0), uri) && str.eq(sem_field(rec, 1), "*") {
            let gkey = str.concat(sem_field(rec, 2), str.concat(".", word))
            if sem_has_key(mut syms, gkey) && !str.eq(gkey, glob_hit) {
                glob_hit = gkey
                glob_cnt += 1
                if glob_cnt > 1 { return "" }
            }
        }
        gi += 1
    }
    if glob_cnt == 1 { return glob_hit }

    if !allow_global_fallback { return "" }

    // Unique unqualified symbol across the indexed graph; fail closed on ambiguity.
    var found = ""
    var count = 0
    var i: i64 = 0
    while i < syms.len() {
        if str.eq(sem_field(syms.get(i), 3), word) {
            found = sem_field(syms.get(i), 1)
            count += 1
            if count > 1 { return "" }
        }
        i += 1
    }
    if count == 1 { return found }
    ""
}

/// Resolves a single identifier (with optional `qualifier.`) to a canonical
/// `module.name` key. Returns `""` on ambiguity or missing symbol: never
/// fabricates a definition.
pub fn sem_resolve(uri: str, module: str, word: str, qualifier: str,
                   mut syms: StrVec, mut imports: StrVec) -> str {
    sem_resolve_impl(uri, module, word, qualifier, true, mut syms, mut imports)
}

/// Strict scoped resolution for reference/rename collection: requires an
/// explicit import, matching qualifier, same-module scope, or unambiguous
/// glob import — never falls back to an un-imported global symbol.
pub fn sem_resolve_scoped(uri: str, module: str, word: str, qualifier: str,
                          mut syms: StrVec, mut imports: StrVec) -> str {
    sem_resolve_impl(uri, module, word, qualifier, false, mut syms, mut imports)
}

/// True when `word` has no explicit import/qualifier/local binding and maps to
/// more than one canonical declaration (including double-glob `use a.*; use b.*`).
/// Callers must fail closed (emit null or empty results) rather than falling
/// back to a lexical guess.
pub fn sem_is_ambiguous(uri: str, module: str, word: str, qualifier: str,
                        mut syms: StrVec, mut imports: StrVec) -> bool {
    if str.len(word) == 0 || str.len(qualifier) > 0 { return false }
    let imp = sem_import_info(mut imports, uri, word)
    if str.len(imp.0) > 0 && str.len(imp.1) > 0 { return false }
    if str.len(module) > 0 && sem_has_key(mut syms, str.concat(module, str.concat(".", word))) { return false }
    var gi: i64 = 0
    var glob_hits: i64 = 0
    var first_gkey = ""
    while gi < imports.len() {
        let rec = imports.get(gi)
        if str.eq(sem_field(rec, 0), uri) && str.eq(sem_field(rec, 1), "*") {
            let gkey = str.concat(sem_field(rec, 2), str.concat(".", word))
            if sem_has_key(mut syms, gkey) && !str.eq(gkey, first_gkey) {
                first_gkey = gkey
                glob_hits += 1
            }
        }
        gi += 1
    }
    if glob_hits == 1 { return false }
    if glob_hits > 1 { return true }
    var count = 0
    var i: i64 = 0
    while i < syms.len() {
        if str.eq(sem_field(syms.get(i), 3), word) {
            count += 1
            if count > 1 { return true }
        }
        i += 1
    }
    false
}

pub fn sem_decl_record(mut syms: StrVec, key: str) -> str {
    var i: i64 = 0
    while i < syms.len() {
        if str.eq(sem_field(syms.get(i), 1), key) { return syms.get(i) }
        i += 1
    }
    ""
}

/// Resolves `USE_AUTO` import records against the indexed symbol table using
/// the same module-first, then symbol-fallback rule as the compiler linker.
/// Unresolved records are dropped rather than fabricating a semantic binding.
pub fn sem_normalize_imports(mut syms: StrVec, mut imports: StrVec) -> StrVec {
    var out = StrVec.with_capacity(imports.len())
    var i: i64 = 0
    while i < imports.len() {
        let rec = imports.get(i)
        let uri = sem_field(rec, 0)
        let local = sem_field(rec, 1)
        let upath = sem_field(rec, 2)
        let uk = str.parse_i64_or(sem_field(rec, 4), 0)
        let aliased = str.eq(sem_field(rec, 5), "1")
        if uk != USE_AUTO {
            out.push(rec)
            i += 1
            continue
        }
        if str.eq(sem_known_module(mut syms, upath), upath) {
            let alias = if str.len(local) > 0 { local } else { sem_last_segment(upath) }
            out.push(sem_import_record(uri, alias, upath, "", USE_MODULE, aliased))
        } else {
            var dot: i64 = -1
            var ci: i64 = 0
            while ci < str.len(upath) {
                if str.byte_at(upath, ci) == 46 { dot = ci }
                ci += 1
            }
            if dot > 0 {
                let parent = str.slice(upath, 0, dot)
                let sym = str.slice(upath, dot + 1, str.len(upath))
                let key = str.concat(parent, str.concat(".", sym))
                if sem_has_key(mut syms, key) {
                    let alias = if str.len(local) > 0 { local } else { sym }
                    out.push(sem_import_record(uri, alias, parent, sym, USE_SYMBOL, aliased))
                }
            }
        }
        i += 1
    }
    out
}
