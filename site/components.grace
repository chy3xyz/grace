// site/components.grace — Reusable Monumental Swiss Minimalist UI Components, Header & Footer

use std.str
use std.ui.{Signal, Color, Style}
use std.web.{UiNode}
use theme.*
use canvas.{draw_grace_icon}

pub fn nav_item(id: str, label: str, href: str, active: bool, is_external: bool, new_tab: bool) -> UiNode {
    let base = Style.new().px(0).py(6).radius(0).font_size_clamp(13.0, 2.2, 15.0).semibold().letter_spacing(-0.01).cursor_pointer()
    let st = if active {
        base.color(c_ink()).border_b(2, c_accent())
    } else {
        base.color(c_ink2()).border_b(2, Color.transparent())
            .hover(Style.new().color(c_ink()).border_b(2, c_accent()))
    }
    if new_tab {
        return ui { Link(id: id, href: href, target: "_blank", style: st) { { label } } }
    }
    if is_external {
        return ui { Link(id: id, href: href, external: true, style: st) { { label } } }
    }
    ui {
        Link(id: id, href: href, style: st) { { label } }
    }
}

pub fn underline_tab(id: str, label: str, active: bool, fs: f64, on_press: fn()) -> UiNode {
    let base = Style.new().px(0).pb(8).pt(0).radius(0).mono().font_size(fs).bold().letter_spacing(0.08).cursor_pointer()
    let st = if active {
        base.color(c_ink()).border_b(2, c_accent())
    } else {
        base.color(c_ink3()).border_b(2, Color.transparent())
            .hover(Style.new().color(c_ink()))
    }
    ui {
        Button(id: id, style: st, on_click: on_press) { { label } }
    }
}

pub fn underline_tab_link(id: str, label: str, href: str, active: bool, fs: f64) -> UiNode {
    let base = Style.new().px(0).pb(8).pt(0).radius(0).mono().font_size(fs).bold().letter_spacing(0.08).cursor_pointer()
    let st = if active {
        base.color(c_ink()).border_b(2, c_accent())
    } else {
        base.color(c_ink3()).border_b(2, Color.transparent())
            .hover(Style.new().color(c_ink()))
    }
    ui {
        Link(id: id, href: href, style: st) { { label } }
    }
}

pub fn step_btn(id: str, label: str, active: bool, on_press: fn()) -> UiNode {
    let base = Style.new().px(16).py(9).radius(0).mono().font_size(13).bold().letter_spacing(0.06).cursor_pointer()
    let st = if active {
        base.bg(c_ink()).color(c_bg()).border(1, c_ink())
    } else {
        base.bg(Color.transparent()).color(c_ink3()).border(1, c_line2())
            .hover(Style.new().color(c_ink()).border_color(c_ink()))
    }
    ui {
        Button(id: id, style: st, on_click: on_press) { { label } }
    }
}

pub fn cap_btn(id: str, label: str, active: bool, on_press: fn()) -> UiNode {
    let base = Style.new().px(18).py(10).radius(0).cursor_pointer()
    let st = if active {
        base.bg(c_ok().alpha(0.06)).border(1, c_ok())
    } else {
        base.bg(Color.transparent()).border(1, c_line2())
            .hover(Style.new().border_color(c_ink()))
    }
    let dot_col = if active { c_ok() } else { c_accent() }
    let txt_col = if active { c_ink() } else { c_ink3() }
    ui {
        Button(id: id, style: st, on_click: on_press) {
            HStack(gap: 10, style: Style.new().items("center")) {
                Box(style: Style.new().size(9, 9).bg(dot_col).shrink(0)) {}
                Text(style: Style.new().mono().font_size(14).semibold().color(txt_col)) { { label } }
            }
        }
    }
}

pub fn action_btn(id: str, label: str, primary: bool, on_press: fn()) -> UiNode {
    let base = Style.new().px(18).py(10).radius(0).mono().font_size(13).bold().letter_spacing(0.07).cursor_pointer()
    let st = if primary {
        base.bg(c_ink()).color(c_bg()).border(1, c_ink())
            .hover(Style.new().bg(c_accent()).border_color(c_accent()).color(c_bg()))
    } else {
        base.bg(Color.transparent()).color(c_ink()).border(1, c_line2())
            .hover(Style.new().bg(c_ink()).color(c_bg()).border_color(c_ink()))
    }
    ui {
        Button(id: id, style: st, on_click: on_press) { { label } }
    }
}

pub fn action_link(id: str, label: str, href: str, primary: bool, is_external: bool) -> UiNode {
    let base = Style.new().px(18).py(10).radius(0).mono().font_size(13).bold().letter_spacing(0.07).cursor_pointer()
    let st = if primary {
        base.bg(c_ink()).color(c_bg()).border(1, c_ink())
            .hover(Style.new().bg(c_accent()).border_color(c_accent()).color(c_bg()))
    } else {
        base.bg(Color.transparent()).color(c_ink()).border(1, c_line2())
            .hover(Style.new().bg(c_ink()).color(c_bg()).border_color(c_ink()))
    }
    if is_external {
        return ui { Link(id: id, href: href, external: true, style: st) { { label } } }
    }
    ui {
        Link(id: id, href: href, style: st) { { label } }
    }
}

pub fn foot_link(label: str, href: str, is_external: bool, new_tab: bool) -> UiNode {
    let st = Style.new()
        .px(0).pb(2).pt(0).radius(0)
        .mono().font_size(13).color(c_ink())
        .border_b(1, c_accent())
        .cursor_pointer()
        .hover(Style.new().color(c_accent()))
    if new_tab {
        return ui { Link(href: href, target: "_blank", style: st) { { label } } }
    }
    if is_external {
        return ui { Link(href: href, external: true, style: st) { { label } } }
    }
    ui {
        Link(href: href, style: st) { { label } }
    }
}

pub fn metric_cell(val: str, desc: str, val_fs: f64, border_l: bool, border_t: bool) -> UiNode {
    let _ = val_fs
    var st = Style.new().py(34).pr(22)
    if border_l { st = st.pl(22).border_l(1, c_line()) } else { st = st.pl(0) }
    if border_t { st = st.border_t(1, c_line()) }
    ui {
        VStack(gap: 14, style: st) {
            Text(style: Style.new().font_size_clamp(34.0, 3.3, 48.0).black().line_height(0.94).letter_spacing(-0.03).color(c_ink())) { { val } }
            Text(style: Style.new().font_size(15.5).line_height(1.45).color(c_metric_lbl())) { { desc } }
        }
    }
}

pub fn band_head(
    vw: f64,
    num: str,
    kicker: str,
    title: str,
    lead: str,
    sub: str,
    compact_title: bool
) -> UiNode {
    let narrow = vw < 960.0
    let title_base = if compact_title {
        Style.new().font_size_clamp(36.0, 6.2, 92.8)
    } else {
        Style.new().font_size_clamp(38.0, 7.6, 115.2)
    }
    let title_st = title_base.black().line_height(0.88).letter_spacing(-0.04).color(c_ink())
    let dot_st   = title_base.black().line_height(0.88).ml_em(0.01).color(c_accent())
    let lead_st  = Style.new().font_size_clamp(20.8, 2.05, 27.5).semibold().line_height(1.35).letter_spacing(-0.025).color(c_ink2())
    let sub_st   = Style.new().mono().font_size(14).line_height(1.65).letter_spacing(0.01).color(c_ink3())

    ui {
        VStack(gap: 0, style: Style.new().w_full().pt_clamp(76.0, 8.8, 136.0)) {
            HStack(gap: 8, style: Style.new().items("center").mb(24).wrap()) {
                Text(style: Style.new().mono().font_size(13).semibold().letter_spacing(0.10).color(c_ink3())) { { num } }
                Text(style: Style.new().mono().font_size(13).semibold().color(c_accent())) { "/" }
                Text(style: Style.new().mono().font_size(13).semibold().letter_spacing(0.10).color(c_ink3())) { { kicker } }
            }
            if narrow {
                VStack(gap: 24, style: Style.new().w_full().mb(44)) {
                    HStack(gap: 0, style: Style.new().items("end")) {
                        Text(style: title_st) { { title } }
                        Text(style: dot_st) { "." }
                    }
                    VStack(gap: 16, style: Style.new().w_full()) {
                        Text(style: lead_st) { { lead } }
                        if sub.len() > 0 {
                            Text(style: sub_st) { { sub } }
                        }
                    }
                }
            } else {
                HStack(gap: 64, style: Style.new().w_full().items("end").mb(60)) {
                    HStack(gap: 0, style: Style.new().flex(1.12).items("end").ml_em(-0.04)) {
                        Text(style: title_st) { { title } }
                        Text(style: dot_st) { "." }
                    }
                    VStack(gap: 16, style: Style.new().flex(0.88)) {
                        Text(style: lead_st) { { lead } }
                        if sub.len() > 0 {
                            Text(style: sub_st) { { sub } }
                        }
                    }
                }
            }
        }
    }
}

pub fn bench_row(name: str, pct: f64, gain: str, g_val: str, b_val: str, kind: i64, mobile: bool) -> UiNode {
    let bar_col = if kind == 2 { c_ok() } else if kind == 0 { c_muted_bar() } else { c_accent() }
    let gain_col = if kind == 2 { c_ok() } else if kind == 1 { c_accent() } else { c_ink3() }
    if mobile {
        return ui {
            VStack(gap: 8, style: Style.new().w_full().py(14).border_b(1, Color.hex(0x1c1c1c))) {
                HStack(gap: 10, style: Style.new().w_full().justify("between").items("center")) {
                    Text(style: Style.new().mono().font_size(15).semibold().color(c_ink())) { { name } }
                    HStack(gap: 10, style: Style.new().items("center")) {
                        Text(style: Style.new().mono().font_size(15).bold().color(gain_col)) { { gain } }
                        Text(style: Style.new().mono().font_size(12.5).color(c_ink())) { { g_val } }
                        Text(style: Style.new().mono().font_size(12.5).color(c_ink3())) { { b_val } }
                    }
                }
                HStack(gap: 0, style: Style.new().w_full().items("center")) {
                    Progress(
                        style: Style.new().flex(1).h(10).radius(0).bg(c_track()).color(bar_col),
                        value: pct,
                        max: 1000.0
                    )
                    Box(style: Style.new().w(2).h(16).bg(Color.hex(0x4a4a4a)).shrink(0)) {}
                }
            }
        }
    }
    ui {
        HStack(gap: 16, style: Style.new().w_full().py(17).items("center").border_b(1, Color.hex(0x1c1c1c))) {
            Text(style: Style.new().w(164).shrink(0).mono().font_size(19).semibold().color(c_ink())) { { name } }
            HStack(gap: 0, style: Style.new().flex(1).items("center")) {
                Progress(
                    style: Style.new().flex(1).h(14).radius(0).bg(c_track()).color(bar_col),
                    value: pct,
                    max: 1000.0
                )
                Box(style: Style.new().w(2).h(22).bg(Color.hex(0x4a4a4a)).shrink(0)) {}
            }
            Text(style: Style.new().w(104).shrink(0).mono().font_size(20).bold().color(gain_col).text_align("right")) { { gain } }
            Text(style: Style.new().w(118).shrink(0).mono().font_size(17).bold().color(c_ink()).text_align("right")) { { g_val } }
            Text(style: Style.new().w(118).shrink(0).mono().font_size(17).bold().color(c_ink3()).text_align("right")) { { b_val } }
        }
    }
}

pub fn cta_row(
    id: str,
    idx: i64,
    label: str,
    desc: str,
    arrow: str,
    href: str,
    is_external: bool,
    new_tab: bool,
    label_fs: f64,
    narrow: bool,
    hovered_idx: Signal
) -> UiNode {
    let is_hov = hovered_idx.get() == idx
    let st = Style.new()
        .w_full().py(30).px(0).radius(0)
        .border_b(1, if is_hov { c_accent() } else { c_line() })
        .hover(Style.new().border_b(1, c_accent()))
        .cursor_pointer()
    let _ = label_fs
    let lbl_col = if is_hov { c_accent() } else { c_ink() }
    let arr_col = if is_hov { c_accent() } else { c_ink3() }
    let arr_st = Style.new().font_size_clamp(24.0, 2.9, 40.0).bold().color(arr_col).shrink(0)
    let arr_final = if is_hov { arr_st.translate(8, 0) } else { arr_st }

    let inner = ui {
        if narrow {
            VStack(gap: 10, style: Style.new().w_full()) {
                HStack(gap: 16, style: Style.new().w_full().items("center").justify("between")) {
                    Text(style: Style.new().font_size_clamp(25.6, 3.2, 44.0).extrabold().letter_spacing(-0.04).color(lbl_col)) { { label } }
                    Text(style: arr_final) { { arrow } }
                }
                Text(style: Style.new().mono().font_size(13.5).line_height(1.5).color(c_ink3())) { { desc } }
            }
        } else {
            HStack(gap: 28, style: Style.new().w_full().items("center")) {
                Text(style: Style.new().flex(1).font_size_clamp(25.6, 3.2, 44.0).extrabold().line_height(1.08).letter_spacing(-0.04).color(lbl_col)) { { label } }
                Text(style: Style.new().flex(1).mono().font_size(14).line_height(1.55).color(c_ink3())) { { desc } }
                Text(style: arr_final) { { arrow } }
            }
        }
    }

    if new_tab {
        return ui {
            Link(
                id: id, href: href, target: "_blank", style: st,
                on_hover: |h| {
                    if h { hovered_idx.set(idx) }
                    else if hovered_idx.peek() == idx { hovered_idx.set(-1) }
                }
            ) { @inner }
        }
    }
    if is_external {
        return ui {
            Link(
                id: id, href: href, external: true, style: st,
                on_hover: |h| {
                    if h { hovered_idx.set(idx) }
                    else if hovered_idx.peek() == idx { hovered_idx.set(-1) }
                }
            ) { @inner }
        }
    }
    ui {
        Link(
            id: id, href: href, style: st,
            on_hover: |h| {
                if h { hovered_idx.set(idx) }
                else if hovered_idx.peek() == idx { hovered_idx.set(-1) }
            }
        ) { @inner }
    }
}

pub fn audit_card(title: str, body: str) -> UiNode {
    ui {
        VStack(gap: 10, style: Style.new().p(28).bg(c_surface()).border(1, c_line())) {
            Text(style: Style.new().font_size(20).extrabold().letter_spacing(-0.02).color(c_ink())) { { title } }
            Text(style: Style.new().font_size(15.5).line_height(1.55).color(c_ink2())) { { body } }
        }
    }
}

pub fn native_markdown_reader(kicker: str, md: str) -> UiNode {
    let lines = str.lines(md)
    let n = lines.len()
    let cap_n = if n > 140 { 140 } else { n }
    ui {
        ScrollView#md-fallback(style: Style.new().flex(1).w_full().bg(c_bg()).items("center")) {
            VStack(gap: 8, style: Style.new().w_full().max_w(860).px(40).py(36)) {
                HStack(gap: 8) {
                    Text(style: Style.new().mono().font_size(12.5).bold().letter_spacing(0.10).color(c_ink3())) { "DOCS" }
                    Text(style: Style.new().mono().font_size(12.5).bold().color(c_accent())) { "/" }
                    Text(style: Style.new().mono().font_size(12.5).bold().letter_spacing(0.10).color(c_ink3())) { { kicker } }
                }
                for li in 0..cap_n {
                    let raw = lines.get(li)
                    let tr = str.trim(raw)
                    if str.starts_with(tr, "# ") {
                        Text(style: Style.new().pt(8).pb(14).font_size(44).black().letter_spacing(-0.045).line_height(1.04).color(c_ink())) {
                            { str.slice(tr, 2, tr.len()) }
                        }
                    } else if str.starts_with(tr, "## ") {
                        Text(style: Style.new().pt(24).pb(6).font_size(26).extrabold().letter_spacing(-0.035).color(c_ink()).border_t(1, c_line())) {
                            { str.slice(tr, 3, tr.len()) }
                        }
                    } else if str.starts_with(tr, "### ") {
                        Text(style: Style.new().pt(16).font_size(19).bold().color(c_ink())) {
                            { str.slice(tr, 4, tr.len()) }
                        }
                    } else if str.starts_with(tr, "```") {
                        Box(style: Style.new().w_full().h(1).bg(c_line())) {}
                    } else if str.starts_with(tr, "> ") {
                        Box(style: Style.new().w_full().px(18).py(8).border_l(3, c_accent())) {
                            Text(style: Style.new().font_size(16).line_height(1.6).color(c_ink2())) { { str.slice(tr, 2, tr.len()) } }
                        }
                    } else if str.starts_with(raw, "    ") || str.starts_with(tr, "let ") || str.starts_with(tr, "fn ") || str.starts_with(tr, "pub ") || str.starts_with(tr, "use ") {
                        Text(style: Style.new().w_full().px(18).py(4).bg(c_surface()).border_l(3, c_accent()).mono().font_size(13.5).color(c_ink())) { { raw } }
                    } else if tr.len() > 0 {
                        Text(style: Style.new().font_size(16.5).line_height(1.65).color(c_ink2())) { { raw } }
                    }
                }
            }
        }
    }
}

// ── Top Navigation Bar & Footer Colophon ───────────────────────────────────

pub fn build_top_bar(vw: f64, page: i64, cur_doc: i64) -> UiNode {
    let mobile = vw < 640.0
    let bar_h: f64 = if mobile { 60.0 } else { 76.0 }
    ui {
        HStack(style: Style.new().w_full().h(bar_h).sticky(0).z_index(50).bg(c_bg()).border_b(1, c_line()).justify("center").items("center").shrink(0)) {
            HStack(gap: if mobile { 12 } else { 24 }, style: Style.new().w_full().max_w(1380).px_clamp(16.0, 4.0, 56.0).justify("between").items("center")) {
                Link#brand-btn(
                    href: "/",
                    style: Style.new().px(0).py(4).bg(Color.transparent()).cursor_pointer().shrink(0)
                ) {
                    let icon_sz: f64 = if mobile { 20.0 } else { 24.0 }
                    HStack(gap: if mobile { 7 } else { 9 }, style: Style.new().items("center")) {
                        Box(style: Style.new().size(icon_sz, icon_sz).shrink(0)) {
                            Canvas#brand-icon(
                                style: Style.new().size(icon_sz, icon_sz).min_h(icon_sz).bg(Color.transparent()),
                                on_draw: |ctx| { draw_grace_icon(ctx) }
                            )
                        }
                        HStack(gap: 0, style: Style.new().items("end")) {
                            Text(style: Style.new().font_size(if mobile { 15.5 } else { 17.0 }).extrabold().letter_spacing(-0.02).color(c_ink())) { "GRACE" }
                            Text(style: Style.new().font_size(if mobile { 15.5 } else { 17.0 }).extrabold().color(c_accent())) { "." }
                        }
                    }
                }
                HStack(style: Style.new().gap_clamp(12.0, 2.8, 40.0).items("center")) {
                    @nav_item("nav-docs",   "Docs",   "/docs",      page == 1 && cur_doc != 1, false, false)
                    @nav_item("nav-tour",   "Tour",   "/docs/tour", page == 1 && cur_doc == 1, false, false)
                    @nav_item("nav-stdlib", "Stdlib", "/std",       page == 2,                 false, false)
                    @nav_item("nav-spec",   "Spec",   "/spec",      page == 5,                 false, false)
                    @nav_item("nav-gh",     "GitHub", "https://github.com/egoist/grace", false, true, true)
                }
            }
        }
    }
}

pub fn build_footer() -> UiNode {
    let lnk = Style.new().px(0).py(2).radius(0).mono().font_size(13).color(c_ink3()).cursor_pointer().hover(Style.new().color(c_ink()))
    ui {
        HStack(gap: 20, style: Style.new().w_full().pt(36).pb(56).border_t(1, c_line()).justify("between").items("center").wrap()) {
            Text(style: Style.new().mono().font_size(13).color(c_ink3())) {
                "Grace 0.5.7 · Inspired by Grace Ashcroft · Built 100% in Grace std.ui"
            }
            HStack(gap: 24, style: Style.new().items("center").wrap()) {
                Link(href: "/docs", style: lnk) { "Docs" }
                Link(href: "/docs/tour", style: lnk) { "Tour" }
                Link(href: "/std", style: lnk) { "Stdlib" }
                Link(href: "/vs-kampfer", style: lnk) { "vs Kampfer" }
                Link(href: "/vs-ichor", style: lnk) { "vs Ichor" }
                Link(href: "/spec", style: lnk) { "Spec" }
                Link(href: "/spec/grammar", style: lnk) { "Grammar" }
                Link(href: "https://github.com/egoist/grace", target: "_blank", style: lnk) { "GitHub" }
                Link(href: "/bench-stdlib.png", target: "_blank", style: lnk) { "Poster" }
                Link(href: "/llms.txt", target: "_blank", style: lnk) { "llms.txt" }
            }
        }
    }
}
