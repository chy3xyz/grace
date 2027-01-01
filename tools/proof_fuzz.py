#!/usr/bin/env python3
"""Attack the static prover with random programs.

The prover removes bounds, division and contract checks it can show are
redundant. A wrong proof is a memory-safety bug, so this tool generates small
functions that index vectors, strings and owned fields behind guards that are
*almost* right, and then disturbs the facts between guard and use: shadowing,
early exits, loops that may not run, aliases, `mut` helpers, closures, `defer`,
globals, narrow and unsigned integers.

Each program is built twice:

  1. `--verify-proofs`, which keeps every proved check and traps with
     `proof_violation` when one of them fails, and
  2. a normal optimized build.

A `proof_violation`, or any difference between the two, is a compiler bug.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import os
import random
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

INTS = ("i", "j", "n", "k", "a", "b")
VECS = ("v", "w", "u")

PRELUDE = """\
static mut g_fuel: i64 = 0
static mut g_v: Vec = 0

struct Bag { items: Vec[i64], other: Vec[i64], n: i64 }
impl Bag {
    fn shrink(mut self) { if self.items.len() > 0 { let _ = self.items.pop() } }
    fn swap(mut self) { let t = self.items; self.items = self.other; self.other = t }
    fn size(self) -> i64 { self.items.len() }
}

@noinline fn burn() -> bool { g_fuel = g_fuel - 1; g_fuel < 0 }
@noinline fn opaque(x: i64) -> i64 { x }
fn drop_one(mut v: Vec[i64]) { if v.len() > 0 { let _ = v.pop() } }
fn add_one(mut v: Vec[i64], x: i64) { v.push(x) }
fn keep(v: Vec[i64]) -> i64 { v.len() }
fn touch(mut v: Vec[i64], i: i64) { if i >= 0 && i < v.len() { v[i] = i } }
fn two(mut v: Vec[i64], mut w: Vec[i64]) { w.clear(); v.push(1) }
fn bump(mut x: i64, k: i64) { x = x + k }
fn drop_global() { if g_v.len() > 0 { let _ = g_v.pop() } }
fn bag_drop(mut b: Bag) { if b.items.len() > 0 { let _ = b.items.pop() } }
fn bag_keep(b: Bag) -> i64 { b.items.len() + b.n }
@noinline fn twice(f: fn() -> i64) -> i64 { f() + f() }
fn fill(n: i64, k: i64) -> Vec[i64] {
    var v: Vec[i64] = Vec.new()
    for q in 0..n { v.push((q * k) % 7 - 1) }
    v
}
fn apply(f: fn(i64) -> i64, x: i64) -> i64 { f(x) }
fn at(v: Vec[i64], i: i64) -> i64 requires i >= 0 && i < v.len() { v[i] }
fn ratio(x: i64, d: i64) -> i64 requires d != 0 { x / d }
fn clamp_to(x: i64, n: i64) -> i64 requires n > 0 ensures result >= 0 && result < n {
    if x < 0 { return 0 }
    if x >= n { return n - 1 }
    x
}
fn find(v: Vec[i64], x: i64) -> i64 ensures result >= -1 && result < v.len() {
    for q in 0..v.len() { if v[q] == x { return q } }
    -1
}
fn pop_throw(mut v: Vec[i64], x: i64) -> i64 throws str {
    if v.len() > 0 { let _ = v.pop() }
    if x % 2 == 0 { throw "even" }
    v.push(1)
    x
}
fn may_throw(x: i64) -> i64 throws str { if x == 3 { throw "three" }; x }
"""


class Gen:
    """One random function. Names are reused on purpose, so most `let`s shadow something."""

    def __init__(self, rng: random.Random, index: int, nhelpers: int = 0, nens: int = 0) -> None:
        self.nhelpers = nhelpers
        self.nens = nens
        self.r = rng
        self.index = index
        self.scopes: List[Dict[str, Tuple[str, bool]]] = []
        self.lines: List[str] = []
        self.depth = 0
        self.loops = 0
        self.budget = rng.choice((2, 3, 4, 6, 8, 12, 18))
        # What the guard being built talks about: most disturbances aim at exactly that
        self.focus_v = ""
        self.focus_x: Tuple[str, ...] = ()

    # -- helpers ---------------------------------------------------------
    def p(self, x: float) -> bool:
        return self.r.random() < x

    def out(self, s: str) -> None:
        self.lines.append("    " * (self.depth + 1) + s)

    def visible(self, kind: str, mutable: bool = False) -> List[str]:
        seen: Dict[str, Tuple[str, bool]] = {}
        for sc in self.scopes:
            seen.update(sc)
        return [n for n, (k, m) in seen.items() if k == kind and (m or not mutable)]

    def declare(self, name: str, kind: str, mutable: bool) -> None:
        self.scopes[-1][name] = (kind, mutable)

    def iv(self) -> str:
        xs = self.visible("i64")
        near = [x for x in self.focus_x if x in xs]
        if near and self.p(0.55):
            return self.r.choice(near)
        return self.r.choice(xs) if xs else "0"

    def vec(self, mutable: bool = False, exclude: str = "") -> str:
        xs = self.visible("vec", mutable)
        if exclude in xs:
            xs.remove(exclude)
        if self.focus_v and self.focus_v != exclude and self.p(0.6):
            if self.focus_v in xs or "." in self.focus_v or self.focus_v == "g_v":
                return self.focus_v
        if self.visible("bag") and self.p(0.15):
            return "b_.items" if self.p(0.8) else "b_.other"
        if self.p(0.06):
            return "g_v"
        return self.r.choice(xs) if xs else "g_v"

    def small(self) -> int:
        return self.r.choice((0, 0, 1, 1, 1, 2, 3, 4, -1, -2))

    def add(self, x: str, k: int) -> str:
        if k == 0:
            return x
        return f"{x} + {k}" if k > 0 else f"{x} - {-k}"

    def atom(self) -> str:
        r = self.r.random()
        if r < 0.60:
            return self.iv()
        if r < 0.72:
            return str(self.small())
        if r < 0.84:
            return f"{self.vec()}.len()"
        if r < 0.88:
            us = self.visible("u64")
            return f"({self.r.choice(us)} as i64)" if us else self.iv()
        if r < 0.92:
            us = self.visible("u8")
            return f"({self.r.choice(us)} as i64)" if us else self.iv()
        if r < 0.95:
            return f"opaque({self.iv()})"
        return self.r.choice(("9223372036854775807", "4611686018427387904", "255", "256", "(0 - 9223372036854775807)"))

    def expr(self, d: int = 0) -> str:
        r = self.r.random()
        if d > 1 or r < 0.35:
            return self.atom()
        if r < 0.60:
            return f"({self.add(self.atom(), self.small())})"
        if r < 0.72:
            return f"({self.atom()} {self.r.choice('+-')} {self.atom()})"
        if r < 0.77:
            return f"(({self.atom()} + {self.atom()}) / 2)"
        if r < 0.81:
            return f"({self.atom()} * {self.r.choice((2, 3, 8, -1))})"
        if r < 0.85:
            return f"({self.atom()} & {self.r.choice((1, 3, 7, 255))})"
        if r < 0.86:
            return f"({self.atom()} % {self.r.choice((1, 2, 4, 7))})"
        if r < 0.87:
            return f"({self.iv()} % ({self.vec()}.len() + {self.r.choice((1, 1, 2))}))"
        if r < 0.88:
            return f"({self.iv()} & ({self.vec()}.len() - 1))"
        if r < 0.90:
            return f"({self.atom()} >> {self.r.choice((1, 2, 3))})"
        if r < 0.94:
            return f"(if {self.cond()} {{ {self.expr(d + 1)} }} else {{ {self.expr(d + 1)} }})"
        if r < 0.96:
            return f"find({self.vec()}, {self.iv()})"
        if r < 0.97 and self.nens:
            return f"e{self.r.randrange(self.nens)}({self.iv()}, {self.iv()})"
        return f"clamp_to({self.iv()}, {self.r.choice((1, 3, 5))})"

    def cmp(self) -> str:
        return self.r.choice(("<", "<=", ">", ">=", "==", "!="))

    def cond(self, d: int = 0) -> str:
        r = self.r.random()
        if d > 1 or r < 0.45:
            return f"{self.atom()} {self.cmp()} {self.atom()}"
        if r < 0.60:
            return f"{self.iv()} < {self.vec()}.len()"
        if r < 0.72:
            return f"{self.cond(d + 1)} && {self.cond(d + 1)}"
        if r < 0.80:
            return f"({self.cond(d + 1)} || {self.cond(d + 1)})"
        if r < 0.86:
            return f"!({self.cond(d + 1)})"
        if r < 0.93:
            return f"{self.vec()}.len() == {self.vec()}.len()"
        return f"{self.vec()}.len() {self.cmp()} {self.r.randint(0, 4)}"

    # -- uses ------------------------------------------------------------
    def use(self, v: str, idx: str) -> None:
        r = self.r.random()
        writable = "." in v or v == "g_v" or v in self.visible("vec", True)
        if r < 0.62:
            self.out(f"acc = acc + {v}[{idx}]")
        elif r < 0.82 and writable:
            self.out(f"{v}[{idx}] = acc & 7")
        elif r < 0.90 and writable:
            self.out(f"{v}[{idx}] += 1")
        elif r < 0.96:
            self.out(f"acc = acc + at({v}, {idx})")
        else:
            self.out(f"acc = acc + {v}[{idx}] * {v}[{idx}]")

    def disturb(self) -> None:
        """Something between a guard and its use that may or may not break the fact."""
        r = self.r.random()
        v = self.vec(True)
        ms = self.visible("i64", True)
        if self.nhelpers and self.p(0.12):
            x = self.vec(True)
            self.out(f"acc = acc + h{self.r.randrange(self.nhelpers)}(mut {x}, {self.vec(False, x)}, {self.iv()}, {self.iv()})")
            return
        if self.visible("bag") and self.p(0.06):
            vs = self.visible("vec")
            self.out(self.r.choice((
                f"b_.items = {self.r.choice(vs)}", "b_.other = b_.items",
                f"b_ = Bag {{ items: {self.r.choice(vs)}, other: fill(2, 1), n: 0 }}")))
            return
        if r < 0.10:
            self.out(self.r.choice((f"if {v}.len() > 0 {{ let _ = {v}.pop() }}", f"let _ = {v}.pop()")))
        elif r < 0.15:
            self.out(f"{v}.push({self.atom()})")
        elif r < 0.18:
            self.out(f"{v}.clear()")
        elif r < 0.23:
            self.out(f"drop_one(mut {v})")
        elif r < 0.27:
            self.out(f"add_one(mut {v}, {self.iv()})")
        elif r < 0.31:
            self.out(f"touch(mut {v}, {self.iv()})")
        elif r < 0.33 and self.visible("vec", True):
            x = self.r.choice(self.visible("vec", True))
            self.out(f"two(mut {x}, mut {self.vec(True, x)})")
        elif r < 0.36 and self.visible("bag"):
            self.out(self.r.choice(("bag_drop(mut b_)", "acc = acc + bag_keep(b_)", "b_.items.clear()", "b_.n = b_.n - 1", "b_.shrink()", "b_.swap()", "acc = acc + b_.size()")))
        elif r < 0.39:
            self.out(self.r.choice(("drop_global()", "g_v.push(2)", f"acc = acc + keep({v})")))
        elif r < 0.56 and ms:
            m = self.r.choice(ms)
            self.out(self.r.choice((
                f"{m} += {self.small()}", f"{m} -= 1", f"{m} = {self.expr()}",
                f"bump(mut {m}, {self.small()})", f"if {self.cond()} {{ {m} = {self.expr()} }}")))
        elif r < 0.80:
            self.shadow()
        elif r < 0.88:
            vs = self.visible("vec")
            if vs:
                name = self.r.choice(VECS)
                src = self.r.choice(vs)
                q = self.r.random()
                if q < 0.3:
                    src = f"fill({self.r.choice((self.iv() + ' & 7', '3', '4', src + '.len()'))}, 3)"
                elif q < 0.5:
                    src = self.vec()
                self.out(f"var {name} = {src}")
                self.declare(name, "vec", True)

        elif r < 0.94:
            self.nested_shadow()
        else:
            vs = [x for x in self.visible("vec", True) if x == "u"]
            if vs:
                self.out(f"{self.r.choice(vs)} = Vec.new()")

    def shadow(self) -> None:
        name = self.r.choice(INTS)
        mut = self.p(0.5)
        r = self.r.random()
        if r < 0.75:
            self.out(f"{'var' if mut else 'let'} {name}: i64 = {self.expr()}")
            self.declare(name, "i64", mut)
        elif r < 0.88:
            self.out(f"let c: u8 = ({self.expr()}) as u8")
            self.declare("c", "u8", False)
        else:
            self.out(f"let z: u64 = ({self.expr()}) as u64")
            self.declare("z", "u64", False)

    def nested_shadow(self) -> None:
        self.out("{")
        self.open()
        self.shadow()
        if self.p(0.5):
            self.stmt()
        self.close()

    def open(self) -> None:
        self.depth += 1
        self.scopes.append({})

    def close(self, tail: str = "}") -> None:
        self.scopes.pop()
        self.depth -= 1
        self.out(tail)

    def maybe_disturb(self, x: float = 0.35, v: str = "", *xs: str) -> None:
        saved = self.focus_v, self.focus_x
        if v:
            self.focus_v, self.focus_x = v, tuple(q for q in xs if q)
        while self.p(x):
            r = self.r.random()
            if r < 0.72:
                self.disturb()
            elif r < 0.84:
                self.same_in_both()
            elif r < 0.92:
                self.out(f"if {self.cond()} {{")
                self.open()
                self.disturb()
                self.close()
            else:
                name = self.r.choice(INTS)
                self.out(f"for {name} in 0..{self.r.choice(('0', '1', '2', self.iv()))} {{")
                self.open()
                self.declare(name, "i64", False)
                self.loops += 1
                self.out("if burn() { return acc }")
                if self.p(0.2):
                    self.out(f"if {self.cond()} {{ {self.r.choice(('break', 'continue'))} }}")
                self.disturb()
                if self.p(0.2):
                    self.out(f"if {self.cond()} {{ {self.r.choice(('break', 'continue'))} }}")
                self.loops -= 1
                self.close()
            x *= 0.6
        self.focus_v, self.focus_x = saved

    def same_in_both(self) -> None:
        """Both branches change the same thing, possibly in the same way."""
        self.out(f"if {self.cond()} {{")
        self.open()
        at = len(self.lines)
        self.disturb()
        body = self.lines[at:]
        self.close("} else {")
        self.open()
        if self.p(0.6):
            self.lines += body
        else:
            self.disturb()
        self.close()

    def leave(self) -> str:
        if self.loops > 0 and self.p(0.5):
            return self.r.choice(("break", "continue"))
        return "return acc"

    # -- statements ------------------------------------------------------
    def block(self, n: int) -> None:
        for _ in range(n):
            self.stmt()

    def guarded(self) -> None:
        v, x, y = self.vec(), self.iv(), self.iv()
        k = self.small()
        off = self.small() if self.p(0.4) else 0
        w = self.vec()
        kind = self.r.randrange(13)
        lenv = f"{v}.len()" if self.p(0.85) else self.iv()
        idx = self.add(x, off)
        early = False
        if self.p(0.11):
            self.out(f"if {v}.len() {self.r.choice(('==', '==', '<=', '<'))} {w}.len() {{")
            self.open()
            self.maybe_disturb(0.6, self.r.choice((v, w)), x)
            q = self.r.choice(INTS)
            self.out(f"for {q} in 0..{v}.len() {{")
            self.open()
            self.declare(q, "i64", False)
            self.loops += 1
            self.out("if burn() { return acc }")
            self.maybe_disturb(0.25, self.r.choice((v, w)), q)
            self.use(w, q)
            self.loops -= 1
            self.close()
            self.close()
            return
        if kind == 0:
            g = f"{x} >= 0 && {x} < {lenv}"
        elif kind == 1:
            g = f"{self.add(x, off)} >= 0 && {self.add(x, off)} < {lenv}"
        elif kind == 2:
            g = f"{x} >= 0 && {x} {self.r.choice(('<', '<='))} {y} && {y} < {lenv}"
        elif kind == 3:
            g = f"{x} > 0 && {x} {self.r.choice(('<', '<='))} {lenv}"
            idx = f"{x} - 1"
        elif kind == 4:
            early = True
            g = f"{x} < 0 || {x} >= {lenv}"
        elif kind == 5:
            early = True
            g = f"{x} < {self.small()} || {y} >= {lenv} || {x} > {y}"
        elif kind == 6:
            n = self.r.randint(0, 4)
            g = f"{lenv} > {n}"
            idx = str(max(0, n + self.r.choice((0, 0, 0, -1, 1))))
        elif kind == 7:
            g = f"{v}.len() == {w}.len() && {x} >= 0 && {x} < {w}.len()"
        elif kind == 8:
            n = self.r.randint(1, 4)
            g = f"{x} >= 0 && {x} <= {lenv} - {n}"
            idx = self.add(x, self.r.randint(0, n))
        elif kind == 9:
            g = f"{x} >= 0 && {x} + {self.r.randint(1, 4)} <= {lenv}"
        elif kind == 10:
            zs = self.visible("u64")
            z = self.r.choice(zs) if zs else None
            g = f"{z} < ({lenv} as u64)" if z else f"{x} >= 0 && {x} < {lenv}"
            idx = f"{z} as i64" if z else x
        elif kind == 11:
            g = f"{x} {self.r.choice(('>=', '>', '!='))} {self.small()} && !({x} >= {lenv})"
        else:
            g = self.cond(0)
        if early:
            self.out(f"if {g} {{ {self.leave()} }}")
            self.maybe_disturb(0.6, v, x, y)
            self.use(v, idx)
            return
        loop = self.p(0.12)
        self.out(f"{'while' if loop else 'if'} {g} {{")
        self.open()
        if loop:
            self.out("if burn() { return acc }")
            self.loops += 1
        if not loop and self.p(0.18):
            # Checked once, used on every iteration
            q = self.r.choice(("q", "q", self.r.choice(INTS)))
            self.out(f"for {q} in 0..{self.r.choice((2, 3))} {{")
            self.open()
            self.declare(q, "i64", False)
            self.loops += 1
            self.out("if burn() { return acc }")
            self.maybe_disturb(0.2, v, x, y)
            self.use(v, idx)
            self.maybe_disturb(0.7, v, x, y)
            self.loops -= 1
            self.close()
            self.close()
            return
        self.maybe_disturb(0.6, v, x, y)
        self.use(v, idx)
        if self.p(0.2):
            self.disturb()
            self.use(v, idx)
        if self.p(0.3):
            self.block(1)
        if loop:
            self.loops -= 1
            ms = self.visible("i64", True)
            self.out(f"{self.r.choice(ms)} += 1" if ms and self.p(0.8) else "break")
        if not loop and self.p(0.25):
            self.close("} else {")
            self.open()
            self.block(1)
        self.close()

    def division(self) -> None:
        x = self.iv()
        y = self.iv()
        g, d = self.r.choice((
            (f"{x} != 0", x), (f"{x} > 0", x), (f"{x} < 0", x), (f"{x} < {y}", f"({y} - {x})"),
            (f"{x} >= {self.small()}", x), (f"{x} > {y}", x), (f"{x} != {y}", f"({x} - {y})"),
            (f"{x} >= 0", f"({x} + 1)"), (f"({x} & 7) != 0", f"({x} & 7)")))
        self.out(f"if {g} {{")
        self.open()
        self.maybe_disturb(0.5, self.vec(), x, y)
        op = self.r.choice("/%")
        self.out(f"acc = acc + ratio(100, {d})" if self.p(0.2) else f"acc = acc + 100 {op} {d}")
        self.close()

    def for_loop(self) -> None:
        v = self.vec()
        name = self.r.choice(INTS)
        lo = self.r.choice(("0", "0", "0", "1", "1", self.iv(), str(self.small())))
        hi = self.r.choice((f"{v}.len()", f"{v}.len()", f"{v}.len()", f"{v}.len() - 1", f"{v}.len() + 1", self.iv(), f"{self.vec()}.len()"))
        op = ".." if self.p(0.85) else "..="
        self.out(f"for {name} in {lo}{op}{hi} {{")
        self.open()
        self.declare(name, "i64", False)
        self.loops += 1
        self.out("if burn() { return acc }")
        self.maybe_disturb(0.4, v, name)
        self.use(v, self.add(name, self.r.choice((0, 0, 0, 1, -1))))
        self.maybe_disturb(0.3, v, name)
        if self.p(0.4):
            self.block(1)
        if self.p(0.2):
            self.out(f"if {self.cond()} {{ {self.leave()} }}")
        self.loops -= 1
        self.close()

    def while_loop(self) -> None:
        v = self.vec()
        name = self.r.choice(INTS)
        kind = self.r.randrange(5)
        k = self.r.choice((1, 1, 1, 2, 4))
        if kind == 4:
            lo, hi, mid = self.r.sample(INTS, 3)
            self.out(f"var {lo}: i64 = 0")
            self.out(f"var {hi}: i64 = {v}.len(){self.r.choice(('', '', '', ' - 1', ' + 1'))}")
            self.declare(lo, "i64", True)
            self.declare(hi, "i64", True)
            self.out(f"while {lo} {self.r.choice(('<', '<', '<', '<='))} {hi} {{")
            self.open()
            self.loops += 1
            self.out("if burn() { return acc }")
            self.out(f"let {mid}: i64 = ({lo} + {hi}) / 2" if self.p(0.5) else f"let {mid}: i64 = {lo} + ({hi} - {lo}) / 2")
            self.declare(mid, "i64", False)
            self.maybe_disturb(0.25, v, lo, hi)
            self.use(v, mid)
            self.out(f"if {v}.len() > 2 && acc % 3 == 0 {{ {lo} = {mid} + 1 }} else {{ {hi} = {mid} }}")
            self.loops -= 1
            self.close()
            return
        if kind == 0:
            self.out(f"var {name}: i64 = {self.r.choice(('0', '0', '0', '1', self.iv()))}")
            c, step = f"{name} < {v}.len()", f"{name} += {k}"
            idx = name
        elif kind == 1:
            self.out(f"var {name}: i64 = {v}.len() - 1")
            c, step = f"{name} >= 0", f"{name} -= {k}"
            idx = name
        elif kind == 2:
            self.out(f"var {name}: i64 = 0")
            c, step = f"{name} {self.r.choice(('<=', '<'))} {v}.len() - {k}", f"{name} += {k}"
            idx = self.add(name, self.r.randint(0, k))
        else:
            self.out(f"var {name}: i64 = {v}.len()")
            c, step = f"{name} > 0", f"{name} -= 1"
            idx = f"{name} - 1" if self.p(0.7) else name
        self.declare(name, "i64", True)
        self.out(f"while {c} {{")
        self.open()
        self.loops += 1
        self.out("if burn() { return acc }")
        pre = self.p(0.2)
        if pre:
            self.out(step)
        self.maybe_disturb(0.3, v, name)
        self.use(v, idx)
        self.maybe_disturb(0.3, v, name)
        if self.p(0.35):
            self.block(1)
        if self.p(0.2):
            self.out(f"if {self.cond()} {{ break }}")
        if not pre:
            self.out(step if self.p(0.9) else f"if {self.cond()} {{ {step} }} else {{ break }}")
        self.loops -= 1
        self.close()
        if self.p(0.4):
            self.use(v, self.r.choice((name, f"{name} - 1")))

    def branches(self) -> None:
        self.out(f"if {self.cond()} {{")
        self.open()
        self.maybe_disturb(0.7)
        self.block(self.r.randint(0, 1))
        if self.p(0.15):
            self.out(self.leave())
        self.close("} else {")
        self.open()
        self.maybe_disturb(0.7)
        self.block(self.r.randint(0, 1))
        self.close()

    def matching(self) -> None:
        self.out(f"match {self.iv()} {{")
        for pat in self.r.sample(("0", "1", "2 | 3", "4..=9"), self.r.randint(1, 3)) + ["_"]:
            self.depth += 1
            self.out(f"{pat} => {{")
            self.open()
            self.maybe_disturb(0.5)
            self.block(1)
            self.close("},")
            self.depth -= 1
        self.out("}")

    def closure(self) -> None:
        v, x = self.vec(True) if self.p(0.5) else self.vec(), self.iv()
        if "." in v:
            return
        if v in self.visible("vec", True) and self.p(0.5):
            fn = self.r.choice(("f", "h"))
            body = self.r.choice((f"{v}.clear()", f"drop_one(mut {v})", f"{v}.push(1)", f"if {v}.len() > 0 {{ let _ = {v}.pop() }}"))
            early = self.p(0.5)
            mk = f"let {fn} = || {{ {body}; 1 }}"
            if early:
                self.out(mk)
            self.out(f"if {x} >= 0 && {x} < {v}.len() {{")
            self.open()
            if not early:
                self.out(mk)
            self.maybe_disturb(0.3, v, x)
            if self.p(0.7):
                self.out(f"acc = acc + {self.r.choice((f'{fn}()', f'twice({fn})'))}")
            self.use(v, x)
            self.close()
            return
        g = f"{x} >= 0 && {x} < {v}.len()"
        self.out(f"if {g} {{")
        self.open()
        fn = self.r.choice(("f", "h"))
        self.out(f"let {fn} = |q: i64| {v}[{self.r.choice((x, 'q', f'{x} + q'))}] + q")
        self.maybe_disturb(0.6, v, x)
        self.out(f"acc = acc + {fn}({self.atom()})" if self.p(0.6) else f"acc = acc + apply({fn}, {self.atom()})")
        self.close()

    def deferred(self) -> None:
        v, x = self.vec(True), self.iv()
        self.out(f"if {x} >= 0 && {x} < {v}.len() {{")
        self.open()
        self.out(self.r.choice((
            f"defer {{ if {v}.len() > 0 {{ let _ = {v}.pop() }} }}",
            f"defer {{ {v}[{x}] = 1 }}", f"defer drop_one(mut {v})",
            *[f"defer {{ {m} {self.r.choice(('= 9', '-= 3', '+= 1'))} }}" for m in self.visible("i64", True)])))
        self.maybe_disturb(0.5, v, x)
        self.use(v, x)
        self.close()
        if self.p(0.6):
            self.use(v, x)

    def catching(self) -> None:
        v, x = self.vec(), self.iv()
        m = self.vec(True)
        self.out(f"if {x} >= 0 && {x} < {v}.len() {{")
        self.open()
        name = self.r.choice(INTS)
        call = f"pop_throw(mut {m}, {self.atom()})" if self.p(0.6) else f"may_throw({self.atom()})"
        self.out(f"let {name}: i64 = {call} catch _ => {{ {self.r.choice((f'{m}.clear()', f'drop_one(mut {m})', 'acc = acc + 1'))}; {self.small()} }}")
        self.declare(name, "i64", False)
        self.use(v, x)
        self.close()

    def stmt(self) -> None:
        if self.budget <= 0 or self.depth > 5:
            return
        self.budget -= 1
        r = self.r.random()
        if r < 0.34:
            self.guarded()
        elif r < 0.44:
            self.for_loop()
        elif r < 0.55:
            self.while_loop()
        elif r < 0.62:
            self.division()
        elif r < 0.72:
            self.branches()
        elif r < 0.75:
            self.matching()
        elif r < 0.80:
            self.closure()
        elif r < 0.84:
            self.deferred()
        elif r < 0.87:
            self.catching()
        elif r < 0.97:
            self.disturb()
        else:
            self.out(f"if {self.cond()} {{ {self.leave()} }}")

    def function(self) -> str:
        r = self.r
        m = [r.random() < 0.3 for _ in range(3)]
        self.scopes = [{
            "v": ("vec", True), "w": ("vec", r.random() < 0.7),
            "i": ("i64", m[0]), "j": ("i64", m[1]), "n": ("i64", m[2])}]
        sig = ", ".join(
            [f"{'mut ' if self.scopes[0][x][1] else ''}{x}: Vec[i64]" for x in ("v", "w")]
            + [f"{'mut ' if self.scopes[0][x][1] else ''}{x}: i64" for x in ("i", "j", "n")])
        self.out("var acc: i64 = 0")
        if r.random() < 0.5:
            # A vector nobody else can name: the prover may keep its length across calls
            self.out(f"var u = fill({r.choice(('3', '4', 'v.len()', 'i & 7'))}, 3)")
            self.declare("u", "vec", True)
        if r.random() < 0.4:
            if r.random() < 0.3:
                self.out("var b_ = Bag { items: v, other: w, n: n }")
            else:
                self.out("var b_ = Bag { items: Vec.new(), other: Vec.new(), n: n }")
                self.out("for q in 0..v.len() { b_.items.push(v[q]); b_.other.push(q) }")
            self.declare("b_", "bag", True)
        while self.budget > 0:
            self.stmt()
        return f"fn f{self.index}({sig}) -> i64 {{\n" + "\n".join(self.lines) + "\n    acc\n}\n"

    def helper(self, name: str) -> str:
        """A small function whose effect on its callers' containers has to be worked out."""
        self.scopes = [{"v": ("vec", True), "w": ("vec", False), "i": ("i64", False), "j": ("i64", False)}]
        self.budget = 2
        self.out("var acc: i64 = 0")
        for _ in range(self.r.randint(1, 3)):
            r = self.r.random()
            if r < 0.6:
                self.disturb()
            elif r < 0.8:
                self.same_in_both()
            else:
                self.stmt()
        if self.p(0.15):
            self.out(self.r.choice(("defer { if v.len() > 0 { let _ = v.pop() } }", "defer { g_fuel = g_fuel - 1 }")))
        if self.p(0.5):
            self.out(f"if {self.cond()} {{ return acc }}")
            self.disturb()
        return f"fn {name}(mut v: Vec[i64], w: Vec[i64], i: i64, j: i64) -> i64 {{\n" + "\n".join(self.lines) + "\n    acc\n}\n"

    def ensuring(self, name: str) -> str:
        """Arithmetic with a postcondition that is usually, but not always, right."""
        self.scopes = [{"i": ("i64", False), "j": ("i64", False)}]
        r = self.r
        k = self.small()
        ens, hit = r.choice((
            (f"result >= {k}", (f"i >= {k}", "i")), ("result > 0", ("i > 0", "i")), ("result != 0", ("i != 0", "i")),
            ("result >= i", ("j >= i", "j")), ("result <= j", ("i <= j", "i")), ("result >= 0 && result <= j", ("i >= 0 && i <= j", "i")),
            ("result > i || result == 0", ("j > i", "j"))))
        other = {"result >= i": "i", "result <= j": "j"}.get(ens, r.choice((str(k), "0", "1")))
        if "j" not in ens and "i" not in ens and not eval(ens.replace("&&", "and").replace("||", "or"), {"result": int(other)}):
            other = f"opaque({other})"  # certainly wrong: the checker would reject the whole program
        g = hit[0] if r.random() < 0.8 else self.scalar_cond()
        body = r.choice((
            f"    if {g} {{ {hit[1]} }} else {{ {other} }}",
            f"    if {g} {{ return {hit[1]} }}\n    {other}",
            f"    var r: i64 = {other}\n    if {g} {{ r = {hit[1]} }}\n    r",
            f"    var r: i64 = {hit[1]}\n    while !({g}) {{ r = {other}; break }}\n    r",
            f"    var r: i64 = {hit[1]}\n    for i in 0..3 {{ if !({g}) {{ r = {other} }} }}\n    r"))
        return f"fn {name}(i: i64, j: i64) -> i64 ensures {ens} {{\n{body}\n}}\n"

    def scalar_cond(self) -> str:
        return f"{self.r.choice(('i', 'j'))} {self.cmp()} {self.r.choice(('i', 'j', str(self.small())))}"

    def call(self) -> str:
        sc = self.scopes[0]
        mk = lambda n: ("mut " if sc[n][1] else "") + n
        second = mk("w")
        if sc["w"][1]:
            second = "mut w"
        return f"f{self.index}(mut v, {second}, {mk('i')}, {mk('j')}, {mk('n')})"


def make_program(seed: int, nfuncs: int, only: Optional[int] = None) -> str:
    rng = random.Random(seed)
    parts = [PRELUDE]
    arms = []
    nens = 3
    nhelpers = 3
    for ix in range(nens):
        parts.append(Gen(random.Random(rng.getrandbits(64)), 0).ensuring(f"e{ix}"))
    for ix in range(nhelpers):
        # Later helpers may call earlier ones
        parts.append(Gen(random.Random(rng.getrandbits(64)), 0, ix, nens).helper(f"h{ix}"))
    for ix in range(nfuncs):
        g = Gen(random.Random(rng.getrandbits(64)), ix, nhelpers, nens)
        src = g.function()
        if only is not None and ix != only:
            continue
        parts.append(src)
        arms.append(f"    if which == {ix} {{ r = {g.call()} }}")
    parts.append(
        "pub fn main() -> i64 {\n"
        "    let which = str.parse_i64_or(sys.arg(1), 0)\n"
        "    var v = fill(str.parse_i64_or(sys.arg(2), 0), 3)\n"
        "    var w = if sys.arg(3) == \"alias\" { v } else { fill(str.parse_i64_or(sys.arg(3), 0), 5) }\n"
        "    var i = str.parse_i64_or(sys.arg(4), 0)\n"
        "    var j = str.parse_i64_or(sys.arg(5), 0)\n"
        "    var n = str.parse_i64_or(sys.arg(6), 0)\n"
        "    g_v = if sys.arg(7) == \"alias\" { v } else { fill(3, 2) }\n"
        "    g_fuel = 200\n    var r: i64 = 0\n" + "\n".join(arms) +
        "\n    println(r)\n    println(v.len())\n    0\n}\n")
    return "use std.str\nuse std.sys\nuse std.io\n\n" + "\n".join(parts)


def make_inputs(rng: random.Random, count: int) -> List[List[str]]:
    edge = ("9223372036854775807", "-9223372036854775808", "-9223372036854775805", "4611686018427387904", "256", "-256")

    res = []
    for _ in range(count):
        lv = rng.choice((0, 1, 2, 3, 4, 5, 8))
        lw = lv if rng.random() < 0.3 else rng.choice((0, 1, 2, 4, 8))

        def num() -> str:
            r = rng.random()
            if r < 0.06:
                return rng.choice(edge)
            if r < 0.55:
                return str(rng.choice((lv - 1, lv - 1, lv, lv - 2, lw - 1, lw, 0, 1, lv // 2)))
            return str(rng.randint(-1, 8))

        res.append([
            str(lv), "alias" if rng.random() < 0.25 else str(lw),
            num(), num(), num(), "alias" if rng.random() < 0.2 else "-"])
    return res


@dataclass
class Result:
    seed: int
    status: str  # ok / rejected / proof_violation / mismatch / crash
    detail: str = ""
    source: str = ""
    proved: int = 0
    runs: int = 0
    trapped: int = 0


def run(cmd: Sequence[str], timeout: float = 20.0) -> Tuple[int, str, str]:
    env = dict(os.environ, GRACE_NO_CACHE="1")
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env, errors="replace")
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return -999, "", "timeout"


def build_pair(grace: str, td: str, src: str) -> Tuple[Optional[str], str, str]:
    path = os.path.join(td, "p.grace")
    with open(path, "w", encoding="utf-8") as f:
        f.write(src)
    kept, fast = os.path.join(td, "kept"), os.path.join(td, "fast")
    for out, flags in ((kept, ["-O0", "--verify-proofs"]), (fast, ["--release"])):
        rc, so, se = run([grace, "build", path, *flags, "-o", out])
        if rc != 0:
            return (so + se).strip() or f"compiler exit {rc}", kept, fast
    return None, kept, fast


def trap_of(stderr: str) -> str:
    m = re.search(r"grace trap \[(\w+)\]", stderr)
    return m.group(1) if m else ""


def check_seed(args: Tuple[str, int, int, int]) -> Result:
    grace, seed, nfuncs, ninputs = args
    src = make_program(seed, nfuncs)
    rng = random.Random(seed ^ 0x5EED)
    with tempfile.TemporaryDirectory(prefix="grace_pf_") as td:
        err, kept, fast = build_pair(grace, td, src)
        funcs: List[Tuple[int, str, str, str]] = []
        if err is None:
            funcs = [(ix, src, kept, fast) for ix in range(nfuncs)]
        else:
            # One function the checker rejects must not hide the others
            last = err
            for ix in range(nfuncs):
                one = make_program(seed, nfuncs, ix)
                sub = os.path.join(td, f"s{ix}")
                os.mkdir(sub)
                e1, k1, f1 = build_pair(grace, sub, one)
                if e1 is None:
                    funcs.append((ix, one, k1, f1))
                elif "error" not in e1:
                    return Result(seed, "crash", f"compiler failed on f{ix}: {e1}", one)
                else:
                    last = e1
            if not funcs:
                return Result(seed, "rejected", last, src)
        res = Result(seed, "ok")
        if err is not None:
            res.detail = err
            res.status = "partial"
        rc, so, _ = run([grace, "check", os.path.join(td, "p.grace")]) if err is None else (1, "", "")
        m = re.search(r"proved: (\d+) bounds", so)
        res.proved = int(m.group(1)) if m else 0
        for ix, text, kb, fb in funcs:
            for inp in make_inputs(rng, ninputs):
                k = run([kb, str(ix), *inp], 10)
                n = run([fb, str(ix), *inp], 10)
                res.runs += 1
                where = f"f{ix} {' '.join(inp)}"
                kt = trap_of(k[2])
                if kt == "proof_violation":
                    return Result(seed, "proof_violation", f"{where}: {k[2].strip()}", make_program(seed, nfuncs, ix))
                if kt:
                    res.trapped += 1
                if k[0] != n[0] or k[1] != n[1] or kt != trap_of(n[2]):
                    return Result(seed, "mismatch", f"{where}:\n  kept {k}\n  fast {n}", make_program(seed, nfuncs, ix))
        return res


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--grace", default="./build/grace")
    ap.add_argument("--count", type=int, default=50, help="programs to generate")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) // 2))
    ap.add_argument("--functions", type=int, default=12, help="functions per program")
    ap.add_argument("--inputs", type=int, default=14, help="argument sets per function")
    ap.add_argument("--save-failures", metavar="DIR")
    ap.add_argument("--print", action="store_true", help="print the program for --seed and exit")
    ap.add_argument("--show-rejected", action="store_true")
    a = ap.parse_args(argv)
    if a.print:
        print(make_program(a.seed, a.functions))
        return 0
    grace = os.path.abspath(a.grace)
    t0 = time.time()
    total = Result(0, "")
    counts: Dict[str, int] = {}
    bad: List[Result] = []
    work = [(grace, a.seed + i, a.functions, a.inputs) for i in range(a.count)]
    with concurrent.futures.ProcessPoolExecutor(a.jobs) as ex:
        for r in ex.map(check_seed, work, chunksize=1):
            counts[r.status] = counts.get(r.status, 0) + 1
            total.proved += r.proved
            total.runs += r.runs
            total.trapped += r.trapped
            if r.status in ("rejected", "partial") and a.show_rejected:
                print(f"seed {r.seed} {r.status}: {r.detail[:600]}")
            if r.status not in ("ok", "rejected", "partial"):
                bad.append(r)
                print(f"FAIL seed {r.seed} {r.status}: {r.detail}", flush=True)
                if a.save_failures:
                    os.makedirs(a.save_failures, exist_ok=True)
                    with open(os.path.join(a.save_failures, f"proof_{r.seed}.grace"), "w", encoding="utf-8") as f:
                        f.write("// " + r.detail.replace("\n", "\n// ") + "\n" + r.source)
    summary = ", ".join(f"{k} {v}" for k, v in sorted(counts.items()))
    print(f"proof fuzz: {summary} | {total.proved} proved bounds, {total.runs} runs ({total.trapped} ordinary traps) "
          f"in {time.time() - t0:.1f}s")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
