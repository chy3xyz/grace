#!/usr/bin/env python3
"""Blood-style Differential Fuzzer & Compiler Verification Tool for Grace.

Generates random, well-typed Grace programs across arithmetic, narrow/unsigned
integers, control flow, aggregates, closures, Vecs, const/comptime, and
optimizer-stress patterns, then cross-checks:
  1. Exact Python reference AST interpreter semantics
  2. Grace -O0 (unoptimized native build)
  3. Grace --release (-O3 optimized native build)
  4. Grace --checked-arith (whenever Python reference detects zero overflow)

Also includes:
  - Automatic AST delta shrinking (--shrink) for minimal reproducers
  - Parallel execution via ProcessPoolExecutor (--jobs)
  - Failure artifact saving (--save-failures DIR)
  - Static prover fuzzing (--proofs, see proof_fuzz.py)
  - Regression seed replay (--regression-seeds)
  - Cryptographic & hash differential audit (--crypto-audit) verifying
    std.crypto, std.crypto_pure, and std.hash against Python hashlib/hmac/RFC
    reference oracles across randomized payloads of 0..4096 bytes.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import copy
import dataclasses
from dataclasses import dataclass, field
import difflib
import hashlib
import hmac
import math
import os
import random
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union


# =============================================================================
# 1. Type System & Exact Numeric Semantics
# =============================================================================

@dataclass(frozen=True)
class IntType:
    bits: int
    signed: bool

    @property
    def name(self) -> str:
        return f"{'i' if self.signed else 'u'}{self.bits}"

    @property
    def mask(self) -> int:
        return (1 << self.bits) - 1

    @property
    def min_val(self) -> int:
        return -(1 << (self.bits - 1)) if self.signed else 0

    @property
    def max_val(self) -> int:
        return (1 << (self.bits - 1)) - 1 if self.signed else (1 << self.bits) - 1

    @property
    def is_narrow(self) -> bool:
        return self.bits < 64


@dataclass(frozen=True)
class FloatType:
    name: str = "f64"


@dataclass(frozen=True)
class BoolType:
    name: str = "bool"


@dataclass(frozen=True)
class StructType:
    name: str
    fields: Tuple[Tuple[str, "Type"], ...]


@dataclass(frozen=True)
class TupleType:
    elems: Tuple["Type", ...]

    @property
    def name(self) -> str:
        return "(" + ", ".join(t.name for t in self.elems) + ")"


@dataclass(frozen=True)
class VecType:
    elem: "Type"

    @property
    def name(self) -> str:
        return f"Vec[{self.elem.name}]"


@dataclass(frozen=True)
class FnType:
    params: Tuple["Type", ...]
    ret: "Type"

    @property
    def name(self) -> str:
        ps = ", ".join(t.name for t in self.params)
        return f"fn({ps}) -> {self.ret.name}"


Type = Union[IntType, FloatType, BoolType, StructType, TupleType, VecType, FnType]

I8 = IntType(8, True)
I16 = IntType(16, True)
I32 = IntType(32, True)
I64 = IntType(64, True)
U8 = IntType(8, False)
U16 = IntType(16, False)
U32 = IntType(32, False)
U64 = IntType(64, False)
F64 = FloatType()
BOOL = BoolType()

ALL_INT_TYPES: Tuple[IntType, ...] = (I8, I16, I32, I64, U8, U16, U32, U64)
SIGNED_INT_TYPES: Tuple[IntType, ...] = (I8, I16, I32, I64)
UNSIGNED_INT_TYPES: Tuple[IntType, ...] = (U8, U16, U32, U64)
NARROW_INT_TYPES: Tuple[IntType, ...] = (I8, I16, I32, U8, U16, U32)
NARROW_SIGNED_TYPES: Tuple[IntType, ...] = (I8, I16, I32)
NARROW_UNSIGNED_TYPES: Tuple[IntType, ...] = (U8, U16, U32)


def wrap_int(ty: IntType, val: int) -> int:
    v = val & ty.mask
    if ty.signed and v >= (1 << (ty.bits - 1)):
        v -= 1 << ty.bits
    return v


def in_int_range(ty: IntType, val: int) -> bool:
    return ty.min_val <= val <= ty.max_val


def to_i64_bits(val: int) -> int:
    return wrap_int(I64, val)


def to_u64_bits(val: int) -> int:
    return val & 0xFFFFFFFFFFFFFFFF


def trunc_div(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    return -q if (a < 0) ^ (b < 0) else q


def trunc_rem(a: int, b: int) -> int:
    return a - trunc_div(a, b) * b


def f64_to_i64_bits(x: float) -> int:
    return struct.unpack("<q", struct.pack("<d", float(x)))[0]


def i64_bits_to_f64(bits: int) -> float:
    return struct.unpack("<d", struct.pack("<q", wrap_int(I64, bits)))[0]


# =============================================================================
# 2. Typed Intermediate AST
# =============================================================================

@dataclass
class IntLit:
    ty: IntType
    val: int


@dataclass
class FloatLit:
    val: float
    ty: Type = field(default=F64)


@dataclass
class BoolLit:
    val: bool
    ty: Type = field(default=BOOL)


@dataclass
class VarExpr:
    name: str
    ty: Type


@dataclass
class ConstRefExpr:
    name: str
    ty: Type


@dataclass
class UnaryExpr:
    op: str  # "-", "~", "!"
    expr: "Expr"
    ty: Type


@dataclass
class BinExpr:
    op: str  # +, -, *, &, |, ^, <<, >>, ==, !=, <, <=, >, >=, &&, ||
    lhs: "Expr"
    rhs: "Expr"
    ty: Type


@dataclass
class SafeDivExpr:
    op: str  # "/" or "%"
    lhs: "Expr"
    rhs: "Expr"
    ty: IntType
    const_divisor: Optional[int] = None  # non-zero constant divisor for opt_lower_const_div


@dataclass
class CastExpr:
    expr: "Expr"
    ty: Type


@dataclass
class IfExpr:
    cond: "Expr"
    then_expr: "Expr"
    else_expr: "Expr"
    ty: Type


@dataclass
class MatchArm:
    # Each pattern item is either an int literal or a (lo, hi) inclusive range.
    patterns: List[Union[int, Tuple[int, int]]]
    body: "Expr"


@dataclass
class MatchExpr:
    scrutinee: "Expr"  # i64
    arms: List[MatchArm]
    default_expr: "Expr"
    ty: Type


@dataclass
class CallExpr:
    fn_name: str
    args: List["Expr"]
    mut_args: List[bool]
    ty: Type
    is_comptime_call: bool = False


@dataclass
class ComptimeBlockExpr:
    expr: "Expr"
    ty: Type


@dataclass
class ClosureExpr:
    params: List[Tuple[str, Type]]
    ret_ty: Type
    body: "Expr"
    ty: FnType


@dataclass
class FnRefExpr:
    fn_name: str
    ty: FnType


@dataclass
class IndirectCallExpr:
    callee: "Expr"
    args: List["Expr"]
    ty: Type


@dataclass
class StructLitExpr:
    struct_ty: StructType
    fields: List[Tuple[str, "Expr"]]

    @property
    def ty(self) -> Type:
        return self.struct_ty


@dataclass
class FieldAccessExpr:
    obj: "Expr"
    field_name: str
    ty: Type


@dataclass
class TupleLitExpr:
    elems: List["Expr"]
    ty: TupleType


@dataclass
class TupleIndexExpr:
    obj: "Expr"
    index: int
    ty: Type


@dataclass
class VecNewExpr:
    elem_ty: IntType
    init_elems: List["Expr"]

    @property
    def ty(self) -> VecType:
        return VecType(self.elem_ty)


@dataclass
class VecIndexExpr:
    vec_name: str
    idx: "Expr"  # non-negative i64 index guarded mod len
    elem_ty: IntType
    vec_len_hint: int = 1

    @property
    def ty(self) -> Type:
        return self.elem_ty


@dataclass
class VecLenExpr:
    vec_name: str
    ty: Type = field(default=I64)


Expr = Union[
    IntLit, FloatLit, BoolLit, VarExpr, ConstRefExpr, UnaryExpr, BinExpr,
    SafeDivExpr, CastExpr, IfExpr, MatchExpr, CallExpr, ComptimeBlockExpr,
    ClosureExpr, FnRefExpr, IndirectCallExpr, StructLitExpr, FieldAccessExpr,
    TupleLitExpr, TupleIndexExpr, VecNewExpr, VecIndexExpr, VecLenExpr,
]


# Statements
@dataclass
class LetStmt:
    name: str
    ty: Type
    expr: Expr
    mutable: bool = False


@dataclass
class TupleDestructStmt:
    # Nested tuple of (name, ty) leaves
    pattern: Any
    expr: Expr


@dataclass
class AssignStmt:
    target_kind: str  # "var", "field", "index"
    target_name: str
    op: str  # "=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="
    expr: Expr
    target_ty: Type
    field_name: Optional[str] = None
    index_expr: Optional[Expr] = None


@dataclass
class VecPushStmt:
    vec_name: str
    expr: Expr
    elem_ty: IntType


@dataclass
class IfStmt:
    cond: Expr
    then_stmts: List["Stmt"]
    else_stmts: List["Stmt"]


@dataclass
class WhileStmt:
    counter: str
    limit: int
    extra_cond: Optional[Expr]
    body: List["Stmt"]
    inc_at_top: bool = True


@dataclass
class BreakStmt:
    pass


@dataclass
class ContinueStmt:
    pass


@dataclass
class ReturnStmt:
    expr: Expr


@dataclass
class ExprStmt:
    expr: Expr


@dataclass
class PrintStmt:
    tag: str
    expr: Expr


Stmt = Union[
    LetStmt, TupleDestructStmt, AssignStmt, VecPushStmt,
    IfStmt, WhileStmt, BreakStmt, ContinueStmt, ReturnStmt, ExprStmt, PrintStmt,
]


@dataclass
class ConstDecl:
    name: str
    ty: Type
    expr: Expr


@dataclass
class ParamDecl:
    name: str
    ty: Type
    mutable: bool = False


@dataclass
class FnDecl:
    name: str
    params: List[ParamDecl]
    ret_ty: Type
    body: List[Stmt]
    ret_expr: Optional[Expr] = None
    is_comptime: bool = False
    use_become: bool = False


@dataclass
class Program:
    seed: int
    mode: str
    uses_math: bool
    structs: List[StructType]
    comptime_fns: List[FnDecl]
    consts: List[ConstDecl]
    fns: List[FnDecl]
    main_stmts: List[Stmt]
    prints: List[PrintStmt]


# =============================================================================
# 3. Exact Python Reference AST Interpreter
# =============================================================================

class _EvalError(Exception):
    pass


class _ReturnSignal(Exception):
    def __init__(self, val: Any) -> None:
        self.val = val


class _BreakSignal(Exception):
    pass


class _ContinueSignal(Exception):
    pass


@dataclass
class _StructVal:
    struct_ty: StructType
    fields: Dict[str, Any]


@dataclass
class _ClosureVal:
    params: List[Tuple[str, Type]]
    ret_ty: Type
    body: Expr
    env: Dict[str, Any]


@dataclass
class _FnRefVal:
    fn_name: str


@dataclass
class EvalResult:
    output: str
    overflowed: bool
    steps: int
    checked_eligible: bool


class ReferenceEvaluator:
    MAX_STEPS = 250_000
    MAX_CALL_DEPTH = 64

    def __init__(self, prog: Program) -> None:
        self.prog = prog
        self.fns: Dict[str, FnDecl] = {}
        for fn in prog.comptime_fns:
            self.fns[fn.name] = fn
        for fn in prog.fns:
            self.fns[fn.name] = fn
        self.consts: Dict[str, Any] = {}
        self.overflowed = False
        self.steps = 0
        self.outputs: List[str] = []

    def run(self) -> EvalResult:
        # Evaluate top-level constants in declaration order.
        # Note: top-level `const` initializers are folded at compile time, so they
        # do not emit runtime `--checked-arith` traps.
        saved_ovf = self.overflowed
        for c in self.prog.consts:
            val = self.eval_expr(c.expr, {}, depth=0, track_overflow=False)
            if isinstance(c.ty, IntType):
                val = wrap_int(c.ty, val)
            self.consts[c.name] = val
        self.overflowed = saved_ovf

        env: Dict[str, Any] = {}
        for st in self.prog.main_stmts:
            self.exec_stmt(st, env, depth=0)
        for pr in self.prog.prints:
            self.exec_print(pr, env, depth=0)

        return EvalResult(
            output="".join(self.outputs),
            overflowed=self.overflowed,
            steps=self.steps,
            checked_eligible=not self.overflowed,
        )

    def _tick(self) -> None:
        self.steps += 1
        if self.steps > self.MAX_STEPS:
            raise _EvalError("step limit exceeded")

    def _clone_val(self, val: Any) -> Any:
        if isinstance(val, _StructVal):
            return _StructVal(val.struct_ty, {k: self._clone_val(v) for k, v in val.fields.items()})
        if isinstance(val, tuple):
            return tuple(self._clone_val(x) for x in val)
        if isinstance(val, list):
            return list(val)
        return val

    def _bind_tuple_pattern(self, pat: Any, val: Any, env: Dict[str, Any]) -> None:
        if isinstance(pat, tuple) and len(pat) == 2 and isinstance(pat[0], str):
            env[pat[0]] = val
            return
        if not isinstance(val, tuple) or len(pat) != len(val):
            raise _EvalError("tuple destructuring mismatch")
        for sub_pat, sub_val in zip(pat, val):
            self._bind_tuple_pattern(sub_pat, sub_val, env)

    def _int_arith(self, op: str, ty: IntType, a: int, b: int, track_ovf: bool) -> int:
        if op == "+":
            raw = a + b
            if track_ovf and not in_int_range(ty, raw):
                self.overflowed = True
            return wrap_int(ty, raw)
        if op == "-":
            raw = a - b
            if track_ovf and not in_int_range(ty, raw):
                self.overflowed = True
            return wrap_int(ty, raw)
        if op == "*":
            raw = a * b
            if track_ovf and not in_int_range(ty, raw):
                self.overflowed = True
            return wrap_int(ty, raw)
        if op == "&":
            return wrap_int(ty, a & b)
        if op == "|":
            return wrap_int(ty, a | b)
        if op == "^":
            return wrap_int(ty, a ^ b)
        if op == "<<":
            sh = b & 63
            return wrap_int(ty, (a & 0xFFFFFFFFFFFFFFFF) << sh)
        if op == ">>":
            sh = b & 63
            if ty.signed:
                return wrap_int(ty, a >> sh)
            return wrap_int(ty, (a & ty.mask) >> sh)
        if op == "/":
            if b == 0:
                raise _EvalError("div by zero")
            if ty.signed and ty.bits == 64 and a == I64.min_val and b == -1:
                raise _EvalError("i64 MIN / -1")
            res = trunc_div(a, b) if ty.signed else (a // b)
            return wrap_int(ty, res)
        if op == "%":
            if b == 0:
                raise _EvalError("rem by zero")
            if ty.signed and ty.bits == 64 and a == I64.min_val and b == -1:
                raise _EvalError("i64 MIN % -1")
            res = trunc_rem(a, b) if ty.signed else (a % b)
            return wrap_int(ty, res)
        raise _EvalError(f"unsupported int op {op}")

    def exec_print(self, pr: PrintStmt, env: Dict[str, Any], depth: int) -> None:
        v = self.eval_expr(pr.expr, env, depth)
        ty = pr.expr.ty
        if isinstance(ty, BoolType):
            s = "true" if v else "false"
        elif isinstance(ty, FloatType):
            s = str(f64_to_i64_bits(v))
        elif isinstance(ty, IntType):
            s = str(to_i64_bits(v))
        else:
            raise _EvalError(f"cannot print type {ty}")
        self.outputs.append(f"{s}\n")

    def exec_stmt(self, st: Stmt, env: Dict[str, Any], depth: int) -> None:
        self._tick()
        if isinstance(st, LetStmt):
            v = self.eval_expr(st.expr, env, depth)
            if isinstance(st.ty, IntType):
                v = wrap_int(st.ty, v)
            env[st.name] = self._clone_val(v) if not isinstance(st.ty, VecType) else v
            return
        if isinstance(st, TupleDestructStmt):
            v = self.eval_expr(st.expr, env, depth)
            self._bind_tuple_pattern(st.pattern, v, env)
            return
        if isinstance(st, AssignStmt):
            rhs = self.eval_expr(st.expr, env, depth)
            if st.target_kind == "var":
                if st.target_name not in env:
                    raise _EvalError(f"undefined assign var {st.target_name}")
                cur = env[st.target_name]
                nv = self._apply_assign_op(st.op, st.target_ty, cur, rhs)
                env[st.target_name] = nv
                return
            if st.target_kind == "field":
                if st.target_name not in env:
                    raise _EvalError(f"undefined struct var {st.target_name}")
                sval: _StructVal = env[st.target_name]
                assert st.field_name is not None
                cur = sval.fields[st.field_name]
                nv = self._apply_assign_op(st.op, st.target_ty, cur, rhs)
                sval.fields[st.field_name] = nv
                return
            if st.target_kind == "index":
                if st.target_name not in env:
                    raise _EvalError(f"undefined vec var {st.target_name}")
                vec: List[int] = env[st.target_name]
                assert st.index_expr is not None
                idx = self.eval_expr(st.index_expr, env, depth)
                if idx < 0 or idx >= len(vec):
                    raise _EvalError(f"index OOB {idx} / {len(vec)}")
                cur = vec[idx]
                nv = self._apply_assign_op(st.op, st.target_ty, cur, rhs)
                vec[idx] = nv
                return
            raise _EvalError(f"bad assign target {st.target_kind}")
        if isinstance(st, VecPushStmt):
            if st.vec_name not in env:
                raise _EvalError(f"undefined vec {st.vec_name}")
            v = self.eval_expr(st.expr, env, depth)
            env[st.vec_name].append(wrap_int(st.elem_ty, v))
            return
        if isinstance(st, IfStmt):
            c = self.eval_expr(st.cond, env, depth)
            branch = st.then_stmts if c else st.else_stmts
            sub_env = dict(env)
            try:
                for b in branch:
                    self.exec_stmt(b, sub_env, depth)
            finally:
                # Always propagate mutations back to outer-scoped variables (even on break/continue/return)
                for k in list(env.keys()):
                    if k in sub_env:
                        env[k] = sub_env[k]
            return
        if isinstance(st, WhileStmt):
            env[st.counter] = 0
            while True:
                self._tick()
                if env[st.counter] >= st.limit:
                    break
                if st.extra_cond is not None:
                    if not self.eval_expr(st.extra_cond, env, depth):
                        break
                if st.inc_at_top:
                    env[st.counter] += 1
                sub_env = dict(env)
                try:
                    for b in st.body:
                        self.exec_stmt(b, sub_env, depth)
                except _ContinueSignal:
                    for k in list(env.keys()):
                        if k in sub_env:
                            env[k] = sub_env[k]
                    if not st.inc_at_top:
                        env[st.counter] += 1
                    continue
                except _BreakSignal:
                    for k in list(env.keys()):
                        if k in sub_env:
                            env[k] = sub_env[k]
                    break
                except _ReturnSignal:
                    for k in list(env.keys()):
                        if k in sub_env:
                            env[k] = sub_env[k]
                    raise
                for k in list(env.keys()):
                    if k in sub_env:
                        env[k] = sub_env[k]
                if not st.inc_at_top:
                    env[st.counter] += 1
            return
        if isinstance(st, BreakStmt):
            raise _BreakSignal()
        if isinstance(st, ContinueStmt):
            raise _ContinueSignal()
        if isinstance(st, ReturnStmt):
            v = self.eval_expr(st.expr, env, depth)
            raise _ReturnSignal(v)
        if isinstance(st, ExprStmt):
            self.eval_expr(st.expr, env, depth)
            return
        if isinstance(st, PrintStmt):
            self.exec_print(st, env, depth)
            return
        raise _EvalError(f"unknown stmt {type(st)}")

    def _apply_assign_op(self, op: str, ty: Type, cur: Any, rhs: Any) -> Any:
        if op == "=":
            if isinstance(ty, IntType):
                return wrap_int(ty, rhs)
            return rhs
        base_op = op[:-1]
        if isinstance(ty, IntType):
            if base_op in ("/", "%"):
                if rhs == 0 or (ty.signed and ty.bits == 64 and cur == I64.min_val and rhs == -1):
                    raise _EvalError("unsafe compound div/rem")
            return self._int_arith(base_op, ty, cur, rhs, track_ovf=True)
        if isinstance(ty, FloatType):
            return self._float_arith(base_op, cur, rhs)
        raise _EvalError(f"bad compound assign {op} on {ty}")

    def _float_arith(self, op: str, a: float, b: float) -> float:
        if op == "+":
            r = a + b
        elif op == "-":
            r = a - b
        elif op == "*":
            r = a * b
        elif op == "/":
            if b == 0.0:
                raise _EvalError("f64 div by 0")
            r = a / b
        else:
            raise _EvalError(f"bad float op {op}")
        if not math.isfinite(r):
            raise _EvalError("non-finite f64")
        return r

    def eval_expr(self, e: Expr, env: Dict[str, Any], depth: int, track_overflow: bool = True) -> Any:
        self._tick()
        if depth > self.MAX_CALL_DEPTH:
            raise _EvalError("recursion limit exceeded")
        if isinstance(e, IntLit):
            return wrap_int(e.ty, e.val)
        if isinstance(e, FloatLit):
            return float(e.val)
        if isinstance(e, BoolLit):
            return bool(e.val)
        if isinstance(e, VarExpr):
            if e.name not in env:
                raise _EvalError(f"undefined var {e.name}")
            return env[e.name]
        if isinstance(e, ConstRefExpr):
            if e.name not in self.consts:
                raise _EvalError(f"undefined const {e.name}")
            return self.consts[e.name]
        if isinstance(e, UnaryExpr):
            v = self.eval_expr(e.expr, env, depth, track_overflow)
            if e.op == "!":
                return not bool(v)
            if e.op == "-":
                if isinstance(e.ty, FloatType):
                    return -float(v)
                assert isinstance(e.ty, IntType)
                return self._int_arith("-", e.ty, 0, v, track_overflow)
            if e.op == "~":
                assert isinstance(e.ty, IntType)
                return wrap_int(e.ty, ~v)
            raise _EvalError(f"unknown unary {e.op}")
        if isinstance(e, BinExpr):
            if e.op == "&&":
                lv = self.eval_expr(e.lhs, env, depth, track_overflow)
                if not lv:
                    return False
                return bool(self.eval_expr(e.rhs, env, depth, track_overflow))
            if e.op == "||":
                lv = self.eval_expr(e.lhs, env, depth, track_overflow)
                if lv:
                    return True
                return bool(self.eval_expr(e.rhs, env, depth, track_overflow))
            lv = self.eval_expr(e.lhs, env, depth, track_overflow)
            rv = self.eval_expr(e.rhs, env, depth, track_overflow)
            if e.op in ("==", "!=", "<", "<=", ">", ">="):
                if e.op == "==":
                    return lv == rv
                if e.op == "!=":
                    return lv != rv
                if e.op == "<":
                    return lv < rv
                if e.op == "<=":
                    return lv <= rv
                if e.op == ">":
                    return lv > rv
                if e.op == ">=":
                    return lv >= rv
            if isinstance(e.ty, FloatType):
                return self._float_arith(e.op, lv, rv)
            assert isinstance(e.ty, IntType)
            return self._int_arith(e.op, e.ty, lv, rv, track_overflow)
        if isinstance(e, SafeDivExpr):
            lv = self.eval_expr(e.lhs, env, depth, track_overflow)
            if e.const_divisor is not None:
                rv = wrap_int(e.ty, e.const_divisor)
                if e.ty.signed and e.ty.bits == 64 and lv == I64.min_val and rv == -1:
                    rv = 1
                return self._int_arith(e.op, e.ty, lv, rv, track_overflow)
            rv = self.eval_expr(e.rhs, env, depth, track_overflow)
            # Matches exact emitted guard:
            # if d == 0 || (signed && l == MIN && d == -1) { d = 1 }
            if rv == 0 or (e.ty.signed and lv == e.ty.min_val and rv == -1):
                rv = 1
            return self._int_arith(e.op, e.ty, lv, rv, track_overflow)
        if isinstance(e, CastExpr):
            v = self.eval_expr(e.expr, env, depth, track_overflow)
            src_ty = e.expr.ty
            dst_ty = e.ty
            if isinstance(dst_ty, FloatType):
                if isinstance(src_ty, FloatType):
                    return float(v)
                if isinstance(src_ty, BoolType):
                    return 1.0 if v else 0.0
                assert isinstance(src_ty, IntType)
                return float(v)
            if isinstance(dst_ty, BoolType):
                return bool(v)
            assert isinstance(dst_ty, IntType)
            if isinstance(src_ty, FloatType):
                if not math.isfinite(v) or abs(v) >= 9e18:
                    raise _EvalError("float cast out of i64 range")
                return wrap_int(dst_ty, int(v))
            if isinstance(src_ty, BoolType):
                return 1 if v else 0
            return wrap_int(dst_ty, int(v))
        if isinstance(e, IfExpr):
            c = self.eval_expr(e.cond, env, depth, track_overflow)
            return self.eval_expr(e.then_expr if c else e.else_expr, env, depth, track_overflow)
        if isinstance(e, MatchExpr):
            sv = self.eval_expr(e.scrutinee, env, depth, track_overflow)
            for arm in e.arms:
                for p in arm.patterns:
                    if isinstance(p, tuple):
                        if p[0] <= sv <= p[1]:
                            return self.eval_expr(arm.body, env, depth, track_overflow)
                    elif sv == p:
                        return self.eval_expr(arm.body, env, depth, track_overflow)
            return self.eval_expr(e.default_expr, env, depth, track_overflow)
        if isinstance(e, ComptimeBlockExpr):
            return self.eval_expr(e.expr, env, depth, track_overflow)
        if isinstance(e, CallExpr):
            if e.fn_name not in self.fns:
                raise _EvalError(f"undefined fn {e.fn_name}")
            fn = self.fns[e.fn_name]
            arg_vals: List[Any] = []
            for a, is_m in zip(e.args, e.mut_args):
                av = self.eval_expr(a, env, depth, track_overflow)
                if not is_m and isinstance(av, _StructVal):
                    av = self._clone_val(av)
                arg_vals.append(av)
            ret = self._call_fn(fn, arg_vals, depth + 1, track_overflow)
            return ret
        if isinstance(e, ClosureExpr):
            # Capture snapshot of current lexical scope
            snap = {k: self._clone_val(v) for k, v in env.items() if not isinstance(v, list)}
            return _ClosureVal(e.params, e.ret_ty, e.body, snap)
        if isinstance(e, FnRefExpr):
            if e.fn_name not in self.fns:
                raise _EvalError(f"undefined fnref {e.fn_name}")
            return _FnRefVal(e.fn_name)
        if isinstance(e, IndirectCallExpr):
            cal = self.eval_expr(e.callee, env, depth, track_overflow)
            arg_vals = [self.eval_expr(a, env, depth, track_overflow) for a in e.args]
            if isinstance(cal, _FnRefVal):
                if cal.fn_name not in self.fns:
                    raise _EvalError(f"undefined fn {cal.fn_name}")
                fn = self.fns[cal.fn_name]
                return self._call_fn(fn, arg_vals, depth + 1, track_overflow)
            if isinstance(cal, _ClosureVal):
                cenv = dict(cal.env)
                for (pname, pty), av in zip(cal.params, arg_vals):
                    cenv[pname] = wrap_int(pty, av) if isinstance(pty, IntType) else av
                res = self.eval_expr(cal.body, cenv, depth + 1, track_overflow)
                return wrap_int(cal.ret_ty, res) if isinstance(cal.ret_ty, IntType) else res
            raise _EvalError(f"bad indirect callee {type(cal)}")
        if isinstance(e, StructLitExpr):
            fmap: Dict[str, Any] = {}
            for (fname, fexpr), (_, fty) in zip(e.fields, e.struct_ty.fields):
                fv = self.eval_expr(fexpr, env, depth, track_overflow)
                fmap[fname] = wrap_int(fty, fv) if isinstance(fty, IntType) else self._clone_val(fv)
            return _StructVal(e.struct_ty, fmap)
        if isinstance(e, FieldAccessExpr):
            sv = self.eval_expr(e.obj, env, depth, track_overflow)
            return sv.fields[e.field_name]
        if isinstance(e, TupleLitExpr):
            return tuple(self.eval_expr(el, env, depth, track_overflow) for el in e.elems)
        if isinstance(e, TupleIndexExpr):
            tv = self.eval_expr(e.obj, env, depth, track_overflow)
            return tv[e.index]
        if isinstance(e, VecNewExpr):
            return [wrap_int(e.elem_ty, self.eval_expr(el, env, depth, track_overflow)) for el in e.init_elems]
        if isinstance(e, VecIndexExpr):
            if e.vec_name not in env:
                raise _EvalError(f"undefined vec {e.vec_name}")
            vec = env[e.vec_name]
            idx = self.eval_expr(e.idx, env, depth, track_overflow)
            if len(vec) == 0:
                raise _EvalError("indexing empty vec")
            if idx < 0 or idx >= len(vec):
                raise _EvalError(f"vec index OOB: {idx} / {len(vec)}")
            return vec[idx]
        if isinstance(e, VecLenExpr):
            if e.vec_name not in env:
                raise _EvalError(f"undefined vec {e.vec_name}")
            return len(env[e.vec_name])
        raise _EvalError(f"unknown expr {type(e)}")

    def _call_fn(self, fn: FnDecl, arg_vals: List[Any], depth: int, track_overflow: bool) -> Any:
        if depth > self.MAX_CALL_DEPTH:
            raise _EvalError("recursion depth exceeded")
        fenv: Dict[str, Any] = {}
        for p, v in zip(fn.params, arg_vals):
            if isinstance(p.ty, IntType):
                fenv[p.name] = wrap_int(p.ty, v)
            else:
                fenv[p.name] = v
        try:
            for st in fn.body:
                self.exec_stmt(st, fenv, depth)
            if fn.ret_expr is not None:
                res = self.eval_expr(fn.ret_expr, fenv, depth, track_overflow)
            else:
                res = 0
        except _ReturnSignal as sig:
            res = sig.val
        if isinstance(fn.ret_ty, IntType):
            res = wrap_int(fn.ret_ty, res)
        return res


def eval_program(prog: Program) -> EvalResult:
    return ReferenceEvaluator(prog).run()


# =============================================================================
# 4. Grace Source Code Emitter
# =============================================================================

class GraceEmitter:
    def __init__(self, prog: Program) -> None:
        self.prog = prog
        self.lines: List[str] = []

    def emit(self) -> str:
        self.lines = []
        self.lines.append(f"// Generated by tools/diff_fuzz.py (seed={self.prog.seed}, mode={self.prog.mode})")
        if self.prog.uses_math:
            self.lines.append("use std.math")
            self.lines.append("")

        for st in self.prog.structs:
            self.lines.append(f"struct {st.name} {{")
            for fname, fty in st.fields:
                self.lines.append(f"    pub {fname}: {fty.name},")
            self.lines.append("}")
            self.lines.append("")

        for fn in self.prog.comptime_fns:
            self._emit_fn(fn)

        for c in self.prog.consts:
            self.lines.append(f"const {c.name}: {c.ty.name} = {self._emit_expr(c.expr)}")
        if self.prog.consts:
            self.lines.append("")

        for fn in self.prog.fns:
            self._emit_fn(fn)

        self.lines.append("fn main() -> i64 {")
        for st in self.prog.main_stmts:
            self._emit_stmt(st, 1)
        for pr in self.prog.prints:
            self._emit_print(pr, 1)
        self.lines.append("    0")
        self.lines.append("}")
        return "\n".join(self.lines) + "\n"

    def _emit_fn(self, fn: FnDecl) -> None:
        prefix = "comptime fn" if fn.is_comptime else "fn"
        params = []
        for p in fn.params:
            m = "mut " if p.mutable else ""
            params.append(f"{m}{p.name}: {p.ty.name}")
        self.lines.append(f"{prefix} {fn.name}({', '.join(params)}) -> {fn.ret_ty.name} {{")
        for st in fn.body:
            self._emit_stmt(st, 1)
        if fn.ret_expr is not None:
            if fn.use_become and isinstance(fn.ret_expr, CallExpr):
                self.lines.append(f"    become {self._emit_expr(fn.ret_expr)}")
            else:
                self.lines.append(f"    {self._emit_expr(fn.ret_expr)}")
        self.lines.append("}")
        self.lines.append("")

    def _emit_print(self, pr: PrintStmt, indent: int) -> None:
        pad = "    " * indent
        ex = self._emit_expr(pr.expr)
        ty = pr.expr.ty
        if isinstance(ty, BoolType):
            self.lines.append(f"{pad}println({ex})")
        elif isinstance(ty, FloatType):
            self.lines.append(f"{pad}println(math.f64_to_bits({ex}))")
        elif isinstance(ty, IntType):
            if ty == I64:
                self.lines.append(f"{pad}println({ex})")
            else:
                self.lines.append(f"{pad}println(({ex}) as i64)")
        else:
            raise ValueError(f"cannot emit print for {ty}")

    def _emit_pat(self, pat: Any) -> str:
        if isinstance(pat, tuple) and len(pat) == 2 and isinstance(pat[0], str):
            return pat[0]
        return "(" + ", ".join(self._emit_pat(p) for p in pat) + ")"

    def _emit_stmt(self, st: Stmt, indent: int) -> None:
        pad = "    " * indent
        if isinstance(st, LetStmt):
            kw = "var" if st.mutable else "let"
            if isinstance(st.expr, VecNewExpr):
                self.lines.append(f"{pad}{kw} {st.name} = Vec[{st.expr.elem_ty.name}].new()")
                for el in st.expr.init_elems:
                    self.lines.append(f"{pad}{st.name}.push({self._emit_expr(el)})")
            else:
                self.lines.append(f"{pad}{kw} {st.name}: {st.ty.name} = {self._emit_expr(st.expr)}")
            return
        if isinstance(st, TupleDestructStmt):
            self.lines.append(f"{pad}let {self._emit_pat(st.pattern)} = {self._emit_expr(st.expr)}")
            return
        if isinstance(st, AssignStmt):
            rhs = self._emit_expr(st.expr)
            if st.target_kind == "var":
                self.lines.append(f"{pad}{st.target_name} {st.op} {rhs}")
            elif st.target_kind == "field":
                self.lines.append(f"{pad}{st.target_name}.{st.field_name} {st.op} {rhs}")
            elif st.target_kind == "index":
                assert st.index_expr is not None
                self.lines.append(f"{pad}{st.target_name}[{self._emit_expr(st.index_expr)}] {st.op} {rhs}")
            return
        if isinstance(st, VecPushStmt):
            self.lines.append(f"{pad}{st.vec_name}.push({self._emit_expr(st.expr)})")
            return
        if isinstance(st, IfStmt):
            self.lines.append(f"{pad}if {self._emit_expr(st.cond)} {{")
            for b in st.then_stmts:
                self._emit_stmt(b, indent + 1)
            if st.else_stmts:
                self.lines.append(f"{pad}}} else {{")
                for b in st.else_stmts:
                    self._emit_stmt(b, indent + 1)
            self.lines.append(f"{pad}}}")
            return
        if isinstance(st, WhileStmt):
            self.lines.append(f"{pad}var {st.counter}: i64 = 0")
            cond = f"{st.counter} < {st.limit}"
            if st.extra_cond is not None:
                cond = f"({cond}) && ({self._emit_expr(st.extra_cond)})"
            self.lines.append(f"{pad}while {cond} {{")
            if st.inc_at_top:
                self.lines.append(f"{pad}    {st.counter} += 1")
            for b in st.body:
                self._emit_stmt(b, indent + 1)
            if not st.inc_at_top:
                self.lines.append(f"{pad}    {st.counter} += 1")
            self.lines.append(f"{pad}}}")
            return
        if isinstance(st, BreakStmt):
            self.lines.append(f"{pad}break")
            return
        if isinstance(st, ContinueStmt):
            self.lines.append(f"{pad}continue")
            return
        if isinstance(st, ReturnStmt):
            self.lines.append(f"{pad}return {self._emit_expr(st.expr)}")
            return
        if isinstance(st, ExprStmt):
            self.lines.append(f"{pad}let _ = {self._emit_expr(st.expr)}")
            return
        if isinstance(st, PrintStmt):
            self._emit_print(st, indent)
            return
        raise ValueError(f"unknown stmt {type(st)}")

    def _emit_int_lit(self, ty: IntType, val: int) -> str:
        v = wrap_int(ty, val)
        if ty == I64:
            if v == I64.min_val:
                return "((-9223372036854775807) - 1)"
            return f"({v})" if v < 0 else str(v)
        if ty == U64:
            if v >= (1 << 63):
                return f"(0x{v:x} as u64)"
            return f"({v} as u64)"
        return f"({v} as {ty.name})"

    def _emit_expr(self, e: Expr) -> str:
        if isinstance(e, IntLit):
            return self._emit_int_lit(e.ty, e.val)
        if isinstance(e, FloatLit):
            s = repr(float(e.val))
            if "." not in s and "e" not in s and "E" not in s:
                s += ".0"
            return f"({s})" if e.val < 0 else s
        if isinstance(e, BoolLit):
            return "true" if e.val else "false"
        if isinstance(e, VarExpr):
            return e.name
        if isinstance(e, ConstRefExpr):
            return e.name
        if isinstance(e, UnaryExpr):
            return f"({e.op}({self._emit_expr(e.expr)}))"
        if isinstance(e, BinExpr):
            return f"({self._emit_expr(e.lhs)} {e.op} {self._emit_expr(e.rhs)})"
        if isinstance(e, SafeDivExpr):
            ls = self._emit_expr(e.lhs)
            if e.const_divisor is not None:
                dv = wrap_int(e.ty, e.const_divisor)
                ds = self._emit_int_lit(e.ty, dv)
                if e.ty.signed and e.ty.bits == 64 and dv == -1:
                    min_s = self._emit_int_lit(I64, I64.min_val)
                    return f"({{ let _dl: i64 = {ls}; if _dl == {min_s} {{ _dl {e.op} 1 }} else {{ _dl {e.op} {ds} }} }})"
                return f"({ls} {e.op} {ds})"
            rs = self._emit_expr(e.rhs)
            zero_s = self._emit_int_lit(e.ty, 0)
            one_s = self._emit_int_lit(e.ty, 1)
            if e.ty.signed:
                min_s = self._emit_int_lit(e.ty, e.ty.min_val)
                neg1_s = self._emit_int_lit(e.ty, -1)
                return (
                    f"({{ let _dl: {e.ty.name} = {ls}; let _dr0: {e.ty.name} = {rs}; "
                    f"let _dr: {e.ty.name} = if _dr0 == {zero_s} || (_dl == {min_s} && _dr0 == {neg1_s}) "
                    f"{{ {one_s} }} else {{ _dr0 }}; _dl {e.op} _dr }})"
                )
            return (
                f"({{ let _dl: {e.ty.name} = {ls}; let _dr0: {e.ty.name} = {rs}; "
                f"let _dr: {e.ty.name} = if _dr0 == {zero_s} {{ {one_s} }} else {{ _dr0 }}; _dl {e.op} _dr }})"
            )
        if isinstance(e, CastExpr):
            return f"(({self._emit_expr(e.expr)}) as {e.ty.name})"
        if isinstance(e, IfExpr):
            return f"(if {self._emit_expr(e.cond)} {{ {self._emit_expr(e.then_expr)} }} else {{ {self._emit_expr(e.else_expr)} }})"
        if isinstance(e, MatchExpr):
            parts = []
            for arm in e.arms:
                ps = " | ".join(
                    f"{p[0]}..={p[1]}" if isinstance(p, tuple) else str(p)
                    for p in arm.patterns
                )
                parts.append(f"{ps} => {self._emit_expr(arm.body)}")
            parts.append(f"_ => {self._emit_expr(e.default_expr)}")
            return f"(match {self._emit_expr(e.scrutinee)} {{ " + ", ".join(parts) + ", })"
        if isinstance(e, CallExpr):
            args = []
            for a, m in zip(e.args, e.mut_args):
                s = self._emit_expr(a)
                args.append(f"mut {s}" if m else s)
            call_s = f"{e.fn_name}({', '.join(args)})"
            return f"(comptime {call_s})" if e.is_comptime_call else call_s
        if isinstance(e, ComptimeBlockExpr):
            return f"(comptime {{ {self._emit_expr(e.expr)} }})"
        if isinstance(e, ClosureExpr):
            ps = ", ".join(f"{n}: {t.name}" for n, t in e.params)
            return f"(|{ps}| {self._emit_expr(e.body)})"
        if isinstance(e, FnRefExpr):
            return e.fn_name
        if isinstance(e, IndirectCallExpr):
            args = ", ".join(self._emit_expr(a) for a in e.args)
            return f"(({self._emit_expr(e.callee)})({args}))"
        if isinstance(e, StructLitExpr):
            flds = ", ".join(f"{fn}: {self._emit_expr(fe)}" for fn, fe in e.fields)
            return f"({e.struct_ty.name} {{ {flds} }})"
        if isinstance(e, FieldAccessExpr):
            return f"({self._emit_expr(e.obj)}.{e.field_name})"
        if isinstance(e, TupleLitExpr):
            els = ", ".join(self._emit_expr(el) for el in e.elems)
            return f"({els})"
        if isinstance(e, TupleIndexExpr):
            return f"({self._emit_expr(e.obj)}.{e.index})"
        if isinstance(e, VecIndexExpr):
            return f"({e.vec_name}[{self._emit_expr(e.idx)}])"
        if isinstance(e, VecLenExpr):
            return f"({e.vec_name}.len())"
        raise ValueError(f"unknown expr {type(e)}")


def emit_grace(prog: Program) -> str:
    return GraceEmitter(prog).emit()


# =============================================================================
# 5. Random Valid Grace Program Generator (Blood-style)
# =============================================================================

MODES = ("all", "arith", "narrow", "unsigned", "control", "aggregates", "opt")


class ProgramGenerator:
    def __init__(self, seed: int, mode: str) -> None:
        self.seed = seed
        self.mode = mode
        self.rng = random.Random(seed)
        self._id = 0
        self.uses_math = False
        self.structs: List[StructType] = []
        self.comptime_fns: List[FnDecl] = []
        self.consts: List[ConstDecl] = []
        self.fns: List[FnDecl] = []
        # Decide effective profile when mode == "all"
        if mode == "all":
            profiles = ["arith", "narrow", "unsigned", "control", "aggregates", "opt", "kitchen"]
            self.profile = profiles[seed % len(profiles)]
        else:
            self.profile = mode
        # ~35% of programs intentionally bias toward overflow-free ranges to heavily test --checked-arith
        self.avoid_overflow = (self.rng.random() < 0.38) or (self.profile == "opt" and self.rng.random() < 0.5)

    def fresh(self, prefix: str = "v") -> str:
        self._id += 1
        return f"{prefix}{self._id}"

    # --- Literal generation ---
    def gen_int_lit(self, ty: IntType, small: bool = False) -> IntLit:
        if small or self.avoid_overflow:
            if ty.signed:
                hi = min(ty.max_val, 32 if ty.bits == 8 else 200)
                lo = max(ty.min_val, -hi)
                return IntLit(ty, self.rng.randint(lo, hi))
            hi = min(ty.max_val, 64 if ty.bits == 8 else 250)
            return IntLit(ty, self.rng.randint(0, hi))

        # Edge-value & boundary-rich distribution
        r = self.rng.random()
        if r < 0.35:
            if ty.signed:
                edges = [
                    0, 1, -1, 2, -2, 3, -3, 7, -8,
                    ty.max_val, ty.min_val, ty.max_val - 1, ty.min_val + 1,
                    (1 << (ty.bits - 2)), -(1 << (ty.bits - 2)),
                ]
            else:
                edges = [
                    0, 1, 2, 3, 7, 15, 16,
                    ty.max_val, ty.max_val - 1,
                    1 << (ty.bits - 1), (1 << (ty.bits - 1)) - 1, (1 << (ty.bits - 1)) + 1,
                ]
                if ty.bits == 64:
                    edges.extend([0xDEADBEEFCAFEBABE, 0x8000000000000003, 0xFFFFFFFF00000001])
            return IntLit(ty, wrap_int(ty, self.rng.choice(edges)))
        if r < 0.70:
            if ty.signed:
                return IntLit(ty, self.rng.randint(max(ty.min_val, -1000), min(ty.max_val, 1000)))
            return IntLit(ty, self.rng.randint(0, min(ty.max_val, 1000)))
        return IntLit(ty, self.rng.randint(ty.min_val, ty.max_val))

    def gen_float_lit(self) -> FloatLit:
        self.uses_math = True
        # Exact dyadic rationals so f64 arithmetic is bit-exact even under FMA
        num = self.rng.randint(-48, 48)
        den = self.rng.choice([1.0, 2.0, 4.0, 8.0])
        return FloatLit(num / den)

    def gen_bool_lit(self) -> BoolLit:
        return BoolLit(self.rng.choice([True, False]))

    def pick_int_type(self) -> IntType:
        if self.profile == "narrow":
            return self.rng.choice(NARROW_INT_TYPES)
        if self.profile == "unsigned":
            return self.rng.choice([U64, U64, U32, U16, U8])
        if self.profile == "arith":
            return self.rng.choice([I64, U64, I32, U32, I16, U16, I8, U8])
        if self.profile == "opt":
            return self.rng.choice([I64, I64, U64, I32, U32, I8, U8])
        return self.rng.choice([I64, I64, U64, I32, U32, I16, U16, I8, U8])

    def _safe_mul_lit(self, ty: IntType) -> IntLit:
        if ty.signed:
            return IntLit(ty, self.rng.choice([-5, -3, -2, -1, 1, 2, 3, 5, 7]))
        return IntLit(ty, self.rng.choice([1, 2, 3, 5, 7]))

    # --- Expression generation ---
    def gen_expr(
        self,
        ty: Type,
        scope: Dict[str, Type],
        depth: int,
        allow_calls: bool = True,
        const_only: bool = False,
        vec_lens: Optional[Dict[str, int]] = None,
    ) -> Expr:
        if isinstance(ty, FloatType):
            self.uses_math = True
        if depth <= 0:
            return self._gen_leaf(ty, scope, const_only=const_only, vec_lens=vec_lens)

        if isinstance(ty, BoolType):
            return self._gen_bool_expr(scope, depth, allow_calls, const_only, vec_lens)
        if isinstance(ty, FloatType):
            return self._gen_float_expr(scope, depth, allow_calls, const_only, vec_lens)
        if isinstance(ty, IntType):
            return self._gen_int_expr(ty, scope, depth, allow_calls, const_only, vec_lens)
        return self._gen_leaf(ty, scope, const_only=const_only, vec_lens=vec_lens)

    def _gen_leaf(
        self,
        ty: Type,
        scope: Dict[str, Type],
        const_only: bool = False,
        vec_lens: Optional[Dict[str, int]] = None,
    ) -> Expr:
        cands: List[Expr] = []
        for vname, vty in scope.items():
            if vty == ty:
                cands.append(VarExpr(vname, ty))
            elif not const_only and isinstance(vty, StructType):
                for fn, fty in vty.fields:
                    if fty == ty:
                        cands.append(FieldAccessExpr(VarExpr(vname, vty), fn, ty))
            elif not const_only and isinstance(vty, TupleType):
                for idx, ety in enumerate(vty.elems):
                    if ety == ty:
                        cands.append(TupleIndexExpr(VarExpr(vname, vty), idx, ty))
            elif not const_only and isinstance(vty, VecType) and vty.elem == ty and vec_lens and vec_lens.get(vname, 0) > 0:
                idx = IntLit(I64, self.rng.randint(0, vec_lens[vname] - 1))
                cands.append(VecIndexExpr(vname, idx, vty.elem, vec_lens[vname]))
        for c in self.consts:
            if c.ty == ty:
                cands.append(ConstRefExpr(c.name, ty))

        if cands and self.rng.random() < 0.68:
            return self.rng.choice(cands)
        if isinstance(ty, IntType):
            return self.gen_int_lit(ty)
        if isinstance(ty, FloatType):
            return self.gen_float_lit()
        if isinstance(ty, BoolType):
            return self.gen_bool_lit()
        raise ValueError(f"cannot synthesize leaf for {ty}")

    def _gen_bool_expr(
        self,
        scope: Dict[str, Type],
        depth: int,
        allow_calls: bool,
        const_only: bool,
        vec_lens: Optional[Dict[str, int]],
    ) -> Expr:
        r = self.rng.random()
        if r < 0.15:
            return self._gen_leaf(BOOL, scope, const_only, vec_lens)
        if r < 0.28:
            return UnaryExpr("!", self.gen_expr(BOOL, scope, depth - 1, allow_calls, const_only, vec_lens), BOOL)
        if r < 0.45:
            op = self.rng.choice(["&&", "||"])
            l = self.gen_expr(BOOL, scope, depth - 1, allow_calls, const_only, vec_lens)
            r_ex = self.gen_expr(BOOL, scope, depth - 1, allow_calls, const_only, vec_lens)
            return BinExpr(op, l, r_ex, BOOL)
        # Comparison of two values of the same int (or occasionally float) type
        if not const_only and self.rng.random() < 0.12 and self.profile not in ("narrow", "unsigned"):
            cmp_ty: Type = F64
        else:
            cmp_ty = I64 if const_only else self.pick_int_type()
        op = self.rng.choice(["==", "!=", "<", "<=", ">", ">="])
        l = self.gen_expr(cmp_ty, scope, depth - 1, allow_calls, const_only, vec_lens)
        r_ex = self.gen_expr(cmp_ty, scope, depth - 1, allow_calls, const_only, vec_lens)
        return BinExpr(op, l, r_ex, BOOL)

    def _gen_float_expr(
        self,
        scope: Dict[str, Type],
        depth: int,
        allow_calls: bool,
        const_only: bool,
        vec_lens: Optional[Dict[str, int]],
    ) -> Expr:
        self.uses_math = True
        r = self.rng.random()
        if r < 0.22:
            return self._gen_leaf(F64, scope, const_only, vec_lens)
        if r < 0.34:
            return UnaryExpr("-", self.gen_expr(F64, scope, depth - 1, allow_calls, const_only, vec_lens), F64)
        if r < 0.46 and not const_only:
            c = self.gen_expr(BOOL, scope, depth - 1, allow_calls, const_only, vec_lens)
            t = self.gen_expr(F64, scope, depth - 1, allow_calls, const_only, vec_lens)
            e = self.gen_expr(F64, scope, depth - 1, allow_calls, const_only, vec_lens)
            return IfExpr(c, t, e, F64)
        if r < 0.56:
            # Cast small signed int (or narrow unsigned) to f64
            src_ty = self.rng.choice([I8, U8, I16, U16, I32]) if not const_only else I64
            inner = self.gen_int_lit(src_ty, small=True) if self.rng.random() < 0.5 else self._gen_leaf(src_ty, scope, const_only, vec_lens)
            return CastExpr(inner, F64)
        op = self.rng.choice(["+", "-", "*", "/"])
        l = self.gen_expr(F64, scope, depth - 1, allow_calls, const_only, vec_lens)
        if op == "/":
            # Exact power-of-2 divisor avoids non-dyadic rounding discrepancies
            r_ex: Expr = FloatLit(self.rng.choice([-8.0, -4.0, -2.0, 2.0, 4.0, 8.0]))
        elif op == "*":
            r_ex = FloatLit(self.rng.choice([-2.0, -1.5, -0.5, 0.25, 0.5, 1.5, 2.0, 4.0]))
        else:
            r_ex = self.gen_expr(F64, scope, depth - 1, allow_calls, const_only, vec_lens)
        return BinExpr(op, l, r_ex, F64)

    def _gen_int_expr(
        self,
        ty: IntType,
        scope: Dict[str, Type],
        depth: int,
        allow_calls: bool,
        const_only: bool,
        vec_lens: Optional[Dict[str, int]],
    ) -> Expr:
        choices: List[Tuple[str, float]] = [
            ("leaf", 1.2),
            ("arith", 3.2),
            ("bit", 2.0),
            ("shift", 1.5),
            ("divmod", 1.8),
            ("unary", 1.0),
        ]
        if not const_only:
            choices.extend([
                ("cast", 1.6 if self.profile in ("narrow", "unsigned") else 0.9),
                ("if", 1.8 if self.profile in ("control", "opt") else 0.9),
                ("match", 1.4 if self.profile == "control" else 0.5),
            ])
            if allow_calls and self.fns:
                choices.append(("call", 1.2))
            if self.comptime_fns and ty == I64:
                choices.append(("comptime_call", 0.5))

        total = sum(w for _, w in choices)
        pick = self.rng.random() * total
        kind = "leaf"
        acc = 0.0
        for k, w in choices:
            acc += w
            if pick <= acc:
                kind = k
                break

        if kind == "leaf":
            return self._gen_leaf(ty, scope, const_only, vec_lens)

        if kind == "unary":
            if ty.signed:
                op = self.rng.choice(["-", "~"])
            else:
                # For unsigned under avoid_overflow, unary `-` on non-zero traps in --checked-arith
                op = "~" if (self.avoid_overflow or self.rng.random() < 0.7) else "-"
            sub = self.gen_expr(ty, scope, depth - 1, allow_calls, const_only, vec_lens)
            return UnaryExpr(op, sub, ty)

        if kind == "arith":
            op = self.rng.choice(["+", "-", "*"])
            l = self.gen_expr(ty, scope, depth - 1, allow_calls, const_only, vec_lens)
            if op == "*" and (self.avoid_overflow or ty.bits <= 16):
                r_ex: Expr = self._safe_mul_lit(ty)
            else:
                r_ex = self.gen_expr(ty, scope, depth - 1, allow_calls, const_only, vec_lens)
            return BinExpr(op, l, r_ex, ty)

        if kind == "bit":
            op = self.rng.choice(["&", "|", "^"])
            l = self.gen_expr(ty, scope, depth - 1, allow_calls, const_only, vec_lens)
            r_ex = self.gen_expr(ty, scope, depth - 1, allow_calls, const_only, vec_lens)
            return BinExpr(op, l, r_ex, ty)

        if kind == "shift":
            op = self.rng.choice(["<<", ">>"])
            l = self.gen_expr(ty, scope, depth - 1, allow_calls, const_only, vec_lens)
            max_sh = ty.bits - 1
            if self.rng.random() < 0.65 or const_only:
                sh_expr: Expr = IntLit(I64, self.rng.randint(0, max_sh))
            else:
                # Dynamic bounded shift amount in [0, ty.bits - 1]
                raw_sh = self.gen_expr(I64, scope, 0, allow_calls=False, const_only=False, vec_lens=vec_lens)
                sh_expr = BinExpr("&", raw_sh, IntLit(I64, max_sh), I64)
            return BinExpr(op, l, sh_expr, ty)

        if kind == "divmod":
            op = self.rng.choice(["/", "%"])
            l = self.gen_expr(ty, scope, depth - 1, allow_calls, const_only, vec_lens)
            if const_only or self.rng.random() < 0.55:
                # Constant divisor exercises opt_lower_const_div & power-of-2 strength reduction!
                pos_divs = [2, 3, 4, 5, 7, 8, 9, 10, 13, 16, 17, 31, 64, 100]
                if ty.bits == 8:
                    pos_divs = [2, 3, 4, 5, 7, 8, 10, 13, 16, 31, 64, 100]
                if ty.signed:
                    divs = pos_divs + [-2, -3, -4, -5, -7, -8, -16]
                else:
                    divs = pos_divs
                    if ty.bits == 64:
                        divs = divs + [0x100000003, 0x8000000000000001]
                d = self.rng.choice(divs)
                return SafeDivExpr(op, l, IntLit(ty, d), ty, const_divisor=d)
            r_ex = self.gen_expr(ty, scope, depth - 1, allow_calls, const_only, vec_lens)
            return SafeDivExpr(op, l, r_ex, ty, const_divisor=None)

        if kind == "cast":
            # Choose another int type (or bool) to cast from
            if self.rng.random() < 0.12:
                return CastExpr(self.gen_expr(BOOL, scope, depth - 1, allow_calls, False, vec_lens), ty)
            other_pool = [t for t in ALL_INT_TYPES if t != ty]
            if self.profile == "narrow":
                other_pool = [t for t in NARROW_INT_TYPES if t != ty] + [I64, U64]
            elif self.profile == "unsigned":
                other_pool = [U8, U16, U32, U64, I64, I32]
            src_ty = self.rng.choice(other_pool)
            return CastExpr(self.gen_expr(src_ty, scope, depth - 1, allow_calls, False, vec_lens), ty)

        if kind == "if":
            c = self.gen_expr(BOOL, scope, depth - 1, allow_calls, False, vec_lens)
            t = self.gen_expr(ty, scope, depth - 1, allow_calls, False, vec_lens)
            el = self.gen_expr(ty, scope, depth - 1, allow_calls, False, vec_lens)
            return IfExpr(c, t, el, ty)

        if kind == "match":
            # Match on an i64 value reduced to a small range
            raw_s = self.gen_expr(I64, scope, max(0, depth - 2), allow_calls=False, const_only=False, vec_lens=vec_lens)
            scrut = BinExpr("&", raw_s, IntLit(I64, 15), I64)
            arms: List[MatchArm] = []
            # Non-overlapping literal, OR, and inclusive range patterns in 0..15
            arm_specs: List[List[Union[int, Tuple[int, int]]]] = [
                [0, 1],
                [(2, 5)],
                [6, 7, 8],
                [(9, 12)],
            ]
            self.rng.shuffle(arm_specs)
            for pats in arm_specs[: self.rng.randint(2, 4)]:
                body = self.gen_expr(ty, scope, depth - 1, allow_calls, False, vec_lens)
                arms.append(MatchArm(pats, body))
            default_e = self.gen_expr(ty, scope, depth - 1, allow_calls, False, vec_lens)
            return MatchExpr(scrut, arms, default_e, ty)

        if kind == "call":
            compat = [
                f for f in self.fns
                if f.ret_ty == ty and all(not p.mutable and not isinstance(p.ty, (VecType, FnType)) for p in f.params)
            ]
            if compat:
                fn = self.rng.choice(compat)
                args = []
                for p in fn.params:
                    if fn.name == "rec_acc" and p.name == "n":
                        args.append(IntLit(I64, self.rng.randint(0, 10)))
                    elif isinstance(p.ty, StructType):
                        args.append(self._gen_struct_lit(p.ty, scope, max(0, depth - 2), vec_lens))
                    elif isinstance(p.ty, TupleType):
                        args.append(self._gen_tuple_lit(p.ty, scope, max(0, depth - 2), vec_lens))
                    else:
                        args.append(self.gen_expr(p.ty, scope, max(0, depth - 2), allow_calls=False, const_only=False, vec_lens=vec_lens))
                return CallExpr(fn.name, args, [False] * len(args), fn.ret_ty)
            return self._gen_leaf(ty, scope, const_only, vec_lens)

        if kind == "comptime_call" and self.comptime_fns:
            cfn = self.rng.choice(self.comptime_fns)
            if cfn.ret_ty == ty:
                args = []
                for p in cfn.params:
                    if p.name == "n":
                        args.append(IntLit(I64, self.rng.randint(0, 10)))
                    else:
                        args.append(self.gen_int_lit(I64, small=True))
                return CallExpr(cfn.name, args, [False] * len(args), cfn.ret_ty, is_comptime_call=True)

        return self._gen_leaf(ty, scope, const_only, vec_lens)

    def _gen_struct_lit(
        self,
        sty: StructType,
        scope: Dict[str, Type],
        depth: int,
        vec_lens: Optional[Dict[str, int]],
    ) -> StructLitExpr:
        flds = []
        for fn, fty in sty.fields:
            if isinstance(fty, StructType):
                flds.append((fn, self._gen_struct_lit(fty, scope, depth, vec_lens)))
            else:
                flds.append((fn, self.gen_expr(fty, scope, depth, allow_calls=False, vec_lens=vec_lens)))
        return StructLitExpr(sty, flds)

    def _gen_tuple_lit(
        self,
        tty: TupleType,
        scope: Dict[str, Type],
        depth: int,
        vec_lens: Optional[Dict[str, int]],
    ) -> TupleLitExpr:
        elems = []
        for ety in tty.elems:
            if isinstance(ety, TupleType):
                elems.append(self._gen_tuple_lit(ety, scope, depth, vec_lens))
            else:
                elems.append(self.gen_expr(ety, scope, depth, allow_calls=False, vec_lens=vec_lens))
        return TupleLitExpr(elems, tty)

    # --- Top-level builders ---
    def _build_structs(self) -> None:
        if self.profile in ("aggregates", "kitchen", "narrow", "unsigned", "opt") or self.rng.random() < 0.55:
            n_structs = self.rng.randint(1, 2)
            for i in range(n_structs):
                n_fields = self.rng.randint(2, 4)
                flds: List[Tuple[str, Type]] = []
                for j in range(n_fields):
                    if self.profile == "narrow":
                        fty: Type = self.rng.choice(NARROW_INT_TYPES)
                    elif self.profile == "unsigned":
                        fty = self.rng.choice(UNSIGNED_INT_TYPES)
                    else:
                        fty = self.rng.choice([I64, U64, I32, U32, I16, U16, I8, U8, F64, BOOL])
                    if isinstance(fty, FloatType):
                        self.uses_math = True
                    flds.append((f"f{j}", fty))
                self.structs.append(StructType(f"S{i}", tuple(flds)))

    def _build_comptime_and_consts(self) -> None:
        # Pure comptime helper function(s)
        cfn_name = "ct_mix"
        a_expr = VarExpr("a", I64)
        b_expr = VarExpr("b", I64)
        k1 = self.rng.randint(1, 13)
        k2 = self.rng.randint(1, 7)
        cbody = [
            LetStmt("t", I64, BinExpr("+", BinExpr("*", a_expr, IntLit(I64, k1), I64), b_expr, I64), mutable=True),
            IfStmt(
                BinExpr(">", VarExpr("t", I64), IntLit(I64, 50), BOOL),
                [AssignStmt("var", "t", "-=", IntLit(I64, k2), I64)],
                [AssignStmt("var", "t", "+=", IntLit(I64, k2), I64)],
            ),
        ]
        self.comptime_fns.append(
            FnDecl(
                name=cfn_name,
                params=[ParamDecl("a", I64), ParamDecl("b", I64)],
                ret_ty=I64,
                body=cbody,
                ret_expr=VarExpr("t", I64),
                is_comptime=True,
            )
        )

        # Recursive comptime fn
        rec_name = "ct_rec"
        self.comptime_fns.append(
            FnDecl(
                name=rec_name,
                params=[ParamDecl("n", I64), ParamDecl("acc", I64)],
                ret_ty=I64,
                body=[
                    IfStmt(
                        BinExpr("<=", VarExpr("n", I64), IntLit(I64, 0), BOOL),
                        [ReturnStmt(VarExpr("acc", I64))],
                        [],
                    )
                ],
                ret_expr=CallExpr(
                    rec_name,
                    [
                        BinExpr("-", VarExpr("n", I64), IntLit(I64, 1), I64),
                        BinExpr("+", VarExpr("acc", I64), BinExpr("*", VarExpr("n", I64), IntLit(I64, 3), I64), I64),
                    ],
                    [False, False],
                    I64,
                ),
                is_comptime=True,
            )
        )

        # Top-level consts
        c0_val = CallExpr(
            cfn_name,
            [IntLit(I64, self.rng.randint(-20, 20)), IntLit(I64, self.rng.randint(-20, 20))],
            [False, False],
            I64,
        )
        self.consts.append(ConstDecl("C0", I64, c0_val))

        c1_expr = ComptimeBlockExpr(
            CallExpr(
                rec_name,
                [IntLit(I64, self.rng.randint(2, 6)), ConstRefExpr("C0", I64)],
                [False, False],
                I64,
            ),
            I64,
        )
        self.consts.append(ConstDecl("C1", I64, c1_expr))

        c2_expr = BinExpr(
            self.rng.choice(["<", ">=", "==", "!="]),
            ConstRefExpr("C0", I64),
            ConstRefExpr("C1", I64),
            BOOL,
        )
        self.consts.append(ConstDecl("C2", BOOL, c2_expr))

        if self.profile in ("arith", "opt", "aggregates", "kitchen"):
            self.uses_math = True
            self.consts.append(
                ConstDecl("C3", F64, BinExpr("+", self.gen_float_lit(), self.gen_float_lit(), F64))
            )

    def _build_helper_fns(self) -> None:
        n_helpers = self.rng.randint(2, 4)
        for i in range(n_helpers):
            fname = f"fn_{i}"
            ret_ty = self.pick_int_type()
            n_params = self.rng.randint(2, 3)
            params = [ParamDecl(f"p{j}", self.pick_int_type()) for j in range(n_params)]
            scope: Dict[str, Type] = {p.name: p.ty for p in params}
            body: List[Stmt] = []
            # Create 1-3 local computations + optional branch / loop
            acc_name = "acc"
            body.append(LetStmt(acc_name, ret_ty, self.gen_expr(ret_ty, scope, depth=2, allow_calls=False), mutable=True))
            scope[acc_name] = ret_ty

            if self.rng.random() < 0.65:
                cond = self.gen_expr(BOOL, scope, depth=2, allow_calls=False)
                then_e = self.gen_expr(ret_ty, scope, depth=2, allow_calls=False)
                else_e = self.gen_expr(ret_ty, scope, depth=2, allow_calls=False)
                op = self.rng.choice(["=", "+=", "-=", "^="])
                body.append(IfStmt(
                    cond,
                    [AssignStmt("var", acc_name, op, then_e, ret_ty)],
                    [AssignStmt("var", acc_name, op, else_e, ret_ty)],
                ))

            if self.profile in ("control", "opt", "kitchen") and self.rng.random() < 0.5:
                cnt = self.fresh("i")
                lim = self.rng.randint(2, 7)
                lbody: List[Stmt] = [
                    AssignStmt("var", acc_name, self.rng.choice(["+=", "^="]), self.gen_expr(ret_ty, scope, depth=1, allow_calls=False), ret_ty)
                ]
                body.append(WhileStmt(cnt, lim, None, lbody, inc_at_top=False))

            ret_expr = self.gen_expr(ret_ty, scope, depth=2, allow_calls=False)
            self.fns.append(FnDecl(fname, params, ret_ty, body, ret_expr=ret_expr))

        # Add a bounded recursive / tail-recursive helper in control, opt, kitchen
        if self.profile in ("control", "opt", "kitchen"):
            rec_ty = self.rng.choice([I64, I32, U32, U64])
            rname = "rec_acc"
            use_become = self.rng.random() < 0.5
            step_val = self._safe_mul_lit(rec_ty)
            n_var = VarExpr("n", I64)
            acc_var = VarExpr("acc", rec_ty)
            base_check = IfStmt(
                BinExpr("<=", n_var, IntLit(I64, 0), BOOL),
                [ReturnStmt(acc_var)],
                [],
            )
            nxt_acc = BinExpr(
                self.rng.choice(["+", "^"]),
                acc_var,
                BinExpr("+", CastExpr(n_var, rec_ty), step_val, rec_ty),
                rec_ty,
            )
            call_next = CallExpr(
                rname,
                [BinExpr("-", n_var, IntLit(I64, 1), I64), nxt_acc],
                [False, False],
                rec_ty,
            )
            if use_become:
                self.fns.append(FnDecl(
                    rname,
                    [ParamDecl("n", I64), ParamDecl("acc", rec_ty)],
                    rec_ty,
                    [base_check],
                    ret_expr=call_next,
                    use_become=True,
                ))
            else:
                # Non-tail accumulator recursion exercises opt_accum_tco!
                add_expr = BinExpr("+", call_next, CastExpr(n_var, rec_ty), rec_ty)
                self.fns.append(FnDecl(
                    rname,
                    [ParamDecl("n", I64), ParamDecl("acc", rec_ty)],
                    rec_ty,
                    [base_check],
                    ret_expr=add_expr,
                    use_become=False,
                ))

        # Add a higher-order function + pure fn-pointer target in aggregates/kitchen/control
        if self.profile in ("aggregates", "kitchen", "control", "opt"):
            fn_t = FnType((I64,), I64)
            self.fns.append(FnDecl(
                "apply_ho",
                [ParamDecl("f", fn_t), ParamDecl("x", I64)],
                I64,
                [],
                ret_expr=IndirectCallExpr(VarExpr("f", fn_t), [VarExpr("x", I64)], I64),
            ))
            k = self.rng.randint(2, 9)
            b = self.rng.randint(-15, 15)
            self.fns.append(FnDecl(
                "fn_target",
                [ParamDecl("x", I64)],
                I64,
                [],
                ret_expr=BinExpr("+", BinExpr("*", VarExpr("x", I64), IntLit(I64, k), I64), IntLit(I64, b), I64),
            ))

        # Add a Vec mutating/reducing helper & Struct helper in aggregates/kitchen/opt
        if self.profile in ("aggregates", "kitchen", "opt") and self.structs:
            sty = self.structs[0]
            # Struct transformer returning new struct
            s_param = VarExpr("s", sty)
            new_fields: List[Tuple[str, Expr]] = []
            for fname, fty in sty.fields:
                cur_f = FieldAccessExpr(s_param, fname, fty)
                if isinstance(fty, IntType):
                    delta = self.gen_int_lit(fty, small=True)
                    new_fields.append((fname, BinExpr(self.rng.choice(["+", "^"]), cur_f, delta, fty)))
                elif isinstance(fty, FloatType):
                    new_fields.append((fname, BinExpr("+", cur_f, self.gen_float_lit(), F64)))
                else:
                    new_fields.append((fname, UnaryExpr("!", cur_f, BOOL)))
            self.fns.append(FnDecl(
                "xform_struct",
                [ParamDecl("s", sty)],
                sty,
                [],
                ret_expr=StructLitExpr(sty, new_fields),
            ))

        if self.profile in ("aggregates", "kitchen", "opt", "narrow"):
            for elem_ty in (I64, I32, U8):
                vty = VecType(elem_ty)
                cnt = "i"
                acc = "s"
                self.fns.append(FnDecl(
                    f"sum_vec_{elem_ty.name}",
                    [ParamDecl("v", vty)],
                    I64,
                    [
                        LetStmt(acc, I64, IntLit(I64, 0), mutable=True),
                        LetStmt(cnt, I64, IntLit(I64, 0), mutable=True),
                        # Canonical while loop over v.len() exercises DBM & autovec!
                        IfStmt(
                            BinExpr(">", VecLenExpr("v"), IntLit(I64, 0), BOOL),
                            [
                                WhileStmt(
                                    "_wi",
                                    16,
                                    BinExpr("<", VarExpr("_wi", I64), VecLenExpr("v"), BOOL),
                                    [
                                        AssignStmt(
                                            "var",
                                            acc,
                                            "+=",
                                            CastExpr(VecIndexExpr("v", VarExpr("_wi", I64), elem_ty), I64),
                                            I64,
                                        )
                                    ],
                                    inc_at_top=False,
                                )
                            ],
                            [],
                        ),
                    ],
                    ret_expr=VarExpr(acc, I64),
                ))

    # --- Main body generation ---
    def generate(self) -> Program:
        self._build_structs()
        self._build_comptime_and_consts()
        self._build_helper_fns()

        stmts: List[Stmt] = []
        prints: List[PrintStmt] = []
        scope: Dict[str, Type] = {}
        mutables: Dict[str, Type] = {}
        vec_lens: Dict[str, int] = {}

        # 1. Seed initial variables covering target types
        if self.profile == "narrow":
            init_types: List[Type] = [I8, U8, I16, U16, I32, U32, I64]
        elif self.profile == "unsigned":
            init_types = [U64, U64, U32, U16, U8, I64]
        elif self.profile == "arith":
            init_types = [I64, U64, I32, U32, I16, U16, I8, U8, F64, BOOL]
        elif self.profile == "opt":
            init_types = [I64, I64, U64, I32, U32, I8, U8, F64]
        else:
            init_types = [I64, U64, I32, U32, I8, U8, F64, BOOL]

        for ty in init_types:
            vname = self.fresh("x")
            expr = self.gen_expr(ty, scope, depth=1, allow_calls=False, vec_lens=vec_lens)
            stmts.append(LetStmt(vname, ty, expr, mutable=True))
            scope[vname] = ty
            mutables[vname] = ty

        # 2. Aggregates: Structs, Nested Tuples, Vec[i64]/Vec[i32]/Vec[u8], Closures
        if self.structs:
            for sty in self.structs:
                sname = self.fresh("st")
                slit = self._gen_struct_lit(sty, scope, depth=1, vec_lens=vec_lens)
                stmts.append(LetStmt(sname, sty, slit, mutable=True))
                scope[sname] = sty
                mutables[sname] = sty

        if self.profile in ("aggregates", "kitchen", "narrow", "opt"):
            # Nested tuple + destructuring
            t_inner = TupleType((self.pick_int_type(), self.pick_int_type()))
            t_outer = TupleType((t_inner, self.pick_int_type()))
            tname = self.fresh("tup")
            stmts.append(LetStmt(tname, t_outer, self._gen_tuple_lit(t_outer, scope, depth=1, vec_lens=vec_lens), mutable=False))
            scope[tname] = t_outer
            da, db, dc = self.fresh("ta"), self.fresh("tb"), self.fresh("tc")
            stmts.append(TupleDestructStmt(((da, t_inner.elems[0]), (db, t_inner.elems[1])), TupleIndexExpr(VarExpr(tname, t_outer), 0, t_inner)))
            stmts.append(LetStmt(dc, t_outer.elems[1], TupleIndexExpr(VarExpr(tname, t_outer), 1, t_outer.elems[1]), mutable=False))
            scope[da] = t_inner.elems[0]
            scope[db] = t_inner.elems[1]
            scope[dc] = t_outer.elems[1]

            # Vec[i64], Vec[i32], Vec[u8]
            for elem_ty in (I64, I32, U8):
                vname = self.fresh(f"vec_{elem_ty.name}_")
                init_n = self.rng.randint(4, 8)
                elems = [self.gen_expr(elem_ty, scope, depth=1, allow_calls=False, vec_lens=vec_lens) for _ in range(init_n)]
                stmts.append(LetStmt(vname, VecType(elem_ty), VecNewExpr(elem_ty, elems), mutable=True))
                scope[vname] = VecType(elem_ty)
                vec_lens[vname] = init_n
                # Indexed mutations + compound assignments
                for _ in range(self.rng.randint(2, 4)):
                    idx = self.rng.randint(0, init_n - 1)
                    op = self.rng.choice(["=", "+=", "-=", "^="])
                    val_e = self.gen_expr(elem_ty, scope, depth=1, allow_calls=False, vec_lens=vec_lens)
                    stmts.append(AssignStmt("index", vname, op, val_e, elem_ty, index_expr=IntLit(I64, idx)))
                # Push one more element
                stmts.append(VecPushStmt(vname, self.gen_expr(elem_ty, scope, depth=1, allow_calls=False, vec_lens=vec_lens), elem_ty))
                vec_lens[vname] = init_n + 1

                # Call sum_vec helper if present
                hname = f"sum_vec_{elem_ty.name}"
                if any(f.name == hname for f in self.fns):
                    rname = self.fresh("vsum")
                    stmts.append(LetStmt(rname, I64, CallExpr(hname, [VarExpr(vname, VecType(elem_ty))], [False], I64), mutable=False))
                    scope[rname] = I64

        # 3. Closures & function pointers
        if any(f.name == "apply_ho" for f in self.fns):
            cap_name = self.fresh("cap")
            cap_val = self.gen_int_lit(I64, small=True)
            stmts.append(LetStmt(cap_name, I64, cap_val, mutable=False))
            scope[cap_name] = I64

            fn_t = FnType((I64,), I64)
            cl_name = self.fresh("cl")
            cl_body = BinExpr(
                "+",
                BinExpr("*", VarExpr("z", I64), IntLit(I64, self.rng.randint(2, 5)), I64),
                VarExpr(cap_name, I64),
                I64,
            )
            stmts.append(LetStmt(cl_name, fn_t, ClosureExpr([("z", I64)], I64, cl_body, fn_t), mutable=False))
            # Call via higher-order function AND direct call AND fn-pointer in tuple
            r1 = self.fresh("ho")
            stmts.append(LetStmt(r1, I64, CallExpr("apply_ho", [VarExpr(cl_name, fn_t), self.gen_int_lit(I64, small=True)], [False, False], I64), mutable=False))
            scope[r1] = I64
            r2 = self.fresh("fref")
            stmts.append(LetStmt(r2, I64, CallExpr("apply_ho", [FnRefExpr("fn_target", fn_t), VarExpr(r1, I64)], [False, False], I64), mutable=False))
            scope[r2] = I64

            ftup_ty = TupleType((I64, fn_t))
            ftup = self.fresh("ftup")
            stmts.append(LetStmt(ftup, ftup_ty, TupleLitExpr([IntLit(I64, 3), VarExpr(cl_name, fn_t)], ftup_ty), mutable=False))
            r3 = self.fresh("ftres")
            stmts.append(LetStmt(
                r3,
                I64,
                IndirectCallExpr(TupleIndexExpr(VarExpr(ftup, ftup_ty), 1, fn_t), [VarExpr(r2, I64)], I64),
                mutable=False,
            ))
            scope[r3] = I64

        # 4. Mode-specific optimizer & narrow/unsigned/control stress blocks
        if self.profile in ("opt", "narrow", "unsigned", "kitchen"):
            self._append_opt_stress(stmts, scope, mutables, vec_lens)

        # 5. Main random statement sequence (assignments, branches, bounded while loops with break/continue)
        n_stmts = self.rng.randint(8, 16)
        for _ in range(n_stmts):
            stmts.append(self._gen_stmt(scope, mutables, vec_lens, loop_depth=0, stmt_depth=2))

        # 6. Call recursive helper & struct transformer if present
        if any(f.name == "rec_acc" for f in self.fns):
            rfn = next(f for f in self.fns if f.name == "rec_acc")
            rvar = self.fresh("rec")
            stmts.append(LetStmt(
                rvar,
                rfn.ret_ty,
                CallExpr("rec_acc", [IntLit(I64, self.rng.randint(4, 12)), self.gen_int_lit(rfn.ret_ty, small=True)], [False, False], rfn.ret_ty),
                mutable=False,
            ))
            scope[rvar] = rfn.ret_ty

        if any(f.name == "xform_struct" for f in self.fns) and self.structs:
            sty = self.structs[0]
            svars = [k for k, v in scope.items() if v == sty]
            if svars:
                s2 = self.fresh("stx")
                stmts.append(LetStmt(s2, sty, CallExpr("xform_struct", [VarExpr(svars[0], sty)], [False], sty), mutable=False))
                scope[s2] = sty

        # 7. Comptime block expression in main
        ct_var = self.fresh("ctv")
        stmts.append(LetStmt(
            ct_var,
            I64,
            ComptimeBlockExpr(
                BinExpr("+", ConstRefExpr("C0", I64), BinExpr("*", ConstRefExpr("C1", I64), IntLit(I64, 2), I64), I64),
                I64,
            ),
            mutable=False,
        ))
        scope[ct_var] = I64

        # 8. Emit observable prints for every live scalar/struct-field/const value
        for c in self.consts:
            prints.append(PrintStmt(c.name, ConstRefExpr(c.name, c.ty)))
        for vname, vty in scope.items():
            if isinstance(vty, (IntType, FloatType, BoolType)):
                prints.append(PrintStmt(vname, VarExpr(vname, vty)))
            elif isinstance(vty, StructType):
                for fname, fty in vty.fields:
                    if isinstance(fty, (IntType, FloatType, BoolType)):
                        prints.append(PrintStmt(f"{vname}.{fname}", FieldAccessExpr(VarExpr(vname, vty), fname, fty)))
            elif isinstance(vty, VecType) and vec_lens.get(vname, 0) > 0:
                prints.append(PrintStmt(f"{vname}[0]", VecIndexExpr(vname, IntLit(I64, 0), vty.elem, vec_lens[vname])))
                last = vec_lens[vname] - 1
                prints.append(PrintStmt(f"{vname}[{last}]", VecIndexExpr(vname, IntLit(I64, last), vty.elem, vec_lens[vname])))

        return Program(
            seed=self.seed,
            mode=self.mode,
            uses_math=self.uses_math,
            structs=self.structs,
            comptime_fns=self.comptime_fns,
            consts=self.consts,
            fns=self.fns,
            main_stmts=stmts,
            prints=prints,
        )

    def _append_opt_stress(
        self,
        stmts: List[Stmt],
        scope: Dict[str, Type],
        mutables: Dict[str, Type],
        vec_lens: Dict[str, int],
    ) -> None:
        # (a) Dominator-tree narrow range guard (targets dom_try_narrow_elim!)
        n_ty = self.rng.choice([I8, U8, I16, U16, I32, U32])
        nv = self.fresh("dn")
        init_n = self.gen_int_lit(n_ty, small=True)
        stmts.append(LetStmt(nv, n_ty, init_n, mutable=True))
        scope[nv] = n_ty
        mutables[nv] = n_ty
        lo = IntLit(n_ty, 0)
        hi = IntLit(n_ty, 50 if n_ty.bits == 8 else 500)
        stmts.append(IfStmt(
            BinExpr("&&", BinExpr(">=", VarExpr(nv, n_ty), lo, BOOL), BinExpr("<", VarExpr(nv, n_ty), hi, BOOL), BOOL),
            [
                AssignStmt("var", nv, "+=", IntLit(n_ty, 10), n_ty),
                AssignStmt("var", nv, "=", CastExpr(BinExpr("+", CastExpr(VarExpr(nv, n_ty), I64), IntLit(I64, 5), I64), n_ty), n_ty),
            ],
            [
                AssignStmt("var", nv, "^=", IntLit(n_ty, 7), n_ty),
            ],
        ))

        # (b) Constant division & modulo sweep (targets opt_lower_const_div & strength reduction)
        for dty in (I64, U64, I32, U32):
            dv = self.fresh("cd")
            base = self.gen_expr(dty, scope, depth=1, allow_calls=False, vec_lens=vec_lens)
            divisor = self.rng.choice([3, 5, 7, 10, 13, 16, 100] + ([-3, -7] if dty.signed else []))
            q_e = SafeDivExpr("/", base, IntLit(dty, divisor), dty, const_divisor=divisor)
            r_e = SafeDivExpr("%", base, IntLit(dty, divisor), dty, const_divisor=divisor)
            stmts.append(LetStmt(dv, dty, BinExpr("^", q_e, r_e, dty), mutable=False))
            scope[dv] = dty

        # (c) Canonical induction-variable + modulo IV + LICM loop (targets opt_iv_sr, opt_mod_iv_sr, opt_licm, opt_loop_unroll)
        acc = self.fresh("lacc")
        inv = self.fresh("linv")
        stmts.append(LetStmt(acc, I64, IntLit(I64, 0), mutable=True))
        stmts.append(LetStmt(inv, I64, self.gen_int_lit(I64, small=True), mutable=False))
        scope[acc] = I64
        mutables[acc] = I64
        scope[inv] = I64
        iv = self.fresh("iv")
        lim = self.rng.randint(8, 24)
        mod_c = self.rng.choice([3, 5, 7, 8, 10])
        stride = self.rng.choice([3, 4, 7, 11])
        stmts.append(WhileStmt(
            iv,
            lim,
            None,
            [
                AssignStmt(
                    "var",
                    acc,
                    "+=",
                    BinExpr(
                        "+",
                        BinExpr("*", VarExpr(iv, I64), IntLit(I64, stride), I64),
                        BinExpr(
                            "+",
                            SafeDivExpr("%", VarExpr(iv, I64), IntLit(I64, mod_c), I64, const_divisor=mod_c),
                            BinExpr("*", VarExpr(inv, I64), IntLit(I64, 3), I64),
                            I64,
                        ),
                        I64,
                    ),
                    I64,
                ),
            ],
            inc_at_top=False,
        ))

    def _gen_stmt(
        self,
        scope: Dict[str, Type],
        mutables: Dict[str, Type],
        vec_lens: Dict[str, int],
        loop_depth: int,
        stmt_depth: int,
    ) -> Stmt:
        r = self.rng.random()

        # Inside a loop: occasionally emit conditional break or continue
        if loop_depth > 0 and r < 0.22:
            cond = self.gen_expr(BOOL, scope, depth=1, allow_calls=False, vec_lens=vec_lens)
            jmp: Stmt = ContinueStmt() if self.rng.random() < 0.6 else BreakStmt()
            return IfStmt(cond, [jmp], [])

        # New local binding
        if r < 0.22:
            ty = self.pick_int_type()
            vname = self.fresh("t")
            expr = self.gen_expr(ty, scope, depth=2, vec_lens=vec_lens)
            is_mut = self.rng.random() < 0.6
            scope[vname] = ty
            if is_mut:
                mutables[vname] = ty
            return LetStmt(vname, ty, expr, mutable=is_mut)

        # Assignment / compound assignment to mutable var or struct field
        if r < 0.60 or stmt_depth <= 0:
            return self._gen_assign_stmt(scope, mutables, vec_lens)

        # Nested IfStmt
        if r < 0.80:
            cond = self.gen_expr(BOOL, scope, depth=2, vec_lens=vec_lens)
            then_s = [self._gen_stmt(dict(scope), dict(mutables), vec_lens, loop_depth, stmt_depth - 1) for _ in range(self.rng.randint(1, 3))]
            else_s = [self._gen_stmt(dict(scope), dict(mutables), vec_lens, loop_depth, stmt_depth - 1) for _ in range(self.rng.randint(0, 2))]
            return IfStmt(cond, then_s, else_s)

        # Bounded WhileStmt (with break/continue supported via inc_at_top=True)
        cnt = self.fresh("w")
        lim = self.rng.randint(2, 8)
        inc_top = self.rng.random() < 0.65
        inner_scope = dict(scope)
        inner_scope[cnt] = I64
        extra = None
        if self.rng.random() < 0.35:
            extra = self.gen_expr(BOOL, inner_scope, depth=1, allow_calls=False, vec_lens=vec_lens)
        body_len = self.rng.randint(1, 3)
        body = [
            self._gen_stmt(inner_scope, dict(mutables), vec_lens, loop_depth + 1 if inc_top else 0, stmt_depth - 1)
            for _ in range(body_len)
        ]
        return WhileStmt(cnt, lim, extra, body, inc_at_top=inc_top)

    def _gen_assign_stmt(
        self,
        scope: Dict[str, Type],
        mutables: Dict[str, Type],
        vec_lens: Dict[str, int],
    ) -> Stmt:
        # Possibly mutate a struct field
        struct_muts = [(k, v) for k, v in mutables.items() if isinstance(v, StructType)]
        if struct_muts and self.rng.random() < 0.25:
            sname, sty = self.rng.choice(struct_muts)
            fname, fty = self.rng.choice(sty.fields)
            if isinstance(fty, IntType):
                op = self.rng.choice(["=", "+=", "-=", "^=", "&=", "|="])
                rhs = self.gen_expr(fty, scope, depth=2, vec_lens=vec_lens)
                return AssignStmt("field", sname, op, rhs, fty, field_name=fname)
            rhs = self.gen_expr(fty, scope, depth=1, vec_lens=vec_lens)
            return AssignStmt("field", sname, "=", rhs, fty, field_name=fname)

        # Scalar mutable var
        scalar_muts = [(k, v) for k, v in mutables.items() if isinstance(v, (IntType, FloatType, BoolType))]
        if not scalar_muts:
            vname = self.fresh("m")
            ty = self.pick_int_type()
            scope[vname] = ty
            mutables[vname] = ty
            return LetStmt(vname, ty, self.gen_expr(ty, scope, depth=1, vec_lens=vec_lens), mutable=True)

        vname, vty = self.rng.choice(scalar_muts)
        if isinstance(vty, IntType):
            # Include compound /=, %=, >>=, <<= on unsigned & narrow types!
            op = self.rng.choice(["=", "+=", "-=", "*=", "&=", "|=", "^=", "<<=", ">>=", "/=", "%="])
            if op in ("<<=", ">>="):
                rhs: Expr = IntLit(I64, self.rng.randint(0, vty.bits - 1))
            elif op in ("/=", "%="):
                # Non-zero constant (avoid -1 for signed)
                d_pool = [2, 3, 4, 5, 7, 8, 13]
                if vty.signed:
                    d_pool = d_pool + [-2, -3, -5]
                rhs = IntLit(vty, self.rng.choice(d_pool))
            elif op == "*=" and (self.avoid_overflow or vty.bits <= 16):
                rhs = self._safe_mul_lit(vty)
            else:
                rhs = self.gen_expr(vty, scope, depth=2, vec_lens=vec_lens)
            return AssignStmt("var", vname, op, rhs, vty)
        if isinstance(vty, FloatType):
            op = self.rng.choice(["=", "+=", "-="])
            rhs = self.gen_expr(F64, scope, depth=1, vec_lens=vec_lens)
            return AssignStmt("var", vname, op, rhs, F64)
        rhs = self.gen_expr(BOOL, scope, depth=1, vec_lens=vec_lens)
        return AssignStmt("var", vname, "=", rhs, BOOL)


def generate_program(seed: int, mode: str) -> Program:
    return ProgramGenerator(seed, mode).generate()


# =============================================================================
# 6. Differential Runner (-O0, --release, --checked-arith, Python Oracle)
# =============================================================================

@dataclass
class BuildRunResult:
    compile_rc: int
    compile_stderr: str
    run_rc: Optional[int]
    stdout: str
    stderr: str
    timed_out: bool = False


@dataclass
class CaseOutcome:
    seed: int
    mode: str
    status: str  # "PASS" or failure category
    detail: str
    checked_ran: bool = False
    grace_src: str = ""
    py_out: str = ""
    o0_out: str = ""
    o3_out: str = ""
    chk_out: str = ""
    compile_ms: float = 0.0
    shrunk_src: Optional[str] = None
    shrunk_detail: Optional[str] = None


def _compile_and_run(grace_bin: str, src_path: str, out_bin: str, flags: List[str], timeout_s: float = 8.0) -> BuildRunResult:
    env = os.environ.copy()
    env["GRACE_NO_CACHE"] = "1"
    cmd = [grace_bin, "build", src_path, *flags, "-o", out_bin]
    try:
        comp = subprocess.run(cmd, capture_output=True, text=True, timeout=30.0, env=env)
    except subprocess.TimeoutExpired:
        return BuildRunResult(-1, "compiler timeout", None, "", "", timed_out=True)

    if comp.returncode != 0:
        return BuildRunResult(comp.returncode, comp.stderr + comp.stdout, None, "", "")

    try:
        run = subprocess.run([out_bin], capture_output=True, text=True, timeout=timeout_s)
    except subprocess.TimeoutExpired:
        return BuildRunResult(0, "", -1, "", "execution timeout", timed_out=True)

    return BuildRunResult(0, comp.stderr, run.returncode, run.stdout, run.stderr)


def evaluate_program_diff(prog: Program, grace_bin: str, check_checked_arith: bool = True) -> CaseOutcome:
    t0 = time.perf_counter()
    try:
        py_res = eval_program(prog)
    except _EvalError as ex:
        return CaseOutcome(prog.seed, prog.mode, "ORACLE_ERROR", f"Python oracle failed: {ex}")

    src = emit_grace(prog)

    with tempfile.TemporaryDirectory(prefix="grace_df_") as td:
        src_path = os.path.join(td, f"case_{prog.seed}.grace")
        with open(src_path, "w", encoding="utf-8") as f:
            f.write(src)

        r0 = _compile_and_run(grace_bin, src_path, os.path.join(td, "bin_o0"), ["-O0"])
        if r0.compile_rc != 0:
            return CaseOutcome(
                prog.seed, prog.mode, "COMPILE_FAIL_O0",
                f"-O0 build failed (rc={r0.compile_rc}):\n{r0.compile_stderr.strip()}",
                grace_src=src, py_out=py_res.output,
                compile_ms=(time.perf_counter() - t0) * 1000.0,
            )
        if r0.run_rc != 0 or r0.timed_out:
            return CaseOutcome(
                prog.seed, prog.mode, "RUNTIME_CRASH_O0",
                f"-O0 runtime failed (rc={r0.run_rc}, timeout={r0.timed_out}): {r0.stderr.strip()}",
                grace_src=src, py_out=py_res.output, o0_out=r0.stdout,
                compile_ms=(time.perf_counter() - t0) * 1000.0,
            )

        r3 = _compile_and_run(grace_bin, src_path, os.path.join(td, "bin_o3"), ["--release"])
        if r3.compile_rc != 0:
            return CaseOutcome(
                prog.seed, prog.mode, "COMPILE_FAIL_O3",
                f"--release build failed (rc={r3.compile_rc}):\n{r3.compile_stderr.strip()}",
                grace_src=src, py_out=py_res.output, o0_out=r0.stdout,
                compile_ms=(time.perf_counter() - t0) * 1000.0,
            )
        if r3.run_rc != 0 or r3.timed_out:
            return CaseOutcome(
                prog.seed, prog.mode, "RUNTIME_CRASH_O3",
                f"--release runtime failed (rc={r3.run_rc}, timeout={r3.timed_out}): {r3.stderr.strip()}",
                grace_src=src, py_out=py_res.output, o0_out=r0.stdout, o3_out=r3.stdout,
                compile_ms=(time.perf_counter() - t0) * 1000.0,
            )

        checked_ran = False
        chk_out = ""
        if check_checked_arith and py_res.checked_eligible:
            checked_ran = True
            for chk_label, chk_flags in [("-O0 --checked-arith", ["-O0", "--checked-arith"]), ("--release --checked-arith", ["--release", "--checked-arith"])]:
                rc = _compile_and_run(grace_bin, src_path, os.path.join(td, f"bin_chk_{chk_flags[0].strip('-')}"), chk_flags)
                if rc.compile_rc != 0:
                    return CaseOutcome(
                        prog.seed, prog.mode, "COMPILE_FAIL_CHECKED",
                        f"{chk_label} build failed (rc={rc.compile_rc}):\n{rc.compile_stderr.strip()}",
                        checked_ran=True, grace_src=src, py_out=py_res.output, o0_out=r0.stdout, o3_out=r3.stdout,
                        compile_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                if rc.run_rc != 0 or rc.timed_out:
                    return CaseOutcome(
                        prog.seed, prog.mode, "CHECKED_ARITH_FALSE_TRAP",
                        f"{chk_label} trapped despite zero overflow (rc={rc.run_rc}): {rc.stderr.strip()}",
                        checked_ran=True, grace_src=src, py_out=py_res.output, o0_out=r0.stdout, o3_out=r3.stdout, chk_out=rc.stdout,
                        compile_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                if chk_out and rc.stdout != chk_out:
                    return CaseOutcome(
                        prog.seed, prog.mode, "CHECKED_ARITH_DIVERGENCE",
                        f"-O0 --checked-arith != --release --checked-arith!",
                        checked_ran=True, grace_src=src, py_out=py_res.output, o0_out=r0.stdout, o3_out=r3.stdout, chk_out=rc.stdout,
                        compile_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                chk_out = rc.stdout

        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        # Compare outputs!
        py_out = py_res.output
        o0_out = r0.stdout
        o3_out = r3.stdout

        if o0_out != py_out or o3_out != py_out or (checked_ran and chk_out != py_out):
            if o0_out == py_out and o3_out != o0_out:
                kind = "OPT_MISCOMPILE"
                msg = "-O0 matches Python oracle, but --release (-O3) diverged!"
            elif o0_out == o3_out and o0_out != py_out:
                kind = "CODEGEN_MISCOMPILE"
                msg = "-O0 and --release agree, but both diverge from Python reference oracle!"
            elif checked_ran and o0_out == py_out and o3_out == py_out and chk_out != py_out:
                kind = "CHECKED_ARITH_DIVERGENCE"
                msg = "--checked-arith output diverged from Python/-O0/--release!"
            else:
                kind = "TRIPLE_DIVERGENCE"
                msg = "Python oracle, -O0, and --release disagree!"
            diff_summary = _format_output_diff(prog, py_out, o0_out, o3_out, chk_out if checked_ran else None)
            return CaseOutcome(
                prog.seed, prog.mode, kind, f"{msg}\n{diff_summary}",
                checked_ran=checked_ran, grace_src=src,
                py_out=py_out, o0_out=o0_out, o3_out=o3_out, chk_out=chk_out,
                compile_ms=elapsed_ms,
            )

        return CaseOutcome(
            prog.seed, prog.mode, "PASS", "ok",
            checked_ran=checked_ran,
            compile_ms=elapsed_ms,
        )


def _format_output_diff(
    prog: Program,
    py_out: str,
    o0_out: str,
    o3_out: str,
    chk_out: Optional[str],
) -> str:
    py_lines = py_out.splitlines()
    o0_lines = o0_out.splitlines()
    o3_lines = o3_out.splitlines()
    chk_lines = chk_out.splitlines() if chk_out is not None else None
    n = max(len(py_lines), len(o0_lines), len(o3_lines), len(chk_lines) if chk_lines else 0)
    diffs: List[str] = []
    for i in range(n):
        p = py_lines[i] if i < len(py_lines) else "<EOF>"
        a = o0_lines[i] if i < len(o0_lines) else "<EOF>"
        b = o3_lines[i] if i < len(o3_lines) else "<EOF>"
        c = chk_lines[i] if (chk_lines is not None and i < len(chk_lines)) else None
        if p != a or p != b or (c is not None and c != p):
            tag = prog.prints[i].tag if i < len(prog.prints) else f"line#{i}"
            row = f"  [{i}] ({tag}): python={p}  -O0={a}  --release={b}"
            if c is not None:
                row += f"  --checked={c}"
            diffs.append(row)
            if len(diffs) >= 12:
                diffs.append("  ... (more differences truncated)")
                break
    return "\n".join(diffs)


# =============================================================================
# 7. Blood-style AST Shrinker (--shrink)
# =============================================================================

def shrink_program(prog: Program, orig_outcome: CaseOutcome, grace_bin: str, max_evals: int = 120) -> Tuple[Program, CaseOutcome]:
    target_status = orig_outcome.status
    best_prog = copy.deepcopy(prog)
    best_outcome = orig_outcome
    evals = 0

    def test_cand(cand: Program) -> Optional[CaseOutcome]:
        nonlocal evals
        if evals >= max_evals:
            return None
        # Ensure oracle still succeeds (valid program without undefined vars / div0)
        if target_status != "ORACLE_ERROR":
            try:
                eval_program(cand)
            except (_EvalError, KeyError, IndexError, AttributeError):
                return None
        evals += 1
        out = evaluate_program_diff(cand, grace_bin, check_checked_arith=(target_status.startswith("CHECKED")))
        if out.status == target_status:
            return out
        return None

    # Pass 1: Shrink prints list (keep minimal failing print(s))
    if len(best_prog.prints) > 1:
        # Try keeping just a single failing print first
        py_l = best_outcome.py_out.splitlines()
        o0_l = best_outcome.o0_out.splitlines()
        o3_l = best_outcome.o3_out.splitlines()
        for idx in range(len(best_prog.prints)):
            p = py_l[idx] if idx < len(py_l) else None
            a = o0_l[idx] if idx < len(o0_l) else None
            b = o3_l[idx] if idx < len(o3_l) else None
            if p != a or p != b or target_status.startswith(("COMPILE", "RUNTIME", "CHECKED")):
                cand = copy.deepcopy(best_prog)
                cand.prints = [cand.prints[idx]]
                res = test_cand(cand)
                if res is not None:
                    best_prog, best_outcome = cand, res
                    break

    # Pass 2: Delta-debug main_stmts removal (chunks then singletons)
    changed = True
    while changed and evals < max_evals:
        changed = False
        n = len(best_prog.main_stmts)
        # Try removing halves/quarters first
        chunk = max(1, n // 2)
        while chunk >= 1 and evals < max_evals:
            i = 0
            while i < len(best_prog.main_stmts) and evals < max_evals:
                cand = copy.deepcopy(best_prog)
                del cand.main_stmts[i : i + chunk]
                res = test_cand(cand)
                if res is not None:
                    best_prog, best_outcome = cand, res
                    changed = True
                    continue
                i += chunk
            chunk //= 2

    # Pass 3: Simplify compound statements (IfStmt -> branch, WhileStmt -> reduced limit or body)
    i = 0
    while i < len(best_prog.main_stmts) and evals < max_evals:
        st = best_prog.main_stmts[i]
        replaced = False
        if isinstance(st, IfStmt):
            for branch in (st.then_stmts, st.else_stmts):
                cand = copy.deepcopy(best_prog)
                cand.main_stmts[i : i + 1] = copy.deepcopy(branch)
                res = test_cand(cand)
                if res is not None:
                    best_prog, best_outcome = cand, res
                    replaced = True
                    break
        elif isinstance(st, WhileStmt):
            for new_lim in (1, 2, st.limit // 2):
                if 0 < new_lim < st.limit:
                    cand = copy.deepcopy(best_prog)
                    w = cand.main_stmts[i]
                    assert isinstance(w, WhileStmt)
                    w.limit = new_lim
                    res = test_cand(cand)
                    if res is not None:
                        best_prog, best_outcome = cand, res
                        replaced = True
                        break
        if not replaced:
            i += 1

    # Pass 4: Remove unused helper functions, consts, comptime_fns, structs (reverse order respects def-before-use!)
    for attr in ("fns", "consts", "comptime_fns", "structs"):
        idx = len(getattr(best_prog, attr)) - 1
        while idx >= 0 and evals < max_evals:
            cand = copy.deepcopy(best_prog)
            del getattr(cand, attr)[idx]
            res = test_cand(cand)
            if res is not None:
                best_prog, best_outcome = cand, res
            idx -= 1

    # Pass 5: Simplify expressions in main_stmts & prints (replace complex expr with sub-operand or literal)
    def simplify_expr_candidates(e: Expr) -> List[Expr]:
        out: List[Expr] = []
        if isinstance(e, BinExpr):
            if e.lhs.ty == e.ty:
                out.append(e.lhs)
            if e.rhs.ty == e.ty:
                out.append(e.rhs)
        elif isinstance(e, SafeDivExpr):
            out.append(e.lhs)
            if e.const_divisor is None:
                out.append(e.rhs)
        elif isinstance(e, IfExpr):
            out.append(e.then_expr)
            out.append(e.else_expr)
        elif isinstance(e, MatchExpr):
            out.append(e.default_expr)
            for arm in e.arms:
                out.append(arm.body)
        elif isinstance(e, ComptimeBlockExpr):
            out.append(e.expr)
        elif isinstance(e, UnaryExpr):
            if e.expr.ty == e.ty:
                out.append(e.expr)
        if isinstance(e.ty, IntType) and not isinstance(e, IntLit):
            out.append(IntLit(e.ty, 0))
            out.append(IntLit(e.ty, 1))
        elif isinstance(e.ty, BoolType) and not isinstance(e, BoolLit):
            out.append(BoolLit(True))
            out.append(BoolLit(False))
        return out

    for idx in range(len(best_prog.main_stmts)):
        if evals >= max_evals:
            break
        st = best_prog.main_stmts[idx]
        if isinstance(st, (LetStmt, AssignStmt)) and not isinstance(st.expr, VecNewExpr):
            for repl in simplify_expr_candidates(st.expr):
                cand = copy.deepcopy(best_prog)
                target_st = cand.main_stmts[idx]
                assert isinstance(target_st, (LetStmt, AssignStmt))
                target_st.expr = copy.deepcopy(repl)
                res = test_cand(cand)
                if res is not None:
                    best_prog, best_outcome = cand, res
                    break

    # Pass 6: Drop `use std.math` if no longer required
    if best_prog.uses_math and evals < max_evals:
        cand = copy.deepcopy(best_prog)
        cand.uses_math = False
        res = test_cand(cand)
        if res is not None:
            best_prog, best_outcome = cand, res

    return best_prog, best_outcome


# =============================================================================
# 8. Worker Entry Point for ProcessPoolExecutor
# =============================================================================

def _run_one_case(args: Tuple[int, str, str, bool]) -> CaseOutcome:
    seed, mode, grace_bin, do_shrink = args
    prog = generate_program(seed, mode)
    outcome = evaluate_program_diff(prog, grace_bin)
    if outcome.status != "PASS" and do_shrink and outcome.status != "ORACLE_ERROR":
        shrunk_prog, shrunk_out = shrink_program(prog, outcome, grace_bin)
        outcome.shrunk_src = emit_grace(shrunk_prog)
        outcome.shrunk_detail = shrunk_out.detail
    return outcome


# =============================================================================
# 9. Crypto & Hash Differential Audit (--crypto-audit)
# =============================================================================

# Pure-Python reference oracles for non-hashlib primitives (CRC-32C, FNV-1a, SipHash-1-3, WyHash, Poly1305, ChaCha20)

def _py_fnv1a_64(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h = ((h ^ b) * 0x00000100000001B3) & 0xFFFFFFFFFFFFFFFF
    return to_i64_bits(h)


def _make_crc32c_table() -> List[int]:
    tbl = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ (0x82F63B78 if (c & 1) else 0)
        tbl.append(c)
    return tbl


_CRC32C_TABLE = _make_crc32c_table()


def _py_crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc = _CRC32C_TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF


def _rotl64(x: int, b: int) -> int:
    x &= 0xFFFFFFFFFFFFFFFF
    return ((x << b) | (x >> (64 - b))) & 0xFFFFFFFFFFFFFFFF


def _py_siphash13(data: bytes, k0: int, k1: int) -> int:
    k0 &= 0xFFFFFFFFFFFFFFFF
    k1 &= 0xFFFFFFFFFFFFFFFF
    v0 = 0x736F6D6570736575 ^ k0
    v1 = 0x646F72616E646F6D ^ k1
    v2 = 0x6C7967656E657261 ^ k0
    v3 = 0x7465646279746573 ^ k1

    def sipround() -> None:
        nonlocal v0, v1, v2, v3
        v0 = (v0 + v1) & 0xFFFFFFFFFFFFFFFF
        v1 = _rotl64(v1, 13) ^ v0
        v0 = _rotl64(v0, 32)
        v2 = (v2 + v3) & 0xFFFFFFFFFFFFFFFF
        v3 = _rotl64(v3, 16) ^ v2
        v0 = (v0 + v3) & 0xFFFFFFFFFFFFFFFF
        v3 = _rotl64(v3, 21) ^ v0
        v2 = (v2 + v1) & 0xFFFFFFFFFFFFFFFF
        v1 = _rotl64(v1, 17) ^ v2
        v2 = _rotl64(v2, 32)

    n = len(data)
    end = n & ~7
    for pos in range(0, end, 8):
        m = int.from_bytes(data[pos : pos + 8], "little")
        v3 ^= m
        sipround()
        v0 ^= m

    b = (n & 0xFF) << 56
    rem = n & 7
    for j in range(rem):
        b |= data[end + j] << (8 * j)
    v3 ^= b
    sipround()
    v0 ^= b

    v2 ^= 0xFF
    for _ in range(3):
        sipround()
    return to_i64_bits(v0 ^ v1 ^ v2 ^ v3)


def _py_wyhash(data: bytes, seed0: int) -> int:
    S0 = 0xA0761D6478BD642F
    S1 = 0xE7037ED1A0B428DB
    S2 = 0x8EBC6AF09C88C6E3
    S3 = 0x589965CC75374CC3

    def wymum(a: int, b: int) -> int:
        p = (a & 0xFFFFFFFFFFFFFFFF) * (b & 0xFFFFFFFFFFFFFFFF)
        return ((p & 0xFFFFFFFFFFFFFFFF) ^ (p >> 64)) & 0xFFFFFFFFFFFFFFFF

    def r4(off: int) -> int:
        return int.from_bytes(data[off : off + 4], "little")

    def r8(off: int) -> int:
        return int.from_bytes(data[off : off + 8], "little")

    n = len(data)
    seed = (seed0 & 0xFFFFFFFFFFFFFFFF) ^ wymum((seed0 & 0xFFFFFFFFFFFFFFFF) ^ S0, S1)
    a = 0
    b = 0
    if n <= 16:
        if n >= 4:
            mid = (n >> 3) << 2
            a = ((r4(0) << 32) | r4(mid)) & 0xFFFFFFFFFFFFFFFF
            b = ((r4(n - 4) << 32) | r4(n - 4 - mid)) & 0xFFFFFFFFFFFFFFFF
        elif n > 0:
            a = (data[0] << 16) | (data[n >> 1] << 8) | data[n - 1]
            b = 0
    else:
        p = 0
        i = n
        if i > 48:
            see1 = seed
            see2 = seed
            while i > 48:
                seed = wymum(r8(p) ^ S1, r8(p + 8) ^ seed)
                see1 = wymum(r8(p + 16) ^ S2, r8(p + 24) ^ see1)
                see2 = wymum(r8(p + 32) ^ S3, r8(p + 40) ^ see2)
                p += 48
                i -= 48
            seed = seed ^ see1 ^ see2
        while i > 16:
            seed = wymum(r8(p) ^ S1, r8(p + 8) ^ seed)
            i -= 16
            p += 16
        a = r8(p + i - 16)
        b = r8(p + i - 8)
    return to_i64_bits(wymum(S1 ^ n, wymum(a ^ S1, b ^ seed)))


def _py_poly1305(key32: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key32[:16], "little")
    r &= 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        chunk = msg[i : i + 16]
        n = int.from_bytes(chunk + b"\x01", "little")
        acc = ((acc + n) * r) % p
    acc = (acc + s) & ((1 << 128) - 1)
    return acc.to_bytes(16, "little")


def _py_chacha20_block(key32: bytes, nonce12: bytes, counter: int) -> bytes:
    def rotl32(v: int, c: int) -> int:
        v &= 0xFFFFFFFF
        return ((v << c) | (v >> (32 - c))) & 0xFFFFFFFF

    def qr(st: List[int], a: int, b: int, c: int, d: int) -> None:
        st[a] = (st[a] + st[b]) & 0xFFFFFFFF; st[d] = rotl32(st[d] ^ st[a], 16)
        st[c] = (st[c] + st[d]) & 0xFFFFFFFF; st[b] = rotl32(st[b] ^ st[c], 12)
        st[a] = (st[a] + st[b]) & 0xFFFFFFFF; st[d] = rotl32(st[d] ^ st[a], 8)
        st[c] = (st[c] + st[d]) & 0xFFFFFFFF; st[b] = rotl32(st[b] ^ st[c], 7)

    init = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    init.extend(struct.unpack("<8I", key32))
    init.append(counter & 0xFFFFFFFF)
    init.extend(struct.unpack("<3I", nonce12))
    w = list(init)
    for _ in range(10):
        qr(w, 0, 4, 8, 12); qr(w, 1, 5, 9, 13); qr(w, 2, 6, 10, 14); qr(w, 3, 7, 11, 15)
        qr(w, 0, 5, 10, 15); qr(w, 1, 6, 11, 12); qr(w, 2, 7, 8, 13); qr(w, 3, 4, 9, 14)
    out = [(w[i] + init[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def _py_chacha20_poly1305_seal(key32: bytes, nonce12: bytes, aad: bytes, pt: bytes) -> bytes:
    otk = _py_chacha20_block(key32, nonce12, 0)[:32]
    ct = bytearray(len(pt))
    blk_idx = 1
    for off in range(0, len(pt), 64):
        ks = _py_chacha20_block(key32, nonce12, blk_idx)
        blk_idx += 1
        chunk = pt[off : off + 64]
        for j, b in enumerate(chunk):
            ct[off + j] = b ^ ks[j]
    pad_a = b"\x00" * ((16 - (len(aad) % 16)) % 16)
    pad_c = b"\x00" * ((16 - (len(ct) % 16)) % 16)
    mac_in = aad + pad_a + bytes(ct) + pad_c + struct.pack("<QQ", len(aad), len(ct))
    tag = _py_poly1305(otk, mac_in)
    return bytes(ct) + tag


def _py_hkdf(hash_fn: Any, hash_len: int, salt: bytes, ikm: bytes, info: bytes, out_len: int) -> bytes:
    real_salt = salt if len(salt) > 0 else (b"\x00" * hash_len)
    prk = hmac.new(real_salt, ikm, hash_fn).digest()
    out = bytearray()
    prev = b""
    counter = 1
    while len(out) < out_len:
        prev = hmac.new(prk, prev + info + bytes([counter]), hash_fn).digest()
        out.extend(prev)
        counter += 1
    return bytes(out[:out_len])


_CRYPTO_AUDIT_GRACE_SRC = r'''
use std.fs
use std.sys
use std.enc
use std.str
use std.crypto
use std.crypto_pure
use std.crypto_pure.{Sha256, Sha512, Blake3}
use std.hash

fn slice_bytes(src: Bytes, off: i64, n: i64) -> Bytes {
    var out = Bytes.with_capacity(n)
    if n > 0 { out.push_bytes_slice(src, off, n) }
    out
}

fn main() -> i64 with fs.Read {
    let path = sys.arg(1)
    let blob = fs.read_bytes(path)
    let n_cases = blob.read_u32_le(0)
    var pos: i64 = 4
    var i: i64 = 0
    while i < n_cases {
        let msg_len = blob.read_u32_le(pos); pos += 4
        let msg = slice_bytes(blob, pos, msg_len); pos += msg_len

        let key_len = blob.read_u32_le(pos); pos += 4
        let key = slice_bytes(blob, pos, key_len); pos += key_len

        let aad_len = blob.read_u32_le(pos); pos += 4
        let aad = slice_bytes(blob, pos, aad_len); pos += aad_len

        let k32 = slice_bytes(blob, pos, 32); pos += 32
        let k16 = slice_bytes(blob, pos, 16); pos += 16
        let nonce12 = slice_bytes(blob, pos, 12); pos += 12

        let wy_seed = blob.read_u64_le(pos); pos += 8
        let sip_k0 = blob.read_u64_le(pos); pos += 8
        let sip_k1 = blob.read_u64_le(pos); pos += 8

        // 1. One-shot hashes (std.crypto & std.crypto_pure)
        let h_sha1   = enc.hex_encode_bytes(crypto.sha1_raw(msg))
        let h_sha256 = crypto.sha256_bytes(msg)
        let h_sha384 = crypto.sha384_bytes(msg)
        let h_sha512 = crypto.sha512_bytes(msg)
        let h_md5    = crypto.md5_bytes(msg)
        let h_b2b    = enc.hex_encode_bytes(crypto_pure.blake2b_raw(msg, 64))
        let h_b3     = crypto_pure.blake3_bytes(msg)

        // 2. Streaming Sha256 / Sha384 / Sha512 / Blake3 with jagged chunk sizes
        var s256 = Sha256.new()
        var s384 = Sha512.new_384()
        var s512 = Sha512.new()
        var sb3  = Blake3.new()
        var off: i64 = 0
        var step: i64 = 1
        while off < msg_len {
            let rem = msg_len - off
            let take_n = if rem < step { rem } else { step }
            s256.update_slice(msg, off, take_n)
            s384.update_slice(msg, off, take_n)
            s512.update_slice(msg, off, take_n)
            sb3.update_slice(msg, off, take_n)
            off += take_n
            step = ((step * 13) % 131) + 1
        }
        let st_sha256 = s256.finalize_hex()
        let st_sha384 = s384.finalize_hex()
        let st_sha512 = s512.finalize_hex()
        let st_b3     = sb3.finalize_hex()

        // 3. HMAC-SHA256 / SHA384 / SHA512
        let hm256 = enc.hex_encode_bytes(crypto.hmac_sha256_raw(key, msg))
        let hm384 = enc.hex_encode_bytes(crypto.hmac_sha384_raw(key, msg))
        let hm512 = enc.hex_encode_bytes(crypto.hmac_sha512_raw(key, msg))

        // 4. HKDF-SHA256 & HKDF-SHA384
        let prk256 = crypto.hkdf_extract(32, key, msg)
        let okm256 = enc.hex_encode_bytes(crypto.hkdf_expand(32, prk256, aad, 42))
        let prk384 = crypto.hkdf_extract(48, key, msg)
        let okm384 = enc.hex_encode_bytes(crypto.hkdf_expand(48, prk384, aad, 60))

        // 5. Poly1305 & ChaCha20-Poly1305 AEAD + open roundtrip
        let poly_hex = enc.hex_encode_bytes(crypto.poly1305_mac(k32, msg))
        let cc_ct = crypto.chacha20_poly1305_seal(k32, nonce12, aad, msg)
        let cc_ct_hex = enc.hex_encode_bytes(cc_ct)
        var cc_pt = Bytes.zeroed(msg_len)
        let cc_ok = crypto.chacha20_poly1305_open_into(k32, nonce12, aad, cc_ct, mut cc_pt)
        let cc_eq = cc_ok && crypto.ct_eq_bytes(cc_pt, msg)

        // 6. AES-128-GCM & AES-256-GCM seal + open + tamper check
        let aes128_ct = crypto.aes_gcm_seal(k16, nonce12, aad, msg)
        var aes128_pt = Bytes.zeroed(msg_len)
        let aes128_ok = crypto.aes_gcm_open_into(k16, nonce12, aad, aes128_ct, mut aes128_pt)
        let aes128_eq = aes128_ok && crypto.ct_eq_bytes(aes128_pt, msg)
        var aes128_bad = slice_bytes(aes128_ct, 0, aes128_ct.len())
        aes128_bad[aes128_bad.len() - 1] = aes128_bad[aes128_bad.len() - 1] ^ 1
        var aes128_tmp = Bytes.zeroed(msg_len)
        let aes128_rej = !crypto.aes_gcm_open_into(k16, nonce12, aad, aes128_bad, mut aes128_tmp)

        let aes256_ct = crypto.aes_gcm_seal(k32, nonce12, aad, msg)
        var aes256_pt = Bytes.zeroed(msg_len)
        let aes256_ok = crypto.aes_gcm_open_into(k32, nonce12, aad, aes256_ct, mut aes256_pt)
        let aes256_eq = aes256_ok && crypto.ct_eq_bytes(aes256_pt, msg)
        let aes256_tag = enc.hex_encode_bytes(slice_bytes(aes256_ct, aes256_ct.len() - 16, 16))

        // 7. PBKDF2-HMAC-SHA256 (selected lengths to stay fast)
        let pbkdf_hex = if i < 12 {
            enc.hex_encode_bytes(crypto.pbkdf2_hmac_sha256(key, aad, 7, 32))
        } else {
            "skip"
        }

        // 8. Non-cryptographic std.hash
        let h_fnv = hash.fnv1a_bytes(msg)
        let h_crc = hash.crc32c_bytes(msg)
        let h_sip = hash.siphash13_bytes(msg, sip_k0, sip_k1)
        let h_wy  = hash.wyhash_bytes(msg, wy_seed)

        var sb = StringBuilder.with_capacity(1024)
        sb.push_i64(i); sb.push_str("|")
        sb.push_str(h_sha1); sb.push_str("|")
        sb.push_str(h_sha256); sb.push_str("|")
        sb.push_str(st_sha256); sb.push_str("|")
        sb.push_str(h_sha384); sb.push_str("|")
        sb.push_str(st_sha384); sb.push_str("|")
        sb.push_str(h_sha512); sb.push_str("|")
        sb.push_str(st_sha512); sb.push_str("|")
        sb.push_str(h_md5); sb.push_str("|")
        sb.push_str(h_b2b); sb.push_str("|")
        sb.push_str(h_b3); sb.push_str("|")
        sb.push_str(st_b3); sb.push_str("|")
        sb.push_str(hm256); sb.push_str("|")
        sb.push_str(hm384); sb.push_str("|")
        sb.push_str(hm512); sb.push_str("|")
        sb.push_str(okm256); sb.push_str("|")
        sb.push_str(okm384); sb.push_str("|")
        sb.push_str(poly_hex); sb.push_str("|")
        sb.push_str(cc_ct_hex); sb.push_str("|")
        sb.push_i64(if cc_eq { 1 } else { 0 }); sb.push_str("|")
        sb.push_i64(if aes128_eq && aes128_rej && aes256_eq { 1 } else { 0 }); sb.push_str("|")
        sb.push_str(aes256_tag); sb.push_str("|")
        sb.push_str(pbkdf_hex); sb.push_str("|")
        sb.push_i64(h_fnv); sb.push_str("|")
        sb.push_i64(h_crc); sb.push_str("|")
        sb.push_i64(h_sip); sb.push_str("|")
        sb.push_i64(h_wy)
        println(sb.finish())
        i += 1
    }
    0
}
'''


def run_crypto_audit(grace_bin: str, seed: int, save_dir: Optional[str] = None) -> int:
    rng = random.Random(seed)

    # Boundary-focused + randomized payload lengths spanning 0..4096 bytes
    boundary_lens = [
        0, 1, 2, 3, 4, 7, 8, 15, 16, 17, 31, 32, 33,
        54, 55, 56, 57, 63, 64, 65,
        111, 112, 118, 119, 120, 127, 128, 129,
        255, 256, 511, 512, 1023, 1024, 1025, 2047, 2048, 3072, 4095, 4096,
    ]
    rand_lens = [rng.randint(0, 4096) for _ in range(40)]
    all_lens = boundary_lens + rand_lens
    key_lens_pool = [0, 1, 7, 16, 32, 63, 64, 65, 127, 128, 129, 200]
    aad_lens_pool = [0, 1, 15, 16, 17, 48, 65]

    cases = []
    blob = bytearray(struct.pack("<I", len(all_lens)))
    for idx, mlen in enumerate(all_lens):
        msg = rng.randbytes(mlen)
        klen = key_lens_pool[idx % len(key_lens_pool)] if idx < len(key_lens_pool) else rng.randint(0, 200)
        key = rng.randbytes(klen)
        alen = aad_lens_pool[idx % len(aad_lens_pool)] if idx < len(aad_lens_pool) else rng.randint(0, 96)
        aad = rng.randbytes(alen)
        k32 = rng.randbytes(32)
        k16 = rng.randbytes(16)
        nonce12 = rng.randbytes(12)
        wy_seed = rng.getrandbits(64)
        sip_k0 = rng.getrandbits(64)
        sip_k1 = rng.getrandbits(64)

        cases.append((idx, msg, key, aad, k32, k16, nonce12, wy_seed, sip_k0, sip_k1))
        blob.extend(struct.pack("<I", len(msg)))
        blob.extend(msg)
        blob.extend(struct.pack("<I", len(key)))
        blob.extend(key)
        blob.extend(struct.pack("<I", len(aad)))
        blob.extend(aad)
        blob.extend(k32)
        blob.extend(k16)
        blob.extend(nonce12)
        blob.extend(struct.pack("<QQQ", wy_seed, sip_k0, sip_k1))

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="grace_crypto_audit_") as td:
        src_path = os.path.join(td, "crypto_audit.grace")
        blob_path = os.path.join(td, "payloads.bin")
        with open(src_path, "w", encoding="utf-8") as f:
            f.write(_CRYPTO_AUDIT_GRACE_SRC)
        with open(blob_path, "wb") as f:
            f.write(blob)

        env = os.environ.copy()
        env["GRACE_NO_CACHE"] = "1"
        outputs: Dict[str, List[str]] = {}
        for label, flag in [("-O0", "-O0"), ("--release", "--release")]:
            bin_path = os.path.join(td, f"audit_{label.strip('-')}")
            comp = subprocess.run([grace_bin, "build", src_path, flag, "-o", bin_path], capture_output=True, text=True, timeout=60, env=env)
            if comp.returncode != 0:
                print(f"[CRYPTO-AUDIT FAIL] build {label} failed (rc={comp.returncode}):\n{comp.stderr}\n{comp.stdout}")
                return 1
            run = subprocess.run([bin_path, blob_path], capture_output=True, text=True, timeout=60)
            if run.returncode != 0:
                print(f"[CRYPTO-AUDIT FAIL] run {label} failed (rc={run.returncode}):\n{run.stderr}")
                return 1
            outputs[label] = run.stdout.splitlines()

    o0_lines = outputs["-O0"]
    o3_lines = outputs["--release"]
    if len(o0_lines) != len(cases) or len(o3_lines) != len(cases):
        print(f"[CRYPTO-AUDIT FAIL] line count mismatch: expected {len(cases)}, -O0={len(o0_lines)}, --release={len(o3_lines)}")
        return 1

    failures: List[str] = []
    checks_passed = 0

    for idx, msg, key, aad, k32, k16, nonce12, wy_seed, sip_k0, sip_k1 in cases:
        if o0_lines[idx] != o3_lines[idx]:
            failures.append(f"case#{idx} (len={len(msg)}): -O0 != --release!\n  -O0: {o0_lines[idx][:160]}\n  -O3: {o3_lines[idx][:160]}")

        parts = o3_lines[idx].split("|")
        if len(parts) != 27:
            failures.append(f"case#{idx}: unexpected field count {len(parts)}")
            continue

        (
            _ci, g_sha1, g_sha256, g_st256, g_sha384, g_st384, g_sha512, g_st512,
            g_md5, g_b2b, g_b3, g_stb3, g_hm256, g_hm384, g_hm512,
            g_okm256, g_okm384, g_poly, g_cc_ct, g_cc_ok, g_aes_ok, _g_aes_tag,
            g_pbkdf, g_fnv, g_crc, g_sip, g_wy,
        ) = parts

        expected_checks = [
            ("sha1", g_sha1, hashlib.sha1(msg).hexdigest()),
            ("sha256", g_sha256, hashlib.sha256(msg).hexdigest()),
            ("sha256_stream", g_st256, hashlib.sha256(msg).hexdigest()),
            ("sha384", g_sha384, hashlib.sha384(msg).hexdigest()),
            ("sha384_stream", g_st384, hashlib.sha384(msg).hexdigest()),
            ("sha512", g_sha512, hashlib.sha512(msg).hexdigest()),
            ("sha512_stream", g_st512, hashlib.sha512(msg).hexdigest()),
            ("md5", g_md5, hashlib.md5(msg).hexdigest()),
            ("blake2b_64", g_b2b, hashlib.blake2b(msg, digest_size=64).hexdigest()),
            ("blake3_stream_eq", g_stb3, g_b3),
            ("hmac_sha256", g_hm256, hmac.new(key, msg, hashlib.sha256).hexdigest()),
            ("hmac_sha384", g_hm384, hmac.new(key, msg, hashlib.sha384).hexdigest()),
            ("hmac_sha512", g_hm512, hmac.new(key, msg, hashlib.sha512).hexdigest()),
            ("hkdf_sha256", g_okm256, _py_hkdf(hashlib.sha256, 32, key, msg, aad, 42).hex()),
            ("hkdf_sha384", g_okm384, _py_hkdf(hashlib.sha384, 48, key, msg, aad, 60).hex()),
            ("poly1305", g_poly, _py_poly1305(k32, msg).hex()),
            ("chacha20_poly1305_seal", g_cc_ct, _py_chacha20_poly1305_seal(k32, nonce12, aad, msg).hex()),
            ("chacha20_poly1305_open", g_cc_ok, "1"),
            ("aes_128_256_gcm_roundtrip_tamper", g_aes_ok, "1"),
            ("fnv1a", g_fnv, str(_py_fnv1a_64(msg))),
            ("crc32c", g_crc, str(_py_crc32c(msg))),
            ("siphash13", g_sip, str(_py_siphash13(msg, sip_k0, sip_k1))),
            ("wyhash", g_wy, str(_py_wyhash(msg, wy_seed))),
        ]
        if idx < 12:
            expected_checks.append(
                ("pbkdf2_hmac_sha256", g_pbkdf, hashlib.pbkdf2_hmac("sha256", key, aad, 7, dklen=32).hex())
            )

        for name, got, exp in expected_checks:
            if got != exp:
                failures.append(
                    f"case#{idx} (msg_len={len(msg)}, key_len={len(key)}, aad_len={len(aad)}) "
                    f"{name} mismatch:\n  grace   ={got}\n  expected={exp}"
                )
            else:
                checks_passed += 1

    dt = time.perf_counter() - t0
    if failures:
        print(f"[CRYPTO-AUDIT FAIL] {len(failures)} mismatches out of {checks_passed + len(failures)} checks ({len(cases)} payloads 0..4096B, {dt:.2f}s)")
        for fmsg in failures[:20]:
            print("  " + fmsg)
        if save_dir:
            os.makedirs(save_dir, exist_ok=True)
            with open(os.path.join(save_dir, "crypto_audit_failures.txt"), "w", encoding="utf-8") as fp:
                fp.write("\n\n".join(failures) + "\n")
        return 1

    print(
        f"[CRYPTO-AUDIT PASS] {len(cases)} randomized payloads (lengths 0..4096B, including all block/chunk boundaries) | "
        f"{checks_passed}/{checks_passed} checks passed across -O0, --release, and Python oracles "
        f"(SHA-1, SHA-256/384/512 + streaming, MD5, BLAKE2b, BLAKE3, HMAC-256/384/512, HKDF-256/384, "
        f"PBKDF2, Poly1305, ChaCha20-Poly1305, AES-128/256-GCM, FNV-1a, CRC-32C, SipHash-1-3, WyHash) in {dt:.2f}s"
    )
    return 0


# =============================================================================
# 10. Regression Seeds & CLI Entry Point
# =============================================================================

# Curated regression seeds reproducing real compiler bugs discovered in Grace v0.3.4:
#   (seed, mode, short_description)
REGRESSION_SEEDS: List[Tuple[int, str, str]] = [
    (320, "all", "x64_regalloc/x64_isel MOP_LEA constant base dead-register clobber at -O2/-O3"),
    (174, "all", "x64_isel emit_jtab_dispatch clobbers loop-invariant switch key -> SIGSEGV at -O2/-O3"),
    (551, "all", "x64_isel jump-table loop-invariant key clobber -> SIGSEGV at -O2/-O3"),
    (99, "all", "mir_lower ml_infer_expr_ftag drops u32/u64 ftag on tuple projection tup.1"),
    (1096, "opt", "mir_lower tuple destructuring drops u64 ftag -> signed division"),
    (1046, "narrow", "mir_lower ml_infer_expr_ftag missing NK_MATCH -> signed div on u64 match"),
    (1095, "arith", "mir_lower NK_BLOCK drops u64 ftag after scope exit -> signed comparison"),
]


def _save_failure(save_dir: str, out: CaseOutcome) -> str:
    os.makedirs(save_dir, exist_ok=True)
    stem = f"fail_seed{out.seed}_{out.mode}_{out.status.lower()}"
    src_file = os.path.join(save_dir, f"{stem}.grace")
    diff_file = os.path.join(save_dir, f"{stem}.diff.txt")
    with open(src_file, "w", encoding="utf-8") as f:
        f.write(out.shrunk_src if out.shrunk_src is not None else out.grace_src)
    if out.shrunk_src is not None:
        orig_file = os.path.join(save_dir, f"{stem}.orig.grace")
        with open(orig_file, "w", encoding="utf-8") as f:
            f.write(out.grace_src)
    with open(diff_file, "w", encoding="utf-8") as f:
        f.write(f"seed: {out.seed}\nmode: {out.mode}\nstatus: {out.status}\n")
        f.write(f"checked_arith_ran: {out.checked_ran}\n\n")
        f.write("=== DETAIL ===\n")
        f.write((out.shrunk_detail if out.shrunk_detail else out.detail) + "\n\n")
        if out.py_out or out.o0_out or out.o3_out:
            f.write("=== UNIFIED DIFF (python vs -O0) ===\n")
            f.writelines(difflib.unified_diff(
                out.py_out.splitlines(True), out.o0_out.splitlines(True), "python", "grace-O0"
            ))
            f.write("\n=== UNIFIED DIFF (-O0 vs --release) ===\n")
            f.writelines(difflib.unified_diff(
                out.o0_out.splitlines(True), out.o3_out.splitlines(True), "grace-O0", "grace-release"
            ))
    return src_file


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Blood-style Differential Fuzzer & Compiler Verification Tool for Grace",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    ap.add_argument("--grace", default="./build/grace", help="Path to Grace compiler binary")
    ap.add_argument("--count", type=int, default=50, help="Number of random programs to fuzz")
    ap.add_argument("--seed", type=int, default=42, help="Base deterministic PRNG seed")
    ap.add_argument("--jobs", type=int, default=1, help="Parallel worker processes")
    ap.add_argument("--mode", choices=MODES, default="all", help="Generator focus mode")
    ap.add_argument("--shrink", action="store_true", help="Automatically shrink failing ASTs to minimal reproducers")
    ap.add_argument("--save-failures", metavar="DIR", default=None, help="Directory to save failing .grace + diff files")
    ap.add_argument("--crypto-audit", action="store_true", help="Audit std.crypto/std.crypto_pure/std.hash against Python oracles (0..4096B)")
    ap.add_argument("--proofs", action="store_true", help="Fuzz the static prover instead (proof_fuzz.py): kept checks vs removed checks")
    ap.add_argument("--regression-seeds", action="store_true", help="Run built-in regression seeds")
    ap.add_argument("--verbose", "-v", action="store_true", help="Print per-case status")
    args = ap.parse_args(argv)

    grace_bin = os.path.abspath(args.grace)
    if not os.path.isfile(grace_bin):
        print(f"error: Grace binary not found at {grace_bin} (run `sh bootstrap/build.sh` first)", file=sys.stderr)
        return 2

    if args.proofs:
        import proof_fuzz
        sub = ["--grace", grace_bin, "--count", str(args.count), "--seed", str(args.seed), "--jobs", str(args.jobs)]
        if args.save_failures:
            sub += ["--save-failures", args.save_failures]
        return proof_fuzz.main(sub)

    if args.crypto_audit:
        return run_crypto_audit(grace_bin, args.seed, args.save_failures)

    if args.regression_seeds:
        if not REGRESSION_SEEDS:
            print("[REGRESSION] No regression seeds recorded.")
            return 0
        print(f"[REGRESSION] Running {len(REGRESSION_SEEDS)} curated regression seeds...")
        work = [(s, m, grace_bin, args.shrink) for s, m, _desc in REGRESSION_SEEDS]
        reg_notes = {(s, m): desc for s, m, desc in REGRESSION_SEEDS}
    else:
        work = [(args.seed + i, args.mode, grace_bin, args.shrink) for i in range(args.count)]
        reg_notes = {}

    t0 = time.perf_counter()
    passed = 0
    checked_passed = 0
    failures: List[CaseOutcome] = []

    if args.jobs <= 1:
        results_iter = map(_run_one_case, work)
        for idx, out in enumerate(results_iter, 1):
            if out.status == "PASS":
                passed += 1
                if out.checked_ran:
                    checked_passed += 1
                if args.verbose:
                    chk_tag = " [+checked]" if out.checked_ran else ""
                    print(f"  [{idx}/{len(work)}] seed={out.seed} PASS{chk_tag} ({out.compile_ms:.0f}ms)")
            else:
                failures.append(out)
                saved = _save_failure(args.save_failures, out) if args.save_failures else None
                save_note = f" -> saved {saved}" if saved else ""
                reg_note = f" ({reg_notes[(out.seed, out.mode)]})" if (out.seed, out.mode) in reg_notes else ""
                print(f"  [{idx}/{len(work)}] seed={out.seed} mode={out.mode} FAIL [{out.status}]{reg_note}{save_note}")
                print(out.shrunk_detail if out.shrunk_detail else out.detail)
    else:
        with concurrent.futures.ProcessPoolExecutor(max_workers=args.jobs) as ex:
            futs = [ex.submit(_run_one_case, item) for item in work]
            for idx, fut in enumerate(concurrent.futures.as_completed(futs), 1):
                out = fut.result()
                if out.status == "PASS":
                    passed += 1
                    if out.checked_ran:
                        checked_passed += 1
                    if args.verbose:
                        chk_tag = " [+checked]" if out.checked_ran else ""
                        print(f"  [{idx}/{len(work)}] seed={out.seed} PASS{chk_tag} ({out.compile_ms:.0f}ms)")
                else:
                    failures.append(out)
                    saved = _save_failure(args.save_failures, out) if args.save_failures else None
                    save_note = f" -> saved {saved}" if saved else ""
                    reg_note = f" ({reg_notes[(out.seed, out.mode)]})" if (out.seed, out.mode) in reg_notes else ""
                    print(f"  [{idx}/{len(work)}] seed={out.seed} mode={out.mode} FAIL [{out.status}]{reg_note}{save_note}")
                    print(out.shrunk_detail if out.shrunk_detail else out.detail)

    elapsed = time.perf_counter() - t0
    rate = len(work) / elapsed if elapsed > 0 else 0.0
    print(
        f"\n[DIFF-FUZZ {'PASS' if not failures else 'FAIL'}] "
        f"{passed}/{len(work)} passed ({checked_passed} also verified with --checked-arith) | "
        f"{len(failures)} failed | mode={args.mode} seed={args.seed} jobs={args.jobs} | "
        f"{elapsed:.2f}s ({rate:.1f} prog/s)"
    )

    if failures:
        by_kind: Dict[str, List[int]] = {}
        for f in failures:
            by_kind.setdefault(f.status, []).append(f.seed)
        print("Failure breakdown:")
        for k, seeds in sorted(by_kind.items()):
            print(f"  {k}: {len(seeds)} (seeds: {sorted(seeds)[:15]})")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
