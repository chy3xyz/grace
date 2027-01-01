//! Grace Pure-Grace SIMD Approximate Nearest Neighbor & Vector Search Engine (`std.ann`).
//!
//! Zero C runtime, zero Python, zero GC — 100% pure Grace compiled directly to
//! AVX2+FMA (`vfmadd231ps`, `vpmaddwd`) and ARM64 NEON (`fmla`, `sdot`) with
//! DBM-elided bounds checks and `@packed` cache-line structs:
//! - **SIMD Distance Kernels**: 4x-unrolled `f32x8` FMA dot product, L2², cosine, L2 normalize,
//!   SQ8 symmetric int8 (`u8x32.dot_i8`), and 1-bit binary POPCNT Hamming.
//! - **`HnswIndex`**: Flat-arena Hierarchical Navigable Small World graph with Algorithm-4
//!   diversity pruning, hardware prefetching, zero-allocation epoch-stamped search, and `.gann` I/O.
//! - **`IvfPqIndex`**: Inverted File + Residual Product Quantization (`16x–64x` compression)
//!   with k-means++ training, CSR contiguous inverted lists, L1-hot ADC LUT scan, and `.gann` I/O.

use std.math
use std.bits
use std.hint
use std.simd.{f32x8, f32x16, u8x16, u8x32}

/// Squared Euclidean distance (`sum((a_i - b_i)^2)`).
pub const METRIC_L2: i64     = 0
/// Cosine distance (`1.0 - dot(a, b) / (||a|| * ||b||)`).
pub const METRIC_COSINE: i64 = 1
/// Negative inner product (`-dot(a, b)`, so smaller = closer everywhere).
pub const METRIC_DOT: i64    = 2

/// Magic header for `.gann` serialized indexes (`"GANN"` little-endian).
pub const GANN_MAGIC: i64    = 0x4E4E4147
pub const GANN_KIND_HNSW: i64  = 1
pub const GANN_KIND_IVFPQ: i64 = 2

/// 8-byte `@packed` nearest-neighbor hit (8 hits per 64-byte CPU cache line).
@packed
pub struct SearchHit {
    pub id: u32,
    pub dist: f32,
}

/// 16-byte `@packed` HNSW node metadata (4 nodes per 64-byte CPU cache line).
@packed
pub struct HnswNodeMeta {
    pub level: u8,
    pub pad0: u8,
    pub pad1: u16,
    pub ext_id: u32,
    pub up_off: u32,
    pub reserved: u32,
}

/// 32-byte `@packed` binary index header for `.gann` persistence.
@packed
pub struct AnnFileHeader {
    pub magic: u32,
    pub version: u16,
    pub kind: u16,
    pub dim: u32,
    pub metric: u32,
    pub count: u32,
    pub param0: u32,
    pub param1: u32,
    pub reserved: u32,
}

// ---------------------------------------------------------------------------
// Portable Hardware SIMD Distance & Quantization Kernels (100% DBM-Elided)
// ---------------------------------------------------------------------------

@hot
fn dot_f32_off(a: Vec[f32], a_off: i64, b: Vec[f32], b_off: i64, dim: i64) -> f64 {
    if a_off < 0 || b_off < 0 || dim <= 0 { return 0.0 }
    let a_end = a_off + dim
    let b_end = b_off + dim
    if a_end > a.len() || b_end > b.len() { return 0.0 }
    hint.assume(a_end < 0x100000000000 && b_end < 0x100000000000)
    var pa = a_off
    var pb = b_off
    var acc0 = f32x16.zero()
    var acc1 = f32x16.zero()
    var acc2 = f32x16.zero()
    var acc3 = f32x16.zero()
    while pa + 64 <= a_end && pb + 64 <= b_end {
        acc0 = f32x16.load_vec(a, pa).fma(f32x16.load_vec(b, pb), acc0)
        acc1 = f32x16.load_vec(a, pa + 16).fma(f32x16.load_vec(b, pb + 16), acc1)
        acc2 = f32x16.load_vec(a, pa + 32).fma(f32x16.load_vec(b, pb + 32), acc2)
        acc3 = f32x16.load_vec(a, pa + 48).fma(f32x16.load_vec(b, pb + 48), acc3)
        pa += 64
        pb += 64
    }
    var acc = (acc0 + acc1) + (acc2 + acc3)
    if pa == a_end { return acc.reduce_add() }
    while pa + 16 <= a_end && pb + 16 <= b_end {
        acc = f32x16.load_vec(a, pa).fma(f32x16.load_vec(b, pb), acc)
        pa += 16
        pb += 16
    }
    var sum = acc.reduce_add()
    while pa + 8 <= a_end && pb + 8 <= b_end {
        sum += (f32x8.load_vec(a, pa) * f32x8.load_vec(b, pb)).reduce_add()
        pa += 8
        pb += 8
    }
    while pa < a_end && pb < b_end {
        sum += a[pa] * b[pb]
        pa += 1
        pb += 1
    }
    sum
}

/// 2x-unrolled `2x f32x16` (64 floats/iter, 4 YMM on AVX2 / 2 ZMM on AVX-512) FMA inner product (100% DBM-elided).
@hot
pub fn dot_f32(a: Vec[f32], a_off: i64, b: Vec[f32], b_off: i64, dim: i64) -> f64 {
    if hint.unlikely(a_off != 0 || b_off != 0) {
        return dot_f32_off(a, a_off, b, b_off, dim)
    }
    if hint.unlikely(dim <= 0 || dim > a.len() || dim > b.len()) { return 0.0 }
    hint.assume(dim < 0x100000000000)
    var i: i64 = 0
    var acc0 = f32x16.zero()
    var acc1 = f32x16.zero()
    var acc2 = f32x16.zero()
    var acc3 = f32x16.zero()
    while i + 64 <= dim {
        acc0 = f32x16.load_vec(a, i).fma(f32x16.load_vec(b, i), acc0)
        acc1 = f32x16.load_vec(a, i + 16).fma(f32x16.load_vec(b, i + 16), acc1)
        acc2 = f32x16.load_vec(a, i + 32).fma(f32x16.load_vec(b, i + 32), acc2)
        acc3 = f32x16.load_vec(a, i + 48).fma(f32x16.load_vec(b, i + 48), acc3)
        i += 64
    }
    var acc = (acc0 + acc1) + (acc2 + acc3)
    if hint.likely(i == dim) { return acc.reduce_add() }
    while i + 16 <= dim {
        acc = f32x16.load_vec(a, i).fma(f32x16.load_vec(b, i), acc)
        i += 16
    }
    var sum = acc.reduce_add()
    while i + 8 <= dim {
        sum += (f32x8.load_vec(a, i) * f32x8.load_vec(b, i)).reduce_add()
        i += 8
    }
    while i < dim {
        sum += a[i] * b[i]
        i += 1
    }
    sum
}

@hot
fn l2_sq_f32_off(a: Vec[f32], a_off: i64, b: Vec[f32], b_off: i64, dim: i64) -> f64 {
    if a_off < 0 || b_off < 0 || dim <= 0 { return 0.0 }
    let a_end = a_off + dim
    let b_end = b_off + dim
    if a_end > a.len() || b_end > b.len() { return 0.0 }
    hint.assume(a_end < 0x100000000000 && b_end < 0x100000000000)
    var pa = a_off
    var pb = b_off
    var acc0 = f32x16.zero()
    var acc1 = f32x16.zero()
    var acc2 = f32x16.zero()
    var acc3 = f32x16.zero()
    while pa + 64 <= a_end && pb + 64 <= b_end {
        let d0 = f32x16.load_vec(a, pa) - f32x16.load_vec(b, pb)
        acc0 = d0.fma(d0, acc0)
        let d1 = f32x16.load_vec(a, pa + 16) - f32x16.load_vec(b, pb + 16)
        acc1 = d1.fma(d1, acc1)
        let d2 = f32x16.load_vec(a, pa + 32) - f32x16.load_vec(b, pb + 32)
        acc2 = d2.fma(d2, acc2)
        let d3 = f32x16.load_vec(a, pa + 48) - f32x16.load_vec(b, pb + 48)
        acc3 = d3.fma(d3, acc3)
        pa += 64
        pb += 64
    }
    var acc = (acc0 + acc1) + (acc2 + acc3)
    if pa == a_end { return acc.reduce_add() }
    while pa + 16 <= a_end && pb + 16 <= b_end {
        let d = f32x16.load_vec(a, pa) - f32x16.load_vec(b, pb)
        acc = d.fma(d, acc)
        pa += 16
        pb += 16
    }
    var sum = acc.reduce_add()
    while pa + 8 <= a_end && pb + 8 <= b_end {
        let d = f32x8.load_vec(a, pa) - f32x8.load_vec(b, pb)
        sum += (d * d).reduce_add()
        pa += 8
        pb += 8
    }
    while pa < a_end && pb < b_end {
        let d = a[pa] - b[pb]
        sum += d * d
        pa += 1
        pb += 1
    }
    sum
}

/// 2x-unrolled `2x f32x16` (64 floats/iter, 4 YMM on AVX2 / 2 ZMM on AVX-512) FMA squared L2 distance (100% DBM-elided).
@hot
pub fn l2_sq_f32(a: Vec[f32], a_off: i64, b: Vec[f32], b_off: i64, dim: i64) -> f64 {
    if hint.unlikely(a_off != 0 || b_off != 0) {
        return l2_sq_f32_off(a, a_off, b, b_off, dim)
    }
    if hint.unlikely(dim <= 0 || dim > a.len() || dim > b.len()) { return 0.0 }
    hint.assume(dim < 0x100000000000)
    var i: i64 = 0
    var acc0 = f32x16.zero()
    var acc1 = f32x16.zero()
    while i + 64 <= dim {
        let d0 = f32x16.load_vec(a, i) - f32x16.load_vec(b, i)
        let d1 = f32x16.load_vec(a, i + 16) - f32x16.load_vec(b, i + 16)
        acc0 = d0.fma(d0, acc0)
        acc1 = d1.fma(d1, acc1)
        let d2 = f32x16.load_vec(a, i + 32) - f32x16.load_vec(b, i + 32)
        let d3 = f32x16.load_vec(a, i + 48) - f32x16.load_vec(b, i + 48)
        acc0 = d2.fma(d2, acc0)
        acc1 = d3.fma(d3, acc1)
        i += 64
    }
    var acc = acc0 + acc1
    if hint.likely(i == dim) { return acc.reduce_add() }
    while i + 16 <= dim {
        let d = f32x16.load_vec(a, i) - f32x16.load_vec(b, i)
        acc = d.fma(d, acc)
        i += 16
    }
    var sum = acc.reduce_add()
    while i + 8 <= dim {
        let d = f32x8.load_vec(a, i) - f32x8.load_vec(b, i)
        sum += (d * d).reduce_add()
        i += 8
    }
    while i < dim {
        let d = a[i] - b[i]
        sum += d * d
        i += 1
    }
    sum
}

/// Single-pass `f32x8` FMA cosine distance `1.0 - dot(a, b) / (||a|| * ||b||)`.
@hot
pub fn cosine_dist_f32(a: Vec[f32], a_off: i64, b: Vec[f32], b_off: i64, dim: i64) -> f64 {
    if a_off < 0 || b_off < 0 || dim <= 0 { return 1.0 }
    let a_end = a_off + dim
    let b_end = b_off + dim
    if a_end > a.len() || b_end > b.len() { return 1.0 }
    var pa = a_off
    var pb = b_off
    var vdot = f32x8.zero()
    var vna = f32x8.zero()
    var vnb = f32x8.zero()
    while pa + 8 <= a_end && pb + 8 <= b_end {
        let va = f32x8.load_vec(a, pa)
        let vb = f32x8.load_vec(b, pb)
        vdot = va.fma(vb, vdot)
        vna = va.fma(va, vna)
        vnb = vb.fma(vb, vnb)
        pa += 8
        pb += 8
    }
    var dot = vdot.reduce_add()
    var na = vna.reduce_add()
    var nb = vnb.reduce_add()
    while pa < a_end && pb < b_end {
        let va = a[pa]
        let vb = b[pb]
        dot += va * vb
        na += va * va
        nb += vb * vb
        pa += 1
        pb += 1
    }
    let denom = math.sqrt(na * nb)
    if denom <= 1.0e-12 { return 1.0 }
    1.0 - (dot / denom)
}

/// Computes the Euclidean L2 norm of `v[off .. off + dim]`.
@inline
pub fn l2_norm_f32(v: Vec[f32], off: i64, dim: i64) -> f64 {
    math.sqrt(dot_f32(v, off, v, off, dim))
}

/// L2-normalizes `v[off .. off + dim]` in place using `f32x8` SIMD; returns the original norm.
pub fn l2_normalize_f32(mut v: Vec[f32], off: i64, dim: i64) -> f64 {
    let norm = l2_norm_f32(v, off, dim)
    if norm <= 1.0e-12 || off < 0 || dim <= 0 { return norm }
    let end = off + dim
    if end > v.len() { return norm }
    let inv = 1.0 / norm
    let vinv = f32x8.splat(inv)
    var p = off
    while p + 8 <= end {
        let x = f32x8.load_vec(v, p) * vinv
        x.store_vec(mut v, p)
        p += 8
    }
    while p < end {
        v[p] = v[p] * inv
        p += 1
    }
    norm
}

/// Computes distance under `metric` (`METRIC_L2`, `METRIC_COSINE`, or `METRIC_DOT`).
@inline
pub fn distance_f32(a: Vec[f32], a_off: i64, b: Vec[f32], b_off: i64, dim: i64, metric: i64) -> f64 {
    if metric == METRIC_L2 { return l2_sq_f32(a, a_off, b, b_off, dim) }
    if metric == METRIC_DOT { return -dot_f32(a, a_off, b, b_off, dim) }
    cosine_dist_f32(a, a_off, b, b_off, dim)
}

/// Symmetric SQ8 int8 quantization (`4x` RAM reduction): writes `dim` signed `i8` bytes into `dst` and returns `scale = amax / 127.0`.
pub fn quantize_sq8(src: Vec[f32], src_off: i64, dim: i64, mut dst: Bytes, dst_off: i64) -> f64 {
    if src_off < 0 || dst_off < 0 || dim <= 0 { return 0.0 }
    let s_end = src_off + dim
    let d_end = dst_off + dim
    if s_end > src.len() || d_end > dst.len() { return 0.0 }
    var ps = src_off
    var vmax = f32x8.zero()
    while ps + 8 <= s_end {
        vmax = vmax.max(f32x8.load_vec(src, ps).abs())
        ps += 8
    }
    var amax = vmax.reduce_max()
    while ps < s_end {
        let av = math.fabs(src[ps])
        if av > amax { amax = av }
        ps += 1
    }
    let scale = amax / 127.0
    var inv: f64 = 0.0
    if scale > 1.0e-12 { inv = 127.0 / amax }
    var i: i64 = 0
    while i < dim {
        var q = math.round(src[src_off + i] * inv) as i64
        if q > 127 { q = 127 }
        if q < -127 { q = -127 }
        dst[dst_off + i] = q & 0xFF
        i += 1
    }
    scale
}

/// Signed int8 dot product over `dim` bytes using `u8x32.dot_i8` (AVX2 `vpmaddwd` / NEON `sdot`).
@hot
pub fn dot_sq8(a: Bytes, a_off: i64, b: Bytes, b_off: i64, dim: i64) -> i64 {
    if a_off < 0 || b_off < 0 || dim <= 0 { return 0 }
    let a_end = a_off + dim
    let b_end = b_off + dim
    if a_end > a.len() || b_end > b.len() { return 0 }
    var pa = a_off
    var pb = b_off
    var sum: i64 = 0
    while pa + 32 <= a_end && pb + 32 <= b_end {
        sum += u8x32.load(a, pa).dot_i8(u8x32.load(b, pb))
        pa += 32
        pb += 32
    }
    while pa + 16 <= a_end && pb + 16 <= b_end {
        sum += u8x16.load(a, pa).dot_i8(u8x16.load(b, pb))
        pa += 16
        pb += 16
    }
    while pa < a_end && pb < b_end {
        let sa = (a[pa] << 56) >> 56
        let sb = (b[pb] << 56) >> 56
        sum += sa * sb
        pa += 1
        pb += 1
    }
    sum
}

/// Packs signs of `src[src_off .. src_off + dim]` into 1-bit binary codes (`32x` compression).
pub fn binarize_f32(src: Vec[f32], src_off: i64, dim: i64, mut dst: Vec[u64], dst_off: i64) {
    let words = (dim + 63) / 64
    var w: i64 = 0
    while w < words {
        var bits_word: i64 = 0
        var b: i64 = 0
        let base = w * 64
        while b < 64 && base + b < dim {
            if src[src_off + base + b] >= 0.0 {
                bits_word = bits_word | (1 << b)
            }
            b += 1
        }
        dst[dst_off + w] = bits_word
        w += 1
    }
}

/// Hardware POPCNT Hamming distance over `words` 64-bit binary vector words.
@hot
pub fn hamming_u64(a: Vec[u64], a_off: i64, b: Vec[u64], b_off: i64, words: i64) -> i64 {
    if a_off < 0 || b_off < 0 || words <= 0 { return 0 }
    let a_end = a_off + words
    let b_end = b_off + words
    if a_end > a.len() || b_end > b.len() { return 0 }
    var pa = a_off
    var pb = b_off
    var dist: i64 = 0
    while pa < a_end && pb < b_end {
        dist += bits.popcnt(a[pa] ^ b[pb])
        pa += 1
        pb += 1
    }
    dist
}

// ---------------------------------------------------------------------------
// Internal Contiguous Min/Max Binary Heaps over `@packed SearchHit`
// ---------------------------------------------------------------------------

@inline
fn min_heap_push(mut h: Vec[SearchHit], id: i64, dist: f64) {
    var i = h.len()
    h.push(SearchHit { id: id, dist: dist })
    while i > 0 {
        let p = (i - 1) >> 1
        let pd = h[p].dist
        if pd <= dist { break }
        let pid = h[p].id
        h[i].id = pid
        h[i].dist = pd
        i = p
    }
    h[i].id = id
    h[i].dist = dist
}

@inline
fn min_heap_pop_top(mut h: Vec[SearchHit]) {
    let last = h.len() - 1
    if last <= 0 {
        h.set_len(0)
        return
    }
    let cid = h[last].id
    let cd = h[last].dist
    h.set_len(last)
    var i: i64 = 0
    let half = last >> 1
    while i < half {
        var best = (i << 1) + 1
        var bd = h[best].dist
        let r = best + 1
        if r < last {
            let rd = h[r].dist
            if rd < bd {
                best = r
                bd = rd
            }
        }
        if cd <= bd { break }
        let bid = h[best].id
        h[i].id = bid
        h[i].dist = bd
        i = best
    }
    h[i].id = cid
    h[i].dist = cd
}

@inline
fn max_heap_push(mut h: Vec[SearchHit], id: i64, dist: f64) {
    var i = h.len()
    h.push(SearchHit { id: id, dist: dist })
    while i > 0 {
        let p = (i - 1) >> 1
        let pd = h[p].dist
        if pd >= dist { break }
        let pid = h[p].id
        h[i].id = pid
        h[i].dist = pd
        i = p
    }
    h[i].id = id
    h[i].dist = dist
}

@inline
fn max_heap_pop(mut h: Vec[SearchHit]) {
    let last = h.len() - 1
    if last <= 0 {
        h.set_len(0)
        return
    }
    let cid = h[last].id
    let cd = h[last].dist
    h.set_len(last)
    var i: i64 = 0
    let half = last >> 1
    while i < half {
        var best = (i << 1) + 1
        var bd = h[best].dist
        let r = best + 1
        if r < last {
            let rd = h[r].dist
            if rd > bd {
                best = r
                bd = rd
            }
        }
        if cd >= bd { break }
        let bid = h[best].id
        h[i].id = bid
        h[i].dist = bd
        i = best
    }
    h[i].id = cid
    h[i].dist = cd
}

@inline
fn max_heap_replace_top(mut h: Vec[SearchHit], id: i64, dist: f64) {
    let n = h.len()
    var i: i64 = 0
    let half = n >> 1
    while i < half {
        var best = (i << 1) + 1
        var bd = h[best].dist
        let r = best + 1
        if r < n {
            let rd = h[r].dist
            if rd > bd {
                best = r
                bd = rd
            }
        }
        if dist >= bd { break }
        let bid = h[best].id
        h[i].id = bid
        h[i].dist = bd
        i = best
    }
    h[i].id = id
    h[i].dist = dist
}

// Single-word packed `u64` integer heaps: key = ((f32_bits(dist >= 0) & 0x7FFFFFFF) << 32) | id.
// Zero struct-field splitting, zero FP conversions inside sift loops, single 64-bit load/store/cmp!
@inline
fn u64_pack_l2(dist: f64, id: i64) -> i64 {
    ((math.f32_to_bits(dist) & 0x7FFFFFFF) << 32) | (id & 0xFFFFFFFF)
}

@inline
fn u64_min_heap_push(mut h: Vec[u64], key: i64) {
    var i = h.len()
    h.push(key)
    let n = h.len()
    while i > 0 && i < n {
        let p = (i - 1) >> 1
        if p < 0 || p >= n { break }
        let pk = h[p]
        if pk <= key { break }
        h[i] = pk
        i = p
    }
    if i >= 0 && i < n { h[i] = key }
}

@inline
fn u64_min_heap_pop_top(mut h: Vec[u64]) {
    let last = h.len() - 1
    if last <= 0 {
        h.set_len(0)
        return
    }
    let ck = h[last]
    h.set_len(last)
    let n = h.len()
    var i: i64 = 0
    let half = n >> 1
    while i < half && i < n {
        var best = (i << 1) + 1
        if best >= n { break }
        var bk = h[best]
        let r = best + 1
        if r < n {
            let rk = h[r]
            if rk < bk {
                best = r
                bk = rk
            }
        }
        if ck <= bk { break }
        h[i] = bk
        i = best
    }
    if i < n { h[i] = ck }
}

@inline
fn u64_max_heap_push(mut h: Vec[u64], key: i64) {
    var i = h.len()
    h.push(key)
    let n = h.len()
    while i > 0 && i < n {
        let p = (i - 1) >> 1
        if p < 0 || p >= n { break }
        let pk = h[p]
        if pk >= key { break }
        h[i] = pk
        i = p
    }
    if i >= 0 && i < n { h[i] = key }
}

@inline
fn u64_max_heap_pop(mut h: Vec[u64]) {
    let last = h.len() - 1
    if last <= 0 {
        h.set_len(0)
        return
    }
    let ck = h[last]
    h.set_len(last)
    let n = h.len()
    var i: i64 = 0
    let half = n >> 1
    while i < half && i < n {
        var best = (i << 1) + 1
        if best >= n { break }
        var bk = h[best]
        let r = best + 1
        if r < n {
            let rk = h[r]
            if rk > bk {
                best = r
                bk = rk
            }
        }
        if ck >= bk { break }
        h[i] = bk
        i = best
    }
    if i < n { h[i] = ck }
}

@inline
fn u64_max_heap_replace_top(mut h: Vec[u64], key: i64) {
    let n = h.len()
    var i: i64 = 0
    let half = n >> 1
    while i < half && i < n {
        var best = (i << 1) + 1
        if best >= n { break }
        var bk = h[best]
        let r = best + 1
        if r < n {
            let rk = h[r]
            if rk > bk {
                best = r
                bk = rk
            }
        }
        if key >= bk { break }
        h[i] = bk
        i = best
    }
    if i < n { h[i] = key }
}

/// Sorts a `Vec[SearchHit]` in ascending distance order (closest first).
pub fn sort_hits_asc(mut h: Vec[SearchHit]) {
    let n = h.len()
    var i: i64 = 1
    while i < n {
        let kid = h[i].id
        let kd = h[i].dist
        var j = i - 1
        while j >= 0 && h[j].dist > kd {
            h[j + 1].id = h[j].id
            h[j + 1].dist = h[j].dist
            j -= 1
        }
        h[j + 1].id = kid
        h[j + 1].dist = kd
        i += 1
    }
}

/// Computes `Recall@k` of `approx` against exact ground-truth `exact` (`0.0..=1.0`).
pub fn recall_at_k(approx: Vec[SearchHit], exact: Vec[SearchHit], k: i64) -> f64 {
    var lim_a = approx.len()
    if lim_a > k { lim_a = k }
    var lim_e = exact.len()
    if lim_e > k { lim_e = k }
    if lim_e <= 0 { return 1.0 }
    var hits: i64 = 0
    var i: i64 = 0
    while i < lim_a {
        let aid = approx[i].id
        var j: i64 = 0
        while j < lim_e {
            if exact[j].id == aid {
                hits += 1
                break
            }
            j += 1
        }
        i += 1
    }
    (hits as f64) / (lim_e as f64)
}

@inline
fn ann_splitmix64(x0: i64) -> i64 {
    var z = x0 + -7046029254386353131 // 0x9E3779B97F4A7C15
    z = (z ^ ((z >> 30) & 0x3FFFFFFFF)) * -4658895280553007687 // 0xBF58476D1CE4E5B9
    z = (z ^ ((z >> 27) & 0x1FFFFFFFFF)) * -7723592293110705685 // 0x94D049BB133111EB
    z ^ ((z >> 31) & 0x1FFFFFFFF)
}

@inline
fn ann_next_unit_f64(state: i64) -> f64 {
    let bits53 = (state >> 11) & 0x1FFFFFFFFFFFFF
    ((bits53 as f64) + 1.0) * (1.0 / 9007199254740993.0)
}

// ---------------------------------------------------------------------------
// Pure-Grace Flat-Arena HNSW Index (Malkov & Yashunin 2018)
// ---------------------------------------------------------------------------

/// Embeddable, flat-arena Hierarchical Navigable Small World (HNSW) vector index.
///
/// Zero per-node heap allocation: all vectors, 16B `@packed` metadata, and adjacency lists
/// reside in flat contiguous `Vec[T]` arenas, with reusable epoch-stamped search scratch.
pub struct HnswIndex {
    dim: i64,
    metric: i64,
    m: i64,
    m0: i64,
    ef_construction: i64,
    max_level: i64,
    entry_point: i64,
    count: i64,
    rng_state: i64,
    inv_ln_m: f64,
    vectors: Vec[f32],
    meta: Vec[HnswNodeMeta],
    l0_links: Vec[u32],
    up_links: Vec[u32],
    vis_tag: Vec[u16],
    cur_tag: i64,
    cand_heap: Vec[SearchHit],
    res_heap: Vec[SearchHit],
    cand_keys: Vec[u64],
    res_keys: Vec[u64],
    unvis_buf: Vec[u32],
    heur_cands: Vec[SearchHit],
    heur_sel: Vec[u32],
    q_norm: Vec[f32],
}

@hot
@inline
fn hnsw_dist_internal(vecs: Vec[f32], a_off: i64, q: Vec[f32], q_off: i64, dim: i64, metric: i64) -> f64 {
    if metric == METRIC_L2 {
        return l2_sq_f32(vecs, a_off, q, q_off, dim)
    }
    if metric == METRIC_COSINE {
        // Vectors & queries are pre-L2-normalized on insert/search -> exact cosine distance via pure dot!
        return 1.0 - dot_f32(vecs, a_off, q, q_off, dim)
    }
    -dot_f32(vecs, a_off, q, q_off, dim)
}

impl HnswIndex {
    /// Creates a new HNSW index (`m`: connections per layer, e.g. 16; `ef_construction`: build beam width, e.g. 100).
    pub fn new(dim: i64, metric: i64, m0_param: i64, ef_construction: i64) -> HnswIndex {
        var m = m0_param
        if m < 4 { m = 4 }
        var ef_c = ef_construction
        if ef_c < m { ef_c = m }
        let m0 = m * 2
        let inv_ln_m = 1.0 / math.log(m as f64)
        var vectors = Vec[f32].with_capacity(dim * 64)
        var meta = Vec[HnswNodeMeta].with_capacity(64)
        var l0_links = Vec[u32].with_capacity((m0 + 1) * 64)
        var up_links = Vec[u32].with_capacity((m + 1) * 16)
        var vis_tag = Vec[u16].with_capacity(64)
        var cand_heap = Vec[SearchHit].with_capacity(ef_c + 16)
        var res_heap = Vec[SearchHit].with_capacity(ef_c + 16)
        var cand_keys = Vec[u64].with_capacity(ef_c * 4 + 64)
        var res_keys = Vec[u64].with_capacity(ef_c + 16)
        var unvis_buf = Vec[u32].zeroed(m0 + 4)
        var heur_cands = Vec[SearchHit].with_capacity(ef_c + 16)
        var heur_sel = Vec[u32].with_capacity(m0 + 4)
        var q_norm = Vec[f32].zeroed(dim)
        HnswIndex {
            dim: dim,
            metric: metric,
            m: m,
            m0: m0,
            ef_construction: ef_c,
            max_level: -1,
            entry_point: -1,
            count: 0,
            rng_state: 0x517CC1B727220A95,
            inv_ln_m: inv_ln_m,
            vectors: vectors,
            meta: meta,
            l0_links: l0_links,
            up_links: up_links,
            vis_tag: vis_tag,
            cur_tag: 0,
            cand_heap: cand_heap,
            res_heap: res_heap,
            cand_keys: cand_keys,
            res_keys: res_keys,
            unvis_buf: unvis_buf,
            heur_cands: heur_cands,
            heur_sel: heur_sel,
            q_norm: q_norm,
        }
    }

    /// Pre-allocates arena capacity for `cap` vectors.
    pub fn reserve(mut self, cap: i64) {
        self.vectors.reserve(cap * self.dim)
        self.meta.reserve(cap)
        self.l0_links.reserve(cap * (self.m0 + 1))
        self.vis_tag.reserve(cap)
    }

    /// Returns the number of indexed vectors.
    pub fn len(self) -> i64 { self.count }

    /// Returns vector dimensionality.
    pub fn dim(self) -> i64 { self.dim }

    /// Returns the highest HNSW graph layer currently populated.
    pub fn max_level(self) -> i64 { self.max_level }

    /// Returns approximate resident memory footprint in bytes.
    pub fn memory_bytes(self) -> i64 {
        self.vectors.len() * 4 + self.meta.len() * 16 + self.l0_links.len() * 4 + self.up_links.len() * 4
    }

    @inline
    fn next_visit_tag(mut self) -> i64 {
        self.cur_tag += 1
        if hint.unlikely(self.cur_tag >= 65530) {
            var vt = self.vis_tag
            var i: i64 = 0
            let n = vt.len()
            while i < n {
                vt[i] = 0
                i += 1
            }
            self.cur_tag = 1
        }
        self.cur_tag
    }

    @inline
    fn sample_level(mut self) -> i64 {
        let s = ann_splitmix64(self.rng_state)
        self.rng_state = s
        let u = ann_next_unit_f64(s)
        var lvl = math.floor(-math.log(u) * self.inv_ln_m) as i64
        if lvl < 0 { lvl = 0 }
        if lvl > 15 { lvl = 15 }
        lvl
    }

    @hot
    fn greedy_step(self, query: Vec[f32], q_off: i64, start_ep: i64, layer: i64) -> i64 {
        let vecs = self.vectors
        let dim = self.dim
        let metric = self.metric
        let m_stride = self.m + 1
        let l0_stride = self.m0 + 1
        let l0 = self.l0_links
        let up = self.up_links
        let meta = self.meta

        if dim == 128 && metric == METRIC_L2 && q_off >= 0 && q_off + 128 <= query.len() {
            let q0 = f32x16.load_vec(query, q_off)
            let q1 = f32x16.load_vec(query, q_off + 16)
            let q2 = f32x16.load_vec(query, q_off + 32)
            let q3 = f32x16.load_vec(query, q_off + 48)
            let q4 = f32x16.load_vec(query, q_off + 64)
            let q5 = f32x16.load_vec(query, q_off + 80)
            let q6 = f32x16.load_vec(query, q_off + 96)
            let q7 = f32x16.load_vec(query, q_off + 112)
            let vecs_len = vecs.len()
            var cur = start_ep
            var cur_d: f64 = 1.0e38
            let coff = cur * 128
            if coff >= 0 && coff + 128 <= vecs_len {
                let d0 = f32x16.load_vec(vecs, coff) - q0
                let d1 = f32x16.load_vec(vecs, coff + 16) - q1
                let d2 = f32x16.load_vec(vecs, coff + 32) - q2
                let d3 = f32x16.load_vec(vecs, coff + 48) - q3
                let d4 = f32x16.load_vec(vecs, coff + 64) - q4
                let d5 = f32x16.load_vec(vecs, coff + 80) - q5
                let d6 = f32x16.load_vec(vecs, coff + 96) - q6
                let d7 = f32x16.load_vec(vecs, coff + 112) - q7
                cur_d = ((d4.fma(d4, d0 * d0) + d5.fma(d5, d1 * d1)) + (d6.fma(d6, d2 * d2) + d7.fma(d7, d3 * d3))).reduce_add()
            }
            var improved = true
            while improved {
                improved = false
                if layer == 0 {
                    let base = cur * l0_stride
                    let deg = l0[base]
                    let nb_s = base + 1
                    let nb_e = nb_s + deg
                    if nb_s >= 0 && nb_e <= l0.len() {
                        var p = nb_s
                        while p < nb_e {
                            let nb = l0[p]
                            if p + 1 < nb_e { hint.prefetch_vec_f32(vecs, l0[p + 1] * 128) }
                            let voff = nb * 128
                            if voff >= 0 && voff + 128 <= vecs_len {
                                let d0 = f32x16.load_vec(vecs, voff) - q0
                                let d1 = f32x16.load_vec(vecs, voff + 16) - q1
                                let d2 = f32x16.load_vec(vecs, voff + 32) - q2
                                let d3 = f32x16.load_vec(vecs, voff + 48) - q3
                                let d4 = f32x16.load_vec(vecs, voff + 64) - q4
                                let d5 = f32x16.load_vec(vecs, voff + 80) - q5
                                let d6 = f32x16.load_vec(vecs, voff + 96) - q6
                                let d7 = f32x16.load_vec(vecs, voff + 112) - q7
                                let d = ((d4.fma(d4, d0 * d0) + d5.fma(d5, d1 * d1)) + (d6.fma(d6, d2 * d2) + d7.fma(d7, d3 * d3))).reduce_add()
                                if d < cur_d {
                                    cur_d = d
                                    cur = nb
                                    improved = true
                                }
                            }
                            p += 1
                        }
                    }
                } else {
                    let base = meta[cur].up_off + (layer - 1) * m_stride
                    let deg = up[base]
                    let nb_s = base + 1
                    let nb_e = nb_s + deg
                    if nb_s >= 0 && nb_e <= up.len() {
                        var p = nb_s
                        while p < nb_e {
                            let nb = up[p]
                            if p + 1 < nb_e { hint.prefetch_vec_f32(vecs, up[p + 1] * 128) }
                            let voff = nb * 128
                            if voff >= 0 && voff + 128 <= vecs_len {
                                let d0 = f32x16.load_vec(vecs, voff) - q0
                                let d1 = f32x16.load_vec(vecs, voff + 16) - q1
                                let d2 = f32x16.load_vec(vecs, voff + 32) - q2
                                let d3 = f32x16.load_vec(vecs, voff + 48) - q3
                                let d4 = f32x16.load_vec(vecs, voff + 64) - q4
                                let d5 = f32x16.load_vec(vecs, voff + 80) - q5
                                let d6 = f32x16.load_vec(vecs, voff + 96) - q6
                                let d7 = f32x16.load_vec(vecs, voff + 112) - q7
                                let d = ((d4.fma(d4, d0 * d0) + d5.fma(d5, d1 * d1)) + (d6.fma(d6, d2 * d2) + d7.fma(d7, d3 * d3))).reduce_add()
                                if d < cur_d {
                                    cur_d = d
                                    cur = nb
                                    improved = true
                                }
                            }
                            p += 1
                        }
                    }
                }
            }
            return cur
        }

        var cur = start_ep
        var cur_d = hnsw_dist_internal(vecs, cur * dim, query, q_off, dim, metric)
        var improved = true
        while improved {
            improved = false
            if layer == 0 {
                let base = cur * l0_stride
                let deg = l0[base]
                var i: i64 = 0
                while i < deg {
                    let nb = l0[base + 1 + i]
                    if i + 1 < deg {
                        hint.prefetch_vec_f32(vecs, l0[base + 2 + i] * dim)
                    }
                    let d = hnsw_dist_internal(vecs, nb * dim, query, q_off, dim, metric)
                    if d < cur_d {
                        cur_d = d
                        cur = nb
                        improved = true
                    }
                    i += 1
                }
            } else {
                let base = meta[cur].up_off + (layer - 1) * m_stride
                let deg = up[base]
                var i: i64 = 0
                while i < deg {
                    let nb = up[base + 1 + i]
                    let d = hnsw_dist_internal(vecs, nb * dim, query, q_off, dim, metric)
                    if d < cur_d {
                        cur_d = d
                        cur = nb
                        improved = true
                    }
                    i += 1
                }
            }
        }
        cur
    }

    // Ultra-hot specialized Layer-0 L2 beam search with L1-resident `u16` visited tags,
    // single-word `u64` integer heaps, LFB-balanced pipelined prefetching, 100% DBM-elided loads,
    // and register-pinned 128D `f32x16` query vectors! Populates `self.res_keys` (max-heap of packed `u64`).
    @hot
    fn search_layer0_l2_keys(mut self, query: Vec[f32], q_off: i64, ep: i64, ef: i64) {
        let tag = self.next_visit_tag()
        let vecs = self.vectors
        let dim = self.dim
        let l0_stride = self.m0 + 1
        let l0 = self.l0_links
        var vt = self.vis_tag
        var cands = self.cand_keys
        var res = self.res_keys
        var unvis = self.unvis_buf
        cands.clear()
        res.clear()

        if dim == 128 && q_off >= 0 && q_off + 128 <= query.len() {
            // Pin all 128 query floats inside 8 ZMM registers for the ENTIRE beam search (zero query reloads, zero call spills)!
            let q0 = f32x16.load_vec(query, q_off)
            let q1 = f32x16.load_vec(query, q_off + 16)
            let q2 = f32x16.load_vec(query, q_off + 32)
            let q3 = f32x16.load_vec(query, q_off + 48)
            let q4 = f32x16.load_vec(query, q_off + 64)
            let q5 = f32x16.load_vec(query, q_off + 80)
            let q6 = f32x16.load_vec(query, q_off + 96)
            let q7 = f32x16.load_vec(query, q_off + 112)

            let ep_off = ep * 128
            var ep_d: f64 = 0.0
            let vecs_len = vecs.len()
            if ep_off >= 0 && ep_off + 128 <= vecs_len {
                let e0 = f32x16.load_vec(vecs, ep_off) - q0
                let e1 = f32x16.load_vec(vecs, ep_off + 16) - q1
                let e2 = f32x16.load_vec(vecs, ep_off + 32) - q2
                let e3 = f32x16.load_vec(vecs, ep_off + 48) - q3
                let e4 = f32x16.load_vec(vecs, ep_off + 64) - q4
                let e5 = f32x16.load_vec(vecs, ep_off + 80) - q5
                let e6 = f32x16.load_vec(vecs, ep_off + 96) - q6
                let e7 = f32x16.load_vec(vecs, ep_off + 112) - q7
                let ea0 = e4.fma(e4, e0 * e0)
                let ea1 = e5.fma(e5, e1 * e1)
                let ea2 = e6.fma(e6, e2 * e2)
                let ea3 = e7.fma(e7, e3 * e3)
                ep_d = ((ea0 + ea1) + (ea2 + ea3)).reduce_add()
            }
            let ep_key = u64_pack_l2(ep_d, ep)
            vt[ep] = tag
            u64_min_heap_push(mut cands, ep_key)
            u64_max_heap_push(mut res, ep_key)
            var worst_key: i64 = 0x7FFFFFFF00000000
            if ef <= 1 { worst_key = ep_key }

            while cands.len() > 0 {
                let cur_key = cands[0]
                u64_min_heap_pop_top(mut cands)
                if cur_key > worst_key {
                    break
                }
                let v_len = vt.len()
                let u_len = unvis.len()
                let l0_len = l0.len()
                if cands.len() > 0 {
                    hint.prefetch_vec_u32(l0, (cands[0] & 0xFFFFFFFF) * l0_stride)
                }
                let cid = cur_key & 0xFFFFFFFF
                let base = cid * l0_stride
                if base < 0 || base >= l0_len { continue }
                let deg = l0[base]
                let nb_s = base + 1
                let nb_e = nb_s + deg
                if nb_e > l0_len { continue }

                // Phase 1: L1-hot u16 visited filter + LFB-balanced initial prefetch (first 4 unvisited vectors = 16 lines)
                var nu: i64 = 0
                var p = nb_s
                while p < nb_e {
                    let nb = l0[p]
                    if nb >= 0 && nb < v_len {
                        if vt[nb] != tag {
                            vt[nb] = tag
                            if nu < u_len {
                                unvis[nu] = nb
                                if nu < 4 {
                                    let poff = nb * 128
                                    hint.prefetch_vec_f32(vecs, poff)
                                    hint.prefetch_vec_f32(vecs, poff + 32)
                                    hint.prefetch_vec_f32(vecs, poff + 64)
                                    hint.prefetch_vec_f32(vecs, poff + 96)
                                }
                                nu += 1
                            }
                        }
                    }
                    p += 1
                }

                // Phase 2: 100% DBM-elided 8x f32x16 L2² evaluation + pipelined lookahead prefetch (`ui + 4`)
                if nu > u_len { continue }
                var ui: i64 = 0
                while ui < nu {
                    if ui + 4 < nu {
                        let pnb = unvis[ui + 4]
                        let poff = pnb * 128
                        hint.prefetch_vec_f32(vecs, poff)
                        hint.prefetch_vec_f32(vecs, poff + 32)
                        hint.prefetch_vec_f32(vecs, poff + 64)
                        hint.prefetch_vec_f32(vecs, poff + 96)
                    }
                    let nb = unvis[ui]
                    let voff = nb * 128
                    if voff >= 0 && voff + 128 <= vecs_len {
                        let d0 = f32x16.load_vec(vecs, voff) - q0
                        let d1 = f32x16.load_vec(vecs, voff + 16) - q1
                        let d2 = f32x16.load_vec(vecs, voff + 32) - q2
                        let d3 = f32x16.load_vec(vecs, voff + 48) - q3
                        let d4 = f32x16.load_vec(vecs, voff + 64) - q4
                        let d5 = f32x16.load_vec(vecs, voff + 80) - q5
                        let d6 = f32x16.load_vec(vecs, voff + 96) - q6
                        let d7 = f32x16.load_vec(vecs, voff + 112) - q7
                        let a0 = d4.fma(d4, d0 * d0)
                        let a1 = d5.fma(d5, d1 * d1)
                        let a2 = d6.fma(d6, d2 * d2)
                        let a3 = d7.fma(d7, d3 * d3)
                        let dist = ((a0 + a1) + (a2 + a3)).reduce_add()
                        let key = u64_pack_l2(dist, nb)
                        if key < worst_key {
                            u64_min_heap_push(mut cands, key)
                            if res.len() < ef {
                                u64_max_heap_push(mut res, key)
                                if res.len() >= ef {
                                    worst_key = res[0]
                                }
                            } else {
                                u64_max_heap_replace_top(mut res, key)
                                worst_key = res[0]
                            }
                        }
                    }
                    ui += 1
                }
            }
            return
        }

        // General dimension Layer-0 L2 path with single-word u64 heaps & batch prefetching
        let ep_d = l2_sq_f32(vecs, ep * dim, query, q_off, dim)
        let ep_key = u64_pack_l2(ep_d, ep)
        vt[ep] = tag
        u64_min_heap_push(mut cands, ep_key)
        u64_max_heap_push(mut res, ep_key)
        var worst_key: i64 = 0x7FFFFFFF00000000
        if ef <= 1 { worst_key = ep_key }
        while cands.len() > 0 {
            let cur_key = cands[0]
            u64_min_heap_pop_top(mut cands)
            if cur_key > worst_key { break }
            if cands.len() > 0 { hint.prefetch_vec_u32(l0, (cands[0] & 0xFFFFFFFF) * l0_stride) }
            let cid = cur_key & 0xFFFFFFFF
            let base = cid * l0_stride
            let deg = l0[base]
            var nu: i64 = 0
            var i: i64 = 0
            while i < deg {
                let nb = l0[base + 1 + i]
                if vt[nb] != tag {
                    vt[nb] = tag
                    unvis[nu] = nb
                    nu += 1
                    hint.prefetch_vec_f32(vecs, nb * dim)
                    if dim > 32 { hint.prefetch_vec_f32(vecs, nb * dim + 32) }
                }
                i += 1
            }
            var ui: i64 = 0
            while ui < nu {
                let nb = unvis[ui]
                let d = l2_sq_f32(vecs, nb * dim, query, q_off, dim)
                let key = u64_pack_l2(d, nb)
                if key < worst_key {
                    u64_min_heap_push(mut cands, key)
                    if res.len() < ef {
                        u64_max_heap_push(mut res, key)
                        if res.len() >= ef { worst_key = res[0] }
                    } else {
                        u64_max_heap_replace_top(mut res, key)
                        worst_key = res[0]
                    }
                }
                ui += 1
            }
        }
    }

    // Core beam search on `layer`, populating `self.res_heap` (max-heap of up to `ef` closest hits).
    @hot
    fn search_layer(mut self, query: Vec[f32], q_off: i64, ep: i64, ef: i64, layer: i64) {
        let tag = self.next_visit_tag()
        let vecs = self.vectors
        let dim = self.dim
        let metric = self.metric
        let l0_stride = self.m0 + 1
        let m_stride = self.m + 1
        let l0 = self.l0_links
        let up = self.up_links
        let meta = self.meta
        var vt = self.vis_tag
        var cands = self.cand_heap
        var res = self.res_heap
        cands.clear()
        res.clear()

        let ep_d = hnsw_dist_internal(vecs, ep * dim, query, q_off, dim, metric)
        vt[ep] = tag
        min_heap_push(mut cands, ep, ep_d)
        max_heap_push(mut res, ep, ep_d)

        while cands.len() > 0 {
            let cid = cands[0].id
            let cur_dist = cands[0].dist
            min_heap_pop_top(mut cands)
            let worst_d = res[0].dist
            if cur_dist > worst_d && res.len() >= ef {
                break
            }
            if layer == 0 {
                let base = cid * l0_stride
                let deg = l0[base]
                var i: i64 = 0
                while i < deg {
                    let nb = l0[base + 1 + i]
                    if i + 1 < deg {
                        let next_nb = l0[base + 2 + i]
                        hint.prefetch_vec_f32(vecs, next_nb * dim)
                    }
                    if vt[nb] != tag {
                        vt[nb] = tag
                        let d = hnsw_dist_internal(vecs, nb * dim, query, q_off, dim, metric)
                        if res.len() < ef {
                            min_heap_push(mut cands, nb, d)
                            max_heap_push(mut res, nb, d)
                        } else if d < res[0].dist {
                            min_heap_push(mut cands, nb, d)
                            max_heap_replace_top(mut res, nb, d)
                        }
                    }
                    i += 1
                }
            } else {
                let base = meta[cid].up_off + (layer - 1) * m_stride
                let deg = up[base]
                var i: i64 = 0
                while i < deg {
                    let nb = up[base + 1 + i]
                    if vt[nb] != tag {
                        vt[nb] = tag
                        let d = hnsw_dist_internal(vecs, nb * dim, query, q_off, dim, metric)
                        if res.len() < ef {
                            min_heap_push(mut cands, nb, d)
                            max_heap_push(mut res, nb, d)
                        } else if d < res[0].dist {
                            min_heap_push(mut cands, nb, d)
                            max_heap_replace_top(mut res, nb, d)
                        }
                    }
                    i += 1
                }
            }
        }
    }

    // Zero-alloc Algorithm 4 (Malkov & Yashunin 2018): diversity-preserving neighbor selection into `self.heur_sel`.
    // Assumes `self.heur_cands` is ALREADY sorted ascending when `already_sorted == true`.
    @hot
    fn select_neighbors_heuristic_into(mut self, max_m: i64, already_sorted: bool) {
        var cands = self.heur_cands
        var selected = self.heur_sel
        selected.clear()
        if !already_sorted {
            sort_hits_asc(mut cands)
        }
        let nc = cands.len()
        if nc <= max_m {
            var i: i64 = 0
            while i < nc {
                selected.push(cands[i].id)
                i += 1
            }
            return
        }
        let vecs = self.vectors
        let vecs_len = vecs.len()
        let dim = self.dim
        let metric = self.metric
        if dim == 128 && metric == METRIC_L2 {
            var i: i64 = 0
            while i < nc && selected.len() < max_m {
                let cid = cands[i].id
                let cd = cands[i].dist
                var good = true
                let ns = selected.len()
                let coff = cid * 128
                if ns > 0 && coff >= 0 && coff + 128 <= vecs_len {
                    // Pin candidate vector `cid` in 8 ZMM registers across all `ns` comparisons!
                    let c0 = f32x16.load_vec(vecs, coff)
                    let c1 = f32x16.load_vec(vecs, coff + 16)
                    let c2 = f32x16.load_vec(vecs, coff + 32)
                    let c3 = f32x16.load_vec(vecs, coff + 48)
                    let c4 = f32x16.load_vec(vecs, coff + 64)
                    let c5 = f32x16.load_vec(vecs, coff + 80)
                    let c6 = f32x16.load_vec(vecs, coff + 96)
                    let c7 = f32x16.load_vec(vecs, coff + 112)
                    var j: i64 = 0
                    while j < ns {
                        if j + 1 < ns {
                            let poff = selected[j + 1] * 128
                            hint.prefetch_vec_f32(vecs, poff)
                            hint.prefetch_vec_f32(vecs, poff + 64)
                        }
                        let sid = selected[j]
                        let soff = sid * 128
                        if soff >= 0 && soff + 128 <= vecs_len {
                            let d0 = f32x16.load_vec(vecs, soff) - c0
                            let d1 = f32x16.load_vec(vecs, soff + 16) - c1
                            let d2 = f32x16.load_vec(vecs, soff + 32) - c2
                            let d3 = f32x16.load_vec(vecs, soff + 48) - c3
                            let d4 = f32x16.load_vec(vecs, soff + 64) - c4
                            let d5 = f32x16.load_vec(vecs, soff + 80) - c5
                            let d6 = f32x16.load_vec(vecs, soff + 96) - c6
                            let d7 = f32x16.load_vec(vecs, soff + 112) - c7
                            let a0 = d4.fma(d4, d0 * d0)
                            let a1 = d5.fma(d5, d1 * d1)
                            let a2 = d6.fma(d6, d2 * d2)
                            let a3 = d7.fma(d7, d3 * d3)
                            if ((a0 + a1) + (a2 + a3)).reduce_add() < cd {
                                good = false
                                break
                            }
                        }
                        j += 1
                    }
                }
                if good {
                    selected.push(cid)
                }
                i += 1
            }
        } else {
            var i: i64 = 0
            while i < nc && selected.len() < max_m {
                let cid = cands[i].id
                let cd = cands[i].dist
                var good = true
                var j: i64 = 0
                let ns = selected.len()
                if metric == METRIC_L2 {
                    while j < ns {
                        let sid = selected[j]
                        if l2_sq_f32(vecs, cid * dim, vecs, sid * dim, dim) < cd {
                            good = false
                            break
                        }
                        j += 1
                    }
                } else {
                    while j < ns {
                        let sid = selected[j]
                        if hnsw_dist_internal(vecs, cid * dim, vecs, sid * dim, dim, metric) < cd {
                            good = false
                            break
                        }
                        j += 1
                    }
                }
                if good {
                    selected.push(cid)
                }
                i += 1
            }
        }
    }

    @hot
    fn connect_bidir(mut self, node_id: i64, nb_id: i64, layer: i64, max_m: i64) {
        let l0_stride = self.m0 + 1
        let m_stride = self.m + 1
        if layer == 0 {
            var l0 = self.l0_links
            let base = nb_id * l0_stride
            let deg = l0[base]
            var k: i64 = 0
            while k < deg {
                if l0[base + 1 + k] == node_id { return }
                k += 1
            }
            if deg < max_m {
                l0[base + 1 + deg] = node_id
                l0[base] = deg + 1
                return
            }
            // Degree full -> zero-alloc heuristic prune over `deg + 1` neighbors (register-pinned 128D L2²!)
            let vecs = self.vectors
            let vecs_len = vecs.len()
            let dim = self.dim
            let metric = self.metric
            var cands = self.heur_cands
            cands.clear()
            k = 0
            if dim == 128 && metric == METRIC_L2 {
                let nb_off = nb_id * 128
                if nb_off >= 0 && nb_off + 128 <= vecs_len {
                    let q0 = f32x16.load_vec(vecs, nb_off)
                    let q1 = f32x16.load_vec(vecs, nb_off + 16)
                    let q2 = f32x16.load_vec(vecs, nb_off + 32)
                    let q3 = f32x16.load_vec(vecs, nb_off + 48)
                    let q4 = f32x16.load_vec(vecs, nb_off + 64)
                    let q5 = f32x16.load_vec(vecs, nb_off + 80)
                    let q6 = f32x16.load_vec(vecs, nb_off + 96)
                    let q7 = f32x16.load_vec(vecs, nb_off + 112)
                    while k < deg {
                        if k + 2 < deg {
                            let poff = l0[base + 1 + k + 2] * 128
                            hint.prefetch_vec_f32(vecs, poff)
                            hint.prefetch_vec_f32(vecs, poff + 64)
                        }
                        let existing = l0[base + 1 + k]
                        let eoff = existing * 128
                        var ed: f64 = 0.0
                        if eoff >= 0 && eoff + 128 <= vecs_len {
                            let d0 = f32x16.load_vec(vecs, eoff) - q0
                            let d1 = f32x16.load_vec(vecs, eoff + 16) - q1
                            let d2 = f32x16.load_vec(vecs, eoff + 32) - q2
                            let d3 = f32x16.load_vec(vecs, eoff + 48) - q3
                            let d4 = f32x16.load_vec(vecs, eoff + 64) - q4
                            let d5 = f32x16.load_vec(vecs, eoff + 80) - q5
                            let d6 = f32x16.load_vec(vecs, eoff + 96) - q6
                            let d7 = f32x16.load_vec(vecs, eoff + 112) - q7
                            let a0 = d4.fma(d4, d0 * d0)
                            let a1 = d5.fma(d5, d1 * d1)
                            let a2 = d6.fma(d6, d2 * d2)
                            let a3 = d7.fma(d7, d3 * d3)
                            ed = ((a0 + a1) + (a2 + a3)).reduce_add()
                        }
                        cands.push(SearchHit { id: existing, dist: ed })
                        k += 1
                    }
                    let noff = node_id * 128
                    var nd: f64 = 0.0
                    if noff >= 0 && noff + 128 <= vecs_len {
                        let d0 = f32x16.load_vec(vecs, noff) - q0
                        let d1 = f32x16.load_vec(vecs, noff + 16) - q1
                        let d2 = f32x16.load_vec(vecs, noff + 32) - q2
                        let d3 = f32x16.load_vec(vecs, noff + 48) - q3
                        let d4 = f32x16.load_vec(vecs, noff + 64) - q4
                        let d5 = f32x16.load_vec(vecs, noff + 80) - q5
                        let d6 = f32x16.load_vec(vecs, noff + 96) - q6
                        let d7 = f32x16.load_vec(vecs, noff + 112) - q7
                        let a0 = d4.fma(d4, d0 * d0)
                        let a1 = d5.fma(d5, d1 * d1)
                        let a2 = d6.fma(d6, d2 * d2)
                        let a3 = d7.fma(d7, d3 * d3)
                        nd = ((a0 + a1) + (a2 + a3)).reduce_add()
                    }
                    cands.push(SearchHit { id: node_id, dist: nd })
                }
            } else if metric == METRIC_L2 {
                let nb_off = nb_id * dim
                while k < deg {
                    let existing = l0[base + 1 + k]
                    cands.push(SearchHit { id: existing, dist: l2_sq_f32(vecs, nb_off, vecs, existing * dim, dim) })
                    k += 1
                }
                cands.push(SearchHit { id: node_id, dist: l2_sq_f32(vecs, nb_off, vecs, node_id * dim, dim) })
            } else {
                while k < deg {
                    let existing = l0[base + 1 + k]
                    cands.push(SearchHit { id: existing, dist: hnsw_dist_internal(vecs, nb_id * dim, vecs, existing * dim, dim, metric) })
                    k += 1
                }
                cands.push(SearchHit { id: node_id, dist: hnsw_dist_internal(vecs, nb_id * dim, vecs, node_id * dim, dim, metric) })
            }
            self.select_neighbors_heuristic_into(max_m, false)
            let kept = self.heur_sel
            let nk = kept.len()
            l0[base] = nk
            k = 0
            while k < nk {
                l0[base + 1 + k] = kept[k]
                k += 1
            }
        } else {
            var up = self.up_links
            let base = self.meta[nb_id].up_off + (layer - 1) * m_stride
            let deg = up[base]
            var k: i64 = 0
            while k < deg {
                if up[base + 1 + k] == node_id { return }
                k += 1
            }
            if deg < max_m {
                up[base + 1 + deg] = node_id
                up[base] = deg + 1
                return
            }
            let vecs = self.vectors
            let dim = self.dim
            let metric = self.metric
            var cands = self.heur_cands
            cands.clear()
            k = 0
            while k < deg {
                let existing = up[base + 1 + k]
                let d = hnsw_dist_internal(vecs, nb_id * dim, vecs, existing * dim, dim, metric)
                cands.push(SearchHit { id: existing, dist: d })
                k += 1
            }
            let d_new = hnsw_dist_internal(vecs, nb_id * dim, vecs, node_id * dim, dim, metric)
            cands.push(SearchHit { id: node_id, dist: d_new })
            self.select_neighbors_heuristic_into(max_m, false)
            let kept = self.heur_sel
            let nk = kept.len()
            up[base] = nk
            k = 0
            while k < nk {
                up[base + 1 + k] = kept[k]
                k += 1
            }
        }
    }

    /// Inserts vector `vec[off .. off + dim]` with external ID `ext_id`. Returns internal node index.
    @hot
    pub fn add(mut self, ext_id: i64, vec: Vec[f32], off: i64) -> i64 {
        let dim = self.dim
        let node_id = self.count
        let lvl = self.sample_level()

        // Fast SIMD copy into flat contiguous arena (L2-normalize if Cosine metric)
        var vecs = self.vectors
        let v_start = vecs.len()
        vecs.reserve(dim)
        vecs.set_len(v_start + dim)
        var i: i64 = 0
        while i + 16 <= dim {
            f32x16.load_vec(vec, off + i).store_vec(mut vecs, v_start + i)
            i += 16
        }
        while i < dim {
            vecs[v_start + i] = vec[off + i]
            i += 1
        }
        if self.metric == METRIC_COSINE {
            let _ = l2_normalize_f32(mut vecs, v_start, dim)
        }

        // Allocate flat layer-0 adjacency slot `[deg = 0, ...]` without full memset
        var l0 = self.l0_links
        let l0_stride = self.m0 + 1
        let l0_start = l0.len()
        l0.reserve(l0_stride)
        l0.set_len(l0_start + l0_stride)
        l0[l0_start] = 0

        // Allocate flat upper-layer adjacency slots only if `lvl > 0`
        var up_off: i64 = 0
        if lvl > 0 {
            var up = self.up_links
            up_off = up.len()
            up.resize_zeroed(up_off + lvl * (self.m + 1))
        }

        self.meta.push(HnswNodeMeta {
            level: lvl,
            pad0: 0,
            pad1: 0,
            ext_id: ext_id,
            up_off: up_off,
            reserved: 0,
        })
        self.vis_tag.push(0)
        self.count = node_id + 1

        if node_id == 0 {
            self.entry_point = 0
            self.max_level = lvl
            return 0
        }

        // Phase 1: Greedy descent from `max_level` down to `lvl + 1`
        var ep = self.entry_point
        var lc = self.max_level
        while lc > lvl {
            ep = self.greedy_step(vecs, v_start, ep, lc)
            lc -= 1
        }

        // Phase 2: Beam search & bidirectional heuristic linking on layers `min(lvl, max_level) .. 0`
        var top_l = lvl
        if top_l > self.max_level { top_l = self.max_level }
        lc = top_l
        while lc >= 0 {
            var hc = self.heur_cands
            hc.clear()
            if lc == 0 && self.metric == METRIC_L2 {
                self.search_layer0_l2_keys(vecs, v_start, ep, self.ef_construction)
                var rk = self.res_keys
                let nres = rk.len()
                hc.reserve(nres)
                hc.set_len(nres)
                var ri = nres - 1
                while ri >= 0 {
                    let k0 = rk[0]
                    hc[ri].id = k0 & 0xFFFFFFFF
                    hc[ri].dist = math.f32_from_bits(k0 >> 32)
                    u64_max_heap_pop(mut rk)
                    ri -= 1
                }
            } else {
                self.search_layer(vecs, v_start, ep, self.ef_construction, lc)
                var rh = self.res_heap
                let nres = rh.len()
                hc.reserve(nres)
                hc.set_len(nres)
                var ri = nres - 1
                while ri >= 0 {
                    hc[ri].id = rh[0].id
                    hc[ri].dist = rh[0].dist
                    max_heap_pop(mut rh)
                    ri -= 1
                }
            }
            var prune_cap = self.m
            if lc == 0 { prune_cap = self.m0 }
            self.select_neighbors_heuristic_into(self.m, true)
            let nbs = self.heur_sel
            let nnb = nbs.len()

            // Write outgoing links for `node_id` (and capture `ep = nbs[0]` before `connect_bidir` reuses `heur_sel`!)
            var next_ep = ep
            if nnb > 0 { next_ep = nbs[0] }
            if lc == 0 {
                let base = node_id * l0_stride
                l0[base] = nnb
                var k: i64 = 0
                while k < nnb {
                    l0[base + 1 + k] = nbs[k]
                    k += 1
                }
                // Write reciprocal links reading from `l0[base + 1 + k]` (safe against `heur_sel` reuse!)
                k = 0
                while k < nnb {
                    self.connect_bidir(node_id, l0[base + 1 + k], 0, prune_cap)
                    k += 1
                }
            } else {
                var up = self.up_links
                let base = up_off + (lc - 1) * (self.m + 1)
                up[base] = nnb
                var k: i64 = 0
                while k < nnb {
                    up[base + 1 + k] = nbs[k]
                    k += 1
                }
                k = 0
                while k < nnb {
                    self.connect_bidir(node_id, up[base + 1 + k], lc, prune_cap)
                    k += 1
                }
            }

            ep = next_ep
            lc -= 1
        }

        if lvl > self.max_level {
            self.max_level = lvl
            self.entry_point = node_id
        }
        node_id
    }

    /// Searches for the `k` nearest neighbors of `query[q_off .. q_off + dim]` with beam width `ef_search`.
    /// Uses zero-intermediate-allocation reusable scratch heaps and L1-hot u16 epoch-stamped visited tracking.
    @hot
    pub fn search(mut self, query: Vec[f32], q_off: i64, k: i64, ef_search: i64) -> Vec[SearchHit] {
        var out = Vec[SearchHit].with_capacity(k)
        if self.count <= 0 || k <= 0 { return out }
        var ef = ef_search
        if ef < k { ef = k }

        // Prepare normalized query buffer if Cosine metric
        var qv = query
        var qstart = q_off
        if self.metric == METRIC_COSINE {
            var qn = self.q_norm
            let dim = self.dim
            var i: i64 = 0
            while i < dim {
                qn[i] = query[q_off + i]
                i += 1
            }
            let _ = l2_normalize_f32(mut qn, 0, dim)
            qv = qn
            qstart = 0
        }

        // Greedy descent on upper layers `max_level .. 1`
        var ep = self.entry_point
        var lc = self.max_level
        while lc > 0 {
            ep = self.greedy_step(qv, qstart, ep, lc)
            lc -= 1
        }

        // Full beam search on layer 0 + zero-intermediate-alloc top-`k` extraction!
        let meta = self.meta
        if self.metric == METRIC_L2 {
            self.search_layer0_l2_keys(qv, qstart, ep, ef)
            let rk = self.res_keys
            let nr = rk.len()
            var i: i64 = 0
            var worst_key: i64 = 0x7FFFFFFF00000000
            while i < nr {
                let k0 = rk[i]
                if out.len() < k {
                    let id0 = k0 & 0xFFFFFFFF
                    let d0 = math.f32_from_bits(k0 >> 32)
                    max_heap_push(mut out, meta[id0].ext_id, d0)
                    if out.len() >= k {
                        worst_key = u64_pack_l2(out[0].dist, 0xFFFFFFFF)
                    }
                } else if k0 < worst_key {
                    let id0 = k0 & 0xFFFFFFFF
                    let d0 = math.f32_from_bits(k0 >> 32)
                    max_heap_replace_top(mut out, meta[id0].ext_id, d0)
                    worst_key = u64_pack_l2(out[0].dist, 0xFFFFFFFF)
                }
                i += 1
            }
            sort_hits_asc(mut out)
            return out
        }

        self.search_layer(qv, qstart, ep, ef, 0)
        let res = self.res_heap
        let nr = res.len()
        var i: i64 = 0
        var worst_k: f64 = 1.0e30
        while i < nr {
            let d = res[i].dist
            if out.len() < k {
                max_heap_push(mut out, meta[res[i].id].ext_id, d)
                worst_k = out[0].dist
            } else if d < worst_k {
                max_heap_replace_top(mut out, meta[res[i].id].ext_id, d)
                worst_k = out[0].dist
            }
            i += 1
        }
        sort_hits_asc(mut out)
        out
    }

    /// Exact SIMD brute-force linear scan over all indexed vectors (ground-truth Recall@k reference).
    pub fn search_exact(self, query: Vec[f32], q_off: i64, k: i64) -> Vec[SearchHit] {
        var heap = Vec[SearchHit].with_capacity(k + 1)
        if self.count <= 0 || k <= 0 { return heap }
        let vecs = self.vectors
        let dim = self.dim
        let metric = self.metric
        var qv = query
        var qstart = q_off
        if metric == METRIC_COSINE {
            var qn = Vec[f32].zeroed(dim)
            var j: i64 = 0
            while j < dim { qn[j] = query[q_off + j]; j += 1 }
            let _ = l2_normalize_f32(mut qn, 0, dim)
            qv = qn
            qstart = 0
        }
        var i: i64 = 0
        while i < self.count {
            let d = hnsw_dist_internal(vecs, i * dim, qv, qstart, dim, metric)
            let eid = self.meta[i].ext_id
            if heap.len() < k {
                max_heap_push(mut heap, eid, d)
            } else if d < heap[0].dist {
                max_heap_replace_top(mut heap, eid, d)
            }
            i += 1
        }
        sort_hits_asc(mut heap)
        heap
    }

    /// Serializes the complete HNSW index into a compact `.gann` binary buffer.
    pub fn to_bytes(self) -> Bytes {
        let header_sz: i64 = 48
        let vec_bytes = self.vectors.len() * 4
        let meta_bytes = self.count * 12
        let l0_bytes = self.l0_links.len() * 4
        let up_bytes = self.up_links.len() * 4
        let total = header_sz + vec_bytes + meta_bytes + l0_bytes + up_bytes
        var out = Bytes.zeroed(total)
        out.write_u32_le(0, GANN_MAGIC)
        out.write_u16_le(4, 1)
        out.write_u16_le(6, GANN_KIND_HNSW)
        out.write_u32_le(8, self.dim)
        out.write_u32_le(12, self.metric)
        out.write_u32_le(16, self.count)
        out.write_u32_le(20, self.m)
        out.write_u32_le(24, self.ef_construction)
        out.write_u32_le(28, self.max_level + 1)
        out.write_u32_le(32, self.entry_point + 1)
        out.write_u64_le(36, self.up_links.len())
        var p = header_sz
        var i: i64 = 0
        let nv = self.vectors.len()
        while i < nv {
            out.write_f32_le(p, self.vectors[i])
            p += 4
            i += 1
        }
        i = 0
        while i < self.count {
            out.write_u32_le(p, self.meta[i].level)
            out.write_u32_le(p + 4, self.meta[i].ext_id)
            out.write_u32_le(p + 8, self.meta[i].up_off)
            p += 12
            i += 1
        }
        i = 0
        let nl0 = self.l0_links.len()
        while i < nl0 {
            out.write_u32_le(p, self.l0_links[i])
            p += 4
            i += 1
        }
        i = 0
        let nup = self.up_links.len()
        while i < nup {
            out.write_u32_le(p, self.up_links[i])
            p += 4
            i += 1
        }
        out
    }

    /// Loads an `HnswIndex` from a `.gann` binary buffer produced by `to_bytes()`.
    pub fn from_bytes(buf: Bytes) -> HnswIndex {
        if buf.len() < 48 || buf.read_u32_le(0) != GANN_MAGIC || buf.read_u16_le(6) != GANN_KIND_HNSW {
            return HnswIndex.new(1, METRIC_L2, 16, 64)
        }
        let dim = buf.read_u32_le(8)
        let metric = buf.read_u32_le(12)
        let count = buf.read_u32_le(16)
        let m = buf.read_u32_le(20)
        let ef_c = buf.read_u32_le(24)
        let max_level = buf.read_u32_le(28) - 1
        let ep = buf.read_u32_le(32) - 1
        let up_len = buf.read_u64_le(36)

        var idx = HnswIndex.new(dim, metric, m, ef_c)
        idx.count = count
        idx.max_level = max_level
        idx.entry_point = ep

        let nv = count * dim
        let nl0 = count * (idx.m0 + 1)
        idx.vectors.resize_zeroed(nv)
        idx.l0_links.resize_zeroed(nl0)
        idx.up_links.resize_zeroed(up_len)
        idx.vis_tag.resize_zeroed(count)
        idx.meta.reserve(count)

        var p: i64 = 48
        var i: i64 = 0
        while i < nv {
            idx.vectors[i] = buf.read_f32_le(p)
            p += 4
            i += 1
        }
        i = 0
        while i < count {
            let lvl = buf.read_u32_le(p)
            let eid = buf.read_u32_le(p + 4)
            let uoff = buf.read_u32_le(p + 8)
            idx.meta.push(HnswNodeMeta { level: lvl, pad0: 0, pad1: 0, ext_id: eid, up_off: uoff, reserved: 0 })
            p += 12
            i += 1
        }
        i = 0
        while i < nl0 {
            idx.l0_links[i] = buf.read_u32_le(p)
            p += 4
            i += 1
        }
        i = 0
        while i < up_len {
            idx.up_links[i] = buf.read_u32_le(p)
            p += 4
            i += 1
        }
        idx
    }
}

// ---------------------------------------------------------------------------
// Pure-Grace IVF-PQ Index (Inverted File + Residual Product Quantization)
// ---------------------------------------------------------------------------

/// Embeddable IVF-PQ vector index delivering `16x–64x` memory compression via coarse
/// Voronoi partitioning, residual subspace k-means++ quantization, CSR-packed inverted lists,
/// and L1-resident Asymmetric Distance Computation (ADC) lookup tables.
pub struct IvfPqIndex {
    dim: i64,
    n_lists: i64,
    pq_m: i64,
    ksub: i64,
    dsub: i64,
    count: i64,
    trained: i64,
    dirty: i64,
    coarse: Vec[f32],
    codebooks: Vec[f32],
    raw_codes: Bytes,
    raw_ids: Vec[u32],
    raw_list: Vec[u32],
    list_offsets: Vec[u32],
    csr_codes: Bytes,
    csr_ids: Vec[u32],
    lut: Vec[f32],
    tmp_res: Vec[f32],
    probes: Vec[SearchHit],
}

// Deterministic k-means++ seeding + Lloyd iterations for `n_pts` vectors of width `d` into `k` centroids.
@hot
fn kmeans_train_slice(
    data: Vec[f32], n_pts: i64, stride: i64, col_off: i64, d: i64,
    mut centroids: Vec[f32], cent_off: i64, k: i64, iters: i64, seed: i64
) {
    if n_pts <= 0 || k <= 0 || d <= 0 { return }
    var rng = seed

    // 1. k-means++ initialization
    rng = ann_splitmix64(rng)
    let first = (rng & 0x7FFFFFFFFFFFFFFF) % n_pts
    var j: i64 = 0
    while j < d {
        centroids[cent_off + j] = data[first * stride + col_off + j]
        j += 1
    }
    var min_d = Vec[f32].zeroed(n_pts)
    var i: i64 = 0
    if d == 8 {
        let vc0 = f32x8.load_vec(centroids, cent_off)
        while i < n_pts {
            let diff = f32x8.load_vec(data, i * stride + col_off) - vc0
            min_d[i] = (diff * diff).reduce_add()
            i += 1
        }
    } else {
        while i < n_pts {
            min_d[i] = l2_sq_f32(data, i * stride + col_off, centroids, cent_off, d)
            i += 1
        }
    }
    var c: i64 = 1
    while c < k {
        var total: f64 = 0.0
        i = 0
        while i < n_pts { total += min_d[i]; i += 1 }
        var picked: i64 = c % n_pts
        if total > 1.0e-12 {
            rng = ann_splitmix64(rng)
            let target = ann_next_unit_f64(rng) * total
            var acc: f64 = 0.0
            i = 0
            while i < n_pts {
                acc += min_d[i]
                if acc >= target {
                    picked = i
                    break
                }
                i += 1
            }
        }
        j = 0
        while j < d {
            centroids[cent_off + c * d + j] = data[picked * stride + col_off + j]
            j += 1
        }
        if c + 1 < k {
            i = 0
            if d == 8 {
                let vcc = f32x8.load_vec(centroids, cent_off + c * 8)
                while i < n_pts {
                    let diff = f32x8.load_vec(data, i * stride + col_off) - vcc
                    let dd = (diff * diff).reduce_add()
                    if dd < min_d[i] { min_d[i] = dd }
                    i += 1
                }
            } else {
                while i < n_pts {
                    let dd = l2_sq_f32(data, i * stride + col_off, centroids, cent_off + c * d, d)
                    if dd < min_d[i] { min_d[i] = dd }
                    i += 1
                }
            }
        }
        c += 1
    }

    // 2. Lloyd iterations (fast hoisted `f32x8` path for `d == 8` PQ subspaces!)
    var sums = Vec[f32].zeroed(k * d)
    var counts = Vec[u32].zeroed(k)
    var it: i64 = 0
    while it < iters {
        var si: i64 = 0
        while si < k * d { sums[si] = 0.0; si += 1 }
        var ci: i64 = 0
        while ci < k { counts[ci] = 0; ci += 1 }

        if d == 8 {
            i = 0
            while i < n_pts {
                let vp = f32x8.load_vec(data, i * stride + col_off)
                var best_c: i64 = 0
                let d0 = vp - f32x8.load_vec(centroids, cent_off)
                var best_d = (d0 * d0).reduce_add()
                c = 1
                while c < k {
                    let dc = vp - f32x8.load_vec(centroids, cent_off + c * 8)
                    let dd = (dc * dc).reduce_add()
                    if dd < best_d {
                        best_d = dd
                        best_c = c
                    }
                    c += 1
                }
                counts[best_c] += 1
                let sbase = best_c * 8
                (f32x8.load_vec(sums, sbase) + vp).store_vec(mut sums, sbase)
                i += 1
            }
        } else {
            i = 0
            while i < n_pts {
                let poff = i * stride + col_off
                var best_c: i64 = 0
                var best_d = l2_sq_f32(data, poff, centroids, cent_off, d)
                c = 1
                while c < k {
                    let dd = l2_sq_f32(data, poff, centroids, cent_off + c * d, d)
                    if dd < best_d {
                        best_d = dd
                        best_c = c
                    }
                    c += 1
                }
                counts[best_c] += 1
                let sbase = best_c * d
                j = 0
                while j < d {
                    sums[sbase + j] += data[poff + j]
                    j += 1
                }
                i += 1
            }
        }

        c = 0
        while c < k {
            let cnt = counts[c]
            let cbase = cent_off + c * d
            if cnt > 0 {
                let inv = 1.0 / (cnt as f64)
                let sbase = c * d
                j = 0
                while j < d {
                    centroids[cbase + j] = sums[sbase + j] * inv
                    j += 1
                }
            } else {
                rng = ann_splitmix64(rng)
                let rp = (rng & 0x7FFFFFFFFFFFFFFF) % n_pts
                j = 0
                while j < d {
                    centroids[cbase + j] = data[rp * stride + col_off + j]
                    j += 1
                }
            }
            c += 1
        }
        it += 1
    }
}

impl IvfPqIndex {
    /// Creates an IVF-PQ index (`dim` must be divisible by `pq_m`; `ksub <= 256` fits in 1 byte/subspace).
    pub fn new(dim: i64, n_lists0: i64, pq_m0: i64, ksub0: i64) -> IvfPqIndex {
        var n_lists = n_lists0
        if n_lists < 1 { n_lists = 1 }
        var pq_m = pq_m0
        if pq_m < 1 { pq_m = 1 }
        if dim % pq_m != 0 { pq_m = 1 }
        var ksub = ksub0
        if ksub < 2 { ksub = 2 }
        if ksub > 256 { ksub = 256 }
        let dsub = dim / pq_m
        IvfPqIndex {
            dim: dim,
            n_lists: n_lists,
            pq_m: pq_m,
            ksub: ksub,
            dsub: dsub,
            count: 0,
            trained: 0,
            dirty: 0,
            coarse: Vec[f32].zeroed(n_lists * dim),
            codebooks: Vec[f32].zeroed(pq_m * ksub * dsub),
            raw_codes: Bytes.with_capacity(pq_m * 64),
            raw_ids: Vec[u32].with_capacity(64),
            raw_list: Vec[u32].with_capacity(64),
            list_offsets: Vec[u32].zeroed(n_lists + 1),
            csr_codes: Bytes.new(),
            csr_ids: Vec[u32].new(),
            lut: Vec[f32].zeroed(pq_m * ksub),
            tmp_res: Vec[f32].zeroed(dim),
            probes: Vec[SearchHit].with_capacity(n_lists + 1),
        }
    }

    pub fn len(self) -> i64 { self.count }
    pub fn dim(self) -> i64 { self.dim }
    pub fn is_trained(self) -> bool { self.trained != 0 }

    /// Theoretical compression ratio vs raw FP32 (`(dim * 4) / pq_m`, e.g., 128-dim PQ16 = `32.0x`).
    pub fn compression_ratio(self) -> f64 {
        ((self.dim * 4) as f64) / (self.pq_m as f64)
    }

    /// Approximate resident memory bytes of compressed codes, codebooks, CSR & staging buffers.
    pub fn memory_bytes(self) -> i64 {
        let cb_bytes = self.coarse.len() * 4 + self.codebooks.len() * 4 + self.list_offsets.len() * 4
        let csr_bytes = self.csr_codes.len() + self.csr_ids.len() * 4
        let raw_bytes = self.raw_codes.len() + self.raw_ids.len() * 4 + self.raw_list.len() * 4
        cb_bytes + csr_bytes + raw_bytes
    }

    /// Trains coarse Voronoi centroids and residual PQ subspace codebooks on `n_train` vectors.
    pub fn train(mut self, train_vecs: Vec[f32], n_train: i64, iters0: i64) {
        if n_train <= 0 { return }
        var iters = iters0
        if iters < 1 { iters = 8 }
        let dim = self.dim
        let n_lists = self.n_lists
        let pq_m = self.pq_m
        let ksub = self.ksub
        let dsub = self.dsub

        // 1. Train coarse Voronoi quantizer
        var coarse = self.coarse
        kmeans_train_slice(train_vecs, n_train, dim, 0, dim, mut coarse, 0, n_lists, iters, 0x1337C0DE)

        // 2. Compute residuals `x - coarse[nearest(x)]`
        var residuals = Vec[f32].zeroed(n_train * dim)
        var i: i64 = 0
        while i < n_train {
            let voff = i * dim
            var best_c: i64 = 0
            var best_d = l2_sq_f32(train_vecs, voff, coarse, 0, dim)
            var c: i64 = 1
            while c < n_lists {
                let dd = l2_sq_f32(train_vecs, voff, coarse, c * dim, dim)
                if dd < best_d { best_d = dd; best_c = c }
                c += 1
            }
            let coff = best_c * dim
            var j: i64 = 0
            while j < dim {
                residuals[voff + j] = train_vecs[voff + j] - coarse[coff + j]
                j += 1
            }
            i += 1
        }

        // 3. Train `pq_m` independent residual subspace codebooks
        var cb = self.codebooks
        var m: i64 = 0
        while m < pq_m {
            kmeans_train_slice(
                residuals, n_train, dim, m * dsub, dsub,
                mut cb, m * ksub * dsub, ksub, iters, 0xCAFE0001 + m * 7919
            )
            m += 1
        }
        self.trained = 1
    }

    /// Encodes and inserts `vec[off .. off + dim]` as a `pq_m`-byte compressed residual code.
    @hot
    pub fn add(mut self, ext_id: i64, vec: Vec[f32], off: i64) -> i64 {
        let dim = self.dim
        let n_lists = self.n_lists
        let pq_m = self.pq_m
        let ksub = self.ksub
        let dsub = self.dsub
        let coarse = self.coarse
        let cb = self.codebooks

        // 1. Find nearest coarse centroid
        var best_l: i64 = 0
        var best_d = l2_sq_f32(vec, off, coarse, 0, dim)
        var l: i64 = 1
        while l < n_lists {
            let dd = l2_sq_f32(vec, off, coarse, l * dim, dim)
            if dd < best_d { best_d = dd; best_l = l }
            l += 1
        }

        // 2. Compute residual vector into reusable scratch with `f32x16` SIMD
        var res = self.tmp_res
        let coff = best_l * dim
        var j: i64 = 0
        while j + 16 <= dim {
            (f32x16.load_vec(vec, off + j) - f32x16.load_vec(coarse, coff + j)).store_vec(mut res, j)
            j += 16
        }
        while j < dim {
            res[j] = vec[off + j] - coarse[coff + j]
            j += 1
        }

        // 3. Quantize each subspace into 1 byte (direct hoisted `f32x8` fast path for `dsub == 8`!)
        var rcodes = self.raw_codes
        var m: i64 = 0
        if dsub == 8 {
            while m < pq_m {
                let vr = f32x8.load_vec(res, m * 8)
                let cb_base = m * ksub * 8
                var best_c: i64 = 0
                let d0 = vr - f32x8.load_vec(cb, cb_base)
                var best_cd = (d0 * d0).reduce_add()
                var c: i64 = 1
                while c < ksub {
                    let dc = vr - f32x8.load_vec(cb, cb_base + c * 8)
                    let dd = (dc * dc).reduce_add()
                    if dd < best_cd { best_cd = dd; best_c = c }
                    c += 1
                }
                rcodes.push(best_c)
                m += 1
            }
        } else {
            while m < pq_m {
                let rsub = m * dsub
                let cb_base = m * ksub * dsub
                var best_c: i64 = 0
                var best_cd = l2_sq_f32(res, rsub, cb, cb_base, dsub)
                var c: i64 = 1
                while c < ksub {
                    let dd = l2_sq_f32(res, rsub, cb, cb_base + c * dsub, dsub)
                    if dd < best_cd { best_cd = dd; best_c = c }
                    c += 1
                }
                rcodes.push(best_c)
                m += 1
            }
        }

        let idx = self.count
        self.raw_ids.push(ext_id)
        self.raw_list.push(best_l)
        self.count = idx + 1
        self.dirty = 1
        idx
    }

    /// Batch-encodes `n_vecs` contiguous vectors with IDs `0..n_vecs`.
    pub fn add_batch(mut self, vecs: Vec[f32], n_vecs: i64) {
        self.raw_codes.reserve(n_vecs * self.pq_m)
        self.raw_ids.reserve(n_vecs)
        self.raw_list.reserve(n_vecs)
        var i: i64 = 0
        while i < n_vecs {
            let _ = self.add(i, vecs, i * self.dim)
            i += 1
        }
    }

    /// Packs inverted lists into contiguous CSR memory layout for sequential L1-hot ADC scanning,
    /// preserving any previously compacted or deserialized CSR entries and releasing staging RAM.
    pub fn compact(mut self) {
        if self.dirty == 0 { return }
        let n_raw = self.raw_ids.len()
        if n_raw == 0 {
            self.dirty = 0
            return
        }
        let n_old = self.csr_ids.len()
        let n = n_old + n_raw
        let n_lists = self.n_lists
        let pq_m = self.pq_m

        let old_offs = self.list_offsets
        var new_offs = Vec[u32].zeroed(n_lists + 1)
        var l: i64 = 0
        if n_old > 0 {
            while l < n_lists {
                new_offs[l + 1] = old_offs[l + 1] - old_offs[l]
                l += 1
            }
        }
        let rlist = self.raw_list
        var i: i64 = 0
        while i < n_raw {
            new_offs[rlist[i] + 1] += 1
            i += 1
        }
        l = 0
        while l < n_lists {
            new_offs[l + 1] += new_offs[l]
            l += 1
        }

        var cursor = Vec[u32].zeroed(n_lists)
        l = 0
        while l < n_lists { cursor[l] = new_offs[l]; l += 1 }

        var c_codes = Bytes.zeroed(n * pq_m)
        var c_ids = Vec[u32].zeroed(n)

        // 1. Preserve existing CSR entries (e.g. from prior compact() or from_bytes())
        let old_codes = self.csr_codes
        let old_ids = self.csr_ids
        if n_old > 0 {
            l = 0
            while l < n_lists {
                let s = old_offs[l]
                let e = old_offs[l + 1]
                let cnt_l = e - s
                if cnt_l > 0 {
                    let dst = cursor[l]
                    var k: i64 = 0
                    while k < cnt_l {
                        c_ids[dst + k] = old_ids[s + k]
                        k += 1
                    }
                    c_codes.copy_from(dst * pq_m, old_codes, s * pq_m, cnt_l * pq_m)
                    cursor[l] = dst + cnt_l
                }
                l += 1
            }
        }

        // 2. Merge newly staged raw_* vectors into their Voronoi lists
        let rcodes = self.raw_codes
        let rids = self.raw_ids
        i = 0
        while i < n_raw {
            let lid = rlist[i]
            let dst = cursor[lid]
            cursor[lid] = dst + 1
            c_ids[dst] = rids[i]
            let s_off = i * pq_m
            let d_off = dst * pq_m
            var m: i64 = 0
            while m < pq_m {
                c_codes[d_off + m] = rcodes[s_off + m]
                m += 1
            }
            i += 1
        }

        // 3. Install merged CSR arrays and free old CSR + staging buffers (~50% RAM savings!)
        l = 0
        while l <= n_lists {
            self.list_offsets[l] = new_offs[l]
            l += 1
        }
        self.csr_codes = take c_codes
        self.csr_ids = take c_ids
        __rt.bytes_free(old_codes)
        __rt.bytes_free(old_ids)
        __rt.bytes_drop_buf(self.raw_codes)
        __rt.bytes_drop_buf(self.raw_ids)
        __rt.bytes_drop_buf(self.raw_list)
        self.count = n
        self.dirty = 0
    }

    /// Asymmetric Distance Computation (ADC) search over the top `nprobe` Voronoi cells.
    @hot
    pub fn search(mut self, query: Vec[f32], q_off: i64, k: i64, nprobe0: i64) -> Vec[SearchHit] {
        var heap = Vec[SearchHit].with_capacity(k + 1)
        if self.count <= 0 || k <= 0 || self.trained == 0 { return heap }
        if self.dirty != 0 { self.compact() }

        let dim = self.dim
        let n_lists = self.n_lists
        let pq_m = self.pq_m
        let ksub = self.ksub
        let dsub = self.dsub
        var nprobe = nprobe0
        if nprobe < 1 { nprobe = 1 }
        if nprobe > n_lists { nprobe = n_lists }

        // 1. Find top-`nprobe` closest coarse Voronoi cells via SIMD `l2_sq_f32` (reusable scratch, zero alloc!)
        let coarse = self.coarse
        var probes = self.probes
        probes.clear()
        var l: i64 = 0
        var worst_p: f64 = 1.0e30
        while l < n_lists {
            let d = l2_sq_f32(query, q_off, coarse, l * dim, dim)
            if probes.len() < nprobe {
                max_heap_push(mut probes, l, d)
                worst_p = probes[0].dist
            } else if d < worst_p {
                max_heap_replace_top(mut probes, l, d)
                worst_p = probes[0].dist
            }
            l += 1
        }
        sort_hits_asc(mut probes)

        let cb = self.codebooks
        let offs = self.list_offsets
        let codes = self.csr_codes
        let ids = self.csr_ids
        var lut = self.lut
        var rq = self.tmp_res
        var worst_h: f64 = 1.0e30

        // 2. For each probed cell, build L1-hot `pq_m * ksub` distance LUT and scan CSR codes
        var pi: i64 = 0
        while pi < probes.len() {
            let cid = probes[pi].id
            let start = offs[cid]
            let end = offs[cid + 1]
            if start < end {
                let coff = cid * dim
                var j: i64 = 0
                while j + 16 <= dim {
                    (f32x16.load_vec(query, q_off + j) - f32x16.load_vec(coarse, coff + j)).store_vec(mut rq, j)
                    j += 16
                }
                while j < dim {
                    rq[j] = query[q_off + j] - coarse[coff + j]
                    j += 1
                }
                var m: i64 = 0
                if dsub == 8 {
                    while m < pq_m {
                        let vr = f32x8.load_vec(rq, m * 8)
                        let lbase = m * ksub
                        let cb_base = lbase * 8
                        var c: i64 = 0
                        while c + 4 <= ksub {
                            let d0 = vr - f32x8.load_vec(cb, cb_base + c * 8)
                            let d1 = vr - f32x8.load_vec(cb, cb_base + (c + 1) * 8)
                            let d2 = vr - f32x8.load_vec(cb, cb_base + (c + 2) * 8)
                            let d3 = vr - f32x8.load_vec(cb, cb_base + (c + 3) * 8)
                            lut[lbase + c] = (d0 * d0).reduce_add()
                            lut[lbase + c + 1] = (d1 * d1).reduce_add()
                            lut[lbase + c + 2] = (d2 * d2).reduce_add()
                            lut[lbase + c + 3] = (d3 * d3).reduce_add()
                            c += 4
                        }
                        while c < ksub {
                            let dc = vr - f32x8.load_vec(cb, cb_base + c * 8)
                            lut[lbase + c] = (dc * dc).reduce_add()
                            c += 1
                        }
                        m += 1
                    }
                } else {
                    while m < pq_m {
                        let rsub = m * dsub
                        let lbase = m * ksub
                        let cb_base = lbase * dsub
                        var c: i64 = 0
                        while c < ksub {
                            lut[lbase + c] = l2_sq_f32(rq, rsub, cb, cb_base + c * dsub, dsub)
                            c += 1
                        }
                        m += 1
                    }
                }

                // Scan contiguous CSR PQ codes with fully unrolled L1 LUT accumulation + register threshold check
                if pq_m == 16 {
                    let s1 = ksub
                    let s2 = ksub * 2
                    let s3 = ksub * 3
                    let s4 = ksub * 4
                    let s5 = ksub * 5
                    let s6 = ksub * 6
                    let s7 = ksub * 7
                    let s8 = ksub * 8
                    let s9 = ksub * 9
                    let s10 = ksub * 10
                    let s11 = ksub * 11
                    let s12 = ksub * 12
                    let s13 = ksub * 13
                    let s14 = ksub * 14
                    let s15 = ksub * 15
                    var idx = start
                    while idx < end {
                        let c_off = idx * 16
                        let g0 = (lut[codes[c_off]] + lut[s1 + codes[c_off + 1]]) + (lut[s2 + codes[c_off + 2]] + lut[s3 + codes[c_off + 3]])
                        let g1 = (lut[s4 + codes[c_off + 4]] + lut[s5 + codes[c_off + 5]]) + (lut[s6 + codes[c_off + 6]] + lut[s7 + codes[c_off + 7]])
                        let g2 = (lut[s8 + codes[c_off + 8]] + lut[s9 + codes[c_off + 9]]) + (lut[s10 + codes[c_off + 10]] + lut[s11 + codes[c_off + 11]])
                        let g3 = (lut[s12 + codes[c_off + 12]] + lut[s13 + codes[c_off + 13]]) + (lut[s14 + codes[c_off + 14]] + lut[s15 + codes[c_off + 15]])
                        let dist = (g0 + g1) + (g2 + g3)
                        if heap.len() < k {
                            max_heap_push(mut heap, ids[idx], dist)
                            worst_h = heap[0].dist
                        } else if dist < worst_h {
                            max_heap_replace_top(mut heap, ids[idx], dist)
                            worst_h = heap[0].dist
                        }
                        idx += 1
                    }
                } else {
                    var idx = start
                    while idx < end {
                        let c_off = idx * pq_m
                        var dist: f64 = 0.0
                        m = 0
                        var lbase: i64 = 0
                        while m + 4 <= pq_m {
                            let d0 = lut[lbase + codes[c_off + m]]
                            let d1 = lut[lbase + ksub + codes[c_off + m + 1]]
                            let d2 = lut[lbase + ksub * 2 + codes[c_off + m + 2]]
                            let d3 = lut[lbase + ksub * 3 + codes[c_off + m + 3]]
                            dist += (d0 + d1) + (d2 + d3)
                            m += 4
                            lbase += ksub * 4
                        }
                        while m < pq_m {
                            dist += lut[lbase + codes[c_off + m]]
                            m += 1
                            lbase += ksub
                        }
                        if heap.len() < k {
                            max_heap_push(mut heap, ids[idx], dist)
                            worst_h = heap[0].dist
                        } else if dist < worst_h {
                            max_heap_replace_top(mut heap, ids[idx], dist)
                            worst_h = heap[0].dist
                        }
                        idx += 1
                    }
                }
            }
            pi += 1
        }
        sort_hits_asc(mut heap)
        heap
    }

    /// Two-stage IVF-PQ search + exact `f32x8` rerank on top `rerank_k` candidates using `raw_vecs`.
    pub fn search_rerank(
        mut self, query: Vec[f32], q_off: i64, k: i64, nprobe: i64, rerank_k: i64, raw_vecs: Vec[f32]
    ) -> Vec[SearchHit] {
        var rk = rerank_k
        if rk < k { rk = k }
        let cands = self.search(query, q_off, rk, nprobe)
        let nc = cands.len()
        var out = Vec[SearchHit].with_capacity(nc)
        let dim = self.dim
        var i: i64 = 0
        while i < nc {
            let id = cands[i].id
            let exact_d = l2_sq_f32(query, q_off, raw_vecs, id * dim, dim)
            out.push(SearchHit { id: id, dist: exact_d })
            i += 1
        }
        sort_hits_asc(mut out)
        if out.len() > k { out.set_len(k) }
        out
    }

    /// Serializes the trained IVF-PQ index (centroids, codebooks, CSR codes & IDs) to `.gann` bytes.
    pub fn to_bytes(mut self) -> Bytes {
        if self.dirty != 0 { self.compact() }
        let header_sz: i64 = 40
        let coarse_bytes = self.coarse.len() * 4
        let cb_bytes = self.codebooks.len() * 4
        let off_bytes = (self.n_lists + 1) * 4
        let id_bytes = self.count * 4
        let code_bytes = self.count * self.pq_m
        var out = Bytes.zeroed(header_sz + coarse_bytes + cb_bytes + off_bytes + id_bytes + code_bytes)
        out.write_u32_le(0, GANN_MAGIC)
        out.write_u16_le(4, 1)
        out.write_u16_le(6, GANN_KIND_IVFPQ)
        out.write_u32_le(8, self.dim)
        out.write_u32_le(12, self.n_lists)
        out.write_u32_le(16, self.pq_m)
        out.write_u32_le(20, self.ksub)
        out.write_u32_le(24, self.count)
        out.write_u32_le(28, self.trained)
        var p = header_sz
        var i: i64 = 0
        while i < self.coarse.len() { out.write_f32_le(p, self.coarse[i]); p += 4; i += 1 }
        i = 0
        while i < self.codebooks.len() { out.write_f32_le(p, self.codebooks[i]); p += 4; i += 1 }
        i = 0
        while i <= self.n_lists { out.write_u32_le(p, self.list_offsets[i]); p += 4; i += 1 }
        i = 0
        while i < self.count { out.write_u32_le(p, self.csr_ids[i]); p += 4; i += 1 }
        out.copy_from(p, self.csr_codes, 0, code_bytes)
        out
    }

    /// Loads an `IvfPqIndex` from a `.gann` binary buffer produced by `to_bytes()`.
    pub fn from_bytes(buf: Bytes) -> IvfPqIndex {
        if buf.len() < 40 || buf.read_u32_le(0) != GANN_MAGIC || buf.read_u16_le(6) != GANN_KIND_IVFPQ {
            return IvfPqIndex.new(8, 1, 1, 4)
        }
        let dim = buf.read_u32_le(8)
        let n_lists = buf.read_u32_le(12)
        let pq_m = buf.read_u32_le(16)
        let ksub = buf.read_u32_le(20)
        let count = buf.read_u32_le(24)
        let trained = buf.read_u32_le(28)
        let dsub = if pq_m > 0 && dim > 0 && dim % pq_m == 0 { dim / pq_m } else { 0 }
        let need_bytes = 40 + (n_lists * dim + pq_m * ksub * dsub + (n_lists + 1) + count) * 4 + count * pq_m
        if dim <= 0 || n_lists <= 0 || pq_m <= 0 || dsub <= 0 || ksub < 2 || ksub > 256 || count < 0 || buf.len() < need_bytes {
            return IvfPqIndex.new(8, 1, 1, 4)
        }
        var idx = IvfPqIndex.new(dim, n_lists, pq_m, ksub)
        __rt.bytes_drop_buf(idx.raw_codes)
        __rt.bytes_drop_buf(idx.raw_ids)
        __rt.bytes_drop_buf(idx.raw_list)
        let old_csr = idx.csr_codes
        idx.count = count
        idx.trained = trained
        idx.dirty = 0
        idx.csr_ids.resize_zeroed(count)
        idx.csr_codes = Bytes.zeroed(count * pq_m)
        __rt.bytes_free(old_csr)
        var p: i64 = 40
        var i: i64 = 0
        while i < idx.coarse.len() { idx.coarse[i] = buf.read_f32_le(p); p += 4; i += 1 }
        i = 0
        while i < idx.codebooks.len() { idx.codebooks[i] = buf.read_f32_le(p); p += 4; i += 1 }
        i = 0
        while i <= n_lists { idx.list_offsets[i] = buf.read_u32_le(p); p += 4; i += 1 }
        i = 0
        while i < count { idx.csr_ids[i] = buf.read_u32_le(p); p += 4; i += 1 }
        idx.csr_codes.copy_from(0, buf, p, count * pq_m)
        idx
    }
}
