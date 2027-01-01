# `std.prelude`

```grace
use std.prelude
```

Grace Standard Library Prelude (`std.prelude`).

Automatically available in every Grace module without an explicit `use`:
- Core containers & scoped region allocator: `Vec`, `Bytes`, `StrVec`, `StringBuilder`, `Arena`
- Core algebraic sum types: `Option`, `Result`, `Ordering`
- Core traits: `Eq`, `Ord`, `Hash`, `Display`, `Clone`, `Default`, `Close`

[View source on GitHub ↗](https://github.com/egoist/grace/blob/master/std/prelude.grace)

## Traits

### `Eq` · [L265](https://github.com/egoist/grace/blob/master/std/prelude.grace#L265)

```grace
pub trait Eq {
    fn eq(self, other: Self) -> bool
}
```

Structural value equality (`==` and `!=`).

### `Ord` · [L270](https://github.com/egoist/grace/blob/master/std/prelude.grace#L270)

```grace
pub trait Ord: Eq {
    fn cmp(self, other: Self) -> Ordering
}
```

Total ordering comparison (`<`, `<=`, `>`, `>=`).

### `Hash` · [L275](https://github.com/egoist/grace/blob/master/std/prelude.grace#L275)

```grace
pub trait Hash {
    fn hash_u64(self) -> u64
}
```

Deterministic 64-bit hashing for use as `HashMap` / `HashSet` keys.

### `Display` · [L280](https://github.com/egoist/grace/blob/master/std/prelude.grace#L280)

```grace
pub trait Display {
    fn fmt(self) -> str
}
```

User-facing string formatting for interpolation and printing.

### `Clone` · [L285](https://github.com/egoist/grace/blob/master/std/prelude.grace#L285)

```grace
pub trait Clone {
    fn clone(self) -> Self
}
```

Explicit value duplication (Grace never inserts hidden clones).

### `Default` · [L290](https://github.com/egoist/grace/blob/master/std/prelude.grace#L290)

```grace
pub trait Default {
    fn default() -> Self
}
```

Default zero/empty value constructor for a type.

### `Close` · [L295](https://github.com/egoist/grace/blob/master/std/prelude.grace#L295)

```grace
pub trait Close {
    fn close(take self)
}
```

Linear resource finalizer consumed by value (`take self`).

## Types & Structs

### `Vec` · [L9](https://github.com/egoist/grace/blob/master/std/prelude.grace#L9)

```grace
pub struct Vec[T]
```

Stack-unboxed 24-byte `{ ptr, len, cap }` growable array with RAII scope-exit drops and DBM bounds elision.

### `Bytes` · [L31](https://github.com/egoist/grace/blob/master/std/prelude.grace#L31)

```grace
pub struct Bytes
```

Compact owned byte buffer (`u8` elements) with SIMD scanning and binary endian codecs.

### `StrVec` · [L114](https://github.com/egoist/grace/blob/master/std/prelude.grace#L114)

```grace
pub struct StrVec
```

Owned growable vector of UTF-8 strings (`["a", "b"]` literal type, RAII-freed at scope exit).

### `StringBuilder` · [L142](https://github.com/egoist/grace/blob/master/std/prelude.grace#L142)

```grace
pub struct StringBuilder
```

Zero-churn mutable UTF-8 string builder (RAII-freed at scope exit).

### `Arena` · [L176](https://github.com/egoist/grace/blob/master/std/prelude.grace#L176)

```grace
pub struct Arena
```

Scoped bump-pointer memory arena (`with Arena.new() { ... }`), reclaimed in O(1) at scope exit.

## Enums

### `Option` · [L186](https://github.com/egoist/grace/blob/master/std/prelude.grace#L186)

```grace
pub enum Option[T] {
    None,
    Some(T),
}
```

Represents an optional value: either `Some(T)` or `None` (niche-optimized to a single pointer word).

### `Result` · [L222](https://github.com/egoist/grace/blob/master/std/prelude.grace#L222)

```grace
pub enum Result[T, E] {
    Ok(T),
    Err(E),
}
```

Represents either success (`Ok(T)`) or failure (`Err(E)`).

### `Ordering` · [L258](https://github.com/egoist/grace/blob/master/std/prelude.grace#L258)

```grace
pub copy enum Ordering {
    Less,
    Equal,
    Greater,
}
```

Result of a total ordering comparison between two values.

## Functions

### `identity_i64` · [L300](https://github.com/egoist/grace/blob/master/std/prelude.grace#L300)

```grace
pub fn identity_i64(x: i64) -> i64
```

Returns `x` unchanged (identity combinator for `i64`).

## Methods

### `Vec.new` · [L13](https://github.com/egoist/grace/blob/master/std/prelude.grace#L13)

```grace
pub fn new() -> Vec
```

Creates an empty `Vec`.

### `Vec.with_capacity` · [L15](https://github.com/egoist/grace/blob/master/std/prelude.grace#L15)

```grace
pub fn with_capacity(cap: i64) -> Vec
```

Creates an empty `Vec` pre-allocated for at least `cap` elements.

### `Vec.zeroed` · [L17](https://github.com/egoist/grace/blob/master/std/prelude.grace#L17)

```grace
pub fn zeroed(count: i64) -> Vec
```

Creates a `Vec` of `count` zero-initialized elements.

### `Vec.push` · [L19](https://github.com/egoist/grace/blob/master/std/prelude.grace#L19)

```grace
pub fn push(mut self, val: i64)
```

Appends `val` to the end of the vector (inline 6-instruction fast path).

### `Vec.pop` · [L21](https://github.com/egoist/grace/blob/master/std/prelude.grace#L21)

```grace
pub fn pop(mut self) -> i64
```

Removes and returns the last element (or `0` if empty).

### `Vec.len` · [L23](https://github.com/egoist/grace/blob/master/std/prelude.grace#L23)

```grace
pub fn len(self) -> i64
```

Returns the number of elements in the vector.

### `Vec.is_empty` · [L25](https://github.com/egoist/grace/blob/master/std/prelude.grace#L25)

```grace
pub fn is_empty(self) -> bool
```

Returns `true` if `len() == 0`.

### `Vec.clear` · [L27](https://github.com/egoist/grace/blob/master/std/prelude.grace#L27)

```grace
pub fn clear(mut self)
```

Clears all elements without freeing capacity.

### `Bytes.new` · [L35](https://github.com/egoist/grace/blob/master/std/prelude.grace#L35)

```grace
pub fn new() -> Bytes
```

Creates an empty `Bytes` buffer.

### `Bytes.with_capacity` · [L37](https://github.com/egoist/grace/blob/master/std/prelude.grace#L37)

```grace
pub fn with_capacity(cap: i64) -> Bytes
```

Creates an empty `Bytes` buffer pre-allocated for `cap` bytes.

### `Bytes.zeroed` · [L39](https://github.com/egoist/grace/blob/master/std/prelude.grace#L39)

```grace
pub fn zeroed(count: i64) -> Bytes
```

Creates a zeroed `Bytes` buffer of `count` bytes.

### `Bytes.push` · [L41](https://github.com/egoist/grace/blob/master/std/prelude.grace#L41)

```grace
pub fn push(mut self, b: i64)
```

Appends a single byte (`b & 0xFF`).

### `Bytes.push_byte` · [L43](https://github.com/egoist/grace/blob/master/std/prelude.grace#L43)

```grace
pub fn push_byte(mut self, b: i64)
```

Appends a single byte (`b & 0xFF`).

### `Bytes.push_str` · [L45](https://github.com/egoist/grace/blob/master/std/prelude.grace#L45)

```grace
pub fn push_str(mut self, s: str)
```

Appends all UTF-8 bytes of `s`.

### `Bytes.push_bytes` · [L47](https://github.com/egoist/grace/blob/master/std/prelude.grace#L47)

```grace
pub fn push_bytes(mut self, other: Bytes)
```

Appends all bytes of `other`.

### `Bytes.push_bytes_slice` · [L49](https://github.com/egoist/grace/blob/master/std/prelude.grace#L49)

```grace
pub fn push_bytes_slice(mut self, src: Bytes, off: i64, len: i64)
```

Appends `len` bytes starting at `off` from `src`.

### `Bytes.push_u16_le` · [L51](https://github.com/egoist/grace/blob/master/std/prelude.grace#L51)

```grace
pub fn push_u16_le(mut self, v: i64)
```

Appends a 16-bit little-endian integer.

### `Bytes.push_u16_be` · [L53](https://github.com/egoist/grace/blob/master/std/prelude.grace#L53)

```grace
pub fn push_u16_be(mut self, v: i64)
```

Appends a 16-bit big-endian integer.

### `Bytes.push_u24_be` · [L55](https://github.com/egoist/grace/blob/master/std/prelude.grace#L55)

```grace
pub fn push_u24_be(mut self, v: i64)
```

Appends a 24-bit big-endian integer.

### `Bytes.push_u32_le` · [L57](https://github.com/egoist/grace/blob/master/std/prelude.grace#L57)

```grace
pub fn push_u32_le(mut self, v: i64)
```

Appends a 32-bit little-endian integer.

### `Bytes.push_u32_be` · [L59](https://github.com/egoist/grace/blob/master/std/prelude.grace#L59)

```grace
pub fn push_u32_be(mut self, v: i64)
```

Appends a 32-bit big-endian integer.

### `Bytes.push_u64_le` · [L61](https://github.com/egoist/grace/blob/master/std/prelude.grace#L61)

```grace
pub fn push_u64_le(mut self, v: i64)
```

Appends a 64-bit little-endian integer.

### `Bytes.push_u64_be` · [L63](https://github.com/egoist/grace/blob/master/std/prelude.grace#L63)

```grace
pub fn push_u64_be(mut self, v: i64)
```

Appends a 64-bit big-endian integer.

### `Bytes.read_u16_le` · [L65](https://github.com/egoist/grace/blob/master/std/prelude.grace#L65)

```grace
pub fn read_u16_le(self, off: i64) -> i64
```

Reads a 16-bit little-endian unsigned integer at byte offset `off`.

### `Bytes.read_u16_be` · [L67](https://github.com/egoist/grace/blob/master/std/prelude.grace#L67)

```grace
pub fn read_u16_be(self, off: i64) -> i64
```

Reads a 16-bit big-endian unsigned integer at byte offset `off`.

### `Bytes.read_u32_le` · [L69](https://github.com/egoist/grace/blob/master/std/prelude.grace#L69)

```grace
pub fn read_u32_le(self, off: i64) -> i64
```

Reads a 32-bit little-endian unsigned integer at byte offset `off`.

### `Bytes.read_u32_be` · [L71](https://github.com/egoist/grace/blob/master/std/prelude.grace#L71)

```grace
pub fn read_u32_be(self, off: i64) -> i64
```

Reads a 32-bit big-endian unsigned integer at byte offset `off`.

### `Bytes.read_u64_le` · [L73](https://github.com/egoist/grace/blob/master/std/prelude.grace#L73)

```grace
pub fn read_u64_le(self, off: i64) -> i64
```

Reads a 64-bit little-endian integer at byte offset `off`.

### `Bytes.read_u64_be` · [L75](https://github.com/egoist/grace/blob/master/std/prelude.grace#L75)

```grace
pub fn read_u64_be(self, off: i64) -> i64
```

Reads a 64-bit big-endian integer at byte offset `off`.

### `Bytes.write_u16_le` · [L77](https://github.com/egoist/grace/blob/master/std/prelude.grace#L77)

```grace
pub fn write_u16_le(mut self, off: i64, v: i64)
```

Writes a 16-bit little-endian integer at byte offset `off`.

### `Bytes.write_u16_be` · [L79](https://github.com/egoist/grace/blob/master/std/prelude.grace#L79)

```grace
pub fn write_u16_be(mut self, off: i64, v: i64)
```

Writes a 16-bit big-endian integer at byte offset `off`.

### `Bytes.write_u32_le` · [L81](https://github.com/egoist/grace/blob/master/std/prelude.grace#L81)

```grace
pub fn write_u32_le(mut self, off: i64, v: i64)
```

Writes a 32-bit little-endian integer at byte offset `off`.

### `Bytes.write_u32_be` · [L83](https://github.com/egoist/grace/blob/master/std/prelude.grace#L83)

```grace
pub fn write_u32_be(mut self, off: i64, v: i64)
```

Writes a 32-bit big-endian integer at byte offset `off`.

### `Bytes.write_u64_le` · [L85](https://github.com/egoist/grace/blob/master/std/prelude.grace#L85)

```grace
pub fn write_u64_le(mut self, off: i64, v: i64)
```

Writes a 64-bit little-endian integer at byte offset `off`.

### `Bytes.write_u64_be` · [L87](https://github.com/egoist/grace/blob/master/std/prelude.grace#L87)

```grace
pub fn write_u64_be(mut self, off: i64, v: i64)
```

Writes a 64-bit big-endian integer at byte offset `off`.

### `Bytes.shift_front` · [L89](https://github.com/egoist/grace/blob/master/std/prelude.grace#L89)

```grace
pub fn shift_front(mut self, n: i64)
```

Removes the first `n` bytes in place, shifting remaining bytes to index 0.

### `Bytes.truncate` · [L91](https://github.com/egoist/grace/blob/master/std/prelude.grace#L91)

```grace
pub fn truncate(mut self, new_len: i64)
```

Truncates the buffer to at most `new_len` bytes.

### `Bytes.slice_copy` · [L93](https://github.com/egoist/grace/blob/master/std/prelude.grace#L93)

```grace
pub fn slice_copy(self, off: i64, len: i64) -> Bytes
```

Returns a newly owned `Bytes` copy of `[off..off+len]`.

### `Bytes.find_byte` · [L95](https://github.com/egoist/grace/blob/master/std/prelude.grace#L95)

```grace
pub fn find_byte(self, byte: i64, from: i64) -> i64
```

Finds first index `>= from` equal to `byte`, or `-1`.

### `Bytes.count_byte` · [L97](https://github.com/egoist/grace/blob/master/std/prelude.grace#L97)

```grace
pub fn count_byte(self, byte: i64) -> i64
```

Counts occurrences of `byte` using SIMD vector scans.

### `Bytes.fill` · [L99](https://github.com/egoist/grace/blob/master/std/prelude.grace#L99)

```grace
pub fn fill(mut self, byte: i64)
```

Fills every byte in the buffer with `byte`.

### `Bytes.to_str` · [L103](https://github.com/egoist/grace/blob/master/std/prelude.grace#L103)

```grace
pub fn to_str(self) -> str
```

Copies the buffer contents into a newly owned `str` without checking them.
The result is not valid UTF-8 if the bytes are not, and ends at the first NUL byte.
For bytes from outside the program use `bytes.to_str_checked(b)` or `to_str_lossy()`.

### `Bytes.to_str_lossy` · [L106](https://github.com/egoist/grace/blob/master/std/prelude.grace#L106)

```grace
pub fn to_str_lossy(self) -> str
```

Copies the buffer into a newly owned, always valid UTF-8 `str`: each NUL byte and each
byte that is not part of well-formed UTF-8 becomes U+FFFD.

### `Bytes.len` · [L108](https://github.com/egoist/grace/blob/master/std/prelude.grace#L108)

```grace
pub fn len(self) -> i64
```

Returns byte length.

### `Bytes.clear` · [L110](https://github.com/egoist/grace/blob/master/std/prelude.grace#L110)

```grace
pub fn clear(mut self)
```

Clears all bytes without releasing capacity.

### `StrVec.new` · [L118](https://github.com/egoist/grace/blob/master/std/prelude.grace#L118)

```grace
pub fn new() -> StrVec
```

Creates an empty `StrVec`.

### `StrVec.with_capacity` · [L120](https://github.com/egoist/grace/blob/master/std/prelude.grace#L120)

```grace
pub fn with_capacity(cap: i64) -> StrVec
```

Creates an empty `StrVec` pre-allocated for `cap` strings.

### `StrVec.push` · [L122](https://github.com/egoist/grace/blob/master/std/prelude.grace#L122)

```grace
pub fn push(mut self, s: str)
```

Appends a copy of `s` to the end.

### `StrVec.get` · [L124](https://github.com/egoist/grace/blob/master/std/prelude.grace#L124)

```grace
pub fn get(self, idx: i64) -> str
```

Returns the string at `idx` (also accessible via `v[idx]`).

### `StrVec.set` · [L126](https://github.com/egoist/grace/blob/master/std/prelude.grace#L126)

```grace
pub fn set(mut self, idx: i64, s: str)
```

Replaces the string at `idx` with `s`.

### `StrVec.pop` · [L128](https://github.com/egoist/grace/blob/master/std/prelude.grace#L128)

```grace
pub fn pop(mut self) -> str
```

Removes and returns the last string.

### `StrVec.len` · [L130](https://github.com/egoist/grace/blob/master/std/prelude.grace#L130)

```grace
pub fn len(self) -> i64
```

Returns the number of strings.

### `StrVec.is_empty` · [L132](https://github.com/egoist/grace/blob/master/std/prelude.grace#L132)

```grace
pub fn is_empty(self) -> bool
```

Returns `true` if `len() == 0`.

### `StrVec.sort` · [L134](https://github.com/egoist/grace/blob/master/std/prelude.grace#L134)

```grace
pub fn sort(mut self)
```

Sorts all strings lexicographically in place.

### `StrVec.join` · [L136](https://github.com/egoist/grace/blob/master/std/prelude.grace#L136)

```grace
pub fn join(self, sep: str) -> str
```

Joins all strings with `sep` into a new `str`.

### `StrVec.clear` · [L138](https://github.com/egoist/grace/blob/master/std/prelude.grace#L138)

```grace
pub fn clear(mut self)
```

Clears all strings without releasing buffer capacity.

### `StringBuilder.new` · [L146](https://github.com/egoist/grace/blob/master/std/prelude.grace#L146)

```grace
pub fn new() -> StringBuilder
```

Creates an empty `StringBuilder`.

### `StringBuilder.with_capacity` · [L148](https://github.com/egoist/grace/blob/master/std/prelude.grace#L148)

```grace
pub fn with_capacity(cap: i64) -> StringBuilder
```

Creates a `StringBuilder` pre-allocated with `cap` bytes.

### `StringBuilder.capacity` · [L150](https://github.com/egoist/grace/blob/master/std/prelude.grace#L150)

```grace
pub fn capacity(self) -> i64
```

Returns the current allocation in bytes, excluding the terminator.

### `StringBuilder.reserve` · [L152](https://github.com/egoist/grace/blob/master/std/prelude.grace#L152)

```grace
pub fn reserve(mut self, additional: i64)
```

Ensures room for `additional` more bytes without changing the string.

### `StringBuilder.push_bytes_slice` · [L154](https://github.com/egoist/grace/blob/master/std/prelude.grace#L154)

```grace
pub fn push_bytes_slice(mut self, src: Bytes, off: i64, len: i64)
```

Appends a UTF-8 byte range directly, clamped to the available input.

### `StringBuilder.push_str` · [L156](https://github.com/egoist/grace/blob/master/std/prelude.grace#L156)

```grace
pub fn push_str(mut self, s: str)
```

Appends string `s`.

### `StringBuilder.push_slice` · [L158](https://github.com/egoist/grace/blob/master/std/prelude.grace#L158)

```grace
pub fn push_slice(mut self, s: str, start: i64, end: i64)
```

Appends byte slice `s[start..end]`.

### `StringBuilder.push_byte` · [L160](https://github.com/egoist/grace/blob/master/std/prelude.grace#L160)

```grace
pub fn push_byte(mut self, b: i64)
```

Appends a single byte `b`.

### `StringBuilder.push_i64` · [L162](https://github.com/egoist/grace/blob/master/std/prelude.grace#L162)

```grace
pub fn push_i64(mut self, v: i64)
```

Appends decimal representation of `v`.

### `StringBuilder.push_u64` · [L164](https://github.com/egoist/grace/blob/master/std/prelude.grace#L164)

```grace
pub fn push_u64(mut self, v: u64)
```

Appends unsigned 64-bit decimal representation of `v`.

### `StringBuilder.push_f64` · [L166](https://github.com/egoist/grace/blob/master/std/prelude.grace#L166)

```grace
pub fn push_f64(mut self, v: f64)
```

Appends formatted `f64` representation of `v`.

### `StringBuilder.len` · [L168](https://github.com/egoist/grace/blob/master/std/prelude.grace#L168)

```grace
pub fn len(self) -> i64
```

Returns current byte length.

### `StringBuilder.clear` · [L170](https://github.com/egoist/grace/blob/master/std/prelude.grace#L170)

```grace
pub fn clear(mut self)
```

Resets builder length to 0 while retaining allocated buffer.

### `StringBuilder.finish` · [L172](https://github.com/egoist/grace/blob/master/std/prelude.grace#L172)

```grace
pub fn finish(self) -> str
```

Returns the built string as an owned `str`.

### `Arena.new` · [L180](https://github.com/egoist/grace/blob/master/std/prelude.grace#L180)

```grace
pub fn new() -> Arena
```

Creates a new slab-backed bump arena.

### `Arena.with_capacity` · [L182](https://github.com/egoist/grace/blob/master/std/prelude.grace#L182)

```grace
pub fn with_capacity(cap: i64) -> Arena
```

Creates a new bump arena sized for `cap` bytes.

### `Option.is_some` · [L192](https://github.com/egoist/grace/blob/master/std/prelude.grace#L192)

```grace
pub fn is_some(self) -> bool
```

### `Option.is_none` · [L198](https://github.com/egoist/grace/blob/master/std/prelude.grace#L198)

```grace
pub fn is_none(self) -> bool
```

### `Option.unwrap` · [L204](https://github.com/egoist/grace/blob/master/std/prelude.grace#L204)

```grace
pub fn unwrap(take self) -> T
```

### `Option.unwrap_or` · [L213](https://github.com/egoist/grace/blob/master/std/prelude.grace#L213)

```grace
pub fn unwrap_or(take self, take default: T) -> T
```

### `Result.is_ok` · [L228](https://github.com/egoist/grace/blob/master/std/prelude.grace#L228)

```grace
pub fn is_ok(self) -> bool
```

### `Result.is_err` · [L234](https://github.com/egoist/grace/blob/master/std/prelude.grace#L234)

```grace
pub fn is_err(self) -> bool
```

### `Result.unwrap` · [L240](https://github.com/egoist/grace/blob/master/std/prelude.grace#L240)

```grace
pub fn unwrap(take self) -> T
```

### `Result.unwrap_or` · [L249](https://github.com/egoist/grace/blob/master/std/prelude.grace#L249)

```grace
pub fn unwrap_or(take self, take default: T) -> T
```

