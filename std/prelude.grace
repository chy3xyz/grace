//! Grace Standard Library Prelude (`std.prelude`).
//!
//! Automatically available in every Grace module without an explicit `use`:
//! - Core containers & scoped region allocator: `Vec`, `Bytes`, `StrVec`, `StringBuilder`, `Arena`
//! - Core algebraic sum types: `Option`, `Result`, `Ordering`
//! - Core traits: `Eq`, `Ord`, `Hash`, `Display`, `Clone`, `Default`, `Close`

/// Stack-unboxed 24-byte `{ ptr, len, cap }` growable array with RAII scope-exit drops and DBM bounds elision.
pub struct Vec[T]

impl Vec {
    /// Creates an empty `Vec`.
    pub fn new() -> Vec
    /// Creates an empty `Vec` pre-allocated for at least `cap` elements.
    pub fn with_capacity(cap: i64) -> Vec
    /// Creates a `Vec` of `count` zero-initialized elements.
    pub fn zeroed(count: i64) -> Vec
    /// Appends `val` to the end of the vector (inline 6-instruction fast path).
    pub fn push(mut self, val: i64)
    /// Removes and returns the last element (or `0` if empty).
    pub fn pop(mut self) -> i64
    /// Returns the number of elements in the vector.
    pub fn len(self) -> i64
    /// Returns `true` if `len() == 0`.
    pub fn is_empty(self) -> bool
    /// Clears all elements without freeing capacity.
    pub fn clear(mut self)
}

/// Compact owned byte buffer (`u8` elements) with SIMD scanning and binary endian codecs.
pub struct Bytes

impl Bytes {
    /// Creates an empty `Bytes` buffer.
    pub fn new() -> Bytes
    /// Creates an empty `Bytes` buffer pre-allocated for `cap` bytes.
    pub fn with_capacity(cap: i64) -> Bytes
    /// Creates a zeroed `Bytes` buffer of `count` bytes.
    pub fn zeroed(count: i64) -> Bytes
    /// Appends a single byte (`b & 0xFF`).
    pub fn push(mut self, b: i64)
    /// Appends a single byte (`b & 0xFF`).
    pub fn push_byte(mut self, b: i64)
    /// Appends all UTF-8 bytes of `s`.
    pub fn push_str(mut self, s: str)
    /// Appends all bytes of `other`.
    pub fn push_bytes(mut self, other: Bytes)
    /// Appends `len` bytes starting at `off` from `src`.
    pub fn push_bytes_slice(mut self, src: Bytes, off: i64, len: i64)
    /// Appends a 16-bit little-endian integer.
    pub fn push_u16_le(mut self, v: i64)
    /// Appends a 16-bit big-endian integer.
    pub fn push_u16_be(mut self, v: i64)
    /// Appends a 24-bit big-endian integer.
    pub fn push_u24_be(mut self, v: i64)
    /// Appends a 32-bit little-endian integer.
    pub fn push_u32_le(mut self, v: i64)
    /// Appends a 32-bit big-endian integer.
    pub fn push_u32_be(mut self, v: i64)
    /// Appends a 64-bit little-endian integer.
    pub fn push_u64_le(mut self, v: i64)
    /// Appends a 64-bit big-endian integer.
    pub fn push_u64_be(mut self, v: i64)
    /// Reads a 16-bit little-endian unsigned integer at byte offset `off`.
    pub fn read_u16_le(self, off: i64) -> i64
    /// Reads a 16-bit big-endian unsigned integer at byte offset `off`.
    pub fn read_u16_be(self, off: i64) -> i64
    /// Reads a 32-bit little-endian unsigned integer at byte offset `off`.
    pub fn read_u32_le(self, off: i64) -> i64
    /// Reads a 32-bit big-endian unsigned integer at byte offset `off`.
    pub fn read_u32_be(self, off: i64) -> i64
    /// Reads a 64-bit little-endian integer at byte offset `off`.
    pub fn read_u64_le(self, off: i64) -> i64
    /// Reads a 64-bit big-endian integer at byte offset `off`.
    pub fn read_u64_be(self, off: i64) -> i64
    /// Writes a 16-bit little-endian integer at byte offset `off`.
    pub fn write_u16_le(mut self, off: i64, v: i64)
    /// Writes a 16-bit big-endian integer at byte offset `off`.
    pub fn write_u16_be(mut self, off: i64, v: i64)
    /// Writes a 32-bit little-endian integer at byte offset `off`.
    pub fn write_u32_le(mut self, off: i64, v: i64)
    /// Writes a 32-bit big-endian integer at byte offset `off`.
    pub fn write_u32_be(mut self, off: i64, v: i64)
    /// Writes a 64-bit little-endian integer at byte offset `off`.
    pub fn write_u64_le(mut self, off: i64, v: i64)
    /// Writes a 64-bit big-endian integer at byte offset `off`.
    pub fn write_u64_be(mut self, off: i64, v: i64)
    /// Removes the first `n` bytes in place, shifting remaining bytes to index 0.
    pub fn shift_front(mut self, n: i64)
    /// Truncates the buffer to at most `new_len` bytes.
    pub fn truncate(mut self, new_len: i64)
    /// Returns a newly owned `Bytes` copy of `[off..off+len]`.
    pub fn slice_copy(self, off: i64, len: i64) -> Bytes
    /// Finds first index `>= from` equal to `byte`, or `-1`.
    pub fn find_byte(self, byte: i64, from: i64) -> i64
    /// Counts occurrences of `byte` using SIMD vector scans.
    pub fn count_byte(self, byte: i64) -> i64
    /// Fills every byte in the buffer with `byte`.
    pub fn fill(mut self, byte: i64)
    /// Copies the buffer contents into a newly owned `str` without checking them.
    /// The result is not valid UTF-8 if the bytes are not, and ends at the first NUL byte.
    /// For bytes from outside the program use `bytes.to_str_checked(b)` or `to_str_lossy()`.
    pub fn to_str(self) -> str
    /// Copies the buffer into a newly owned, always valid UTF-8 `str`: each NUL byte and each
    /// byte that is not part of well-formed UTF-8 becomes U+FFFD.
    pub fn to_str_lossy(self) -> str
    /// Returns byte length.
    pub fn len(self) -> i64
    /// Clears all bytes without releasing capacity.
    pub fn clear(mut self)
}

/// Owned growable vector of UTF-8 strings (`["a", "b"]` literal type, RAII-freed at scope exit).
pub struct StrVec

impl StrVec {
    /// Creates an empty `StrVec`.
    pub fn new() -> StrVec
    /// Creates an empty `StrVec` pre-allocated for `cap` strings.
    pub fn with_capacity(cap: i64) -> StrVec
    /// Appends a copy of `s` to the end.
    pub fn push(mut self, s: str)
    /// Returns the string at `idx` (also accessible via `v[idx]`).
    pub fn get(self, idx: i64) -> str
    /// Replaces the string at `idx` with `s`.
    pub fn set(mut self, idx: i64, s: str)
    /// Removes and returns the last string.
    pub fn pop(mut self) -> str
    /// Returns the number of strings.
    pub fn len(self) -> i64
    /// Returns `true` if `len() == 0`.
    pub fn is_empty(self) -> bool
    /// Sorts all strings lexicographically in place.
    pub fn sort(mut self)
    /// Joins all strings with `sep` into a new `str`.
    pub fn join(self, sep: str) -> str
    /// Clears all strings without releasing buffer capacity.
    pub fn clear(mut self)
}

/// Zero-churn mutable UTF-8 string builder (RAII-freed at scope exit).
pub struct StringBuilder

impl StringBuilder {
    /// Creates an empty `StringBuilder`.
    pub fn new() -> StringBuilder
    /// Creates a `StringBuilder` pre-allocated with `cap` bytes.
    pub fn with_capacity(cap: i64) -> StringBuilder
    /// Returns the current allocation in bytes, excluding the terminator.
    pub fn capacity(self) -> i64
    /// Ensures room for `additional` more bytes without changing the string.
    pub fn reserve(mut self, additional: i64)
    /// Appends a UTF-8 byte range directly, clamped to the available input.
    pub fn push_bytes_slice(mut self, src: Bytes, off: i64, len: i64)
    /// Appends string `s`.
    pub fn push_str(mut self, s: str)
    /// Appends byte slice `s[start..end]`.
    pub fn push_slice(mut self, s: str, start: i64, end: i64)
    /// Appends a single byte `b`.
    pub fn push_byte(mut self, b: i64)
    /// Appends decimal representation of `v`.
    pub fn push_i64(mut self, v: i64)
    /// Appends unsigned 64-bit decimal representation of `v`.
    pub fn push_u64(mut self, v: u64)
    /// Appends formatted `f64` representation of `v`.
    pub fn push_f64(mut self, v: f64)
    /// Returns current byte length.
    pub fn len(self) -> i64
    /// Resets builder length to 0 while retaining allocated buffer.
    pub fn clear(mut self)
    /// Returns the built string as an owned `str`.
    pub fn finish(self) -> str
}

/// Scoped bump-pointer memory arena (`with Arena.new() { ... }`), reclaimed in O(1) at scope exit.
pub struct Arena

impl Arena {
    /// Creates a new slab-backed bump arena.
    pub fn new() -> Arena
    /// Creates a new bump arena sized for `cap` bytes.
    pub fn with_capacity(cap: i64) -> Arena
}

/// Represents an optional value: either `Some(T)` or `None` (niche-optimized to a single pointer word).
pub enum Option[T] {
    None,
    Some(T),
}

impl[T] Option[T] {
    pub fn is_some(self) -> bool {
        match self {
            .Some(_) => true,
            .None => false,
        }
    }
    pub fn is_none(self) -> bool {
        match self {
            .None => true,
            .Some(_) => false,
        }
    }
    pub fn unwrap(take self) -> T {
        match self {
            .Some(v) => v,
            .None => {
                assert false, "called Option.unwrap() on None"
                loop {}
            },
        }
    }
    pub fn unwrap_or(take self, take default: T) -> T {
        match self {
            .Some(v) => v,
            .None => default,
        }
    }
}

/// Represents either success (`Ok(T)`) or failure (`Err(E)`).
pub enum Result[T, E] {
    Ok(T),
    Err(E),
}

impl[T, E] Result[T, E] {
    pub fn is_ok(self) -> bool {
        match self {
            .Ok(_) => true,
            .Err(_) => false,
        }
    }
    pub fn is_err(self) -> bool {
        match self {
            .Err(_) => true,
            .Ok(_) => false,
        }
    }
    pub fn unwrap(take self) -> T {
        match self {
            .Ok(v) => v,
            .Err(_) => {
                assert false, "called Result.unwrap() on Err"
                loop {}
            },
        }
    }
    pub fn unwrap_or(take self, take default: T) -> T {
        match self {
            .Ok(v) => v,
            .Err(_) => default,
        }
    }
}

/// Result of a total ordering comparison between two values.
pub copy enum Ordering {
    Less,
    Equal,
    Greater,
}

/// Structural value equality (`==` and `!=`).
pub trait Eq {
    fn eq(self, other: Self) -> bool
}

/// Total ordering comparison (`<`, `<=`, `>`, `>=`).
pub trait Ord: Eq {
    fn cmp(self, other: Self) -> Ordering
}

/// Deterministic 64-bit hashing for use as `HashMap` / `HashSet` keys.
pub trait Hash {
    fn hash_u64(self) -> u64
}

/// User-facing string formatting for interpolation and printing.
pub trait Display {
    fn fmt(self) -> str
}

/// Explicit value duplication (Grace never inserts hidden clones).
pub trait Clone {
    fn clone(self) -> Self
}

/// Default zero/empty value constructor for a type.
pub trait Default {
    fn default() -> Self
}

/// Linear resource finalizer consumed by value (`take self`).
pub trait Close {
    fn close(take self)
}

/// Returns `x` unchanged (identity combinator for `i64`).
pub fn identity_i64(x: i64) -> i64 {
    x
}
