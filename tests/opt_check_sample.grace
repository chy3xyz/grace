// Input for `grace opt-check` (driven by opt_check_tests.grace): small functions in the shapes the
// optimizer rewrites. Constant division, induction variables, loads kept across stores, overlapping
// buffers, constant folding, bounds-check hoisting. Nothing here is specific to a test framework:
// adding a function adds coverage.

use std.str

struct Acc { total: i64, count: i64, log: Vec[i64] }
enum Op { Push(i64), Pop, Add, Jump(i64, bool), Say(str) }

fn div_two(x: i64) -> i64 { x / 2 }
fn div_eight(x: i64) -> i64 { x / 8 }
fn div_seven(x: i64) -> i64 { x / 7 }
fn rem_mixed(x: i64) -> i64 { x % 2 + x % 16 * 3 + x % 10 * 7 }
fn rem_even(x: i64) -> i64 { (x * 2) % 2 + (x * 2 + 1) % 2 }
fn div_var(a: i64, b: i64) -> i64 { a / b + a % b }
fn guarded_div(a: i64, b: i64, n: i64) -> i64 {
    var s: i64 = 0
    for _i in 0..n % 20 { if b != 0 { s += a / b } }
    s
}
fn div_index(n: i64) -> i64 { var s: i64 = 0; for i in 0 - 30..n % 50 { s = s * 3 + i / 4 + i % 4 + i / 10 }; s }

fn shifts(x: i64, k: i64) -> i64 { (x >> (k & 63)) ^ (x << (k & 31)) ^ ((x << 8) >> 8) }
fn shift_const() -> i64 { let m = 0 - 1000; (m >> 3) ^ (m / 8) ^ (m % 8) }
fn narrow(x: i64) -> i64 { let a = x as i32; let b = x as u8; let c = x as i16; (a as i64) * 3 + (b as i64) * 5 + c as i64 }
fn narrow_index(v: Vec[i64], x: i64) -> i64 { let b = (x as u8) as i64; if b < v.len() { v[b] } else { b } }
fn compare(a: i64, b: i64) -> i64 {
    var r: i64 = 0
    if a < b { r += 1 }
    if a <= b { r += 2 }
    if a - b > 0 { r += 4 }
    if a == b { r += 8 }
    if (a < 0) != (b < 0) { r += 16 }
    r
}
fn sub_order(a: i64, b: i64) -> i64 { let x = a - b; let y = b - a; x * 31 + y }
fn clamp(x: i64, lo: i64, hi: i64) -> i64 { if x < lo { lo } else if x > hi { hi } else { x } }
fn nested(a: i64, b: i64) -> i64 { if a > 10 { if a > 5 { if b < a { 1 } else { 2 } } else { 3 } } else { if a > 20 { 4 } else { a & b } } }

fn const_compare() -> i64 {
    let a: i64 = 0 - 1
    let b: i64 = 5
    let c: i64 = 5
    (if (a as u64) < (b as u64) { 1 } else { 0 }) + (if b < c { 2 } else { 0 }) + (if b <= c { 4 } else { 0 }) + (if a < b { 8 } else { 0 })
}
fn same_compare(x: i64) -> i64 { let y = x; if x < y { 1 } else if x <= y { 2 } else { 3 } }
fn third_party(a: i64, b: i64, c: i64) -> i64 { if a > b { if c < a { 1 } else { 2 } } else { if c < b { 3 } else { 4 } } }
fn ranges(x: i64) -> i64 {
    var r: i64 = 0
    if x < 100 { r += if x < 90 { 1 } else { 2 } }
    if x >= 0 && x < 300 { r += (x as u8) as i64; r += (x as i8) as i64 * 3; if x < 280 { r += 1000 } }
    if x < 300 { r ^= (x as u8) as i64; r ^= ((x as i16) as i64) << 20 }
    let m = x & 1023
    if m < 1000 { r += (m as u8) as i64 * 7; if m < 999 { r += 5000 } }
    r
}
fn masks(x: i64) -> i64 { let m = x & 0xFFFFF; ((m << 48) >> 48) + (m & 0xFFFF) * 3 + ((x & 0xFF) << 56 >> 56) * 5 }
fn mask_guarded(x: i64) -> i64 { if x >= 0 && x < 70000 { (x & 0xFFFF) + ((x << 48) >> 48) * 3 } else { x & 0xFFFF } }

fn sum_below(v: Vec[i64], from: i64, to: i64) -> i64 { var s: i64 = 0; for i in from..to { if i < v.len() { s += v[i] } }; s }
fn skip_from(v: Vec[i64], from: i64) -> i64 { var s: i64 = 0; var i = from; while i < v.len() { s = s * 3 + v[i]; i += 1 }; s }
fn div_from(from: i64) -> i64 { var s: i64 = 0; for i in (from % 50)..40 { s = s * 3 + i / 8 + i % 8; if i < 20 { s += (i as u8) as i64 } }; s }
fn table(i: i64) -> i64 { let t = [3, 1, 4, 1, 5, 9, 2, 6]; if i < 8 { t[i] } else { t[i & 7] } }
fn sum(v: Vec[i64]) -> i64 { var s: i64 = 0; for x in v { s += x }; s }
fn count_over(v: Vec[i64], t: i64) -> i64 { var c: i64 = 0; for x in v { if x > t { c += 1 } }; c }
fn largest(v: Vec[i64]) -> i64 { var m: i64 = 0; for i in 0..v.len() { if v[i] > m { m = v[i] } }; m }
fn prefix(mut v: Vec[i64]) { for i in 1..v.len() { v[i] = v[i] + v[i - 1] } }
fn shift_down(mut v: Vec[i64]) { for i in 1..v.len() { v[i - 1] = v[i] } }
fn shift_up(mut v: Vec[i64]) { for i in 1..v.len() { v[i] = v[i - 1] } }
fn reverse(mut v: Vec[i64]) { var i: i64 = 0; var j = v.len() - 1; while i < j { let t = v[i]; v[i] = v[j]; v[j] = t; i += 1; j -= 1 } }
fn sort(mut v: Vec[i64]) {
    for i in 1..v.len() { var j = i; while j > 0 && v[j - 1] > v[j] { let t = v[j]; v[j] = v[j - 1]; v[j - 1] = t; j -= 1 } }
}
fn axpy(mut c: Vec[i64], b: Vec[i64], k: i64) { var i: i64 = 0; while i < c.len() && i < b.len() { c[i] = c[i] + b[i] * k; i += 1 } }
fn first_scales(mut v: Vec[i64]) { for i in 0..v.len() { v[i] = v[i] * v[0] + 1 } }
fn grow_while(mut v: Vec[i64], n: i64) -> i64 { var s: i64 = 0; for i in 0..n % 40 { v.push(i * s); s += v.len() + v[v.len() / 2] }; s }
fn window(v: Vec[i64], from: i64, to: i64) -> i64 { var s: i64 = 0; for i in from..to { s += v[i] }; s }
fn stride(v: Vec[i64], step: i64) -> i64 { var s: i64 = 0; var i: i64 = 0; while i < v.len() { s = s * 7 + v[i]; i += 1 + (step & 7) }; s }
fn mod_index(v: Vec[i64]) -> i64 { var s: i64 = 0; for i in 0..200 { if v.len() > 0 { s = s * 5 + v[i % v.len()] + i % 7 } }; s }
fn matrix(v: Vec[i64], w: i64) -> i64 {
    let n = w & 7
    var s: i64 = 0
    for y in 0..n { for x in 0..n { let k = y * n + x; if k < v.len() { s += v[k] * (x - y) } } }
    s
}
fn bump_i32(mut v: Vec[i32]) { for i in 0..v.len() { v[i] = v[i] + 1 } }
fn bytes_hash(b: Bytes) -> i64 { var h: i64 = 5381; for i in 0..b.len() { h = h * 33 ^ (b[i] as i64) }; h }
fn bytes_class(b: Bytes) -> i64 { var n: i64 = 0; for i in 0..b.len() { if b[i] >= 48 && b[i] <= 57 { n += 1 } }; n }

fn fib(n: i64) -> i64 { let k = n & 15; if k < 2 { k } else { fib(k - 1) + fib(k - 2) } }
fn gcd(a: i64, b: i64) -> i64 { if b == 0 { a } else { gcd(b, a % b) } }
fn collatz(n: i64) -> i64 { var x = (n & 0xFFFF) + 1; var c: i64 = 0; while x != 1 && c < 500 { x = if x % 2 == 0 { x / 2 } else { x * 3 + 1 }; c += 1 }; c }

fn push_all(mut a: Acc, v: Vec[i64]) { for x in v { a.total += x; a.count += 1; a.log.push(a.total - a.count) } }
fn reread(mut a: Acc, k: i64) -> i64 { let before = a.total; a.total = k; let mid = a.total; if k > 3 { a.total += before }; before * 3 + mid * 5 + a.total }
fn in_loop(mut a: Acc, n: i64) -> i64 { var s: i64 = 0; for i in 0..n % 30 { s += a.total; if i % 3 == 0 { a.total += i } }; s }
impl Acc { fn mean(self) -> i64 { if self.count == 0 { 0 } else { self.total / self.count } } }

fn vm(ops: Vec[Op]) -> i64 {
    var st: Vec[i64] = Vec.new()
    var said: i64 = 0
    for op in ops {
        match op {
            .Push(x) => { st.push(x) },
            .Pop => { if st.len() > 0 { let _ = st.pop() } },
            .Add => { if st.len() > 1 { let a = st.pop(); let b = st.pop(); st.push(a + b) } },
            .Jump(d, c) => { if c { said += d } },
            .Say(t) => { said = said * 3 + str.len(t) },
        }
    }
    sum(st) ^ said
}
