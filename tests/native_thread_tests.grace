// grace test tests/native_thread_tests.grace --backend native
// Rendezvous points keep scheduling order irrelevant, even on one CPU.
use std.thread
use std.thread.{ThreadPool}
use std.sync
use std.sync.{AtomicI64, Barrier, Channel, Condvar, Once, RawMutex, RawRwLock, RecvError, Semaphore, Shared}

fn worker_id() -> i64 {
    thread.yield_now()
    thread.sleep_ns(1000000)
    thread.current_id()
}

fn spawn_and_leave(done: AtomicI64) {
    let worker = thread.spawn(|| {
        let _ = done.fetch_add(1)
        0
    })
    assert worker.is_valid()
}

test "native spawn, function reference, captured result and scope join" {
    let parent = thread.current_id()
    var child = thread.spawn(worker_id)
    assert child.is_valid()
    let id = child.join()
    assert id > 0 && id != parent
    assert !child.is_valid()
    assert child.join() == id

    let base = 1 << 40
    var captured = thread.spawn(|| { 17 - base })
    assert captured.is_valid()
    assert captured.join() == 17 - base

    let done = AtomicI64.new(0)
    spawn_and_leave(done)
    assert done.load() == 1
}

test "atomic bitwise fetch operations preserve high bits and return the old value" {
    let hi = 1 << 48
    let a = AtomicI64.new(hi + 3)
    assert sync.atomic_fetch_or(a, 4) == hi + 3
    assert sync.atomic_fetch_and(a, hi + 5) == hi + 7
    assert sync.atomic_fetch_xor(a, hi + 1) == hi + 5
    assert sync.atomic_swap(a, -1) == 4
    assert a.load() == -1
}

test "once publishes initialization and a reusable barrier elects one leader per round" {
    let start = Barrier.new(3)
    let once = Once.new()
    let calls = AtomicI64.new(0)
    let init = || { let _ = calls.fetch_add(1) }
    let run = || {
        var leaders = 0
        var i = 0
        while i < 64 {
            if start.wait() { leaders += 1 }
            once.call_once(init)
            assert calls.load() == 1
            i += 1
        }
        leaders
    }
    var a = thread.spawn(run)
    var b = thread.spawn(run)
    assert a.is_valid() && b.is_valid()
    let mine = run()
    assert mine + a.join() + b.join() == 64
    assert calls.load() == 1
}

test "condition variable releases and reacquires its mutex across a broadcast" {
    let mu = RawMutex.new()
    let cv = Condvar.new()
    let ready = Semaphore.new(0)
    var open = AtomicI64.new(0)
    let resumed = AtomicI64.new(0)
    let waiter = || {
        mu.lock()
        ready.release()
        while open.load() == 0 { cv.wait_raw(mu) }
        assert !mu.try_lock()
        let _ = resumed.fetch_add(1)
        cv.notify_one()
        mu.unlock()
        1
    }
    var a = thread.spawn(waiter)
    var b = thread.spawn(waiter)
    assert a.is_valid() && b.is_valid()
    ready.acquire()
    ready.acquire()
    mu.lock()
    open.store(1)
    cv.notify_all()
    while resumed.load() < 2 { cv.wait_raw(mu) }
    mu.unlock()
    assert a.join() + b.join() == 2
}

test "readers overlap and writers serialize a read-modify-write operation" {
    let rw = RawRwLock.new()
    let ready = Semaphore.new(0)
    let release = Semaphore.new(0)
    rw.read_lock()
    var reader = thread.spawn(|| {
        rw.read_lock()
        ready.release()
        release.acquire()
        rw.read_unlock()
        1
    })
    assert reader.is_valid()
    ready.acquire()
    rw.read_unlock()
    release.release()
    assert reader.join() == 1

    var value = AtomicI64.new(0)
    let write = || {
        var i = 0
        while i < 2000 {
            rw.write_lock()
            value.store(value.load() + 1)
            rw.write_unlock()
            i += 1
        }
        i
    }
    var writer = thread.spawn(write)
    assert writer.is_valid()
    assert write() == 2000
    assert writer.join() == 2000
    assert value.load() == 4000
}

test "bounded channel distinguishes zero from closure and drains in FIFO order" {
    let ch = Channel[i64].new(2)
    let empty_v = ch.try_recv() catch e => {
        assert e == RecvError.Empty
        -5
    }
    assert empty_v == -5
    assert ch.try_send(0)
    assert ch.try_send(-7)
    assert !ch.try_send(1)
    assert ch.len() == 2
    let r0 = ch.try_recv() catch _ => -99
    assert r0 == 0
    assert ch.send(0)
    ch.close()
    ch.close()
    assert !ch.send(4) && !ch.try_send(4)
    assert ch.recv_or(99) == -7
    let r1 = ch.recv() catch _ => -99
    assert r1 == 0
    let closed_v = ch.recv() catch e => {
        assert e == RecvError.Closed
        9
    }
    assert closed_v == 9
    assert ch.len() == 0
}

test "closing a full channel releases a sender without losing buffered data" {
    let ch = Channel[i64].new(1)
    let started = Semaphore.new(0)
    assert ch.send(7)
    var sender = thread.spawn(|| {
        started.release()
        if ch.send(9) { 1 } else { 0 }
    })
    assert sender.is_valid()
    started.acquire()
    ch.close()
    assert sender.join() == 0
    assert ch.recv_or(0) == 7
}

test "two producers and two consumers share a small ring through repeated wraparound" {
    let ch = Channel[i64].new(3)
    let produce = || {
        var i = 0
        while i < 1000 {
            assert ch.send(i)
            i += 1
        }
        i
    }
    let count = AtomicI64.new(0)
    let consume = || {
        var sum = 0
        while true {
            let item = ch.recv() catch _ => break
            sum += item
            let _ = count.fetch_add(1)
        }
        sum
    }
    var p1 = thread.spawn(produce)
    var p2 = thread.spawn(produce)
    var c1 = thread.spawn(consume)
    var c2 = thread.spawn(consume)
    assert p1.is_valid() && p2.is_valid() && c1.is_valid() && c2.is_valid()
    assert p1.join() + p2.join() == 2000
    ch.close()
    assert c1.join() + c2.join() == 999000
    assert count.load() == 2000
}

test "bounded pool rejects excess work, waits for completion and drains on shutdown" {
    let started = Semaphore.new(0)
    let gate = Semaphore.new(0)
    let count = AtomicI64.new(0)
    var pool = ThreadPool.with_capacity(1, 1)
    assert pool.size() == 1
    assert pool.submit(|| {
        started.release()
        gate.acquire()
    })
    started.acquire()
    let increment = || { let _ = count.fetch_add(1) }
    assert pool.try_submit(increment)
    assert !pool.try_submit(increment)
    gate.release()
    pool.wait()
    assert count.load() == 1
    assert pool.submit(increment)
    pool.shutdown()
    assert count.load() == 2
    assert pool.size() == 0
    assert !pool.submit(increment)
    assert !pool.try_submit(increment)
    pool.wait()
    pool.shutdown()
}

fn pool_batch(count: AtomicI64) {
    let pool = ThreadPool.new(2)
    assert pool.size() == 2
    let increment = || { let _ = count.fetch_add(1) }
    var i = 0
    while i < 1000 {
        assert pool.submit(increment)
        i += 1
    }
}

test "pool scope exit joins workers and completes all accepted jobs" {
    let count = AtomicI64.new(0)
    pool_batch(count)
    assert count.load() == 1000
}

fn submit_sums(pool: ThreadPool, count: AtomicI64) {
    var i = 0
    while i < 128 {
        let n = i
        assert pool.submit(|| { let _ = count.fetch_add(n) })
        i += 1
    }
}

test "queued callbacks keep independent captures after their creator returns" {
    let gate = Semaphore.new(0)
    let started = Semaphore.new(0)
    let sum = AtomicI64.new(0)
    var pool = ThreadPool.with_capacity(1, 128)
    assert pool.submit(|| {
        started.release()
        gate.acquire()
    })
    started.acquire()
    submit_sums(pool, sum)
    let rejected = 1000000
    assert !pool.try_submit(|| { let _ = sum.fetch_add(rejected) })
    gate.release()
    pool.wait()
    assert sum.load() == (127 * 128) / 2
    pool.shutdown()
}

test "thread capture preserves typed vector stride and a floating value" {
    var values = Vec[i32].zeroed(3)
    values[0] = -19
    values[1] = 1234
    values[2] = 27
    let factor = 1.25
    var worker = thread.spawn(move || {
        ((values[1] + values[2] + values[0]) as f64 * factor) as i64
    })
    assert worker.is_valid()
    assert worker.join() == 1552
    assert worker.join() == 1552
}

struct Watched { dropped: Shared[AtomicI64], n: i64 }
impl Watched { fn __drop(mut self) { let _ = self.dropped.get().fetch_add(self.n) } }

fn detach_one(gate: Shared[AtomicI64], seen: Shared[AtomicI64]) {
    let g = gate.clone()
    let w = Watched { dropped: seen.clone(), n: 100 }
    thread.spawn(move || {
        while g.get().load() == 0 { thread.sleep_ns(100000) }
        w.dropped.get().fetch_add(w.n - 99)
    }).detach()
}

test "a detached thread outlives its creator and drops what was moved into it once" {
    let gate = Shared.new(AtomicI64.new(0))
    let seen = Shared.new(AtomicI64.new(0))
    detach_one(gate, seen) // would wait for ever if dropping the handle joined
    assert seen.get().load() == 0
    gate.get().store(1)
    for _ in 0..5000 {
        if seen.get().load() >= 101 { break }
        thread.sleep_ns(1000000)
    }
    assert seen.get().load() == 101
}

test "finished detached threads are freed" {
    let ran = Shared.new(AtomicI64.new(0))
    for i in 0..3000 {
        let r = ran.clone()
        thread.spawn(move || { r.get().fetch_add(1) }).detach()
        // 2 MiB of stack each: a machine could not map 3000 of them at once
        while ran.get().load() < i - 50 { thread.yield_now() }
    }
    for _ in 0..5000 {
        if ran.get().load() == 3000 { break }
        thread.sleep_ns(1000000)
    }
    assert ran.get().load() == 3000
}
