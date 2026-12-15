//! Exhaustive concurrency schedule verification using `loom` (under `--cfg loom`).
#![allow(missing_docs, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_verify::ScopeLockTable;

#[cfg(loom)]
#[test]
fn loom_disjoint_and_overlapping_scope_locks() {
    loom::model(|| {
        let table = ScopeLockTable::new();
        let t1 = table.clone();
        let t2 = table.clone();

        // Thread 1 claims scope bitmask 0b0011; Thread 2 claims overlapping 0b0110.
        // Invariant: both threads must NEVER simultaneously hold overlapping scopes.
        let h1 = loom::thread::spawn(move || {
            if t1.try_acquire(0b0011) {
                assert_eq!(t1.snapshot() & 0b0011, 0b0011);
                t1.release(0b0011);
                true
            } else {
                false
            }
        });
        let h2 = loom::thread::spawn(move || {
            if t2.try_acquire(0b0110) {
                assert_eq!(t2.snapshot() & 0b0110, 0b0110);
                t2.release(0b0110);
                true
            } else {
                false
            }
        });

        let a = h1.join().unwrap();
        let b = h2.join().unwrap();
        assert!(a || b);
        assert_eq!(table.snapshot(), 0);
    });
}

#[cfg(not(loom))]
#[test]
fn std_sanity_scope_lock_table() {
    let table = ScopeLockTable::new();
    assert!(table.try_acquire(0b0011));
    assert!(!table.try_acquire(0b0110));
    table.release(0b0011);
    assert!(table.try_acquire(0b0110));
    table.release(0b0110);
    assert_eq!(table.snapshot(), 0);
}
