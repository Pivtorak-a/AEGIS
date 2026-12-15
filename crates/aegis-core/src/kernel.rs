//! Shared pure decision kernel verified with unit tests, `cargo-mutants`, Miri,
//! Proptest, Kani, and `#[cfg(loom)]`, and executed directly in production gates/controllers (`F09`).

#[cfg(loom)]
use loom::sync::{Arc, Mutex};
#[cfg(not(loom))]
use std::sync::{Arc, Mutex};

/// Pure bounded ratchet check over aligned `(baseline, current)` count slices.
///
/// Returns `true` iff every rule index satisfies `current[i] <= baseline[i]`.
///
///
/// ```
/// use aegis_core::verify_ratchet_step;
/// assert!(verify_ratchet_step(&[2, 1], &[1, 1]));
/// assert!(!verify_ratchet_step(&[2, 1], &[0, 2]));
/// ```
#[must_use]
pub fn verify_ratchet_step(baseline: &[u32], current: &[u32]) -> bool {
    if baseline.iter().zip(current.iter()).any(|(&b, &c)| c > b) {
        return false;
    }
    current.iter().skip(baseline.len()).all(|&c| c == 0)
}

/// Pure BFS reachability check (`<= 32` vertices) testing whether `start` can reach itself along `>= 1` edges.
///
/// ```
/// assert!(!aegis_core::vertex_reaches_self(&[0b10, 0], 0));
/// ```
#[must_use]
pub fn vertex_reaches_self(adj_masks: &[u32], start: usize) -> bool {
    let n = adj_masks.len();
    if start >= n || start >= 32 {
        return false;
    }
    let mut visited: u32 = 0;
    let mut frontier: u32 = adj_masks[start];
    for _step in 0..32 {
        if frontier == 0 {
            break;
        }
        let bit = frontier.trailing_zeros() as usize;
        if bit == start {
            return true;
        }
        let mask = 1_u32 << bit;
        frontier &= !mask;
        if (visited & mask) == 0 && bit < n {
            visited |= mask;
            frontier |= adj_masks[bit] & !visited;
        }
    }
    false
}

/// Pure back-edge cycle check on a small indexed graph represented by adjacency matrix rows (`u32` bitmasks).
///
/// For node count `n <= 32`, checks whether any vertex can reach itself along `>= 1` edge via BFS.
///
/// ```
/// assert!(aegis_core::has_back_edge_cycle(&[0b10, 0b01]));
/// ```
#[must_use]
pub fn has_back_edge_cycle(adj_masks: &[u32]) -> bool {
    let n = adj_masks.len().min(32);
    (0..n).any(|start| vertex_reaches_self(adj_masks, start))
}

/// Pure statistical performance regression decision (integer scaled picoseconds / nanoseconds).
///
/// Returns `true` when `cur_lower_ns` exceeds `base_upper_ns * (100 + max_pct) / 100 + noise_floor_ns`.
///
/// ```
/// assert!(aegis_core::eval_perf_regression(100, 131, 25, 5));
/// ```
#[must_use]
pub const fn eval_perf_regression(
    base_upper_ns: u64,
    cur_lower_ns: u64,
    max_regression_pct: u64,
    noise_floor_ns: u64,
) -> bool {
    let scaled = base_upper_ns.saturating_mul(100_u64.saturating_add(max_regression_pct)) / 100;
    let threshold = scaled.saturating_add(noise_floor_ns);
    cur_lower_ns > threshold
}

/// Thread-safe bitmask lock table modeling disjoint file-scope acquisition in `ConcurrencyController`.
///
/// Compatible with both `std::sync::Mutex` and `loom::sync::Mutex` for exhaustive schedule checking.
#[derive(Clone, Debug)]
pub struct ScopeLockTable {
    active_mask: Arc<Mutex<u32>>,
}

impl Default for ScopeLockTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ScopeLockTable {
    /// Creates an empty lock table with zero active file masks.
    #[must_use]
    pub fn new() -> Self {
        Self {
            active_mask: Arc::new(Mutex::new(0)),
        }
    }

    /// Attempts to acquire all bits in `scope_mask`; returns `false` on any overlap, zero mask, or poison.
    #[must_use]
    pub fn try_acquire(&self, scope_mask: u32) -> bool {
        if scope_mask == 0 {
            return false;
        }
        let Ok(mut guard) = self.active_mask.lock() else {
            return false;
        };
        if (*guard & scope_mask) != 0 {
            return false;
        }
        *guard |= scope_mask;
        true
    }

    /// Releases previously acquired `scope_mask` bits.
    pub fn release(&self, scope_mask: u32) {
        if let Ok(mut guard) = self.active_mask.lock() {
            *guard &= !scope_mask;
        }
    }

    /// Reads current active mask snapshot.
    #[must_use]
    pub fn snapshot(&self) -> u32 {
        self.active_mask.lock().map_or(0, |g| *g)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ratchet_kernel_exhaustive_branches() {
        assert!(verify_ratchet_step(&[2, 1], &[2, 0]));
        assert!(verify_ratchet_step(&[2, 1], &[1]));
        assert!(!verify_ratchet_step(&[2, 1], &[3, 1]));
        assert!(!verify_ratchet_step(&[2], &[2, 1]));
        assert!(verify_ratchet_step(&[2], &[2, 0]));
        assert!(verify_ratchet_step(&[0], &[0]));
    }

    #[test]
    fn back_edge_cycle_detection() {
        assert!(!has_back_edge_cycle(&[0b010, 0b100, 0b000]));
        assert!(has_back_edge_cycle(&[0b000, 0b010]));
        assert!(has_back_edge_cycle(&[0b010, 0b100, 0b001]));
        assert!(has_back_edge_cycle(&[0b010, 0b100, 0b010]));
        // Ensures `visited` prevents bit 1<->2 loop from starving bit 3 in `vertex_reaches_self(..., 0)`
        assert!(vertex_reaches_self(&[0b0010, 0b0100, 0b1010, 0b0001], 0));
        assert!(!vertex_reaches_self(&[], 0));
        assert!(!vertex_reaches_self(&[0; 33], 32));
        assert!(!has_back_edge_cycle(&[0b100, 0b000]));
        assert!(!has_back_edge_cycle(&[0b1000, 0b0000]));
        assert!(!has_back_edge_cycle(&[]));
    }

    #[test]
    fn perf_regression_thresholds() {
        assert!(!eval_perf_regression(1000, 1700, 20, 500));
        assert!(eval_perf_regression(1000, 1701, 20, 500));
        assert!(!eval_perf_regression(100, 400, 0, 500));
    }

    #[test]
    fn scope_lock_table_disjoint_and_overlap() {
        let table = ScopeLockTable::default();
        assert!(!table.try_acquire(0));
        assert!(table.try_acquire(0b0011));
        assert!(!table.try_acquire(0b0110));
        assert!(table.try_acquire(0b1100));
        assert_eq!(table.snapshot(), 0b1111);
        table.release(0b0011);
        assert_eq!(table.snapshot(), 0b1100);
        assert!(table.try_acquire(0b0010));
    }
}
