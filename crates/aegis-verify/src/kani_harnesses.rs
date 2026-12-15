//! Bounded CBMC model-checking harnesses (`cargo kani -p aegis-verify --lib`).

use crate::kernel::{eval_perf_regression, verify_ratchet_step};

/// Bounded proof (`N <= 4`, `unwind = 6`): `verify_ratchet_step` rejects any index where `cur > base`.
#[kani::proof]
#[kani::unwind(6)]
fn proof_ratchet_step_monotonicity_bounded_4() {
    let base: [u32; 4] = [kani::any(), kani::any(), kani::any(), kani::any()];
    let cur: [u32; 4] = [kani::any(), kani::any(), kani::any(), kani::any()];
    let ok = verify_ratchet_step(&base, &cur);
    let idx: usize = kani::any();
    kani::assume(idx < 4);
    if ok {
        assert!(cur[idx] <= base[idx]);
    }
}

/// Bounded proof: `eval_perf_regression` never flags a current run below noise floor.
#[kani::proof]
fn proof_perf_noise_floor_protects_fast_runs() {
    let base: u64 = kani::any();
    let cur: u64 = kani::any();
    let pct: u64 = kani::any();
    let noise: u64 = kani::any();
    kani::assume(cur <= noise);
    assert!(!eval_perf_regression(base, cur, pct, noise));
}
