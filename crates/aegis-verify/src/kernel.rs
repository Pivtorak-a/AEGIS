//! Re-exports the shared production verification kernel from `aegis_core::kernel`
//! so Miri, Loom, Kani, and `cargo-mutants` verify the exact functions used at runtime (`F09`).

pub use aegis_core::kernel::{
    eval_perf_regression, has_back_edge_cycle, verify_ratchet_step, vertex_reaches_self,
    ScopeLockTable,
};
