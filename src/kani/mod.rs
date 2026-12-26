//! Bit-precise symbolic bounded model-checking proofs driven by Kani (`#[cfg(kani)]`, D169).
//!
//! Each `#[kani::proof]` harness verifies panic-freedom (`overflow-checks = true`), slice-bounds
//! safety, and exact specification invariants across all possible bit patterns of its symbolic
//! inputs using CBMC and Kissat.

mod client;
mod congestion;
mod fec;
mod framing;
mod policy;
mod quic;
