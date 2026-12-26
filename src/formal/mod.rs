//! Exhaustive finite-state model checking of Volto's resource, eviction, accounting, packet-number
//! deduplication, and pre-authentication CRYPTO stream reassembly state machines (D169).
//!
//! Each check explores 100% of reachable states in a bounded transition graph via breadth-first
//! search (`BTreeSet` + `VecDeque`) and replays every reachable transition sequence directly
//! against the real crate implementation, asserting safety, conservation, atomicity, and
//! reference-model equivalence at every step. The HTTP/3 `BufferBudget` model check lives beside
//! its implementation in `src/h3/frame/budget.rs` so HTTP/3 internals stay behind `src/h3api.rs`
//! (D78).

use std::net::SocketAddr;

mod client;
mod congestion;
mod fec;
mod gate;
mod nw_decide;
mod percent;
mod quic;
mod server;

pub(super) fn peer(id: u16) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 10], 10_000 + id))
}
