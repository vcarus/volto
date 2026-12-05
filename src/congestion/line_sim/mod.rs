//! A deterministic simulator that drives the real [`Bbr`] against a modelled
//! path, for tests only.
//!
//! The path drops a share of packets at random, which can change at given
//! times, can drop packets in episodes or all of them for a span, or as a
//! recorded sequence of packet fates says, can limit
//! the rate with a token-bucket policer or a queue, and delays each packet by
//! a fixed time each way, which can change at given times. The sender is a bulk sender that behaves as
//! quinn-proto 0.11.19 does under this crate's transport settings. It is never
//! short of data, except in a handshake, at [`Scenario::client_window`] or in
//! [`Scenario::idle`] when a scenario sets them. It sends
//! while in-flight data is under [`Controller::window`] and its pacer allows
//! it. It calls the controller in quinn's order and declares a loss by quinn's
//! rule.
//!
//! What of quinn is left out is listed on [`Sim`]. The random numbers come from
//! a seeded xorshift generator, so a run depends only on its [`Scenario`].

use std::time::Duration;

use path::Episodes;

mod copied;
mod path;
mod report;
mod reports;
mod sim;
mod tests;

const SEEDS: [u64; 3] = [1, 2, 3];

/// The episodes of V4: everything dropped for 7 ms on average, about once
/// every 147 ms, which is about 5 percent of the time.
const V4_EPISODES: Episodes = Episodes {
    quiet: Duration::from_millis(140),
    lossy: Duration::from_millis(7),
    share: 1.0,
};
