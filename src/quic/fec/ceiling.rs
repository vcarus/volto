//! The ceiling on a flow's repairs: a token bucket over the flow's sources and over the bytes its
//! repairs take beyond them.
//!
//! The bucket holds at most its depth in bytes, fills at its rate and is drained by every source
//! the flow sends, never below zero. The repairs of a burst, at its close and after it, drain it by
//! the bytes they take beyond those of the burst's own sources. A burst's share of repairs is at
//! most its count of sources, so only the repairs past the share, or repairs as long as an older,
//! longer source of their window, drain it. A refused repair drains nothing. The flow is over the
//! ceiling from the moment a drain finds the bucket short of its length until the bucket holds half
//! its depth again. A burst opens only while the flow is not over the ceiling. Each flow has its
//! own depth and rate, [`DEPTH`] and [`RATE`] until the caller sets others.
//!
//! So a flow's repair bytes are at most the bytes the bucket let through: its depth, and its rate
//! from then on, with the slack of one burst. That is the burst open when the bucket ran short,
//! whose later sources and repairs still go out and drain only what the bucket holds.
//!
//! Half the depth bounds how long a flow over the ceiling must stay under the rate before it is
//! protected again: `depth / 2 / rate` seconds from empty with nothing sent. A pause shorter than
//! that inside a download does not bring protection back.

use std::time::Instant;

/// The depth a flow starts with: the size of a burst that stays protected whole when the flow
/// starts from rest. A page load of a few megabytes does; a download does not.
pub(crate) const DEPTH: u32 = 4_000_000;

/// The rate in bytes a second a flow starts with: the sustained rate under which a flow stays
/// protected.
pub(crate) const RATE: u32 = 1_000_000;

/// The deepest bucket a server sets for a client, whatever the client asks: four times [`DEPTH`],
/// so a client cannot have the server spend its uplink on a burst larger than a large page.
pub(crate) const MOST_DEPTH: u32 = 16_000_000;

/// The fastest rate a server sets for a client, whatever the client asks: four times [`RATE`], so
/// that repairs never take more than this share of the server's uplink for one flow.
pub(crate) const MOST_RATE: u32 = 4_000_000;

#[derive(Debug)]
pub(crate) struct Bucket {
    depth: f64,
    rate: f64,
    /// `None` until the first drain, while the bucket is full at `depth`.
    active: Option<Active>,
}

#[derive(Debug)]
struct Active {
    bytes: f64,
    at: Instant,
    over: bool,
}

impl Bucket {
    /// A full bucket of [`DEPTH`] filled at [`RATE`], not yet drained.
    pub(crate) fn new() -> Self {
        Self {
            depth: f64::from(DEPTH),
            rate: f64::from(RATE),
            active: None,
        }
    }

    /// Makes the bucket `depth` bytes deep, filled at `rate` bytes a second from `now`. While no
    /// drain has occurred, the bucket starts full at `depth`; once active, what it holds is cut to
    /// the new depth without refilling. A depth of 0 protects no burst.
    pub(crate) fn set(&mut self, depth: u32, rate: u32, now: Instant) {
        if let Some(active) = &mut self.active {
            fill(active, self.depth, self.rate, now);
            active.bytes = active.bytes.min(f64::from(depth));
        }
        self.depth = f64::from(depth);
        self.rate = f64::from(rate);
    }

    /// Drains `len` bytes sent at `now`, and returns whether the flow is over the ceiling with
    /// them.
    pub(crate) fn drain(&mut self, len: usize, now: Instant) -> bool {
        let active = self.active.get_or_insert(Active {
            bytes: self.depth,
            at: now,
            over: false,
        });
        fill(active, self.depth, self.rate, now);
        let len = f64::from(u32::try_from(len).unwrap_or(u32::MAX));
        if active.bytes >= self.depth / 2.0 {
            active.over = false;
        }
        if active.bytes < len {
            active.over = true;
        }
        active.bytes = (active.bytes - len).max(0.0);
        active.over
    }

    /// Configured depth in bytes, for formal BFS verification (D169).
    #[cfg(test)]
    pub(crate) fn depth(&self) -> f64 {
        self.depth
    }

    /// Configured refill rate in bytes per second, for formal BFS verification (D169).
    #[cfg(test)]
    pub(crate) fn rate(&self) -> f64 {
        self.rate
    }

    /// Current byte level once active, or `None` before the first drain (D169).
    #[cfg(test)]
    pub(crate) fn bytes(&self) -> Option<f64> {
        self.active.as_ref().map(|a| a.bytes)
    }

    /// Current latched over-ceiling flag once active, or `None` before the first drain (D169).
    #[cfg(test)]
    pub(crate) fn is_over(&self) -> Option<bool> {
        self.active.as_ref().map(|a| a.over)
    }
}

fn fill(active: &mut Active, depth: f64, rate: f64, now: Instant) {
    let filled = now.saturating_duration_since(active.at).as_secs_f64() * rate;
    active.bytes = (active.bytes + filled).min(depth);
    active.at = active.at.max(now);
}
