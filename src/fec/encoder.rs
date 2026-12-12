//! The sender's encoding window (RFC 8681 section 3.3) and the bursts it sends repairs for.

use std::time::{Duration, Instant};

use super::code::{coefficients, key, pad, write_symbol};
use super::gf::add_mul;
use super::{MAX_BURST, MAX_DATAGRAM, MAX_WINDOW, add, sub};

/// The sender of one protected flow: the sources it may still cover, and the open burst.
///
/// It keeps the symbols of the last `MAX_WINDOW` sources pushed and the repairs of one close, at
/// most `MAX_WINDOW + MAX_BURST` buffers of `MAX_SYMBOL` bytes, about 141 KiB. A push copies its
/// source and nothing more; a close computes exactly the repairs it yields.
pub(crate) struct Encoder {
    /// The source pushed with each sequence number, at the slot its low bits pick.
    history: Vec<Kept>,
    /// The newest sequence number pushed.
    newest: u32,
    /// The pushes in a row up to `newest`, each one past the one before, at most `MAX_WINDOW`.
    run: usize,
    /// The repairs the open burst plans if it fills, 1 to 32; 0 while no burst is open.
    planned: u8,
    /// The sources pushed into the open burst.
    sources: u8,
    /// The symbols of the last close's repairs.
    repairs: Vec<Vec<u8>>,
}

/// A source the window may cover.
#[derive(Default, Clone)]
struct Kept {
    /// Its symbol without padding: the length field, then the datagram.
    symbol: Vec<u8>,
    pushed: Option<Instant>,
}

/// One repair of a close.
pub(crate) struct Repair<'a> {
    /// The sequence number of the window's first source.
    pub(crate) first: u32,
    /// The sources in the window, 1 to `MAX_WINDOW`.
    pub(crate) size: u8,
    /// The repair's place in its burst, below the burst's sources.
    pub(crate) index: u8,
    /// The repair symbol, as long as the window's longest source symbol.
    pub(crate) symbol: &'a [u8],
}

impl Default for Encoder {
    fn default() -> Self {
        Self {
            history: vec![Kept::default(); MAX_WINDOW],
            newest: 0,
            run: 0,
            planned: 0,
            sources: 0,
            repairs: vec![Vec::new(); MAX_BURST],
        }
    }
}

impl Encoder {
    /// Opens a burst that plans `repairs` repairs, 1 to 32, when full; no burst is open.
    pub(crate) fn open(&mut self, repairs: u8) {
        assert!(self.planned == 0 && (1..=MAX_BURST).contains(&usize::from(repairs)));
        self.planned = repairs;
    }

    /// Whether the open burst holds `MAX_BURST` sources and has to be closed before the next push.
    pub(crate) fn is_full(&self) -> bool {
        usize::from(self.sources) == MAX_BURST
    }

    /// Adds source `seq`, a datagram of 1 to `MAX_DATAGRAM` bytes pushed at `now`, to the open
    /// burst, which is not full. A source that does not follow the newest pushed one starts the
    /// run again: the sources between were sent outside any burst, so no window reaches past them.
    /// A gap of a whole multiple of the sequence space is not seen; the window then still holds
    /// only sources pushed at most `age` before its close, and no flow sends 2^25 datagrams in that
    /// time.
    pub(crate) fn push(&mut self, seq: u32, datagram: &[u8], now: Instant) {
        assert!(self.planned > 0 && !self.is_full());
        assert!((1..=MAX_DATAGRAM).contains(&datagram.len()));
        if add(self.newest, 1) != seq {
            self.run = 0;
        }
        self.run = (self.run + 1).min(MAX_WINDOW);
        self.newest = seq;
        let kept = &mut self.history[slot(seq)];
        write_symbol(&mut kept.symbol, datagram);
        kept.pushed = Some(now);
        self.sources += 1;
    }

    /// Closes the open burst at `now` and yields its repairs; the next burst is opened by
    /// [`Encoder::open`].
    ///
    /// A burst of k sources yields `ceil(planned * k / 32)` repairs, which is at most k. Each
    /// covers the same window: the burst's sources, and before them the sources of the run pushed
    /// at most `age` before `now`, up to `MAX_WINDOW` in all.
    pub(crate) fn close(
        &mut self,
        now: Instant,
        age: Duration,
    ) -> impl Iterator<Item = Repair<'_>> {
        let burst = usize::from(std::mem::take(&mut self.sources));
        let planned = usize::from(std::mem::take(&mut self.planned));
        let count = (planned * burst).div_ceil(MAX_BURST);
        let size = if count == 0 {
            0
        } else {
            self.window(burst, now, age)
        };
        let first = sub(self.newest, offset(size.saturating_sub(1)));
        let window = (0..size).map(|i| &self.history[slot(add(first, offset(i)))].symbol);
        let len = window.clone().map(Vec::len).max().unwrap_or_default();
        let mut drawn = [0; MAX_WINDOW];
        for (index, repair) in (0..).zip(&mut self.repairs[..count]) {
            coefficients(key(self.newest, index), &mut drawn[..size]);
            repair.clear();
            pad(repair, len);
            for (symbol, &c) in window.clone().zip(&drawn) {
                add_mul(&mut repair[..symbol.len()], c, symbol);
            }
        }
        let size = u8::try_from(size).expect("at most MAX_WINDOW");
        (0..)
            .zip(&self.repairs[..count])
            .map(move |(index, symbol)| Repair {
                first,
                size,
                index,
                symbol,
            })
    }

    /// How many sources the repairs of a burst of the last `burst` pushed cover at `now`: those of
    /// the burst, and before them each source of the run pushed at most `age` before `now`, up to
    /// `MAX_WINDOW` in all.
    fn window(&self, burst: usize, now: Instant, age: Duration) -> usize {
        debug_assert!(burst <= self.run);
        let young = |back| {
            self.history[slot(sub(self.newest, offset(back)))]
                .pushed
                .is_some_and(|pushed| now.saturating_duration_since(pushed) <= age)
        };
        (burst..self.run)
            .find(|&back| !young(back))
            .unwrap_or(self.run)
    }
}

/// The slot of `seq` in the history.
fn slot(seq: u32) -> usize {
    usize::from(seq.to_le_bytes()[0]) % MAX_WINDOW
}

/// A count of sources, at most `MAX_WINDOW`, as a distance in sequence numbers.
fn offset(n: usize) -> u32 {
    u32::try_from(n).expect("at most MAX_WINDOW")
}
