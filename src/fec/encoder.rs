//! The sender's encoding window (RFC 8681 section 3.3) and the bursts it sends repairs for.

use std::ops::Range;
use std::time::{Duration, Instant};

use super::code::{coefficients, key, write_symbol};
use super::gf::{add_mul, mul_into};
use super::rule::need;
use super::{MAX_BURST, MAX_DATAGRAM, MAX_WINDOW, add, sub};

/// The most repairs a close leaves for the flow going quiet ([`Encoder::close`]).
pub(crate) const QUIET: usize = 2;

/// The sender of one protected flow: the sources it may still cover, and the open burst.
///
/// It keeps the symbols of the last `MAX_WINDOW` sources pushed and the repairs of one burst, at
/// most `MAX_WINDOW + MAX_BURST` buffers of `MAX_SYMBOL` bytes, about 141 KiB. A push copies its
/// source and nothing more; [`Encoder::repairs`] computes exactly the repairs it yields.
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
    /// The symbols of the repairs computed last, by index.
    repairs: Vec<Vec<u8>>,
}

/// A source the window may cover.
#[derive(Default, Clone)]
struct Kept {
    /// Its symbol without padding: the length field, then the datagram.
    symbol: Vec<u8>,
    pushed: Option<Instant>,
}

/// Repairs over one encoding window, which ends with the newest source of the close that gave it.
#[derive(Default)]
pub(crate) struct Window {
    /// The sequence number of the window's first source.
    first: u32,
    /// The sources in the window.
    size: usize,
    /// The repairs' places in their burst.
    indexes: Range<usize>,
    /// The repairs a burst sends at least; an index at or past it is extra.
    share: usize,
}

#[cfg(test)]
impl Window {
    /// Sequence number of the first source covered by this window.
    pub(crate) fn first(&self) -> u32 {
        self.first
    }

    /// Number of sources covered by this window.
    pub(crate) fn size(&self) -> usize {
        self.size
    }

    /// Repair index range in the closed burst.
    pub(crate) fn indexes(&self) -> Range<usize> {
        self.indexes.clone()
    }

    /// Base repair share; repair indexes at or above this are marked `extra`.
    pub(crate) fn share(&self) -> usize {
        self.share
    }
}

/// One repair of a close.
pub(crate) struct Repair<'a> {
    /// The sequence number of the window's first source.
    pub(crate) first: u32,
    /// The sources in the window, 1 to `MAX_WINDOW`.
    pub(crate) size: u8,
    /// The repair's place in its burst, below `MAX_BURST`.
    pub(crate) index: u8,
    /// Whether the repair is past the `ceil(R * k / 32)` that a burst of k sources at R sends at
    /// least: one that `rule::need` adds to a burst alone in its window, or one the close left for
    /// the flow going quiet.
    pub(crate) extra: bool,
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
    /// The bytes of room in the symbols the encoder keeps, sources and repairs, for the test that
    /// weighs a flow.
    pub(crate) fn symbol_room(&self) -> usize {
        let sources = self.history.iter().map(|kept| kept.symbol.capacity());
        sources.chain(self.repairs.iter().map(Vec::capacity)).sum()
    }

    /// Opens a burst that plans `repairs` repairs, 1 to 32, when full; no burst is open.
    pub(crate) fn open(&mut self, repairs: u8) {
        assert!(self.planned == 0 && (1..=MAX_BURST).contains(&usize::from(repairs)));
        self.planned = repairs;
    }

    /// Whether the open burst holds `MAX_BURST` sources and has to be closed before the next push.
    pub(crate) fn is_full(&self) -> bool {
        usize::from(self.sources) == MAX_BURST
    }

    /// Current unbroken contiguous run length (`0..=MAX_WINDOW`) for formal tests.
    #[cfg(test)]
    pub(crate) fn run_for_tests(&self) -> usize {
        self.run
    }

    /// Most recently pushed sequence number for formal tests.
    #[cfg(test)]
    pub(crate) fn newest_for_tests(&self) -> u32 {
        self.newest
    }

    /// Number of sources pushed into the currently open burst for formal tests.
    #[cfg(test)]
    pub(crate) fn sources_for_tests(&self) -> u8 {
        self.sources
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

    /// Closes the open burst at `now`: the window of its repairs, and that of the repairs it
    /// leaves for the flow going quiet, if any. The next burst is opened by [`Encoder::open`].
    ///
    /// Each repair covers the same window: the burst's sources, and before them the sources of the
    /// run pushed at most `age` before `now`, up to `MAX_WINDOW` in all. A burst of k sources that
    /// plans R yields `ceil(R * k / 32)` repairs when its window reaches back past its own sources.
    /// When the window holds only the burst, nothing else covers its sources, and it yields
    /// need(k, R) of `rule::need`, at least that share and at most R.
    ///
    /// A close whose window reaches back sent its share, which is enough only because later closes
    /// cover its sources as well. The last burst before the flow goes quiet has no later close. So
    /// the close leaves at most [`QUIET`] repairs towards need(w, R), w the window's size up to 32,
    /// over its own window with the indexes after its own repairs. need(w, R) is at most R, so a
    /// burst sends at most R repairs, at the close and after it together, and no index past 31: R
    /// is what the peer asked per burst.
    ///
    /// The sources of the last burst gain from the quiet repairs fully. A repair of the burst
    /// before can have the same key (`code::key`), and when its window starts at the same source,
    /// a quiet repair adds nothing for that burst's sources unless that earlier repair was lost.
    ///
    /// A close with no source pushed is no burst: it gives no repair, and a debug build panics.
    pub(crate) fn close(&mut self, now: Instant, age: Duration) -> (Window, Option<Window>) {
        let burst = usize::from(std::mem::take(&mut self.sources));
        let planned = std::mem::take(&mut self.planned);
        debug_assert!(burst > 0, "a close with no source pushed");
        if burst == 0 {
            return (Window::default(), None);
        }
        let size = self.window(burst, now, age);
        let (share, count, left) = close_counts(burst, planned, size);
        let first = sub(self.newest, offset(size - 1));
        let quiet = (left > 0).then_some(Window {
            first,
            size,
            indexes: count..count + left,
            share: 0,
        });
        let close = Window {
            first,
            size,
            indexes: 0..count,
            share,
        };
        (close, quiet)
    }

    /// Computes the repairs of `window`, a window [`Encoder::close`] gave, and yields them. A
    /// window whose sources a later push may have overwritten in the history yields none.
    pub(crate) fn repairs(&mut self, window: &Window) -> impl Iterator<Item = Repair<'_>> {
        let (first, size, share) = (window.first, window.size, window.share);
        let current = add(first, offset(size.saturating_sub(1))) == self.newest;
        let indexes = if current {
            window.indexes.clone()
        } else {
            0..0
        };
        let sources = (0..size).map(|i| &self.history[slot(add(first, offset(i)))].symbol);
        let len = sources.clone().map(Vec::len).max().unwrap_or_default();
        let mut drawn = [0; MAX_WINDOW];
        for (index, repair) in indexes.clone().zip(&mut self.repairs[indexes.clone()]) {
            coefficients(key(self.newest, place(index)), &mut drawn[..size]);
            if repair.len() < len {
                repair.reserve_exact(len - repair.len());
                repair.resize(len, 0);
            } else {
                repair.truncate(len);
            }
            let mut iter = sources.clone().zip(&drawn);
            if let Some((first_sym, &first_c)) = iter.next() {
                mul_into(&mut repair[..first_sym.len()], first_c, first_sym);
                repair[first_sym.len()..len].fill(0);
                for (symbol, &c) in iter {
                    add_mul(&mut repair[..symbol.len()], c, symbol);
                }
            }
        }
        let size = u8::try_from(size).expect("at most MAX_WINDOW");
        indexes
            .clone()
            .zip(&self.repairs[indexes])
            .map(move |(index, symbol)| Repair {
                first,
                size,
                index: place(index),
                extra: index >= share,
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

/// Computes `(share, count, left)` for a closed burst of `burst` sources planning `planned`
/// repairs over a window of `size` sources (`1 <= burst <= size <= MAX_WINDOW`,
/// `1 <= planned <= MAX_BURST`).
pub(crate) fn close_counts(burst: usize, planned: u8, size: usize) -> (usize, usize, usize) {
    debug_assert!((1..=MAX_BURST).contains(&burst));
    debug_assert!((1..=MAX_BURST).contains(&usize::from(planned)));
    debug_assert!((burst..=MAX_WINDOW).contains(&size));
    let share = (usize::from(planned) * burst).div_ceil(MAX_BURST);
    let count = if size == burst {
        need(burst, planned)
    } else {
        share
    };
    let left = need(size.min(MAX_BURST), planned)
        .saturating_sub(count)
        .min(QUIET)
        .min(MAX_BURST - count);
    (share, count, left)
}

/// The slot of `seq` in the history.
fn slot(seq: u32) -> usize {
    usize::from(seq.to_le_bytes()[0]) % MAX_WINDOW
}

/// A count of sources, at most `MAX_WINDOW`, as a distance in sequence numbers.
fn offset(n: usize) -> u32 {
    u32::try_from(n).expect("at most MAX_WINDOW")
}

/// A repair's index, below `MAX_BURST`, as the trailer carries it.
fn place(index: usize) -> u8 {
    u8::try_from(index).expect("below MAX_BURST")
}
