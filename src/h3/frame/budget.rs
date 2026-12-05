//! What one connection may hold in unfinished buffered frames (D77): the
//! shared counter and the share each buffered frame takes of it.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::MAX_BUFFERED_FRAME;
use crate::h3::HEADERS_BUFFER_BUDGET;
use crate::h3::error::Violation;
use crate::varint::len_u64;

// D77's boundary, written as arithmetic rather than only as prose: the
// connection budget is a whole number of largest-allowed buffered frames, and
// at least sixteen of them, so sixteen concurrent full-size field sections fill
// it and the seventeenth is refused. The count is against `MAX_BUFFERED_FRAME`,
// the encoded-octet cap the budget is measured in, and deliberately not against
// `quic::INITIAL_BIDI_STREAMS`, which is also sixteen by coincidence and which
// D98 says must not be tied to it.
const _: () = assert!(
    len_u64(HEADERS_BUFFER_BUDGET).is_multiple_of(MAX_BUFFERED_FRAME)
        && len_u64(HEADERS_BUFFER_BUDGET) / MAX_BUFFERED_FRAME >= 16
);

/// What one connection may hold in `FrameDecoder` payload buffers, as a
/// counter every request stream on it shares (D77).
///
/// `MAX_BUFFERED_FRAME` is per frame and so per stream; this is the sum over
/// the streams, which is the number a peer opening many of them actually
/// controls. [`crate::h3::HEADERS_BUFFER_BUDGET`] says why that distinction is
/// worth a counter and how the value was chosen.
///
/// Every request stream's decoder holds the same one, so a share taken on any
/// of them is a share the others cannot take. A share is a `Charge`, taken
/// when a decoder commits to buffering a frame and given back when it is
/// dropped, so the counter reads zero on a connection with nothing
/// half-received on it.
#[derive(Debug, Default)]
pub struct BufferBudget {
    /// Bytes announced by the frames currently being buffered.
    ///
    /// `Relaxed` throughout: nothing is published through this counter, and no
    /// other memory is ordered against it. Each charge is a single
    /// read-modify-write on the counter alone, and each release is a
    /// subtraction of what that charge added.
    held: AtomicUsize,
}

impl BufferBudget {
    /// A budget of its own, for a stream that shares one with nothing.
    ///
    /// The counter is shared because a peer chooses how many request streams to
    /// open. The control stream is one per connection and buffers one frame at
    /// a time, so the per-frame bound holds it on its own. Keeping it out of the
    /// shared counter also means a peer that has filled that counter with
    /// request streams cannot get its own well-formed SETTINGS or GOAWAY
    /// refused. A refusal there could not be the stream-class one a charge past
    /// the budget produces, since closing the control stream is itself a
    /// connection error (RFC 9114 §6.2.1, quoted in [`crate::h3::control`]).
    ///
    /// Not public: the one reader that needs it is in [`crate::h3::control`].
    pub(in crate::h3) fn unshared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Takes `bytes` from the budget, or reports that the connection is past
    /// it.
    ///
    /// A *stream* error, on the stream whose frame is arriving: the bound is
    /// the connection's, every stream holding a share of it may be within
    /// [`MAX_BUFFERED_FRAME`], and the one that arrives last has done nothing
    /// the others did not. RFC 9114 §4.2.2 says what to do with a field
    /// section this server is unwilling to handle, and it concerns the one
    /// request: `stream::Resolver` answers this with the same 431 the
    /// per-frame bound gets, and the connection and its tunnels carry on.
    ///
    /// RFC 9114 §8.1 defines H3_EXCESSIVE_LOAD for a peer "exhibiting a
    /// behavior that might be generating excessive load". Holding a
    /// connection's whole buffering allowance in frames it never finishes is
    /// such a behavior. [`crate::h3::qpack`] reads the same code the same way.
    ///
    /// `try_update` rather than an add-then-check: a rejected charge must
    /// leave the counter untouched, or two streams failing at once would each
    /// see the other's rolled-back bytes and the bound would hold only on
    /// average.
    pub(super) fn charge(self: &Arc<Self>, bytes: usize) -> Result<Charge, Violation> {
        self.held
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                let wanted = held.saturating_add(bytes);
                (wanted <= HEADERS_BUFFER_BUDGET).then_some(wanted)
            })
            .map_err(|held| {
                Violation::field_section_too_large(format!(
                    "buffering another {bytes} bytes would put this connection past the \
                     {HEADERS_BUFFER_BUDGET} it may hold in unfinished frames, of which \
                     {held} are already held"
                ))
            })?;
        Ok(Charge {
            budget: Arc::clone(self),
            bytes,
        })
    }

    /// Gives `bytes` back to the budget.
    ///
    /// Saturating, and asserted in debug builds. Nothing can return more than
    /// it took: only a [`Charge`] calls this, once, with what its own charge
    /// added. An underflow would wrap the counter to near `usize::MAX` and make
    /// the connection refuse every request from then on. A saturating
    /// subtraction limits that to a budget that is wrong, which is recoverable.
    fn release(&self, bytes: usize) {
        if bytes > 0 {
            let held = self
                .held
                .update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                    held.saturating_sub(bytes)
                });
            debug_assert!(
                held >= bytes,
                "released {bytes} bytes from a budget holding {held}"
            );
        }
    }

    /// Bytes currently charged to this connection, for the unit tests.
    #[cfg(test)]
    pub(super) fn held(&self) -> usize {
        self.held.load(Ordering::Relaxed)
    }
}

/// One frame's share of a connection's [`BufferBudget`], given back when it is
/// dropped (D77).
///
/// It lives in [`State::Buffering`](super::State::Buffering) beside the
/// payload it pays for, so the share ends when that state does: the frame
/// completes, or the decoder is dropped with it half-received. A stream can
/// end at any point, mostly by the peer's choice (a RESET_STREAM, a
/// `STOP_SENDING` answered, the request deadline of D76, the connection going
/// away), and none of those reaches the decoding loop. A share not returned on
/// one of them would leak the connection's allowance until a peer is refused a
/// request it was entitled to.
#[derive(Debug)]
pub(super) struct Charge {
    budget: Arc<BufferBudget>,
    bytes: usize,
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}
