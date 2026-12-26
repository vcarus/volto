//! Peer QPACK encoder and decoder unidirectional streams (RFC 9204 §4.2).

use crate::quicapi;

use super::super::error::{Code, Violation};
use super::super::handle::{Handle, OnceStream};
use super::{critical_stream_closed, duplicate};

/// Which of the peer's two QPACK streams (RFC 9204 §4.2) is being read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QpackStream {
    /// The peer's encoder stream, carrying encoder instructions (RFC 9204 §4.3).
    Encoder,
    /// The peer's decoder stream, carrying decoder instructions (RFC 9204 §4.4).
    Decoder,
}

impl QpackStream {
    /// This stream's kind among the ones the peer may open only once.
    fn once(self) -> OnceStream {
        match self {
            Self::Encoder => OnceStream::QpackEncoder,
            Self::Decoder => OnceStream::QpackDecoder,
        }
    }

    /// The error code RFC 9204 §6 assigns to a fault on this stream.
    pub(crate) fn code(self) -> Code {
        match self {
            Self::Encoder => Code::QPACK_ENCODER_STREAM_ERROR,
            Self::Decoder => Code::QPACK_DECODER_STREAM_ERROR,
        }
    }

    /// What to call this stream in a message.
    fn name(self) -> &'static str {
        match self {
            Self::Encoder => "encoder",
            Self::Decoder => "decoder",
        }
    }
}

/// The most continuation bytes an instruction's prefixed integer may run to.
///
/// RFC 9204 §4.1.1 requires decoding integers "up to and including 62 bits long", which a 6-bit
/// prefix reaches in nine continuation bytes of seven bits each (`shift` from 0 to 56). A tenth
/// continuation byte, or any value above `VARINT_MAX` (2^62 - 1), is refused immediately rather
/// than letting an overlong `0x80` chain run forever.
#[cfg(test)]
pub(super) const MAX_INTEGER_CONTINUATION: usize = 9;

/// Largest bit shift accepted on a continuation byte (the ninth byte, at `7 * 8 = 56`).
const MAX_INTEGER_SHIFT: u32 = 56;

/// Where the peer's QPACK stream stands between two bytes.
///
/// The whole of [`serve_qpack`]'s per-byte state. The peer chooses where its stream is cut into
/// `read_chunk` results, and the verdict may not depend on that. So the state lives across chunks,
/// and the step that advances it is a function of one byte and this state. That also lets the tests
/// drive it without a live [`quinn::RecvStream`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QpackProgress {
    /// The next byte is the first byte of an instruction.
    #[default]
    Instruction,
    /// The next byte continues the prefixed integer that the last accepted instruction started.
    /// `value` accumulates the decoded integer from the prefix (63 for a 6-bit Stream Cancellation
    /// whose prefix bits are all ones) and `shift` is the bit position of the next 7-bit group.
    Integer { value: u64, shift: u32 },
}

impl QpackProgress {
    /// Judges one byte of the peer's QPACK stream and advances the state.
    ///
    /// A byte is either a continuation of the integer the last instruction started, in which case
    /// both the continuation-length ceiling (`shift <= 56`) and the exact RFC 9204 §4.1.1 62-bit
    /// ceiling (`value <= VARINT_MAX`) are enforced, or the first byte of a new instruction, which
    /// [`qpack_instruction`] judges.
    pub(crate) fn take(&mut self, kind: QpackStream, byte: u8) -> Result<(), Violation> {
        match *self {
            Self::Integer { value, shift } => {
                if shift > MAX_INTEGER_SHIFT {
                    return Err(Violation::connection(
                        kind.code(),
                        "an integer past 62 bits",
                    ));
                }
                let low = u64::from(byte & 0x7f);
                let added = low
                    .checked_shl(shift)
                    .filter(|&shifted| (shifted >> shift) == low)
                    .and_then(|shifted| value.checked_add(shifted))
                    .filter(|&total| total <= crate::varint::VARINT_MAX)
                    .ok_or_else(|| Violation::connection(kind.code(), "an integer past 62 bits"))?;
                *self = if byte & 0b1000_0000 != 0 {
                    Self::Integer {
                        value: added,
                        shift: shift + 7,
                    }
                } else {
                    Self::Instruction
                };
            }
            Self::Instruction => {
                if qpack_instruction(kind, byte)? {
                    // Stream Cancellation (§4.4.2) is the only instruction whose integer continues;
                    // its 6-bit prefix is all ones (63).
                    *self = Self::Integer {
                        value: 63,
                        shift: 0,
                    };
                }
            }
        }
        Ok(())
    }

    /// Returns `(value, shift)` while accumulating a prefixed integer continuation, or `None` when
    /// positioned at the next instruction boundary.
    #[cfg(kani)]
    pub(crate) const fn integer_state(self) -> Option<(u64, u32)> {
        match self {
            Self::Instruction => None,
            Self::Integer { value, shift } => Some((value, shift)),
        }
    }
}

/// Reads one of the peer's QPACK streams for the life of the connection.
///
/// This decoder advertised a table capacity of zero and this encoder never touches the dynamic
/// table, so neither stream can carry an instruction that changes anything here. They still have to
/// be read: a receiver that never reads stalls the peer's stream flow control, and RFC 9204 §4.2
/// forbids the peer from closing them, so stopping them is not an option either. Reading means
/// checking: with no table, nearly every instruction is one the RFC makes a connection error, and
/// [`qpack_instruction`] says which. Only the first byte of each is needed, so the rest of an
/// accepted instruction is skipped, with [`QpackProgress`] as the state.
///
/// RFC 9204 §4.2 also makes the *peer* closing one of these streams a connection error;
/// [`critical_stream_closed`] reports it, under the same rules as for the control stream.
pub(super) async fn serve_qpack(handle: &Handle, mut recv: quicapi::RecvStream, kind: QpackStream) {
    if handle.shared.opened_before(kind.once()) {
        handle.fail(duplicate("a second QPACK stream of the same kind"));
        return;
    }

    let mut progress = QpackProgress::default();

    // The two endings §4.2 forbids, as a detail string for [`critical_stream_closed`]. A read error
    // that is the connection itself ending needs no arm of its own: `close_reason` is `Some` by
    // then, which is exactly the exemption.
    let ended = loop {
        // Charged to tokio's budget for the reason `FrameReader::next` gives.
        let chunk = match tokio::task::coop::cooperative(recv.read_chunk(usize::MAX, true)).await {
            Ok(Some(chunk)) => chunk,

            Ok(None) => break format!("the peer closed its QPACK {} stream", kind.name()),
            Err(error) => {
                break format!("the peer reset its QPACK {} stream: {error}", kind.name());
            }
        };

        for &byte in &chunk.bytes {
            if let Err(violation) = progress.take(kind, byte) {
                handle.fail(violation);
                return;
            }
        }
    };

    if let Some(violation) = critical_stream_closed(ended, handle.quic.close_reason().as_ref()) {
        handle.fail(violation);
    }
}

/// Judges an instruction on one of the peer's QPACK streams by its first byte.
///
/// `Ok(true)` means the instruction is acceptable and its integer continues into the bytes that
/// follow; `Ok(false)` that it is acceptable and complete; `Err` that it is a connection error. The
/// first byte is always enough: every refused instruction is refused by its opcode alone, and for
/// the two that are allowed the prefix bits settle the only question there is.
pub(crate) fn qpack_instruction(kind: QpackStream, first: u8) -> Result<bool, Violation> {
    let refuse = |what: &'static str| Err(Violation::connection(kind.code(), what));

    match kind {
        QpackStream::Encoder => {
            //= https://www.rfc-editor.org/rfc/rfc9204#section-3.2.2
            //# It is an error if the encoder attempts to add an entry that is
            //# larger than the dynamic table capacity; the decoder MUST treat
            //# this as a connection error of type QPACK_ENCODER_STREAM_ERROR.
            //
            // With a capacity of zero every entry is larger than it, which covers both Insert
            // instructions (§4.3.2, §4.3.3) and Duplicate (§4.3.4), which adds an entry too.
            if first & 0b1000_0000 != 0 {
                return refuse("an Insert with Name Reference with no dynamic table");
            }
            if first & 0b0100_0000 != 0 {
                return refuse("an Insert with Literal Name with no dynamic table");
            }
            if first & 0b0010_0000 != 0 {
                //= https://www.rfc-editor.org/rfc/rfc9204#section-4.3.1
                //# The decoder MUST treat a new dynamic table capacity value that
                //# exceeds this limit as a connection error of type
                //# QPACK_ENCODER_STREAM_ERROR.
                //
                // The limit is the zero this server advertised, and a 5-bit prefix of zero is the
                // only encoding of zero (§4.1.1), so the first byte decides.
                if first & 0b0001_1111 != 0 {
                    return refuse("a dynamic table capacity above the zero this server allows");
                }
                return Ok(false);
            }
            refuse("a Duplicate with no dynamic table")
        }

        QpackStream::Decoder => {
            if first & 0b1000_0000 != 0 {
                //= https://www.rfc-editor.org/rfc/rfc9204#section-4.4.1
                //# If an encoder receives a Section Acknowledgment instruction
                //# referring to a stream on which every encoded field section
                //# with a non-zero Required Insert Count has already been
                //# acknowledged, this MUST be treated as a connection error of
                //# type QPACK_DECODER_STREAM_ERROR.
                //
                // This encoder never uses the dynamic table, so no field section it sent had a
                // non-zero Required Insert Count. On every stream, all such sections (there are
                // none) are already acknowledged.
                return refuse("a Section Acknowledgment for a field section that needed none");
            }
            if first & 0b0100_0000 != 0 {
                // Stream Cancellation (§4.4.2): nothing to undo and nothing the RFC asks to check;
                // only the stream id has to be read past.
                return Ok(first & 0b0011_1111 == 0b0011_1111);
            }
            //= https://www.rfc-editor.org/rfc/rfc9204#section-4.4.3
            //# An encoder that receives an Increment field equal to zero, or one
            //# that increases the Known Received Count beyond what the encoder
            //# has sent, MUST treat this as a connection error of type
            //# QPACK_DECODER_STREAM_ERROR.
            //
            // This encoder has sent no insertions, so any increment is beyond them, and an
            // increment of zero is an error in its own right.
            refuse("an Insert Count Increment when nothing was inserted")
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use crate::varint::VARINT_MAX;

    use super::{QpackProgress, QpackStream, qpack_instruction};

    /// Proves over all symbolic `(QpackStream, u8)` lead bytes and 10-byte continuation sequences
    /// that `qpack_instruction` and `QpackProgress::take` never panic or overflow, accept only
    /// `0x20` (zero capacity) on `Encoder` and `0x40..=0x7f` on `Decoder` (continuing iff `0x7f`),
    /// enforce `<= VARINT_MAX` (`2^62 - 1`), and deterministically reject a 10th continuation byte
    /// (`shift > 56`) with the stream's `QPACK_*_STREAM_ERROR` (D75, D169).
    #[kani::proof]
    #[kani::unwind(12)]
    fn proof_qpack_stream_progress_bounds_and_totality() {
        let encoder: bool = kani::any();
        let kind = if encoder {
            QpackStream::Encoder
        } else {
            QpackStream::Decoder
        };
        let first: u8 = kani::any();

        let mut progress = QpackProgress::default();
        let lead = qpack_instruction(kind, first);
        let stepped = progress.take(kind, first);

        match lead {
            Ok(continues) => {
                assert!(stepped.is_ok());
                if encoder {
                    assert_eq!(first, 0x20);
                    assert!(!continues);
                    assert_eq!(progress.integer_state(), None);
                } else {
                    assert!((0x40..=0x7f).contains(&first));
                    assert_eq!(continues, first == 0x7f);
                    if continues {
                        assert_eq!(progress.integer_state(), Some((63, 0)));
                    } else {
                        assert_eq!(progress.integer_state(), None);
                    }
                }
            }
            Err(violation) => {
                assert_eq!(violation.code(), kind.code());
                let err = stepped.expect_err("take must reject invalid lead byte");
                assert_eq!(err.code(), kind.code());
                assert_eq!(progress.integer_state(), None);
            }
        }

        let decoder_kind = QpackStream::Decoder;
        let mut dec = QpackProgress::default();
        assert!(dec.take(decoder_kind, 0x7f).is_ok());
        assert_eq!(dec.integer_state(), Some((63, 0)));

        let cont: [u8; 10] = kani::any();
        let mut i = 0usize;
        while i < cont.len() {
            let byte = cont[i];
            match dec.take(decoder_kind, byte) {
                Ok(()) => {
                    assert!(i < 9);
                    if let Some((value, shift)) = dec.integer_state() {
                        assert!(value <= VARINT_MAX);
                        assert_eq!(shift, u32::try_from((i + 1) * 7).unwrap());
                        assert_ne!(byte & 0x80, 0);
                    } else {
                        assert_eq!(byte & 0x80, 0);
                        break;
                    }
                }
                Err(violation) => {
                    assert_eq!(violation.code(), decoder_kind.code());
                    break;
                }
            }
            i += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, VecDeque};

    use crate::varint::VARINT_MAX;

    use super::{MAX_INTEGER_SHIFT, QpackProgress, QpackStream};

    /// Abstract state key for bounded BFS over [`QpackProgress`]: keeps exact `(shift, tier)` so
    /// zero-continuation (`0x80`), low-bit (`0x81`), and max-prefix (`0xff`) chains are all
    /// explored through `shift == 56` and `shift == 63` without exponential value blowup (D169).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum ProgressKey {
        Instruction,
        Integer { shift: u32, tier: u8 },
    }

    fn progress_key(progress: QpackProgress) -> ProgressKey {
        match progress {
            QpackProgress::Instruction => ProgressKey::Instruction,
            QpackProgress::Integer { value, shift } => {
                // Distinguish all-zero continuations (`value == 63`), moderate non-zero sums, and
                // near-max sums (`value >= 1 << 55`) that hit exact 62-bit overflow at `shift == 56`.
                let tier = if value == 63 {
                    0
                } else if value >= (1u64 << 55) {
                    2
                } else {
                    1
                };
                ProgressKey::Integer { shift, tier }
            }
        }
    }

    fn replay_chunks(
        kind: QpackStream,
        bytes: &[u8],
        chunk_size: usize,
    ) -> Result<QpackProgress, super::Code> {
        let mut progress = QpackProgress::default();
        for chunk in bytes.chunks(chunk_size) {
            for &b in chunk {
                progress.take(kind, b).map_err(|v| v.code())?;
            }
        }
        Ok(progress)
    }

    /// Exhaustively explores [`QpackProgress`] (`Instruction` <-> `Integer { value, shift }`) for
    /// both [`QpackStream::Encoder`] and [`QpackStream::Decoder`] across representative byte
    /// classes (`0x00`, `0x20`, `0x21`, `0x3f`, `0x40`, `0x7e`, `0x7f`, `0x80`, `0x81`, `0xff`),
    /// proving accepted Encoder instructions stay in `Instruction`, Decoder `0x7f` returns to
    /// `Instruction` iff a terminal byte arrives within `shift <= 56` and `value <= VARINT_MAX`,
    /// 10th continuation (`shift > 56`) or 62-bit overflow fails with connection-level
    /// `QPACK_DECODER_STREAM_ERROR`, and single-byte vs multi-byte chunking equivalence (D75, D78,
    /// D169).
    #[test]
    fn model_check_qpack_stream_progress_and_overflow_rejection() {
        // Representative classes covering zero/non-zero capacity, short & continuing Stream
        // Cancellation, terminal bytes (`0x00`, `0x3f`, `0x7f`), continuation bytes (`0x80`,
        // `0x81`, `0xff`), and forbidden dynamic-table opcodes on both streams.
        const BYTES: [u8; 10] = [0x00, 0x20, 0x21, 0x3f, 0x40, 0x7e, 0x7f, 0x80, 0x81, 0xff];

        let mut saw_encoder_zero_cap = false;
        let mut saw_decoder_short_cancel = false;
        let mut saw_decoder_long_cancel_done = false;
        let mut saw_tenth_continuation_err = false;
        let mut saw_varint_overflow_err = false;
        let mut transitions = 0usize;

        for kind in [QpackStream::Encoder, QpackStream::Decoder] {
            let init = QpackProgress::default();
            let mut visited: BTreeSet<ProgressKey> = BTreeSet::new();
            let mut queue: VecDeque<(QpackProgress, Vec<u8>)> = VecDeque::new();
            visited.insert(progress_key(init));
            queue.push_back((init, Vec::new()));

            while let Some((state, trace)) = queue.pop_front() {
                for &byte in &BYTES {
                    transitions += 1;
                    let mut next = state;
                    let res = next.take(kind, byte);

                    let mut full_trace = trace.clone();
                    full_trace.push(byte);

                    match (state, &res) {
                        (QpackProgress::Instruction, Ok(())) => {
                            if kind == QpackStream::Encoder {
                                assert_eq!(byte, 0x20);
                                assert_eq!(next, QpackProgress::Instruction);
                                saw_encoder_zero_cap = true;
                            } else if byte == 0x7f {
                                assert_eq!(
                                    next,
                                    QpackProgress::Integer {
                                        value: 63,
                                        shift: 0
                                    }
                                );
                            } else {
                                assert!((0x40..=0x7e).contains(&byte));
                                assert_eq!(next, QpackProgress::Instruction);
                                saw_decoder_short_cancel = true;
                            }
                        }
                        (QpackProgress::Instruction, Err(v)) => {
                            assert!(v.is_connection_error());
                            assert_eq!(v.code(), kind.code());
                            if kind == QpackStream::Encoder {
                                assert_ne!(byte, 0x20);
                            } else {
                                assert!(!(0x40..=0x7f).contains(&byte));
                            }
                        }
                        (QpackProgress::Integer { value, shift }, Ok(())) => {
                            assert_eq!(kind, QpackStream::Decoder);
                            assert!(shift <= MAX_INTEGER_SHIFT);
                            let low = u64::from(byte & 0x7f);
                            let expected = value + (low << shift);
                            assert!(expected <= VARINT_MAX);
                            if byte & 0x80 == 0 {
                                assert_eq!(next, QpackProgress::Instruction);
                                saw_decoder_long_cancel_done = true;
                            } else {
                                assert_eq!(
                                    next,
                                    QpackProgress::Integer {
                                        value: expected,
                                        shift: shift + 7,
                                    }
                                );
                            }
                        }
                        (QpackProgress::Integer { value, shift }, Err(v)) => {
                            assert_eq!(kind, QpackStream::Decoder);
                            assert!(v.is_connection_error());
                            assert_eq!(v.code(), super::Code::QPACK_DECODER_STREAM_ERROR);
                            if shift > MAX_INTEGER_SHIFT {
                                saw_tenth_continuation_err = true;
                            } else {
                                let low = u64::from(byte & 0x7f);
                                let overflows = low
                                    .checked_shl(shift)
                                    .filter(|&shifted| (shifted >> shift) == low)
                                    .and_then(|shifted| value.checked_add(shifted))
                                    .is_none_or(|total| total > VARINT_MAX);
                                assert!(overflows, "rejected non-overflowing continuation byte");
                                saw_varint_overflow_err = true;
                            }
                        }
                    }

                    // Single-byte vs multi-byte chunking equivalence across every transition.
                    let expected_outcome = res.as_ref().map(|()| next).map_err(|v| v.code());
                    for chunk_size in [1usize, 2, 3, full_trace.len().max(1)] {
                        assert_eq!(
                            replay_chunks(kind, &full_trace, chunk_size),
                            expected_outcome,
                            "chunking size {chunk_size} diverged for trace {full_trace:02x?}"
                        );
                    }

                    if res.is_ok() && visited.insert(progress_key(next)) {
                        queue.push_back((next, full_trace));
                    }
                }
            }
        }

        assert!(saw_encoder_zero_cap);
        assert!(saw_decoder_short_cancel);
        assert!(saw_decoder_long_cancel_done);
        assert!(saw_tenth_continuation_err);
        assert!(saw_varint_overflow_err);
        assert!(
            transitions >= 200,
            "unexpectedly few transitions: {transitions}"
        );
    }
}
