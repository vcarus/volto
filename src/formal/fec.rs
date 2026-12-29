use std::collections::{BTreeSet, VecDeque};
use std::io::IoSliceMut;
use std::time::{Duration, Instant};

use super::peer;
use crate::congestion::Silence;
use crate::fec::{self, Decoder, Encoder, Fates, SEQ_MASK};
use crate::quic::fec::{
    Bucket, DEPTH, Dormancy, Epoch, Flows, Framing, FramingAction, LoopState, PERIOD,
    POLICER_COOLDOWN_SOURCES, POLICER_EXOGENOUS_CAP_R, POLICER_WINDOW, PolicerGuard, Queue, RATE,
    RecvMode, ReportAction, SETTLING_PERIOD, SendMode, note_ceiling_over,
};
use crate::quicapi::udp::RecvMeta;

// ---------------------------------------------------------------------------
// 6. FEC Flows atomic counter conservation & by_peer ownership (D166, D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum FlowSlot {
    Fresh,
    Live {
        sending: bool,
        receiving: bool,
        peer: Option<u8>,
    },
    Dropped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FlowsSpec {
    slots: [FlowSlot; 2],
    /// Which slot (`0` or `1`) currently owns `addr_a` and `addr_b` in `by_peer`.
    by_peer: [Option<u8>; 2],
}

#[derive(Clone, Copy, Debug)]
enum FlowsOp {
    Assign0,
    Join1,
    SetSending(usize, bool),
    SetReceiving(usize, bool),
    ResumeReceiving(usize),
    SetPeer(usize, u8),
    ForgetPeerA,
    DropFlow(usize),
}

fn step_flows_spec(mut state: FlowsSpec, op: FlowsOp) -> FlowsSpec {
    match op {
        FlowsOp::Assign0 => {
            state.slots[0] = FlowSlot::Live {
                sending: true,
                receiving: true,
                peer: None,
            };
        }
        FlowsOp::Join1 => {
            state.slots[1] = FlowSlot::Live {
                sending: true,
                receiving: true,
                peer: None,
            };
        }
        FlowsOp::SetSending(i, active) => {
            if let FlowSlot::Live { sending, .. } = &mut state.slots[i] {
                *sending = active;
            }
        }
        FlowsOp::SetReceiving(i, active) => {
            if let FlowSlot::Live { receiving, .. } = &mut state.slots[i] {
                *receiving = active;
            }
        }
        FlowsOp::ResumeReceiving(i) => {
            if let FlowSlot::Live { receiving, .. } = &mut state.slots[i] {
                *receiving = true;
            }
        }
        FlowsOp::SetPeer(i, p) => {
            if let FlowSlot::Live { peer, .. } = &mut state.slots[i] {
                if let Some(old) = peer.replace(p)
                    && state.by_peer[usize::from(old)] == Some(u8::try_from(i).unwrap())
                {
                    state.by_peer[usize::from(old)] = None;
                }
                state.by_peer[usize::from(p)] = Some(u8::try_from(i).unwrap());
            }
        }
        FlowsOp::ForgetPeerA => {
            state.by_peer[0] = None;
        }
        FlowsOp::DropFlow(i) => {
            if let FlowSlot::Live { peer, .. } = state.slots[i]
                && let Some(p) = peer
                && state.by_peer[usize::from(p)] == Some(u8::try_from(i).unwrap())
            {
                state.by_peer[usize::from(p)] = None;
            }
            state.slots[i] = FlowSlot::Dropped;
        }
    }
    state
}

fn replay_flows_trace(trace: &[FlowsOp], expected: &FlowsSpec) {
    let flows = Flows::for_tests();
    let addrs = [peer(1), peer(2)];
    let mut handles = [None, None];
    let mut numbers: [Option<u16>; 2] = [None, None];
    let mut spec = FlowsSpec {
        slots: [FlowSlot::Fresh; 2],
        by_peer: [None; 2],
    };

    for &op in trace {
        spec = step_flows_spec(spec, op);
        match op {
            FlowsOp::Assign0 => {
                let f = flows.assign().expect("free flow number");
                numbers[0] = Some(f.number());
                // Joining an already-registered number must be refused without mutating counters.
                assert!(flows.join(f.number(), 99).is_none());
                handles[0] = Some(f);
            }
            FlowsOp::Join1 => {
                let f = flows.join(5, 42).expect("free joined number");
                numbers[1] = Some(f.number());
                handles[1] = Some(f);
            }
            FlowsOp::SetSending(i, active) => {
                let f = handles[i].as_ref().expect("live flow");
                f.set_sending_framed(active);
                // Idempotent repeat must not double-count.
                f.set_sending_framed(active);
            }
            FlowsOp::SetReceiving(i, active) => {
                let f = handles[i].as_ref().expect("live flow");
                f.set_receiving_framed(active);
                f.set_receiving_framed(active);
            }
            FlowsOp::ResumeReceiving(i) => {
                handles[i].as_ref().expect("live flow").resume_receiving();
            }
            FlowsOp::SetPeer(i, p) => {
                handles[i]
                    .as_ref()
                    .expect("live flow")
                    .set_peer(addrs[usize::from(p)]);
            }
            FlowsOp::ForgetPeerA => {
                flows.forget_peer(addrs[0]);
            }
            FlowsOp::DropFlow(i) => {
                handles[i] = None;
            }
        }

        let mut live = 0usize;
        let mut active_senders = 0usize;
        let mut active_receivers = 0usize;
        for i in 0..2 {
            match spec.slots[i] {
                FlowSlot::Live {
                    sending, receiving, ..
                } => {
                    live += 1;
                    active_senders += usize::from(sending);
                    active_receivers += usize::from(receiving);
                    let flow = handles[i].as_ref().expect("live handle");
                    assert_eq!(flow.is_sending_framed(), sending);
                    assert_eq!(flow.is_receiving_framed(), receiving);
                    assert!(flows.has_number(flow.number()));
                }
                FlowSlot::Fresh => {
                    assert!(handles[i].is_none());
                }
                FlowSlot::Dropped => {
                    assert!(handles[i].is_none());
                    if let Some(num) = numbers[i] {
                        assert!(!flows.has_number(num));
                    }
                }
            }
        }
        assert_eq!(flows.len(), live);
        assert_eq!(flows.active_senders_count(), active_senders);
        assert_eq!(flows.active_receivers_count(), active_receivers);
        assert_eq!(flows.any_sending_for_test(), active_senders > 0);
        assert_eq!(flows.any_receiving_for_test(), active_receivers > 0);
        for (p_idx, addr) in addrs.iter().enumerate() {
            let expected_num = spec.by_peer[p_idx].map(|slot| numbers[usize::from(slot)].unwrap());
            assert_eq!(flows.peer_flow_number(*addr), expected_num);
        }
    }

    assert_eq!(&spec, expected);
    drop(handles);
    assert_eq!(flows.len(), 0);
    assert_eq!(flows.active_senders_count(), 0);
    assert_eq!(flows.active_receivers_count(), 0);
    assert!(!flows.any_sending_for_test());
    assert!(!flows.any_receiving_for_test());
    assert_eq!(flows.peer_flow_number(addrs[0]), None);
    assert_eq!(flows.peer_flow_number(addrs[1]), None);
}

/// Exhaustively explores reachable states of a bounded 2-flow [`Flows`] table under `assign`,
/// `join`, `set_sending_framed`, `set_receiving_framed`, `resume_receiving`, `set_peer`,
/// `forget_peer`, and `Drop`, proving exact conservation of `len`, `active_senders`,
/// `active_receivers`, `any_sending`, `any_receiving`, and `by_peer` ownership (D166, D169).
#[tokio::test(start_paused = true)]
async fn model_check_fec_flows_atomic_counter_conservation() {
    let init = FlowsSpec {
        slots: [FlowSlot::Fresh; 2],
        by_peer: [None; 2],
    };
    let mut visited: BTreeSet<FlowsSpec> = BTreeSet::new();
    let mut queue: VecDeque<(FlowsSpec, Vec<FlowsOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        replay_flows_trace(&trace, &state);

        let mut ops = Vec::new();
        if state.slots[0] == FlowSlot::Fresh {
            ops.push(FlowsOp::Assign0);
        }
        if state.slots[1] == FlowSlot::Fresh {
            ops.push(FlowsOp::Join1);
        }
        for i in 0..2 {
            if let FlowSlot::Live {
                sending,
                receiving,
                peer,
            } = state.slots[i]
            {
                ops.push(FlowsOp::SetSending(i, !sending));
                ops.push(FlowsOp::SetReceiving(i, !receiving));
                if !receiving {
                    ops.push(FlowsOp::ResumeReceiving(i));
                }
                for p in 0u8..2 {
                    if peer != Some(p)
                        || state.by_peer[usize::from(p)] != Some(u8::try_from(i).unwrap())
                    {
                        ops.push(FlowsOp::SetPeer(i, p));
                    }
                }
                ops.push(FlowsOp::DropFlow(i));
            }
        }
        if state.by_peer[0].is_some() {
            ops.push(FlowsOp::ForgetPeerA);
        }

        for op in ops {
            let next = step_flows_spec(state, op);
            transitions += 1;
            if visited.insert(next) {
                let mut next_trace = trace.clone();
                next_trace.push(op);
                queue.push_back((next, next_trace));
            }
        }
    }

    assert!(
        visited.len() >= 200 && transitions >= 1000,
        "unexpectedly small Flows state graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 7. fec::rule::Fates reorder bitmap & batch conservation (D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum FatesOp {
    /// Arrival relative to current highest (or `SEQ_MASK - 2` when empty).
    Delta(i32),
    /// Large skip past `KEPT = 2048` to exercise `fates.drain` + `batches` trim.
    LargeSkip,
    /// Clear sliding window while preserving cumulative `settled`.
    ResetWindow,
}

/// Exhaustively explores bounded arrival sequences on [`Fates`] across in-order, duplicates,
/// reorder `< REORDER`, boundary `63/64/65` advances, large skips `> KEPT`, 25-bit `SEQ_MASK`
/// wrap-around (`SEQ_MASK - 2 ..= 2`), and `reset_window()`, asserting exact batch conservation,
/// bitmap invariants, and monotonic `settled` accounting at every step (D169).
#[test]
fn model_check_fec_fates_conservation() {
    const OPS: [FatesOp; 8] = [
        FatesOp::Delta(0),
        FatesOp::Delta(1),
        FatesOp::Delta(-1),
        FatesOp::Delta(63),
        FatesOp::Delta(64),
        FatesOp::Delta(65),
        FatesOp::LargeSkip,
        FatesOp::ResetWindow,
    ];
    const MAX_DEPTH: usize = 5;

    let base_time = Instant::now();
    let start_seq = SEQ_MASK - 2;

    let mut visited: BTreeSet<(Option<u32>, u32, usize, u64, u64)> = BTreeSet::new();
    let mut queue: VecDeque<Vec<FatesOp>> = VecDeque::new();
    queue.push_back(Vec::new());

    let mut sequences_checked = 0usize;

    while let Some(trace) = queue.pop_front() {
        let mut fates = Fates::new();
        let mut prev_settled = 0u64;
        let mut expected_settled = 0u64;
        let mut first_in_window: Option<u32> = None;
        let mut saw_pre_first = false;
        let mut now = base_time;

        for &op in &trace {
            now += Duration::from_millis(10);
            match op {
                FatesOp::Delta(delta) => {
                    let seq = match fates.highest() {
                        None => start_seq,
                        Some(h) if delta >= 0 => fec::add(h, u32::try_from(delta).unwrap()),
                        Some(h) => fec::sub(h, u32::try_from(-delta).unwrap()),
                    };
                    if let Some(first) = first_in_window {
                        if seq != first && !fec::is_after(seq, first) {
                            saw_pre_first = true;
                        }
                    } else {
                        first_in_window = Some(seq);
                    }
                    let old_highest = fates.highest();
                    let old_known = fates.pending_known();
                    fates.arrived(seq, now);
                    if let Some(oh) = old_highest
                        && fec::is_after(seq, oh)
                    {
                        let ahead = fec::distance(oh, seq);
                        let new_known = 64u32.min(old_known + ahead);
                        expected_settled += u64::from(old_known + ahead - new_known);
                    }
                }
                FatesOp::LargeSkip => {
                    let seq = match fates.highest() {
                        None => start_seq,
                        Some(h) => fec::add(h, 2100),
                    };
                    if first_in_window.is_none() {
                        first_in_window = Some(seq);
                    }
                    let old_highest = fates.highest();
                    let old_known = fates.pending_known();
                    fates.arrived(seq, now);
                    if let Some(oh) = old_highest {
                        let ahead = fec::distance(oh, seq);
                        let new_known = 64u32.min(old_known + ahead);
                        expected_settled += u64::from(old_known + ahead - new_known);
                    }
                }
                FatesOp::ResetWindow => {
                    fates.reset_window();
                    first_in_window = None;
                    saw_pre_first = false;
                }
            }

            fates.assert_invariants();
            if !saw_pre_first {
                assert!(fates.pending_high_bits_clear());
            }
            let (arrived, lost) = fates.settled();
            let total_settled = arrived + lost;
            assert!(total_settled >= prev_settled);
            assert_eq!(total_settled, expected_settled);
            prev_settled = total_settled;
        }

        sequences_checked += 1;
        let (arrived, lost) = fates.settled();
        let key = (
            fates.highest(),
            fates.pending_known(),
            fates.kept_len(),
            arrived,
            lost,
        );
        if visited.insert(key) && trace.len() < MAX_DEPTH {
            for op in OPS {
                let mut next = trace.clone();
                next.push(op);
                queue.push_back(next);
            }
        }
    }

    assert!(
        visited.len() >= 150 && sequences_checked >= 700,
        "unexpectedly small Fates state graph: visited={}, checked={sequences_checked}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 10. FEC Sender ceiling crossing -> Watch / Silence unprotected_epoch handoff
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CeilingEpochSpec {
    protected_under_ceiling: bool,
    over_ceiling: bool,
    r_positive: bool,
    in_startup_or_probe: bool,
    pending_transition: bool,
    /// Bounded to `<= 3` epochs so the state graph stays finite while covering repeated cycles.
    epoch: u8,
}

#[derive(Clone, Copy, Debug)]
enum CeilingEpochOp {
    /// Open or continue a source send under current `(r_positive, over_ceiling)`.
    SendSource,
    /// Repair drain exceeds the token-bucket ceiling (`note_ceiling_over`).
    DrainOverCeiling,
    /// Token bucket refills back under the ceiling.
    RefillUnderCeiling,
    /// Peer report toggles `R > 0` vs `R == 0`.
    SetRepairsPositive(bool),
    /// Toggle whether `Bbr` is currently inside `Startup` or an active `ProbeRTT`.
    SetStartupOrProbe(bool),
    /// Run `Bbr::on_end_acks`'s unprotected-transition check
    /// (`Silence::take_unprotected_transition` only when `!in_startup_or_probe`).
    BbrEndAcks,
}

fn step_ceiling_spec(mut s: CeilingEpochSpec, op: CeilingEpochOp) -> (CeilingEpochSpec, bool) {
    match op {
        CeilingEpochOp::SendSource => {
            if s.r_positive && !s.over_ceiling {
                s.protected_under_ceiling = true;
            } else if s.over_ceiling && s.protected_under_ceiling {
                s.protected_under_ceiling = false;
                s.epoch += 1;
                s.pending_transition = true;
            }
            (s, false)
        }
        CeilingEpochOp::DrainOverCeiling => {
            s.over_ceiling = true;
            if s.protected_under_ceiling {
                s.protected_under_ceiling = false;
                s.epoch += 1;
                s.pending_transition = true;
            }
            (s, false)
        }
        CeilingEpochOp::RefillUnderCeiling => {
            s.over_ceiling = false;
            (s, false)
        }
        CeilingEpochOp::SetRepairsPositive(pos) => {
            s.r_positive = pos;
            if !pos {
                // R == 0 closes any open burst without signalling an over-ceiling transition.
                s.protected_under_ceiling = false;
            }
            (s, false)
        }
        CeilingEpochOp::SetStartupOrProbe(blocked) => {
            s.in_startup_or_probe = blocked;
            (s, false)
        }
        CeilingEpochOp::BbrEndAcks => {
            if !s.in_startup_or_probe && s.pending_transition {
                s.pending_transition = false;
                (s, true)
            } else {
                (s, false)
            }
        }
    }
}

fn replay_ceiling_trace(trace: &[CeilingEpochOp], expected: &CeilingEpochSpec) {
    let mut silence = Silence::new(Instant::now());
    let watch = Some(silence.watch());
    let mut protected_under_ceiling = false;
    let mut spec = CeilingEpochSpec {
        protected_under_ceiling: false,
        over_ceiling: false,
        r_positive: true,
        in_startup_or_probe: true,
        pending_transition: false,
        epoch: 0,
    };

    for &op in trace {
        let (next_spec, expected_handoff) = step_ceiling_spec(spec, op);
        let mut actual_handoff = false;
        match op {
            CeilingEpochOp::SendSource => {
                if spec.r_positive && !spec.over_ceiling {
                    protected_under_ceiling = true;
                } else if spec.over_ceiling {
                    note_ceiling_over(&mut protected_under_ceiling, &watch);
                }
            }
            CeilingEpochOp::DrainOverCeiling => {
                note_ceiling_over(&mut protected_under_ceiling, &watch);
            }
            CeilingEpochOp::RefillUnderCeiling | CeilingEpochOp::SetStartupOrProbe(_) => {}
            CeilingEpochOp::SetRepairsPositive(pos) => {
                if !pos {
                    protected_under_ceiling = false;
                }
            }
            CeilingEpochOp::BbrEndAcks => {
                if !spec.in_startup_or_probe {
                    actual_handoff = silence.take_unprotected_transition();
                }
            }
        }

        assert_eq!(protected_under_ceiling, next_spec.protected_under_ceiling);
        assert_eq!(
            watch.as_ref().unwrap().unprotected_epoch(),
            u64::from(next_spec.epoch)
        );
        assert_eq!(actual_handoff, expected_handoff);
        spec = next_spec;
    }

    assert_eq!(&spec, expected);
}

/// Exhaustively explores all reachable interleavings of FEC `Sender` protected/over-ceiling
/// transitions (`note_ceiling_over`), `R == 0` dormant drops, token-bucket refills, and `Bbr`
/// `Startup`/`ProbeRTT` deferral (`Silence::take_unprotected_transition`), proving:
/// - `unprotected_epoch` increments at most once per protected-to-unprotected crossing (duplicate
///   over-ceiling sends and `R == 0` drops never emit spurious base-loss wipes);
/// - transitions occurring during `Startup` or an active `ProbeRTT` are never lost and fire
///   atomically on the first steady-state `on_end_acks` handoff (D150, D169).
#[test]
fn model_check_fec_unprotected_epoch_transition() {
    let init = CeilingEpochSpec {
        protected_under_ceiling: false,
        over_ceiling: false,
        r_positive: true,
        in_startup_or_probe: true,
        pending_transition: false,
        epoch: 0,
    };
    let mut visited: BTreeSet<CeilingEpochSpec> = BTreeSet::new();
    let mut queue: VecDeque<(CeilingEpochSpec, Vec<CeilingEpochOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        replay_ceiling_trace(&trace, &state);

        let mut ops = vec![
            CeilingEpochOp::RefillUnderCeiling,
            CeilingEpochOp::SetRepairsPositive(!state.r_positive),
            CeilingEpochOp::SetStartupOrProbe(!state.in_startup_or_probe),
            CeilingEpochOp::BbrEndAcks,
        ];
        if state.epoch < 3 {
            ops.push(CeilingEpochOp::SendSource);
            ops.push(CeilingEpochOp::DrainOverCeiling);
        }

        for op in ops {
            let (next, _) = step_ceiling_spec(state, op);
            let mut next_trace = trace.clone();
            next_trace.push(op);
            transitions += 1;
            if visited.insert(next) {
                queue.push_back((next, next_trace));
            } else {
                replay_ceiling_trace(&next_trace, &next);
            }
        }
    }

    assert!(
        visited.len() >= 60 && transitions >= 300,
        "unexpectedly small ceiling-epoch state graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 11. FEC Decoder ring wraparound and reduced row-echelon pivot invariants (D150, D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DecoderStateKey {
    /// Whether `newest` is set, and whether the ring has been advanced by 128 to expire slot 0.
    advanced_expire: bool,
    /// Bitmask of the 4 window sources (`SEQ_MASK - 1, SEQ_MASK, 0, 1`) currently known.
    known_mask: u8,
    /// Number of currently held reduced equations (`0..4`).
    held: u8,
}

#[derive(Clone, Copy, Debug)]
enum DecoderOp {
    Source(usize),
    RepairA(u8),
    RepairB(u8),
    GarbageRepair,
    AdvanceExpire,
    Reset,
}

/// Exhaustively explores `fec::Decoder` across a 4-sequence window straddling 25-bit `SEQ_MASK`
/// wraparound (`[SEQ_MASK - 1, SEQ_MASK, 0, 1]`), valid repairs from two overlapping windows,
/// garbage repairs, ring-expiry advancement (`+128`), and `reset()`, asserting after every step
/// that `held < 128`, every held equation has a unique pivot with `coefficients[pivot] == 1` and
/// `0` in all other held equations, no solved equation remains held, and no held equation names a
/// known or expired slot (D150, D169).
#[test]
fn model_check_fec_decoder_ring_and_pivots() {
    let seqs = [SEQ_MASK - 1, SEQ_MASK, 0, 1];
    let expire_seq = fec::add(seqs[0], 128);
    let payloads: [[u8; 4]; 4] = [
        [0x11, 0x22, 0x33, 0x44],
        [0x55, 0x66, 0x77, 0x88],
        [0x99, 0xaa, 0xbb, 0xcc],
        [0xdd, 0xee, 0xff, 0x01],
    ];

    // Precompute real repair symbols directly over the wraparound window `[SEQ_MASK - 1, SEQ_MASK,
    // 0, 1]`: window A covers `seqs[0..3]` (`size = 3`) and window B covers `seqs[0..4]` (`size =
    // 4`), so every valid recovery can be verified byte-for-byte against `payloads`.
    let now = Instant::now();
    let age = Duration::from_secs(1);
    let mut enc = Encoder::default();
    enc.open(32);
    for i in 0..3 {
        enc.push(seqs[i], &payloads[i], now);
    }
    let (win_a, _) = enc.close(now, age);
    let repairs_a: Vec<(u32, u8, u8, Vec<u8>)> = enc
        .repairs(&win_a)
        .take(2)
        .map(|r| (r.first, r.size, r.index, r.symbol.to_vec()))
        .collect();
    assert_eq!(repairs_a.len(), 2);

    enc.open(32);
    enc.push(seqs[3], &payloads[3], now);
    let (win_b, _) = enc.close(now, age);
    let repairs_b: Vec<(u32, u8, u8, Vec<u8>)> = enc
        .repairs(&win_b)
        .take(2)
        .map(|r| (r.first, r.size, r.index, r.symbol.to_vec()))
        .collect();
    assert!(!repairs_b.is_empty());

    let apply_and_check = |trace: &[DecoderOp]| -> DecoderStateKey {
        let mut dec = Decoder::default();
        let mut advanced_expire = false;
        dec.assert_invariants();

        for &op in trace {
            match op {
                DecoderOp::Source(i) => {
                    for (rec_seq, rec_data) in dec.source(seqs[i], &payloads[i]) {
                        let idx = seqs
                            .iter()
                            .position(|&s| s == rec_seq)
                            .expect("recovered seq belongs to window");
                        assert_eq!(rec_data, payloads[idx]);
                    }
                }
                DecoderOp::RepairA(idx) => {
                    let (first, size, r_idx, ref sym) = repairs_a[usize::from(idx)];
                    for (rec_seq, rec_data) in dec.repair(first, size, r_idx, sym) {
                        let i = seqs
                            .iter()
                            .position(|&s| s == rec_seq)
                            .expect("recovered seq belongs to window");
                        assert_eq!(rec_data, payloads[i]);
                    }
                }
                DecoderOp::RepairB(idx) => {
                    let (first, size, r_idx, ref sym) =
                        repairs_b[usize::from(idx) % repairs_b.len()];
                    for (rec_seq, rec_data) in dec.repair(first, size, r_idx, sym) {
                        let i = seqs
                            .iter()
                            .position(|&s| s == rec_seq)
                            .expect("recovered seq belongs to window");
                        assert_eq!(rec_data, payloads[i]);
                    }
                }
                DecoderOp::GarbageRepair => {
                    // Non-zero length field 0xffff triggers `solve()`'s invalid-padding drop-all.
                    let _ = dec.repair(seqs[0], 3, 2, &[0xff, 0xff, 0xaa, 0xbb, 0xcc, 0xdd]);
                }
                DecoderOp::AdvanceExpire => {
                    advanced_expire = true;
                    let _ = dec.source(expire_seq, &[0x42, 0x42]);
                }
                DecoderOp::Reset => {
                    advanced_expire = false;
                    dec.reset();
                }
            }
            dec.assert_invariants();
        }

        let mut known_mask = 0u8;
        for (i, &seq) in seqs.iter().enumerate() {
            if dec.has_source(seq) {
                known_mask |= 1u8 << i;
            }
        }
        DecoderStateKey {
            advanced_expire,
            known_mask,
            held: u8::try_from(dec.held_count()).expect("below 128"),
        }
    };

    let init = DecoderStateKey {
        advanced_expire: false,
        known_mask: 0,
        held: 0,
    };
    let mut visited: BTreeSet<DecoderStateKey> = BTreeSet::new();
    let mut queue: VecDeque<(DecoderStateKey, Vec<DecoderOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut saw_held_two = false;
    let mut transitions = 0usize;
    let ops = [
        DecoderOp::Source(0),
        DecoderOp::Source(1),
        DecoderOp::Source(2),
        DecoderOp::Source(3),
        DecoderOp::RepairA(0),
        DecoderOp::RepairA(1),
        DecoderOp::RepairB(0),
        DecoderOp::GarbageRepair,
        DecoderOp::AdvanceExpire,
        DecoderOp::Reset,
    ];

    while let Some((state, trace)) = queue.pop_front() {
        if state.held >= 2 {
            saw_held_two = true;
        }
        for &op in &ops {
            let mut next_trace = trace.clone();
            next_trace.push(op);
            let next = apply_and_check(&next_trace);
            transitions += 1;
            if visited.insert(next) {
                queue.push_back((next, next_trace));
            }
        }
    }

    assert!(
        saw_held_two,
        "BFS must exercise >= 2 simultaneous held equations"
    );
    assert!(
        visited.len() >= 25 && transitions >= 250,
        "unexpectedly small Decoder graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 12. FEC control LoopState dormancy & epoch exhaustive BFS (D166, D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SendModeKey {
    Active,
    Dormant,
    Waking,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum DormancyKey {
    AwaitingSetup,
    Disabled,
    Enabled { send: SendModeKey, recv: RecvMode },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum EpochKey {
    Settling { has_last: bool },
    Settled { zero_reported: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct LoopStateKey {
    dormancy: DormancyKey,
    epoch: EpochKey,
    asked: Option<u8>,
}

#[derive(Clone, Copy, Debug)]
enum LoopOp {
    Report { repairs: u8, dormant: bool },
    Framing(Framing),
    PeriodPauseDrain,
    DormantPathStats { high_loss: bool },
    Tick { reading: Option<u8>, fast: bool },
}

fn loop_state_key(state: &LoopState) -> LoopStateKey {
    let dormancy = match state.dormancy() {
        Dormancy::AwaitingSetup => DormancyKey::AwaitingSetup,
        Dormancy::Disabled => DormancyKey::Disabled,
        Dormancy::Enabled { send, recv } => {
            let send = match send {
                SendMode::Active => SendModeKey::Active,
                SendMode::Dormant { .. } => SendModeKey::Dormant,
                SendMode::Waking => SendModeKey::Waking,
            };
            DormancyKey::Enabled { send, recv }
        }
    };
    let epoch = match state.epoch() {
        Epoch::Settling { last } => EpochKey::Settling {
            has_last: last.is_some(),
        },
        Epoch::Settled { zero_reported } => EpochKey::Settled { zero_reported },
    };
    LoopStateKey {
        dormancy,
        epoch,
        asked: state.asked,
    }
}

fn loop_state_from_key(key: LoopStateKey, base: tokio::time::Instant) -> LoopState {
    let dormancy = match key.dormancy {
        DormancyKey::AwaitingSetup => Dormancy::AwaitingSetup,
        DormancyKey::Disabled => Dormancy::Disabled,
        DormancyKey::Enabled { send, recv } => {
            let send = match send {
                SendModeKey::Active => SendMode::Active,
                SendModeKey::Dormant => SendMode::Dormant {
                    base_sent: 100,
                    base_lost: 0,
                },
                SendModeKey::Waking => SendMode::Waking,
            };
            Dormancy::Enabled { send, recv }
        }
    };
    let epoch = match key.epoch {
        EpochKey::Settling { has_last } => Epoch::Settling {
            last: has_last.then_some((base, Some(0))),
        },
        EpochKey::Settled { zero_reported } => Epoch::Settled { zero_reported },
    };
    LoopState::from_parts(dormancy, epoch, key.asked)
}

/// Exhaustively explores 100% of reachable `(Dormancy, Epoch, asked)` states of
/// [`LoopState`] starting from `LoopState::server()`, `LoopState::client(false)`, and
/// `LoopState::client(true)` across `on_report`, `on_framing`, `on_period_pause_drain`,
/// `on_dormant_path_stats`, `tick_period`, and `report_to_send`/`note_settled_report`, proving:
/// - `Dormancy::Disabled` never emits dormancy actions and never leaves `Disabled`;
/// - `RecvMode::Draining(left)` stays within `1..=2` and never underflows;
/// - `Framing::Wake` in `Dormancy::Enabled` always resets `Epoch::Settling { last: None }` (D166);
/// - `FramingAction::EnableSending` fires only from `SendMode::Waking` on `Framing::Ready`;
/// - `report_to_send(Some(0))` always re-emits `R = 0` once per settled epoch after wakeup (D166,
///   D169).
#[tokio::test(start_paused = true)]
async fn model_check_fec_control_loop_state_dormancy_and_epoch() {
    let base = tokio::time::Instant::now();
    let ops = [
        LoopOp::Report {
            repairs: 0,
            dormant: false,
        },
        LoopOp::Report {
            repairs: 0,
            dormant: true,
        },
        LoopOp::Report {
            repairs: 4,
            dormant: true,
        },
        LoopOp::Framing(Framing::Paused),
        LoopOp::Framing(Framing::Wake),
        LoopOp::Framing(Framing::Ready),
        LoopOp::PeriodPauseDrain,
        LoopOp::DormantPathStats { high_loss: false },
        LoopOp::DormantPathStats { high_loss: true },
        LoopOp::Tick {
            reading: None,
            fast: true,
        },
        LoopOp::Tick {
            reading: None,
            fast: false,
        },
        LoopOp::Tick {
            reading: Some(0),
            fast: false,
        },
        LoopOp::Tick {
            reading: Some(4),
            fast: false,
        },
    ];

    let mut visited: BTreeSet<LoopStateKey> = BTreeSet::new();
    let mut queue: VecDeque<LoopStateKey> = VecDeque::new();
    for init in [
        LoopState::server(),
        LoopState::client(false),
        LoopState::client(true),
    ] {
        let key = loop_state_key(&init);
        if visited.insert(key) {
            queue.push_back(key);
        }
    }

    let mut transitions = 0usize;
    let mut saw_enable_sending = false;
    let mut saw_wake_reset = false;
    let mut saw_drain_complete = false;
    let mut saw_post_wake_zero_resend = false;

    while let Some(key) = queue.pop_front() {
        // State invariants at every reachable state.
        if let DormancyKey::Enabled {
            recv: RecvMode::Draining(left),
            ..
        } = key.dormancy
        {
            assert!((1..=2).contains(&left), "draining counter out of range");
        }
        let check = loop_state_from_key(key, base);
        assert_eq!(
            check.is_sending_dormant(),
            matches!(
                key.dormancy,
                DormancyKey::Enabled {
                    send: SendModeKey::Dormant,
                    ..
                }
            )
        );
        assert_eq!(
            check.is_receiving_framed(),
            !matches!(
                key.dormancy,
                DormancyKey::Enabled {
                    recv: RecvMode::Unframed,
                    ..
                }
            )
        );
        if matches!(key.dormancy, DormancyKey::Enabled { .. })
            && key.epoch
                == (EpochKey::Settled {
                    zero_reported: false,
                })
            && key.asked == Some(0)
        {
            assert_eq!(
                check.report_to_send(Some(0)),
                Some(0),
                "settled R = 0 must re-send once after wakeup even when asked == Some(0)"
            );
        }

        for &op in &ops {
            let mut state = loop_state_from_key(key, base);
            match op {
                LoopOp::Report { repairs, dormant } => {
                    let action = state.on_report(repairs, dormant, || (100, 0));
                    if key.dormancy == DormancyKey::Disabled {
                        assert_eq!(action, ReportAction::None);
                        assert_eq!(state.dormancy(), Dormancy::Disabled);
                    }
                    if action == ReportAction::PauseSending {
                        assert_eq!(repairs, 0);
                        assert!(state.is_sending_dormant());
                    }
                    if action == ReportAction::SendWake {
                        assert!(repairs > 0);
                        assert!(matches!(
                            state.dormancy(),
                            Dormancy::Enabled {
                                send: SendMode::Waking,
                                ..
                            }
                        ));
                    }
                }
                LoopOp::Framing(framing) => {
                    let action = state.on_framing(framing);
                    if key.dormancy == DormancyKey::Disabled {
                        assert_eq!(action, FramingAction::None);
                        assert_eq!(state.dormancy(), Dormancy::Disabled);
                    }
                    if framing == Framing::Wake
                        && matches!(key.dormancy, DormancyKey::Enabled { .. })
                    {
                        assert_eq!(action, FramingAction::ResumeAndReady);
                        assert_eq!(state.epoch(), Epoch::Settling { last: None });
                        assert!(state.is_receiving_framed());
                        saw_wake_reset = true;
                    }
                    if action == FramingAction::EnableSending {
                        assert_eq!(framing, Framing::Ready);
                        assert!(matches!(
                            key.dormancy,
                            DormancyKey::Enabled {
                                send: SendModeKey::Waking,
                                ..
                            }
                        ));
                        assert!(matches!(
                            state.dormancy(),
                            Dormancy::Enabled {
                                send: SendMode::Active,
                                ..
                            }
                        ));
                        saw_enable_sending = true;
                    }
                }
                LoopOp::PeriodPauseDrain => {
                    let disabled = state.on_period_pause_drain();
                    if key.dormancy == DormancyKey::Disabled {
                        assert!(!disabled);
                    }
                    if disabled {
                        assert!(matches!(
                            key.dormancy,
                            DormancyKey::Enabled {
                                recv: RecvMode::Draining(1),
                                ..
                            }
                        ));
                        assert!(!state.is_receiving_framed());
                        saw_drain_complete = true;
                    }
                }
                LoopOp::DormantPathStats { high_loss } => {
                    let (sent, lost) = if high_loss { (200, 3) } else { (150, 1) };
                    let wake = state.on_dormant_path_stats(sent, lost);
                    if key.dormancy == DormancyKey::Disabled {
                        assert!(!wake);
                    }
                    if wake {
                        assert!(high_loss);
                        assert!(matches!(
                            key.dormancy,
                            DormancyKey::Enabled {
                                send: SendModeKey::Dormant,
                                ..
                            }
                        ));
                        assert!(matches!(
                            state.dormancy(),
                            Dormancy::Enabled {
                                send: SendMode::Waking,
                                ..
                            }
                        ));
                    }
                }
                LoopOp::Tick { reading, fast } => {
                    let newest = if fast { Some(16) } else { Some(1) };
                    let period = state.tick_period(reading, newest, base + SETTLING_PERIOD);
                    assert!(period == PERIOD || period == SETTLING_PERIOD);
                    if reading.is_some() {
                        assert_eq!(period, PERIOD);
                        assert!(matches!(state.epoch(), Epoch::Settled { .. }));
                    }
                    if let Some(repairs) = state.report_to_send(reading) {
                        if matches!(key.dormancy, DormancyKey::Enabled { .. })
                            && repairs == 0
                            && key.asked == Some(0)
                        {
                            saw_post_wake_zero_resend = true;
                        }
                        state.asked = Some(repairs);
                        state.note_settled_report(repairs);
                    }
                }
            }

            let next = loop_state_key(&state);
            transitions += 1;
            if visited.insert(next) {
                queue.push_back(next);
            }
        }
    }

    assert!(
        saw_enable_sending && saw_wake_reset && saw_drain_complete && saw_post_wake_zero_resend,
        "BFS must cover EnableSending, Wake epoch reset, Draining->Unframed, and post-wake R=0"
    );
    assert!(
        visited.len() >= 80 && transitions >= 1000,
        "unexpectedly small LoopState graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 13. FEC Encoder burst/window & quiet-repair bounds exhaustive BFS (D150, D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct EncoderStateKey {
    /// Bucketed contiguous run length (`0`, `1..=4`, `5..=32`, `33..=63`, `64`).
    run_bucket: u8,
    /// Bucketed count of young sources in `run` before the open burst (`0`, `1..=4`, `5..=32`,
    /// `33..=63`).
    young_before_bucket: u8,
    /// `0` when no burst is open, or `planned` in `{1, 2, 4, 16, 32}`.
    planned: u8,
    /// Bucketed open-burst source count (`0`, `1`, `2..=4`, `5..=31`, `32`).
    sources_bucket: u8,
    /// Whether `newest` has crossed 25-bit wraparound (`SEQ_MASK -> 0`).
    wrapped: bool,
}

#[derive(Clone, Copy, Debug)]
enum EncoderOp {
    Open(u8),
    PushContig(u8),
    PushGap,
    TickWithinAge,
    TickPastAge,
    Close,
}

fn bucket_run(run: usize) -> u8 {
    match run {
        0 => 0,
        1..=4 => 1,
        5..=32 => 2,
        33..=63 => 3,
        _ => 4,
    }
}

fn bucket_sources(sources: u8) -> u8 {
    match sources {
        0 => 0,
        1 => 1,
        2..=4 => 2,
        5..=31 => 3,
        _ => 4,
    }
}

#[derive(Default)]
struct EncoderCoverage {
    saw_wraparound: bool,
    saw_quiet: bool,
    saw_window_gt_burst: bool,
    saw_window_eq_burst: bool,
    saw_max_window: bool,
    saw_max_burst: bool,
    closes_checked: usize,
}

fn replay_encoder_trace(trace: &[EncoderOp], cov: &mut EncoderCoverage) -> EncoderStateKey {
    let base_time = Instant::now();
    let age = Duration::from_millis(100);
    let payload = [0x5au8; 4];

    let mut enc = Encoder::default();
    let mut now = base_time;
    // Start just below `SEQ_MASK` so contiguous pushes immediately exercise 25-bit wraparound.
    let mut next_seq = SEQ_MASK - 2;
    let mut has_pushed = false;
    let mut wrapped = false;
    let mut open_planned = 0u8;
    // Shadow contiguous run: `(seq, pushed_at)` ordered oldest to newest, capped at `MAX_WINDOW`.
    let mut run_log: VecDeque<(u32, Instant)> = VecDeque::new();

    for &op in trace {
        match op {
            EncoderOp::Open(planned) => {
                assert_eq!(open_planned, 0);
                enc.open(planned);
                open_planned = planned;
            }
            EncoderOp::PushContig(n) => {
                let remaining = fec::MAX_BURST - usize::from(enc.sources_for_tests());
                let count = usize::from(n).min(remaining);
                for _ in 0..count {
                    let seq = next_seq;
                    enc.push(seq, &payload, now);
                    if has_pushed && seq == 0 {
                        wrapped = true;
                        cov.saw_wraparound = true;
                    }
                    has_pushed = true;
                    if let Some(&(last_seq, _)) = run_log.back()
                        && fec::add(last_seq, 1) != seq
                    {
                        run_log.clear();
                    }
                    run_log.push_back((seq, now));
                    if run_log.len() > fec::MAX_WINDOW {
                        run_log.pop_front();
                    }
                    next_seq = fec::add(seq, 1);
                }
            }
            EncoderOp::PushGap => {
                assert_eq!(enc.sources_for_tests(), 0);
                let seq = fec::add(next_seq, 3);
                enc.push(seq, &payload, now);
                if has_pushed && seq < next_seq {
                    wrapped = true;
                    cov.saw_wraparound = true;
                }
                has_pushed = true;
                run_log.clear();
                run_log.push_back((seq, now));
                next_seq = fec::add(seq, 1);
            }
            EncoderOp::TickWithinAge => {
                now += Duration::from_millis(40);
            }
            EncoderOp::TickPastAge => {
                now += age + Duration::from_millis(1);
            }
            EncoderOp::Close => {
                let burst = usize::from(enc.sources_for_tests());
                let planned = open_planned;
                let run = enc.run_for_tests();
                let newest = enc.newest_for_tests();
                assert_eq!(run, run_log.len());
                assert_eq!(newest, run_log.back().unwrap().0);

                let (main, quiet) = enc.close(now, age);
                open_planned = 0;
                cov.closes_checked += 1;

                let main_count = main.indexes().len();
                let quiet_count = quiet.as_ref().map_or(0, |w| w.indexes().len());

                assert!((1..=usize::from(planned)).contains(&main_count));
                assert!(main_count + quiet_count <= usize::from(planned));
                assert!(usize::from(planned) <= fec::MAX_BURST);
                assert!(quiet_count <= fec::QUIET);
                assert_eq!(main.indexes(), 0..main_count);

                if let Some(ref q) = quiet {
                    cov.saw_quiet = true;
                    assert_eq!(q.indexes(), main_count..(main_count + quiet_count));
                    assert_eq!(q.first(), main.first());
                    assert_eq!(q.size(), main.size());
                    assert_eq!(q.share(), 0);
                }

                assert!(burst <= main.size() && main.size() <= run && run <= fec::MAX_WINDOW);
                assert_eq!(
                    fec::add(main.first(), u32::try_from(main.size() - 1).unwrap()),
                    newest
                );

                if main.size() > burst {
                    cov.saw_window_gt_burst = true;
                } else {
                    cov.saw_window_eq_burst = true;
                }
                if main.size() == fec::MAX_WINDOW {
                    cov.saw_max_window = true;
                }
                if burst == fec::MAX_BURST {
                    cov.saw_max_burst = true;
                }

                // Every covered source must belong to the unbroken contiguous run ending at
                // `newest`, and every source before the current burst must be within `age`.
                let covered_start = run - main.size();
                for (offset, &(seq, pushed_at)) in run_log.iter().skip(covered_start).enumerate() {
                    assert_eq!(seq, fec::add(main.first(), u32::try_from(offset).unwrap()));
                    let back = main.size() - 1 - offset;
                    if back >= burst {
                        assert!(
                            now.saturating_duration_since(pushed_at) <= age,
                            "pre-burst source included past age"
                        );
                    }
                }
                // If the window stopped before the full run, the immediately preceding source must
                // have expired past `age`.
                if covered_start > 0 {
                    let (_, expired_at) = run_log[covered_start - 1];
                    assert!(
                        now.saturating_duration_since(expired_at) > age,
                        "young pre-burst source omitted from window"
                    );
                }

                // Verify `repairs()` yields the exact planned index ranges and `extra` flags.
                let main_repairs: Vec<(u32, u8, u8, bool)> = enc
                    .repairs(&main)
                    .map(|r| (r.first, r.size, r.index, r.extra))
                    .collect();
                assert_eq!(main_repairs.len(), main_count);
                for (i, (first, size, index, extra)) in main_repairs.into_iter().enumerate() {
                    assert_eq!(first, main.first());
                    assert_eq!(usize::from(size), main.size());
                    assert_eq!(usize::from(index), i);
                    assert_eq!(extra, i >= main.share());
                }
                if let Some(ref q) = quiet {
                    let quiet_repairs: Vec<(u32, u8, u8, bool)> = enc
                        .repairs(q)
                        .map(|r| (r.first, r.size, r.index, r.extra))
                        .collect();
                    assert_eq!(quiet_repairs.len(), quiet_count);
                    for (offset, (first, size, index, extra)) in
                        quiet_repairs.into_iter().enumerate()
                    {
                        assert_eq!(first, main.first());
                        assert_eq!(usize::from(size), main.size());
                        assert_eq!(usize::from(index), main_count + offset);
                        assert!(extra);
                    }
                }
            }
        }
    }

    let burst = usize::from(enc.sources_for_tests());
    let run = enc.run_for_tests();
    let young_before = (burst..run)
        .take_while(|&back| {
            let (_, pushed_at) = run_log[run - 1 - back];
            now.saturating_duration_since(pushed_at) <= age
        })
        .count();

    EncoderStateKey {
        run_bucket: bucket_run(run),
        young_before_bucket: bucket_run(young_before),
        planned: open_planned,
        sources_bucket: bucket_sources(enc.sources_for_tests()),
        wrapped,
    }
}

/// Exhaustively explores reachable [`Encoder`] states across representative `open(planned)`
/// (`planned in {1, 2, 4, 16, 32}`), contiguous and sequence-gap pushes (including 25-bit
/// `SEQ_MASK -> 0` wraparound), within-age and past-age time advances, and `close(now, age)`,
/// proving burst/window repair count bounds, quiet-repair invariants, and contiguous age-bounded
/// window membership at every close (D150, D169).
#[test]
fn model_check_fec_encoder_burst_and_window_invariants() {
    let mut cov = EncoderCoverage::default();
    let init = replay_encoder_trace(&[], &mut cov);
    let mut visited: BTreeSet<EncoderStateKey> = BTreeSet::new();
    let mut queue: VecDeque<(EncoderStateKey, Vec<EncoderOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        let mut ops = Vec::new();
        if state.planned == 0 {
            for planned in [1u8, 2, 4, 16, 32] {
                ops.push(EncoderOp::Open(planned));
            }
            if state.young_before_bucket > 0 {
                ops.push(EncoderOp::TickWithinAge);
                ops.push(EncoderOp::TickPastAge);
            }
        } else {
            if state.sources_bucket < 4 {
                ops.push(EncoderOp::PushContig(1));
                ops.push(EncoderOp::PushContig(4));
                ops.push(EncoderOp::PushContig(32));
            }
            if state.sources_bucket == 0 && state.run_bucket > 0 {
                ops.push(EncoderOp::PushGap);
            }
            if state.sources_bucket > 0 {
                ops.push(EncoderOp::Close);
            }
            if state.young_before_bucket > 0 {
                ops.push(EncoderOp::TickPastAge);
            }
        }

        for op in ops {
            let mut next_trace = trace.clone();
            next_trace.push(op);
            let next = replay_encoder_trace(&next_trace, &mut cov);
            transitions += 1;
            if visited.insert(next) {
                queue.push_back((next, next_trace));
            }
        }
    }

    assert!(
        cov.saw_wraparound
            && cov.saw_quiet
            && cov.saw_window_gt_burst
            && cov.saw_window_eq_burst
            && cov.saw_max_window
            && cov.saw_max_burst,
        "BFS must cover wraparound, quiet repairs, window > burst, window == burst, MAX_WINDOW, \
         and MAX_BURST"
    );
    assert!(
        visited.len() >= 200 && transitions >= 900 && cov.closes_checked >= 1000,
        "unexpectedly small Encoder state graph: visited={}, transitions={transitions}, closes={}",
        visited.len(),
        cov.closes_checked
    );
}

// ---------------------------------------------------------------------------
// 14. quic::fec::ceiling::Bucket hysteresis & reconfiguration BFS (D150, D169)
// ---------------------------------------------------------------------------

/// Discretized state of [`Bucket`] over exact power-of-two/integer byte counts and rates, where
/// every `f64` operation in `fill()` and `drain()` is exact with zero rounding error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct BucketSpec {
    depth: u32,
    rate: u32,
    /// `None` before the first drain; `Some((bytes, over))` once active.
    active: Option<(u32, bool)>,
}

#[derive(Clone, Copy, Debug)]
enum BucketOp {
    Drain { dt_secs: u64, len: usize },
    Set { dt_secs: u64, depth: u32, rate: u32 },
}

fn step_bucket_spec(mut s: BucketSpec, op: BucketOp) -> (BucketSpec, Option<bool>, u32) {
    match op {
        BucketOp::Drain { dt_secs, len } => {
            let (prev_bytes, prev_over) = s.active.unwrap_or((s.depth, false));
            let filled_add = u32::try_from(dt_secs).expect("small dt") * s.rate;
            let filled = prev_bytes.saturating_add(filled_add).min(s.depth);
            let mut over = prev_over;
            if filled * 2 >= s.depth {
                over = false;
            }
            let len_u32 = u32::try_from(len).expect("small len");
            if filled < len_u32 {
                over = true;
            }
            let next_bytes = filled.saturating_sub(len_u32);
            s.active = Some((next_bytes, over));
            (s, Some(over), filled)
        }
        BucketOp::Set {
            dt_secs,
            depth,
            rate,
        } => {
            if let Some((prev_bytes, over)) = s.active {
                let filled_add = u32::try_from(dt_secs).expect("small dt") * s.rate;
                let filled = prev_bytes.saturating_add(filled_add).min(s.depth);
                s.active = Some((filled.min(depth), over));
            }
            s.depth = depth;
            s.rate = rate;
            (s, None, 0)
        }
    }
}

fn replay_bucket_trace(trace: &[BucketOp], expected: &BucketSpec) {
    let mut now = Instant::now();
    let mut bucket = Bucket::new();
    assert_eq!(bucket.depth(), f64::from(DEPTH));
    assert_eq!(bucket.rate(), f64::from(RATE));
    assert_eq!(bucket.bytes(), None);
    assert_eq!(bucket.is_over(), None);

    // Move into the small exact integer domain `(depth = 16, rate = 4)` while still inactive.
    bucket.set(16, 4, now);
    let mut spec = BucketSpec {
        depth: 16,
        rate: 4,
        active: None,
    };

    for &op in trace {
        let prev = spec;
        let (next_spec, expected_over, filled) = step_bucket_spec(spec, op);
        match op {
            BucketOp::Drain { dt_secs, len } => {
                now += Duration::from_secs(dt_secs);
                let actual_over = bucket.drain(len, now);
                assert_eq!(Some(actual_over), expected_over);

                // Zero-depth bucket is always over-ceiling for any non-zero drain.
                if prev.depth == 0 && len > 0 {
                    assert!(actual_over, "depth == 0 must be over-ceiling on len > 0");
                }
                // Hysteresis: once latched, `over` cannot clear while filled bytes < depth / 2.
                if let Some((_, true)) = prev.active
                    && filled * 2 < prev.depth
                {
                    assert!(
                        actual_over,
                        "over-ceiling cleared before reaching half depth: filled={filled}, \
                         depth={}",
                        prev.depth
                    );
                }
            }
            BucketOp::Set {
                dt_secs,
                depth,
                rate,
            } => {
                let before_bytes = bucket.bytes();
                now += Duration::from_secs(dt_secs);
                bucket.set(depth, rate, now);
                // Non-refilling clamp when `dt == 0`: raising depth must not add tokens, and
                // lowering depth must clamp bytes to `<= depth`.
                if dt_secs == 0
                    && let Some(prev_b) = before_bytes
                {
                    let after_b = bucket.bytes().expect("active bucket stays active");
                    assert_eq!(after_b, prev_b.min(f64::from(depth)));
                }
            }
        }

        assert_eq!(bucket.depth(), f64::from(next_spec.depth));
        assert_eq!(bucket.rate(), f64::from(next_spec.rate));
        match next_spec.active {
            None => {
                assert_eq!(bucket.bytes(), None);
                assert_eq!(bucket.is_over(), None);
            }
            Some((b, over)) => {
                let actual_bytes = bucket.bytes().expect("bucket must be active");
                assert!(
                    actual_bytes >= 0.0 && actual_bytes <= bucket.depth(),
                    "bytes out of [0, depth]: bytes={actual_bytes}, depth={}",
                    bucket.depth()
                );
                assert_eq!(actual_bytes, f64::from(b));
                assert_eq!(bucket.is_over(), Some(over));
            }
        }
        spec = next_spec;
    }

    assert_eq!(&spec, expected);
}

/// Exhaustively explores [`Bucket`] over exact power-of-two/integer depths (`{0, 8, 16}`), refill
/// rates (`{0, 2, 4}`), drain lengths (`{0, 4, 8, 12}`), time steps (`{0, 1, 2, 4}` s), and
/// `set()` reconfigurations, proving `0.0 <= bytes <= depth` at every reachable state, exact
/// half-depth hysteresis on `over`, non-refilling clamping on `set()`, and `depth == 0` always
/// over-ceiling on non-zero drains (D150, D169).
#[test]
fn model_check_fec_ceiling_bucket_hysteresis() {
    const DEPTHS: [u32; 3] = [0, 8, 16];
    const RATES: [u32; 3] = [0, 2, 4];
    const LENS: [usize; 4] = [0, 4, 8, 12];
    const DTS: [u64; 4] = [0, 1, 2, 4];

    let init = BucketSpec {
        depth: 16,
        rate: 4,
        active: None,
    };
    let mut visited: BTreeSet<BucketSpec> = BTreeSet::new();
    let mut queue: VecDeque<(BucketSpec, Vec<BucketOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut saw_latch_over = false;
    let mut saw_hysteresis_hold = false;
    let mut saw_hysteresis_clear = false;
    let mut saw_set_clamp = false;
    let mut saw_set_no_refill = false;
    let mut saw_zero_depth_over = false;
    let mut transitions = 0usize;

    while let Some((state, trace)) = queue.pop_front() {
        replay_bucket_trace(&trace, &state);

        let mut ops = Vec::with_capacity(DTS.len() * LENS.len() + 2 * DEPTHS.len() * RATES.len());
        for dt_secs in DTS {
            for len in LENS {
                ops.push(BucketOp::Drain { dt_secs, len });
            }
        }
        for dt_secs in [0u64, 1] {
            for depth in DEPTHS {
                for rate in RATES {
                    if depth != state.depth || rate != state.rate {
                        ops.push(BucketOp::Set {
                            dt_secs,
                            depth,
                            rate,
                        });
                    }
                }
            }
        }

        for op in ops {
            let (next, over_out, filled) = step_bucket_spec(state, op);
            transitions += 1;

            match op {
                BucketOp::Drain { len, .. } => {
                    let prev_over = state.active.is_some_and(|(_, o)| o);
                    let next_over = over_out.unwrap();
                    if !prev_over && next_over {
                        saw_latch_over = true;
                    }
                    if prev_over
                        && next_over
                        && filled >= u32::try_from(len).unwrap()
                        && filled * 2 < state.depth
                    {
                        saw_hysteresis_hold = true;
                    }
                    if prev_over && !next_over {
                        saw_hysteresis_clear = true;
                    }
                    if state.depth == 0 && len > 0 && next_over {
                        saw_zero_depth_over = true;
                    }
                }
                BucketOp::Set { dt_secs, depth, .. } => {
                    if dt_secs == 0
                        && let Some((prev_b, _)) = state.active
                    {
                        if depth < prev_b {
                            saw_set_clamp = true;
                        }
                        if depth > state.depth && prev_b < state.depth {
                            saw_set_no_refill = true;
                        }
                    }
                }
            }

            if visited.insert(next) {
                let mut next_trace = trace.clone();
                next_trace.push(op);
                queue.push_back((next, next_trace));
            }
        }
    }

    assert!(
        saw_latch_over
            && saw_hysteresis_hold
            && saw_hysteresis_clear
            && saw_set_clamp
            && saw_set_no_refill
            && saw_zero_depth_over,
        "Bucket BFS missed a required witness"
    );
    assert!(
        visited.len() >= 90 && transitions >= 3_000,
        "unexpectedly small Bucket state graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 15. quic::fec::Queue FIFO, backfill, oversized drop & buffer recycling (D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct QueueKey {
    /// Encoded FIFO sequence of size classes (`0` = empty, `1` = 2-byte small, `2` = 6-byte large).
    classes: [u8; 3],
    recovered_len: u8,
    spare_len: u8,
}

fn queue_key(ref_q: &VecDeque<Vec<u8>>, spare_len: usize) -> QueueKey {
    let mut classes = [0u8; 3];
    for (slot, pkt) in classes.iter_mut().zip(ref_q.iter()) {
        *slot = if pkt.len() == 2 { 1 } else { 2 };
    }
    QueueKey {
        classes,
        recovered_len: u8::try_from(ref_q.len()).expect("bounded by CAP"),
        spare_len: u8::try_from(spare_len).expect("bounded by CAP"),
    }
}

#[derive(Clone, Copy, Debug)]
enum QueueOp {
    /// Queue a recovered datagram of `size` bytes (`2` or `6`).
    Recover(usize),
    /// Deliver into 3 receive slots of `slot_cap` bytes (`4` or `8`), where `count` (`0..=3`)
    /// slots came from the socket and `occupied_mask` marks which slots `< count` hold non-zero
    /// payloads.
    Deliver {
        count: usize,
        occupied_mask: u8,
        slot_cap: usize,
    },
}

fn replay_queue_trace(trace: &[QueueOp], cap: usize) -> (QueueKey, [bool; 5]) {
    const SLOTS: usize = 3;
    let mut queue = Queue::with_capacity_for_tests(cap);
    let mut ref_q: VecDeque<Vec<u8>> = VecDeque::new();
    let mut ref_spare = 0usize;
    let mut next_tag = 1u8;

    let mut saw_drop_oldest = false;
    let mut saw_spare_reuse = false;
    let mut saw_backfill_zero_slot = false;
    let mut saw_oversized_drop_and_recycle = false;
    let mut saw_spare_at_cap = false;

    for &op in trace {
        match op {
            QueueOp::Recover(size) => {
                let tag = next_tag;
                next_tag = next_tag.wrapping_add(1).max(1);
                let payload = vec![tag; size];

                if ref_q.len() == cap {
                    ref_q.pop_front();
                    saw_drop_oldest = true;
                } else if ref_spare > 0 {
                    ref_spare -= 1;
                    saw_spare_reuse = true;
                }
                ref_q.push_back(payload.clone());
                queue.recovered(RecvMeta::default(), &payload);
            }
            QueueOp::Deliver {
                count,
                occupied_mask,
                slot_cap,
            } => {
                let mut backing = vec![0u8; SLOTS * slot_cap];
                let mut metas = [RecvMeta::default(); SLOTS];
                for (slot, meta) in metas.iter_mut().enumerate() {
                    if slot < count && (occupied_mask & (1u8 << slot)) != 0 {
                        let base = slot * slot_cap;
                        backing[base] = 0xee;
                        backing[base + 1] = u8::try_from(slot).unwrap();
                        meta.len = 2;
                        meta.stride = 2;
                    } else {
                        meta.len = 0;
                        meta.stride = 0;
                    }
                }

                // Step independent reference model over the exact same slot layout.
                let mut expected_slots: [Option<Vec<u8>>; SLOTS] = [None, None, None];
                let mut expected_filled = count;
                for (slot, expected_slot) in expected_slots.iter_mut().enumerate() {
                    if slot < count && (occupied_mask & (1u8 << slot)) != 0 {
                        continue;
                    }
                    let delivered = loop {
                        let Some(pkt) = ref_q.pop_front() else {
                            break None;
                        };
                        if ref_spare < cap {
                            ref_spare += 1;
                        }
                        if ref_spare == cap {
                            saw_spare_at_cap = true;
                        }
                        if pkt.len() <= slot_cap {
                            break Some(pkt);
                        }
                        saw_oversized_drop_and_recycle = true;
                    };
                    if let Some(pkt) = delivered {
                        if slot < count {
                            saw_backfill_zero_slot = true;
                        }
                        *expected_slot = Some(pkt);
                        expected_filled = expected_filled.max(slot + 1);
                    } else {
                        break;
                    }
                }

                let mut chunks = backing.chunks_mut(slot_cap);
                let mut bufs: [IoSliceMut<'_>; SLOTS] =
                    std::array::from_fn(|_| IoSliceMut::new(chunks.next().unwrap()));
                let filled = queue.deliver(&mut bufs, &mut metas, count);

                assert_eq!(filled, expected_filled);
                for (slot, expected_slot) in expected_slots.iter().enumerate() {
                    if slot < count && (occupied_mask & (1u8 << slot)) != 0 {
                        assert_eq!(metas[slot].len, 2, "occupied slot must not be clobbered");
                        assert_eq!(bufs[slot][0], 0xee);
                        assert_eq!(bufs[slot][1], u8::try_from(slot).unwrap());
                    } else if let Some(pkt) = expected_slot {
                        assert_eq!(metas[slot].len, pkt.len());
                        assert_eq!(metas[slot].stride, pkt.len());
                        assert_eq!(&bufs[slot][..pkt.len()], pkt.as_slice());
                    } else {
                        assert_eq!(metas[slot].len, 0);
                    }
                }
            }
        }

        assert!(queue.recovered_len() <= cap);
        assert!(queue.spare_len() <= cap);
        assert!(
            queue.recovered_len() + queue.spare_len() <= cap,
            "total live buffers must never exceed cap"
        );
        assert_eq!(queue.recovered_len(), ref_q.len());
        assert_eq!(queue.spare_len(), ref_spare);
        assert_eq!(queue.is_empty(), ref_q.is_empty());
    }

    (
        queue_key(&ref_q, ref_spare),
        [
            saw_drop_oldest,
            saw_spare_reuse,
            saw_backfill_zero_slot,
            saw_oversized_drop_and_recycle,
            saw_spare_at_cap,
        ],
    )
}

/// Exhaustively BFS-explores [`Queue`] (parameterized to `cap = 3`) over `Recover(2 | 6)` and
/// `Deliver { count, occupied_mask, slot_cap }` transitions, proving `recovered.len() <= cap`,
/// `spare.len() <= cap`, drop-oldest FIFO ordering, left-to-right backfill into zero-len and free
/// slots without clobbering occupied slots, and buffer recycling into `spare` even on oversized
/// drops (D169).
#[test]
fn model_check_fec_queue_fifo_backfill_and_recycle_bounds() {
    const CAP: usize = 3;

    let init = QueueKey {
        classes: [0; 3],
        recovered_len: 0,
        spare_len: 0,
    };
    let mut visited: BTreeSet<QueueKey> = BTreeSet::new();
    let mut queue: VecDeque<Vec<QueueOp>> = VecDeque::new();
    visited.insert(init);
    queue.push_back(Vec::new());

    let mut ops = vec![QueueOp::Recover(2), QueueOp::Recover(6)];
    for count in 0..=3usize {
        let mask_limit = 1u8 << count;
        for occupied_mask in 0..mask_limit {
            for slot_cap in [4usize, 8] {
                ops.push(QueueOp::Deliver {
                    count,
                    occupied_mask,
                    slot_cap,
                });
            }
        }
    }

    let mut witnesses = [false; 5];
    let mut transitions = 0usize;

    while let Some(trace) = queue.pop_front() {
        for &op in &ops {
            let mut next_trace = trace.clone();
            next_trace.push(op);
            let (next_key, w) = replay_queue_trace(&next_trace, CAP);
            for (acc, seen) in witnesses.iter_mut().zip(w) {
                *acc |= seen;
            }
            transitions += 1;
            if visited.insert(next_key) {
                queue.push_back(next_trace);
            }
        }
    }

    assert!(
        witnesses.iter().all(|&w| w),
        "Queue BFS missed a required witness: {witnesses:?}"
    );
    // Because `recovered` always consumes from `spare` before allocating and `deliver` moves from
    // `recovered` to `spare`, `recovered.len() + spare.len() <= CAP` holds across all reachable
    // states, yielding `1*4 + 2*3 + 4*2 + 8*1 = 26` distinct `(FIFO sequence, spare_len)` states.
    assert!(
        visited.len() == 26 && transitions == 26 * ops.len(),
        "expected full 26-state Queue graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 13. FEC PolicerGuard baseline/cooldown exhaustive BFS (D150, D169)
// ---------------------------------------------------------------------------

/// Exhaustively explores reachable `(baseline_class, cooldown_cap, cooldown_remaining,
/// prev_unpaying)` states of [`PolicerGuard`] across zero-repair baselines (`0%`, `4%`, `23%`),
/// clean exogenous-loss active windows (`4%`, `23%`), policer-displaced windows, burst-chop
/// windows, and sparse unpaying windows, proving:
/// - exogenous loss (`p_now <= p_base` with `<= 4%` unrecovered) never triggers a clamp;
/// - policer displacement or severe burst-chopping clamps to `POLICER_EXOGENOUS_CAP_R` when
///   `2% <= base <= 10%` and `asked > POLICER_EXOGENOUS_CAP_R`, and clamps to `0` when
///   `base < 2%`, `base > 10%`, `baseline.is_none()`, or `asked <= POLICER_EXOGENOUS_CAP_R`,
///   always arming `POLICER_COOLDOWN_SOURCES` and resetting `prev_unpaying`;
/// - a single sparse unpaying window (`4.0%` loss, `33.3` repairs/recovery, `d_unrec = 37 <= 6%`)
///   sets `prev_unpaying` without clamping, whereas two consecutive sparse unpaying windows clamp
///   straight to `0` across all `BaseClass`es including `Edge4`, arm `POLICER_COOLDOWN_SOURCES`,
///   and reset `prev_unpaying`;
/// - cooldown strictly decreases by each settled window (`>= POLICER_WINDOW`) and clears cleanly
///   on volume expiry (D150, D166, D169).
#[test]
fn model_check_fec_policer_guard_invariants() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    enum BaseClass {
        None,
        Clean,
        Edge4,
        Loss23,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct Key {
        base: BaseClass,
        cooldown: Option<(u8, u64)>,
        prev_unpaying: bool,
    }

    #[derive(Clone, Copy, Debug)]
    enum Op {
        /// Settled zero-repair window with `lost` out of 1000.
        ZeroRepair(u64),
        /// Settled exogenous-loss active window: `(asked, lost, recovered, repairs)` out of 1000.
        Exogenous(u8, u64, u64, u64),
        /// Settled policer-displaced window: `31%` raw loss, `6%` unrecovered, `asked` repairs.
        PolicerDisplaced(u8),
        /// Settled severe burst-chop window: `25%` raw loss, `14%` unrecovered, `R=24`.
        BurstChop,
        /// Settled sparse unpaying window: `4.0%` raw loss, `3` recovered, `100` repairs (`33.3`
        /// repairs/recovery, `d_unrec = 37 <= 6%`), so `burst_chop` and `displaced` do not fire.
        SparseUnpaying,
    }

    fn key_of(g: &PolicerGuard) -> Key {
        let base = match g.baseline() {
            None => BaseClass::None,
            Some((l, s)) if l * 100 < s * 2 => BaseClass::Clean,
            Some((l, s)) if l * 100 <= s * 10 => BaseClass::Edge4,
            Some(_) => BaseClass::Loss23,
        };
        Key {
            base,
            cooldown: g.cooldown(),
            prev_unpaying: g.prev_unpaying(),
        }
    }

    let ops = [
        Op::ZeroRepair(0),
        Op::ZeroRepair(40),
        Op::ZeroRepair(230),
        Op::Exogenous(4, 40, 36, 125),
        Op::Exogenous(24, 230, 202, 750),
        Op::PolicerDisplaced(32),
        Op::PolicerDisplaced(POLICER_EXOGENOUS_CAP_R),
        Op::BurstChop,
        Op::SparseUnpaying,
    ];

    let init = PolicerGuard::default();
    let mut visited = BTreeSet::from([key_of(&init)]);
    let mut queue = VecDeque::from([(init, 0u64, 0u64, 0u64, 0u64)]);
    let mut saw_zero_clamp = false;
    let mut saw_edge_clamp = false;
    let mut saw_stepdown_zero = false;
    let mut saw_unpaying_clamp = false;
    let mut saw_unpaying_clamp_from_edge4 = false;
    let mut saw_cooldown_expiry = false;

    while let Some((guard, arr, lost, rec, rep)) = queue.pop_front() {
        if let Some((cap, rem)) = guard.cooldown() {
            assert!(cap == 0 || cap == POLICER_EXOGENOUS_CAP_R);
            assert!(rem > 0 && rem <= POLICER_COOLDOWN_SOURCES);
            assert!(guard.clamp(32) == cap);
        } else {
            assert!(guard.clamp(32) == 32);
        }

        for op in ops {
            let mut next = guard;
            let (mut na, mut nl, mut nr, mut np) = (arr, lost, rec, rep);
            let before_cd = next.cooldown();
            match op {
                Op::ZeroRepair(dl) => {
                    na += 1000 - dl;
                    nl += dl;
                    assert_eq!(next.observe(0, na, nl, nr, np), None);
                    assert!(!next.prev_unpaying());
                }
                Op::Exogenous(asked, dl, drec, drep) => {
                    na += 1000 - dl;
                    nl += dl;
                    nr += drec;
                    np += drep;
                    let fired = next.observe(asked, na, nl, nr, np);
                    let base = key_of(&guard).base;
                    // `4%` exogenous loss never displaces even from a `0%` baseline (`4% <= 4%`);
                    // `23%` exogenous loss never triggers from `None` or `Loss23`.
                    if dl <= 40 || matches!(base, BaseClass::None | BaseClass::Loss23) {
                        assert_eq!(
                            fired, None,
                            "non-displaced exogenous loss must never trigger PolicerGuard"
                        );
                    }
                    assert!(!next.prev_unpaying());
                }
                Op::PolicerDisplaced(asked) => {
                    na += 690;
                    nl += 310;
                    nr += 250;
                    np += 1000;
                    let fired = next.observe(asked, na, nl, nr, np);
                    match key_of(&guard).base {
                        BaseClass::Clean => {
                            assert_eq!(fired, Some(0));
                            assert_eq!(next.cooldown(), Some((0, POLICER_COOLDOWN_SOURCES)));
                            saw_zero_clamp = true;
                        }
                        BaseClass::Edge4 => {
                            let expected = if asked <= POLICER_EXOGENOUS_CAP_R {
                                saw_stepdown_zero = true;
                                0
                            } else {
                                saw_edge_clamp = true;
                                POLICER_EXOGENOUS_CAP_R
                            };
                            assert_eq!(fired, Some(expected));
                            assert_eq!(next.cooldown(), Some((expected, POLICER_COOLDOWN_SOURCES)));
                        }
                        BaseClass::None | BaseClass::Loss23 => {
                            // 31% is within 4/3 * 23% + 4% = 34.67% on Loss23, and has 80.6%
                            // recovery (> 66.7%), so it must not trip without a lower baseline.
                            assert_eq!(fired, None);
                        }
                    }
                    assert!(!next.prev_unpaying());
                }
                Op::BurstChop => {
                    na += 750;
                    nl += 250;
                    nr += 110;
                    np += 500;
                    let fired = next.observe(24, na, nl, nr, np);
                    let expected_cap = match key_of(&guard).base {
                        BaseClass::Edge4 => POLICER_EXOGENOUS_CAP_R,
                        BaseClass::Clean | BaseClass::None | BaseClass::Loss23 => 0,
                    };
                    assert_eq!(fired, Some(expected_cap));
                    assert_eq!(
                        next.cooldown(),
                        Some((expected_cap, POLICER_COOLDOWN_SOURCES))
                    );
                    assert!(!next.prev_unpaying());
                }
                Op::SparseUnpaying => {
                    na += 960;
                    nl += 40;
                    nr += 3;
                    np += 100;
                    let fired = next.observe(24, na, nl, nr, np);
                    if guard.prev_unpaying() {
                        assert_eq!(fired, Some(0));
                        assert_eq!(next.cooldown(), Some((0, POLICER_COOLDOWN_SOURCES)));
                        assert!(!next.prev_unpaying());
                        saw_unpaying_clamp = true;
                        if key_of(&guard).base == BaseClass::Edge4 {
                            saw_unpaying_clamp_from_edge4 = true;
                        }
                    } else {
                        assert_eq!(fired, None);
                        assert!(next.prev_unpaying());
                    }
                }
            }
            if before_cd.is_some() && next.cooldown().is_none() {
                saw_cooldown_expiry = true;
            }
            let nk = key_of(&next);
            if visited.insert(nk) {
                queue.push_back((next, na, nl, nr, np));
            }
        }
    }

    assert!(
        saw_zero_clamp
            && saw_edge_clamp
            && saw_stepdown_zero
            && saw_unpaying_clamp
            && saw_unpaying_clamp_from_edge4
            && saw_cooldown_expiry
    );
    assert!(
        visited.len() >= 24 && POLICER_WINDOW == 512,
        "unexpectedly small PolicerGuard graph: visited={}",
        visited.len()
    );
}
