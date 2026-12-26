use std::collections::{BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use super::peer;
use crate::congestion::Silence;
use crate::fec::{self, Decoder, Encoder, Fates, SEQ_MASK};
use crate::quic::fec::{Flows, note_ceiling_over};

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
    /// Run `Bbr::on_end_acks`'s unprotected-transition check (`Silence::take_unprotected_transition`
    /// only when `!in_startup_or_probe`).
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
// 10. FEC Decoder ring wraparound and reduced row-echelon pivot invariants (D150, D169)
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
