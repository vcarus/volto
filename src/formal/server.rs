use std::collections::{BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use super::peer;
use crate::auth::Authenticator;
use crate::subscriber::Budget;
use crate::tunnel::udp::budget::{
    CONNECTION_UNANSWERED_MULTIPLIER, DatagramRoom, QUEUED_DATAGRAM_COST, Unanswered,
};
use crate::tunnel::{AuthCap, Context, SLOW_ADDRESS_LIFETIME, SlowAddresses};

// ---------------------------------------------------------------------------
// 1. UDP Unanswered & DatagramRoom budget conservation (D84, D169)
// ---------------------------------------------------------------------------

/// Two concurrent UDP sessions sharing one `Unanswered::new(1)` connection allowance (`total = 8`).
/// `charged[i]` is the unanswered packet count currently held by session `i` (`0` or `1`);
/// `permanently_spent` is the cumulative packets spent by sessions that closed without ever
/// receiving a reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct UnansweredSpec {
    remaining: u32,
    charged: [u32; 2],
    permanently_spent: u32,
}

#[derive(Clone, Copy, Debug)]
enum UnansweredOp {
    Charge(usize),
    Answer(usize),
    CloseSilent(usize),
    OverRefund,
}

fn step_unanswered_spec(
    mut s: UnansweredSpec,
    op: UnansweredOp,
    per_session: u32,
    total: u32,
) -> (UnansweredSpec, bool) {
    match op {
        UnansweredOp::Charge(i) => {
            if s.charged[i] >= per_session {
                return (s, false);
            }
            if let Some(next) = s.remaining.checked_sub(1) {
                s.remaining = next;
                s.charged[i] += 1;
                (s, true)
            } else {
                (s, false)
            }
        }
        UnansweredOp::Answer(i) => {
            let refund = s.charged[i];
            s.charged[i] = 0;
            s.remaining = s.remaining.saturating_add(refund).min(total);
            (s, true)
        }
        UnansweredOp::CloseSilent(i) => {
            s.permanently_spent += s.charged[i];
            s.charged[i] = 0;
            (s, true)
        }
        UnansweredOp::OverRefund => {
            s.remaining = s.remaining.saturating_add(total + 5).min(total);
            // Over-refund is a synthetic clamp check; keep conservation consistent by tracking
            // that `remaining` is capped at `total`.
            s.permanently_spent = total.saturating_sub(s.remaining + s.charged[0] + s.charged[1]);
            (s, true)
        }
    }
}

fn replay_unanswered_trace(trace: &[UnansweredOp], expected: &UnansweredSpec) {
    const PER_SESSION: u32 = 1;
    let total = PER_SESSION * CONNECTION_UNANSWERED_MULTIPLIER;
    let budget = Unanswered::new(PER_SESSION);
    assert_eq!(budget.per_session(), PER_SESSION);
    assert_eq!(budget.total(), total);

    let mut charged = [0u32; 2];
    let mut permanently_spent = 0u32;
    let mut saw_over_refund = false;

    for &op in trace {
        match op {
            UnansweredOp::Charge(i) => {
                if charged[i] < PER_SESSION {
                    let ok = budget.charge();
                    if ok {
                        charged[i] += 1;
                    } else {
                        assert_eq!(budget.remaining(), 0);
                    }
                }
            }
            UnansweredOp::Answer(i) => {
                let c = charged[i];
                charged[i] = 0;
                budget.refund(c);
            }
            UnansweredOp::CloseSilent(i) => {
                permanently_spent += charged[i];
                charged[i] = 0;
            }
            UnansweredOp::OverRefund => {
                saw_over_refund = true;
                budget.refund(total + 5);
            }
        }
        assert!(budget.remaining() <= total);
        if !saw_over_refund {
            assert_eq!(
                budget.remaining() + charged[0] + charged[1] + permanently_spent,
                total,
                "unanswered budget conservation violated"
            );
            assert!(
                permanently_spent + charged[0] + charged[1] <= total,
                "total packets sent to never-answering sessions must never exceed total"
            );
        }
    }

    assert_eq!(budget.remaining(), expected.remaining);
    assert_eq!(charged, expected.charged);
    if !saw_over_refund {
        assert_eq!(permanently_spent, expected.permanently_spent);
    }
}

#[derive(Clone, Copy, Debug)]
enum RoomOp {
    Claim(usize),
    Reset(usize, usize),
}

fn step_room_spec(room: usize, op: RoomOp) -> (usize, bool) {
    match op {
        RoomOp::Claim(len) => {
            if len <= room {
                (
                    room.saturating_sub(len.saturating_add(QUEUED_DATAGRAM_COST)),
                    true,
                )
            } else {
                (room, false)
            }
        }
        RoomOp::Reset(space, len) => (
            space.saturating_sub(len.saturating_add(QUEUED_DATAGRAM_COST)),
            true,
        ),
    }
}

fn replay_room_trace(trace: &[RoomOp], expected: usize) {
    let room = DatagramRoom::default();
    let mut spec = 0usize;
    assert_eq!(room.get(), 0);
    for &op in trace {
        let (next, expected_ok) = step_room_spec(spec, op);
        match op {
            RoomOp::Claim(len) => {
                assert_eq!(room.claim(len), expected_ok);
            }
            RoomOp::Reset(space, len) => {
                room.reset(space, len);
            }
        }
        spec = next;
        assert_eq!(room.get(), spec);
    }
    assert_eq!(room.get(), expected);
}

/// Exhaustively explores 2 concurrent UDP sessions over `Unanswered::new(1)` (plus the disabled
/// `per_session = 0` mode) and `DatagramRoom` (`claim`/`reset`), proving:
/// - total packets sent to never-answering sessions never exceed `total`;
/// - `refund` never lifts `remaining` above `total` even under over-refund;
/// - `per_session = 0` never refuses `charge` and treats `refund` as a no-op;
/// - `DatagramRoom::claim(len)` succeeds iff `len <= room` and saturatingly deducts
///   `len + QUEUED_DATAGRAM_COST` (D84, D169).
#[test]
fn model_check_udp_unanswered_and_datagram_room() {
    // 1. Disabled mode (`per_session == 0`).
    let disabled = Unanswered::new(0);
    assert_eq!(disabled.per_session(), 0);
    assert_eq!(disabled.total(), 0);
    for _ in 0..16 {
        assert!(disabled.charge());
    }
    disabled.refund(1);
    disabled.refund(100);
    assert!(disabled.charge());

    // 2. Exhaustive BFS over 2 concurrent sessions on `Unanswered::new(1)`.
    const PER_SESSION: u32 = 1;
    let total = PER_SESSION * CONNECTION_UNANSWERED_MULTIPLIER;
    let init = UnansweredSpec {
        remaining: total,
        charged: [0, 0],
        permanently_spent: 0,
    };
    let mut visited: BTreeSet<UnansweredSpec> = BTreeSet::new();
    let mut queue: VecDeque<(UnansweredSpec, Vec<UnansweredOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        replay_unanswered_trace(&trace, &state);
        let ops = [
            UnansweredOp::Charge(0),
            UnansweredOp::Charge(1),
            UnansweredOp::Answer(0),
            UnansweredOp::Answer(1),
            UnansweredOp::CloseSilent(0),
            UnansweredOp::CloseSilent(1),
            UnansweredOp::OverRefund,
        ];
        for op in ops {
            let (next, _) = step_unanswered_spec(state, op, PER_SESSION, total);
            let mut next_trace = trace.clone();
            next_trace.push(op);
            transitions += 1;
            if visited.insert(next) {
                queue.push_back((next, next_trace));
            } else {
                replay_unanswered_trace(&next_trace, &next);
            }
        }
    }
    assert!(
        visited.len() >= 30 && transitions >= 200,
        "unexpectedly small Unanswered graph: visited={}, transitions={transitions}",
        visited.len()
    );

    // 3. Exhaustive BFS over `DatagramRoom`.
    let cost = QUEUED_DATAGRAM_COST;
    let spaces = [0, cost, cost * 2, cost * 3];
    let lens = [0, 1, cost / 2, cost, cost * 2];
    let mut room_visited: BTreeSet<usize> = BTreeSet::new();
    let mut room_queue: VecDeque<(usize, Vec<RoomOp>)> = VecDeque::new();
    room_visited.insert(0);
    room_queue.push_back((0, Vec::new()));

    let mut room_transitions = 0usize;
    while let Some((state, trace)) = room_queue.pop_front() {
        replay_room_trace(&trace, state);
        let mut ops = Vec::with_capacity(lens.len() + spaces.len() * 2);
        for &len in &lens {
            ops.push(RoomOp::Claim(len));
        }
        for &space in &spaces {
            ops.push(RoomOp::Reset(space, 0));
            ops.push(RoomOp::Reset(space, cost / 2));
        }
        for op in ops {
            let (next, _) = step_room_spec(state, op);
            let mut next_trace = trace.clone();
            next_trace.push(op);
            room_transitions += 1;
            if room_visited.insert(next) {
                room_queue.push_back((next, next_trace));
            } else {
                replay_room_trace(&next_trace, next);
            }
        }
    }
    assert!(
        room_visited.len() >= 4 && room_transitions >= 40,
        "unexpectedly small DatagramRoom graph: visited={}, transitions={room_transitions}",
        room_visited.len()
    );
}

// ---------------------------------------------------------------------------
// 2. Pre-authentication log budget conservation (D97, D169)
// ---------------------------------------------------------------------------

const TEST_BURST: u64 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SummaryAge {
    Never,
    BelowPeriod,
    AtOrAbovePeriod,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct BudgetSpec {
    /// Tokens currently spent (`0..=TEST_BURST`). `TEST_BURST` means the bucket is empty.
    spent: u8,
    /// Withheld counts for lines 0 and 1, capped at 2 each in the finite exploration graph.
    withheld: [u8; 2],
    summary_age: SummaryAge,
}

#[derive(Clone, Copy, Debug)]
enum BudgetOp {
    Admit(usize),
    TickInterval,
    TickSummaryPeriod,
    TakeWithheld,
}

fn step_budget_spec(mut s: BudgetSpec, op: BudgetOp) -> (BudgetSpec, bool) {
    match op {
        BudgetOp::Admit(line) => {
            if u64::from(s.spent) < TEST_BURST {
                s.spent += 1;
                (s, true)
            } else {
                s.withheld[line] = (s.withheld[line] + 1).min(2);
                (s, false)
            }
        }
        BudgetOp::TickInterval => {
            s.spent = s.spent.saturating_sub(1);
            (s, true)
        }
        BudgetOp::TickSummaryPeriod => {
            s.spent = 0;
            if s.summary_age == SummaryAge::BelowPeriod {
                s.summary_age = SummaryAge::AtOrAbovePeriod;
            }
            (s, true)
        }
        BudgetOp::TakeWithheld => {
            let any = s.withheld[0] > 0 || s.withheld[1] > 0;
            if any && s.summary_age != SummaryAge::BelowPeriod {
                s.withheld = [0, 0];
                s.summary_age = SummaryAge::BelowPeriod;
                (s, true)
            } else {
                (s, false)
            }
        }
    }
}

fn replay_budget_trace(trace: &[BudgetOp], expected: &BudgetSpec) {
    let budget = Budget::with_burst_for_tests(TEST_BURST);
    let mut now = Instant::now();
    let mut total_events = 0u64;
    let mut admitted = 0u64;
    let mut summarised_withheld = 0u64;
    let mut admitted_this_instant = 0u64;
    let mut last_summary: Option<Instant> = None;

    for &op in trace {
        match op {
            BudgetOp::Admit(line) => {
                total_events += 1;
                if budget.admit(line, now) {
                    admitted += 1;
                    admitted_this_instant += 1;
                    assert!(
                        admitted_this_instant <= TEST_BURST,
                        "burst cap exceeded at a single instant"
                    );
                }
            }
            BudgetOp::TickInterval => {
                now += Budget::TEST_INTERVAL;
                admitted_this_instant = 0;
            }
            BudgetOp::TickSummaryPeriod => {
                now += Budget::TEST_SUMMARY_PERIOD;
                admitted_this_instant = 0;
            }
            BudgetOp::TakeWithheld => {
                let before = budget.withheld_for_tests();
                let before_sum: u64 = before.iter().sum();
                let allowed = before_sum > 0
                    && last_summary.is_none_or(|last| {
                        now.saturating_duration_since(last) >= Budget::TEST_SUMMARY_PERIOD
                    });
                let taken = budget.take_withheld(now);
                assert_eq!(taken.is_some(), allowed);
                if let Some(counts) = taken {
                    assert_eq!(counts, before);
                    summarised_withheld += counts.iter().sum::<u64>();
                    assert_eq!(budget.withheld_for_tests(), [0; 5]);
                    last_summary = Some(now);
                }
            }
        }
        let current_withheld: u64 = budget.withheld_for_tests().iter().sum();
        assert_eq!(
            admitted + summarised_withheld + current_withheld,
            total_events,
            "pre-auth log budget conservation violated"
        );
    }

    let current = budget.withheld_for_tests();
    assert_eq!(current[0] > 0, expected.withheld[0] > 0);
    assert_eq!(current[1] > 0, expected.withheld[1] > 0);
}

/// Exhaustively explores the pre-authentication log token bucket (`subscriber::Budget`) across
/// multi-line admissions, interval refills, `SUMMARY_PERIOD` ticks, and `take_withheld`, proving
/// `admitted + sum(withheld) == total_events`, burst cap enforcement at one instant, and
/// `SUMMARY_PERIOD` gating with zeroing on `take_withheld` (D97, D169).
#[test]
fn model_check_preauth_log_budget_conservation() {
    let init = BudgetSpec {
        spent: 0,
        withheld: [0, 0],
        summary_age: SummaryAge::Never,
    };
    let mut visited: BTreeSet<BudgetSpec> = BTreeSet::new();
    let mut queue: VecDeque<(BudgetSpec, Vec<BudgetOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        replay_budget_trace(&trace, &state);
        let ops = [
            BudgetOp::Admit(0),
            BudgetOp::Admit(1),
            BudgetOp::TickInterval,
            BudgetOp::TickSummaryPeriod,
            BudgetOp::TakeWithheld,
        ];
        for op in ops {
            let (next, _) = step_budget_spec(state, op);
            let mut next_trace = trace.clone();
            next_trace.push(op);
            transitions += 1;
            if visited.insert(next) {
                queue.push_back((next, next_trace));
            } else {
                replay_budget_trace(&next_trace, &next);
            }
        }
    }

    assert!(
        visited.len() >= 80 && transitions >= 400,
        "unexpectedly small Budget graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 3. SlowAddresses eviction order (D134, D169)
// ---------------------------------------------------------------------------

const SLOW_CAP: usize = 3;
const SLOW_ADDRS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SlowEntry {
    Absent,
    Expired,
    /// Live entry with strict relative age rank (`0` = oldest live, `1`, `2` = newest live).
    Live(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SlowSpec {
    entries: [SlowEntry; SLOW_ADDRS],
}

#[derive(Clone, Copy, Debug)]
enum SlowOp {
    Record(usize),
    Since(usize),
    Forget(usize),
    TickExpire,
}

fn normalize_ranks(entries: &mut [SlowEntry; SLOW_ADDRS]) {
    let mut live: Vec<(u8, usize)> = entries
        .iter()
        .enumerate()
        .filter_map(|(i, e)| match *e {
            SlowEntry::Live(rank) => Some((rank, i)),
            SlowEntry::Absent | SlowEntry::Expired => None,
        })
        .collect();
    live.sort_unstable();
    for (new_rank, (_, idx)) in live.into_iter().enumerate() {
        entries[idx] = SlowEntry::Live(u8::try_from(new_rank).expect("at most SLOW_CAP"));
    }
}

fn step_slow_spec(mut s: SlowSpec, op: SlowOp) -> SlowSpec {
    match op {
        SlowOp::Record(a) => {
            let present = s.entries[a] != SlowEntry::Absent;
            let count = s
                .entries
                .iter()
                .filter(|e| **e != SlowEntry::Absent)
                .count();
            if !present && count >= SLOW_CAP {
                // Evict all expired entries first.
                let mut evicted_expired = false;
                for e in &mut s.entries {
                    if *e == SlowEntry::Expired {
                        *e = SlowEntry::Absent;
                        evicted_expired = true;
                    }
                }
                // If still full (no expired entries), evict the unique oldest live entry (rank 0).
                if !evicted_expired {
                    let oldest = s
                        .entries
                        .iter()
                        .position(|e| *e == SlowEntry::Live(0))
                        .expect("full live table has rank 0");
                    s.entries[oldest] = SlowEntry::Absent;
                }
            }
            s.entries[a] = SlowEntry::Live(u8::try_from(SLOW_ADDRS).expect("small"));
            normalize_ranks(&mut s.entries);
        }
        SlowOp::Since(a) => {
            if s.entries[a] == SlowEntry::Expired {
                s.entries[a] = SlowEntry::Absent;
            }
        }
        SlowOp::Forget(a) => {
            s.entries[a] = SlowEntry::Absent;
            normalize_ranks(&mut s.entries);
        }
        SlowOp::TickExpire => {
            for e in &mut s.entries {
                if matches!(*e, SlowEntry::Live(_)) {
                    *e = SlowEntry::Expired;
                }
            }
        }
    }
    s
}

fn replay_slow_trace(trace: &[SlowOp], expected: &SlowSpec) {
    let addrs: [SocketAddr; SLOW_ADDRS] = [peer(1), peer(2), peer(3), peer(4)];
    let table = SlowAddresses::with_capacity_for_tests(SLOW_CAP);
    let mut now = tokio::time::Instant::now();
    let mut spec = SlowSpec {
        entries: [SlowEntry::Absent; SLOW_ADDRS],
    };

    for &op in trace {
        let before = spec;
        spec = step_slow_spec(spec, op);
        match op {
            SlowOp::Record(a) => {
                // Advance by 1 ms on every record so live timestamps are strictly distinct and the
                // oldest live entry is uniquely defined without HashMap tie ambiguity.
                now += Duration::from_millis(1);
                table.record_at(addrs[a], now);
                if before.entries[a] != SlowEntry::Absent {
                    // In-place refresh must never evict any other entry.
                    for i in 0..SLOW_ADDRS {
                        if i != a && before.entries[i] != SlowEntry::Absent {
                            assert_ne!(spec.entries[i], SlowEntry::Absent);
                        }
                    }
                }
            }
            SlowOp::Since(a) => {
                let got = table.since_at(addrs[a], now);
                assert_eq!(
                    got.is_some(),
                    matches!(before.entries[a], SlowEntry::Live(_))
                );
            }
            SlowOp::Forget(a) => {
                table.forget(addrs[a]);
            }
            SlowOp::TickExpire => {
                now += SLOW_ADDRESS_LIFETIME;
            }
        }
        let expected_len = spec
            .entries
            .iter()
            .filter(|e| **e != SlowEntry::Absent)
            .count();
        assert!(table.len() <= SLOW_CAP, "SlowAddresses exceeded capacity");
        assert_eq!(table.len(), expected_len);
    }

    // Final presence check for live entries (checking `since_at` on expired entries would mutate
    // the table, so check live entries first and confirm total `len()` matches).
    for (i, &entry) in expected.entries.iter().enumerate() {
        if matches!(entry, SlowEntry::Live(_)) {
            assert!(table.since_at(addrs[i], now).is_some());
        }
    }
    for (i, &entry) in expected.entries.iter().enumerate() {
        if !matches!(entry, SlowEntry::Live(_)) {
            assert!(table.since_at(addrs[i], now).is_none());
        }
    }
}

/// Exhaustively explores `SlowAddresses` (`capacity = 3`, 4 addresses) over `record_at`,
/// `since_at`, `forget`, and lifetime-expiry ticks, proving `len() <= capacity`, in-place refresh
/// never evicts another entry, expired entries are evicted before live ones, and the oldest live
/// entry is evicted when full with no expired entries (D134, D169).
#[test]
fn model_check_slow_addresses_eviction_order() {
    let init = SlowSpec {
        entries: [SlowEntry::Absent; SLOW_ADDRS],
    };
    let mut visited: BTreeSet<SlowSpec> = BTreeSet::new();
    let mut queue: VecDeque<(SlowSpec, Vec<SlowOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        replay_slow_trace(&trace, &state);
        let mut ops = Vec::with_capacity(SLOW_ADDRS * 3 + 1);
        for a in 0..SLOW_ADDRS {
            ops.push(SlowOp::Record(a));
            ops.push(SlowOp::Since(a));
            ops.push(SlowOp::Forget(a));
        }
        ops.push(SlowOp::TickExpire);

        for op in ops {
            let next = step_slow_spec(state, op);
            let mut next_trace = trace.clone();
            next_trace.push(op);
            transitions += 1;
            if visited.insert(next) {
                queue.push_back((next, next_trace));
            } else {
                replay_slow_trace(&next_trace, &next);
            }
        }
    }

    assert!(
        visited.len() >= 100 && transitions >= 1_000,
        "unexpectedly small SlowAddresses graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 4. AuthFailures bucket isolation and sticky cap (D76, D169)
// ---------------------------------------------------------------------------

const AUTH_CAP: u32 = 3;

#[derive(Clone, Copy, Debug)]
enum AuthClaim {
    Alice,
    Bob,
    Unconfigured,
    Anonymous,
}

impl AuthClaim {
    const fn as_option(self) -> Option<&'static str> {
        match self {
            Self::Alice => Some("alice"),
            Self::Bob => Some("bob"),
            Self::Unconfigured => Some("mallory"),
            Self::Anonymous => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum ClearTarget {
    Alice,
    Bob,
    None,
}

impl ClearTarget {
    const fn as_option(self) -> Option<&'static str> {
        match self {
            Self::Alice => Some("alice"),
            Self::Bob => Some("bob"),
            Self::None => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum AuthOp {
    Record1(AuthClaim),
    Record2(AuthClaim, AuthClaim),
    Clear(ClearTarget),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct AuthSpec {
    configured: [u8; 2],
    unconfigured: u8,
    anonymous: u8,
    spent: bool,
}

impl AuthSpec {
    fn total(self) -> u32 {
        u32::from(self.configured[0])
            + u32::from(self.configured[1])
            + u32::from(self.unconfigured)
            + u32::from(self.anonymous)
    }

    fn charge(&mut self, claim: AuthClaim) {
        match claim {
            AuthClaim::Alice => self.configured[0] = self.configured[0].saturating_add(1),
            AuthClaim::Bob => self.configured[1] = self.configured[1].saturating_add(1),
            AuthClaim::Unconfigured => self.unconfigured = self.unconfigured.saturating_add(1),
            AuthClaim::Anonymous => self.anonymous = self.anonymous.saturating_add(1),
        }
    }
}

fn step_auth_spec(mut s: AuthSpec, op: AuthOp) -> (AuthSpec, Option<AuthCap>) {
    match op {
        AuthOp::Record1(c) => {
            if s.spent {
                return (s, Some(AuthCap::AlreadySpent));
            }
            s.charge(c);
            if s.total() >= AUTH_CAP {
                s.spent = true;
                (s, Some(AuthCap::JustSpent))
            } else {
                (s, Some(AuthCap::Within))
            }
        }
        AuthOp::Record2(c1, c2) => {
            if s.spent {
                return (s, Some(AuthCap::AlreadySpent));
            }
            s.charge(c1);
            s.charge(c2);
            if s.total() >= AUTH_CAP {
                s.spent = true;
                (s, Some(AuthCap::JustSpent))
            } else {
                (s, Some(AuthCap::Within))
            }
        }
        AuthOp::Clear(target) => {
            if !s.spent {
                s.anonymous = 0;
                match target {
                    ClearTarget::Alice => s.configured[0] = 0,
                    ClearTarget::Bob => s.configured[1] = 0,
                    ClearTarget::None => {}
                }
            }
            (s, None)
        }
    }
}

fn replay_auth_trace(auth: &Authenticator, trace: &[AuthOp], expected: &AuthSpec) {
    let mut failures = Context::new_auth_failures_for_tests();
    let mut spec = AuthSpec {
        configured: [0, 0],
        unconfigured: 0,
        anonymous: 0,
        spent: false,
    };
    let mut just_spent_count = 0usize;
    let mut prev_unconfigured = 0u32;

    for &op in trace {
        let before = spec;
        let (next, expected_cap) = step_auth_spec(spec, op);
        spec = next;

        match op {
            AuthOp::Record1(c) => {
                let got = failures.record_batch(auth, [c.as_option()], AUTH_CAP);
                assert_eq!(Some(got), expected_cap);
                if got == AuthCap::JustSpent {
                    just_spent_count += 1;
                }
            }
            AuthOp::Record2(c1, c2) => {
                let got = failures.record_batch(auth, [c1.as_option(), c2.as_option()], AUTH_CAP);
                assert_eq!(Some(got), expected_cap);
                if got == AuthCap::JustSpent {
                    just_spent_count += 1;
                }
            }
            AuthOp::Clear(target) => {
                failures.clear_for(target.as_option());
            }
        }

        let (alice, bob, unconfigured, anonymous, spent) =
            failures.snapshot_for_tests("alice", "bob");
        assert!(
            failures.configured_len_for_tests() <= 2,
            "configured bucket count must never exceed the number of configured users"
        );
        assert!(
            just_spent_count <= 1,
            "JustSpent must fire at most once per connection"
        );
        assert!(
            unconfigured >= prev_unconfigured,
            "unconfigured bucket must never be cleared"
        );
        prev_unconfigured = unconfigured;
        if before.spent {
            assert!(spent, "spent latch must be sticky");
            assert_eq!(
                (alice, bob, unconfigured, anonymous),
                (
                    u32::from(before.configured[0]),
                    u32::from(before.configured[1]),
                    u32::from(before.unconfigured),
                    u32::from(before.anonymous),
                ),
                "no bucket may change once spent"
            );
        }
        assert_eq!(
            (alice, bob, unconfigured, anonymous, spent),
            (
                u32::from(spec.configured[0]),
                u32::from(spec.configured[1]),
                u32::from(spec.unconfigured),
                u32::from(spec.anonymous),
                spec.spent,
            )
        );
    }

    assert_eq!(spec, *expected);
}

/// Exhaustively explores `AuthFailures` (`cap = 3`) over 2 configured users (`alice`, `bob`),
/// unconfigured names, anonymous claims, single- and dual-claim `record_batch`, and `clear_for`,
/// proving sticky `spent` (at most one `JustSpent`), per-user bucket isolation, non-clearing
/// `unconfigured`, and `configured.len() <= 2` (D76, D169).
#[test]
fn model_check_auth_failures_bucket_isolation_and_sticky_cap() {
    let auth = Authenticator::new(&crate::config::Auth {
        users: vec![
            crate::config::User {
                username: "alice".into(),
                password: "pw1".into(),
            },
            crate::config::User {
                username: "bob".into(),
                password: "pw2".into(),
            },
        ],
    });

    let init = AuthSpec {
        configured: [0, 0],
        unconfigured: 0,
        anonymous: 0,
        spent: false,
    };
    let mut visited: BTreeSet<AuthSpec> = BTreeSet::new();
    let mut queue: VecDeque<(AuthSpec, Vec<AuthOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let ops = [
        AuthOp::Record1(AuthClaim::Alice),
        AuthOp::Record1(AuthClaim::Bob),
        AuthOp::Record1(AuthClaim::Unconfigured),
        AuthOp::Record1(AuthClaim::Anonymous),
        AuthOp::Record2(AuthClaim::Alice, AuthClaim::Bob),
        AuthOp::Record2(AuthClaim::Alice, AuthClaim::Unconfigured),
        AuthOp::Record2(AuthClaim::Anonymous, AuthClaim::Unconfigured),
        AuthOp::Record2(AuthClaim::Alice, AuthClaim::Anonymous),
        AuthOp::Clear(ClearTarget::Alice),
        AuthOp::Clear(ClearTarget::Bob),
        AuthOp::Clear(ClearTarget::None),
    ];

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        replay_auth_trace(&auth, &trace, &state);
        for op in ops {
            let (next, _) = step_auth_spec(state, op);
            let mut next_trace = trace.clone();
            next_trace.push(op);
            transitions += 1;
            if visited.insert(next) {
                queue.push_back((next, next_trace));
            } else {
                replay_auth_trace(&auth, &next_trace, &next);
            }
        }
    }

    assert!(
        visited.len() >= 40 && transitions >= 400,
        "unexpectedly small AuthFailures graph: visited={}, transitions={transitions}",
        visited.len()
    );
}

// ---------------------------------------------------------------------------
// 7. Quota GOAWAY drain invariants (D128, D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct QuotaSpec {
    slots: u8,
    pending: u8,
    waiter: bool,
}

#[derive(Clone, Copy, Debug)]
enum QuotaOp {
    Enter,
    Acquire,
    DropSlot,
    DropPending,
    PollWaiter,
    CancelWaiter,
}

fn step_quota_spec(mut s: QuotaSpec, op: QuotaOp, limit: u8) -> QuotaSpec {
    match op {
        QuotaOp::Enter => {
            if s.pending < 2 {
                s.pending += 1;
            }
        }
        QuotaOp::Acquire => {
            if s.slots < limit {
                s.slots += 1;
            }
        }
        QuotaOp::DropSlot => {
            if s.slots > 0 {
                s.slots -= 1;
            }
        }
        QuotaOp::DropPending => {
            if s.pending > 0 {
                s.pending -= 1;
            }
        }
        QuotaOp::PollWaiter => {
            s.waiter = s.slots > 0 || s.pending > 0;
        }
        QuotaOp::CancelWaiter => {
            s.waiter = false;
        }
    }
    s
}

fn replay_quota_trace(limit: u8, trace: &[QuotaOp], expected: &QuotaSpec) {
    use std::pin::Pin;
    use std::task::{Context as TaskContext, Poll, Waker};

    let quota = crate::tunnel::Slot::new_quota_for_tests(u32::from(limit));
    let mut slots = Vec::new();
    let mut pendings = Vec::new();
    let mut waiter: Option<Pin<Box<dyn std::future::Future<Output = ()> + '_>>> = None;
    let mut cx = TaskContext::from_waker(Waker::noop());

    for &op in trace {
        match op {
            QuotaOp::Enter => {
                if pendings.len() < 2 {
                    pendings.push(quota.enter());
                }
            }
            QuotaOp::Acquire => {
                let before = slots.len();
                let acquired = quota.acquire();
                assert_eq!(
                    acquired.is_some(),
                    before < usize::from(limit),
                    "acquire() must succeed iff active_slots < limit"
                );
                if let Some(slot) = acquired {
                    slots.push(slot);
                }
            }
            QuotaOp::DropSlot => {
                let _ = slots.pop();
            }
            QuotaOp::DropPending => {
                let _ = pendings.pop();
            }
            QuotaOp::PollWaiter => {
                let busy = !slots.is_empty() || !pendings.is_empty();
                let fut = waiter.get_or_insert_with(|| Box::pin(quota.wait_until_idle()));
                let polled = fut.as_mut().poll(&mut cx);
                if busy {
                    assert!(
                        matches!(polled, Poll::Pending),
                        "wait_until_idle() must stay Pending while busy"
                    );
                } else {
                    assert!(
                        matches!(polled, Poll::Ready(())),
                        "wait_until_idle() must resolve immediately once idle with zero lost wakeups"
                    );
                    waiter = None;
                }
            }
            QuotaOp::CancelWaiter => {
                waiter = None;
            }
        }

        let live = quota.live();
        assert_eq!(
            usize::try_from(live).unwrap(),
            slots.len(),
            "live() must equal active_slots"
        );
        assert!(live <= u32::from(limit), "live() must never exceed limit");
        assert_eq!(
            quota.is_busy(),
            !slots.is_empty() || !pendings.is_empty(),
            "is_busy() must match active_slots > 0 || active_pending > 0"
        );
    }

    assert_eq!(slots.len(), usize::from(expected.slots));
    assert_eq!(pendings.len(), usize::from(expected.pending));
    assert_eq!(waiter.is_some(), expected.waiter);
    // Drop waiter before quota goes out of scope.
    drop(waiter);
}

/// Exhaustively explores `Quota` (`limit in [0, 1, 2]`, `pending <= 2`) across all reachable
/// interleavings of `enter`, `acquire`, `drop(Slot)`, `drop(Pending)`, and `wait_until_idle`
/// register/poll/cancel cycles using `Waker::noop()`, proving `live() == active_slots <= limit`,
/// `is_busy() == (active_slots > 0 || active_pending > 0)`, `acquire()` admission exactness, and
/// zero lost wakeups on every transition into `(0, 0)` (D128, D169).
#[test]
fn model_check_quota_goaway_drain_invariants() {
    let ops = [
        QuotaOp::Enter,
        QuotaOp::Acquire,
        QuotaOp::DropSlot,
        QuotaOp::DropPending,
        QuotaOp::PollWaiter,
        QuotaOp::CancelWaiter,
    ];

    let mut total_visited = 0usize;
    let mut total_transitions = 0usize;
    for limit in [0u8, 1, 2] {
        let init = QuotaSpec {
            slots: 0,
            pending: 0,
            waiter: false,
        };
        let mut visited: BTreeSet<QuotaSpec> = BTreeSet::new();
        let mut queue: VecDeque<(QuotaSpec, Vec<QuotaOp>)> = VecDeque::new();
        visited.insert(init);
        queue.push_back((init, Vec::new()));

        while let Some((state, trace)) = queue.pop_front() {
            replay_quota_trace(limit, &trace, &state);
            for op in ops {
                let next = step_quota_spec(state, op, limit);
                let mut next_trace = trace.clone();
                next_trace.push(op);
                total_transitions += 1;
                if visited.insert(next) {
                    queue.push_back((next, next_trace));
                } else {
                    replay_quota_trace(limit, &next_trace, &next);
                }
            }
        }
        total_visited += visited.len();
    }

    assert!(
        total_visited >= 30 && total_transitions >= 180,
        "unexpectedly small Quota graph: visited={total_visited}, transitions={total_transitions}"
    );
}

// ---------------------------------------------------------------------------
// 8. HTTP/3 frame placement matrix and control-stream BFS rules (D75, D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ControlSpec {
    settings_seen: bool,
    goaway: Option<u64>,
    max_push_id: Option<u64>,
}

#[derive(Clone, Copy, Debug)]
enum ControlOp {
    Settings(u64),
    Goaway(u64),
    MaxPushId(u64),
    CancelPush(u64),
    Grease,
}

fn control_op_item(op: ControlOp) -> crate::h3::frame::Item {
    use crate::h3::frame::{Frame, Item};
    use crate::h3::settings::Settings;

    match op {
        ControlOp::Settings(connect_protocol) => Item::Frame(Frame::Settings(Settings {
            connect_protocol,
            ..Settings::default()
        })),
        ControlOp::Goaway(id) => Item::Frame(Frame::Goaway(id)),
        ControlOp::MaxPushId(id) => Item::Frame(Frame::MaxPushId(id)),
        ControlOp::CancelPush(id) => Item::Frame(Frame::CancelPush(id)),
        ControlOp::Grease => Item::Skipped { kind: 0x21 },
    }
}

fn step_control_spec(
    mut s: ControlSpec,
    op: ControlOp,
    client: bool,
) -> Result<ControlSpec, crate::h3::error::Code> {
    use crate::h3::error::Code;

    if !s.settings_seen {
        return match op {
            ControlOp::Settings(connect_protocol) => {
                if client && connect_protocol > 1 {
                    Err(Code::H3_SETTINGS_ERROR)
                } else {
                    s.settings_seen = true;
                    Ok(s)
                }
            }
            _ => Err(Code::H3_MISSING_SETTINGS),
        };
    }

    match op {
        ControlOp::Settings(_) => Err(Code::H3_FRAME_UNEXPECTED),
        ControlOp::Grease => Ok(s),
        ControlOp::Goaway(id) => {
            if client && id % 4 != 0 {
                return Err(Code::H3_ID_ERROR);
            }
            if s.goaway.is_some_and(|prev| id > prev) {
                return Err(Code::H3_ID_ERROR);
            }
            s.goaway = Some(id);
            Ok(s)
        }
        ControlOp::CancelPush(_) => Err(Code::H3_ID_ERROR),
        ControlOp::MaxPushId(id) => {
            if client {
                return Err(Code::H3_FRAME_UNEXPECTED);
            }
            if s.max_push_id.is_some_and(|prev| id < prev) {
                return Err(Code::H3_ID_ERROR);
            }
            s.max_push_id = Some(id);
            Ok(s)
        }
    }
}

fn replay_control_prefix(
    client: bool,
    trace: &[ControlOp],
) -> (crate::h3::ControlRules, ControlSpec) {
    let mut rules = crate::h3::ControlRules::new(client);
    let mut spec = ControlSpec {
        settings_seen: false,
        goaway: None,
        max_push_id: None,
    };
    for &op in trace {
        let seen_before = spec.settings_seen;
        let next = step_control_spec(spec, op, client).expect("prefix trace must be valid");
        let res = rules.control(control_op_item(op), seen_before);
        assert!(res.is_ok(), "unexpected error on valid prefix: {res:?}");
        spec = next;
        assert_eq!(rules.goaway(), spec.goaway);
        assert_eq!(rules.max_push_id(), spec.max_push_id);
    }
    (rules, spec)
}

/// Exhaustively verifies all `(StreamKind, settings_seen, frame_type)` combinations in
/// `h3::frame::misplaced` against exact RFC 9114 error codes, and runs a bounded BFS over
/// `h3::ControlRules` for both server and client roles across `SETTINGS`, `GOAWAY`, `MAX_PUSH_ID`,
/// `CANCEL_PUSH`, and grease frames (D75, D169).
#[test]
fn model_check_h3_placement_and_control_rules() {
    use crate::h3::error::Code;
    use crate::h3::frame::{
        CANCEL_PUSH, DATA, GOAWAY, HEADERS, MAX_PUSH_ID, PUSH_PROMISE, SETTINGS, StreamKind,
        misplaced,
    };

    // 1. Exhaustive RFC 9114 placement matrix across 6 StreamKinds x 2 settings_seen x 10 types.
    let streams = [
        StreamKind::Control,
        StreamKind::ServerControl,
        StreamKind::Request,
        StreamKind::Tunnel,
        StreamKind::ClientControl,
        StreamKind::Response,
    ];
    let frame_types = [
        DATA,
        HEADERS,
        CANCEL_PUSH,
        SETTINGS,
        PUSH_PROMISE,
        GOAWAY,
        MAX_PUSH_ID,
        0x21,
        0x40,
        0x1f * 7 + 0x21,
    ];

    for stream in streams {
        for settings_seen in [false, true] {
            for kind in frame_types {
                let expected = match stream {
                    StreamKind::Control => None,
                    StreamKind::ServerControl => {
                        if !settings_seen && kind != SETTINGS {
                            Some(Code::H3_MISSING_SETTINGS)
                        } else if matches!(kind, DATA | HEADERS | PUSH_PROMISE)
                            || (kind == SETTINGS && settings_seen)
                        {
                            Some(Code::H3_FRAME_UNEXPECTED)
                        } else {
                            None
                        }
                    }
                    StreamKind::ClientControl => {
                        if !settings_seen && kind != SETTINGS {
                            Some(Code::H3_MISSING_SETTINGS)
                        } else if matches!(kind, DATA | HEADERS | PUSH_PROMISE | MAX_PUSH_ID)
                            || (kind == SETTINGS && settings_seen)
                        {
                            Some(Code::H3_FRAME_UNEXPECTED)
                        } else {
                            None
                        }
                    }
                    StreamKind::Request => {
                        if matches!(
                            kind,
                            SETTINGS | CANCEL_PUSH | MAX_PUSH_ID | PUSH_PROMISE | GOAWAY | DATA
                        ) {
                            Some(Code::H3_FRAME_UNEXPECTED)
                        } else {
                            None
                        }
                    }
                    StreamKind::Response => {
                        if kind == PUSH_PROMISE {
                            Some(Code::H3_ID_ERROR)
                        } else if matches!(
                            kind,
                            SETTINGS | CANCEL_PUSH | MAX_PUSH_ID | GOAWAY | DATA
                        ) {
                            Some(Code::H3_FRAME_UNEXPECTED)
                        } else {
                            None
                        }
                    }
                    StreamKind::Tunnel => {
                        if matches!(
                            kind,
                            HEADERS | SETTINGS | GOAWAY | CANCEL_PUSH | MAX_PUSH_ID | PUSH_PROMISE
                        ) {
                            Some(Code::H3_FRAME_UNEXPECTED)
                        } else {
                            None
                        }
                    }
                };
                let got = misplaced(stream, settings_seen, kind).map(|v| v.code());
                assert_eq!(
                    got, expected,
                    "placement mismatch for ({stream:?}, settings_seen={settings_seen}, kind={kind:#x})"
                );
            }
        }
    }

    // 2. Bounded BFS over ControlRules for both Server and Client roles.
    let ops = [
        ControlOp::Settings(0),
        ControlOp::Settings(1),
        ControlOp::Settings(2),
        ControlOp::Goaway(0),
        ControlOp::Goaway(1),
        ControlOp::Goaway(4),
        ControlOp::Goaway(8),
        ControlOp::MaxPushId(0),
        ControlOp::MaxPushId(1),
        ControlOp::MaxPushId(4),
        ControlOp::CancelPush(0),
        ControlOp::Grease,
    ];

    let mut total_visited = 0usize;
    let mut total_transitions = 0usize;
    for client in [false, true] {
        let init = ControlSpec {
            settings_seen: false,
            goaway: None,
            max_push_id: None,
        };
        let mut visited: BTreeSet<ControlSpec> = BTreeSet::new();
        let mut queue: VecDeque<(ControlSpec, Vec<ControlOp>)> = VecDeque::new();
        visited.insert(init);
        queue.push_back((init, Vec::new()));

        while let Some((state, trace)) = queue.pop_front() {
            for op in ops {
                let (mut rules, spec) = replay_control_prefix(client, &trace);
                assert_eq!(spec, state);
                let expected = step_control_spec(state, op, client);
                let got = rules.control(control_op_item(op), state.settings_seen);
                total_transitions += 1;
                match (expected, got) {
                    (Ok(next), Ok(())) => {
                        assert_eq!(rules.goaway(), next.goaway);
                        assert_eq!(rules.max_push_id(), next.max_push_id);
                        if let (Some(prev), Some(curr)) = (state.goaway, next.goaway) {
                            assert!(curr <= prev, "GOAWAY must be monotonically non-increasing");
                        }
                        if let (Some(prev), Some(curr)) = (state.max_push_id, next.max_push_id) {
                            assert!(
                                curr >= prev,
                                "MAX_PUSH_ID must be monotonically non-decreasing"
                            );
                        }
                        if visited.insert(next) {
                            let mut next_trace = trace.clone();
                            next_trace.push(op);
                            queue.push_back((next, next_trace));
                        }
                    }
                    (Err(expected_code), Err(violation)) => {
                        assert_eq!(
                            violation.code(),
                            expected_code,
                            "wrong error code for client={client} state={state:?} op={op:?}"
                        );
                    }
                    (expected, got) => {
                        panic!(
                            "verdict mismatch for client={client} state={state:?} op={op:?}: \
                             expected {expected:?}, got {got:?}"
                        );
                    }
                }
            }
        }
        total_visited += visited.len();
    }

    assert_eq!(
        total_visited, 26,
        "expected 21 server states + 5 client states"
    );
    assert_eq!(total_transitions, 26 * ops.len());
}
