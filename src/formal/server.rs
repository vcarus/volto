use std::cell::Cell;
use std::collections::{BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

use tracing::Level;
use tracing::level_filters::LevelFilter;

use super::peer;
use crate::auth::{
    Authenticator, CREDENTIAL_FIELDS, Denied, MAX_CREDENTIAL_VALUES, credential_values,
};
use crate::config::{
    Auth, FilterRefusal, User, filter_refusal, normalise_filter, parse_targets, static_directives,
    target_level,
};
use crate::h3api::{FieldValue, Fields};
use crate::net::AddressProber;
use crate::subscriber::{Budget, ThirdPartyLines, ThirdPartyVerdict, test_metadata};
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
// 8. Log filter longest-prefix specificity, silencing & normalisation (D169)
// ---------------------------------------------------------------------------

/// Independent reference model of longest-prefix + last-writer-wins target specificity.
fn ref_target_level(
    directives: &[(Option<&str>, tracing::level_filters::LevelFilter)],
    target: &str,
) -> Option<tracing::level_filters::LevelFilter> {
    let mut best: Option<(usize, tracing::level_filters::LevelFilter)> = None;
    for &(prefix, level) in directives {
        let matched_len = match prefix {
            None => Some(0),
            Some(p) if target.starts_with(p) => Some(p.len() + 1),
            Some(_) => None,
        };
        if let Some(rank) = matched_len
            && best.is_none_or(|(best_rank, _)| rank >= best_rank)
        {
            best = Some((rank, level));
        }
    }
    best.map(|(_, level)| level)
}

/// Exhaustively explores 1-, 2-, and 3-directive log filter combinations drawn from
/// `{None, "quinn", "volto", "volto::tunnel", "volto::congestion::record"}` x
/// `{OFF, ERROR, WARN, INFO, DEBUG, TRACE}` plus bare words and whitespace padding, proving:
/// - `normalise_filter` is idempotent on every input;
/// - `parse_directives` and `target_level` match the independent longest-prefix reference model;
/// - `filter_refusal` accepts iff the filter is non-empty, not a bare non-level typo, and leaves
///   `"volto"` and every named `"volto:*"` sub-target enabled (`!= OFF`), agreeing with
///   `parse_targets(...).would_enable(t, &Level::ERROR)` on every combination (D169).
#[test]
fn model_check_log_filter_specificity_and_silencing() {
    use tracing::Level;
    use tracing::level_filters::LevelFilter;

    const TARGETS: [Option<&str>; 5] = [
        None,
        Some("quinn"),
        Some("volto"),
        Some("volto::tunnel"),
        Some("volto::congestion::record"),
    ];
    const ALL_LEVELS: [(&str, LevelFilter); 6] = [
        ("off", LevelFilter::OFF),
        ("error", LevelFilter::ERROR),
        ("warn", LevelFilter::WARN),
        ("info", LevelFilter::INFO),
        ("debug", LevelFilter::DEBUG),
        ("trace", LevelFilter::TRACE),
    ];
    // For 3-directive combinations, `{off, error, debug}` spans OFF vs two distinct enabled levels
    // across all 5^3 * 3^3 = 3,375 triples while keeping debug-build runtime well under 1 s.
    const TRI_LEVELS: [(&str, LevelFilter); 3] = [
        ("off", LevelFilter::OFF),
        ("error", LevelFilter::ERROR),
        ("debug", LevelFilter::DEBUG),
    ];
    const PROBE_TARGETS: [&str; 4] = [
        "volto",
        "volto::tunnel",
        "volto::congestion::record",
        "quinn",
    ];

    let format_dir = |target: Option<&str>, level_str: &str| -> String {
        match target {
            None => level_str.to_owned(),
            Some(t) => format!("{t}={level_str}"),
        }
    };

    let mut checked = 0usize;
    let mut accepted = 0usize;
    let mut refused_silences = 0usize;

    let mut verify_combo = |dirs: &[(Option<&str>, &str, LevelFilter)]| {
        let raw: String = dirs
            .iter()
            .map(|&(t, l, _)| format_dir(t, l))
            .collect::<Vec<_>>()
            .join(",");
        let padded = format!(" , {raw} , ");
        let norm = normalise_filter(&padded);
        assert_eq!(norm, raw);
        assert_eq!(
            normalise_filter(&norm),
            norm,
            "normalise_filter must be idempotent for {raw:?}"
        );

        let parsed = static_directives(&norm);
        assert_eq!(parsed.len(), dirs.len());
        let ref_dirs: Vec<(Option<&str>, LevelFilter)> =
            dirs.iter().map(|&(t, _, l)| (t, l)).collect();

        let targets = parse_targets(&norm).expect("structured combo must build Targets");
        for probe in PROBE_TARGETS {
            let expected_level = ref_target_level(&ref_dirs, probe);
            assert_eq!(target_level(&parsed, probe), expected_level);
            let expected_error_enabled =
                expected_level.is_some_and(|level| level != LevelFilter::OFF);
            assert_eq!(
                targets.would_enable(probe, &Level::ERROR),
                expected_error_enabled,
                "Targets::would_enable mismatch for {raw:?} on {probe}"
            );
        }

        let own_silenced = ref_target_level(&ref_dirs, "volto")
            .is_none_or(|level| level == LevelFilter::OFF)
            || ref_dirs
                .iter()
                .filter_map(|&(t, _)| t)
                .filter(|t| t.starts_with("volto:"))
                .any(|sub| {
                    ref_target_level(&ref_dirs, sub).is_none_or(|level| level == LevelFilter::OFF)
                });

        let refusal = filter_refusal("log.level", &norm);
        if own_silenced {
            assert!(
                matches!(refusal, Some(FilterRefusal::Silences(_))),
                "{raw:?} silences own lines but got {refusal:?}"
            );
            refused_silences += 1;
        } else {
            assert_eq!(refusal, None, "{raw:?} keeps own lines on but was refused");
            accepted += 1;
        }
        checked += 1;
    };

    // 1-directive combinations (5 * 6 = 30).
    for &t1 in &TARGETS {
        for &(l1_str, l1) in &ALL_LEVELS {
            verify_combo(&[(t1, l1_str, l1)]);
        }
    }

    // 2-directive combinations (30 * 30 = 900).
    for &t1 in &TARGETS {
        for &(l1_str, l1) in &ALL_LEVELS {
            for &t2 in &TARGETS {
                for &(l2_str, l2) in &ALL_LEVELS {
                    verify_combo(&[(t1, l1_str, l1), (t2, l2_str, l2)]);
                }
            }
        }
    }

    // 3-directive combinations (15^3 = 3,375).
    for &t1 in &TARGETS {
        for &(l1_str, l1) in &TRI_LEVELS {
            for &t2 in &TARGETS {
                for &(l2_str, l2) in &TRI_LEVELS {
                    for &t3 in &TARGETS {
                        for &(l3_str, l3) in &TRI_LEVELS {
                            verify_combo(&[(t1, l1_str, l1), (t2, l2_str, l2), (t3, l3_str, l3)]);
                        }
                    }
                }
            }
        }
    }

    // Bare words and normalisation edge cases.
    let bare_cases: [(&str, Option<&str>); 12] = [
        ("", Some("not_a_level")),
        ("   , , ", Some("not_a_level")),
        ("off", Some("silences")),
        ("OFF", Some("silences")),
        ("0", Some("silences")),
        ("1", Some("not_a_level")),
        ("warning", Some("not_a_level")),
        ("volto", Some("not_a_level")),
        ("info", None),
        ("INFO", None),
        (" debug ", None),
        ("TRACE", None),
    ];
    for (raw, expected) in bare_cases {
        let norm = normalise_filter(raw);
        assert_eq!(normalise_filter(&norm), norm);
        let refusal = filter_refusal("log.level", &norm);
        match expected {
            None => assert_eq!(refusal, None, "{raw:?} should be accepted"),
            Some("silences") => assert!(
                matches!(refusal, Some(FilterRefusal::Silences(_))),
                "{raw:?} should be refused as Silences, got {refusal:?}"
            ),
            Some("not_a_level") => assert!(
                matches!(refusal, Some(FilterRefusal::NotALevel(_))),
                "{raw:?} should be refused as NotALevel, got {refusal:?}"
            ),
            _ => unreachable!(),
        }
        checked += 1;
    }

    // Explicit specificity witnesses.
    assert!(matches!(
        filter_refusal("log.level", "info,volto=off"),
        Some(FilterRefusal::Silences(_))
    ));
    assert!(matches!(
        filter_refusal("log.level", "off,volto::tunnel=debug"),
        Some(FilterRefusal::Silences(_))
    ));
    assert!(matches!(
        filter_refusal("log.level", "volto=off,volto::congestion::record=debug"),
        Some(FilterRefusal::Silences(_))
    ));
    assert!(matches!(
        filter_refusal("log.level", "volto=info,volto::tunnel=off"),
        Some(FilterRefusal::Silences(_))
    ));
    assert_eq!(filter_refusal("log.level", "off,volto=info"), None);
    assert_eq!(
        filter_refusal(
            "log.level",
            "volto=info,volto::tunnel=off,volto::tunnel=debug"
        ),
        None
    );

    assert!(
        checked >= 4300 && accepted >= 1000 && refused_silences >= 1000,
        "unexpectedly small filter exploration: checked={checked}, accepted={accepted}, \
         silences={refused_silences}"
    );
}

// ---------------------------------------------------------------------------
// 9. CapsuleDecoder state transitions & chunk-split equivalence (D99, D169)
// ---------------------------------------------------------------------------

/// Encodes a raw capsule `(capsule_type, declared_len)` followed by `body` bytes.
fn raw_capsule(capsule_type: u64, declared_len: u64, body: &[u8]) -> Vec<u8> {
    let mut out = bytes::BytesMut::new();
    crate::varint::put_varint(&mut out, capsule_type);
    crate::varint::put_varint(&mut out, declared_len);
    out.extend_from_slice(body);
    out.to_vec()
}

/// Canonical BFS key for [`crate::capsule::CapsuleDecoder`] in `Mode::Datagram` or `Mode::Kept`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CapsuleKey {
    /// `0 = Header`, `1 = Value`, `2 = Skip`, `3 = Errored`.
    tag: u8,
    header_held: usize,
    /// `0 = empty`, `1 = partial`.
    partial_bucket: u8,
    /// `0 = none`, `1 = small (1..=64)`, `2 = huge (> 64)`.
    skip_bucket: u8,
    /// Error variant tag (`0 = none`, `1 = DatagramTooLarge`, `2 = MalformedDatagram`,
    /// `3 = PayloadTooLarge`).
    err_tag: u8,
    /// Active streaming capsule index (`None` when at boundary between test items).
    active_item: Option<u8>,
    /// Next chunk index within `active_item`.
    active_step: u8,
}

fn capsule_key(
    decoder: &crate::capsule::CapsuleDecoder,
    err: Option<crate::capsule::Error>,
    active_item: Option<u8>,
    active_step: u8,
) -> CapsuleKey {
    use crate::capsule::Error;
    let (tag, header_held, partial_len, skip_rem) = decoder.state_kind_for_tests();
    let err_tag = match err {
        None => 0,
        Some(Error::DatagramTooLarge { .. }) => 1,
        Some(Error::MalformedDatagram) => 2,
        Some(Error::PayloadTooLarge { .. }) => 3,
    };
    CapsuleKey {
        tag: if err.is_some() { 3 } else { tag },
        header_held,
        partial_bucket: u8::from(partial_len > 0),
        skip_bucket: match skip_rem {
            0 => 0,
            1..=64 => 1,
            _ => 2,
        },
        err_tag,
        active_item,
        active_step,
    }
}

/// Checks `at_capsule_boundary()` exactness and `buffered_len()` boundedness after a drain.
fn assert_capsule_decoder_invariants(
    decoder: &crate::capsule::CapsuleDecoder,
    max_value_bound: usize,
) {
    let (tag, header_held, partial_len, skip_rem) = decoder.state_kind_for_tests();
    let buffered = decoder.buffered_len();
    assert_eq!(
        decoder.at_capsule_boundary(),
        tag == 0 && header_held == 0 && partial_len == 0 && buffered == 0,
        "at_capsule_boundary mismatch: state=({tag}, {header_held}, {partial_len}, {skip_rem}), \
         buffered={buffered}"
    );
    match tag {
        0 => {
            assert_eq!(partial_len, 0);
            assert_eq!(buffered, header_held);
            assert!(header_held < 16, "unfinished header exceeded 15 bytes");
        }
        1 => {
            assert_eq!(header_held, 0);
            assert_eq!(buffered, partial_len);
            assert!(
                buffered <= max_value_bound,
                "buffered value {buffered} exceeded bound {max_value_bound}"
            );
        }
        2 => {
            assert_eq!(header_held, 0);
            assert_eq!(partial_len, 0);
            assert_eq!(
                buffered, 0,
                "skipped unknown-type capsule must never buffer payload bytes"
            );
            assert!(skip_rem > 0, "spent Skip must transition to Header");
        }
        _ => unreachable!(),
    }
}

/// Exhaustively explores [`crate::capsule::CapsuleDecoder`] across `State::{Header, Value, Skip}`
/// in both `Mode::Datagram` (`next_udp_capsule`) and `Mode::Kept(&[0x10])` (`next_kept`), stepping
/// through 1-byte, multi-byte, and whole-buffer delivery of valid `DATAGRAM` capsules (Context ID
/// `0` and non-zero unknown context), kept custom capsules, oversized kept capsules, unknown-type
/// skipped capsules (including huge declared lengths), oversized `DATAGRAM` headers
/// (`Error::DatagramTooLarge`), malformed 0-length `DATAGRAM` capsules
/// (`Error::MalformedDatagram`), and Context-0 oversized payloads (`Error::PayloadTooLarge`),
/// asserting exact chunk-split vs single-chunk output equivalence, `at_capsule_boundary()`
/// exactness, and `buffered_len()` boundedness at every reachable state (D99, D169).
#[test]
fn model_check_capsule_decoder_state_transitions() {
    use crate::capsule::{
        CAPSULE_TYPE_DATAGRAM, CapsuleDecoder, Error, MAX_DATAGRAM_CAPSULE_VALUE, MAX_KEPT_VALUE,
        UdpCapsule, encode_datagram,
    };
    use crate::datagram::MAX_UDP_PAYLOAD;
    use bytes::Bytes;

    // --- Part 1: Mode::Datagram (`next_udp_capsule`) ---
    // Each item is `(wire_bytes, chunk_split_points)` where `chunk_split_points` partitions
    // `wire_bytes` into incremental chunks (1-byte steps for small items, multi-byte for large).
    let udp_payload = encode_datagram(0, &[0xAA, 0xBB]).to_vec();
    let other_ctx = encode_datagram(0x42, &[0xCC]).to_vec();
    let unknown_small = raw_capsule(0x11, 2, &[0x01, 0x02]);
    // Unknown capsule declaring 1_000_000_000 bytes with only 3 payload bytes delivered so the
    // decoder enters and stays in `State::Skip` with `buffered_len() == 0`.
    let unknown_huge = raw_capsule(0x12, 1_000_000_000, &[0xDE, 0xAD, 0xBE]);
    let malformed_zero = raw_capsule(CAPSULE_TYPE_DATAGRAM, 0, &[]);
    let dgram_too_large = raw_capsule(CAPSULE_TYPE_DATAGRAM, MAX_DATAGRAM_CAPSULE_VALUE + 1, &[]);
    let payload_too_large = encode_datagram(0, &vec![0x55u8; MAX_UDP_PAYLOAD + 1]).to_vec();

    // Build chunk sequences for each item (1-byte chunks for small items, 4-chunk split spanning
    // header + value for `payload_too_large`).
    let byte_chunks = |wire: &[u8]| -> Vec<Vec<u8>> { wire.iter().map(|&b| vec![b]).collect() };
    let dgram_items: Vec<(Vec<u8>, Vec<Vec<u8>>)> = vec![
        (udp_payload.clone(), byte_chunks(&udp_payload)),
        (other_ctx.clone(), byte_chunks(&other_ctx)),
        (unknown_small.clone(), byte_chunks(&unknown_small)),
        (unknown_huge.clone(), byte_chunks(&unknown_huge)),
        (malformed_zero.clone(), byte_chunks(&malformed_zero)),
        (dgram_too_large.clone(), byte_chunks(&dgram_too_large)),
        (
            payload_too_large.clone(),
            vec![
                payload_too_large[..2].to_vec(),
                payload_too_large[2..16].to_vec(),
                payload_too_large[16..1024].to_vec(),
                payload_too_large[1024..].to_vec(),
            ],
        ),
    ];

    let max_dgram_bound = usize::try_from(MAX_DATAGRAM_CAPSULE_VALUE).unwrap();

    struct DgramNode {
        wire: Vec<u8>,
        chunks: Vec<Vec<u8>>,
        active_item: Option<u8>,
        active_step: u8,
        err: Option<Error>,
    }

    let drain_dgram = |chunks: &[Vec<u8>]| -> (CapsuleDecoder, Vec<UdpCapsule>, Option<Error>) {
        let mut dec = CapsuleDecoder::new();
        let mut out = Vec::new();
        for c in chunks {
            dec.push(Bytes::copy_from_slice(c));
            loop {
                match dec.next_udp_capsule() {
                    Ok(Some(cap)) => out.push(cap),
                    Ok(None) => {
                        assert_capsule_decoder_invariants(&dec, max_dgram_bound);
                        break;
                    }
                    Err(e) => return (dec, out, Some(e)),
                }
            }
        }
        (dec, out, None)
    };

    let init_dec = CapsuleDecoder::new();
    assert_capsule_decoder_invariants(&init_dec, max_dgram_bound);
    let init_key = capsule_key(&init_dec, None, None, 0);

    let mut visited: BTreeSet<CapsuleKey> = BTreeSet::new();
    let mut queue: VecDeque<DgramNode> = VecDeque::new();
    visited.insert(init_key);
    queue.push_back(DgramNode {
        wire: Vec::new(),
        chunks: Vec::new(),
        active_item: None,
        active_step: 0,
        err: None,
    });

    let mut saw_udp_payload = false;
    let mut saw_other_context = false;
    let mut saw_skip_small = false;
    let mut saw_skip_huge = false;
    let mut saw_datagram_too_large = false;
    let mut saw_malformed_datagram = false;
    let mut saw_payload_too_large = false;
    let mut dgram_transitions = 0usize;

    while let Some(node) = queue.pop_front() {
        if node.err.is_some() {
            continue;
        }
        let mut next_actions: Vec<(Vec<u8>, Option<u8>, u8)> = Vec::new();
        match node.active_item {
            None => {
                // At capsule boundary (or in persistent huge Skip): try whole-buffer delivery and
                // incremental chunked delivery of every item.
                for (idx, (whole, split)) in dgram_items.iter().enumerate() {
                    let item_id = u8::try_from(idx).unwrap();
                    next_actions.push((whole.clone(), None, 0));
                    if split.len() > 1 {
                        next_actions.push((split[0].clone(), Some(item_id), 1));
                    }
                }
            }
            Some(item_id) => {
                let split = &dgram_items[usize::from(item_id)].1;
                let step = usize::from(node.active_step);
                let is_last = step + 1 >= split.len();
                next_actions.push((
                    split[step].clone(),
                    if is_last { None } else { Some(item_id) },
                    if is_last { 0 } else { node.active_step + 1 },
                ));
                // Also test coalescing the remainder of the active item in one multi-byte chunk.
                if !is_last {
                    let rest: Vec<u8> = split[step..].concat();
                    next_actions.push((rest, None, 0));
                }
            }
        }

        for (chunk, next_item, next_step) in next_actions {
            let mut next_wire = node.wire.clone();
            next_wire.extend_from_slice(&chunk);
            let mut next_chunks = node.chunks.clone();
            next_chunks.push(chunk);

            let (chunked_dec, chunked_out, chunked_err) = drain_dgram(&next_chunks);
            let (single_dec, single_out, single_err) =
                drain_dgram(std::slice::from_ref(&next_wire));

            assert_eq!(chunked_out, single_out, "chunk-split output mismatch");
            assert_eq!(chunked_err, single_err, "chunk-split error mismatch");
            if chunked_err.is_none() {
                assert_eq!(
                    chunked_dec.at_capsule_boundary(),
                    single_dec.at_capsule_boundary()
                );
                assert_eq!(chunked_dec.buffered_len(), single_dec.buffered_len());
                assert_eq!(
                    chunked_dec.state_kind_for_tests(),
                    single_dec.state_kind_for_tests()
                );
            }

            for cap in &chunked_out {
                match cap {
                    UdpCapsule::Payload(_) => saw_udp_payload = true,
                    UdpCapsule::OtherContext(0x42) => saw_other_context = true,
                    UdpCapsule::OtherContext(id) => panic!("unexpected context id {id}"),
                }
            }
            match chunked_err {
                Some(Error::DatagramTooLarge { .. }) => saw_datagram_too_large = true,
                Some(Error::MalformedDatagram) => saw_malformed_datagram = true,
                Some(Error::PayloadTooLarge { length }) => {
                    assert_eq!(length, MAX_UDP_PAYLOAD + 1);
                    saw_payload_too_large = true;
                }
                None => {}
            }
            let (tag, _, _, skip_rem) = chunked_dec.state_kind_for_tests();
            if tag == 2 {
                if skip_rem <= 64 {
                    saw_skip_small = true;
                } else {
                    saw_skip_huge = true;
                }
            }

            dgram_transitions += 1;
            let key = capsule_key(&chunked_dec, chunked_err, next_item, next_step);
            if visited.insert(key) {
                queue.push_back(DgramNode {
                    wire: next_wire,
                    chunks: next_chunks,
                    active_item: next_item,
                    active_step: next_step,
                    err: chunked_err,
                });
            }
        }
    }

    assert!(
        saw_udp_payload
            && saw_other_context
            && saw_skip_small
            && saw_skip_huge
            && saw_datagram_too_large
            && saw_malformed_datagram
            && saw_payload_too_large,
        "Datagram BFS missed a required witness"
    );
    assert!(
        visited.len() >= 30 && dgram_transitions >= 80,
        "unexpectedly small Datagram CapsuleDecoder graph: visited={}, \
         transitions={dgram_transitions}",
        visited.len()
    );

    // --- Part 2: Mode::Kept(&[0x10]) (`next_kept`) ---
    const KEPT_TYPES: &[u64] = &[0x10];
    let max_kept_bound = usize::try_from(MAX_KEPT_VALUE).unwrap();

    let kept_valid = raw_capsule(0x10, 2, &[0xDE, 0xAD]);
    let kept_oversized = raw_capsule(0x10, MAX_KEPT_VALUE + 1, &vec![0x77u8; max_kept_bound + 1]);
    let datagram_skipped = encode_datagram(0, &[0x01, 0x02]).to_vec();
    let kept_unknown_huge = raw_capsule(0x22, 1_000_000_000, &[0xAA, 0xBB]);

    let kept_items: Vec<(Vec<u8>, Vec<Vec<u8>>)> = vec![
        (kept_valid.clone(), byte_chunks(&kept_valid)),
        (
            kept_oversized.clone(),
            vec![
                kept_oversized[..1].to_vec(),
                kept_oversized[1..3].to_vec(),
                kept_oversized[3..20].to_vec(),
                kept_oversized[20..].to_vec(),
            ],
        ),
        (datagram_skipped.clone(), byte_chunks(&datagram_skipped)),
        (kept_unknown_huge.clone(), byte_chunks(&kept_unknown_huge)),
    ];

    let drain_kept = |chunks: &[Vec<u8>]| -> (CapsuleDecoder, Vec<(u64, Bytes)>) {
        let mut dec = CapsuleDecoder::keeping(KEPT_TYPES);
        let mut out = Vec::new();
        for c in chunks {
            dec.push(Bytes::copy_from_slice(c));
            while let Some(item) = dec.next_kept() {
                out.push(item);
            }
            assert_capsule_decoder_invariants(&dec, max_kept_bound);
        }
        (dec, out)
    };

    struct KeptNode {
        wire: Vec<u8>,
        chunks: Vec<Vec<u8>>,
        active_item: Option<u8>,
        active_step: u8,
    }

    let init_kept = CapsuleDecoder::keeping(KEPT_TYPES);
    assert_capsule_decoder_invariants(&init_kept, max_kept_bound);
    let mut kept_visited: BTreeSet<CapsuleKey> = BTreeSet::new();
    let mut kept_queue: VecDeque<KeptNode> = VecDeque::new();
    kept_visited.insert(capsule_key(&init_kept, None, None, 0));
    kept_queue.push_back(KeptNode {
        wire: Vec::new(),
        chunks: Vec::new(),
        active_item: None,
        active_step: 0,
    });

    let mut saw_kept_custom = false;
    let mut saw_kept_skip_small = false;
    let mut saw_kept_skip_huge = false;
    let mut kept_transitions = 0usize;

    while let Some(node) = kept_queue.pop_front() {
        let mut next_actions: Vec<(Vec<u8>, Option<u8>, u8)> = Vec::new();
        match node.active_item {
            None => {
                for (idx, (whole, split)) in kept_items.iter().enumerate() {
                    let item_id = u8::try_from(idx).unwrap();
                    next_actions.push((whole.clone(), None, 0));
                    if split.len() > 1 {
                        next_actions.push((split[0].clone(), Some(item_id), 1));
                    }
                }
            }
            Some(item_id) => {
                let split = &kept_items[usize::from(item_id)].1;
                let step = usize::from(node.active_step);
                let is_last = step + 1 >= split.len();
                next_actions.push((
                    split[step].clone(),
                    if is_last { None } else { Some(item_id) },
                    if is_last { 0 } else { node.active_step + 1 },
                ));
                if !is_last {
                    let rest: Vec<u8> = split[step..].concat();
                    next_actions.push((rest, None, 0));
                }
            }
        }

        for (chunk, next_item, next_step) in next_actions {
            let mut next_wire = node.wire.clone();
            next_wire.extend_from_slice(&chunk);
            let mut next_chunks = node.chunks.clone();
            next_chunks.push(chunk);

            let (chunked_dec, chunked_out) = drain_kept(&next_chunks);
            let (single_dec, single_out) = drain_kept(std::slice::from_ref(&next_wire));

            assert_eq!(chunked_out, single_out, "Kept chunk-split output mismatch");
            assert_eq!(
                chunked_dec.at_capsule_boundary(),
                single_dec.at_capsule_boundary()
            );
            assert_eq!(chunked_dec.buffered_len(), single_dec.buffered_len());
            assert_eq!(
                chunked_dec.state_kind_for_tests(),
                single_dec.state_kind_for_tests()
            );

            for (kind, payload) in &chunked_out {
                assert_eq!(*kind, 0x10);
                assert_eq!(&payload[..], &[0xDE, 0xAD]);
                saw_kept_custom = true;
            }
            let (tag, _, _, skip_rem) = chunked_dec.state_kind_for_tests();
            if tag == 2 {
                if skip_rem <= 64 {
                    saw_kept_skip_small = true;
                } else {
                    saw_kept_skip_huge = true;
                }
            }

            kept_transitions += 1;
            let key = capsule_key(&chunked_dec, None, next_item, next_step);
            if kept_visited.insert(key) {
                kept_queue.push_back(KeptNode {
                    wire: next_wire,
                    chunks: next_chunks,
                    active_item: next_item,
                    active_step: next_step,
                });
            }
        }
    }

    assert!(
        saw_kept_custom && saw_kept_skip_small && saw_kept_skip_huge,
        "Kept BFS missed a required witness"
    );
    assert!(
        kept_visited.len() >= 15 && kept_transitions >= 40,
        "unexpectedly small Kept CapsuleDecoder graph: visited={}, transitions={kept_transitions}",
        kept_visited.len()
    );
}

// ---------------------------------------------------------------------------
// 10. AddressProber slot reuse and error classification (D89, D112, D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ProberFamily {
    V4,
    V6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum SlotState {
    Empty,
    CachedFresh,
    CachedReused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ProberSpec {
    v4: SlotState,
    v6: SlotState,
    batch: u8,
}

#[derive(Clone, Copy, Debug)]
enum ProbeOutcome {
    OpenAfNoSupport,
    OpenMFile,
    BindOk,
    BindAddrNotAvail,
    BindInval,
    BindNoDev,
    BindAddrInUse,
    BindConnRefused,
    BindNetUnreach,
    BindHostUnreach,
    BindInProgress,
}

#[derive(Clone, Copy, Debug)]
enum ProberOp {
    Probe(ProberFamily, ProbeOutcome),
    NewBatch,
}

struct FakeProbeFd {
    id: u32,
    family: ProberFamily,
    live: Rc<Cell<usize>>,
}

impl FakeProbeFd {
    fn open(id: u32, family: ProberFamily, live: &Rc<Cell<usize>>) -> Self {
        live.set(live.get() + 1);
        Self {
            id,
            family,
            live: Rc::clone(live),
        }
    }
}

impl Drop for FakeProbeFd {
    fn drop(&mut self) {
        let current = self.live.get();
        assert!(current > 0, "FakeProbeFd underflowed live descriptor count");
        self.live.set(current - 1);
    }
}

fn step_prober_spec(mut s: ProberSpec, op: ProberOp) -> ProberSpec {
    match op {
        ProberOp::NewBatch => {
            s.v4 = SlotState::Empty;
            s.v6 = SlotState::Empty;
            s.batch = (s.batch + 1).min(1);
            s
        }
        ProberOp::Probe(family, outcome) => {
            let slot = match family {
                ProberFamily::V4 => &mut s.v4,
                ProberFamily::V6 => &mut s.v6,
            };
            let had_cached = *slot != SlotState::Empty;
            *slot = match outcome {
                ProbeOutcome::OpenAfNoSupport | ProbeOutcome::OpenMFile if !had_cached => {
                    SlotState::Empty
                }
                // If a cached socket was already present, `open` is skipped and `bind` runs on the
                // cached fd, returning the same non-`EADDRNOTAVAIL` error and discarding the slot.
                ProbeOutcome::OpenAfNoSupport | ProbeOutcome::OpenMFile => SlotState::Empty,
                ProbeOutcome::BindAddrNotAvail => {
                    if had_cached {
                        SlotState::CachedReused
                    } else {
                        SlotState::CachedFresh
                    }
                }
                ProbeOutcome::BindOk
                | ProbeOutcome::BindInval
                | ProbeOutcome::BindNoDev
                | ProbeOutcome::BindAddrInUse
                | ProbeOutcome::BindConnRefused
                | ProbeOutcome::BindNetUnreach
                | ProbeOutcome::BindHostUnreach
                | ProbeOutcome::BindInProgress => SlotState::Empty,
            };
            s
        }
    }
}

fn replay_prober_trace(trace: &[ProberOp], expected: &ProberSpec) {
    use rustix::io::Errno;

    let live = Rc::new(Cell::new(0usize));
    let mut v4_slot: Option<FakeProbeFd> = None;
    let mut v6_slot: Option<FakeProbeFd> = None;
    let mut next_id = 1u32;
    let mut spec = ProberSpec {
        v4: SlotState::Empty,
        v6: SlotState::Empty,
        batch: 0,
    };

    for &op in trace {
        let before = spec;
        spec = step_prober_spec(spec, op);
        match op {
            ProberOp::NewBatch => {
                v4_slot = None;
                v6_slot = None;
                assert_eq!(
                    live.get(),
                    0,
                    "batch reset must close every held probe descriptor"
                );
            }
            ProberOp::Probe(family, outcome) => {
                let (slot, before_slot) = match family {
                    ProberFamily::V4 => (&mut v4_slot, before.v4),
                    ProberFamily::V6 => (&mut v6_slot, before.v6),
                };
                let prev_id = slot.as_ref().map(|fd| fd.id);
                let mut open_called = false;
                let mut bind_fd_id = None;
                let mut bind_fd_family = None;

                let res = AddressProber::holds_with_slot_for_tests(
                    slot,
                    || {
                        open_called = true;
                        match outcome {
                            ProbeOutcome::OpenAfNoSupport => Err(Errno::AFNOSUPPORT.into()),
                            ProbeOutcome::OpenMFile => Err(Errno::MFILE.into()),
                            _ => {
                                let id = next_id;
                                next_id += 1;
                                Ok(FakeProbeFd::open(id, family, &live))
                            }
                        }
                    },
                    |fd| {
                        bind_fd_id = Some(fd.id);
                        bind_fd_family = Some(fd.family);
                        match outcome {
                            ProbeOutcome::BindOk => Ok(()),
                            ProbeOutcome::BindAddrNotAvail => Err(Errno::ADDRNOTAVAIL.into()),
                            ProbeOutcome::BindInval => Err(Errno::INVAL.into()),
                            ProbeOutcome::BindNoDev => Err(Errno::NODEV.into()),
                            ProbeOutcome::BindAddrInUse => Err(Errno::ADDRINUSE.into()),
                            ProbeOutcome::BindConnRefused => Err(Errno::CONNREFUSED.into()),
                            ProbeOutcome::BindNetUnreach => Err(Errno::NETUNREACH.into()),
                            ProbeOutcome::BindHostUnreach => Err(Errno::HOSTUNREACH.into()),
                            ProbeOutcome::BindInProgress => Err(Errno::INPROGRESS.into()),
                            ProbeOutcome::OpenAfNoSupport => Err(Errno::AFNOSUPPORT.into()),
                            ProbeOutcome::OpenMFile => Err(Errno::MFILE.into()),
                        }
                    },
                );

                // `open` runs iff the family's slot was empty before the probe.
                assert_eq!(open_called, before_slot == SlotState::Empty);
                if let Some(prev) = prev_id {
                    assert_eq!(
                        bind_fd_id,
                        Some(prev),
                        "cached unbound descriptor must be reused in place"
                    );
                }
                if let Some(bound_family) = bind_fd_family {
                    assert_eq!(
                        bound_family, family,
                        "V4 and V6 probe slots must never cross-contaminate"
                    );
                }

                // Exact error classification: only address-specific refusals answer `Ok(false)`,
                // `Ok(())` answers `Ok(true)`, and every resource or unexpected errno fails closed
                // as `Err`.
                match outcome {
                    ProbeOutcome::BindOk => assert!(res.expect("held")),
                    ProbeOutcome::BindAddrNotAvail
                    | ProbeOutcome::BindInval
                    | ProbeOutcome::BindNoDev
                    | ProbeOutcome::OpenAfNoSupport => assert!(!res.expect("not held")),
                    ProbeOutcome::OpenMFile => {
                        assert_eq!(
                            Errno::from_io_error(&res.expect_err("EMFILE fails closed")),
                            Some(Errno::MFILE)
                        );
                    }
                    ProbeOutcome::BindAddrInUse => {
                        assert_eq!(
                            Errno::from_io_error(&res.expect_err("EADDRINUSE fails closed")),
                            Some(Errno::ADDRINUSE)
                        );
                    }
                    ProbeOutcome::BindConnRefused => {
                        assert_eq!(
                            Errno::from_io_error(&res.expect_err("ECONNREFUSED fails closed")),
                            Some(Errno::CONNREFUSED)
                        );
                    }
                    ProbeOutcome::BindNetUnreach => {
                        assert_eq!(
                            Errno::from_io_error(&res.expect_err("ENETUNREACH fails closed")),
                            Some(Errno::NETUNREACH)
                        );
                    }
                    ProbeOutcome::BindHostUnreach => {
                        assert_eq!(
                            Errno::from_io_error(&res.expect_err("EHOSTUNREACH fails closed")),
                            Some(Errno::HOSTUNREACH)
                        );
                    }
                    ProbeOutcome::BindInProgress => {
                        assert_eq!(
                            Errno::from_io_error(&res.expect_err("EINPROGRESS fails closed")),
                            Some(Errno::INPROGRESS)
                        );
                    }
                }
            }
        }

        // Bounded descriptor and slot invariants at every step.
        assert_eq!(v4_slot.is_some(), spec.v4 != SlotState::Empty);
        assert_eq!(v6_slot.is_some(), spec.v6 != SlotState::Empty);
        let expected_live = usize::from(v4_slot.is_some()) + usize::from(v6_slot.is_some());
        assert_eq!(live.get(), expected_live);
        assert!(live.get() <= 2, "at most one descriptor per address family");
    }

    assert_eq!(&spec, expected);
    drop(v4_slot);
    drop(v6_slot);
    assert_eq!(live.get(), 0, "dropping prober must close all descriptors");
}

/// Exhaustively explores [`AddressProber`] slot allocation, reuse, discard, and error
/// classification across dual-family (`V4`/`V6`) batches (D89, D112, D169), proving:
/// - at most one unbound descriptor per address family (`<= 2` live fds total) is ever held;
/// - `EADDRNOTAVAIL` retains the unbound descriptor for in-place reuse while `Ok(())` (bound) and
///   every other error (`EINVAL`, `ENODEV`, `EAFNOSUPPORT`, `EADDRINUSE`, `EMFILE`, `ECONNREFUSED`,
///   `ENETUNREACH`, `EHOSTUNREACH`, `EINPROGRESS`) discard it immediately;
/// - only `EADDRNOTAVAIL`, `EAFNOSUPPORT`, `EINVAL`, and `ENODEV` answer `Ok(false)` while
///   resource and unexpected errors fail closed as `Err`;
/// - starting a new batch closes all held descriptors with zero stale slot bleed across batches.
#[test]
fn model_check_address_prober_slot_reuse_and_error_classification() {
    const OUTCOMES: [ProbeOutcome; 11] = [
        ProbeOutcome::OpenAfNoSupport,
        ProbeOutcome::OpenMFile,
        ProbeOutcome::BindOk,
        ProbeOutcome::BindAddrNotAvail,
        ProbeOutcome::BindInval,
        ProbeOutcome::BindNoDev,
        ProbeOutcome::BindAddrInUse,
        ProbeOutcome::BindConnRefused,
        ProbeOutcome::BindNetUnreach,
        ProbeOutcome::BindHostUnreach,
        ProbeOutcome::BindInProgress,
    ];

    let init = ProberSpec {
        v4: SlotState::Empty,
        v6: SlotState::Empty,
        batch: 0,
    };
    let mut visited: BTreeSet<ProberSpec> = BTreeSet::new();
    let mut queue: VecDeque<(ProberSpec, Vec<ProberOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        replay_prober_trace(&trace, &state);
        let mut ops = Vec::with_capacity(OUTCOMES.len() * 2 + 1);
        for family in [ProberFamily::V4, ProberFamily::V6] {
            for outcome in OUTCOMES {
                ops.push(ProberOp::Probe(family, outcome));
            }
        }
        ops.push(ProberOp::NewBatch);

        for op in ops {
            let next = step_prober_spec(state, op);
            let mut next_trace = trace.clone();
            next_trace.push(op);
            transitions += 1;
            if visited.insert(next) {
                queue.push_back((next, next_trace));
            } else {
                replay_prober_trace(&next_trace, &next);
            }
        }
    }

    assert_eq!(visited.len(), 18, "3 V4 states x 3 V6 states x 2 batches");
    assert!(
        transitions >= 400,
        "unexpectedly small AddressProber transition count: {transitions}"
    );
}

// ---------------------------------------------------------------------------
// 11. Authenticator dual-header precedence and inline Denials bounds (D3, D76, D169)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CredKind {
    ValidAlice,
    WrongPassAlice,
    NonBasicScheme,
    NonUtf8,
    InvalidBase64,
    OversizedToken,
}

impl CredKind {
    const ALL: [Self; 6] = [
        Self::ValidAlice,
        Self::WrongPassAlice,
        Self::NonBasicScheme,
        Self::NonUtf8,
        Self::InvalidBase64,
        Self::OversizedToken,
    ];

    fn field_value(self) -> FieldValue {
        match self {
            Self::ValidAlice => {
                let tok = crate::base64::encode(b"alice:secret");
                FieldValue::parse(format!("Basic {tok}").as_bytes()).expect("valid header")
            }
            Self::WrongPassAlice => {
                let tok = crate::base64::encode(b"alice:wrong");
                FieldValue::parse(format!("Basic {tok}").as_bytes()).expect("valid header")
            }
            Self::NonBasicScheme => FieldValue::parse(b"Bearer token").expect("valid header"),
            Self::NonUtf8 => FieldValue::parse(&[b'B', b'a', b's', b'i', b'c', b' ', 0xff])
                .expect("obs-text bytes are valid HTTP field values"),
            Self::InvalidBase64 => FieldValue::parse(b"Basic !!!").expect("valid header"),
            Self::OversizedToken => {
                let mut raw = vec![b'a'; 64];
                raw.extend_from_slice(b":wrong");
                let tok = crate::base64::encode(&raw);
                FieldValue::parse(format!("Basic {tok}").as_bytes()).expect("valid header")
            }
        }
    }

    fn expected_outcome(self) -> Result<&'static str, Denied> {
        match self {
            Self::ValidAlice => Ok("alice"),
            Self::WrongPassAlice => Err(Denied::Rejected {
                username: "alice".to_owned(),
            }),
            Self::NonBasicScheme => Err(Denied::Malformed("auth scheme is not Basic")),
            Self::NonUtf8 => Err(Denied::Malformed("credentials are not valid UTF-8")),
            Self::InvalidBase64 => Err(Denied::Malformed("credentials are not valid base64")),
            Self::OversizedToken => Err(Denied::Rejected {
                username: crate::logfmt::bounded_bytes(&[b'a'; 64]).into_owned(),
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DualHeaderState {
    enabled: bool,
    proxy: [Option<CredKind>; 2],
    proxy_len: u8,
    auth: [Option<CredKind>; 2],
    auth_len: u8,
}

impl DualHeaderState {
    fn evaluation_order(&self) -> Vec<CredKind> {
        let mut order = Vec::with_capacity(usize::from(self.proxy_len + self.auth_len));
        for slot in &self.proxy[..usize::from(self.proxy_len)] {
            order.push(slot.expect("populated proxy slot"));
        }
        for slot in &self.auth[..usize::from(self.auth_len)] {
            order.push(slot.expect("populated auth slot"));
        }
        order
    }

    fn build_fields(&self, auth_first: bool) -> Fields {
        let mut fields = Fields::new();
        let append_proxy = |f: &mut Fields| {
            for slot in &self.proxy[..usize::from(self.proxy_len)] {
                f.append(
                    CREDENTIAL_FIELDS[0],
                    slot.expect("populated proxy slot").field_value(),
                );
            }
        };
        let append_auth = |f: &mut Fields| {
            for slot in &self.auth[..usize::from(self.auth_len)] {
                f.append(
                    CREDENTIAL_FIELDS[1],
                    slot.expect("populated auth slot").field_value(),
                );
            }
        };
        if auth_first {
            append_auth(&mut fields);
            append_proxy(&mut fields);
        } else {
            append_proxy(&mut fields);
            append_auth(&mut fields);
        }
        fields
    }
}

fn verify_dual_header_state(
    enabled_auth: &Authenticator,
    disabled_auth: &Authenticator,
    state: DualHeaderState,
) {
    let authenticator = if state.enabled {
        enabled_auth
    } else {
        disabled_auth
    };
    let expected_order = state.evaluation_order();
    let total_headers = expected_order.len();

    // Verify both wire header orders (`Proxy-Authorization` before `Authorization` and reversed) so
    // RFC 9110 / D3 precedence is invariant to arrival order in `Fields`.
    for auth_first in [false, true] {
        let fields = state.build_fields(auth_first);
        let count = credential_values(&fields);
        assert_eq!(count, total_headers);
        let too_many_headers = count > MAX_CREDENTIAL_VALUES;
        assert_eq!(too_many_headers, total_headers > MAX_CREDENTIAL_VALUES);

        let detailed = authenticator.authenticate_detailed(&fields);
        let simple = authenticator.authenticate(&fields);

        if !state.enabled {
            let (user, earlier) = detailed.expect("disabled auth always succeeds");
            assert_eq!(user, None);
            assert!(earlier.is_empty());
            assert_eq!(earlier.charged(), 0);
            assert_eq!(simple, Ok(None));
            continue;
        }

        // Pure reference model: evaluate `Proxy-Authorization` values before `Authorization`
        // values, stopping at the first match and recording all earlier denials in order.
        let mut expected_denials = Vec::new();
        let mut expected_user = None;
        for kind in &expected_order {
            match kind.expected_outcome() {
                Ok(user) => {
                    expected_user = Some(user);
                    break;
                }
                Err(denied) => expected_denials.push(denied),
            }
        }

        match expected_user {
            Some(user) => {
                let (got_user, earlier) = detailed.expect("matching header must authenticate");
                assert_eq!(got_user, Some(user));
                assert_eq!(simple, Ok(Some(user)));
                assert_eq!(earlier.charged(), expected_denials.len());
                assert_eq!(earlier.is_empty(), expected_denials.is_empty());
                assert_eq!(
                    earlier.iter().cloned().collect::<Vec<_>>(),
                    expected_denials
                );
                if !too_many_headers {
                    assert!(earlier.charged() <= MAX_CREDENTIAL_VALUES);
                }
            }
            None => {
                let denials = detailed.expect_err("all headers failed or absent");
                assert_eq!(simple.expect_err("simple auth matches detailed"), denials);
                if expected_denials.is_empty() {
                    // Absent headers draw one `Denied::Missing` entry with an anonymous claim.
                    assert_eq!(denials.charged(), 1);
                    assert_eq!(denials.reported(), &Denied::Missing);
                    assert_eq!(denials.claims().collect::<Vec<_>>(), vec![None]);
                } else {
                    assert_eq!(denials.charged(), expected_denials.len());
                    assert_eq!(denials.reported(), &expected_denials[0]);
                    assert_eq!(
                        denials.iter().cloned().collect::<Vec<_>>(),
                        expected_denials
                    );
                    let expected_claims: Vec<Option<&str>> =
                        expected_denials.iter().map(Denied::username).collect();
                    assert_eq!(denials.claims().collect::<Vec<_>>(), expected_claims);
                    if !too_many_headers {
                        // Requests within `MAX_CREDENTIAL_VALUES` stay within `Denials` inline
                        // capacity without spilling.
                        assert!(denials.charged() <= MAX_CREDENTIAL_VALUES);
                    }
                }
            }
        }
    }
}

/// Exhaustively BFS-explores [`Authenticator::authenticate`] and `authenticate_detailed` across
/// configured and disabled auth with `0..=2` `Proxy-Authorization` and `0..=2` `Authorization`
/// headers (valid user, wrong password, non-Basic scheme, non-UTF-8, invalid base64, oversized
/// token) in both wire arrival orders (D3, D76, D169), proving:
/// - `Proxy-Authorization` is always evaluated before `Authorization` regardless of header order;
/// - a valid secondary header succeeds even after an invalid primary header while recording earlier
///   denials in exact evaluation order;
/// - disabled auth always returns `Ok(None)` with zero denials, and absent headers under enabled
///   auth return `Denied::Missing` with `charged() == 1`;
/// - `credential_values` flags requests exceeding `MAX_CREDENTIAL_VALUES` while `Denials` conserves
///   exact denial order and counts across both inline (`1..=MAX_CREDENTIAL_VALUES`) and overflow
///   (`> MAX_CREDENTIAL_VALUES`) failure counts.
#[test]
fn model_check_authenticator_dual_header_precedence_and_denial_charges() {
    let enabled_auth = Authenticator::new(&Auth {
        users: vec![User {
            username: "alice".to_owned(),
            password: "secret".to_owned(),
        }],
    });
    let disabled_auth = Authenticator::new(&Auth { users: Vec::new() });

    let mut visited: BTreeSet<DualHeaderState> = BTreeSet::new();
    let mut queue: VecDeque<DualHeaderState> = VecDeque::new();
    for enabled in [false, true] {
        let init = DualHeaderState {
            enabled,
            proxy: [None, None],
            proxy_len: 0,
            auth: [None, None],
            auth_len: 0,
        };
        if visited.insert(init) {
            queue.push_back(init);
        }
    }

    let mut transitions = 0usize;
    while let Some(state) = queue.pop_front() {
        verify_dual_header_state(&enabled_auth, &disabled_auth, state);

        if state.proxy_len < 2 {
            for kind in CredKind::ALL {
                let mut next = state;
                next.proxy[usize::from(next.proxy_len)] = Some(kind);
                next.proxy_len += 1;
                transitions += 1;
                if visited.insert(next) {
                    queue.push_back(next);
                }
            }
        }
        if state.auth_len < 2 {
            for kind in CredKind::ALL {
                let mut next = state;
                next.auth[usize::from(next.auth_len)] = Some(kind);
                next.auth_len += 1;
                transitions += 1;
                if visited.insert(next) {
                    queue.push_back(next);
                }
            }
        }
    }

    // `1 + 6 + 36 = 43` combinations per header x 2 headers x 2 auth modes = 3,698 states;
    // `2 * (7 * 43 * 6 + 43 * 7 * 6) = 7,224` transitions.
    assert_eq!(visited.len(), 3_698);
    assert_eq!(transitions, 7_224);
}

// ---------------------------------------------------------------------------
// 11. ThirdPartyLines power-of-two sampler and filter reload verdicts (D97, D169)
// ---------------------------------------------------------------------------

const THIRD_PARTY_MAX_COUNT: u8 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ThirdPartyFilter {
    Info,
    Debug,
    QuinnDebug,
    VoltoDebugInfo,
}

impl ThirdPartyFilter {
    const ALL: [Self; 4] = [
        Self::Info,
        Self::Debug,
        Self::QuinnDebug,
        Self::VoltoDebugInfo,
    ];

    const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Debug => "debug",
            Self::QuinnDebug => "quinn_proto=debug",
            Self::VoltoDebugInfo => "volto=debug,info",
        }
    }

    const fn quinn_shown_at_debug(self) -> bool {
        matches!(self, Self::Debug | Self::QuinnDebug)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ThirdPartyTarget {
    Volto,
    VoltoQuic,
    QuinnProto,
}

impl ThirdPartyTarget {
    const ALL: [Self; 3] = [Self::Volto, Self::VoltoQuic, Self::QuinnProto];

    const fn as_str(self) -> &'static str {
        match self {
            Self::Volto => "volto",
            Self::VoltoQuic => "volto::quic",
            Self::QuinnProto => "quinn_proto",
        }
    }

    const fn is_ours(self) -> bool {
        matches!(self, Self::Volto | Self::VoltoQuic)
    }

    const fn index(self) -> usize {
        match self {
            Self::Volto => 0,
            Self::VoltoQuic => 1,
            Self::QuinnProto => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ThirdPartyLevel {
    Info,
    Warn,
    Debug,
}

impl ThirdPartyLevel {
    const ALL: [Self; 3] = [Self::Info, Self::Warn, Self::Debug];

    const fn as_level(self) -> Level {
        match self {
            Self::Info => Level::INFO,
            Self::Warn => Level::WARN,
            Self::Debug => Level::DEBUG,
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Info => 0,
            Self::Warn => 1,
            Self::Debug => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ThirdPartySpec {
    filter: ThirdPartyFilter,
    quinn_info_count: u8,
    quinn_warn_count: u8,
}

#[derive(Clone, Copy, Debug)]
enum ThirdPartyOp {
    Reload(ThirdPartyFilter),
    Emit(ThirdPartyTarget, ThirdPartyLevel),
}

fn step_third_party_spec(
    mut s: ThirdPartySpec,
    op: ThirdPartyOp,
) -> (ThirdPartySpec, Option<ThirdPartyVerdict>) {
    match op {
        ThirdPartyOp::Reload(filter) => {
            s.filter = filter;
            (s, None)
        }
        ThirdPartyOp::Emit(target, level) => {
            if target.is_ours() || level == ThirdPartyLevel::Debug {
                return (s, Some(ThirdPartyVerdict::Whole));
            }
            // Third-party INFO/WARN always increments the callsite's sampler before checking
            // whether the active filter shows that target at DEBUG (so `occurrences=` after a
            // reload back to `info` includes lines written whole while debugging).
            let count = match level {
                ThirdPartyLevel::Info => {
                    s.quinn_info_count += 1;
                    u64::from(s.quinn_info_count)
                }
                ThirdPartyLevel::Warn => {
                    s.quinn_warn_count += 1;
                    u64::from(s.quinn_warn_count)
                }
                ThirdPartyLevel::Debug => unreachable!("handled above"),
            };
            let verdict = if s.filter.quinn_shown_at_debug() {
                ThirdPartyVerdict::Whole
            } else if count.is_power_of_two() {
                ThirdPartyVerdict::Counted(count)
            } else {
                ThirdPartyVerdict::Dropped
            };
            (s, Some(verdict))
        }
    }
}

fn replay_third_party_trace(
    metas: &[[&'static tracing::Metadata<'static>; 3]; 3],
    trace: &[ThirdPartyOp],
    expected: &ThirdPartySpec,
) {
    let lines = ThirdPartyLines::new(ThirdPartyFilter::Info.as_str());
    let mut spec = ThirdPartySpec {
        filter: ThirdPartyFilter::Info,
        quinn_info_count: 0,
        quinn_warn_count: 0,
    };

    let check_any_debug = |lines: &ThirdPartyLines, filter: ThirdPartyFilter| {
        let dirs = static_directives(filter.as_str());
        let expected_any_debug = dirs.iter().any(|d| d.level >= LevelFilter::DEBUG);
        assert_eq!(lines.any_debug_for_tests(), expected_any_debug);
    };
    check_any_debug(&lines, spec.filter);

    for &op in trace {
        let (next_spec, expected_verdict) = step_third_party_spec(spec, op);
        match op {
            ThirdPartyOp::Reload(filter) => {
                lines.follow(filter.as_str());
                check_any_debug(&lines, filter);
            }
            ThirdPartyOp::Emit(target, level) => {
                let meta = metas[target.index()][level.index()];
                let got = lines.judge_for_tests(meta);
                assert_eq!(
                    Some(got),
                    expected_verdict,
                    "verdict mismatch on {target:?}/{level:?} under {:?}",
                    spec.filter
                );
            }
        }
        spec = next_spec;
        let expected_samplers =
            usize::from(spec.quinn_info_count > 0) + usize::from(spec.quinn_warn_count > 0);
        assert_eq!(
            lines.sampler_count_for_tests(),
            expected_samplers,
            "ours(target) and DEBUG must never allocate third-party samplers"
        );
    }

    assert_eq!(&spec, expected);
}

/// Exhaustively BFS-explores [`ThirdPartyLines`] (`new`, `follow`, `judge`, `any_debug`) across
/// targets (`"volto"`, `"volto::quic"`, `"quinn_proto"`), levels (`INFO`, `WARN`, `DEBUG`), and
/// filter reloads (`"info"`, `"debug"`, `"quinn_proto=debug"`, `"volto=debug,info"`) up to 5
/// occurrences per third-party callsite (D97, D169), proving:
/// - `ours(target)` and `level > Level::INFO` always yield `Whole` without mutating sampler state;
/// - under `"info"` or `"volto=debug,info"`, third-party `INFO`/`WARN` yields `Counted(n)` iff
///   `n.is_power_of_two()` and `Dropped` otherwise;
/// - under `"debug"` or `"quinn_proto=debug"`, third-party `INFO`/`WARN` yields `Whole` while
///   still advancing the callsite sampler so reloading back to `"info"` preserves total
///   `occurrences=`;
/// - `any_debug` matches `has_debug(&static_directives(filter))` after every reload.
#[test]
fn model_check_third_party_sampler_and_reload_verdicts() {
    let metas: [[&'static tracing::Metadata<'static>; 3]; 3] = std::array::from_fn(|t| {
        std::array::from_fn(|l| {
            test_metadata(
                ThirdPartyTarget::ALL[t].as_str(),
                ThirdPartyLevel::ALL[l].as_level(),
            )
        })
    });

    let init = ThirdPartySpec {
        filter: ThirdPartyFilter::Info,
        quinn_info_count: 0,
        quinn_warn_count: 0,
    };
    let mut visited: BTreeSet<ThirdPartySpec> = BTreeSet::new();
    let mut queue: VecDeque<(ThirdPartySpec, Vec<ThirdPartyOp>)> = VecDeque::new();
    visited.insert(init);
    queue.push_back((init, Vec::new()));

    let mut transitions = 0usize;
    while let Some((state, trace)) = queue.pop_front() {
        replay_third_party_trace(&metas, &trace, &state);

        let mut ops = Vec::with_capacity(13);
        for filter in ThirdPartyFilter::ALL {
            if filter != state.filter {
                ops.push(ThirdPartyOp::Reload(filter));
            }
        }
        for target in ThirdPartyTarget::ALL {
            for level in ThirdPartyLevel::ALL {
                let allowed = match (target, level) {
                    (ThirdPartyTarget::QuinnProto, ThirdPartyLevel::Info) => {
                        state.quinn_info_count < THIRD_PARTY_MAX_COUNT
                    }
                    (ThirdPartyTarget::QuinnProto, ThirdPartyLevel::Warn) => {
                        state.quinn_warn_count < THIRD_PARTY_MAX_COUNT
                    }
                    _ => true,
                };
                if allowed {
                    ops.push(ThirdPartyOp::Emit(target, level));
                }
            }
        }

        for op in ops {
            let (next, _) = step_third_party_spec(state, op);
            let mut next_trace = trace.clone();
            next_trace.push(op);
            transitions += 1;
            if visited.insert(next) {
                queue.push_back((next, next_trace));
            } else {
                replay_third_party_trace(&metas, &next_trace, &next);
            }
        }
    }

    // 4 filters x 6 quinn_info counts x 6 quinn_warn counts = 144 reachable states.
    assert_eq!(visited.len(), 144);
    assert!(
        transitions >= 1_500,
        "unexpectedly small ThirdPartyLines transition count: {transitions}"
    );
}
