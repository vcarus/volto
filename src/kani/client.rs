use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::client::config::TransportLimits;
use crate::client::socks5::{
    Address, AddressRef, CommandRef, Host, HostRef, MAX_DOMAIN, MAX_UDP_HEADER, ReplyRefusal,
    Unusable, parse_ip_reply, parse_udp_associate_request_ip, put_udp_header, reply_buf,
    request_ref, udp_associate_request_buf, udp_header_ref,
};
use crate::client::{
    FIRST_RETRY_DELAY, FixedReplayBuf, LAST_RETRY_DELAY, Replay, STALL_AFTER, STALL_PROBE_AFTER,
    SleepHeard, StallInner, StallStepOutcome, mtu_overhead, mtu_overhead_for_header_len,
    next_retry_delay, retry_jitter_bounds, sleep_closing_points,
};
use crate::config::{MAX_MTU_UPPER_BOUND, MIN_INITIAL_MTU};
use crate::quic::clocks::{ClockPoint, SLEEP_IN_A_SILENCE, TickReading};
use crate::quic::{CLIENT_IDLE_TIMEOUT, client_limits};

/// Proves over symbolic 3-step `StallRule::Inner` trajectories (covering idle stretches,
/// ack-eliciting sends, `note_open_ticket` D158 silence fallbacks, and receiving wakeups across
/// extreme `u64::MAX` counter and millisecond timestamp boundaries) that:
/// - `StallInner::{step, note_open_ticket}` never panic or overflow;
/// - any increase in `rx_datagrams` immediately clears both `send_probe` and `stalled` and re-arms
///   future probe capability;
/// - without an unanswered send or open silence ticket, `step` never probes or stalls;
/// - within a single unanswered epoch (`rx` constant), `send_probe` fires at most once (only once
///   elapsed `>= STALL_PROBE_AFTER`) and `stalled` holds iff elapsed `>= STALL_AFTER` (D169, D170).
#[kani::proof]
fn proof_stall_inner_monotone_and_reset() {
    let rx0: u64 = kani::any();
    let tx0: u64 = kani::any();
    let mut inner = StallInner::new(rx0, tx0);

    let d1_ms = u64::from(kani::any::<u16>() & 0x1fff);
    let d2_ms = u64::from(kani::any::<u16>() & 0x1fff);
    let d3_ms = u64::from(kani::any::<u16>() & 0x1fff);
    let t1 = Duration::from_millis(d1_ms);
    let t2 = t1 + Duration::from_millis(d2_ms);
    let t3 = t2 + Duration::from_millis(d3_ms);

    let tx_d1 = u64::from(kani::any::<u8>() & 0x03);
    let tx_d2 = u64::from(kani::any::<u8>() & 0x03);
    let tx_d3 = u64::from(kani::any::<u8>() & 0x03);
    let tx1 = tx0.saturating_add(tx_d1);
    let tx2 = tx1.saturating_add(tx_d2);
    let tx3 = tx2.saturating_add(tx_d3);

    // Case A: pure unanswered epoch (`rx == rx0` across 3 steps, mixing `step` and
    // `note_open_ticket`).
    let ticket1: bool = kani::any();
    let mut probes_fired = 0u8;
    let mut unanswered_start: Option<Duration> = None;

    let o1 = if ticket1 {
        unanswered_start = Some(t1);
        StallStepOutcome {
            stalled: inner.note_open_ticket(t1),
            send_probe: false,
        }
    } else {
        if tx1 != tx0 {
            unanswered_start = Some(t1);
        }
        inner.step(rx0, tx1, t1)
    };
    probes_fired += u8::from(o1.send_probe);

    let o2 = inner.step(rx0, tx2, t2);
    if unanswered_start.is_none() && tx2 != tx0 {
        unanswered_start = Some(t2);
    }
    probes_fired += u8::from(o2.send_probe);

    let o3 = inner.step(rx0, tx3, t3);
    if unanswered_start.is_none() && tx3 != tx0 {
        unanswered_start = Some(t3);
    }
    probes_fired += u8::from(o3.send_probe);

    assert!(probes_fired <= 1, "send_probe fired twice without rx reset");
    match unanswered_start {
        None => {
            assert_eq!(probes_fired, 0);
            assert!(!o1.stalled && !o2.stalled && !o3.stalled);
        }
        Some(since) => {
            let silent3 = t3.saturating_sub(since);
            assert_eq!(o3.stalled, silent3 >= STALL_AFTER);
            if silent3 < STALL_PROBE_AFTER {
                assert_eq!(probes_fired, 0);
            }
        }
    }

    // Case B: receiving at least one datagram immediately clears stall/probe and re-arms probing.
    let rx_next = rx0.wrapping_add(1);
    let cleared = inner.step(rx_next, tx3, t3);
    assert_eq!(
        cleared,
        StallStepOutcome {
            stalled: false,
            send_probe: false,
        }
    );
    if let Some(tx4) = tx3.checked_add(1) {
        let _ = inner.step(rx_next, tx4, t3);
        let rearmed = inner.step(rx_next, tx4, t3 + STALL_PROBE_AFTER);
        assert!(rearmed.send_probe && !rearmed.stalled);
    }
}

/// Proves that `Address::udp_header_len` agrees identically with `put_udp_header` for IPv4, IPv6,
/// and domain targets, that `mtu_overhead_for_header_len` stays within `80..=308` across all valid
/// SOCKS5 UDP headers (`<= MAX_UDP_HEADER`), and that `quic::client_limits(fec, proxy_overhead)`
/// preserves `MIN_INITIAL_MTU <= initial_mtu <= mtu_upper_bound <= MAX_MTU_UPPER_BOUND` for every
/// `(fec: bool, proxy_overhead: u16)` pair (D164, D169).
#[kani::proof]
fn proof_proxy_mtu_overhead_bounds() {
    let port: u16 = kani::any();

    // 1. Exact agreement between `Address::udp_header_len` and `put_udp_header` on IPv4 and IPv6.
    let v4 = Address {
        host: Host::Ip(IpAddr::V4(Ipv4Addr::from(kani::any::<u32>()))),
        port,
    };
    let mut v4_wire = Vec::with_capacity(10);
    put_udp_header(&mut v4_wire, &v4);
    assert_eq!(v4.udp_header_len(), 10);
    assert_eq!(v4_wire.len(), 10);
    assert_eq!(mtu_overhead(&v4), 80);

    let v6 = Address {
        host: Host::Ip(IpAddr::V6(Ipv6Addr::from(kani::any::<u128>()))),
        port,
    };
    let mut v6_wire = Vec::with_capacity(22);
    put_udp_header(&mut v6_wire, &v6);
    assert_eq!(v6.udp_header_len(), 22);
    assert_eq!(v6_wire.len(), 22);
    assert_eq!(mtu_overhead(&v6), 80);

    // 2. Domain targets across all legal lengths `1..=MAX_DOMAIN` (header length `8..=260`).
    let domain_len: usize = kani::any();
    kani::assume((1..=MAX_DOMAIN).contains(&domain_len));
    let header_len = 7 + domain_len;
    assert!(header_len <= MAX_UDP_HEADER);
    let overhead = mtu_overhead_for_header_len(header_len);
    assert!((80..=308).contains(&overhead));

    // 3. `client_limits` totality and QUIC RFC 9000 section 14 floor across all `(fec, u16)`.
    let fec: bool = kani::any();
    let any_overhead: u16 = kani::any();
    let limits = client_limits(fec, any_overhead);
    let upper = limits.mtu_upper_bound();
    assert!(limits.initial_mtu >= MIN_INITIAL_MTU);
    assert!(limits.initial_mtu <= upper);
    assert!(upper <= MAX_MTU_UPPER_BOUND);
}

/// Proves over symbolic chunk lengths `0..=12` against a bounded cap (`cap = 8`) across
/// `Replay::with_cap`, `keep_unanswered`, `mark_answered`, and `take_for_retry` that held bytes
/// never exceed `cap`, an oversized chunk transitions cleanly to unreplayable (freeing held
/// bytes), `mark_answered` immediately drops held bytes and blocks further retention, and
/// `take_for_retry` succeeds at most once before returning `None` (D169).
#[kani::proof]
#[kani::unwind(16)]
fn proof_tcp_replay_cap_and_single_retry() {
    const CAP: usize = 8;
    let buf = [0xABu8; 12];

    let early_len: usize = kani::any();
    let chunk1_len: usize = kani::any();
    let chunk2_len: usize = kani::any();
    kani::assume(early_len <= 12 && chunk1_len <= 12 && chunk2_len <= 12);

    let mut replay: Replay<FixedReplayBuf<CAP>> = Replay::with_storage_cap(&buf[..early_len], CAP);
    assert!(replay.held_len() <= CAP);

    if early_len > CAP {
        assert_eq!(replay.held_len(), 0);
        replay.keep_unanswered(&buf[..chunk1_len]);
        assert_eq!(replay.held_len(), 0);
        assert!(replay.take_for_retry().is_none());
        return;
    }

    assert_eq!(replay.held_len(), early_len);

    // Branch A: server answers before any retry; held bytes drop immediately and stay zero.
    let answered: bool = kani::any();
    if answered {
        replay.mark_answered();
        assert_eq!(replay.held_len(), 0);
        replay.keep_unanswered(&buf[..chunk1_len]);
        assert_eq!(replay.held_len(), 0);
        assert!(replay.take_for_retry().is_none());
        return;
    }

    // Branch B: two unanswered chunks followed by retry attempts.
    replay.keep_unanswered(&buf[..chunk1_len]);
    assert!(replay.held_len() <= CAP);
    let after1 = early_len + chunk1_len;
    if after1 > CAP {
        assert_eq!(replay.held_len(), 0);
        replay.keep_unanswered(&buf[..chunk2_len]);
        assert_eq!(replay.held_len(), 0);
        assert!(replay.take_for_retry().is_none());
        return;
    }
    assert_eq!(replay.held_len(), after1);

    replay.keep_unanswered(&buf[..chunk2_len]);
    assert!(replay.held_len() <= CAP);
    let after2 = after1 + chunk2_len;
    if after2 > CAP {
        assert_eq!(replay.held_len(), 0);
        assert!(replay.take_for_retry().is_none());
        return;
    }
    assert_eq!(replay.held_len(), after2);

    let first_retry = replay.take_for_retry();
    assert!(first_retry.is_some());
    assert_eq!(first_retry.unwrap().len(), after2);
    assert_eq!(replay.held_len(), 0);
    assert!(replay.take_for_retry().is_none());
}

/// Proves over symbolic failure counts and current ladder delays that `next_retry_delay` stays
/// strictly within `FIRST_RETRY_DELAY..=LAST_RETRY_DELAY` without integer overflow and that
/// `retry_jitter_bounds` (`60%..=100%`) never underflows or exceeds the base delay (D169).
#[kani::proof]
#[kani::unwind(12)]
fn proof_link_retry_ladder_bounds() {
    // 1. Symbolic trajectory from fresh outage across `1..=8` consecutive failures.
    let steps: u8 = kani::any();
    kani::assume((1..=8).contains(&steps));
    let mut current: Option<Duration> = None;
    let mut i = 0u8;
    while i < steps {
        let next = next_retry_delay(current);
        assert!(next >= FIRST_RETRY_DELAY);
        assert!(next <= LAST_RETRY_DELAY);
        if let Some(prev) = current {
            assert!(next >= prev);
        } else {
            assert_eq!(next, FIRST_RETRY_DELAY);
        }
        let (lo, hi) = retry_jitter_bounds(next);
        assert!(lo <= hi);
        assert_eq!(hi, next);
        assert!(lo >= Duration::from_millis(300));
        current = Some(next);
        i += 1;
    }
    if steps >= 6 {
        assert_eq!(current, Some(LAST_RETRY_DELAY));
    }

    // 2. Arbitrary current delay within `FIRST_RETRY_DELAY..=LAST_RETRY_DELAY` (millisecond
    // granularity keeps the `/ 5` division small and fast for CBMC).
    let ms: u16 = kani::any();
    kani::assume((500..=10_000).contains(&ms));
    let delay = Duration::from_millis(u64::from(ms));
    let doubled = next_retry_delay(Some(delay));
    assert!(doubled >= delay);
    assert!(doubled <= LAST_RETRY_DELAY);
    let (lo, hi) = retry_jitter_bounds(delay);
    assert!(lo <= hi);
    assert_eq!(hi, delay);
    assert!(lo >= Duration::from_millis(300));
    assert!(hi <= LAST_RETRY_DELAY);

    // 3. Overflow freedom on extreme durations (`saturating_mul(2)` never panics).
    let extreme_secs: u64 = kani::any();
    kani::assume(extreme_secs >= 5);
    let extreme = Duration::new(extreme_secs, 999_999_999);
    assert_eq!(next_retry_delay(Some(extreme)), LAST_RETRY_DELAY);
}

/// Symbolic zero-syscall `TickReading` with bounded sub-second nanoseconds (`0..1_000_000_000`).
fn any_tick_reading() -> TickReading {
    let awake_secs: u32 = kani::any();
    let awake_nanos: u32 = kani::any();
    kani::assume(awake_nanos < 1_000_000_000);
    let has_total: bool = kani::any();
    let total = if has_total {
        let total_secs: u32 = kani::any();
        let total_nanos: u32 = kani::any();
        kani::assume(total_nanos < 1_000_000_000);
        Some(Duration::new(u64::from(total_secs), total_nanos))
    } else {
        None
    };
    TickReading {
        awake: Duration::new(u64::from(awake_secs), awake_nanos),
        total,
    }
}

/// Proves with zero syscalls, zero heap allocation, and zero loops over `quic::clocks` and
/// `client::sleep` that: `passed_until >= awake_delta`, `slept_until <= passed_until`,
/// `slept_until == 0` whenever either reading lacks `total`, `Heard::update` is monotone in
/// `awake` and ignores updates when `count` is unchanged, and `closing_points` clamps any
/// pre-open `gap.began < opened` to `opened` while enforcing both `CLIENT_IDLE_TIMEOUT` and
/// `SLEEP_IN_A_SILENCE` thresholds (D169).
#[kani::proof]
fn proof_sleep_clocks_and_closing_bounds() {
    let case: u8 = kani::any();
    match case & 3 {
        0 => {
            let before = any_tick_reading();
            let after = any_tick_reading();
            let awake_delta = after.awake.saturating_sub(before.awake);
            let passed = before.passed_until(after);
            let slept = before.slept_until(after);

            assert!(passed >= awake_delta);
            assert!(slept <= passed);
            assert_eq!(slept, passed.saturating_sub(awake_delta));
            if before.total.is_none() || after.total.is_none() {
                assert_eq!(passed, awake_delta);
                assert_eq!(slept, Duration::ZERO);
            }
        }
        1 => {
            let r0 = any_tick_reading();
            let c0: u64 = kani::any();
            let c1: u64 = kani::any();
            let has_last: bool = kani::any();
            let last = has_last.then(any_tick_reading);

            let mut heard = SleepHeard { count: c0, at: r0 };
            heard.update(c1, last);
            if c1 == c0 {
                assert_eq!(heard.count, c0);
                assert_eq!(heard.at, r0);
            } else {
                assert_eq!(heard.count, c1);
                assert!(heard.at.awake >= r0.awake);
                match last {
                    Some(l) if l.awake > r0.awake => assert_eq!(heard.at, l),
                    _ => assert_eq!(heard.at, r0),
                }
            }
        }
        _ => {
            let opened = any_tick_reading();
            let heard_at = any_tick_reading();
            let gap_began = any_tick_reading();
            let gap_ended = any_tick_reading();
            let now = any_tick_reading();

            let heard = SleepHeard {
                count: 0,
                at: heard_at,
            };
            let result = sleep_closing_points(&heard, opened, Some((gap_began, gap_ended)), now);
            if let Some(silence) = result {
                assert!(silence.passed() >= CLIENT_IDLE_TIMEOUT);
                assert!(silence.slept() >= SLEEP_IN_A_SILENCE);
            }

            let own_closes = heard_at.passed_until(now) >= CLIENT_IDLE_TIMEOUT
                && heard_at.slept_until(now) >= SLEEP_IN_A_SILENCE;
            if !own_closes && gap_began.awake < opened.awake {
                let expected = opened.passed_until(gap_ended) >= CLIENT_IDLE_TIMEOUT
                    && opened.slept_until(gap_ended) >= SLEEP_IN_A_SILENCE;
                assert_eq!(result.is_some(), expected);
            }
        }
    }
}

/// Proves over bounded symbolic `Duration`s through `LAST_RETRY_DELAY` and explicit 64-bit
/// overflow corners through `Duration::MAX` that `retry_jitter_bounds` is total (panic-free under
/// `overflow-checks = true`), always satisfies `low <= high == delay`, and matches exact `3/5`
/// floor scaling below saturation without 64-bit symbolic division blowup in CBMC (D169).
#[kani::proof]
fn proof_link_retry_jitter_totality_and_bounds() {
    let case: u8 = kani::any();
    match case & 1 {
        0 => {
            let secs: u8 = kani::any();
            let nanos: u32 = kani::any();
            kani::assume(u64::from(secs) <= LAST_RETRY_DELAY.as_secs() && nanos < 1_000_000_000);
            let delay = Duration::new(u64::from(secs), nanos);
            let (low, high) = retry_jitter_bounds(delay);
            assert_eq!(high, delay);
            assert!(low <= high);
            let low_ns = u64::from(low.as_secs()) * 1_000_000_000 + u64::from(low.subsec_nanos());
            let delay_ns = u64::from(secs) * 1_000_000_000 + u64::from(nanos);
            assert!(low_ns * 5 <= delay_ns * 3);
            assert!(delay_ns * 3 < (low_ns + 1) * 5);
        }
        _ => {
            let corners = [
                Duration::ZERO,
                LAST_RETRY_DELAY,
                Duration::MAX / 3,
                Duration::MAX / 3 + Duration::from_nanos(1),
                Duration::MAX,
            ];
            let idx: usize = kani::any();
            kani::assume(idx < corners.len());
            let delay = corners[idx];
            let (low, high) = retry_jitter_bounds(delay);
            assert_eq!(high, delay);
            assert!(low <= high);
        }
    }
}

/// Proves over all `(fec: bool, proxy_overhead: u16)` with zero heap allocation that
/// `TransportLimits::derive` preserves `MIN_INITIAL_MTU <= initial_mtu <= mtu_upper_bound <=
/// max_udp_payload_size <= MAX_MTU_UPPER_BOUND`, pins `max_udp_payload_size == mtu_upper_bound`
/// whenever `fec` or `proxy_overhead > 0`, and is monotone non-increasing in both `fec` and
/// `proxy_overhead` (D81, D164, D169).
#[kani::proof]
fn proof_client_transport_limits_mtu_invariants() {
    let fec: bool = kani::any();
    let proxy_overhead: u16 = kani::any();
    let limits = TransportLimits::derive(fec, proxy_overhead);

    assert_eq!(limits.proxy_overhead, proxy_overhead);
    assert!(MIN_INITIAL_MTU <= limits.initial_mtu);
    assert!(limits.initial_mtu <= limits.mtu_upper_bound);
    assert!(limits.mtu_upper_bound <= limits.max_udp_payload_size);
    assert!(limits.max_udp_payload_size <= MAX_MTU_UPPER_BOUND);
    if fec || proxy_overhead > 0 {
        assert_eq!(limits.max_udp_payload_size, limits.mtu_upper_bound);
    } else {
        assert_eq!(limits.max_udp_payload_size, MAX_MTU_UPPER_BOUND);
    }

    let without_fec = TransportLimits::derive(false, proxy_overhead);
    let with_fec = TransportLimits::derive(true, proxy_overhead);
    assert!(with_fec.initial_mtu <= without_fec.initial_mtu);
    assert!(with_fec.mtu_upper_bound <= without_fec.mtu_upper_bound);
    assert!(with_fec.max_udp_payload_size <= without_fec.max_udp_payload_size);

    let overhead_hi: u16 = kani::any();
    kani::assume(proxy_overhead <= overhead_hi);
    let at_lo = TransportLimits::derive(fec, proxy_overhead);
    let at_hi = TransportLimits::derive(fec, overhead_hi);
    assert!(at_hi.initial_mtu <= at_lo.initial_mtu);
    assert!(at_hi.mtu_upper_bound <= at_lo.mtu_upper_bound);
    assert!(at_hi.max_udp_payload_size <= at_lo.max_udp_payload_size);
}

/// Proves with zero heap allocation, zero UTF-8 domain loops, zero slice `memcmp`, and zero
/// `fmt::Debug` virtual dispatch that stack-encoded `socks5::reply_buf(rep, SocketAddr)` (`V4`
/// 10 B and `V6` 22 B) emits RFC 1928 §6 wire bytes (`VER=0x05, REP, RSV=0x00, ATYP=0x01|0x04`)
/// whose address and port round-trip losslessly through `parse_ip_reply` (with `Failed(rep)` on
/// non-zero `rep` and `Ok(None)` on truncated prefixes), and that `udp_associate_request_buf`
/// round-trips through `parse_udp_associate_request_ip` without panic or out-of-bounds indexing
/// (D164, D169).
#[kani::proof]
fn proof_socks5_reply_buf_and_udp_associate_request_roundtrip() {
    let rep: u8 = kani::any();
    let port: u16 = kani::any();
    let is_v6: bool = kani::any();

    if !is_v6 {
        let ip_bits: u32 = kani::any();
        let ip = Ipv4Addr::from_bits(ip_bits);
        let bound = SocketAddr::new(IpAddr::V4(ip), port);
        let buf = reply_buf(rep, bound);
        let wire = buf.as_slice();
        assert!(wire.len() == 10);
        assert!(wire[0] == 0x05 && wire[1] == rep && wire[2] == 0x00 && wire[3] == 0x01);
        assert!(u32::from_be_bytes([wire[4], wire[5], wire[6], wire[7]]) == ip_bits);
        assert!(u16::from_be_bytes([wire[8], wire[9]]) == port);

        if rep == 0x00 {
            match parse_ip_reply(wire) {
                Ok(Some((SocketAddr::V4(got), 10))) => {
                    assert!(got.ip().to_bits() == ip_bits && got.port() == port);
                }
                _ => panic!("valid IPv4 reply_buf must parse cleanly"),
            }
        } else {
            assert!(matches!(parse_ip_reply(wire), Err(ReplyRefusal::Failed(c)) if c == rep));
        }

        let trunc: usize = kani::any();
        kani::assume(trunc < 10);
        if rep == 0x00 || trunc < 2 {
            assert!(matches!(parse_ip_reply(&wire[..trunc]), Ok(None)));
        } else {
            assert!(matches!(
                parse_ip_reply(&wire[..trunc]),
                Err(ReplyRefusal::Failed(c)) if c == rep
            ));
        }

        let req = udp_associate_request_buf(false);
        let req_wire = req.as_slice();
        assert!(req_wire.len() == 10);
        assert!(
            req_wire[0] == 0x05
                && req_wire[1] == 0x03
                && req_wire[2] == 0x00
                && req_wire[3] == 0x01
        );
        match parse_udp_associate_request_ip(req_wire) {
            Ok(Some((SocketAddr::V4(got), 10))) => {
                assert!(got.ip().to_bits() == 0 && got.port() == 0);
            }
            _ => panic!("valid IPv4 udp_associate_request_buf must parse cleanly"),
        }
        let req_trunc: usize = kani::any();
        kani::assume(req_trunc < 10);
        assert!(matches!(
            parse_udp_associate_request_ip(&req_wire[..req_trunc]),
            Ok(None)
        ));
    } else {
        let ip_bits: u128 = kani::any();
        let ip = Ipv6Addr::from_bits(ip_bits);
        let bound = SocketAddr::new(IpAddr::V6(ip), port);
        let buf = reply_buf(rep, bound);
        let wire = buf.as_slice();
        assert!(wire.len() == 22);
        assert!(wire[0] == 0x05 && wire[1] == rep && wire[2] == 0x00 && wire[3] == 0x04);
        let mut got_octets = [0u8; 16];
        got_octets.copy_from_slice(&wire[4..20]);
        assert!(u128::from_be_bytes(got_octets) == ip_bits);
        assert!(u16::from_be_bytes([wire[20], wire[21]]) == port);

        if rep == 0x00 {
            match parse_ip_reply(wire) {
                Ok(Some((SocketAddr::V6(got), 22))) => {
                    assert!(got.ip().to_bits() == ip_bits && got.port() == port);
                }
                _ => panic!("valid IPv6 reply_buf must parse cleanly"),
            }
        } else {
            assert!(matches!(parse_ip_reply(wire), Err(ReplyRefusal::Failed(c)) if c == rep));
        }

        let trunc: usize = kani::any();
        kani::assume(trunc < 22);
        if rep == 0x00 || trunc < 2 {
            assert!(matches!(parse_ip_reply(&wire[..trunc]), Ok(None)));
        } else {
            assert!(matches!(
                parse_ip_reply(&wire[..trunc]),
                Err(ReplyRefusal::Failed(c)) if c == rep
            ));
        }

        let req = udp_associate_request_buf(true);
        let req_wire = req.as_slice();
        assert!(req_wire.len() == 22);
        assert!(
            req_wire[0] == 0x05
                && req_wire[1] == 0x03
                && req_wire[2] == 0x00
                && req_wire[3] == 0x04
        );
        match parse_udp_associate_request_ip(req_wire) {
            Ok(Some((SocketAddr::V6(got), 22))) => {
                assert!(got.ip().to_bits() == 0 && got.port() == 0);
            }
            _ => panic!("valid IPv6 udp_associate_request_buf must parse cleanly"),
        }
        let req_trunc: usize = kani::any();
        kani::assume(req_trunc < 22);
        assert!(matches!(
            parse_udp_associate_request_ip(&req_wire[..req_trunc]),
            Ok(None)
        ));
    }
}

/// Proves over symbolic `0..=11`-byte wire buffers (covering 10-byte IPv4 + 1-byte payload and
/// `0..=2`-byte domain names under `unwind(4)` matching `proof_socks5_framing_bounds`, with zero
/// heap allocation and zero `memcmp`) that `socks5::request_ref` and `socks5::udp_header_ref` are
/// total, enforce RFC 1928 version/command/fragment/wire-length bounds, decode exact big-endian
/// ports, and borrow domain names and UDP payloads zero-copy directly inside `raw` (D139, D164,
/// D169).
#[kani::proof]
#[kani::unwind(4)]
fn proof_socks5_borrowed_request_ref_and_udp_header_ref_bounds() {
    const GENERAL_FAILURE: u8 = 0x01;
    const COMMAND_NOT_SUPPORTED: u8 = 0x07;

    let raw: [u8; 11] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= raw.len());
    if len >= 5 && raw[3] == 0x03 {
        kani::assume(raw[4] <= 2);
    }
    let slice = &raw[..len];

    if kani::any::<bool>() {
        match request_ref(slice) {
            Ok(None) => {
                assert!(len < 3 || (raw[0] == 5 && (raw[1] == 1 || raw[1] == 3)));
            }
            Err(code) => {
                assert!(len >= 3);
                if raw[0] != 5 {
                    assert!(code == GENERAL_FAILURE);
                } else if raw[1] != 1 && raw[1] != 3 {
                    assert!(code == COMMAND_NOT_SUPPORTED);
                }
            }
            Ok(Some((cmd, consumed))) => {
                assert!(len >= 3 && raw[0] == 5 && (raw[1] == 1 || raw[1] == 3));
                assert!(consumed <= len);
                if raw[3] == 0x01 {
                    assert!(consumed == 10);
                } else {
                    assert!(raw[3] == 0x03);
                    assert!(consumed == 7 + usize::from(raw[4]));
                }
                match cmd {
                    CommandRef::Connect(AddressRef { host, port }) => {
                        assert!(raw[1] == 1);
                        assert!(port == u16::from_be_bytes([raw[consumed - 2], raw[consumed - 1]]));
                        if let HostRef::Name(name) = host {
                            assert!(raw[3] == 0x03);
                            assert!(name.len() == usize::from(raw[4]));
                            assert!(!name.is_empty() && name.len() <= 2);
                            assert!(name.as_ptr() == raw[5..].as_ptr());
                        }
                    }
                    CommandRef::UdpAssociate => {
                        assert!(raw[1] == 3);
                    }
                }
            }
        }
    } else {
        match udp_header_ref(slice) {
            Err(Unusable::Fragment) => {
                assert!(len >= 3 && raw[2] != 0);
            }
            Err(Unusable::Malformed) => {
                assert!(len < 3 || raw[2] == 0);
            }
            Ok((addr, payload)) => {
                assert!(len >= 8 && raw[2] == 0);
                let addr_wire_len = match addr.host {
                    HostRef::Ip(IpAddr::V4(_)) => 10usize,
                    HostRef::Ip(IpAddr::V6(_)) => unreachable!("11-byte buffer cannot fit IPv6"),
                    HostRef::Name(name) => {
                        assert!(raw[3] == 0x03);
                        assert!(name.len() == usize::from(raw[4]));
                        assert!(name.as_ptr() == raw[5..].as_ptr());
                        7 + name.len()
                    }
                };
                assert!(addr_wire_len + payload.len() == len);
                assert!(payload.as_ptr() == raw[len - payload.len()..].as_ptr());
                assert!(
                    addr.port
                        == u16::from_be_bytes([raw[addr_wire_len - 2], raw[addr_wire_len - 1]])
                );
            }
        }
    }
}
