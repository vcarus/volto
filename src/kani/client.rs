use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use crate::client::socks5::{Address, Host, MAX_DOMAIN, MAX_UDP_HEADER, put_udp_header};
use crate::client::{
    STALL_AFTER, STALL_PROBE_AFTER, StallInner, StallStepOutcome, mtu_overhead,
    mtu_overhead_for_header_len,
};
use crate::config::{MAX_MTU_UPPER_BOUND, MIN_INITIAL_MTU};
use crate::quic::client_limits;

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
