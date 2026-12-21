use super::*;
use crate::{engine::checksum, wire::Class};

fn parse(opts: &str) -> Result<Config> {
    Config::parse(opts.split_whitespace().map(str::to_string))
}
const CLIENT: &str = "client --local 192.168.5.2:41111 --peer 192.168.5.1:41111 --profile d-fast";
const SERVER: &str = "server --local 192.168.5.1:41111 --peer 192.168.5.2:41111 --profile d-fast";
#[test]
fn offline_retry_uses_coordinator_phase_and_is_bounded() {
    for seconds in 0..18 {
        assert_eq!(standby_ticks(seconds * 1_000_000) + 10 * seconds, 200);
    }
    for t in [
        0,
        500_000,
        2_000_000,
        17_999_999,
        18_000_000,
        34_500_000,
        u64::MAX,
    ] {
        let wait = standby_ticks(t);
        assert!((20..=220).contains(&wait));
        assert!((t % 20_000_000 + wait * 100_000) % 20_000_000 < 100_000);
    }
    let r = Runtime::default();
    assert_eq!(r.retry_ticks(false), 30);
    assert_eq!(r.retry_ticks(true), 150);
}

#[test]
fn authorization_scope_and_stable_adapter() {
    let c = parse(CLIENT).unwrap();
    let s = parse(SERVER).unwrap();
    assert_eq!(c.scope(), s.scope());
    assert_eq!(c.required(), 1364);
    assert_ne!(c.adapter(), s.adapter());
    for arg in [
        "--base 48289",
        "--vip 10.233.0.77",
        "--pacing-mbps 55",
        "--probe",
    ] {
        let changed = parse(&format!("{SERVER} {arg}")).unwrap();
        assert_ne!(c.scope(), changed.scope());
    }
    for mode in ["d-fast", "d-stealth", "udp"] {
        let changed = parse(&SERVER.replace("d-fast", mode)).unwrap();
        assert_eq!(s.adapter(), changed.adapter());
        assert_eq!(s.scope() == changed.scope(), mode == "d-fast");
    }
    for arg in [
        "--vip 10.233.0.1",
        "--path-mtu 1200",
        "--vip 10.0.0.1 --peer-vip 192.168.5.2",
        "--peer-vip 0.0.0.0",
        "--profile udp",
        "--base 47990",
        "--pacing-mbps 0",
        "--key secret",
    ] {
        assert!(parse(&format!("{CLIENT} {arg}")).is_err(), "{arg}");
    }
    assert!(parse(&CLIENT.replace("d-fast", "tcp")).is_err());
    assert!(parse(&CLIENT.replace("192.168.5.1", "1.1.1.1")).is_err());
}
#[test]
fn refused_plans_are_terminal_even_with_context() {
    for r in [
        Refusal::Diagnosis("large_pool_multi_ip".into()),
        Refusal::Exhausted,
        Refusal::Role,
    ] {
        assert!(terminal(&anyhow::Error::new(r).context("peer connection")));
    }
    assert!(!terminal(&anyhow::anyhow!("temporary disconnection")));
}
fn frame(c: &Config, tcp: bool, port: u16, out: bool) -> Vec<u8> {
    let mut body = vec![0; 40];
    body[0] = 0x45;
    body[3] = 40;
    body[8] = 64;
    body[9] = if tcp { 6 } else { 17 };
    let (src, dst, sp, dp) = if out {
        (c.vip, c.other, 44444u16, port)
    } else {
        (c.other, c.vip, port, 44444u16)
    };
    body[12..16].copy_from_slice(&src.octets());
    body[16..20].copy_from_slice(&dst.octets());
    body[20..22].copy_from_slice(&sp.to_be_bytes());
    body[22..24].copy_from_slice(&dp.to_be_bytes());
    if tcp {
        body[32] = 0x50
    } else {
        body[25] = 20
    }
    let sum = checksum(&body[..20]);
    body[10..12].copy_from_slice(&sum.to_be_bytes());
    body
}
#[test]
fn only_sunshine_host_ports_in_the_right_direction_and_pair() {
    for base in [47989u16, 48289] {
        let c = parse(&format!("{CLIENT} --base {base}")).unwrap();
        let s = parse(&format!("{SERVER} --base {base}")).unwrap();
        for direction in [false, true] {
            for (tcp, port, want) in [
                (
                    false,
                    base + 9,
                    if direction {
                        Class::Interactive
                    } else {
                        Class::Video
                    },
                ),
                (false, base + 10, Class::Interactive),
                (
                    false,
                    base + 11,
                    if direction {
                        Class::Interactive
                    } else {
                        Class::Audio
                    },
                ),
                (true, base - 5, Class::Other),
                (true, base, Class::Other),
                (true, base + 21, Class::Other),
            ] {
                let b = frame(&c, tcp, port, direction);
                assert_eq!(c.classify(&b, direction).unwrap(), want);
                assert_eq!(s.classify(&b, !direction).unwrap(), want);
                assert!(s.classify(&b, direction).is_err());
                for cut in 0..b.len() {
                    assert!(c.classify(&b[..cut], direction).is_err())
                }
                let mut bad = b.clone();
                bad[6] = 0x20;
                bad[10..12].fill(0);
                let sum = checksum(&bad[..20]);
                bad[10..12].copy_from_slice(&sum.to_be_bytes());
                assert!(c.classify(&bad, direction).is_err());
            }
            for port in [47990, 48290, 80, 443, 53, 0, base + 12] {
                for tcp in [false, true] {
                    let b = frame(&c, tcp, port, direction);
                    assert!(c.classify(&b, direction).is_err());
                    assert!(s.classify(&b, !direction).is_err());
                }
            }
        }
    }
}
