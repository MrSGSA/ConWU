use anyhow::{Result, ensure};
use conwutun::{
    channel::{BUFFER, Channel, Pair},
    wire::*,
};
use rand::{Rng, SeedableRng, rngs::StdRng};

fn record(end: &mut Channel, seq: u32) -> Result<Vec<u8>> {
    let mut b = [0; BUFFER];
    let n = end.seal(Packet::system(Kind::Challenge, seq, &[0x57; 16]), &mut b)?;
    Ok(b[..n].to_vec())
}
fn send_close(ends: &mut [Channel; 2]) -> Result<()> {
    let mut out = [0; BUFFER];
    let n = ends[0].close(&mut out)?;
    if n != 0 {
        ends[1].receive(&out[..n], |_| panic!("extra record"))?;
    }
    ends[1].finish()
}
#[test]
fn every_bit_and_truncation_fails_before_delivery() -> Result<()> {
    for profile in Profile::ALL {
        let mut pair = Pair::lab(profile)?;
        let n = record(&mut pair.ends[0], 5)?.len();
        for i in 0..9 * n {
            // A fatal stream error consumes the context. Always create fresh keys.
            let mut pair = Pair::lab(profile)?;
            let mut b = record(&mut pair.ends[0], 5)?;
            assert_eq!(b.len(), n);
            if i < 8 * n {
                b[i / 8] ^= 1 << (i % 8);
            } else {
                b.truncate(i - 8 * n);
            }
            let mut delivered = 0;
            let rx = &mut pair.ends[1];
            let result = rx.receive(&b, |_| {
                delivered += 1;
                Ok(())
            });
            assert_eq!(delivered, 0, "{profile:?} index={i}");
            assert!(
                result.is_err() || b.is_empty() || rx.finish().is_err(),
                "{profile:?} index={i}"
            );
        }
        println!(
            "{profile:?}: {} single-bit changes + {n} truncations rejected",
            8 * n
        );
    }
    Ok(())
}
#[test]
fn deterministic_random_stream_chunks_and_glue() -> Result<()> {
    for profile in [Profile::TF, Profile::TS] {
        let mut pair = Pair::lab(profile)?;
        let mut joined = Vec::new();
        for seq in 0..5000 {
            joined.extend_from_slice(&record(&mut pair.ends[0], seq)?);
        }
        let mut rng = StdRng::seed_from_u64(16301);
        let mut at = 0;
        let mut seq = 0;
        while at < joined.len() {
            let n = if at < 200 { 1 } else { rng.gen_range(1..=8192) };
            let end = joined.len().min(at + n);
            pair.ends[1].receive(&joined[at..end], |p| {
                ensure!(p == Packet::system(Kind::Challenge, seq, &[0x57; 16]));
                seq += 1;
                Ok(())
            })?;
            at = end;
        }
        assert_eq!(seq, 5000);
        send_close(&mut pair.ends)?;
    }
    Ok(())
}
#[test]
fn tls_multiple_frames_in_one_plaintext_and_partial_eof() -> Result<()> {
    let mut buf = [0; 1024];
    let mut n = 0;
    for i in 0..30 {
        n += tls_prefix(Packet::system(Kind::Echo, i, &[42; 16]), &mut buf[n..])?;
    }
    for k in 1..n {
        let mut frames = Frames::new(Profile::TS)?;
        let mut seen = 0;
        frames.feed(&buf[..k], |b| {
            ensure!(Packet::decode(b)?.seq == seen);
            seen += 1;
            Ok(())
        })?;
        assert_eq!(frames.finish().is_ok(), k % 30 == 0);
        frames.feed(&buf[k..n], |b| {
            ensure!(Packet::decode(b)?.seq == seen);
            seen += 1;
            Ok(())
        })?;
        assert_eq!(seen, 30);
        frames.finish()?;
    }
    Ok(())
}
#[test]
fn holes_late_reordering_replay_and_forged_high_water() -> Result<()> {
    for p in [Profile::DFast, Profile::DStealth] {
        let mut pair = Pair::lab(p)?;
        let [tx, rx] = &mut pair.ends;
        let a = record(tx, 0)?;
        let b = record(tx, 1)?;
        let c = record(tx, 2)?;
        let mut forged = a.clone();
        forged[4..8].copy_from_slice(&1_000_000u32.to_be_bytes());
        assert!(rx.receive(&forged, |_| panic!()).is_err());
        let mut seen = vec![];
        for wire in [&b, &c, &a] {
            rx.receive(wire, |q| {
                seen.push(q.seq);
                Ok(())
            })?;
            assert!(rx.receive(wire, |_| panic!()).is_err());
        }
        assert_eq!(seen, [1, 2, 0]);
        let outside = record(tx, 3)?;
        let inside = record(tx, 4)?;
        for i in 5..1027 {
            record(tx, i)?;
        }
        rx.receive(&record(tx, 1027)?, |_| Ok(()))?;
        assert!(rx.receive(&outside, |_| panic!()).is_err());
        rx.receive(&inside, |_| Ok(()))?;
    }
    for p in [Profile::TF, Profile::TS] {
        let mut pair = Pair::lab(p)?;
        let [tx, rx] = &mut pair.ends;
        let a = record(tx, 0)?;
        let b = record(tx, 1)?;
        assert!(rx.receive(&b, |_| panic!()).is_err());
        assert!(rx.receive(&a, |_| panic!()).is_err());
    }
    Ok(())
}
#[test]
fn window_matches_reference_at_word_and_page_edges() -> Result<()> {
    let mut win = Window::default();
    let mut accepted = std::collections::BTreeSet::new();
    let mut rng = StdRng::seed_from_u64(16302);
    for _ in 0..20_000 {
        let high = accepted.last().copied().unwrap_or(0u32);
        let n = if rng.gen_bool(0.1) {
            high + rng.gen_range(0..=1100)
        } else {
            high.saturating_sub(rng.gen_range(0..=1100))
        };
        let ok = high.saturating_sub(n) < 1024 && !accepted.contains(&n);
        assert_eq!(win.mark(n).is_ok(), ok);
        if ok {
            accepted.insert(n);
        }
    }
    Ok(())
}
#[test]
fn mtu_limits_key_age_and_no_partial_datagram() -> Result<()> {
    for (p, v4, v6, video) in [
        (Profile::DFast, 1196, 1176, 1088),
        (Profile::DStealth, 1168, 1148, 1072),
        (Profile::TF, 1192, 1172, 1088),
        (Profile::TS, 1192, 1172, 1088),
    ] {
        assert_eq!(p.payload_cap(1280, false), v4);
        assert_eq!(p.payload_cap(1280, true), v6);
        assert_eq!(p.suggested_video(1280, true), video);
        let mut pair = Pair::lab(p)?;
        let tx = &mut pair.ends[0];
        tx.set_budget(1280, true)?;
        let mut ip = [0; 1280];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&1280u16.to_be_bytes());
        let packet = Packet {
            kind: Kind::Data,
            class: Class::Other,
            flow: 1,
            seq: 0,
            tick: 0,
            body: &ip,
        };
        assert_eq!(tx.seal(packet, &mut [0; BUFFER]).is_err(), p.datagram());
        assert!(!tx.check_age(5 * KEY_HOUR_US)?);
        assert!(tx.check_age(6 * KEY_HOUR_US)?);
        assert!(tx.check_age(8 * KEY_HOUR_US).is_err());
        assert!(record(tx, 7).is_err());
    }
    Ok(())
}
#[test]
fn malformed_control_headers_and_report_are_rejected() -> Result<()> {
    let mut b = [0; 64];
    let n = Packet::system(Kind::Echo, 0, &[0; 16]).encode(&mut b)?;
    for (i, x) in [(0, 0x31), (0, 0xd0), (1, 1), (3, 4)] {
        let mut tmp = b;
        tmp[i] = x;
        assert!(Packet::decode(&tmp[..n]).is_err());
    }
    let mut r = [0; 32];
    assert!(Packet::system(Kind::Report, 0, &r).validate().is_err());
    r[..4].copy_from_slice(&100_000u32.to_be_bytes());
    Packet::system(Kind::Report, 0, &r).validate()?;
    r[31] = 4;
    assert!(Packet::system(Kind::Report, 0, &r).validate().is_err());
    Ok(())
}

#[test]
fn half_close_is_final_for_reads_including_truncated_eof() -> Result<()> {
    for profile in [Profile::TF, Profile::TS] {
        let mut pair = Pair::lab(profile)?;
        let bytes = record(&mut pair.ends[0], 7)?;
        pair.ends[1].receive(&bytes[..3], |_| panic!())?;
        assert!(pair.ends[1].finish().is_err());
        assert!(pair.ends[1].receive(&bytes[3..], |_| panic!()).is_err());

        let mut pair = Pair::lab(profile)?;
        send_close(&mut pair.ends)?;
        pair.ends[1].finish()?;
        assert!(pair.ends[1].receive(&bytes, |_| panic!()).is_err());
        let reverse = record(&mut pair.ends[1], 8)?;
        let mut count = 0;
        pair.ends[0].receive(&reverse, |p| {
            ensure!(p.seq == 8);
            count += 1;
            Ok(())
        })?;
        assert_eq!(count, 1);
    }
    Ok(())
}
