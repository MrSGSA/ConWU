use anyhow::Result;
use conwutun::{
    channel::{BUFFER, Pair},
    redundancy::{CopyBudget, Gate, Policy, Repeater},
    schedule::Pacer,
    wire::*,
};

fn question(seq: u32) -> Packet<'static> {
    Packet::system(Kind::Challenge, seq, &[7; 16])
}
#[test]
fn two_authenticated_physical_records_one_logical_action() -> Result<()> {
    for profile in [Profile::DFast, Profile::DStealth] {
        for reverse in [false, true] {
            let mut pair = Pair::lab(profile)?;
            let path = pair.ready.pid();
            let [tx, rx] = &mut pair.ends;
            let mut copies = Repeater::new(path, Policy::paired(1500)?);
            let mut gate = Gate::default();
            let mut pacer = Pacer::new(0, 60_000_000, 250);
            let (mut a, mut b) = ([0; BUFFER], [0; BUFFER]);
            let mut ip = [0u8; 92];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&92u16.to_be_bytes());
            for p in [
                question(8),
                Packet {
                    kind: Kind::Data,
                    class: Class::Interactive,
                    seq: 8,
                    flow: 4,
                    tick: 5,
                    body: &ip,
                },
            ] {
                let at = p.flow as u64 * 2000;
                let n = tx.seal(p, &mut a)?;
                copies.submitted(at, at + 5000, p)?;
                assert_eq!(
                    copies.take_due(at + 1499, path, tx, &mut pacer, false, &mut b)?,
                    None
                );
                let m = copies
                    .take_due(at + 1500, path, tx, &mut pacer, false, &mut b)?
                    .unwrap();
                assert_eq!(m, n);
                assert_ne!(&a[4..8], &b[4..8]);
                let mut both = [&a[..n], &b[..n]];
                if reverse {
                    both.reverse();
                }
                let mut count = 0;
                for pkt in both {
                    rx.receive(pkt, |q| {
                        assert_eq!(q, p);
                        count += usize::from(gate.first(q)?);
                        Ok(())
                    })?;
                }
                assert_eq!(count, 1);
                assert!(rx.receive(&a[..n], |_| panic!()).is_err());
            }
            assert_eq!(gate.duplicate(), 2);
            assert_eq!(copies.held(), 0);
        }
    }
    Ok(())
}
#[test]
fn no_second_copy_on_retired_saturated_or_expired_path() -> Result<()> {
    let mut pair = Pair::lab(Profile::DFast)?;
    let mut pacer = Pacer::new(0, 60_000_000, 250);
    let id = pair.ready.pid();
    let mut copies = Repeater::new(id, Policy::paired(1000)?);
    let mut out = [0; BUFFER];
    assert!(Policy::paired(999).is_err() && Policy::paired(2001).is_err());
    assert!(Policy::default().due(0, Class::Interactive).is_none());
    for c in [Class::Other, Class::Video, Class::Audio] {
        assert!(Policy::paired(1000)?.due(0, c).is_none());
    }
    for i in 0..65 {
        copies.submitted(0, 10000, question(i))?;
    }
    assert_eq!((copies.held(), copies.counters().queue_full), (64, 1));
    assert_eq!(
        copies.take_due(
            1000,
            [0; 16],
            &mut pair.ends[0],
            &mut pacer,
            false,
            &mut out
        )?,
        None
    );
    assert_eq!((copies.held(), copies.counters().stale), (0, 64));
    copies.submitted(1000, 1500, question(100))?;
    copies.submitted(1000, 7000, question(101))?;
    assert_eq!(
        copies.take_due(5100, id, &mut pair.ends[0], &mut pacer, false, &mut out)?,
        None
    );
    assert_eq!((copies.held(), copies.counters().late), (0, 2));
    let mut budget = CopyBudget::default();
    let mut bytes = 0;
    for time in (0..1_000_000).step_by(10) {
        if budget.permit(time, 204) {
            bytes += 204;
        }
    }
    assert!(bytes * 8 < 300_000 && bytes * 8 >= 270_000);
    Ok(())
}

#[test]
fn loss_and_forged_copy_never_advance_logical_window() -> Result<()> {
    for m in [Profile::DFast, Profile::DStealth] {
        let mut p = Pair::lab(m)?;
        let id = p.ready.pid();
        let [a, b] = &mut p.ends;
        let mut tx = Repeater::new(id, Policy::paired(2000)?);
        let mut gate = Gate::default();
        let mut pacer = Pacer::new(0, 60_000_000, 250);
        let mut primary = [0; BUFFER];
        let mut extra = [0; BUFFER];
        for i in 1..=2049 {
            let q = question(i);
            let t = u64::from(i) * 8500;
            let n = a.seal(q, &mut primary)?;
            tx.submitted(t, t + 9000, q)?;
            let n2 = tx
                .take_due(t + 2000, id, a, &mut pacer, true, &mut extra)?
                .unwrap();
            assert_eq!(n, n2);
            extra[n - 1] ^= 1;
            assert!(b.receive(&extra[..n], |_| panic!("forgery")).is_err());
            extra[n - 1] ^= 1;
            let mut delivered = 0;
            let mut receive = |pkt: Packet<'_>| -> Result<()> {
                assert_eq!(pkt, q);
                delivered += usize::from(gate.first(pkt)?);
                Ok(())
            };
            if i % 3 != 0 {
                b.receive(&primary[..n], &mut receive)?;
            }
            if i % 3 != 1 {
                b.receive(&extra[..n], receive)?;
            }
            assert_eq!(delivered, 1);
        }
        assert_eq!(gate.duplicate(), 683);
        assert!(!gate.first(question(1))?);
        assert_eq!(tx.held(), 0);
    }
    Ok(())
}
