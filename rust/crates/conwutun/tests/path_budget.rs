//! Verify actual encrypted CT frame lengths against the IP+transport budget.
//! Never infer a measured path MTU from a capability advertisement.
use anyhow::Result;
use conwutun::{
    channel::{BUFFER, Pair},
    wire::{Class, Kind, MTU, Packet, Profile},
};
#[test]
fn complete_datagram_fits_exact_path_or_fails_closed_on_both_sides() -> Result<()> {
    for (mode, v6, required, small) in [
        (Profile::DFast, false, 1364, 1196),
        (Profile::DFast, true, 1384, 1176),
        (Profile::DStealth, false, 1392, 1168),
        (Profile::DStealth, true, 1412, 1148),
    ] {
        for (path, cap) in [(1280usize, small), (required, MTU), (1500, MTU)] {
            let mut p = Pair::lab(mode)?;
            let [tx, rx] = &mut p.ends;
            assert_eq!(tx.set_budget(path, v6)?, cap);
            assert_eq!(rx.set_budget(path, v6)?, cap);
            let mut out = [0; BUFFER];
            let mut b = [0; MTU + 1];
            b[0] = 0x45;
            for len in [cap + 1, cap] {
                b[2..4].copy_from_slice(&(len as u16).to_be_bytes());
                let packet = Packet {
                    kind: Kind::Data,
                    class: Class::Video,
                    flow: 1,
                    seq: 1,
                    tick: 1,
                    body: &b[..len],
                };
                if len > cap {
                    assert!(tx.seal(packet, &mut out).is_err());
                    continue;
                }
                let n = tx.seal(packet, &mut out)?;
                assert_eq!(n, cap + mode.ct_cost());
                assert_eq!(n + mode.outer_cost(v6), path.min(required));
                let mut seen = 0;
                rx.receive(&out[..n], |q| {
                    assert_eq!(q, packet);
                    seen += 1;
                    Ok(())
                })?;
                assert_eq!(seen, 1);
                let n = tx.seal(packet, &mut out)?;
                rx.set_budget(path.min(required) - 1, v6)?;
                assert!(
                    rx.receive(&out[..n], |_| panic!("over-budget body"))
                        .is_err()
                );
            }
        }
    }
    Ok(())
}
