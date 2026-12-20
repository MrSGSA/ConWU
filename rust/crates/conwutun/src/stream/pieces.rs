//! Rare narrow-link escape for the private streaming session. A logical IP
//! record is either intact or two independently authenticated CT records.
//! Never send an IP fragment. Nothing is passed to the adapter until both
//! pieces match. Never delay a different logical record behind a missing one.
use crate::wire::{Class, Kind, MTU, Packet};
use anyhow::{Result, ensure};

pub(super) const HEAD: u16 = 0x8000;
pub(super) const TAIL: u16 = 0xc000;
const HEADER: usize = 20;
const SLOTS: usize = 64;

pub(super) fn split<'a>(
    body: &[u8],
    cap: usize,
    head: &'a mut [u8; MTU],
    tail: &'a mut [u8; MTU],
) -> (&'a [u8], &'a [u8]) {
    // Only the envelope lengths are local to the records. The original IPv4
    // checksum covers the reconstituted header. The inner IP ID is untouched.
    let n = body.len() - cap + HEADER;
    head[..cap].copy_from_slice(&body[..cap]);
    head[2..4].copy_from_slice(&(cap as u16).to_be_bytes());
    tail[..HEADER].copy_from_slice(&body[..HEADER]);
    tail[2..4].copy_from_slice(&(n as u16).to_be_bytes());
    tail[HEADER..n].copy_from_slice(&body[cap..]);
    (&head[..cap], &tail[..n])
}
struct Slot {
    seq: u32,
    tick: u32,
    part: u16,
    born: u64,
    n: usize,
    b: [u8; MTU],
}
pub(super) struct Join {
    cap: usize,
    slots: Vec<Slot>,
    pub incomplete: u64,
}
impl Join {
    pub fn new(cap: usize) -> Self {
        let n = if cap < MTU { 4 * SLOTS } else { 0 };
        Self {
            cap,
            slots: (0..n)
                .map(|_| Slot {
                    seq: 0,
                    tick: 0,
                    part: 0,
                    born: 0,
                    n: 0,
                    b: [0; MTU],
                })
                .collect(),
            incomplete: 0,
        }
    }
    pub fn pending(&self) -> u64 {
        self.slots.iter().filter(|s| s.part != 0).count() as u64
    }
    pub fn push<'a>(&'a mut self, p: Packet<'_>, now: u64) -> Result<Option<Packet<'a>>> {
        let part = p.flow & TAIL;
        let f = p.class as u16;
        ensure!(
            self.cap < MTU
                && p.kind == Kind::Data
                && p.class != Class::System
                && p.flow == part | f
                && p.body.len() > HEADER
                && p.body[0] == 0x45
                && match part {
                    HEAD => p.body.len() == self.cap,
                    TAIL => p.body.len() - HEADER <= MTU - self.cap,
                    _ => false,
                },
            "invalid CT media piece"
        );
        let slot = &mut self.slots[(f as usize - 1) * SLOTS + p.seq as usize % SLOTS];
        if slot.part != 0
            && (slot.seq != p.seq
                || slot.tick != p.tick
                || now > p.class.deadline(slot.born).min(slot.born + 1_000_000))
        {
            if p.seq < slot.seq {
                return Ok(None);
            }
            self.incomplete += 1;
            slot.part = 0;
        }
        if slot.part == part {
            return Ok(None);
        }
        if slot.part == 0 {
            slot.seq = p.seq;
            slot.tick = p.tick;
            slot.born = now;
            slot.b[..HEADER].copy_from_slice(&p.body[..HEADER]);
        } else {
            ensure!(
                slot.b[..2] == p.body[..2] && slot.b[4..HEADER] == p.body[4..HEADER],
                "piece header mismatch"
            );
        }
        if part == HEAD {
            slot.b[HEADER..self.cap].copy_from_slice(&p.body[HEADER..]);
        } else {
            slot.n = self.cap + p.body.len() - HEADER;
            slot.b[self.cap..slot.n].copy_from_slice(&p.body[HEADER..]);
        }
        if slot.part == 0 {
            slot.part = part;
            return Ok(None);
        }
        slot.part = 0;
        slot.b[2..4].copy_from_slice(&(slot.n as u16).to_be_bytes());
        Ok(Some(Packet {
            kind: Kind::Data,
            class: p.class,
            flow: f,
            seq: p.seq,
            tick: p.tick,
            body: &slot.b[..slot.n],
        }))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn piece(flow: u16, seq: u32, body: &[u8]) -> Packet<'_> {
        Packet {
            kind: Kind::Data,
            class: Class::Video,
            flow: flow | 3,
            seq,
            tick: 42,
            body,
        }
    }
    #[test]
    fn independent_halves_can_arrive_in_either_order_or_expire() {
        let mut ip = [0x47; MTU];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&1280u16.to_be_bytes());
        for cap in [1148, 1196, 1279] {
            let (mut a, mut b) = ([0; MTU], [0; MTU]);
            let (a, b) = split(&ip, cap, &mut a, &mut b);
            let mut cache = Join::new(cap);
            for (first, last) in [
                (piece(HEAD, 1, a), piece(TAIL, 1, b)),
                (piece(TAIL, 2, b), piece(HEAD, 2, a)),
            ] {
                assert!(cache.push(first, 0).unwrap().is_none());
                assert!(cache.push(first, 1).unwrap().is_none());
                assert_eq!(cache.push(last, 2).unwrap().unwrap().body, ip);
            }
            assert!(cache.push(piece(HEAD, 3, a), 20).unwrap().is_none());
            assert!(cache.push(piece(TAIL, 3, b), 25_021).unwrap().is_none());
            assert_eq!(cache.incomplete, 1);
            // An incomplete older record never holds up another frame.
            assert!(cache.push(piece(HEAD, 4, a), 25_030).unwrap().is_none());
            assert!(cache.push(piece(TAIL, 4, b), 25_031).unwrap().is_some());
            assert!(cache.push(piece(HEAD, 5, b), 25_032).is_err());
            assert!(Join::new(MTU).push(piece(HEAD, 6, a), 0).is_err());
        }
    }
}
