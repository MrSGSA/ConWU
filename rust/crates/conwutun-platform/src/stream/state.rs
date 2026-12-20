//! Only the endpoints of the authenticated experiment understand these ACKs.
//! The cumulative edge retires holes. It never confirms reliable delivery.
//! A late datagram inside the receive window still goes to the Noise PN gate.
use super::packet::*;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Phase {
    Listen,
    Sent,
    Answered,
    Open,
}
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(super) enum Action {
    Ignore,
    Reply(u8),
    Payload,
    Fin,
    None,
}
pub(super) struct Flow {
    phase: Phase,
    local: u32,
    peer: u32,
    pub tx: u32,
    rx: u32,
    echo: u32,
    pending: Option<(u32, u32)>,
    dirty: Option<u64>,
    last_ack: u32,
    pub local_fin: bool,
    pub peer_fin: bool,
    pub fin_acked: bool,
}
fn after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}
impl Flow {
    pub fn new(client: bool, local: u32, peer: u32) -> Self {
        Self {
            phase: if client { Phase::Sent } else { Phase::Listen },
            local,
            peer,
            tx: local.wrapping_add(1),
            rx: peer.wrapping_add(1),
            echo: 0,
            pending: None,
            dirty: None,
            last_ack: peer.wrapping_add(1),
            local_fin: false,
            peer_fin: false,
            fin_acked: false,
        }
    }
    pub fn open(&self) -> bool {
        self.phase == Phase::Open
    }
    pub fn retry(&self) -> Option<u8> {
        match self.phase {
            Phase::Sent => Some(SYN),
            Phase::Answered => Some(SYN_ACK),
            _ => None,
        }
    }
    pub fn header(&self, flags: u8, now: u64) -> Header {
        Header {
            flags,
            seq: if flags & SYN != 0 {
                self.local
            } else if flags == END && self.local_fin {
                self.tx.wrapping_sub(1)
            } else {
                self.tx
            },
            ack: if flags == SYN { 0 } else { self.rx },
            stamp: (now / 1000) as u32,
            echo: if flags == SYN { 0 } else { self.echo },
        }
    }
    pub fn sent(&mut self, flags: u8, n: usize) {
        if flags == DATA {
            self.tx = self.tx.wrapping_add(n as u32);
        }
        if flags == END && !self.local_fin {
            self.tx = self.tx.wrapping_add(1);
            self.local_fin = true;
        }
        if flags & ACK != 0 {
            self.dirty = None;
            self.last_ack = self.rx;
        }
    }
    pub fn ack_due(&self) -> u64 {
        self.dirty.map_or(u64::MAX, |t| {
            if self.rx.wrapping_sub(self.last_ack) >= 32 * 1024 {
                0
            } else {
                t + 10_000
            }
        })
    }
    pub fn ingest(&mut self, h: Header, n: usize) -> Action {
        use Action::*;
        self.pending = Option::None;
        let initial = h.seq == self.peer;
        let synack = initial && h.ack == self.local.wrapping_add(1);
        match (self.phase, h.flags) {
            (Phase::Listen | Phase::Sent | Phase::Answered, SYN) if initial => {
                self.phase = Phase::Answered;
                self.echo = h.stamp;
                return Reply(SYN_ACK);
            }
            (Phase::Sent | Phase::Answered, SYN_ACK) if synack => {
                self.phase = Phase::Open;
                self.echo = h.stamp;
                return Reply(ACK);
            }
            (Phase::Open, SYN_ACK) if synack => return Reply(ACK),
            // The final ACK and the first full-length probe can both be lost.
            // A later ACK can cover the SYN without advancing our receive
            // edge. Only authenticated data can subsequently retire the gap.
            (Phase::Answered, ACK | DATA)
                if h.ack == self.tx && h.seq.wrapping_sub(self.rx) <= WINDOW =>
            {
                self.phase = Phase::Open;
            }
            (Phase::Open, _) => {}
            _ => return Ignore,
        }
        if h.seq.wrapping_sub(self.rx).cast_signed().unsigned_abs() > WINDOW
            || self.tx.wrapping_sub(h.ack) > WINDOW
        {
            return Ignore;
        }
        match h.flags {
            DATA if !self.peer_fin && n > 0 => {
                self.pending = Some((h.seq.wrapping_add(n as u32), h.stamp));
                Payload
            }
            ACK => {
                if self.local_fin && h.ack == self.tx {
                    self.fin_acked = true;
                }
                None
            }
            END => {
                if self.local_fin && h.ack == self.tx {
                    self.fin_acked = true;
                }
                if !self.peer_fin && (h.seq == self.rx || after(h.seq, self.rx)) {
                    self.rx = h.seq.wrapping_add(1);
                    self.echo = h.stamp;
                    self.peer_fin = true;
                    return Fin;
                }
                if self.peer_fin && h.seq.wrapping_add(1) == self.rx {
                    Reply(ACK)
                } else {
                    Ignore
                }
            }
            _ => Ignore,
        }
    }
    // Only after the matching independent Noise record passed authentication.
    pub fn confirm(&mut self, now: u64) {
        if let Some((next, stamp)) = self.pending.take()
            && after(next, self.rx)
        {
            self.rx = next;
            self.echo = stamp;
            self.dirty.get_or_insert(now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn simultaneous_open_handles_crossed_syn_and_dropped_synack() {
        let mut a = Flow::new(true, u32::MAX, 42);
        let mut b = Flow::new(true, 42, u32::MAX);
        let bad = Header {
            seq: 43,
            ..b.header(SYN, 1)
        };
        assert_eq!(a.ingest(bad, 0), Action::Ignore);
        assert_eq!(a.ingest(b.header(SYN, 2), 0), Action::Reply(SYN_ACK));
        assert_eq!(b.ingest(a.header(SYN, 2), 0), Action::Reply(SYN_ACK));
        assert_eq!(
            a.ingest(
                Header {
                    ack: 1,
                    ..b.header(SYN_ACK, 3)
                },
                0
            ),
            Action::Ignore
        );
        assert_eq!(a.ingest(b.header(SYN_ACK, 3), 0), Action::Reply(ACK));
        assert_eq!(b.retry(), Some(SYN_ACK));
        assert_eq!(b.ingest(a.header(ACK, 4), 0), Action::None);
        assert!(a.open() && b.open());
        assert_eq!(a.ingest(b.header(SYN_ACK, 10), 0), Action::Reply(ACK));
        assert_eq!(b.ingest(a.header(DATA, 11), 120), Action::Payload);
        assert_eq!(b.rx, 0);
        b.confirm(12);
        assert_eq!(b.rx, 120);
    }
    fn establish(isn: u32) -> (Flow, Flow) {
        let mut a = Flow::new(true, isn, 40);
        let mut b = Flow::new(false, 40, isn);
        assert_eq!(b.ingest(a.header(ACK, 0), 0), Action::Ignore);
        let syn = a.header(SYN, 0);
        assert_eq!(b.ingest(syn, 0), Action::Reply(SYN_ACK));
        assert_eq!(b.ingest(syn, 0), Action::Reply(SYN_ACK));
        let reply = b.header(SYN_ACK, 10);
        assert_eq!(a.ingest(reply, 0), Action::Reply(ACK));
        assert_eq!(a.ingest(reply, 0), Action::Reply(ACK));
        assert_eq!(b.ingest(a.header(ACK, 20), 0), Action::None);
        assert!(a.open() && b.open());
        (a, b)
    }
    #[test]
    fn wrap_gap_and_unverified_do_not_block() {
        let (mut a, mut b) = establish(u32::MAX - 30);
        let older = a.header(DATA, 50);
        a.sent(DATA, 200);
        let fresh = a.header(DATA, 60);
        a.sent(DATA, 100);
        let before = b.rx;
        assert_eq!(b.ingest(fresh, 100), Action::Payload);
        assert_eq!(b.rx, before);
        assert_eq!(b.ack_due(), u64::MAX);
        b.confirm(100);
        assert_eq!(b.rx, a.tx);
        assert_eq!(b.ack_due(), 10100);
        assert_eq!(b.ingest(older, 200), Action::Payload);
        b.confirm(120);
        assert_eq!(b.rx, a.tx);
        let bad = Header {
            ack: b.tx.wrapping_add(1),
            ..fresh
        };
        assert_eq!(b.ingest(bad, 100), Action::Ignore);
        b.sent(ACK, 0);
        assert_eq!(b.ack_due(), u64::MAX);
        for _ in 0..33 {
            let h = a.header(DATA, 1000);
            a.sent(DATA, 1000);
            b.ingest(h, 1000);
            b.confirm(1000);
        }
        assert_eq!(b.ack_due(), 0);
    }
    #[test]
    fn final_ack_and_first_probe_can_both_be_lost() {
        let mut a = Flow::new(true, u32::MAX - 90, 21);
        let mut b = Flow::new(false, 21, u32::MAX - 90);
        assert_eq!(b.ingest(a.header(SYN, 0), 0), Action::Reply(SYN_ACK));
        assert_eq!(a.ingest(b.header(SYN_ACK, 10), 0), Action::Reply(ACK));
        a.sent(ACK, 0);
        a.sent(DATA, 1000);
        let before = b.rx;
        let next = a.header(DATA, 200_000);
        for seq in [before.wrapping_sub(1), before.wrapping_add(WINDOW + 1)] {
            assert_eq!(b.ingest(Header { seq, ..next }, 1000), Action::Ignore);
            assert!(!b.open());
        }
        assert_eq!(b.ingest(next, 1000), Action::Payload);
        assert!(b.open());
        assert_eq!(b.rx, before);
        b.confirm(200_100);
        assert_eq!(b.rx, before.wrapping_add(2000));
    }
    #[test]
    fn orderly_fin_can_be_repeated_but_not_counted_twice() {
        let (mut a, mut b) = establish(42);
        let end = a.header(END, 10);
        a.sent(END, 0);
        assert_eq!(b.ingest(end, 0), Action::Fin);
        assert_eq!(b.ingest(end, 0), Action::Reply(ACK));
        assert_eq!(end.seq, a.header(END, 20).seq);
        let back = b.header(END, 30);
        b.sent(END, 0);
        assert_eq!(a.ingest(back, 0), Action::Fin);
        assert_eq!(b.ingest(a.header(ACK, 40), 0), Action::None);
        assert!(a.fin_acked && b.fin_acked);
    }
}
