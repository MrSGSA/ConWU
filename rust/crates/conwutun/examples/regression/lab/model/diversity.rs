//! Control replication uses the primary link, pacing credit and N3 loss run.
//! Only the measurement bookkeeping can inspect which copy was first.
use super::*;
use conwutun::redundancy::{CopyBudget, Gate, Policy};
use serde_json::json;

pub(super) struct Pending {
    pub u: Unit,
    pub due: u64,
    pub first: Option<u64>,
}
#[derive(Default)]
pub(super) struct Copies {
    pub policy: Policy,
    pub pending: VecDeque<Pending>,
    gate: Gate,
    credits: CopyBudget,
    wire_bytes: u64,
    copies: u64,
    skipped: u64,
    recovered: u64,
    duplicates: u64,
    primary_losses: u64,
    accepted: u64,
    earlier: u64,
}
impl Link {
    pub(super) fn next_copy(&self) -> u64 {
        self.copies.pending.front().map_or(u64::MAX, |p| p.due)
    }
    pub(super) fn record_primary(&mut self, u: Unit, now: u64, at: Option<u64>, book: &mut Book) {
        if let Some(due) = self.copies.policy.due(now, u.class) {
            self.copies.pending.push_back(Pending { u, due, first: at });
        } else if let Some(arrival) = at {
            book.arrive(u, arrival - u.born - self.scenario.base_us());
        } else {
            book.lose(u, Loss::Physical);
        }
    }
    pub(super) fn submit_due(
        &mut self,
        now: u64,
        book: &mut Book,
        pacer: &mut Pacer,
        observer: &mut Monitor,
    ) -> Result<()> {
        while self.next_copy() <= now {
            let Pending { u, due, first } = self.copies.pending.pop_front().unwrap();
            let cost = u.cost(self.v);
            let measured = self.period.measured(u.born).is_some();
            let can_send = now < due.saturating_add(2_000)
                && pacer.wait(now, cost, u.class) == 0
                && self.copies.credits.permit(now, cost);
            let mut other = None;
            if can_send {
                ensure!(pacer.pay(now, cost, u.class));
                let wait = self.free.saturating_sub(now);
                ensure!(
                    wait < self.scenario.depth_us(),
                    "unexpected overloading of N2/3"
                );
                let start = self.free.max(now);
                self.free = start + serialization(cost, self.bps(start));
                observer.bytes += cost as u64;
                observer.packets += 1;
                observer.min_wait = observer.min_wait.min(wait);
                observer.max_wait = observer.max_wait.max(wait);
                // Random loss follows the physical copy, independent of the first.
                // N3 consumes the next physical segment, including copies.
                let lost = match self.scenario {
                    Scenario::Loss(n) => {
                        mix(self.seed ^ u.order_id() ^ 0x7b11_da7a_0000_0101) % 1000 < u64::from(n)
                    }
                    Scenario::Burst(_) => self.fault.hit(u, start, book),
                    _ => false,
                };
                if let Some(row) = book.get(u) {
                    row.bytes += cost as u64;
                    row.impaired += u64::from(lost);
                    row.batches += 1;
                    self.copies.wire_bytes += cost as u64;
                    self.copies.copies += 1;
                }
                if !lost {
                    other = Some(self.free + self.scenario.base_us() + self.jitter(self.free));
                }
            } else if measured {
                self.copies.skipped += 1;
            }
            if measured {
                self.copies.primary_losses += u64::from(first.is_none());
                self.copies.recovered += u64::from(first.is_none() && other.is_some());
                self.copies.earlier += u64::from(matches!((first,other),(Some(a),Some(b)) if b<a));
            }
            // Consecutive 120 Hz control IDs cannot overtake under this fixture:
            // 2 ms maximum replica spacing plus at most 2 ms synthetic jitter.
            let mut arrivals = [first, other];
            arrivals.sort_unstable();
            let mut delivered = 0;
            for at in arrivals.into_iter().flatten() {
                if self.copies.gate.mark(Class::Interactive as u16, u.index)? {
                    delivered += 1;
                    book.arrive(u, at - u.born - self.scenario.base_us());
                } else if measured {
                    self.copies.duplicates += 1
                }
            }
            ensure!(
                delivered == usize::from(first.is_some() || other.is_some()),
                "logical delivery"
            );
            if delivered == 0 {
                book.lose(u, Loss::Physical);
            }
            if measured {
                self.copies.accepted += delivered as u64;
            }
        }
        Ok(())
    }
}
pub(crate) fn measure(dir: &Path, delay: u64) -> Result<()> {
    let mut table = Table::new(dir, "copies.csv")?;
    let policy = Policy::paired(delay)?;
    for s in [
        Scenario::Loss(5),
        Scenario::Burst(3),
        Scenario::Burst(6),
        Scenario::Burst(12),
    ] {
        for seed in 16301..=16310 {
            for v in [Variant::DF, Variant::DS] {
                let (mut rows, c) = simulate_policy(v, s, seed, SESSION, Period::full(s), policy)?;
                let row = rows.pop().context("measurement")?;
                ensure!(c.copies + c.skipped == row.ctrl);
                ensure!(c.accepted + row.ctrl_missing == row.ctrl);
                ensure!(c.primary_losses == row.ctrl_missing + c.recovered);
                if let Scenario::Burst(n) = s {
                    ensure!(row.impaired == 120 * n as u64 && row.n3_times.len() == 120);
                }
                let mut result = row.row(&s.label(), 0, s.base_us())?;
                let extra = json!({
                    "delay_us":delay,"copies":c.copies,"copy_limited":c.skipped,"copy_bytes":c.wire_bytes,
                    "primary_control_missing":c.primary_losses,"recovered":c.recovered,
                    "rejected_duplicates":c.duplicates,"duplicate_delivery":c.accepted+row.ctrl_missing-row.ctrl,
                    "second_earlier":c.earlier,"control_delivered":c.accepted
                });
                result
                    .as_object_mut()
                    .unwrap()
                    .extend(extra.as_object().unwrap().clone());
                table.write(&result)?;
            }
        }
        eprintln!("{} D-Fast + D-Stealth complete", s.label());
    }
    Ok(())
}
