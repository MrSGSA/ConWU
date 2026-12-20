use super::*;
use crate::wire::{MTU, be64};
impl Bridge {
    fn input(&mut self, nic: &mut dyn Interface) -> Result<()> {
        let mut raw = [0; MTU + 1];
        for _ in 0..32 {
            let n = path::ingress(nic, &mut raw)?;
            if n == 0 {
                break;
            }
            let b = &raw[..n];
            if b[0] >> 4 != 4 {
                self.meter.unsupported_ip += 1;
                continue;
            }
            let now = self.now();
            let Ok((_class, t)) = self.engine.session.classify(true, b, now) else {
                self.meter.denied_tx += 1;
                continue;
            };
            if !self.cfg.allow(b, self.engine.session.projection.ports(now)) {
                self.meter.denied_tx += 1;
                continue;
            }
            let i = match self.flows.iter().position(|tuple| *tuple == t) {
                Some(i) => i,
                None if self.flows.len() < 64 => {
                    self.flows.push(t);
                    self.meter.peak_flows = self.flows.len();
                    self.flows.len() - 1
                }
                None => {
                    self.meter.denied_tx += 1;
                    continue;
                }
            };
            self.engine.submit(now, (i + 1) as u16, b);
        }
        Ok(())
    }
    fn read_path(&mut self, slot: usize, nic: &mut dyn Interface) -> Result<()> {
        let origin = self.origin;
        let path = &mut self.paths[slot];
        let id = path.pid();
        let until = path.until;
        let flight = self.flight;
        let meter = &mut self.meter;
        let mut notices = Vec::new();
        let mut controls = Vec::new();
        let session = &mut self.engine.session;
        let cfg = &self.cfg;
        let mut closed = false;
        let read = path.receive(|p| {
            let now = origin.elapsed().as_micros() as u64;
            if until.is_some_and(|end| now >= end) {
                meter.after_drain += 1;
                return Ok(());
            }
            match p.kind {
                Kind::Data => {
                    if !cfg.allow(p.body, session.projection.ports(now)) {
                        meter.denied_rx += 1;
                        return Ok(());
                    }
                    match session.first_data(id, p, now) {
                        Ok(Some(c)) => {
                            if path::egress(nic, p.body)? {
                                meter.rx[c as usize] += 1;
                                meter.rx_bytes[c as usize] += p.body.len() as u64;
                            } else {
                                meter.nic_drop += 1
                            }
                        }
                        Ok(None) if p.class == Class::Interactive => meter.suppressed_controls += 1,
                        Ok(None) => meter.duplicates += 1,
                        Err(_) => meter.denied_rx += 1,
                    }
                }
                Kind::Commit | Kind::Ack | Kind::Done => {
                    ensure!(controls.len() < 16, "excess control traffic");
                    let epoch = be64(p.body);
                    let repeat = if p.kind == Kind::Done {
                        session.routes.state() != crate::route::State::Committing
                    } else {
                        epoch <= session.routes.highest()
                    };
                    let response = session.routes.receive(id, p, now)?;
                    let t = if let Some((_kind, t)) = response {
                        t
                    } else if let Some(f) = flight.filter(|f| f.txn.epoch == epoch) {
                        f.txn
                    } else {
                        return Ok(());
                    };
                    controls.push(Received {
                        now,
                        t,
                        kind: p.kind,
                        repeat,
                        reply: response.map(|r| r.0),
                    });
                }
                Kind::Sync => {
                    ensure!(notices.len() < 16, "excess SYNC");
                    if let Ok((idx, serial, port)) = sync::accept(session, cfg, id, p, now) {
                        meter.sync_rx[idx] += 1;
                        notices.push((now, idx, serial, port));
                    } else {
                        meter.sync_invalid += 1;
                    }
                }
                Kind::Close => {
                    if session.routes.path(Lane::L0).is_some_and(|l| l.pid() == id) {
                        closed = true
                    }
                }
                _ => bail!("unexpected record on committed socket"),
            }
            Ok(())
        });
        if let Err(e) = read
            && !closed
        {
            if !path.retired {
                return Err(e);
            }
            path.stats.errors_after_retire += 1;
        }
        self.closed |= closed;
        for (now, idx, serial, port) in notices {
            self.record_at(
                now,
                "sync_rx",
                json!({"type":idx+2,"seq":serial,"port":port,"pid":b64(id)}),
            )?;
        }
        for event in controls {
            self.received(event)?
        }
        Ok(())
    }
    pub fn pump(&mut self, nic: &mut dyn Interface) -> Result<u64> {
        for i in 0..self.paths.len() {
            if self.paths[i].stats.errors_after_retire == 0 && !self.paths[i].stats.eof_after_retire
            {
                self.read_path(i, nic)?;
                if self.closed {
                    return Ok(0);
                }
            }
        }
        let mut complete = None;
        for p in &mut self.paths {
            if p.stats.errors_after_retire == 0
                && let Err(e) = p.service()
            {
                if !p.retired {
                    return Err(e);
                }
                p.stats.errors_after_retire += 1;
            }
            if p.remaining() == 0
                && let Some(k) = p.completion.take()
                && let Some(f) = &mut self.flight
                && f.txn.pid == p.pid()
                && matches!(k, Kind::Commit | Kind::Ack)
            {
                // Count the retry window from actual socket submission. A lost
                // DONE also converges when R refreshes its ACK after two RTOs.
                let now = self.origin.elapsed().as_micros() as u64;
                f.retry = now + f.interval * if k == Kind::Commit { 1 } else { 2 };
                complete = Some((now, k, f.txn.epoch));
            }
        }
        if let Some((us, k, epoch)) = complete {
            self.record_at(
                us,
                "submitted",
                json!({"kind":format!("{k:?}"),"epoch":epoch}),
            )?;
        }
        if self.engine.session.routes.path(Lane::L0).is_none() {
            return Ok(200);
        }
        self.input(nic)?;
        if self.cfg.projection.is_some() {
            let now = self.now();
            let active = self.engine.session.projection.ports(now)[0]
                .and_then(|_| self.engine.session.routes.outgoing(Class::Interactive))
                .map(|r| r.pid());
            for p in &mut self.paths {
                p.repeat(now, active, &mut self.engine.pacer)?;
            }
        }
        let mut wait = 250;
        for _ in 0..32 {
            let now = self.now();
            let can = Class::ALL.map(|c| {
                self.engine.session.routes.outgoing(c).is_some_and(|r| {
                    self.paths
                        .iter()
                        .any(|p| p.pid() == r.pid() && p.writable())
                })
            });
            let paths = &mut self.paths;
            let meter = &mut self.meter;
            let leases = self.engine.session.projection.ports(now);
            let cfg = &self.cfg;
            match self.engine.step_guarded(
                now,
                can,
                |b| cfg.allow(b, leases),
                |pid, p| {
                    let path = paths
                        .iter_mut()
                        .find(|b| b.pid() == pid)
                        .context("outgoing path missing")?;
                    ensure!(path.writable());
                    path.submit_user(now, p)?;
                    meter.tx[p.class as usize] += 1;
                    Ok(())
                },
            )? {
                Step::Idle => break,
                Step::Wait(until) => {
                    wait = wait.min(until.saturating_sub(now));
                    break;
                }
                Step::Sent | Step::Dropped => wait = 0,
            }
        }
        Ok(wait)
    }
}
