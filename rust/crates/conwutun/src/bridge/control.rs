//! Only the owner mutates Routes. HTTPS and the pre-commit handshake run
//! off that loop so the old route can continue delivering in both directions.
use super::*;
use crate::live::{Request, listener};
use std::thread::{self, JoinHandle};

enum Completion {
    Staged(Box<Link>),
    Confirmed(Id),
    PrepareFailed(anyhow::Error),
}
type Worker = JoinHandle<Result<(Endpoint, Completion)>>;
#[derive(Default)]
pub(super) struct Agent {
    idle: Option<Endpoint>,
    task: Option<Worker>,
}
impl Drop for Agent {
    fn drop(&mut self) {
        if let Some(t) = self.task.take()
            && let Ok(Ok((mut ep, Completion::Staged(l)))) = t.join()
        {
            ep.abort(&l.grant)
        }
    }
}
impl Agent {
    pub fn new(e: Endpoint) -> Self {
        Self {
            idle: Some(e),
            task: None,
        }
    }
    pub fn endpoint(&self) -> Result<&Endpoint> {
        self.idle.as_ref().context("endpoint busy")
    }
    pub fn confirm(&mut self, path: &PathIo) -> Result<()> {
        let mut e = self.idle.take().context("no confirmation owner")?;
        let g = path.l.grant.clone();
        let pid = path.pid();
        self.task = Some(thread::spawn(move || {
            e.control.confirm(&g, pid)?;
            Ok((e, Completion::Confirmed(pid)))
        }));
        Ok(())
    }
    pub fn prepare(&mut self, r: Request, index: usize) -> Result<()> {
        let mut e = self.idle.take().context("no planner")?;
        self.task = Some(thread::spawn(move || {
            let attempt = (|| -> Result<Link> {
                if index == 1 && e.control.generation == 1 {
                    let d = &e.control.public.directory.members;
                    let i = e.control.slot as usize;
                    e.rebind(d[i].sources[1], d[1 - i].sources[1], 2)?;
                }
                let socket = (!e.initiator)
                    .then(|| listener(e.source(), e.port))
                    .transpose()?;
                e.validate(socket.as_ref(), r)
            })();
            Ok((
                e,
                match attempt {
                    Ok(path) => Completion::Staged(Box::new(path)),
                    Err(err) => Completion::PrepareFailed(err),
                },
            ))
        }));
        Ok(())
    }
}
#[derive(Clone, Copy)]
pub(super) struct Flight {
    pub txn: Txn,
    pub retry: u64,
    pub interval: u64,
    pub deadline: u64,
}
impl Bridge {
    pub fn launch(&mut self, verb: &str, index: usize) -> Result<()> {
        ensure!(self.flight.is_none());
        let lane = verb == "addLane";
        let main = self
            .engine
            .session
            .routes
            .path(Lane::L0)
            .context("no primary")?;
        let parent = self
            .paths
            .iter()
            .find(|p| p.pid() == main.pid())
            .context("path")?;
        let mut spec = parent.l.grant.next(&self.tag, verb, parent.pid());
        spec.expected_epoch = self.engine.session.routes.highest().to_string();
        let mut req = Request::new(spec, self.cfg.policy()?);
        req.parent = parent.l.grant.hash();
        self.record(
            "prepare",
            json!({"verb":verb,"aux":lane,"address_index":index,"prior":b64(main.pid())}),
        )?;
        self.agent.prepare(req, index)
    }
    pub fn progress(&mut self) -> Result<()> {
        if self.agent.task.as_ref().is_some_and(Worker::is_finished) {
            let task = self.agent.task.take().unwrap();
            let (ep, event) = task
                .join()
                .map_err(|_| anyhow::anyhow!("HTTPS worker panicked"))??;
            self.agent.idle = Some(ep);
            match event {
                Completion::PrepareFailed(e) => {
                    // The old route has not given up ownership. Do not
                    // resubmit forever, and never count this as a migration.
                    if !self.switched || self.start.is_none() {
                        return Err(e);
                    }
                    self.failed_warmup = true;
                    self.confirmed = true;
                    self.record(
                        "warmup_failed",
                        json!({"epoch":self.engine.session.routes.highest(),
                        "prior_kept":true,"reason":e.to_string()}),
                    )?;
                }
                Completion::Staged(path) => self.stage(*path)?,
                Completion::Confirmed(pid) => {
                    let path = self
                        .paths
                        .iter()
                        .find(|p| p.pid() == pid)
                        .context("unknown winner")?;
                    let g = &path.l.grant;
                    let dual = self.cfg.dual();
                    self.confirmed = true;
                    self.record(
                        "WON",
                        json!({"epoch":g.epoch(),"pid":b64(pid),"hash":b64(g.hash())}),
                    )?;
                    if self.start.is_none()
                        && (!dual || self.engine.session.routes.path(Lane::L1).is_some())
                    {
                        let now = self.now();
                        self.start = Some(now);
                        self.record("up", json!({"dual":dual}))?;
                    }
                }
            }
        }
        let now = self.now();
        if let Some(ref mut f) = self.flight {
            ensure!(now < f.deadline, "commit uncertain, no rollback");
            if now >= f.retry {
                f.retry = u64::MAX;
                let t = f.txn;
                self.send_txn(
                    if self.initiator {
                        Kind::Commit
                    } else {
                        Kind::Ack
                    },
                    t,
                    true,
                )?;
            }
        } else if self.confirmed
            && !self.failed_warmup
            && self.agent.task.is_none()
            && !self.paths.iter().any(|p| p.retired)
        {
            if self.cfg.dual() && self.engine.session.routes.path(Lane::L1).is_none() {
                self.confirmed = false;
                self.launch("addLane", usize::from(self.switched))?;
            } else if let (Some(born), Some(ms)) = (self.start, self.cfg.switch_ms)
                && !self.switched
                && now >= born + ms * 1000
            {
                self.switched = true;
                self.confirmed = false;
                self.launch("migrate", 1)?;
            }
        }
        Ok(())
    }
    pub fn stage(&mut self, l: Link) -> Result<()> {
        ensure!(self.flight.is_none(), "commit in progress");
        let ep = self.agent.endpoint()?;
        let now = self.now();
        let p = path::ready(&l, ep, &self.directory, now)?;
        let ctx = p.context();
        let srtt = ep.control.clock.rtt_us;
        let prior = self.engine.session.routes.path(Lane::L0);
        ensure!(
            l.grant.prev()? == prior.map_or([0; 16], |r| r.pid()),
            "signed L0 predecessor"
        );
        let info = json!({"epoch":ctx.epoch,"lane":ctx.lane.index(),"generation":ctx.generation,
                 "sid":b64(ctx.sid),"cid":[b64(ctx.cid[0]),b64(ctx.cid[1])],"pid":b64(p.pid()),
                 "hash":b64(l.grant.hash()),"attempt":b64(ctx.attempt),"profile":name(p.profile()),
                 "index":usize::from(self.switched),"version":p.version(),"srtt_us":srtt,
                 "source_verified":l.io.local_addr()?.ip()==ep.source(),
                 "peer_verified":l.io.peer_addr()?.ip()==ep.remote,
                 "socket_start":ep.events.iter().rev().find(|e|e["event"]=="authenticated").cloned()});
        ensure!(info["source_verified"] == true && info["peer_verified"] == true);
        let events = std::mem::take(&mut self.agent.idle.as_mut().unwrap().events);
        self.record("signed", json!({"events":events}))?;
        self.record("stage", info)?;
        let routes = &mut self.engine.session.routes;
        routes.update_generation(ctx.generation)?;
        let txn = routes.stage_verified(p, Default::default(), now, srtt)?;
        let budget = 2_000_000.max(srtt.saturating_mul(6));
        self.paths.push(PathIo::new(l, ctx.lane)?);
        self.flight = Some(Flight {
            txn,
            interval: 300_000.max(3 * srtt),
            retry: u64::MAX,
            deadline: p.end_us.min(now + budget),
        });
        if self.initiator {
            let t = routes.propose(now)?;
            self.send_txn(Kind::Commit, t, false)?;
        }
        Ok(())
    }
    fn send_txn(&mut self, k: Kind, t: Txn, repeat: bool) -> Result<()> {
        let dropped = self.switched
            && t.lane == Lane::L0
            && !self.fault_used
            && k == Kind::Ack
            && self.cfg.lose_ack;
        let event = json!({"kind":format!("{k:?}"),"epoch":t.epoch,"pid":b64(t.pid),"repeat":repeat,"suppressed":dropped});
        self.record("tx_control", event)?;
        if dropped {
            self.fault_used = true;
        } else {
            self.paths
                .iter_mut()
                .find(|p| p.pid() == t.pid)
                .context("missing control path")?
                .control(k, t)?;
        }
        Ok(())
    }
    pub fn received(&mut self, event: Received) -> Result<()> {
        let Received {
            now,
            t,
            kind,
            repeat,
            reply,
        } = event;
        self.record_at(
            now,
            "rx_control",
            json!({"kind":format!("{kind:?}"),"epoch":t.epoch,
             "pid":b64(t.pid),"repeat":repeat}),
        )?;
        if !repeat {
            let f = self.flight.context("no active transaction")?;
            ensure!(t == f.txn);
            if matches!(kind, Kind::Commit | Kind::Ack) {
                for old in self
                    .paths
                    .iter_mut()
                    .filter(|p| p.pid() != t.pid && (t.lane == Lane::L0 || p.lane == t.lane))
                {
                    old.retired = true;
                }
                self.record_at(
                    now,
                    "installed",
                    json!({"pid":b64(t.pid),"prev":b64(t.prev),
                    "epoch":t.epoch,"lane":t.lane.index()}),
                )?;
            }
            if matches!(kind, Kind::Ack | Kind::Done) {
                let mut count = 0;
                for retired in &mut self.paths {
                    if retired.retired && retired.until.is_none() {
                        retired.until = Some(now + DRAIN_US);
                        count += 1;
                    }
                }
                if count != 0 {
                    self.record_at(
                        now,
                        "drain_start",
                        json!({"paths":count,"until_us":now+DRAIN_US}),
                    )?;
                }
                self.flight = None;
                self.agent.confirm(
                    self.paths
                        .iter()
                        .find(|p| p.pid() == t.pid)
                        .context("committed path")?,
                )?;
            }
        }
        if let Some(k) = reply {
            self.send_txn(k, t, repeat)?
        }
        Ok(())
    }
}
pub(super) struct Received {
    pub now: u64,
    pub t: Txn,
    pub kind: Kind,
    pub repeat: bool,
    pub reply: Option<Kind>,
}
