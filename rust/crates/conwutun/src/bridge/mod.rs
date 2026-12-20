//! CT/1 experimental L3 attachment. Single-writer owner of all paths, both
//! directions of the logical session, its interface and the drain deadlines.
mod control;
mod path;
mod pin;
mod pump;
mod sync;
pub use pin::pin;

use crate::{
    Id,
    coord::{
        MemberFile,
        codec::{b64, canon},
        identity,
        plan::{Intent, name},
    },
    engine::{Five, PeerEngine, PeerSession, Step},
    live::{Endpoint, Link, Request, listener},
    plan::{Directory, Lane, Policy},
    route::{DRAIN_US, Role, Txn},
    wire::{Class, Kind, Packet, Profile},
};
use anyhow::{Context, Result, bail, ensure};
use control::{Agent, Flight, Received};
use path::{Interface, PathIo};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    fs::{self, File},
    io::Write,
    net::{IpAddr, Ipv4Addr},
    path::Path,
    time::{Duration, Instant},
};

#[derive(Deserialize, Serialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub suite: String,
    pub vip: [Ipv4Addr; 2],
    pub seconds: u64,
    pub switch_ms: Option<u64>,
    #[serde(default)]
    pub lose_ack: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projection: Option<sync::ProjectionPorts>,
}
impl Config {
    fn dual(&self) -> bool {
        matches!(self.suite.as_str(), "tf2" | "ts2")
    }
    fn policy(&self) -> Result<Policy> {
        let p = match self.suite.as_str() {
            "df" => Profile::DFast,
            "ds" => Profile::DStealth,
            "tf" | "tf2" => Profile::TF,
            "ts" | "ts2" => Profile::TS,
            "auto" => return Ok(Policy::DESKTOP),
            _ => bail!("unknown suite"),
        };
        Ok(Policy {
            profiles: p.bit(),
            ..Policy::only(p)
        })
    }
    fn validate(&self, role: &MemberFile) -> Result<()> {
        let d = &role.public.directory;
        ensure!((4..=3600).contains(&self.seconds));
        self.policy()?;
        if let Some(p) = self.projection {
            p.validate()?;
        }
        let vi = self.vip;
        ensure!(
            vi[0] != vi[1]
                && vi.iter().all(|ip| ip.is_private()
                    && !d
                        .members
                        .iter()
                        .any(|m| m.sources.contains(&IpAddr::V4(*ip)))
                    && role.public.address != IpAddr::V4(*ip)),
            "unsafe inner pair"
        );
        if let Some(ms) = self.switch_ms {
            ensure!(ms >= 2000 && ms + 3000 <= self.seconds * 1000);
            ensure!(
                d.members.iter().all(|m| m.sources.len() == 2
                    && m.sources[0] != m.sources[1]
                    && m.sources[0].is_ipv4() == m.sources[1].is_ipv4()),
                "two distinct addresses required"
            );
        } else {
            ensure!(!self.lose_ack)
        }
        Ok(())
    }
    fn tag(&self) -> Result<String> {
        Ok(format!(
            "bridge/{}",
            hex::encode(crate::hash(&[&canon(self)?]))
        ))
    }
}

#[derive(Default, Serialize)]
struct Meter {
    tx: [u64; 5],
    rx: [u64; 5],
    rx_bytes: [u64; 5],
    unsupported_ip: u64,
    denied_tx: u64,
    denied_rx: u64,
    duplicates: u64,
    suppressed_controls: u64,
    nic_drop: u64,
    after_drain: u64,
    peak_flows: usize,
    clock_ticks: u64,
    sync_tx: [u64; 2],
    sync_rx: [u64; 2],
    sync_invalid: u64,
}

struct Bridge {
    cfg: Config,
    tag: String,
    initiator: bool,
    directory: Directory,
    origin: Instant,
    start: Option<u64>,
    log: std::io::BufWriter<File>,
    agent: Agent,
    paths: Vec<PathIo>,
    engine: PeerEngine,
    flight: Option<Flight>,
    confirmed: bool,
    switched: bool,
    failed_warmup: bool,
    fault_used: bool,
    meter: Meter,
    flows: Vec<Five>,
    closed: bool,
    valid_until: u64,
    publisher: sync::Publisher,
}
impl Bridge {
    fn now(&self) -> u64 {
        self.origin.elapsed().as_micros() as u64
    }
    fn record_at(&mut self, us: u64, event: &str, data: Value) -> Result<()> {
        writeln!(self.log, "{}", json!({"us":us,"event":event,"data":data}))?;
        if matches!(
            event,
            "sample" | "up" | "drain_start" | "stop" | "ports" | "sync_tx" | "sync_rx"
        ) {
            self.log.flush()?
        }
        Ok(())
    }
    fn record(&mut self, event: &str, data: Value) -> Result<()> {
        self.record_at(self.now(), event, data)
    }
    fn begin(cfg: Config, m: MemberFile, dir: &Path) -> Result<Self> {
        let origin = Instant::now();
        let monotonic_us = conwutun_platform::monotonic_us()?;
        let tag = cfg.tag()?;
        let log = File::create_new(dir.join("events.jsonl"))?;
        let i = m.slot as usize;
        let d = &m.public.directory;
        let mut e = Endpoint::open(&m, d.members[i].sources[0], d.members[1 - i].sources[0], 1)?;
        let listen = (!e.initiator)
            .then(|| listener(e.source(), e.port))
            .transpose()?;
        let l = e.validate(
            listen.as_ref(),
            Request::new(Intent::open(&tag), cfg.policy()?),
        )?;
        drop(listen);
        let directory = path::directory(&m)?;
        let ready = path::ready(&l, &e, &directory, origin.elapsed().as_micros() as u64)?;
        let session = PeerSession::new(
            if i == 0 { Role::I } else { Role::R },
            ready.context(),
            &directory,
            cfg.vip,
            cfg.vip[1],
            cfg.projection.map(|p| p.base),
        )?;
        let until = crate::coord::codec::dec(&d.expires_ms)?.saturating_sub(e.control.clock.utc());
        let mut b = Self {
            publisher: sync::Publisher::new(
                ready.context().sid,
                dir,
                i == 1 && cfg.projection.is_some(),
            )?,
            cfg,
            tag,
            initiator: i == 0,
            directory,
            origin,
            start: None,
            log: std::io::BufWriter::new(log),
            agent: Agent::new(e),
            paths: Vec::with_capacity(4),
            engine: PeerEngine::new(session, 60_000_000),
            flight: None,
            confirmed: false,
            switched: false,
            failed_warmup: false,
            fault_used: false,
            meter: Meter::default(),
            flows: vec![],
            closed: false,
            valid_until: origin.elapsed().as_micros() as u64 + until * 1000,
        };
        b.record_at(0, "clock", json!({"origin_us":monotonic_us}))?;
        b.stage(l)?;
        Ok(b)
    }
    fn release(&mut self, shutdown: bool) -> Result<()> {
        let now = self.now();
        let mut idx = 0;
        while idx < self.paths.len() {
            if !shutdown && self.paths[idx].until.is_none_or(|end| end > now) {
                idx += 1;
                continue;
            }
            let mut p = self.paths.remove(idx);
            p.cancel_copies();
            let pid = b64(p.pid());
            let until = p.until;
            let unwritten = p.remaining();
            let stats = p.stats;
            let epoch = p.l.grant.epoch();
            drop(p.l);
            let at = self.now();
            self.record_at(
                at,
                if shutdown { "released" } else { "drained" },
                json!({"pid":pid,"epoch":epoch,"stats":stats,"remaining":unwritten,
                  "elapsed_us":until.map(|t|at.saturating_sub(t-DRAIN_US))}),
            )?;
        }
        Ok(())
    }
    fn drive(&mut self, nic: &mut dyn Interface, dir: &Path) -> Result<Value> {
        let timer = conwutun_platform::Timer::new()?;
        let mut sample = 0;
        let mut stopping = false;
        while !self.closed {
            let now = self.now();
            ensure!(now < self.valid_until, "membership expired");
            if conwutun_platform::interrupted() {
                bail!("interrupted")
            }
            self.engine.tick(now);
            self.release(false)?;
            self.progress()?;
            if self.start.is_none() {
                ensure!(now < 22_000_000, "startup timeout")
            }
            if self
                .start
                .is_some_and(|t| now >= t + self.cfg.seconds * 1_000_000)
            {
                stopping = true
            }
            if now >= sample {
                if dir.join("stop").exists() {
                    stopping = true
                }
                self.record(
                    "sample",
                    json!({"tx":self.meter.tx,"rx":self.meter.rx,"rx_bytes":self.meter.rx_bytes,
                    "pending":self.engine.pending(),"epoch":self.engine.session.routes.highest()}),
                )?;
                sample = now + 250_000;
            }
            if stopping {
                break;
            }
            if self.cfg.projection.is_some() && self.start.is_some() {
                self.publish()?;
            }
            let wait = self.pump(nic)?;
            self.meter.clock_ticks += 1;
            if wait > 0 {
                timer.wait(Duration::from_micros(wait))?
            }
        }
        let elapsed = self.now();
        ensure!(
            self.start.is_some()
                && self.flight.is_none()
                && self.confirmed
                && self.paths.iter().all(|p| !p.retired),
            "incomplete transaction"
        );
        ensure!(
            self.cfg.switch_ms.is_none() || self.switched,
            "test interrupted before migration"
        );
        ensure!(
            self.initiator || self.fault_used == self.cfg.lose_ack,
            "injection missing"
        );
        if !self.closed {
            for p in self
                .paths
                .iter_mut()
                .filter(|p| p.lane == Lane::L0 && p.writable())
            {
                p.send(Packet::system(Kind::Close, 1_000_000, &[0, 0]))?;
            }
        }
        ensure!(
            !self.failed_warmup,
            "new path failed before commit, previous route kept until stop"
        );
        let epoch = self.engine.session.routes.highest();
        self.engine.stop();
        self.release(true)?;
        ensure!(
            self.engine.used() == 0 && self.engine.counts.accounted() == self.engine.counts.input
        );
        self.record("stop", json!({"remote":self.closed,"epoch":epoch}))?;
        Ok(
            json!({"kind":"ct1-l3","tag":self.tag,"suite":self.cfg.suite,"slot":usize::from(!self.initiator),
            "epoch":epoch,"move":self.switched,"injected_ack_loss":self.fault_used,"elapsed_us":elapsed,
            "ready_us":self.start,"meter":self.meter,"ledger":self.engine.counts,"leases":self.engine.used()}),
        )
    }
}
#[cfg(any(target_os = "linux", windows))]
pub fn run(member: &Path, config: &Path, out: &Path) -> Result<()> {
    let cfg: Config = identity::read(config)?;
    let m: MemberFile = identity::read(member)?;
    m.key()?;
    m.public.validate(crate::coord::unix_ms()?)?;
    cfg.validate(&m)?;
    let i = m.slot as usize;
    fs::create_dir(out)?;
    let name = format!("ct1{:x}", std::process::id());
    let mut nic = conwutun_platform::Tun::open(&name, cfg.vip[i], cfg.vip[1 - i])?;
    if cfg.projection.is_some() {
        sync::meet(&cfg, &m, out)?;
    }
    let mut b = Bridge::begin(cfg, m, out)?;
    b.record("nic", json!({"name":name,"mtu":1280}))?;
    let report = b.drive(&mut nic, out);
    drop(nic);
    drop(b);
    let value = report?;
    writeln!(File::create_new(out.join("summary.json"))?, "{value}")?;
    Ok(())
}
