//! Three distinct measurements: discrete-event model, hot path, localhost TCP.
mod bench;
mod cipher;
mod clock;
mod coord;
mod coord_probe;
mod direct;
mod load;
mod localhost;
mod metrics;
mod model;
mod sniff;
use anyhow::{Context, Result, ensure};
use conwutun::{
    channel::{BUFFER, Channel, Pair},
    schedule::{Job, Pacer, Pool, Scheduler, serialization},
    wire::{Class, Kind, Packet, Profile, be32, be64},
};
use load::{Frame, SECOND, Source, Unit, media_time, mix};
use metrics::{Histogram, Summary};
use serde::Serialize;
use std::{
    fs::{self, OpenOptions},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    Base128,
    Base16,
    TF,
    TF2,
    TS,
    TS2,
    DF,
    DS,
}
impl Variant {
    const ALL: [Self; 8] = [
        Self::Base128,
        Self::Base16,
        Self::TF,
        Self::TF2,
        Self::TS,
        Self::TS2,
        Self::DF,
        Self::DS,
    ];
    fn label(self) -> &'static str {
        match self {
            Self::Base128 => "Baseline-TCP",
            Self::Base16 => "Baseline-16K",
            Self::TF => "T-F/1",
            Self::TF2 => "T-F/2",
            Self::TS => "T-S/1",
            Self::TS2 => "T-S/2",
            Self::DF => "D-Fast",
            Self::DS => "D-Stealth",
        }
    }
    fn profile(self) -> Option<Profile> {
        match self {
            Self::TF | Self::TF2 => Some(Profile::TF),
            Self::TS | Self::TS2 => Some(Profile::TS),
            Self::DF => Some(Profile::DFast),
            Self::DS => Some(Profile::DStealth),
            _ => None,
        }
    }
    fn base(self) -> bool {
        self.profile().is_none()
    }
    fn dual(self) -> bool {
        matches!(self, Self::TF2 | Self::TS2)
    }
    fn datagram(self) -> bool {
        matches!(self, Self::DF | Self::DS)
    }
    fn lane(self, c: Class) -> usize {
        usize::from(self.dual() && c == Class::Video)
    }
    fn overhead(self) -> usize {
        self.profile()
            .map_or(86 + 52, |p| p.ct_cost() + p.outer_cost(false))
    }
    fn batch(self, pacer: &Pacer, cost: usize) -> usize {
        match self {
            Self::Base128 => 128,
            Self::Base16 => 16,
            Self::DF | Self::DS => 1,
            _ => pacer.batch_limit(cost),
        }
    }
    fn max_bytes(self) -> usize {
        if self == Self::Base16 {
            16 * 1024
        } else {
            128 * 1500
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scenario {
    Lan,
    Wan,
    Loss(u16),
    Burst(u16),
    Step(u64),
}
impl Scenario {
    const ALL: [Self; 9] = [
        Self::Lan,
        Self::Wan,
        Self::Loss(1),
        Self::Loss(5),
        Self::Burst(3),
        Self::Burst(6),
        Self::Burst(12),
        Self::Step(5000),
        Self::Step(100000),
    ];
    fn label(self) -> String {
        match self {
            Self::Lan => "N0".into(),
            Self::Wan => "N1".into(),
            Self::Loss(n) => format!("N2-0.{n}"),
            Self::Burst(n) => format!("N3-{n}"),
            Self::Step(q) => format!("N5-{}ms", q / 1000),
        }
    }
    fn base_us(self) -> u64 {
        match self {
            Self::Lan => 1_000,
            Self::Wan | Self::Step(_) => 15_000,
            _ => 30_000,
        }
    }
    fn initial_bps(self) -> u64 {
        if self == Self::Lan {
            1_000_000_000
        } else {
            60_000_000
        }
    }
    fn step(self) -> bool {
        matches!(self, Self::Step(_))
    }
    fn rate(self, phase: usize) -> u64 {
        if self.step() {
            [60, 40, 24, 60][phase.min(3)] * 1_000_000
        } else {
            self.initial_bps()
        }
    }
    fn depth_us(self) -> u64 {
        if let Self::Step(q) = self { q } else { 100_000 }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct Tuning {
    pub burst_us: u64,
}
const SESSION: Tuning = Tuning {
    burst_us: conwutun::schedule::BURST_US,
};

pub struct Table {
    out: BufWriter<std::fs::File>,
    fields: Vec<String>,
}
impl Table {
    pub fn new(dir: &Path, name: &str) -> Result<Self> {
        let path = dir.join(name);
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .with_context(|| format!("create once: {}", path.display()))?;
        Ok(Self {
            out: BufWriter::new(file),
            fields: vec![],
        })
    }
    pub fn write(&mut self, row: &impl Serialize) -> Result<()> {
        let obj = serde_json::to_value(row)?;
        let map = obj.as_object().context("flat CSV row")?;
        if self.fields.is_empty() {
            self.fields = map.keys().cloned().collect();
            writeln!(self.out, "{}", self.fields.join(","))?;
        }
        ensure!(map.keys().eq(&self.fields), "inconsistent columns");
        for (i, v) in map.values().enumerate() {
            if i != 0 {
                self.out.write_all(b",")?;
            }
            if let Some(s) = v.as_str() {
                ensure!(!s.contains([',', '\n', '"', '\r']));
                self.out.write_all(s.as_bytes())?;
            } else if !v.is_null() {
                ensure!(v.is_number() || v.is_boolean());
                write!(self.out, "{v}")?;
            }
        }
        writeln!(self.out)?;
        self.out.flush()?;
        Ok(())
    }
}
pub fn run() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let _interrupt = matches!(
        args.first().map(String::as_str),
        Some("client" | "server" | "sniff-local" | "coord" | "cold" | "bridge" | "pin")
    )
    .then(conwutun_platform::Interrupt::install)
    .transpose()?;
    #[cfg(any(target_os = "linux", windows))]
    if let [cmd, member, config, out] = &args[..]
        && cmd == "bridge"
    {
        return conwutun::bridge::run(Path::new(member), Path::new(config), Path::new(out));
    }
    #[cfg(any(target_os = "linux", windows))]
    if let [cmd, mode, member, config, sid] = &args[..]
        && cmd == "pin"
    {
        return conwutun::bridge::pin(mode, Path::new(member), Path::new(config), sid);
    }
    if let [cmd, mode, out] = &args[..]
        && cmd == "cold"
    {
        return conwutun::cold::run(mode, Path::new(out));
    }
    if args.first().is_some_and(|a| a == "coord") {
        return coord::run(&args);
    }
    if matches!(
        args.first().map(String::as_str),
        Some("server" | "client" | "keygen")
    ) {
        return direct::run(&args);
    }
    ensure!(
        args.len() == 2,
        "usage: conwutun-proto model|cost|loop|loop-resume <output directory>"
    );
    let dir = PathBuf::from(&args[1]);
    fs::create_dir_all(&dir)?;
    match args[0].as_str() {
        "sniff-local" => sniff::run(&dir),
        "timer" => clock::probe(&dir),
        "idle" => clock::idle(&dir),
        "cipher" => cipher::run(&dir),
        "copies" => model::diversity_matrix(&dir, 2000),
        "timer-controls" => clock::controls(&dir),
        "n0-live" => localhost::diagnostic(&dir, clock::Mode::Live),
        "n0-legacy" => localhost::diagnostic(&dir, clock::Mode::Legacy),
        "n0-precise" => localhost::diagnostic(&dir, clock::Mode::Precise),
        "model" => model::matrix(&dir, SESSION),
        "cost" => bench::cost(&dir, SESSION),
        "loop" => localhost::run(&dir, SESSION, false),
        "loop-resume" => localhost::run(&dir, SESSION, true),
        _ => anyhow::bail!("unknown experiment"),
    }
}
