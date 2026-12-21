//! Deterministic compiler for a pair of signed observation flights. The wire plan
//! carries the program and its input proof, never a caller-defined port list.
use super::{
    fixture_pair, media_port,
    profile::{COUNT, Mapping, WIDTHS},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
};

mod focused;
pub use focused::{ObserverSet, compile_timed};

pub const STEP_MS: u16 = 17;
pub const MAX_PENDING: u16 = 256;
pub const LONG_ROUNDS: u8 = 6;
pub const LONG_COUNT: u16 = 240;
// One control connection and the six authenticated TCP observations.
pub(super) const COMPACT_COUNT: u16 = MAX_PENDING - COUNT as u16 - 1;
pub const WINDOW_US: u64 = 12_000_000;
pub const SETTLE_MS: u32 = 400;

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    #[default]
    Interactive,
    Background,
    PrePunch,
    FixtureShort,
}
impl Mode {
    pub fn cooldown_ms(self) -> u32 {
        match self {
            Self::Interactive => 0,
            Self::Background | Self::PrePunch => 130_000,
            Self::FixtureShort => 11_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    pub base: u16,
    pub width: u16,
}
impl Block {
    pub fn valid(self) -> bool {
        WIDTHS.contains(&self.width)
            && self.base.is_multiple_of(self.width)
            && self.base >= 1024
            && self.base.checked_add(self.width - 1).is_some()
    }
    pub fn wider(self, cap: u16) -> Self {
        if self.width >= cap || !self.valid() {
            return self;
        }
        let width = (self.width * 2).min(4096);
        Self {
            base: self.base / width * width,
            width,
        }
    }
    pub fn contains(self, port: u16) -> bool {
        port.checked_sub(self.base).is_some_and(|k| k < self.width)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Round {
    pub mode: Mode,
    /// Zero-based. A continuation has its own observation flight and H.
    pub index: u8,
    pub previous_h: Option<String>,
    pub initial: Option<[Block; 2]>,
}
impl Round {
    pub fn recheck(h: String) -> Self {
        Self {
            mode: Mode::Interactive,
            index: 1,
            previous_h: Some(h),
            initial: None,
        }
    }
    pub fn is_recheck(&self) -> bool {
        self.mode == Mode::Interactive
            && self.index == 1
            && self.initial.is_none()
            && self.previous_h.as_ref().is_some_and(|h| {
                B64.decode(h).is_ok_and(|v| {
                    v.len() == 32 && v.iter().any(|x| *x != 0) && B64.encode(v) == *h
                })
            })
    }
    pub fn valid(&self) -> bool {
        match (&self.previous_h, self.initial) {
            (Some(_), None) => self.is_recheck(),
            (None, None) => self.index == 0,
            (Some(h), Some(b)) => {
                self.mode != Mode::Interactive
                    && (1..LONG_ROUNDS).contains(&self.index)
                    && B64.decode(h).is_ok_and(|v| {
                        v.len() == 32 && v.iter().any(|x| *x != 0) && B64.encode(v) == *h
                    })
                    && b.iter().all(|x| {
                        x.valid()
                            && x.width
                                <= if self.mode == Mode::PrePunch {
                                    2048
                                } else {
                                    1024
                                }
                    })
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Strategy {
    EimBlock,
    DeltaBlock,
    TwoBlocks,
    Pool,
    FixedPair,
    MovingWindow,
}
impl Strategy {
    pub fn signed_method(self, fixture: bool) -> &'static str {
        let m = self.method();
        if fixture {
            m
        } else {
            m.strip_prefix("fixture_").unwrap_or(m)
        }
    }
    pub fn method(self) -> &'static str {
        match self {
            Self::EimBlock => "fixture_eim_block",
            Self::DeltaBlock => "fixture_delta_block",
            Self::TwoBlocks => "fixture_two_blocks",
            Self::Pool => "fixture_pool",
            Self::FixedPair => "fixed_pair",
            Self::MovingWindow => "moving_window",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Stage {
    pub blocks: [Option<Block>; 2],
    pub counts: [u16; 2],
    pub start_ms: u32,
    pub reply_ms: u32,
    pub end_ms: u32,
}
impl Stage {
    fn new(blocks: [Option<Block>; 2], counts: [u16; 2], start_ms: u32, anchor: usize) -> Self {
        Self::paced(blocks, counts, start_ms, anchor, STEP_MS)
    }
    fn paced(
        blocks: [Option<Block>; 2],
        counts: [u16; 2],
        start_ms: u32,
        anchor: usize,
        step_ms: u16,
    ) -> Self {
        // Allow one millisecond scheduling slack per step plus a guard.
        // A late sender never catches up by compressing the step.
        let span = |n: u16| u32::from(n) * u32::from(step_ms + 1) + 90;
        let reply_ms = start_ms + span(counts[anchor]);
        let end_ms = reply_ms + span(counts[1 - anchor]) + SETTLE_MS;
        Self {
            blocks,
            counts,
            start_ms,
            reply_ms,
            end_ms,
        }
    }
    pub fn total(&self) -> u16 {
        self.counts.iter().sum()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Batch {
    pub strategy: Strategy,
    pub round: Round,
    pub anchor: u8,
    pub step_ms: u16,
    pub max_pending: u16,
    pub max_rounds: u8,
    pub cooldown_ms: u32,
    pub total_per_gateway: u16,
    /// A fresh background round can use at most the aligned parents of
    /// the initial estimates, even if a later six-point fit is narrower.
    pub continuation_blocks: Option<[Block; 2]>,
    pub first: Stage,
    pub fallback: Option<Stage>,
}
impl Batch {
    pub fn end_ms(&self) -> u32 {
        self.fallback.as_ref().unwrap_or(&self.first).end_ms
    }
    pub fn counts(&self) -> [u16; 2] {
        std::array::from_fn(|i| {
            self.first.counts[i] + self.fallback.as_ref().map_or(0, |s| s.counts[i])
        })
    }
    pub fn next(&self, h: &str) -> Option<Round> {
        if self.round.index + 1 >= self.max_rounds {
            return None;
        }
        let [Some(a), Some(b)] = self.first.blocks else {
            return None;
        };
        Some(Round {
            mode: self.round.mode,
            index: self.round.index + 1,
            previous_h: Some(h.into()),
            initial: self.round.initial.or(Some([a, b])),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Candidate {
    pub source_port: u16,
    pub peer: SocketAddr,
    pub start_ms: u32,
    pub stop_ms: u32,
    pub phase: u8,
}
#[derive(Debug)]
pub struct Schedule {
    pub batch: Batch,
    pub lanes: [Vec<Candidate>; 2],
}
type Checked<T> = Result<T, &'static str>;

pub fn size(width: u16) -> u16 {
    match width {
        64 => 16,
        128 => 24,
        256 => 32,
        512 => 48,
        1024 => 64,
        2048 => 96,
        4096 => 128,
        _ => 0,
    }
}
fn basic(m: &Mapping) -> bool {
    matches!(m, Mapping::Eim { .. } | Mapping::DeltaEdm { jitter: 0, .. })
}
fn block(m: &Mapping) -> Option<Block> {
    if let Mapping::PbaRandom {
        block_base,
        block_width,
        ..
    } = m
    {
        Some(Block {
            base: *block_base,
            width: *block_width,
        })
    } else {
        None
    }
}
fn pool_ip(i: usize, ip: IpAddr) -> bool {
    let IpAddr::V4(v) = ip else { return false };
    let [a, b, c, d] = v.octets();
    matches!(d, 1 | 5 | 9 | 13) && fixture_pair(i, [a, b, c, 1].into())
}
fn pool(
    i: usize,
    mapping: &Mapping,
    samples: &[SocketAddr; COUNT],
    fixture: bool,
) -> Checked<Vec<SocketAddr>> {
    let Mapping::SmallPoolMultiIp {
        observed_ips,
        per_ip_mapping,
    } = mapping
    else {
        return Err("pool");
    };
    let n = observed_ips.len();
    if !(2..=4).contains(&n)
        || per_ip_mapping.len() != n
        || per_ip_mapping.iter().zip(observed_ips).any(|(p, &ip)| {
            p.ip != ip
                || (fixture && !pool_ip(i, ip))
                || !samples.iter().any(|s| s.ip() == ip)
                || p.observed_ports.is_empty()
                || p.observed_ports
                    .iter()
                    .any(|&v| v != p.observed_ports[0] || !media_port(v))
        })
    {
        return Err("unstable_or_unowned_pool");
    }
    // Prefer the last observed cycle for a rotating allocator. Fall back
    // to the remaining *observed* addresses if the order was irregular.
    let mut out = Vec::new();
    for &s in samples[COUNT - n..].iter().chain(samples) {
        if !out.contains(&s) {
            out.push(s);
        }
    }
    if out.len() != n {
        return Err("unstable_or_unowned_pool");
    }
    Ok(out)
}
fn predict(m: &Mapping, n: u16) -> Checked<u16> {
    let port = match m {
        Mapping::Eim { port } => Some(*port),
        Mapping::DeltaEdm {
            step,
            jitter: 0,
            last_port,
            ..
        } => step
            .checked_mul(n + 1)
            .and_then(|k| last_port.checked_add(k)),
        _ => None,
    }
    .ok_or("port_wrap")?;
    if !media_port(port) {
        return Err("reserved_endpoint");
    }
    Ok(port)
}

// A keyed, deterministic partial shuffle. No allocator seed or unobserved
// address enters the program. Rejection sampling avoids modulo bias.
fn draw(
    b: Block,
    n: u16,
    seed: &[u8; 32],
    slot: usize,
    phase: u8,
    used: &mut BTreeSet<u16>,
) -> Checked<Vec<u16>> {
    if !b.valid() {
        return Err("outside_authority");
    }
    let mut out = Vec::with_capacity(usize::from(n));
    for counter in 0..512u32 {
        let digest = Sha256::new()
            .chain_update(b"CT1/block/1")
            .chain_update(seed)
            .chain_update([slot as u8, phase])
            .chain_update(counter.to_be_bytes())
            .finalize();
        for pair in digest.chunks_exact(2) {
            let p = b.base + (u16::from_be_bytes([pair[0], pair[1]]) & (b.width - 1));
            if media_port(p) && used.insert(p) {
                out.push(p);
                if out.len() == usize::from(n) {
                    return Ok(out);
                }
            }
        }
    }
    Err("insufficient_safe_ports")
}
pub fn seed(nonces: [&str; 2]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"CT1/batch/1")
        .chain_update(nonces[0])
        .chain_update(nonces[1])
        .finalize()
        .into()
}

/// Requires the caller to check both owner/member signatures and the twelve
/// observation signatures. This pure function grants no I/O capability.
pub fn compile(
    samples: [[SocketAddr; COUNT]; 2],
    round: &Round,
    port: u16,
    seed: [u8; 32],
) -> Checked<Schedule> {
    compile_pair(samples, round, port, seed, true)
}

/// Compile only from six service observations per member. No target list
/// or unobserved IP is accepted, including for rotating small allocations.
pub fn compile_observed(
    samples: [[SocketAddr; COUNT]; 2],
    round: &Round,
    port: u16,
    seed: [u8; 32],
) -> Checked<Schedule> {
    if matches!(round.mode, Mode::FixtureShort | Mode::PrePunch) {
        return Err("invalid_round");
    }
    compile_pair(samples, round, port, seed, false)
}
fn compile_pair(
    samples: [[SocketAddr; COUNT]; 2],
    round: &Round,
    port: u16,
    seed: [u8; 32],
    fixture: bool,
) -> Checked<Schedule> {
    if !round.valid() || round.is_recheck() || !media_port(port) {
        return Err("invalid_round");
    }
    let maps = samples.map(super::profile::classify);
    let mut blocks = maps.each_ref().map(block);
    for i in 0..2 {
        if !samples[i][0].is_ipv4()
            || samples[i].iter().any(|ep| {
                !ep.is_ipv4()
                    || !super::unicast(ep.ip())
                    || samples[1 - i].iter().any(|x| x.ip() == ep.ip())
            })
            || (fixture
                && !matches!(maps[i], Mapping::SmallPoolMultiIp { .. })
                && !fixture_pair(i, samples[i][0].ip()))
        {
            return Err("outside_authority");
        }
    }
    if round.mode == Mode::PrePunch {
        return Err("invalid_round");
    }
    let long = round.mode != Mode::Interactive;
    let (anchor, strategy) = match blocks {
        [Some(a), Some(b)] => {
            if a.width.max(b.width) > 1024 {
                return Err("pair_budget_exceeded");
            }
            if !long && a.width.max(b.width) > 512 {
                return Err("background_required");
            }
            if let Some(initial) = round.initial {
                for i in 0..2 {
                    let expanded = initial[i].wider(1024);
                    if samples[i].iter().any(|s| !expanded.contains(s.port())) {
                        return Err("allocation_changed");
                    }
                    blocks[i] = Some(expanded);
                }
            }
            (0, Strategy::TwoBlocks)
        }
        [None, None] => {
            let i = maps.iter().position(basic).ok_or("unsupported_pair")?;
            (i, Strategy::Pool)
        }
        _ => {
            let i = usize::from(blocks[0].is_some());
            match maps[i] {
                Mapping::Eim { .. } => (i, Strategy::EimBlock),
                Mapping::DeltaEdm { jitter: 0, .. } => (i, Strategy::DeltaBlock),
                _ => return Err("unsupported_pair"),
            }
        }
    };
    if long && strategy != Strategy::TwoBlocks {
        return Err("background_pair_required");
    }
    let other = 1 - anchor;
    let pool = if strategy == Strategy::Pool {
        pool(other, &maps[other], &samples[other], fixture)?
    } else {
        Vec::new()
    };
    let cap = if strategy == Strategy::TwoBlocks {
        512
    } else {
        4096
    };
    let wider = blocks.map(|b| b.map(|v| v.wider(cap)));
    let expand = !long && wider != blocks && wider.iter().flatten().all(|b| b.valid());
    let counts = match strategy {
        Strategy::Pool => {
            let mut c = [pool.len() as u16; 2];
            if matches!(maps[anchor], Mapping::Eim { .. }) {
                c[other] = 1;
            }
            c
        }
        Strategy::TwoBlocks => [0, 1].map(|i| {
            blocks[1 - i]
                .unwrap()
                .width
                .min(if expand { 192 } else { LONG_COUNT })
        }),
        _ => [size(blocks[other].unwrap().width); 2],
    };
    let first = Stage::new(blocks, counts, 0, anchor);
    let fallback = if expand {
        let second = if strategy == Strategy::TwoBlocks {
            [0, 1].map(|i| (MAX_PENDING - counts[i]).min(wider[1 - i].unwrap().width - counts[i]))
        } else {
            [size(wider[other].unwrap().width); 2]
        };
        Some(Stage::new(wider, second, first.end_ms, anchor))
    } else {
        None
    };
    let max_rounds = if long { LONG_ROUNDS } else { 1 };
    let mut batch = Batch {
        strategy,
        round: round.clone(),
        anchor: anchor as u8,
        step_ms: STEP_MS,
        max_pending: MAX_PENDING,
        max_rounds,
        cooldown_ms: round.mode.cooldown_ms(),
        total_per_gateway: 0,
        continuation_blocks: if long && round.index + 1 < LONG_ROUNDS {
            Some([0, 1].map(|i| {
                round
                    .initial
                    .map_or(blocks[i].unwrap(), |initial| initial[i])
                    .wider(1024)
            }))
        } else {
            None
        },
        first,
        fallback,
    };
    if batch
        .counts()
        .into_iter()
        .any(|v| v > MAX_PENDING || v == 0)
        || batch.end_ms() > 10_800
    {
        return Err("pair_budget_exceeded");
    }
    batch.total_per_gateway = if long {
        u16::from(max_rounds) * LONG_COUNT
    } else {
        batch.counts().into_iter().max().unwrap()
    };
    let mut lanes: [Vec<Candidate>; 2] = [vec![], vec![]];
    for (i, lane) in lanes.iter_mut().enumerate() {
        let j = 1 - i;
        let mut used = BTreeSet::new();
        for (phase, s) in std::iter::once(&batch.first)
            .chain(&batch.fallback)
            .enumerate()
        {
            let n = s.counts[i];
            let remote = if let Some(b) = s.blocks[j] {
                draw(b, n, &seed, j, phase as u8, &mut used)?
                    .into_iter()
                    .map(|p| SocketAddr::new(samples[j][0].ip(), p))
                    .collect()
            } else if strategy == Strategy::Pool && i == anchor {
                pool.clone()
            } else {
                (0..n)
                    .map(|k| {
                        Ok(SocketAddr::new(
                            samples[j][0].ip(),
                            predict(&maps[j], lane.len() as u16 + k)?,
                        ))
                    })
                    .collect::<Checked<Vec<_>>>()?
            };
            for peer in remote {
                let source_port = if i == other && strategy == Strategy::EimBlock {
                    port.checked_add(lane.len() as u16)
                        .filter(|p| media_port(*p))
                        .ok_or("reserved_endpoint")?
                } else {
                    port
                };
                let (start_ms, stop_ms) = if i == anchor {
                    (s.start_ms, s.reply_ms)
                } else {
                    (s.reply_ms, s.end_ms - SETTLE_MS)
                };
                if lane
                    .iter()
                    .any(|c| c.source_port == source_port && c.peer == peer)
                {
                    return Err("duplicate_tuple");
                }
                lane.push(Candidate {
                    source_port,
                    peer,
                    start_ms,
                    stop_ms,
                    phase: phase as u8,
                });
            }
        }
    }
    Ok(Schedule { batch, lanes })
}
