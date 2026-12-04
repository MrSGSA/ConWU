//! 1D stratified random grid collision planning for userspace raw TCP carriers
//! (Phantun / Mimic). Distribute global candidates across the entire port
//! domain, with an optional prioritized prefix for a measured allocation window.

use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::Ipv4Addr, ops::Range, time::Duration};

pub const PORT_MIN: u16 = 1024;
pub const PORT_MAX: u16 = 65535;
pub const PORT_DOMAIN_LEN: usize = (PORT_MAX as usize) - (PORT_MIN as usize) + 1;
pub const STRATA_COUNT: usize = 384;
pub const STRATUM_WIDTH: usize = 168;
pub const EDM_OPEN_PORTS: usize = 256;
pub const COLLISION_ROUNDS: usize = 2;

pub const PACING_INTERVAL: Duration = Duration::from_millis(3);
pub const EIM_SPRAY_DELAY: Duration = Duration::from_millis(400);
pub const EDM_SECOND_PULSE_DELAY: Duration = Duration::from_millis(1600);
pub const COLLISION_ROUND_WINDOW: Duration = Duration::from_secs(5);
pub const COLLISION_ROUND_COOLDOWN: Duration = Duration::from_millis(1200);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatMappingKind {
    #[default]
    Unknown,
    Eim,
    EdmSameIp,
    EdmIncremental,
    EdmBoundedPool,
    EdmRandom,
    EdmDifferentIp,
}

impl NatMappingKind {
    // The established coordinator protocol only recognizes the broad mapping kinds.
    pub fn coarse(self) -> Self {
        match self {
            Self::EdmIncremental | Self::EdmBoundedPool | Self::EdmRandom => Self::EdmSameIp,
            kind => kind,
        }
    }

    pub fn weak_symmetric(self) -> bool {
        matches!(self, Self::EdmIncremental | Self::EdmBoundedPool)
    }
}

pub const MAX_PORT_SAMPLES: usize = 12;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PortHint {
    pub public_ip: Ipv4Addr,
    pub kind: NatMappingKind,
    pub ports: Vec<u16>,
}

impl PortHint {
    pub fn valid_for(&self, public_ip: Ipv4Addr) -> bool {
        self.public_ip == public_ip && self.kind.coarse() == NatMappingKind::EdmSameIp
            && (2..=MAX_PORT_SAMPLES).contains(&self.ports.len())
            && self.ports.iter().all(|&port| port >= PORT_MIN)
            && self.ports.windows(2).any(|pair| pair[0] != pair[1])
            && (self.kind == NatMappingKind::EdmSameIp || self.kind == classify_port_samples(&self.ports))
    }

    fn block(&self) -> Option<Range<usize>> {
        if !self.valid_for(self.public_ip) || self.kind == NatMappingKind::EdmRandom {
            return None;
        }
        let last = usize::from(*self.ports.last()?);
        let base = last & !511;
        let width = if self.ports.iter().all(|&port| usize::from(port) & !511 == base) { 512 } else { 1024 };
        let start = last & !(width - 1);
        Some(start..start + width)
    }

    /// Preserve all live candidates, but try the ones supported by the
    /// measured allocation window first when both peers use symmetric NAT.
    pub fn rank_prediction(&self, candidates: &mut [u16]) {
        if !self.kind.weak_symmetric() { return; }
        let Some(block) = self.block() else { return; };
        let last = i32::from(*self.ports.last().unwrap());
        let anchor = if self.kind == NatMappingKind::EdmIncremental {
            last + last - i32::from(self.ports[self.ports.len() - 2])
        } else {
            last
        };
        candidates.sort_by_key(|&port| {
            (!block.contains(&usize::from(port)), if self.kind == NatMappingKind::EdmIncremental {
                (i32::from(port) - anchor).unsigned_abs()
            } else {
                self.ports.iter().map(|&sample| u32::from(port.abs_diff(sample))).min().unwrap_or_default()
            })
        });
    }
}

/// Call only after confirming destination-dependent mapping on the same IPv4.
pub fn classify_port_samples(ports: &[u16]) -> NatMappingKind {
    use NatMappingKind::*;
    if ports.len() < 6 || ports.iter().any(|&port| port < PORT_MIN) {
        return EdmSameIp;
    }
    let step = i32::from(ports[1]) - i32::from(ports[0]);
    let regular = step != 0 && ports.windows(2).all(|pair| i32::from(pair[1]) - i32::from(pair[0]) == step);
    if regular && step.abs() <= 16 {
        return EdmIncremental;
    }
    let unique: HashSet<_> = ports.iter().copied().collect();
    if unique.len() < 6 { return EdmSameIp; }
    let first = ports[0] / 1024;
    if ports.iter().all(|&port| port / 1024 == first) {
        return EdmBoundedPool;
    }
    if !regular && ports.len() >= 8 && unique.len() >= 8 {
        let blocks: HashSet<_> = ports.iter().map(|&port| port / 1024).collect();
        let min = *ports.iter().min().unwrap();
        let max = *ports.iter().max().unwrap();
        let jumps = ports.windows(2).filter(|pair| pair[0].abs_diff(pair[1]) >= 1024).count();
        if blocks.len() >= 4 && max - min >= 4096 && jumps * 2 >= ports.len() {
            return EdmRandom;
        }
    }
    EdmSameIp
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CollisionRound {
    pub sprayer: u8,
    pub opener: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CollisionAction {
    StopRecommendIpv6,
    UnsupportedTwoDimensional,
    Run(Vec<CollisionRound>),
}

pub fn negotiate_collision(
    slot_a: u8,
    mapping_a: NatMappingKind,
    slot_b: u8,
    mapping_b: NatMappingKind,
) -> CollisionAction {
    use NatMappingKind::*;
    let (mapping_a, mapping_b) = (mapping_a.coarse(), mapping_b.coarse());
    if mapping_a == EdmDifferentIp || mapping_b == EdmDifferentIp {
        return CollisionAction::StopRecommendIpv6;
    }
    match (mapping_a, mapping_b) {
        (EdmSameIp, EdmSameIp) => CollisionAction::UnsupportedTwoDimensional,
        (Eim, EdmSameIp) => CollisionAction::Run(vec![
            CollisionRound { sprayer: slot_a, opener: slot_b },
            CollisionRound { sprayer: slot_a, opener: slot_b },
        ]),
        (EdmSameIp, Eim) => CollisionAction::Run(vec![
            CollisionRound { sprayer: slot_b, opener: slot_a },
            CollisionRound { sprayer: slot_b, opener: slot_a },
        ]),
        (Eim, Unknown) => CollisionAction::Run(vec![
            CollisionRound { sprayer: slot_a, opener: slot_b },
            CollisionRound { sprayer: slot_b, opener: slot_a },
        ]),
        (Unknown, Eim) => CollisionAction::Run(vec![
            CollisionRound { sprayer: slot_b, opener: slot_a },
            CollisionRound { sprayer: slot_a, opener: slot_b },
        ]),
        (EdmSameIp, Unknown) => CollisionAction::Run(vec![
            CollisionRound { sprayer: slot_b, opener: slot_a },
            CollisionRound { sprayer: slot_b, opener: slot_a },
        ]),
        (Unknown, EdmSameIp) => CollisionAction::Run(vec![
            CollisionRound { sprayer: slot_a, opener: slot_b },
            CollisionRound { sprayer: slot_a, opener: slot_b },
        ]),
        (Unknown, Unknown) | (Eim, Eim) => {
            let (first, second) = (slot_a.min(slot_b), slot_a.max(slot_b));
            CollisionAction::Run(vec![
                CollisionRound { sprayer: first, opener: second },
                CollisionRound { sprayer: second, opener: first },
            ])
        }
        _ => unreachable!("only coarse mapping kinds are used for role negotiation"),
    }
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_bounded(&mut self, bound: u64) -> u64 {
        debug_assert!(bound > 0);
        let threshold = bound.wrapping_neg() % bound;
        loop {
            let value = self.next_u64();
            if value >= threshold {
                return value % bound;
            }
        }
    }
}

pub fn stratified_grid_ports(seed: u64) -> Vec<u16> {
    stratified_grid_ports_with_hint(seed, STRATA_COUNT, None)
}

pub fn stratified_grid_ports_with_hint(seed: u64, count: usize, hint: Option<&PortHint>) -> Vec<u16> {
    let count = count.min(STRATA_COUNT);
    let mut rng = SplitMix64::new(seed);
    let mut ports = Vec::with_capacity(count);
    let mut chosen = HashSet::new();
    if let Some(block) = hint.and_then(PortHint::block) {
        let neighbor = (block.start.saturating_sub(512).max(usize::from(PORT_MIN)))
            ..(block.end + 512).min(usize::from(PORT_MAX) + 1);
        for index in 0..count / 5 {
            let range = if index % 5 == 4 { &neighbor } else { &block };
            let port = draw(&mut rng, range.clone(), &chosen);
            chosen.insert(port);
            ports.push(port);
        }
    }
    let prefix = ports.len();
    let remaining = count - prefix;
    for stratum in 0..remaining {
        let low = usize::from(PORT_MIN) + stratum * PORT_DOMAIN_LEN / remaining;
        let high = usize::from(PORT_MIN) + (stratum + 1) * PORT_DOMAIN_LEN / remaining;
        ports.push(draw(&mut rng, low..high, &chosen));
    }
    for i in (prefix + 1..ports.len()).rev() {
        let j = prefix + rng.next_bounded((i - prefix + 1) as u64) as usize;
        ports.swap(i, j);
    }
    ports
}

/// Both peers derive the same partition from the parent round, even when they
/// use different spray budgets, port hints, or trade roles in the second subround.
pub struct SprayPermutation {
    lanes: [Vec<u16>; COLLISION_ROUNDS],
}

impl SprayPermutation {
    pub fn new(seed: u64) -> Self {
        let mut rng = SplitMix64::new(seed);
        let mut ports: Vec<_> = (PORT_MIN..=PORT_MAX).collect();
        for tail in (1..ports.len()).rev() {
            let index = rng.next_bounded((tail + 1) as u64) as usize;
            ports.swap(tail, index);
        }
        let mut lanes = std::array::from_fn(|_| Vec::with_capacity(PORT_DOMAIN_LEN / COLLISION_ROUNDS));
        for (index, port) in ports.into_iter().enumerate() {
            lanes[index % COLLISION_ROUNDS].push(port);
        }
        Self { lanes }
    }

    pub fn spray(&self, subround: usize, count: usize, hint: Option<&PortHint>, used: &HashSet<u16>) -> Vec<u16> {
        let Some(lane) = self.lanes.get(subround) else { return Vec::new(); };
        let count = count.min(lane.len());
        let mut selected = HashSet::with_capacity(count);
        let mut ports = Vec::with_capacity(count);
        if let Some(block) = hint.and_then(PortHint::block) {
            let preferred = count / 5;
            let near = block.start.saturating_sub(512)..(block.end + 512);
            let (block, near) = (&block, &near);
            let candidate = |in_block| lane.iter().copied().filter(move |port| {
                let value = usize::from(*port);
                !used.contains(port) && if in_block { block.contains(&value) } else { near.contains(&value) }
            });
            let mut inside = candidate(true);
            let mut adjacent = candidate(false);
            for i in 0..preferred {
                let port = if i % 5 == 4 { adjacent.find(|port| !selected.contains(port)) }
                    else { inside.find(|port| !selected.contains(port)) };
                if let Some(port) = port.or_else(|| adjacent.find(|port| !selected.contains(port))) {
                    selected.insert(port);
                    ports.push(port);
                }
            }
        }
        let remaining = count - ports.len();
        if remaining == 0 { return ports; }
        let mut strata = vec![None; remaining];
        for &port in lane {
            let index = (usize::from(port) - usize::from(PORT_MIN)) * remaining / PORT_DOMAIN_LEN;
            if strata[index].is_none() && !used.contains(&port) && !selected.contains(&port) {
                strata[index] = Some(port);
            }
        }
        // Keep the pseudo-random order within this lane instead of scanning the strata in port order.
        let grid: HashSet<_> = strata.into_iter().flatten().collect();
        ports.extend(lane.iter().copied().filter(|port| grid.contains(port)));
        selected.extend(grid);
        for &port in lane {
            if ports.len() >= count { break; }
            if !used.contains(&port) && selected.insert(port) { ports.push(port); }
        }
        ports
    }
}

fn draw(rng: &mut SplitMix64, range: Range<usize>, chosen: &HashSet<u16>) -> u16 {
    loop {
        let port = (range.start + rng.next_bounded(range.len() as u64) as usize) as u16;
        if !chosen.contains(&port) { return port; }
    }
}

pub fn opener_local_ports(seed: u64, excluded: u16) -> Vec<u16> {
    opener_local_ports_count(seed, excluded, EDM_OPEN_PORTS)
}

pub fn opener_local_ports_count(seed: u64, excluded: u16, count: usize) -> Vec<u16> {
    let mut rng = SplitMix64::new(seed ^ 0x517c_c1b7_2722_0a95);
    let base = 24000u16 + rng.next_bounded(28000) as u16;
    (base..).filter(|&port| port != excluded).take(count.min(EDM_OPEN_PORTS)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn biased_prefix_uses_measured_blocks_and_the_rest_spans_the_domain() {
        for center in [1024, 23801, 65024] {
            let hint = PortHint {
                public_ip: Ipv4Addr::new(198, 51, 100, 10),
                kind: NatMappingKind::EdmSameIp,
                ports: vec![center, center + 8],
            };
            let block = hint.block().unwrap();
            for seed in 0..12 {
                let ports = stratified_grid_ports_with_hint(seed, STRATA_COUNT, Some(&hint));
                assert_eq!(ports.len(), STRATA_COUNT);
                assert_eq!(ports.iter().collect::<HashSet<_>>().len(), STRATA_COUNT);
                let prefix = STRATA_COUNT / 5;
                assert!(ports[..prefix].iter().enumerate().all(|(i, &port)| {
                    i % 5 == 4 || block.contains(&usize::from(port))
                }));
                let rest = &ports[prefix..];
                let span = PORT_DOMAIN_LEN / rest.len() + 1;
                assert!(usize::from(*rest.iter().min().unwrap() - PORT_MIN) < span);
                assert!(usize::from(PORT_MAX - *rest.iter().max().unwrap()) < span);
            }
        }
    }

    #[test]
    fn symmetric_profiles_require_sufficient_consistent_samples() {
        use NatMappingKind::*;
        assert_eq!(classify_port_samples(&[1024, 1026, 1028, 1030, 1032, 1034]), EdmIncremental);
        assert_eq!(classify_port_samples(&[1034, 1032, 1030, 1028, 1026, 1024]), EdmIncremental);
        let bounded = vec![25000, 25030, 24700, 25462, 25008, 24991];
        assert_eq!(classify_port_samples(&bounded), EdmBoundedPool);
        let hint = PortHint { public_ip: Ipv4Addr::LOCALHOST, kind: EdmBoundedPool, ports: bounded };
        let mut candidates = [39000, 25007, 10240, 25464];
        hint.rank_prediction(&mut candidates);
        assert_eq!(&candidates[..2], &[25007, 25464]);
        let scattered = vec![42000, 25000, 43100, 26000, 31000, 34000, 61000, 56000];
        assert_eq!(classify_port_samples(&scattered), EdmRandom);
        assert_eq!(classify_port_samples(&scattered[..4]), EdmSameIp);
        assert_eq!(classify_port_samples(&[4096, 8192, 12288, 16384, 20480, 24576, 28672, 32768]), EdmSameIp);
        let random = PortHint { public_ip: Ipv4Addr::LOCALHOST, kind: EdmRandom, ports: scattered };
        assert_eq!(
            stratified_grid_ports_with_hint(99, STRATA_COUNT, Some(&random)),
            stratified_grid_ports(99),
        );
    }

    #[test]
    fn stratified_grid_covers_all_384_buckets_without_duplicates_or_mod_resonance() {
        let ports = stratified_grid_ports(0x1234_5678_9abc_def0);
        assert_eq!(ports.len(), STRATA_COUNT);
        let unique: HashSet<u16> = ports.iter().copied().collect();
        assert_eq!(unique.len(), STRATA_COUNT);
        let mut seen_strata = [false; STRATA_COUNT];
        let mut mod4 = [0usize; 4];
        for &port in &ports {
            assert!((PORT_MIN..=PORT_MAX).contains(&port));
            let bucket = ((port - PORT_MIN) as usize) / STRATUM_WIDTH;
            assert!(!seen_strata[bucket]);
            seen_strata[bucket] = true;
            mod4[(port % 4) as usize] += 1;
        }
        assert!(seen_strata.into_iter().all(|hit| hit));
        assert!(mod4.into_iter().all(|count| count >= 60), "skewed mod4: {mod4:?}");
        assert_ne!(ports, stratified_grid_ports(0xfedc_ba98_7654_3210));
    }

    #[test]
    fn collision_role_negotiation_handles_all_triage_combinations() {
        use NatMappingKind::*;
        assert_eq!(negotiate_collision(0, EdmDifferentIp, 1, Eim), CollisionAction::StopRecommendIpv6);
        assert_eq!(negotiate_collision(0, EdmSameIp, 1, EdmSameIp), CollisionAction::UnsupportedTwoDimensional);
        assert_eq!(
            negotiate_collision(0, EdmSameIp, 1, Eim),
            CollisionAction::Run(vec![
                CollisionRound { sprayer: 1, opener: 0 },
                CollisionRound { sprayer: 1, opener: 0 },
            ])
        );
        assert_eq!(
            negotiate_collision(0, Unknown, 1, Unknown),
            CollisionAction::Run(vec![
                CollisionRound { sprayer: 0, opener: 1 },
                CollisionRound { sprayer: 1, opener: 0 },
            ])
        );
    }

    #[test]
    fn pure_random_baseline_meets_expected_birthday_collision_rate() {
        let mut rng = SplitMix64::new(42);
        let trials = 512;
        let (mut r1, mut r2) = (0usize, 0usize);
        for trial in 0..trials {
            let mut edm_ports = HashSet::with_capacity(EDM_OPEN_PORTS);
            while edm_ports.len() < EDM_OPEN_PORTS {
                edm_ports.insert(PORT_MIN + rng.next_bounded(PORT_DOMAIN_LEN as u64) as u16);
            }
            let hit1 = stratified_grid_ports(1000 + trial as u64 * 2).iter().any(|p| edm_ports.contains(p));
            let hit2 = hit1 || stratified_grid_ports(1001 + trial as u64 * 2).iter().any(|p| edm_ports.contains(p));
            r1 += usize::from(hit1);
            r2 += usize::from(hit2);
        }
        assert!(r1 * 100 / trials >= 72, "round1={r1}/{trials}");
        assert!(r2 * 100 / trials >= 92, "two_rounds={r2}/{trials}");
    }
}
    #[test]
    fn spray_permutation_separates_subrounds_and_retries_with_different_budgets_and_hints() {
        let plan = SprayPermutation::new(76543210);
        let hint = PortHint {
            public_ip: Ipv4Addr::new(198, 51, 100, 10), kind: NatMappingKind::EdmSameIp,
            ports: vec![23801, 23804],
        };
        let first = plan.spray(0, 512, Some(&hint), &HashSet::new());
        let mut used: HashSet<_> = first.iter().copied().collect();
        assert_eq!(first.len(), 512);
        assert_eq!(used.len(), first.len());
        let retry = plan.spray(0, 384, Some(&hint), &used);
        assert_eq!(retry.len(), 384);
        assert!(retry.iter().all(|&port| used.insert(port)));
        let second = SprayPermutation::new(76543210).spray(1, 480, Some(&hint), &HashSet::new());
        assert_eq!(second.len(), 480);
        assert!(second.iter().all(|&port| used.insert(port)));
    }
