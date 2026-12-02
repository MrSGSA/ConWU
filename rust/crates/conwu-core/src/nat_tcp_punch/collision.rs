//! 1D stratified random grid collision planning for userspace raw TCP carriers
//! (Phantun / Mimic). Makes no assumption about sequential or modulo-structured
//! CGNAT allocation; guarantees birthday-bound coverage on pure-random pools
//! while eliminating modular resonance against strided or contiguous pools.

use serde::{Deserialize, Serialize};
use std::time::Duration;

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
    EdmDifferentIp,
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
        (EdmDifferentIp, _) | (_, EdmDifferentIp) => unreachable!(),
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
    debug_assert_eq!(STRATA_COUNT * STRATUM_WIDTH, PORT_DOMAIN_LEN);
    let mut rng = SplitMix64::new(seed);
    let mut ports = Vec::with_capacity(STRATA_COUNT);
    for stratum in 0..STRATA_COUNT {
        let base = PORT_MIN as usize + stratum * STRATUM_WIDTH;
        let offset = rng.next_bounded(STRATUM_WIDTH as u64) as usize;
        ports.push((base + offset) as u16);
    }
    for i in (1..ports.len()).rev() {
        let j = rng.next_bounded((i + 1) as u64) as usize;
        ports.swap(i, j);
    }
    ports
}

pub fn opener_local_ports(seed: u64, excluded: u16) -> Vec<u16> {
    let mut rng = SplitMix64::new(seed ^ 0x517c_c1b7_2722_0a95);
    let base = 24000u16 + rng.next_bounded(28000) as u16;
    let mut ports = Vec::with_capacity(EDM_OPEN_PORTS);
    let mut candidate = base;
    while ports.len() < EDM_OPEN_PORTS {
        if candidate >= PORT_MIN && candidate != excluded {
            ports.push(candidate);
        }
        candidate = if candidate == PORT_MAX { 24000 } else { candidate + 1 };
    }
    ports
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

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
