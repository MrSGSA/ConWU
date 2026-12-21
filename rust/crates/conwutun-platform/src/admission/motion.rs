//! Integer-only prediction. Both approvals and the final I/O boundary fit the
//! measured time series again. No peer-provided rate or port list is trusted.
use super::{
    media_port,
    profile::{COUNT, Mapping, WIDTHS, classify},
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

pub type Times = [u64; COUNT];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Motion {
    /// Additional allocations per second, in thousandths.
    pub rate_milli: u32,
    /// RMS residual in thousandths of an allocation.
    pub sigma_milli: u32,
    pub step: u16,
    pub width: Option<u16>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    pub center: u16,
    pub radius: u16,
    pub step: u16,
    pub block: Option<(u16, u16)>,
}

impl Window {
    /// Rank 0, +1, -1, +2, -2 ... Never snap a blocked port onto a neighbour.
    pub fn port(self, rank: u16) -> Option<u16> {
        if rank > 2 * self.radius {
            return None;
        }
        let offset = i32::from(rank.div_ceil(2)) * if rank.is_multiple_of(2) { -1 } else { 1 };
        let shifted = i32::from(self.center) + offset * i32::from(self.step);
        let port = if let Some((base, width)) = self.block {
            base.checked_add((shifted - i32::from(base)).rem_euclid(i32::from(width)) as u16)?
        } else {
            u16::try_from(shifted).ok()?
        };
        media_port(port).then_some(port)
    }
}

impl Motion {
    pub fn window(self, last: u16, elapsed_us: u64) -> Option<Window> {
        if self.rate_milli > 0 && elapsed_us > 1_500_000 {
            return None;
        }
        let ticks =
            (u64::from(self.rate_milli).checked_mul(elapsed_us)? + 500_000_000) / 1_000_000_000;
        if ticks > 96 || self.step == 0 {
            return None;
        }
        let advance = (1 + ticks) * u64::from(self.step);
        let block = self.width.map(|w| (last / w * w, w));
        let center = if let Some((base, w)) = block {
            base + ((u64::from(last - base) + advance) % u64::from(w)) as u16
        } else {
            last.checked_add(u16::try_from(advance).ok()?)?
        };
        let radius = if self.rate_milli == 0 {
            0
        } else {
            (1 + (u64::from(self.sigma_milli) * 2 + elapsed_us.div_ceil(200)).div_ceil(1000)).min(6)
                as u16
        };
        let window = Window {
            center,
            radius,
            step: self.step,
            block,
        };
        window.port(0)?;
        Some(window)
    }
}

/// Require two ordered bursts, four short intervals and one longer interval.
/// A modular fit needs an actual wrap and a unique supported modulus.
pub fn fit(obs: [SocketAddr; COUNT], seen: Times) -> (Mapping, Option<Motion>) {
    let plain = classify(obs);
    let Some(m) = estimate(obs, seen) else {
        return (plain, None);
    };
    let ports = obs.map(|a| a.port());
    let last = ports[COUNT - 1];
    let map = match m.width {
        None => Mapping::DeltaEdm {
            step: m.step,
            last_port: last,
            jitter: ports
                .windows(2)
                .map(|p| (p[1] - p[0]) - m.step)
                .max()
                .unwrap(),
            confidence: (1_000_000 / (1000 + m.sigma_milli)) as u16,
        },
        Some(w) => Mapping::PbaSequential {
            block_base: last / w * w,
            block_width: w,
            observed_ports: ports,
            cyclic_step: m.step,
        },
    };
    (map, Some(m))
}

fn estimate(obs: [SocketAddr; COUNT], seen: Times) -> Option<Motion> {
    if obs
        .iter()
        .any(|a| !a.is_ipv4() || a.ip() != obs[0].ip() || !media_port(a.port()))
    {
        return None;
    }
    let span = seen[5].checked_sub(seen[0])?;
    if !(110_000..=300_000).contains(&span) {
        return None;
    }
    let mut dt = [0; 5];
    for i in 0..5 {
        dt[i] = seen[i + 1].checked_sub(seen[i])?;
        if !(if i == 2 {
            55_000..=170_000
        } else {
            6_000..=40_000
        })
        .contains(&dt[i])
        {
            return None;
        }
    }
    let p = obs.map(|a| a.port());
    let wrap = p.windows(2).any(|w| w[1] < w[0]);
    let mut result = None;
    for width in std::iter::once(None).chain(WIDTHS.map(Some)) {
        if width.is_some() != wrap || width.is_some_and(|w| p.iter().any(|v| v / w != p[0] / w)) {
            continue;
        }
        let gaps: [u16; 5] = std::array::from_fn(|i| {
            (i32::from(p[i + 1]) - i32::from(p[i]))
                .rem_euclid(width.map(i32::from).unwrap_or(65536)) as u16
        });
        // At high load *every* short gap can contain a competing
        // allocation. Asymmetric sampling can give e.g. 2,2,5,2,3:
        // min=2 would reject the flight, but gcd=1 is consistent.
        let step = gaps.into_iter().reduce(|mut x, mut y| {
            while y != 0 {
                (x, y) = (y, x % y);
            }
            x
        })?;
        if step == 0
            || step > 1024
            || width.is_some_and(|w| step > w / 2)
            || gaps.contains(&0)
            || [0, 1, 3, 4].iter().any(|&i| gaps[i] / step > 3)
        {
            continue;
        }
        let excess = gaps.map(|x| u64::from(x / step - 1));
        let total: u64 = excess.iter().sum();
        let both_bursts = (excess[0] + excess[1] > 0) && (excess[3] + excess[4] > 0);
        if total > 16 || (total != 0 && excess[2] == 0 && !both_bursts) {
            continue;
        }
        let rate = (total * 1_000_000_000 + span / 2) / span;
        let errors: [u64; 5] = std::array::from_fn(|i| {
            (excess[i] * 1000).abs_diff((rate * dt[i] + 500_000) / 1_000_000)
        });
        if errors.iter().any(|x| *x > 1600) {
            continue;
        }
        let rms = (errors.map(|x| x * x).iter().sum::<u64>() / 5).isqrt();
        if rms > 950 || result.is_some() {
            return None;
        }
        result = Some(Motion {
            rate_milli: rate as u32,
            sigma_milli: rms as u32,
            step,
            width,
        });
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    const TIME: Times = [0, 17_000, 34_000, 134_000, 151_000, 168_000];
    fn ep(p: [u16; 6]) -> [SocketAddr; 6] {
        p.map(|x| SocketAddr::from(([192, 0, 2, 1], x)))
    }
    #[test]
    fn moving_prediction_has_no_free_port_input() {
        let (map, m) = fit(ep([32000, 32002, 32004, 32010, 32012, 32014]), TIME);
        assert!(matches!(
            map,
            Mapping::DeltaEdm {
                step: 2,
                jitter: 4,
                ..
            }
        ));
        let m = m.unwrap();
        assert_eq!(m.rate_milli, 11905);
        let w = m.window(32014, 250_000).unwrap();
        assert_eq!(
            [0, 1, 2].map(|i| w.port(i)),
            [Some(32022), Some(32024), Some(32020)]
        );
        assert!(w.port(2 * w.radius + 1).is_none());
        assert!(m.window(65534, 250_000).is_none() && m.window(32014, 2_000_000).is_none());
        assert!(m.window(48281, 250_000).is_none());
    }
    #[test]
    fn unequal_bursts_distinguish_background_from_a_doubled_step() {
        let t = [0, 17_000, 34_000, 115_000, 140_000, 168_000];
        for k in [1u16, 2, 4] {
            let p = [0, 2, 4, 9, 11, 14].map(|p| 32000 + p * k);
            let rate = fit(ep(p), t).1.unwrap();
            assert_eq!(rate.step, k);
            assert_eq!(rate.rate_milli, 53571);
            assert!(rate.sigma_milli < 500);
        }
        assert!(
            fit(ep([32000, 32002, 32004, 32009, 32009, 32012]), t)
                .1
                .is_none()
        );
        assert!(
            fit(ep([32000, 32008, 32010, 32015, 32017, 32020]), t)
                .1
                .is_none()
        );
    }
    #[test]
    fn wrap_is_in_block_and_bad_timing_does_not_invent_a_rate() {
        let p = ep([49212, 49213, 49214, 49153, 49154, 49155]);
        let (_, m) = fit(p, TIME);
        let m = m.unwrap();
        assert_eq!(m.width, Some(64));
        assert_eq!(m.window(49214, 250_000).unwrap().port(0), Some(49154));
        assert_eq!(fit(p, [0; 6]).1, None);
        assert!(
            fit(ep([32000, 32001, 32002, 32030, 32031, 32032]), TIME)
                .1
                .is_none()
        );
        assert!(
            fit(ep([32000, 32001, 32003, 32004, 32005, 32006]), TIME)
                .1
                .is_none()
        );
    }
}
