pub const COUNT: usize = 6;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
};

pub const WIDTHS: [u16; 7] = [64, 128, 256, 512, 1024, 2048, 4096];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerIpMapping {
    pub ip: IpAddr,
    pub observed_ports: Vec<u16>,
}

/// These are six-sample hypotheses, never proof of a population distribution.
/// Confidence is a fit score in per mille, not a calibrated probability.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Mapping {
    Eim {
        port: u16,
    },
    DeltaEdm {
        step: u16,
        jitter: u16,
        last_port: u16,
        confidence: u16,
    },
    PbaSequential {
        block_base: u16,
        block_width: u16,
        observed_ports: [u16; COUNT],
        cyclic_step: u16,
    },
    PbaRandom {
        block_base: u16,
        block_width: u16,
        observed_ports: [u16; COUNT],
    },
    SmallPoolMultiIp {
        observed_ips: Vec<IpAddr>,
        per_ip_mapping: Vec<PerIpMapping>,
    },
    LargePoolMultiIp {
        observed_ips: Vec<IpAddr>,
    },
    WideRandomEdm {
        span: u16,
        unique: u8,
    },
    Inconclusive,
}
impl Mapping {
    pub fn family(&self) -> &'static str {
        match self {
            Self::Eim { .. } => "Eim",
            Self::DeltaEdm { .. } => "DeltaEdm",
            Self::PbaSequential { .. } => "PbaSequential",
            Self::PbaRandom { .. } => "PbaRandom",
            Self::SmallPoolMultiIp { .. } => "SmallPoolMultiIp",
            Self::LargePoolMultiIp { .. } => "LargePoolMultiIp",
            Self::WideRandomEdm { .. } => "WideRandomEdm",
            Self::Inconclusive => "Inconclusive",
        }
    }
    pub fn caveat(&self) -> &'static str {
        match self {
            Self::Eim { .. } => "本次同源 TCP 样本映射一致，过滤行为未知",
            Self::DeltaEdm { .. } => "步长仅描述当前序列，置信分为拟合度，其他连接可能打断序列",
            Self::PbaSequential { .. } => "块内循环步长唯一拟合，仅适用于当前样本",
            Self::PbaRandom { .. } => {
                "最小对齐块是宽度下界，未拟合出下一端口，不能证明随机分布或端口所有权"
            }
            Self::SmallPoolMultiIp { .. } => "当前批次复用了少量出口，只允许已签收的地址和稳定端口",
            Self::LargePoolMultiIp { .. } => "六次观测超过四个出口，不推测该地址族的对端",
            Self::WideRandomEdm { .. } => "端口离散，六个样本无法证明全空间均匀随机",
            Self::Inconclusive => "证据不足，不外推",
        }
    }
    pub fn coarse(&self) -> &'static str {
        match self {
            Self::Eim { .. } => "likely_eim",
            Self::Inconclusive => "unknown",
            _ => "dependent",
        }
    }
}

/// Order by acceptance at the two listeners on the same service clock.
/// Sorting by port, or by TLS response completion time, invents correlations.
pub fn classify(samples: [SocketAddr; COUNT]) -> Mapping {
    if samples
        .iter()
        .any(|a| a.port() == 0 || a.is_ipv4() != samples[0].is_ipv4())
    {
        return Mapping::Inconclusive;
    }
    let ips: BTreeSet<_> = samples.iter().map(|x| x.ip()).collect();
    if ips.len() > 1 {
        let observed_ips: Vec<_> = ips.into_iter().collect();
        if observed_ips.len() > 4 {
            return Mapping::LargePoolMultiIp { observed_ips };
        }
        let per_ip_mapping: Vec<_> = observed_ips
            .iter()
            .map(|&ip| PerIpMapping {
                ip,
                observed_ports: samples
                    .iter()
                    .filter(|a| a.ip() == ip)
                    .map(SocketAddr::port)
                    .collect(),
            })
            .collect();
        // One long run and a single address change can be a route switch.
        if per_ip_mapping
            .iter()
            .filter(|r| r.observed_ports.len() >= 2)
            .count()
            < 2
        {
            return Mapping::Inconclusive;
        }
        return Mapping::SmallPoolMultiIp {
            observed_ips,
            per_ip_mapping,
        };
    }
    let p = samples.map(|x| x.port());
    let distinct: BTreeSet<_> = p.into_iter().collect();
    let lo = *distinct.first().unwrap();
    let hi = *distinct.last().unwrap();
    if lo == hi {
        return Mapping::Eim { port: lo };
    }
    if distinct.len() < 4 {
        return Mapping::Inconclusive;
    }
    if p.windows(2).all(|w| w[1] > w[0]) {
        let mut gaps: [u16; COUNT - 1] = std::array::from_fn(|i| p[i + 1] - p[i]);
        gaps.sort_unstable();
        let d = gaps[2];
        let j = (d - gaps[0]).max(gaps[4] - d);
        // Reject a ramp with one large jump. Preserve exact +N even when
        // its observed range doesn't fit any small aligned block.
        if j == 0
            || (lo / 4096 != hi / 4096
                && j <= 2.max(d / 4)
                && gaps.iter().filter(|&&x| x == d).count() >= 3)
        {
            let error: u32 = gaps.iter().map(|x| u32::from(x.abs_diff(d))).sum();
            let total = u32::from(d) * 5;
            return Mapping::DeltaEdm {
                step: d,
                jitter: j,
                last_port: p[COUNT - 1],
                confidence: (1000 * total / (total + error)) as u16,
            };
        }
    }
    let possible_widths: Vec<_> = WIDTHS.into_iter().filter(|w| lo / w == hi / w).collect();
    if let Some(&w) = possible_widths.first() {
        let base = lo / w * w;
        let fits: Vec<_> = possible_widths
            .iter()
            .filter_map(|&width| {
                let mut steps = p.windows(2).map(|t| {
                    (i32::from(t[1]) - i32::from(t[0])).rem_euclid(i32::from(width)) as u16
                });
                let step = steps.next()?;
                (step != 0 && steps.all(|d| d == step) && p.windows(2).any(|v| v[0] > v[1]))
                    .then_some((width, step))
            })
            .collect();
        // A unique modular fit is materially stronger evidence than
        // membership in the same block. Ambiguous samples stay ambiguous.
        if let [(width, step)] = fits.as_slice()
            && *width == w
        {
            return Mapping::PbaSequential {
                block_base: base,
                block_width: w,
                observed_ports: p,
                cyclic_step: *step,
            };
        }
        if !fits.is_empty() {
            return Mapping::Inconclusive;
        }
        return Mapping::PbaRandom {
            block_base: base,
            block_width: w,
            observed_ports: p,
        };
    }
    if hi - lo > 1024 && distinct.len() >= 5 {
        Mapping::WideRandomEdm {
            span: hi - lo,
            unique: distinct.len() as u8,
        }
    } else {
        Mapping::Inconclusive
    }
}
