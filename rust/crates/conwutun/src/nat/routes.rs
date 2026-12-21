//! Compile a bounded set of exact UDP endpoints. A directory source is a
//! local candidate only with explicit owner consent and common egress.
//! An observation never authorizes traffic to a neighbouring address.
use super::*;
use crate::coord::plan::Offer;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub(crate) enum Kind {
    Lan,
    Shared,
    Hairpin,
    Observed,
    Filtered,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Leg {
    pub kind: Kind,
    pub endpoints: [SocketAddr; 2],
    pub offset_ms: u16,
    /// The *only* source change permitted is a reply on an authenticated
    /// matching H, from the observed address inside its signed block.
    pub inbound: [Option<Block>; 2],
    /// Exact alternate source for a peer using its first, already live
    /// binding as the receiving endpoint on an ADF/EIF translator.
    pub predicted_rx: [Option<u16>; 2],
    pub reply_to_source: [bool; 2],
    /// Only the other member may start this leg. The listener cannot
    /// transmit until an authenticated call arrives on the observed mapping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passive: Option<u8>,
}

impl Leg {
    pub fn permits(&self, slot: usize, from: SocketAddr) -> bool {
        let ip = self.endpoints[slot].ip();
        from.ip() == ip
            && media_port(from.port())
            && (from == self.endpoints[slot]
                || self.predicted_rx[slot] == Some(from.port())
                || self.inbound[slot].is_some_and(|b| b.contains(from.port())))
    }
    pub fn label(&self) -> &'static str {
        match self.kind {
            Kind::Lan => "udp_lan",
            Kind::Shared => "udp_shared",
            Kind::Hairpin => "udp_hairpin",
            Kind::Observed => "udp_observed",
            Kind::Filtered if self.passive.is_some() => "udp_return",
            Kind::Filtered => "udp_filtered",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Paths {
    pub legs: Vec<Leg>,
    pub tcp: bool,
    pub raw_delay_ms: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<[SocketAddr; 2]>,
}
fn shared(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && (64..=127).contains(&b)
}
fn local(ips: [IpAddr; 2]) -> Option<Kind> {
    let [IpAddr::V4(a), IpAddr::V4(b)] = ips else {
        return None;
    };
    if a == b
        || !unicast(a.into())
        || !unicast(b.into())
        || [a, b].iter().any(|v| v.octets()[3] == 0)
    {
        return None;
    }
    if shared(a) && shared(b) {
        return Some(Kind::Shared);
    }
    (a.is_private() && b.is_private() && a.octets()[..3] == b.octets()[..3]).then_some(Kind::Lan)
}
fn fixed(m: &Mapping) -> Option<u16> {
    let p = match *m {
        Mapping::Eim { port } => port,
        Mapping::DeltaEdm {
            step,
            jitter: 0,
            last_port,
            ..
        } => last_port.checked_add(step)?,
        Mapping::PbaSequential {
            block_base,
            block_width,
            observed_ports,
            cyclic_step,
        } => block_base + (observed_ports[5] - block_base + cyclic_step) % block_width,
        _ => return None,
    };
    media_port(p).then_some(p)
}

impl Paths {
    pub fn resolve(
        offers: &[Offer; 2],
        decision: &mut Decision,
        start: u64,
    ) -> Result<Option<Self>> {
        let mut paths = Self::compile(offers, decision)?;
        if let Some(p) = &paths
            && p.raw_delay_ms != 0
            && decision.batch.is_some()
        {
            let delayed = start
                .checked_add(u64::from(p.raw_delay_ms) * 1000)
                .context("start overflow")?;
            let input = offers.each_ref().map(|o| o.nat.as_ref().unwrap());
            *decision = Decision::derive_at(input, delayed, None)?;
            if decision.batch.is_none() {
                // A moving target may expire during the UDP head start.
                // Recompile from both UDP flights, before signing H. Never
                // revive the earlier TCP program or extend its time limit.
                ensure!(
                    decision.reason.as_deref() == Some("stale_prediction")
                        && decision.endpoints.is_none(),
                    "changed timed program"
                );
                paths = Self::udp(offers, decision)?;
            }
        }
        if let Some(p) = &paths
            && !p.tcp
        {
            let [Some(a), Some(b)] = offers
                .each_ref()
                .map(|o| o.nat.as_ref().and_then(|n| n.udp.as_deref()))
            else {
                anyhow::bail!("two UDP flights required")
            };
            ensure!(decision.batch.is_none() && decision.endpoints.is_none() && p.ipv4.is_none());
            decision.method = "udp_pair".into();
            decision.reason = None;
            decision.endpoints = Some(p.legs.first().context("no UDP path")?.endpoints);
            decision.candidate_authority = true;
            decision.mappings = [a.mapping(), b.mapping()];
        }
        Ok(paths)
    }
    fn compile(offers: &[Offer; 2], tcp: &Decision) -> Result<Option<Self>> {
        let mut paths = Self::udp(offers, tcp)?;
        // IPv6 observations do not establish IPv6 peer reachability. Keep
        // the two *exact* IPv4 translations only if all twelve TCP samples
        // agree. There is no need for UDP availability or an inferred range.
        if tcp.method == "v6_simultaneous"
            && !tcp.fixture
            && tcp.candidate_authority
            && let [Some(a), Some(b)] = offers.each_ref().map(|o| o.nat.as_ref())
            && [a, b].iter().all(|e| {
                !e.udp_only && matches!(e.mapping, Mapping::Eim { .. }) && e.ipv6_receipt.is_some()
            })
        {
            let pair = [a, b].map(|e| e.receipts[0].observed);
            if pair[0].ip() != pair[1].ip()
                && pair.iter().enumerate().all(|(i, ep)| {
                    ep.is_ipv4()
                        && unicast(ep.ip())
                        && media_port(ep.port())
                        && !tcp.vip.iter().any(|v| ep.ip() == *v)
                        && offers[1 - i].candidates[0].address != ep.ip().to_string()
                })
            {
                let p = paths.get_or_insert(Self {
                    legs: vec![],
                    tcp: true,
                    raw_delay_ms: 0,
                    ipv4: None,
                });
                p.ipv4 = Some(pair);
                for leg in &mut p.legs {
                    if matches!(leg.kind, Kind::Observed | Kind::Filtered) {
                        leg.offset_ms = 460;
                    }
                }
            }
        }
        Ok(paths)
    }
    fn udp(offers: &[Offer; 2], tcp: &Decision) -> Result<Option<Self>> {
        let [Some(a), Some(b)] = offers.each_ref().map(|o| o.nat.as_ref()) else {
            return Ok(None);
        };
        let [Some(ua), Some(ub)] = [a, b].map(|o| o.udp.as_deref()) else {
            return Ok(None);
        };
        if a.fixture
            || b.fixture
            || a.round != b.round
            || a.round.index != 0
            || !a.candidate_authority
            || !b.candidate_authority
        {
            return Ok(None);
        }
        let flights = [ua, ub];
        let external = flights.map(|u| u.receipts[0].observed);
        let sources = offers
            .each_ref()
            .map(|o| o.candidates[0].address.parse::<IpAddr>());
        let [s0, s1] = sources;
        let source = [s0?, s1?];
        let common = external[0].ip() == external[1].ip();
        let valid = |s: SocketAddr| {
            unicast(s.ip())
                && media_port(s.port())
                && !a.vip.iter().any(|v| s.ip() == *v)
                && !ua.receipts.iter().any(|r| r.destination.ip() == s.ip())
        };
        let mut legs = vec![];
        if common
            && a.local_pair
            && b.local_pair
            && let Some(kind) = local(source)
        {
            let endpoints =
                [0, 1].map(|i| SocketAddr::new(source[i], offers[i].candidates[0].port));
            if endpoints.iter().copied().all(valid) {
                legs.push(Leg {
                    kind,
                    endpoints,
                    offset_ms: 0,
                    inbound: [None; 2],
                    predicted_rx: [None; 2],
                    reply_to_source: [false; 2],
                    passive: None,
                });
            }
        }
        let maps = flights.map(udp::Flight::mapping);
        let relaxed =
            flights.map(|u| matches!(u.filtering(), FilteringKind::Eif | FilteringKind::Adf));
        // On an endpoint-dependent translator an outbound packet would
        // normally allocate a *different* port. Let an APDF peer open its
        // own mapping to the witnessed EIF port first. Its inbound flow
        // can pin the response to the original external tuple.
        let passive = [0usize, 1].into_iter().find(|&i| {
            !common
                && flights[i].filtering() == FilteringKind::Eif
                && !relaxed[1 - i]
                && matches!(
                    maps[i],
                    Mapping::PbaRandom { .. }
                        | Mapping::DeltaEdm { .. }
                        | Mapping::PbaSequential { .. }
                )
                && (matches!(maps[i], Mapping::PbaRandom { .. })
                    || matches!(maps[1 - i], Mapping::PbaRandom { .. }))
        });
        let mut endpoints = external;
        let mut inbound = [None; 2];
        let mut predicted_rx = [None; 2];
        let mut reply_to_source = [false; 2];
        let mut supported = true;
        for i in 0..2 {
            let j = 1 - i;
            if passive == Some(i) {
                reply_to_source[i] = true;
                continue;
            }
            if let Some(p) = fixed(&maps[i]) {
                // With two relaxed filters, an existing observed ingress
                // survives even when the next outbound translation differs.
                // Sending to that translation before it exists can lose
                // the reverse flow. Accept only the exact signed prediction.
                if !common && relaxed == [true; 2] && external[i].port() != p {
                    predicted_rx[i] = Some(p);
                } else {
                    endpoints[i].set_port(p);
                }
            } else if let Mapping::PbaRandom {
                block_base,
                block_width,
                ..
            } = maps[i]
                && !common
                && relaxed[j]
                && (passive == Some(j) || relaxed[i] || matches!(maps[j], Mapping::Eim { .. }))
            {
                let block = Block {
                    base: block_base,
                    width: block_width,
                };
                supported &= block.valid();
                inbound[i] = Some(block);
                reply_to_source[j] = passive == Some(j) || matches!(maps[j], Mapping::Eim { .. });
            } else {
                supported = false;
            }
        }
        let batch = tcp.batch.as_ref();
        let early = batch.is_some() || common || tcp.endpoints.is_none();
        if supported
            && endpoints[0] != endpoints[1]
            && endpoints.iter().copied().all(valid)
            && (!common || maps.iter().all(|m| matches!(m, Mapping::Eim { .. })))
            && !endpoints
                .iter()
                .enumerate()
                .any(|(i, ep)| ep.ip() == source[1 - i])
        {
            let kind = if common {
                Kind::Hairpin
            } else if passive.is_some()
                || inbound.iter().any(Option::is_some)
                || predicted_rx.iter().any(Option::is_some)
            {
                Kind::Filtered
            } else {
                Kind::Observed
            };
            let offset_ms = if !legs.is_empty() {
                55
            } else if early {
                0
            } else {
                230
            };
            legs.push(Leg {
                kind,
                endpoints,
                offset_ms,
                inbound,
                predicted_rx,
                reply_to_source,
                passive: passive.map(|i| i as u8),
            });
        }
        let n = legs.len();
        if n == 0 {
            return Ok(None);
        }
        let reserve = 2 * n;
        let total = batch.map_or(usize::from(tcp.endpoints.is_some()), |b| {
            usize::from(b.counts().into_iter().max().unwrap())
        });
        ensure!(
            total + reserve <= usize::from(conwutun_platform::admission::batch::MAX_PENDING),
            "shared gateway budget"
        );
        Ok(Some(Self {
            legs,
            ipv4: None,
            tcp: tcp.endpoints.is_some(),
            raw_delay_ms: if batch.is_some() {
                460
            } else if common {
                160
            } else {
                0
            },
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn directional_ports_do_not_allow_adjacent_guesses() {
        let leg = Leg {
            kind: Kind::Filtered,
            endpoints: [
                "192.0.2.1:41500".parse().unwrap(),
                "198.51.100.2:49152".parse().unwrap(),
            ],
            offset_ms: 230,
            inbound: [
                None,
                Some(Block {
                    base: 49152,
                    width: 256,
                }),
            ],
            reply_to_source: [false; 2],
            predicted_rx: [Some(41506), None],
            passive: None,
        };
        for (slot, source, ok) in [
            (0, "192.0.2.1:41500", true),
            (0, "192.0.2.1:41506", true),
            (0, "192.0.2.1:41507", false),
            (0, "192.0.2.3:41506", false),
            (1, "198.51.100.2:49379", true),
            (1, "198.51.100.2:49408", false),
            (1, "198.51.100.2:3389", false),
            (1, "192.0.2.1:49152", false),
        ] {
            assert_eq!(leg.permits(slot, source.parse().unwrap()), ok);
        }
    }
    #[test]
    fn local_scope_has_no_subnet_expansion() {
        for (left, right, want) in [
            ("10.0.0.1", "10.0.0.3", Some(Kind::Lan)),
            ("10.0.0.1", "10.0.1.3", None),
            ("10.0.0.1", "10.0.0.1", None),
            ("100.64.0.2", "100.127.0.4", Some(Kind::Shared)),
            ("100.63.0.1", "100.127.0.4", None),
            ("100.64.0.2", "100.100.100.200", None),
        ] {
            assert_eq!(local([left.parse().unwrap(), right.parse().unwrap()]), want);
        }
    }
}
