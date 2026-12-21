use super::*;

/// Single-target and bounded batch plans share a signed refusal path.
/// For a batch, endpoints are the two *first* authorized destinations.
/// The winning tuple is reported separately after the signed handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Decision {
    pub method: String,
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch: Option<Batch>,
    pub mappings: [Mapping; 2],
    pub endpoints: Option<[SocketAddr; 2]>,
    pub nat_exit_hops: [Option<u8>; 2],
    pub fixture: bool,
    pub candidate_authority: bool,
    pub mtu: u16,
    pub cached: [bool; 2],
    pub probe_only: bool,
    pub vip: [std::net::Ipv4Addr; 2],
    pub service_base: u16,
    pub pace_mbps: u16,
}
fn endpoint(
    i: usize,
    e: &Evidence,
    start_us: u64,
) -> std::result::Result<SocketAddr, &'static str> {
    let ip = e.receipts[0].observed.ip();
    if !unicast(ip) || (e.fixture && !fixture_pair(i, ip)) {
        return Err("outside_authority");
    }
    let port = if let Some(m) = e
        .movement()
        .filter(|m| m.rate_milli > 0 && e.candidate_authority)
    {
        m.window(
            e.receipts[5].observed.port(),
            start_us.checked_sub(e.times()[5]).ok_or("invalid_time")?,
        )
        .ok_or("stale_prediction")?
        .center
    } else {
        match e.mapping {
            Mapping::LargePoolMultiIp { .. } => return Err("large_pool_multi_ip"),
            Mapping::SmallPoolMultiIp { .. } | Mapping::PbaRandom { .. } => {
                return Err("unsupported_pair");
            }
            Mapping::Inconclusive => return Err("insufficient_evidence"),
            Mapping::WideRandomEdm { .. } => return Err("no_stable_target"),
            Mapping::Eim { port } => port,
            _ if !(e.fixture || e.candidate_authority) || !ip.is_ipv4() => {
                return Err("unverified_port_ownership");
            }
            Mapping::DeltaEdm {
                step,
                jitter: 0,
                last_port,
                ..
            } => last_port.checked_add(step).ok_or("port_wrap")?,
            Mapping::DeltaEdm { .. } => return Err("unstable_stride"),
            Mapping::PbaSequential {
                block_base,
                block_width,
                observed_ports,
                cyclic_step: s,
                ..
            } => block_base
                .checked_add((observed_ports[COUNT - 1] - block_base + s) % block_width)
                .ok_or("port_wrap")?,
        }
    };
    if !media_port(port) || e.receipts.iter().any(|r| r.destination.ip() == ip) {
        return Err("reserved_endpoint");
    }
    Ok(SocketAddr::new(ip, port))
}
impl Decision {
    /// No port number or old target enters a cold recovery.
    pub(crate) fn strategy(&self) -> String {
        let shape = |m: &Mapping| match m {
            Mapping::DeltaEdm { step, .. } => format!("delta{step}"),
            Mapping::PbaSequential {
                block_width,
                cyclic_step,
                ..
            } => format!("pba{block_width}-{}", cyclic_step),
            Mapping::PbaRandom { block_width, .. } => format!("random{block_width}"),
            _ => m.family().to_owned(),
        };
        format!(
            "{}/{}/{}",
            self.method,
            shape(&self.mappings[0]),
            shape(&self.mappings[1])
        )
    }
    pub(crate) fn derive(both: [&Evidence; 2]) -> Result<Self> {
        let preview = both
            .map(|e| e.times()[5])
            .into_iter()
            .max()
            .unwrap()
            .saturating_add(200_000);
        Self::derive_at(both, preview, None)
    }
    pub(crate) fn derive_at(
        both: [&Evidence; 2],
        start_us: u64,
        authority: Option<&Authority>,
    ) -> Result<Self> {
        use conwutun_platform::admission::batch::ObserverSet;
        let [a, b] = both;
        ensure!(
            a.fixture == b.fixture
                && a.candidate_authority == b.candidate_authority
                && a.vip == b.vip
                && a.service_base == b.service_base
                && a.probe_only == b.probe_only
                && a.pace_mbps == b.pace_mbps,
            "different stream parameters"
        );
        let mut result = Self {
            method: "stop".into(),
            batch: None,
            reason: None,
            endpoints: None,
            mtu: a.mtu.min(b.mtu),
            vip: a.vip,
            service_base: a.service_base,
            pace_mbps: a.pace_mbps,
            mappings: both.map(|v| v.mapping.clone()),
            nat_exit_hops: both.map(|v| v.nat_exit_hops),
            fixture: a.fixture,
            candidate_authority: false,
            cached: [false; 2],
            probe_only: a.probe_only,
        };
        let mut pair = || -> std::result::Result<_, &'static str> {
            if a.udp_only || b.udp_only {
                return Err("no_tcp_flight");
            }
            if a.round != b.round {
                return Err("round_policy_mismatch");
            }
            if both.iter().any(|e| {
                e.receipts.iter().any(|r| {
                    !unicast(r.observed.ip())
                        || e.receipts
                            .iter()
                            .any(|x| x.destination.ip() == r.observed.ip())
                })
            }) {
                return Err("reserved_endpoint");
            }
            // All IPv4 receipts still have to pass scope and signature
            // validation. Their predictability only limits IPv4 targets.
            if a.candidate_authority
                && let [Some(i), Some(r)] = both.map(|e| e.ipv6)
            {
                if i.ip() == r.ip() || !both.iter().all(|e| e.ipv6_receipt.is_some()) {
                    return Err("unverified_ipv6");
                }
                return Ok([i, r]);
            }
            if both
                .iter()
                .any(|e| matches!(e.mapping, Mapping::LargePoolMultiIp { .. }))
            {
                return Err("large_pool_multi_ip");
            }
            if both
                .iter()
                .all(|e| matches!(e.mapping, Mapping::WideRandomEdm { .. }))
            {
                return Err("both_dispersed");
            }
            if !a.fixture && !a.candidate_authority {
                return Err("unverified_port_ownership");
            }
            if let [
                Mapping::PbaRandom { block_width: i, .. },
                Mapping::PbaRandom { block_width: r, .. },
            ] = both.map(|e| &e.mapping)
                && *i.max(r)
                    > if a.round.mode == Mode::PrePunch {
                        2048
                    } else {
                        1024
                    }
            {
                return Err("pair_budget_exceeded");
            }
            let extended = both.iter().any(|e| {
                matches!(
                    e.mapping,
                    Mapping::PbaRandom { .. } | Mapping::SmallPoolMultiIp { .. }
                )
            });
            let moving = a.candidate_authority
                && both.iter().all(|e| {
                    matches!(
                        e.mapping,
                        Mapping::Eim { .. }
                            | Mapping::DeltaEdm { .. }
                            | Mapping::PbaSequential { .. }
                    )
                })
                && both
                    .iter()
                    .any(|e| e.movement().is_some_and(|m| m.rate_milli > 0));
            let background = both
                .iter()
                .all(|e| matches!(e.mapping, Mapping::PbaRandom { .. }))
                && both.iter().any(|e| {
                    matches!(
                        e.mapping,
                        Mapping::PbaRandom {
                            block_width: 512..,
                            ..
                        }
                    )
                });
            let round = if a.round.mode == Mode::PrePunch && !background && a.round.index == 0 {
                Round::default()
            } else {
                a.round.clone()
            };
            if round.is_recheck() && extended {
                return Err("changed_allocation_class");
            }
            if extended || moving {
                if !a.receipts[0].observed.is_ipv4() {
                    return Err("unverified_port_ownership");
                }
                let samples = both.map(|e| e.receipts.each_ref().map(|r| r.observed));
                let seed = conwutun_platform::admission::batch::seed(
                    both.map(|e| e.receipts[0].nonce.as_str()),
                );
                let schedule = if a.fixture {
                    conwutun_platform::admission::batch::compile(
                        samples,
                        &round,
                        a.receipts[0].source_port,
                        seed,
                    )?
                } else {
                    conwutun_platform::admission::batch::compile_timed(
                        samples,
                        both.map(Evidence::times),
                        start_us,
                        &round,
                        a.receipts[0].source_port,
                        seed,
                        if a.round == Round::default()
                            && authority.is_some_and(|v| {
                                v.candidate_authority
                                    && !v.fixture
                                    && !v.local_pair
                                    && v.udp_observers.is_none()
                                    && v.observer_v6.is_none()
                            })
                            && both.iter().all(|e| e.udp.is_none() && e.ipv6.is_none())
                        {
                            ObserverSet::TcpV4Only
                        } else {
                            ObserverSet::Shared
                        },
                    )?
                };
                if schedule.batch.strategy == conwutun_platform::admission::batch::Strategy::Pool
                    && let [Some(i), Some(r)] = both.map(|e| e.ipv6)
                {
                    return Ok([i, r]);
                }
                if a.fixture && both.iter().any(|e| e.nat_exit_hops != Some(2)) {
                    return Err("fixture_hops_required");
                }
                result.batch = Some(schedule.batch);
                return Ok([schedule.lanes[1][0].peer, schedule.lanes[0][0].peer]);
            }
            if round != Round::default() && !round.is_recheck() {
                return Err("background_pair_required");
            }
            let local = endpoint(0, a, start_us)?;
            let peer = endpoint(1, b, start_us)?;
            if local.ip() == peer.ip() || local.is_ipv4() != peer.is_ipv4() {
                return Err("hairpin_or_family");
            }
            Ok([local, peer])
        };
        match pair() {
            Ok(endpoints) => {
                result.candidate_authority = a.candidate_authority;
                result.method = if let Some(b) = &result.batch {
                    b.strategy.signed_method(a.fixture)
                } else if endpoints[0].is_ipv6() {
                    "v6_simultaneous"
                } else if both
                    .iter()
                    .all(|e| matches!(e.mapping, Mapping::Eim { .. }))
                {
                    "observed_pair"
                } else if both
                    .iter()
                    .any(|e| matches!(e.mapping, Mapping::PbaSequential { .. }))
                {
                    if a.fixture {
                        "fixture_cyclic_pair"
                    } else {
                        "cyclic_pair"
                    }
                } else {
                    if a.fixture {
                        "fixture_stride_pair"
                    } else {
                        "stride_pair"
                    }
                }
                .into();
                result.endpoints = Some(endpoints);
                let strategy = result.strategy();
                result.cached =
                    both.map(|e| e.cached && e.prior_strategy.as_ref() == Some(&strategy));
            }
            Err(reason) => result.reason = Some(reason.into()),
        }
        Ok(result)
    }
}
