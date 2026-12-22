//! Owner-pinned desktop pair enrollment, diagnostics and session setup.
use crate::{
    channel::PeerKeys,
    coord::{
        Client, Kit, MemberFile, Server, ServiceFile, execute::Settings, identity, plan::Intent,
        unix_ms,
    },
    nat::{Decision, Mode, Round, history::History},
    plan::Policy,
    wire::Profile,
};
use anyhow::{Context, Result, bail, ensure};
use conwutun_platform::interrupted;
use serde_json::json;
use std::{
    collections::BTreeMap,
    io::Write,
    path::Path,
    str::FromStr,
    time::{Duration, Instant},
};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct V6 {
    observer: std::net::Ipv6Addr,
    client: std::net::Ipv6Addr,
    server: std::net::Ipv6Addr,
}
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Provision {
    coordinator: String,
    observers: [std::net::IpAddr; 2],
    observer_port: u16,
    udp_observer_port: Option<u16>,
    #[serde(default)]
    local_pair: bool,
    sources: [std::net::IpAddr; 2],
    port: u16,
    lifetime_hours: u16,
    ipv6: Option<V6>,
}
impl Provision {
    fn issue(self) -> Result<Kit> {
        let mut sources = self.sources.map(|ip| vec![ip]);
        let observer_v6 = self.ipv6.map(|o| {
            sources[0].push(o.client.into());
            sources[1].push(o.server.into());
            o.observer.into()
        });
        Kit::provision(
            &self.coordinator,
            self.observers,
            self.observer_port,
            sources,
            self.port,
            identity::NatScope {
                udp_port: self.udp_observer_port,
                local_pair: self.local_pair,
                fixture: false,
                observer_v6,
                lifetime_hours: self.lifetime_hours,
            },
        )
    }
}

struct Args(BTreeMap<String, String>);
impl Args {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self> {
        let mut v = BTreeMap::new();
        while let Some(k) = args.next() {
            ensure!(
                k.starts_with("--") && !v.contains_key(&k),
                "duplicate or malformed argument"
            );
            let x = if matches!(k.as_str(), "--probe" | "--json" | "--auto-map" | "--tcp-only") {
                String::new()
            } else {
                args.next()
                    .filter(|s| !s.starts_with("--") && !s.is_empty())
                    .context("missing value")?
            };
            v.insert(k, x);
        }
        Ok(Self(v))
    }
    fn take(&mut self, k: &str) -> Result<String> {
        self.0.remove(k).with_context(|| format!("{k} required"))
    }
    fn parse_arg<T: FromStr>(&mut self, k: &str) -> Result<T> {
        self.take(k)?
            .parse()
            .ok()
            .with_context(|| format!("invalid {k}"))
    }
    fn opt<T: FromStr>(&mut self, k: &str, default: T) -> Result<T> {
        if self.0.contains_key(k) {
            self.parse_arg(k)
        } else {
            Ok(default)
        }
    }
    fn end(self) -> Result<()> {
        ensure!(
            self.0.is_empty(),
            "unsupported options: {:?}",
            self.0.keys()
        );
        Ok(())
    }
}
fn event(name: &str, v: serde_json::Value) -> Result<()> {
    println!("{name} {v}");
    std::io::stdout().flush()?;
    Ok(())
}
pub(super) fn command(
    runtime: &mut super::Runtime,
    mut it: impl Iterator<Item = String>,
) -> Result<()> {
    let start = Instant::now();
    let action = it.next().context("command")?;
    let mut a = Args::parse(it)?;
    if action == "nat-issue" {
        let root = a.take("--dir")?;
        let provisioning = if let Some(config) = a.0.remove("--config") {
            identity::read::<Provision>(Path::new(&config))?
        } else {
            Provision {
                coordinator: a.take("--coordinator")?,
                observers: [a.parse_arg("--ip")?, a.parse_arg("--second-ip")?],
                observer_port: a.opt("--observer-port", 24501)?,
                local_pair: false,
                udp_observer_port: a
                    .0
                    .remove("--udp-observer-port")
                    .map(|v| v.parse())
                    .transpose()?,
                sources: [a.parse_arg("--client-ip")?, a.parse_arg("--server-ip")?],
                port: a.opt("--port", 39400)?,
                lifetime_hours: a.opt("--lifetime-hours", 24)?,
                ipv6: if a.0.contains_key("--observer-v6") {
                    Some(V6 {
                        observer: a.parse_arg("--observer-v6")?,
                        client: a.parse_arg("--client-v6")?,
                        server: a.parse_arg("--server-v6")?,
                    })
                } else {
                    None
                },
            }
        };
        let kit = provisioning.issue()?;
        a.end()?;
        kit.write(Path::new(&root))?;
        return event(
            "ISSUED",
            json!({"owner":kit.service.public.owner,"expires_ms":kit.service.public.directory.expires_ms}),
        );
    }
    let owner = a.take("--owner")?;
    if matches!(action.as_str(), "nat-serve" | "nat-check") {
        let cfg: ServiceFile = identity::read(Path::new(&a.take("--service")?))?;
        a.end()?;
        ensure!(
            owner == cfg.public.owner
                && cfg.direct
                && cfg
                    .public
                    .directory
                    .nat
                    .as_ref()
                    .is_some_and(|n| n.candidate_authority && !n.fixture),
            "owner or service mismatch"
        );
        cfg.public.validate(unix_ms()?)?;
        if action == "nat-check" {
            Server::check(&cfg)?;
            return event(
                "VALID",
                json!({"expires_ms":cfg.public.directory.expires_ms}),
            );
        }
        let mut server = Server::launch(&cfg)?;
        event(
            "LISTENING",
            json!({"base":cfg.public.base,"observers":cfg.public.directory.nat.as_ref().unwrap().observers,"udpObservers":cfg.public.directory.nat.as_ref().and_then(|a|a.udp_observers)}),
        )?;
        while !interrupted() && cfg.public.directory.live(unix_ms()?).is_ok() && server.running() {
            std::thread::sleep(Duration::from_millis(50));
        }
        return server.shutdown();
    }
    let file: MemberFile = identity::read(Path::new(&a.take("--member")?))?;
    let d = &file.public.directory;
    // A background job reopens the credential after a retry. Verify the
    // configured slot again before any control or observation connection.
    if let Some(role) = a.0.remove("--role")
        && !matches!((role.as_str(), file.slot), ("client", 0) | ("server", 1))
    {
        return Err(super::Refusal::Role.into());
    }
    ensure!(
        owner == file.public.owner
            && file.public.base == a.take("--coordinator")?
            && file.slot < 2
            && d.nat
                .as_ref()
                .is_some_and(|n| n.candidate_authority && !n.fixture),
        "owner, coordinator or member scope mismatch"
    );
    file.public.validate(unix_ms()?)?;
    let hops =
        a.0.remove("--nat-exit-hops")
            .map(|s| s.parse())
            .transpose()?;
    ensure!(
        hops.is_none_or(|n| (2..=5).contains(&n)),
        "nat_exit_hops must be 2..5"
    );
    let generation = a.opt("--generation", 1u64)?;
    let slot = file.slot as usize;
    let source = d.members[slot].sources[0];
    if action == "nat-probe" {
        let json_only = a.0.remove("--json").is_some();
        a.end()?;
        let ctl = Client::open(&file, generation, source)?;
        let sample = ctl.sample_nat(hops, true).context("mapping")?;
        let mut v = sample.report();
        v["clock_rtt_us"] = ctl.clock.rtt_us.into();
        v["total_us"] = (start.elapsed().as_micros() as u64).into();
        if !json_only {
            eprintln!(
                "{} {}，六点观测 {:.1} ms，双向签名调度未启动。{}",
                if sample.data.udp_only { "UDP" } else { "TCP" },
                sample.data.mapping.family(),
                sample.window_us as f64 / 1000.0,
                v["description"].as_str().unwrap_or_default()
            );
            if let Some(u) = &sample.data.udp {
                let bound = u
                    .hops()
                    .map_or_else(|| "未知".to_owned(), |n| n.to_string());
                eprintln!(
                    "UDP {}，过滤 {:?}，到达观测端的 TTL 上界 {}。",
                    u.mapping().family(),
                    u.filtering(),
                    bound
                );
            }
        }
        println!("{v}");
        return Ok(());
    }
    ensure!(action == "nat-connect");
    let tag = a.take("--tag")?;
    let spec = Intent::open(&tag);
    spec.check()?;
    let mode =
        a.0.remove("--profile")
            .unwrap_or_else(|| "d-fast".to_owned());
    let profile = match mode.as_str() {
        "d-fast" => Profile::DFast,
        "d-stealth" => Profile::DStealth,
        _ => bail!("expected d-fast or d-stealth"),
    };
    let probe = a.0.remove("--probe").is_some();
    let mut round = Round {
        mode: match a.0.remove("--rounds").as_deref() {
            None | Some("interactive") => Mode::Interactive,
            Some("background") => Mode::Background,
            Some("pre-punch") if !probe => Mode::PrePunch,
            _ => bail!("unsupported round mode"),
        },
        ..Round::default()
    };
    let auto_map = a.0.remove("--auto-map").is_some();
    let allow_udp = a.0.remove("--tcp-only").is_none();
    ensure!(!auto_map || !probe, "probe cannot acquire a gateway lease");
    let seconds = a.opt("--seconds", if probe { 3u64 } else { 0 })?;
    ensure!(
        seconds < 4 * 3600 && (!probe || seconds > 0),
        "invalid duration"
    );
    let base = a.opt("--base", 47989)?;
    let mtu = a.opt("--path-mtu", 1500)?;
    let mbps = a.opt("--pacing-mbps", 60)?;
    ensure!(
        matches!(base, 47989 | 48289) && (1280..=1500).contains(&mtu) && (1..=1000).contains(&mbps)
    );
    let cache = if let Some(dir) = a.0.remove("--history") {
        Some((dir, a.take("--network-id")?))
    } else {
        None
    };
    a.end()?;
    let mut ctl = Client::open(&file, generation, source)?;
    if let Some(lease) = &runtime.lease {
        lease.restore(&mut ctl);
    }
    if round.mode == Mode::PrePunch {
        runtime.coordinator_time = Some((Instant::now(), ctl.clock.now()));
        // Do not expose a local port or start any mapping flight when alone.
        ctl.rendezvous(&tag, false)?;
    }
    let mapping = if auto_map {
        let authority = d.nat.as_ref().context("owner scope")?;
        crate::nat::gateway::Guard::request(
            source,
            authority.observers[0].ip(),
            d.base_port,
            allow_udp && authority.udp_observers.is_some(),
        )
    } else {
        None
    };
    if let Some(guard) = &mapping {
        event("GATEWAY", json!({"methods":guard.methods}))?;
    }
    if round.mode == Mode::PrePunch {
        // One router can be far slower than the other. Only measure
        // translation velocity after both sides have finished this step.
        ctl.rendezvous(&tag, true)?;
    }
    loop {
        let keys = PeerKeys::generate(slot == 0)?;
        if round.index > 0 {
            ctl.refresh()?;
        }
        let sample = ctl.sample_nat(hops, allow_udp).context("mapping")?;
        event("OBSERVED", sample.report())?;
        let mut ev = sample.data;
        ev.round = round.clone();
        ev.probe_only = probe;
        ev.service_base = base;
        ev.mtu = mtu;
        ev.pace_mbps = mbps;
        let history = if let Some((root, label)) = &cache {
            let h = History::new(Path::new(root), label, &file, &ev, &mode)?;
            h.recall(&file, ctl.clock.utc(), &mut ev);
            Some(h)
        } else {
            None
        };
        let mut settings = Settings::new(
            spec.clone(),
            Policy {
                fixed: Some(profile),
                profiles: profile.bit(),
                require_tls: false,
            },
            keys.pins(),
        );
        settings.mapping = ev.mapping.coarse().into();
        settings.simultaneous = true;
        settings.nat = Some(ev.clone());
        let approval = ctl.arm(&settings);
        // Also retain a lease when the peer was offline. A new boot for every
        // six-second wait would fill the service's retired-boot replay set.
        runtime.lease = crate::coord::ReconnectLease::capture(&ctl);
        let g = approval.context("two-party approval")?;
        ensure!(
            g.selected() == profile
                && (g.plan()["carrier"] == "raw-ct1" || allow_udp && g.plan()["carrier"] == "udp-ct1")
                && g.version() == 1
        );
        let plan: Decision = serde_json::from_value(g.plan()["nat"].clone())?;
        let mut diagnostic = serde_json::to_value(&plan)?;
        diagnostic["endpoints"] = serde_json::Value::Null;
        diagnostic["mappings"] = json!(plan.mappings.each_ref().map(|m| m.family()));
        diagnostic["candidateAuthority"] = false.into();
        event(
            if plan.reason.is_some() {
                "DECLINED"
            } else {
                "ARMED"
            },
            json!({"hash":hex::encode(g.hash()),"decision":diagnostic,"elapsed_us":start.elapsed().as_micros(),
            "start_us":g.start(),"end_us":g.end(),"uncertainty_us":ctl.clock.uncertainty()}),
        )?;
        if let Some(reason) = &plan.reason {
            event(
                "STOP",
                json!({"reason":reason,"syn":0,"elapsed_us":start.elapsed().as_micros()}),
            )?;
            // Signed diagnosis, no driver capability and no active attempt.
            return Err(super::Refusal::Diagnosis(reason.clone()).into());
        }
        ensure!(
            plan.candidate_authority && !plan.fixture,
            "no signed candidate authority"
        );
        let pair = plan.endpoints.context("missing pair")?;
        ctl.current(&g)?;
        ensure!(pair.iter().all(|x| !plan.vip.contains(&match x.ip() {
            std::net::IpAddr::V4(v) => v,
            _ => std::net::Ipv4Addr::UNSPECIFIED,
        })));
        let mut c = super::Config {
            client: slot == 0,
            local: if pair[slot].is_ipv6() && source.is_ipv4() {
                ev.ipv6.context("no local IPv6 candidate")?
            } else {
                std::net::SocketAddr::new(source, d.base_port)
            },
            peer: pair[1 - slot],
            vip: plan.vip[slot],
            other: plan.vip[1 - slot],
            mode: mode.clone(),
            profile,
            base,
            seconds,
            probe,
            udp: false,
            pre_punch: round.mode == Mode::PrePunch,
            rate: u64::from(mbps) * 1_000_000,
            ceiling: usize::from(plan.mtu),
            key_file: None,
        };
        let attempt =
            super::admit::establish(&mut c, &mut ctl, &g, keys, &file, start, sample.socket);
        let missed = match &attempt {
            Err(e) => e.is::<super::admit::OpenDeadline>(),
            Ok(link) => link.is_none(),
        };
        if missed
            && !interrupted()
            && round == Round::default()
            && g.plan()["limits"]["resample"] == 1
        {
            // No extrapolation across a possible allocator reset. Both sides
            // first retire this H. The only permitted repair is one new
            // signed flight, never a widened search around the old port.
            ctl.exhausted(&g)?;
            round = Round::recheck(crate::coord::codec::b64(g.hash()));
            event(
                "RESAMPLE",
                json!({"hash":hex::encode(g.hash()),"reason":"prediction_miss"}),
            )?;
            continue;
        }
        let Some(link) = attempt.inspect_err(|_| {
            let _ = ctl.report(&g, None, "failed");
        })?
        else {
            let b = plan.batch.as_ref().context("not a batch")?;
            ctl.exhausted(&g)?;
            let next = b.next(&crate::coord::codec::b64(g.hash()));
            event(
                "EXHAUSTED",
                json!({"index":round.index,"elapsed_us":start.elapsed().as_micros(),
                "reason":"batch_exhausted","next":next,"cooldown_ms":b.cooldown_ms}),
            )?;
            let Some(n) = next else {
                return Err(super::Refusal::Exhausted.into());
            };
            let until = Instant::now() + Duration::from_millis(u64::from(b.cooldown_ms));
            while Instant::now() < until {
                ensure!(!interrupted(), "interrupted in cooldown");
                std::thread::sleep(
                    until
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(50)),
                );
            }
            round = n;
            continue;
        };
        if let Some(history) = history
            && !probe
            && let Err(err) = history.save(&file, ctl.clock.utc(), &ev, &plan.strategy())
        {
            eprintln!("history unchanged: {err}");
        }
        if let Some(guard) = &mapping {
            guard.retain(c.local, c.udp);
        }
        drop(file);
        drop(ctl);
        runtime.ensure_tun(&c)?;
        return runtime.transfer(&c, link);
    }
}
