//! The driver consumes only canonical, countersigned programs. Validate
//! the observation signatures again here rather than trusting a list of IPs.
use super::{batch::*, denied, fixture_source, media_port, motion, profile, text, unicast, verify};
use serde_json::{Value, json};
use std::{collections::BTreeSet, io, net::SocketAddr};

fn decimal(v: &Value) -> io::Result<u64> {
    text(v)?.parse().map_err(|_| denied())
}
fn read(v: &Value) -> io::Result<SocketAddr> {
    text(v)?.parse().map_err(|_| denied())
}
fn signature(d: &Value, r: &Value) -> io::Result<()> {
    signed(d, r, b"ConWU-CT1-observation-v2")
}

fn signed(d: &Value, r: &Value, domain: &[u8]) -> io::Result<()> {
    let mut obj = r.as_object().ok_or_else(denied)?.clone();
    let sig = obj.remove("sig").ok_or_else(denied)?;
    // Receipt fields are scalars, with ASCII keys. Sort explicitly because
    // the desktop workspace also enables serde_json/preserve_order.
    obj.sort_keys();
    let canonical = serde_json::to_vec(&obj).map_err(|_| denied())?;
    verify(text(&d["nat"]["service"])?, domain, &canonical, text(&sig)?)
}

// Manual M1 hints are limited to 2..=5. Outside this interval the
// signed UDP cookie and TTL answer must independently verify at the
// driver boundary. They never replace the TCP mapping proof.
fn ttl_witness(d: &Value, p: &Value, slot: usize, expires: u128) -> io::Result<()> {
    let ttl = &p["nat"]["natExitHops"][slot];
    if ttl.is_null() || ttl.as_u64().is_some_and(|n| (2..=5).contains(&n)) {
        return Ok(());
    }
    let tcp = &p["mappingProof"][slot][0];
    let flight = &p["udpProof"][slot];
    let udp = &flight["receipts"][0];
    let witness = &flight["threshold"];
    let dest = read(&d["nat"]["udpObservers"][0])?;
    let observed = read(&udp["observed"])?;
    if !dest.is_ipv4()
        || dest.ip() != read(&d["nat"]["observers"][0])?.ip()
        || !media_port(dest.port())
        || !observed.is_ipv4()
        || !media_port(observed.port())
        || !unicast(observed.ip())
        || !ttl.as_u64().is_some_and(|n| (1..=8).contains(&n))
        || udp["index"] != 0
        || udp["batch"] == tcp["batch"]
        || udp["destination"] != d["nat"]["udpObservers"][0]
        || u128::from(decimal(&udp["expiresMs"])?) < expires
        || [
            "instance",
            "network",
            "revision",
            "boot",
            "generation",
            "slot",
            "sourcePort",
        ]
        .iter()
        .any(|k| udp[*k] != tcp[*k])
        || witness["ttl"] != *ttl
        || witness["index"] != 0
        || witness["source"] != udp["destination"]
        || witness["cookie"] != udp["sig"]
    {
        return Err(denied());
    }
    signed(d, udp, b"ConWU-CT1-observation-udp-v1")?;
    signed(d, witness, b"ConWU-CT1-change-source-v2")
}

fn samples(
    d: &Value,
    p: &Value,
    i: usize,
    port: u16,
    expires: u128,
) -> io::Result<([SocketAddr; 6], motion::Times)> {
    let rows = p["mappingProof"][i]
        .as_array()
        .filter(|r| r.len() == 6)
        .ok_or_else(denied)?;
    let first = &rows[0];
    let mut seen = BTreeSet::new();
    let mut nonces = BTreeSet::new();
    let mut last = None;
    let mut out = Vec::new();
    let mut times = [0; 6];
    for r in rows {
        signature(d, r)?;
        let k = r["index"].as_u64().filter(|x| *x < 6).ok_or_else(denied)? as usize;
        let ep = read(&r["observed"])?;
        let t = decimal(&r["seenUs"])?;
        if !seen.insert(k)
            || !nonces.insert(text(&r["nonce"])?)
            || r["slot"] != i
            || r["network"] != d["network"]
            || r["revision"] != d["revision"]
            || r["instance"] != p["instance"]
            || r["sourcePort"] != port
            || ["batch", "boot", "generation"]
                .iter()
                .any(|k| r[*k] != first[*k])
            || r["destination"] != d["nat"]["observers"][k]
            || u128::from(decimal(&r["expiresMs"])?) < expires
            || last.is_some_and(|v| v >= (t, k))
            || t.saturating_sub(decimal(&first["seenUs"])?) > 300_000
            || !unicast(ep.ip())
            || ep != SocketAddr::new(ep.ip(), ep.port())
            || ep.is_ipv6() != read(&r["destination"])?.is_ipv6()
            || d["nat"]["observers"]
                .as_array()
                .ok_or_else(denied)?
                .iter()
                .any(|ep2| read(ep2).is_ok_and(|a| a.ip() == ep.ip()))
            || ep.port() == 0
        {
            return Err(denied());
        }
        last = Some((t, k));
        times[out.len()] = t;
        out.push(ep);
    }
    let out = out.try_into().map_err(|_| denied())?;
    if json!(motion::fit(out, times).0) != p["nat"]["mappings"][i] {
        return Err(denied());
    }
    Ok((out, times))
}

pub(super) fn check(
    d: &Value,
    p: &Value,
    port: u16,
    expires: u128,
    endpoints: [SocketAddr; 2],
    dual: bool,
) -> io::Result<Option<Schedule>> {
    let fixture = d["nat"]["fixture"] == true;
    if p["mappingProof"].as_array().is_none_or(|v| v.len() != 2)
        || p["limits"]["probeWindowMs"] != 300
        || p["limits"]["fixtureLeadUs"]
            != if fixture && !dual && p["nat"]["batch"].is_null() && endpoints[0].is_ipv4() {
                25000
            } else {
                0
            }
    {
        return Err(denied());
    }
    let proof = &p["mappingProof"];
    let flights = [
        samples(d, p, 0, port, expires)?,
        samples(d, p, 1, port, expires)?,
    ];
    for slot in 0..2 {
        ttl_witness(d, p, slot, expires)?;
    }
    let obs = flights.map(|(o, _)| o);
    let times = flights.map(|(_, t)| t);
    let seed = seed([text(&proof[0][0]["nonce"])?, text(&proof[1][0]["nonce"])?]);
    let b = &p["nat"]["batch"];
    let id = if dual { 2 } else { 1 };
    if p["candidates"] != json!([{"i":id,"r":id,"method":"sim_open","startOffsetUs":"0"}]) {
        return Err(denied());
    }
    let maps = flights.map(|(o, t)| motion::fit(o, t).0);
    use profile::Mapping::*;
    if dual {
        if !b.is_null() || p["nat"]["method"] != "v6_simultaneous" || p["tier"] != "raw-signed-pair"
        {
            return Err(denied());
        }
        if fixture {
            let program = compile(obs, &Round::default(), port, seed).map_err(|_| denied())?;
            if program.batch.strategy != Strategy::Pool
                || endpoints != [0, 1].map(|i| SocketAddr::new(fixture_source(i, true), port))
            {
                return Err(denied());
            }
        } else {
            let dest = read(&d["nat"]["observerV6"])?;
            if !dest.is_ipv6()
                || !unicast(dest.ip())
                || !media_port(dest.port())
                || p["ipv6Proof"].as_array().is_none_or(|a| a.len() != 2)
            {
                return Err(denied());
            }
            for (i, ep) in endpoints.iter().enumerate() {
                let r = &p["ipv6Proof"][i];
                signature(d, r)?;
                if r["index"] != 6
                    || r["slot"] != i
                    || r["destination"] != d["nat"]["observerV6"]
                    || ep.ip() == dest.ip()
                    || read(&r["observed"])? != *ep
                    || r["sourcePort"] != port
                    || [
                        "instance",
                        "network",
                        "revision",
                        "boot",
                        "generation",
                        "batch",
                    ]
                    .iter()
                    .any(|k| r[*k] != proof[i][0][*k])
                    || u128::from(decimal(&r["expiresMs"])?) < expires
                {
                    return Err(denied());
                }
            }
        }
        return Ok(None);
    }
    if maps.iter().any(|m| matches!(m, LargePoolMultiIp { .. }))
        || maps.iter().all(|m| matches!(m, WideRandomEdm { .. }))
        || matches!(&maps,[PbaRandom{block_width:i,..},PbaRandom{block_width:r,..}] if *i.max(r)>if b["round"]["mode"]=="PrePunch" {2048} else {1024})
    {
        return Err(denied());
    }
    if b.is_null() {
        if p["tier"] != "raw-signed-pair" {
            return Err(denied());
        }
        for (i, m) in maps.iter().enumerate() {
            let port = if let Some(m) = motion::fit(obs[i], times[i])
                .1
                .filter(|m| !fixture && m.rate_milli > 0)
            {
                let elapsed = decimal(&p["startUs"])?
                    .checked_sub(times[i][5])
                    .ok_or_else(denied)?;
                m.window(obs[i][5].port(), elapsed)
                    .ok_or_else(denied)?
                    .center
            } else {
                match *m {
                    Eim { port } => port,
                    DeltaEdm {
                        last_port,
                        step,
                        jitter: 0,
                        ..
                    } if endpoints[i].is_ipv4() => {
                        last_port.checked_add(step).ok_or_else(denied)?
                    }
                    PbaSequential {
                        block_base,
                        block_width,
                        observed_ports,
                        cyclic_step,
                        ..
                    } if endpoints[i].is_ipv4() => block_base
                        .checked_add((observed_ports[5] - block_base + cyclic_step) % block_width)
                        .ok_or_else(denied)?,
                    _ => return Err(denied()),
                }
            };
            if endpoints[i] != SocketAddr::new(obs[i][0].ip(), port) {
                return Err(denied());
            }
        }
        return Ok(None);
    }
    let round: Round = serde_json::from_value(b["round"].clone()).map_err(|_| denied())?;
    if round.is_recheck() && p["recheckOf"] != b["round"]["previousH"] {
        return Err(denied());
    }
    let delay = if p["paths"].is_null() {
        0
    } else {
        if p["paths"]["rawDelayMs"] != 460
            || p["paths"]["tcp"] != true
            || d["nat"]["udpObservers"].is_null()
        {
            return Err(denied());
        }
        460_000
    };
    let program = if fixture {
        compile(obs, &round, port, seed)
    } else {
        compile_timed(
            obs,
            times,
            decimal(&p["startUs"])?
                .checked_add(delay)
                .ok_or_else(denied)?,
            &round,
            port,
            seed,
            // A small pre-punch may fall back to the standard interactive
            // schedule. The signed program can select the compact variant
            // only when the pinned directory independently allows it. No
            // caller-provided numeric limit enters the compiler.
            if b["totalPerGateway"] == COMPACT_COUNT
                && d["nat"]["udpObservers"].is_null()
                && d["nat"]["observerV6"].is_null()
                && d["nat"]["localPair"] != true
                && p["paths"].is_null()
                && p["udpProof"].is_null()
                && p["ipv6Proof"].is_null()
            {
                ObserverSet::TcpV4Only
            } else {
                ObserverSet::Shared
            },
        )
    }
    .map_err(|_| denied())?;
    let batch = &program.batch;
    let duration = decimal(&p["endUs"])?
        .checked_sub(decimal(&p["startUs"])?)
        .ok_or_else(denied)?;
    if duration > WINDOW_US
        || duration < delay + u64::from(batch.end_ms() + 1000) * 1000
        || *b != json!(batch)
        || p["nat"]["method"] != batch.strategy.signed_method(fixture)
        || p["tier"] != "raw-signed-batch"
        || (fixture && p["nat"]["natExitHops"] != json!([2, 2]))
        || endpoints != [program.lanes[1][0].peer, program.lanes[0][0].peer]
        || p["limits"]["pairCount"] != batch.counts().iter().sum::<u16>()
        || p["limits"]["maxPending"] != MAX_PENDING
        || p["limits"]["openMs"] != batch.end_ms()
        || p["budget"]
            != json!({"first":batch.first.total(),"second":batch.fallback.as_ref().map_or(0,Stage::total),
           "pending":null,"interval_ms":batch.step_ms})
    {
        return Err(denied());
    }
    Ok(Some(program))
}
