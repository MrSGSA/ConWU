//! Retain the winning signed carrier through KK, full-size proofs and TUN.
//! The coordinator never receives or forwards a media packet.
use super::{
    Config, Link,
    path::{Media, RawTcpDatagramCarrier, blocked},
};
use crate::{
    Id,
    channel::{BUFFER, PeerKeys},
    coord::{Client, MemberFile, codec::b64, execute::Grant},
    nat::{Decision, media_port, unicast},
    wire::{Class, Kind, MTU, Packet},
};
use anyhow::{Context, Result, ensure};
use conwutun_platform::{StreamLink, interrupted};
use ring::hmac::{self, HMAC_SHA256, Key};
use serde_json::json;
use std::{
    io::{self, Read, Write},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Debug)]
pub(super) struct OpenDeadline;
impl std::fmt::Display for OpenDeadline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no peer on predicted tuple")
    }
}
impl std::error::Error for OpenDeadline {}
struct Flights<'a> {
    media: &'a mut Media,
    retry: Option<(Vec<u8>, Vec<u8>)>,
    last: Vec<u8>,
    remote: Vec<u8>,
    client: bool,
    keys: [Key; 2],
    end: Instant,
}
fn recv(raw: &mut Media, buf: &mut [u8]) -> io::Result<usize> {
    raw.service()?;
    match raw.transport()?.recv(buf) {
        Err(e) if blocked(&e) => {
            raw.wait(None, 5000)?;
            Ok(0)
        }
        r => r,
    }
}
impl Write for Flights<'_> {
    fn write(&mut self, msg: &[u8]) -> io::Result<usize> {
        if !self.last.is_empty() || msg.len() != if self.client { 84 } else { 80 } {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.last.extend_from_slice(b"CKK1");
        self.last.extend_from_slice(msg);
        let mac = hmac::sign(&self.keys[0], &self.last);
        self.last.extend_from_slice(mac.as_ref());
        self.media.transport()?.send(&self.last)?;
        Ok(msg.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Read for Flights<'_> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if !self.remote.is_empty() || dst.len() != if self.client { 80 } else { 84 } {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut buf = [0u8; BUFFER];
        let mut next = Instant::now() + Duration::from_millis(200);
        while Instant::now() < self.end && !interrupted() {
            if self.client && Instant::now() >= next {
                self.media.transport()?.send(&self.last)?;
                next = Instant::now() + Duration::from_millis(200);
            }
            let n = recv(self.media, &mut buf)?;
            if let Some((nom, ack)) = &self.retry
                && &buf[..n] == nom
                && Instant::now() >= next
            {
                self.media.confirm();
                self.media.transport()?.send(ack)?;
                next = Instant::now() + Duration::from_millis(90);
                continue;
            }
            if n != dst.len() + 36
                || !buf.starts_with(b"CKK1")
                || hmac::verify(&self.keys[1], &buf[..n - 32], &buf[n - 32..n]).is_err()
            {
                continue;
            }
            dst.copy_from_slice(&buf[4..n - 32]);
            self.remote.extend_from_slice(&buf[..n]);
            // Possession of the per-direction bootstrap key and H authenticates
            // this envelope. No TUN exists until KK and both full probes pass.
            self.media.confirm();
            return Ok(dst.len());
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, "signed KK flight"))
    }
}

struct Proof<'a> {
    cfg: &'a Config,
    ctl: &'a mut Client,
    g: &'a Grant,
    start: Instant,
    end: Instant,
    challenge: Id,
}
impl Proof<'_> {
    fn prove(&mut self, link: &mut Link, sent: &[u8], received: &[u8]) -> Result<u64> {
        let mut body = [0u8; MTU];
        body[0] = 0x45;
        body[2..4].copy_from_slice(&(link.cap as u16).to_be_bytes());
        body[20..36].copy_from_slice(&link.pid);
        body[36] = u8::from(self.cfg.client);
        body[37..53].copy_from_slice(&self.challenge);
        let mut buf = [0; BUFFER];
        let mut out = [0; BUFFER];
        let mut seq = 0;
        let mut next = Instant::now();
        let mut watch = next;
        let mut retry = next;
        let mut first = None;
        while !interrupted() && Instant::now() < self.end {
            self.ctl.current(self.g)?;
            if Instant::now() >= next {
                let p = Packet {
                    kind: Kind::Data,
                    class: Class::Other,
                    flow: u16::MAX,
                    seq,
                    tick: 0,
                    body: &body[..link.cap],
                };
                let n = link.channel.seal(p, &mut out)?;
                ensure!(n + link.channel.outer_bytes(self.cfg.local.is_ipv6()) <= self.cfg.ceiling);
                ensure!(link.media.transport()?.send(&out[..n])? == n);
                next = Instant::now() + Duration::from_millis(170);
                seq += 1;
            }
            let n = recv(&mut link.media, &mut buf)?;
            if !self.cfg.client && &buf[..n] == received && Instant::now() >= retry {
                // Lost second flight. Repeat only on the identical verified
                // first flight, never run KK twice or retransmit media.
                link.media.transport()?.send(sent)?;
                retry = Instant::now() + Duration::from_millis(150);
                continue;
            }
            if n > 0
                && link
                    .channel
                    .receive(&buf[..n], |p| {
                        ensure!(
                            p.kind == Kind::Data
                                && p.class == Class::Other
                                && p.flow == u16::MAX
                                && p.body.len() == link.cap
                                && p.body[20..36] == link.pid
                                && p.body[36] == u8::from(!self.cfg.client)
                                && p.body[37..53] == self.challenge
                        );
                        Ok(())
                    })
                    .is_ok()
            {
                link.media.confirm();
                if first.is_none() {
                    first = Some(self.start.elapsed().as_micros() as u64);
                    let v = self.ctl.report(self.g, Some(link.pid), "ok")?;
                    if self.won(&v, link.pid)? {
                        break;
                    }
                    watch = Instant::now() + Duration::from_millis(20);
                }
            }
            if first.is_some() && Instant::now() >= watch {
                let v = self.ctl.watch(self.g.attempt(), 0)?;
                if self.won(&v, link.pid)? {
                    break;
                }
                watch = Instant::now() + Duration::from_millis(35);
            }
        }
        ensure!(
            Instant::now() < self.end && !interrupted(),
            "path proof deadline"
        );
        first.context("missing authenticated path proof")
    }
    fn won(&self, v: &serde_json::Value, pid: Id) -> Result<bool> {
        ensure!(
            v["plan"] == *self.g.plan() && v["planVersion"] == self.g.version(),
            "changed plan"
        );
        if v["state"] == "WON" {
            ensure!(
                v["results"] == json!([b64(pid), b64(pid)]),
                "inconsistent PID"
            );
            Ok(true)
        } else {
            ensure!(v["state"] == "ARMED", "peer refused or plan expired");
            Ok(false)
        }
    }
}
pub(super) fn establish(
    c: &mut Config,
    ctl: &mut Client,
    g: &Grant,
    keys: PeerKeys,
    file: &MemberFile,
    start: Instant,
    socket: Option<std::net::UdpSocket>,
) -> Result<Option<Link>> {
    let i = usize::from(!c.client);
    let plan: Decision = serde_json::from_value(g.plan()["nat"].clone())?;
    let endpoints = plan.endpoints.context("not authorized")?;
    ensure!(
        ctl.slot as usize == i
            && plan.reason.is_none()
            && c.profile == g.selected()
            && c.peer == endpoints[1 - i]
            && (c.local.ip() == ctl.source
                || (c.local.is_ipv6()
                    && g.offers()[i].nat.as_ref().and_then(|n| n.ipv6) == Some(c.local)))
            && c.local.port() == ctl.public.directory.base_port
            && [c.peer, c.local].iter().all(|a| media_port(a.port())
                && unicast(a.ip())
                && !c.pair(c.vip, c.other).iter().any(|v| a.ip() == *v))
            && !file
                .public
                .directory
                .nat
                .as_ref()
                .context("authority")?
                .observers
                .iter()
                .any(|x| x.ip() == c.peer.ip()),
        "pair differs"
    );
    ctl.current(g)?;
    let secret = Zeroizing::new(hex::decode(&file.bootstrap)?);
    ensure!(secret.len() == 32 && secret.iter().any(|x| *x != 0));
    let master = Key::new(HMAC_SHA256, &secret);
    let derive = |label: &[u8], slot: usize| {
        hmac::sign(
            &master,
            &[b"CT1/paired/v1", label, &[slot as u8], &g.hash()].concat(),
        )
    };
    let opening = &g.plan()["opening"];
    let isn = [i, 1 - i].map(|s| {
        let mask = u32::from_be_bytes(derive(b"/isn/", s).as_ref()[..4].try_into().unwrap());
        let contribution = opening[["isnA", "isnB"][s]].as_u64().unwrap_or_default() as u32;
        mask ^ contribution
    });
    let flight_keys = [i, 1 - i].map(|s| Key::new(HMAC_SHA256, derive(b"/kk/", s).as_ref()));
    let snapshot = ctl.watch(g.attempt(), 0)?;
    ensure!(
        snapshot["state"] == "ARMED" && snapshot["plan"] == *g.plan(),
        "plan no longer active"
    );
    ctl.current(g)?;
    let paths = g.path_permit(ctl)?;
    let mut alternate = None;
    let mut raw = None;
    let mut batch = None;
    if paths.as_ref().is_none_or(|p| p.tcp) {
        let mut permit = g.raw_permit(ctl)?;
        if let Some(v4) = permit.take_ipv4() {
            let v4_isn = [i, 1 - i].map(|s| {
                let separate =
                    u32::from_be_bytes(derive(b"/v4/", s).as_ref()[..4].try_into().unwrap());
                separate ^ isn[usize::from(s != i)]
            });
            alternate = Some(
                StreamLink::signed_pair(ctl.control_socket()?, v4, v4_isn)
                    .context("signed IPv4 alternate")?,
            );
        }
        if plan.batch.is_some() {
            batch = Some(
                conwutun_platform::PendingBatch::bind(ctl.control_socket()?, permit, isn)
                    .context("exclusive candidates")?,
            );
        } else {
            raw = Some(
                StreamLink::signed_pair(ctl.control_socket()?, permit, isn)
                    .context("exclusive pair")?,
            );
        }
    }
    println!(
        "AUTHORIZED {}",
        json!({"candidate_authority":plan.candidate_authority,
        "hash":hex::encode(g.hash()),"family":if c.peer.is_ipv6(){6}else{4},
        "max_pending":conwutun_platform::admission::batch::MAX_PENDING,
        "udp_legs":paths.as_ref().map_or(0,|p|p.legs.len())})
    );
    ctl.await_start(g)?;
    let now = Instant::now();
    let clock = ctl.clock.now();
    let offset = clock.saturating_sub(g.start());
    ensure!(offset <= 125000, "missed start by {offset} us");
    let edge = start.elapsed().as_micros();
    let origin = now - Duration::from_micros(offset);
    let end = now + Duration::from_micros(g.end().saturating_sub(clock + ctl.clock.uncertainty()));
    let delay = paths.as_ref().map_or(0, |p| u64::from(p.raw_delay_ms));
    let choice = if let Some(paths) = paths {
        let race = super::race::Race {
            keys: [i, 1 - i].map(|s| Key::new(HMAC_SHA256, derive(b"/path/", s).as_ref())),
            paths,
            raw: raw.take(),
            alternate,
            socket,
        };
        race.run(c, ctl, g, origin, end, batch.is_some())?
    } else {
        None
    };
    let (mut media, method, retry) = if let Some(winner) = choice {
        drop(batch);
        (
            winner.media,
            winner.method.unwrap_or(&plan.method),
            winner.retry,
        )
    } else {
        let link = if let Some(pending) = batch {
            let at = origin + Duration::from_millis(delay);
            while Instant::now() < at {
                ensure!(!interrupted());
                std::thread::sleep(
                    at.saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(3)),
                );
            }
            ctl.current(g)?;
            let r = pending.run(at, end).context("batch open")?;
            println!(
                "BATCH {}",
                json!({"index":plan.batch.as_ref().unwrap().round.index,"sent_us":r.sent_us,
                "winner":r.index,"phase":r.phase,"elapsed_us":start.elapsed().as_micros()})
            );
            std::io::stdout().flush()?;
            let Some(link) = r.link else { return Ok(None) };
            (c.local, c.peer) = r.tuple.context("missing winning tuple")?;
            link
        } else {
            let mut raw = raw.context("missing primary")?;
            let until = end.min(Instant::now() + Duration::from_millis(1500));
            super::opening::Opening::new(opening, i, c.local.is_ipv4(), origin)?
                .establish(&mut raw, until)
                .context("signed opening")?;
            raw
        };
        (
            Media::Raw(Box::new(RawTcpDatagramCarrier(link))),
            plan.method.as_str(),
            None,
        )
    };
    let established = start.elapsed().as_micros();
    let mut kk = Flights {
        media: &mut media,
        retry,
        last: Vec::new(),
        remote: Vec::new(),
        client: c.client,
        keys: flight_keys,
        end: end.min(Instant::now() + Duration::from_secs(2)),
    };
    let (mut channel, pid, challenge) = keys
        .on_pair(&mut kk, g)
        .context("Noise KK on signed pair")?;
    let kk_us = start.elapsed().as_micros();
    let cap = if c.udp {
        channel.set_udp_budget(c.ceiling, c.local.is_ipv6())?
    } else {
        channel.set_budget(c.ceiling, c.local.is_ipv6())?
    };
    ensure!((1148..=MTU).contains(&cap), "media budget");
    let (sent, received) = (kk.last, kk.remote);
    let mut link = Link {
        channel,
        cap,
        pid,
        media,
        ctrl: None,
    };
    let first = Proof {
        cfg: c,
        ctl,
        g,
        start,
        end,
        challenge,
    }
    .prove(&mut link, &sent, &received)
    .context("bidirectional path proof")?;
    ctl.current(g)?;
    let counters = link.media.transport()?.counters(false)?.unwrap_or_default();
    println!(
        "ADMITTED {}",
        json!({"pid":hex::encode(pid),"slot":i,"method":method,"elapsed_us":start.elapsed().as_micros(),
        "start_offset_us":offset,"start_us":edge,"established_us":established,"kk_us":kk_us,
        "first_us":first,"tx":counters.frames,"auth":"KK","carrier":if c.udp {"udp-ct1"} else {"raw-ct1"},"peer_tcp_connections":0,
        "family":if c.peer.is_ipv6(){6}else{4}})
    );
    Ok(Some(link))
}
