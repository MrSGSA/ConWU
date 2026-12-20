//! Initial path, one countersigned program per participant. No peer TCP
//! stream or out-of-band bridge. Keep the very same StreamLink through KK,
//! full-size path proof and the TUN pump.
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

struct Flights<'a> {
    raw: &'a mut StreamLink,
    last: Vec<u8>,
    remote: Vec<u8>,
    client: bool,
    keys: [Key; 2],
    end: Instant,
}
fn recv(raw: &mut StreamLink, buf: &mut [u8]) -> io::Result<usize> {
    raw.service()?;
    match raw.recv(buf) {
        Err(e) if blocked(&e) => {
            raw.wait(None, Duration::from_millis(5))?;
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
        self.raw.send(&self.last)?;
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
                self.raw.send(&self.last)?;
                next = Instant::now() + Duration::from_millis(200);
            }
            let n = recv(self.raw, &mut buf)?;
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
            self.raw.confirm();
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
            let Media::Raw(r) = &mut link.media else {
                anyhow::bail!("expected signed raw carrier")
            };
            let n = recv(&mut r.0, &mut buf)?;
            if !self.cfg.client && &buf[..n] == received && Instant::now() >= retry {
                // Lost second flight. Repeat only on the identical verified
                // first flight, never run KK twice or retransmit media.
                r.0.send(sent)?;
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
                r.0.confirm();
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
    let isn = [i, 1 - i]
        .map(|s| u32::from_be_bytes(derive(b"/isn/", s).as_ref()[..4].try_into().unwrap()));
    let flight_keys = [i, 1 - i].map(|s| Key::new(HMAC_SHA256, derive(b"/kk/", s).as_ref()));
    let snapshot = ctl.watch(g.attempt(), 0)?;
    ensure!(
        snapshot["state"] == "ARMED" && snapshot["plan"] == *g.plan(),
        "plan no longer active"
    );
    ctl.current(g)?;
    let permit = g.raw_permit(ctl)?;
    println!(
        "AUTHORIZED {}",
        json!({"candidate_authority":plan.candidate_authority,
        "hash":hex::encode(g.hash()),"family":if c.peer.is_ipv6(){6}else{4},
        "max_pending":conwutun_platform::admission::batch::MAX_PENDING})
    );
    let (mut raw, offset, edge, end) = if let Some(batch) = &plan.batch {
        {
            let pending = conwutun_platform::PendingBatch::bind(ctl.control_socket()?, permit, isn)
                .context("exclusive candidates")?;
            ctl.await_start(g)?;
            let now = Instant::now();
            let clock = ctl.clock.now();
            let offset = clock.saturating_sub(g.start());
            ensure!(offset <= 125000, "missed start");
            let edge = start.elapsed().as_micros();
            let end = now
                + Duration::from_micros(g.end().saturating_sub(clock + ctl.clock.uncertainty()));
            let r = pending
                .run(now - Duration::from_micros(offset), end)
                .context("batch open")?;
            println!(
                "BATCH {}",
                json!({"index":batch.round.index,"sent_us":r.sent_us,
                "winner":r.index,"phase":r.phase,"elapsed_us":start.elapsed().as_micros()})
            );
            std::io::stdout().flush()?;
            let Some(link) = r.link else { return Ok(None) };
            (c.local, c.peer) = r.tuple.context("missing winning tuple")?;
            (link, offset, edge, end)
        }
    } else {
        let mut raw = StreamLink::signed_pair(ctl.control_socket()?, permit, isn)
            .context("exclusive pair")?;
        #[cfg(target_os = "linux")]
        if plan.fixture && c.local.is_ipv4() && plan.nat_exit_hops[i].is_some() {
            let at = g.start().saturating_sub(25_000);
            while ctl.clock.now() < at {
                ensure!(!interrupted());
                std::thread::sleep(Duration::from_micros(
                    at.saturating_sub(ctl.clock.now()).min(3000),
                ));
            }
            ctl.current(g)?;
            if ctl.clock.now() < g.start() {
                raw.fixture_observation()?;
            }
        }
        ctl.await_start(g)?;
        let offset = ctl.clock.now().saturating_sub(g.start());
        ensure!(offset <= 125000, "missed start");
        let remaining = g
            .end()
            .saturating_sub(ctl.clock.now() + ctl.clock.uncertainty());
        let end = Instant::now() + Duration::from_micros(remaining);
        let edge = start.elapsed().as_micros();
        raw.establish_before(end.min(Instant::now() + Duration::from_millis(1500)))
            .context("simultaneous open")?;
        (raw, offset, edge, end)
    };
    let established = start.elapsed().as_micros();
    let mut kk = Flights {
        raw: &mut raw,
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
    let cap = channel.set_budget(c.ceiling, c.local.is_ipv6())?;
    ensure!((1148..=MTU).contains(&cap), "media budget");
    let (sent, received) = (kk.last, kk.remote);
    let mut link = Link {
        channel,
        cap,
        pid,
        media: Media::Raw(Box::new(RawTcpDatagramCarrier(raw))),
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
    let counters = link
        .media
        .transport()?
        .counters(false)?
        .context("no media counters")?;
    println!(
        "ADMITTED {}",
        json!({"pid":hex::encode(pid),"slot":i,"method":plan.method,"elapsed_us":start.elapsed().as_micros(),
        "start_offset_us":offset,"start_us":edge,"established_us":established,"kk_us":kk_us,
        "first_us":first,"tx":counters.frames,"auth":"KK","carrier":"raw-ct1","peer_tcp_connections":0,
        "family":if c.peer.is_ipv6(){6}else{4}})
    );
    Ok(Some(link))
}
