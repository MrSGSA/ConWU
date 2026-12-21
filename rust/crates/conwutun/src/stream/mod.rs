//! Two-peer desktop transport. Direct and signed-coordinator entrypoints share the pump.
mod admit;
mod config;
mod dual;
mod nat;
mod opening;
mod path;
mod pieces;
mod pump;
mod race;
#[cfg(test)]
mod tests;

use crate::direct_auth::Invitation;
use anyhow::{Context, Result, ensure};
use config::Config;
use conwutun_platform::{Interrupt, Options, Scope};
pub use conwutun_platform::{interrupted, with_cancel};
use path::Link;
use std::io::Write;

pub fn run(args: impl Iterator<Item = String>) -> Result<()> {
    let _stop = Interrupt::install()?;
    let args: Vec<_> = args.collect();
    let retry = matches!(
        args.first().map(String::as_str),
        Some("client" | "server" | "nat-connect")
    ) && !args.iter().any(|v| v == "--probe" || v == "--seconds");
    let pre_punch = retry && args.windows(2).any(|s| s == ["--rounds", "pre-punch"]);
    let mut runtime = Runtime::default();
    loop {
        let result = runtime.attempt(args.iter().cloned());
        if interrupted() {
            return Ok(());
        }
        if !retry || (runtime.tun.is_none() && !pre_punch) || result.as_ref().is_err_and(terminal) {
            return result;
        }
        if runtime.tun.is_some() {
            eprintln!("会话已中断，保留固定适配器并重新协商。");
        } else {
            eprintln!("等待双方在线后重新预打洞。");
        }
        for _ in 0..runtime.retry_ticks(pre_punch) {
            if interrupted() {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
}

#[derive(Debug)]
enum Refusal {
    Diagnosis(String),
    Exhausted,
    Role,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Diagnosis(reason) => write!(f, "NAT diagnosis: {reason}"),
            Self::Exhausted => f.write_str("candidate budget exhausted"),
            Self::Role => f.write_str("member role differs from the configured role"),
        }
    }
}
impl std::error::Error for Refusal {}

/// Policy refusals must never trigger a fresh series of candidates.
pub fn terminal(error: &anyhow::Error) -> bool {
    error.is::<Refusal>()
        || error.chain().any(|e| {
            let msg = e.to_string();
            msg.contains("revoked")
                || msg.contains("expired or invalid directory")
                || msg.contains("owner, coordinator")
                || msg.contains("wrong member")
        })
}
pub fn validate_direct(args: impl Iterator<Item = String>) -> Result<()> {
    Config::parse(args).map(|_| ())
}

/// The adapter is owned by the network, traffic counters by each session.
#[derive(Clone, Copy, Default)]
pub struct Traffic {
    pub sent: u64,
    pub received: u64,
    pub dropped: u64,
    pub rtt_us: Option<u64>,
}

pub enum Status {
    AdapterReady,
    Connected { ipv6: bool },
    Sample(Traffic),
    Disconnected,
}

/// A retry replaces only the outer path. The same RAII TUN owner, IP pair,
/// alias and Windows LUID survive until this network is explicitly stopped.
#[derive(Default)]
pub struct Runtime {
    lease: Option<crate::coord::ReconnectLease>,
    coordinator_time: Option<(std::time::Instant, u64)>,
    tun: Option<conwutun_platform::Tun>,
    pair: Option<[std::net::Ipv4Addr; 2]>,
    on_ready: Option<Box<dyn FnMut(Status)>>,
}
fn standby_ticks(clock: u64) -> u64 {
    // The next shared 20-second boundary at least 2 seconds away.
    let phase = (clock % 20_000_000 + 2_000_000) % 20_000_000;
    (22_000_000 - phase).div_ceil(100_000)
}
impl Runtime {
    pub fn with_status(on_ready: impl FnMut(Status) + 'static) -> Self {
        Self {
            on_ready: Some(Box::new(on_ready)),
            ..Self::default()
        }
    }
    fn ensure_tun(&mut self, c: &Config) -> Result<()> {
        if c.probe {
            return Ok(());
        }
        let pair = [c.vip, c.other];
        if let Some(current) = self.pair {
            ensure!(
                current == pair,
                "virtual address change requires explicit stop"
            );
        } else {
            self.tun = Some(
                conwutun_platform::Tun::open(&c.adapter(), c.vip, c.other).context("fixed TUN")?,
            );
            self.pair = Some(pair);
            if let Some(ready) = self.on_ready.as_mut() {
                ready(Status::AdapterReady);
            }
        }
        Ok(())
    }
    /// Number of 100ms interruptible sleeps. A permanently offset pair
    /// of independent timers could otherwise miss every online window.
    pub fn retry_ticks(&self, pre_punch: bool) -> u64 {
        if !pre_punch {
            return 30;
        }
        let Some((at, clock)) = self.coordinator_time else {
            return 150;
        };
        standby_ticks(clock.saturating_add(at.elapsed().as_micros() as u64))
    }
    pub fn attempt(&mut self, args: impl Iterator<Item = String>) -> Result<()> {
        self.coordinator_time = None;
        let mut a = args.peekable();
        match a.peek().map(String::as_str) {
            None | Some("--help" | "-h") => {
                println!("{}", config::HELP);
                return Ok(());
            }
            Some("keygen") => {
                ensure!(a.count() == 1, "keygen has no arguments");
                println!("{}", Invitation::generate().export_once().as_str());
                return Ok(());
            }
            Some("nat-issue" | "nat-check" | "nat-serve" | "nat-probe" | "nat-connect") => {
                let probe = a.peek().is_some_and(|x| x == "nat-probe");
                return nat::command(self, a).inspect_err(|err| {
                    if probe {
                        let cause = if err.to_string() == "mapping" {
                            "incomplete_or_rejected_flight"
                        } else {
                            "configuration_or_control"
                        };
                        println!(
                            "{}",
                            serde_json::json!({"kind":"ct1/nat-probe/1","authenticated":false,
                        "reason":cause,"mapping":null,"window_target_ms":crate::nat::BATCH_MS})
                        );
                    }
                });
            }
            _ => (),
        }
        let c = Config::parse(a)?;
        let link = Link::start(&c, c.invitation()?, self)?;
        self.transfer(&c, link)
    }
    fn transfer(&mut self, c: &Config, mut link: Link) -> Result<()> {
        let _scope = if cfg!(windows) {
            match Scope::enter(Options {
                normal: true,
                period: true,
                qos: true,
                mmcss: true,
            }) {
                Ok(s) => Some(s),
                Err(e) => {
                    eprintln!("scheduler boost unavailable: {e}");
                    None
                }
            }
        } else {
            None
        };
        let sid = hex::encode(link.pid);
        let name = self.tun.as_ref().map(|_| c.adapter());
        if self.on_ready.is_none() {
            println!(
                "READY {}",
                serde_json::json!({"profile":c.mode,"adapter":name,"vip":c.vip,"peer_vip":c.other,
        "base":c.base,"mtu":1280,"max_inner_record":link.cap,"full_wire":c.required()-1280+link.cap,"sid":sid,"client":c.client})
            );
            std::io::stdout().flush()?;
        }
        if let Some(ready) = self.on_ready.as_mut() {
            ready(Status::Connected {
                ipv6: c.local.is_ipv6(),
            });
        }
        let outcome = pump::run(c, &mut link, self.tun.as_mut(), &mut self.on_ready);
        if let Some(ready) = self.on_ready.as_mut() {
            ready(Status::Disconnected);
        }
        let closed = link.media.finish();
        drop(link);
        let mut summary = outcome.context("stream pump")?;
        summary["raw"] = closed.context("media close")?;
        summary["sid"] = sid.into();
        summary["profile"] = c.mode.as_str().into();
        if self.on_ready.is_none() {
            println!("SUMMARY {summary}");
            std::io::stdout().flush()?;
        }
        Ok(())
    }
}
