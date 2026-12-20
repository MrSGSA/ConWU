use super::*;
use metrics::{CENSORED, Loss};
use serde::Deserialize;
use std::collections::HashMap;

/// Prebuilt canonical trace. No timing, class or index supplied by the peer
/// is trusted to select an arbitrary location in the receiver's memory.
pub(super) struct Trace {
    pub units: Vec<Unit>,
    index: HashMap<u64, usize>,
    pub measured: std::ops::Range<u64>,
    pub ctrl: usize,
}
impl Trace {
    pub fn new(seconds: usize, seed: u64, encoded: u64) -> Self {
        let mut units = Vec::with_capacity((seconds + 2) * 4800);
        let mut source = Source::new(seconds + 2, seed).rate(encoded);
        while source.time() != u64::MAX {
            source.emit(|u| units.push(u));
        }
        let index = units
            .iter()
            .enumerate()
            .map(|(i, u)| (u.order_id(), i))
            .collect();
        Self {
            units,
            index,
            measured: SECOND..(seconds as u64 + 1) * SECOND,
            ctrl: (seconds + 2) * 120,
        }
    }
    pub fn len(&self) -> usize {
        self.units.len()
    }
    pub fn find(&self, u: Unit) -> Result<usize> {
        let i = *self.index.get(&u.order_id()).context("unknown record")?;
        ensure!(self.units[i].born == u.born, "wrong source time");
        Ok(i)
    }
    pub fn included(&self, u: Unit) -> bool {
        self.measured.contains(&u.born)
    }
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LinkStats {
    pub frames: u64,
    pub bytes: u64,
    pub drops: u32,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RxStats {
    pub steady: cpu::Cost,
    pub link: Option<LinkStats>,
    pub observation: Option<meter::Observation>,
    #[serde(default)]
    pub mmap: Option<meter::Observation>,
    pub rejected: u64,
    pub filtered: u64,
    pub delivered_twice: u64,
    pub cpu_us: u64,
}
pub(super) struct Arrivals {
    pub at: Vec<u32>,
    pub stats: RxStats,
}
impl Arrivals {
    pub fn new(len: usize) -> Self {
        Self {
            at: vec![MISSING; len],
            stats: RxStats::default(),
        }
    }
    pub fn mark(&mut self, i: usize, at: u64) -> Result<bool> {
        ensure!(at < MISSING as u64);
        if self.at[i] != MISSING {
            self.stats.delivered_twice += 1;
            return Ok(false);
        }
        self.at[i] = at as u32;
        Ok(true)
    }
    pub fn merge(&mut self, b: Self) -> Result<()> {
        for (a, t) in self.at.iter_mut().zip(b.at) {
            if t != MISSING {
                ensure!(*a == MISSING, "delivery on both lanes");
                *a = t;
            }
        }
        if let Some(link) = b.stats.link {
            ensure!(
                self.stats.link.replace(link).is_none(),
                "multiple packet links"
            );
        }
        self.stats.filtered += b.stats.filtered;
        self.stats.rejected += b.stats.rejected;
        self.stats.delivered_twice += b.stats.delivered_twice;
        Ok(())
    }
}
#[derive(Clone, Copy, Default)]
enum Send {
    #[default]
    Pending,
    Submitted,
    Dropped(Loss),
}
pub(super) struct Sender {
    pub tcp: Value,
    pub gate: [u64; 3],
    pub steady: cpu::Cost,
    pub timing: clock::Residency,
    pub thread_us: u64,
    pub link: Option<LinkStats>,
    pub trace: Arc<Trace>,
    sent: Vec<Send>,
    pub echo: Vec<Option<(u64, u64)>>,
    pub stats: Summary,
    pub wake: Histogram,
    pub cpu_us: u64,
    pub copies: u64,
    pub extra: u64,
    pub skipped: u64,
    pub rejected_echo: u64,
    pub write: Histogram,
    pub notsent: Option<u32>,
    pub blocked: [u64; 2],
}
impl Sender {
    pub fn new(trace: Arc<Trace>, cfg: &Config, case: Case) -> Self {
        Self {
            tcp: json!({}),
            gate: [0; 3],
            steady: Default::default(),
            timing: Default::default(),
            thread_us: 0,
            link: None,
            sent: vec![Send::Pending; trace.len()],
            echo: vec![None; trace.ctrl],
            stats: Summary::new(SECOND, cfg.seconds, cfg.seed, case.v),
            trace,
            wake: Default::default(),
            write: Default::default(),
            notsent: None,
            blocked: [0; 2],
            cpu_us: 0,
            copies: 0,
            extra: 0,
            skipped: 0,
            rejected_echo: 0,
        }
    }
    pub fn dropped(&mut self, u: Unit, l: Loss) {
        let i = self.trace.index[&u.order_id()];
        assert!(matches!(self.sent[i], Send::Pending));
        self.sent[i] = Send::Dropped(l);
    }
    pub fn submitted(&mut self, u: Unit, now: u64, cost: usize) {
        let i = self.trace.index[&u.order_id()];
        assert!(matches!(self.sent[i], Send::Pending));
        self.sent[i] = Send::Submitted;
        if self.trace.included(u) {
            self.stats.sender_wait(u, now);
            self.stats.bytes += cost as u64;
        }
    }
    pub fn summarize(
        self,
        cfg: &Config,
        case: Case,
        rx: Arrivals,
        sync: Start,
        drift: i64,
    ) -> Result<Value> {
        let mut s = self.stats;
        s.encoded_bytes_s = cfg.encoded;
        let mut disposition = [0u64; 3];
        let mut rtt = Histogram::default();
        let mut misses = 0u64;
        let mut skew = 0u64;
        let base = sync.min_us / 2;
        for (i, &u) in self.trace.units.iter().enumerate() {
            let at = rx.at[i];
            ensure!(
                !matches!(self.sent[i], Send::Pending),
                "record without disposition"
            );
            ensure!(
                at == MISSING || matches!(self.sent[i], Send::Submitted),
                "delivery without submit"
            );
            if !self.trace.included(u) {
                continue;
            }
            s.offered(u);
            let arrived = (at != MISSING).then_some(at as u64);
            if u.class == Class::Interactive {
                if let Some((remote, end)) = self.echo[u.index as usize] {
                    ensure!(arrived == Some(remote) && end >= u.born, "unmatched echo");
                    rtt.push(end - u.born);
                    s.reverse.push(end.saturating_sub(remote + base));
                } else {
                    rtt.push(CENSORED);
                    misses += 1;
                    if arrived.is_some() {
                        s.reverse.push(CENSORED);
                        s.rev_lost += 1;
                    }
                }
            }
            if u.class == Class::Video {
                if matches!(self.sent[i], Send::Dropped(_)) {
                    disposition[0] += 1;
                } else if let Some(t) = arrived {
                    disposition[1] += u64::from(t > u.born + base + 25000);
                } else {
                    disposition[2] += 1;
                }
            }
            if let Send::Dropped(why) = self.sent[i] {
                s.lose(u, why);
            } else if let Some(t) = arrived {
                ensure!(t <= cfg.duration().as_micros() as u64 + 10 * SECOND);
                skew += (t < u.born) as u64;
                s.finish(u, Some(t.saturating_sub(u.born + base)), 0);
            } else {
                s.lose(u, Loss::Physical);
            }
        }
        s.ctrl_rtt = rtt;
        let mut row = s.row(&cfg.scenario, 0, base)?;
        for k in [
            "unsent_peak_us",
            "link_queue_p99_us",
            "retransmit",
            "physical",
            "target_bps",
            "suggest_video_bps",
            "backpressure",
            "n3_events",
            "n3_burst_events",
        ] {
            row[k] = Value::Null;
        }
        ensure!(s.video_late == disposition.iter().sum::<u64>());
        if cfg.diag {
            row["tcp_cc"] = Value::Null;
            for lane in 0..2 {
                for name in [
                    "acked",
                    "bytes_retrans",
                    "segments",
                    "retrans",
                    "cwnd_p50",
                    "mss",
                    "unacked_p50",
                    "notsent_p95",
                    "rtt_p50_us",
                    "rtt_p99_us",
                ] {
                    row[format!("tcp_l{lane}_{name}")] = Value::Null;
                }
            }
        }
        row["gate_enabled"] = (cfg.gate > 0).into();
        row["gate_version"] = cfg.gate.into();
        row["gate_checks"] = self.gate[0].into();
        row["gate_holds"] = self.gate[1].into();
        row["gate_shed"] = self.gate[2].into();
        row["video_unsubmitted"] = disposition[0].into();
        row["video_submitted_late"] = disposition[1].into();
        row["video_missing_after_submit"] = disposition[2].into();
        row["encoded_bytes_s"] = cfg.encoded.into();
        row.as_object_mut()
            .unwrap()
            .extend(self.tcp.as_object().unwrap().clone());
        row["variant"] = case.name().into();
        row["transport"] = case.kind().into();
        row["wake_p99_us"] = self.wake.q(99).into();
        row["write_p99_us"] = self.write.q(99).into();
        row["tcp_notsent_lowat_bytes"] = self.notsent.into();
        row["writer_stalls_l0"] = self.blocked[0].into();
        row["writer_stalls_l1"] = self.blocked[1].into();
        row["echo_missing"] = misses.into();
        row["sync_min_rtt_us"] = sync.min_us.into();
        row["sync_offset_change_us"] = drift.into();
        row["negative_one_way"] = skew.into();
        let meter = rx.stats.observation.as_ref();
        row["af_packet_count"] = meter.map(|m| m.packets).into();
        row["af_packet_ip_bytes"] = meter.map(|m| m.ip_bytes).into();
        row["af_packet_socket_drops"] = meter.map(|m| m.ring_drops).into();
        row["af_packet_thread_cpu_us"] = meter.map(|m| m.thread_cpu_us).into();
        let ring = rx.stats.mmap.as_ref();
        row["mmap_count"] = ring.map(|m| m.packets).into();
        row["mmap_ip_bytes"] = ring.map(|m| m.ip_bytes).into();
        row["mmap_socket_drops"] = ring.map(|m| m.ring_drops).into();
        row["mmap_thread_cpu_us"] = ring.map(|m| m.thread_cpu_us).into();
        let tx = self.link.as_ref();
        let received = rx.stats.link.as_ref();
        ensure!(tx.is_some() == case.link && received.is_some() == case.link);
        if let (Some(a), Some(b)) = (tx, received) {
            ensure!(
                a.frames >= b.frames && a.bytes >= b.bytes,
                "invalid veth counters"
            );
        }
        row["link_tx_frames"] = tx.map(|m| m.frames).into();
        row["link_tx_bytes"] = tx.map(|m| m.bytes).into();
        row["link_rx_frames"] = received.map(|m| m.frames).into();
        row["link_rx_bytes"] = received.map(|m| m.bytes).into();
        row["link_rx_drops"] = received.map(|m| m.drops).into();
        row["sender_steady_cpu_us"] = self.steady.cpu_us.into();
        row["receiver_steady_cpu_us"] = rx.stats.steady.cpu_us.into();
        row["sender_steady_wall_us"] = self.steady.wall_us.into();
        row["receiver_steady_wall_us"] = rx.stats.steady.wall_us.into();
        row["steady_cores"] = (self.steady.cores()? + rx.stats.steady.cores()?).into();
        row["peak_endpoint_ppm"] = self.steady.peak_ppm.max(rx.stats.steady.peak_ppm).into();
        row["sample_late_us"] = self
            .steady
            .worst_late_us
            .max(rx.stats.steady.worst_late_us)
            .into();
        row["spin_wall_us"] = self.timing.spin_us.into();
        row["sleep_wall_us"] = self.timing.sleep_us.into();
        row["spin_calls"] = self.timing.spins.into();
        row["sleep_calls"] = self.timing.sleeps.into();
        row["pacing_thread_cpu_us"] = self.thread_us.into();
        row["sender_cpu_us"] = self.cpu_us.into();
        row["receiver_cpu_us"] = rx.stats.cpu_us.into();
        row["process_cpu_us"] = self
            .cpu_us
            .checked_add(rx.stats.cpu_us)
            .context("CPU time overflow")?
            .into();
        row["active_window_us"] = (cfg.duration().as_micros() as u64).into();
        row["wire_basis"] = if case.overlay.is_some() {
            "inner-IP"
        } else if case.udp {
            "UDP-IP"
        } else if case.link {
            "non-IP-veth-payload"
        } else {
            "one-IP-segment-estimate"
        }
        .into();
        row["filtered_copies_all_windows"] = rx.stats.filtered.into();
        row["duplicate_delivery"] = rx.stats.delivered_twice.into();
        row["rx_rejected"] = rx.stats.rejected.into();
        row["echo_rejected"] = self.rejected_echo.into();
        row["copies"] = self.copies.into();
        row["extra_wire_bytes"] = self.extra.into();
        row["copy_skipped"] = self.skipped.into();
        row["ledger_sha256"] = hex::encode(control::fingerprint(&rx.at)).into();
        validate(cfg, case, &self.trace, &rx, &row)?;
        Ok(row)
    }
}
pub(super) fn validate(
    cfg: &Config,
    case: Case,
    trace: &Trace,
    rx: &Arrivals,
    row: &Value,
) -> Result<()> {
    let mut counts = [0u64; 2];
    for (u, &t) in trace.units.iter().zip(&rx.at) {
        if trace.included(*u) {
            counts[0] += 1;
            counts[1] += u64::from(t != MISSING);
        }
    }
    if let Some(link) = &rx.stats.link {
        ensure!(
            case.link
                && row["link_rx_frames"] == link.frames
                && row["link_rx_bytes"] == link.bytes
                && row["link_rx_drops"] == link.drops,
            "link ledger mismatch"
        );
    } else {
        ensure!(!case.link, "missing link ledger");
    }
    ensure!(
        row["input"] == counts[0]
            && row["delivered"] == counts[1]
            && row["ledger_sha256"] == hex::encode(control::fingerprint(&rx.at))
            && row["variant"] == case.name()
            && row["transport"] == case.kind()
            && row["seed"] == cfg.seed
            && row["seconds"] == cfg.seconds
            && row["scenario"] == cfg.scenario
            && row["duplicate_delivery"] == 0
            && rx.stats.delivered_twice == 0,
        "peer ledger mismatch"
    );
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_forged_clock_index_or_duplicate_lane_delivery() -> Result<()> {
        let t = Trace::new(1, SEED, load::SOURCE);
        for (i, &u) in t.units.iter().enumerate() {
            assert_eq!(t.find(u)?, i);
        }
        let mut bad = t.units[0];
        bad.born += 1;
        assert!(t.find(bad).is_err());
        bad.index = u32::MAX;
        assert!(t.find(bad).is_err());
        let mut a = Arrivals::new(t.len());
        let mut b = Arrivals::new(t.len());
        assert!(a.mark(0, 0)? && !a.mark(0, 1)? && b.mark(0, 0)?);
        assert!(a.merge(b).is_err());
        Ok(())
    }
}
