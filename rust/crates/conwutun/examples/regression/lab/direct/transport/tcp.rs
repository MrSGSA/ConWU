//! The sender samples both lanes off the hot path. Counter deltas exclude
//! connection setup, ledger exchange, warm-up and drain.
use super::*;
use conwutun_platform::tcp::{TcpInfo, congestion, tcp_info};
pub(super) struct Probe {
    cc: String,
    streams: Vec<TcpStream>,
}
impl Probe {
    pub(super) fn new(cfg: &Config, paths: &[Path]) -> Result<Option<Self>> {
        let mut streams = Vec::new();
        let mut cc = String::new();
        for path in paths {
            if let Carrier::Stream(s, _) = &path.c
                && (cfg.diag || cfg.cc != "default")
            {
                let selected = congestion(s, &cfg.cc)?;
                ensure!(cc.is_empty() || cc == selected, "mixed algorithms");
                cc = selected;
                streams.push(s.try_clone()?);
            }
        }
        Ok((cfg.diag && !streams.is_empty()).then_some(Self { streams, cc }))
    }
    pub(super) fn measure(self, start: Start, seconds: usize) -> Result<Value> {
        let mut v = json!({"tcp_cc":self.cc});
        let mut lanes = vec![Vec::with_capacity(50 * seconds + 1); self.streams.len()];
        for i in 0..=50 * seconds {
            let target = start.at + Duration::from_millis(1000 + i as u64 * 20);
            while Instant::now() < target {
                ensure!(!conwutun_platform::interrupted(), "interrupted");
                thread::sleep(
                    target
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(25)),
                );
            }
            for (stream, lane) in self.streams.iter().zip(&mut lanes) {
                lane.push(tcp_info(stream)?);
            }
        }
        for (n, data) in lanes.iter().enumerate() {
            let a = data.first().unwrap();
            let b = data.last().unwrap();
            let percentile = |f: fn(&TcpInfo) -> u32, p: usize| -> u32 {
                let mut sorted: Vec<_> = data.iter().map(f).collect();
                sorted.sort_unstable();
                sorted[(sorted.len() * p).div_ceil(100).saturating_sub(1)]
            };
            for (name, num) in [
                ("acked", b.acked.saturating_sub(a.acked)),
                (
                    "bytes_retrans",
                    b.bytes_retrans.saturating_sub(a.bytes_retrans),
                ),
                ("segments", u64::from(b.segments.wrapping_sub(a.segments))),
                ("retrans", u64::from(b.retrans.wrapping_sub(a.retrans))),
                ("cwnd_p50", u64::from(percentile(|s| s.cwnd, 50))),
                ("mss", u64::from(b.mss)),
                ("unacked_p50", u64::from(percentile(|s| s.unacked, 50))),
                ("notsent_p95", u64::from(percentile(|s| s.notsent, 95))),
                ("rtt_p50_us", u64::from(percentile(|s| s.rtt, 50))),
                ("rtt_p99_us", u64::from(percentile(|s| s.rtt, 99))),
            ] {
                v[format!("tcp_l{n}_{name}")] = num.into();
            }
        }
        Ok(v)
    }
}
// L1 only. TCP_NOTSENT_LOWAT is a readiness hint, not a packet limit.
// Bound remaining unsent serialization to about 2 ms of cwnd/srtt,
// retaining two segments for aggregation. No access to inner frame IDs.
fn hold(info: &TcpInfo, limit: usize) -> bool {
    if info.rtt == 0 || info.mss == 0 {
        return false;
    }
    let credit = u64::from(info.cwnd) * u64::from(info.mss);
    let allowed = credit.saturating_mul(2000) / u64::from(info.rtt);
    u64::from(info.notsent) >= allowed.max(2 * u64::from(info.mss)).min(limit as u64)
}
/// Compare offered bytes (including unsent drops) with current cwnd/srtt.
/// Update on source arrivals, not ACKs: dropping more frames must not make
/// the source look lighter. Never query or predict inner frame identifiers.
#[derive(Default)]
pub(super) struct Demand {
    at: u64,
    bytes: u64,
    previous: u64,
}
impl Demand {
    const PERIOD: u64 = 100_000;
    pub(super) fn offer(&mut self, now: u64, len: usize) {
        let window = now / Self::PERIOD;
        if window != self.at {
            self.previous = if window == self.at + 1 { self.bytes } else { 0 };
            self.at = window;
            self.bytes = 0;
        }
        self.bytes += len as u64;
    }
    fn overloaded(&self, s: &TcpInfo) -> bool {
        self.previous > 0
            && u128::from(self.previous) * u128::from(s.rtt)
                > u128::from(Self::PERIOD) * u128::from(s.cwnd) * u128::from(s.mss)
    }
}
pub(super) fn video_gate(
    p: &Path,
    q: &mut model::Queue,
    out: &mut Sender,
    now: u64,
    adaptive: Option<&Demand>,
) -> Result<u64> {
    let Carrier::Stream(s, _) = &p.c else {
        bail!("video lane requires TCP")
    };
    let info = tcp_info(s)?;
    out.gate[0] += 1;
    if adaptive.is_some_and(|d| !d.overloaded(&info)) || !hold(&info, q.pacer.unsent_limit()) {
        return Ok(u64::MAX);
    }
    out.gate[1] += 1;
    q.writable[Class::Video as usize] = false;
    q.discard_older_video(now, SECOND / load::FPS as u64, |u| {
        if out.trace.included(u) {
            out.gate[2] += 1;
        }
        out.dropped(u, metrics::Loss::Deadline);
    });
    Ok(now + 500)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pressure_uses_previous_complete_window_and_recovers() {
        let mut d = Demand::default();
        let info = TcpInfo {
            mss: 1448,
            rtt: 60000,
            cwnd: 30,
            ..Default::default()
        };
        d.offer(0, 25000);
        d.offer(100000, 100000);
        assert!(!d.overloaded(&info));
        d.offer(200000, 1100);
        assert!(d.overloaded(&info));
        d.offer(300000, 1100);
        assert!(!d.overloaded(&info));
        d.offer(350000, 150000);
        d.offer(600000, 1100);
        assert!(!d.overloaded(&info));
    }
    #[test]
    fn cwnd_gate_holds_only_congested_video() {
        let mut s = TcpInfo {
            mss: 1448,
            cwnd: 28,
            rtt: 60000,
            notsent: 2895,
            ..Default::default()
        };
        assert!(!hold(&s, 15000));
        s.notsent += 1;
        assert!(hold(&s, 15000));
        s.cwnd = 500;
        assert!(!hold(&s, 15000));
        let mut q = model::Queue::new(Variant::TF2, 60_000_000, SESSION);
        for (class, born) in [
            (Class::Video, 0),
            (Class::Video, 8000),
            (Class::Interactive, 0),
        ] {
            assert!(
                q.push(
                    Unit {
                        class,
                        index: 0,
                        part: 0,
                        born
                    },
                    8000
                )
                .is_ok()
            );
        }
        let mut old = vec![];
        q.discard_older_video(9000, 8333, |u| old.push((u.born, u.class)));
        assert_eq!(old, [(0, Class::Video)]);
        assert_eq!(q.pop(9000).class, Class::Interactive);
        assert!(q.has_video());
    }
    #[test]
    fn cc_readback_and_linux_prefix() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let mut s = TcpStream::connect(listener.local_addr()?)?;
        let (mut peer, _) = listener.accept()?;
        let before = congestion(&s, "default")?;
        assert!(congestion(&s, "not-a-cc").is_err());
        assert_eq!(congestion(&s, "default")?, before);
        let a = tcp_info(&s)?;
        s.write_all(&[0; 1234])?;
        peer.read_exact(&mut [0; 1234])?;
        peer.write_all(b"x")?;
        s.read_exact(&mut [0; 1])?;
        let b = tcp_info(&s)?;
        assert!(b.mss >= 536 && b.cwnd > 0 && b.acked >= a.acked + 1234 && b.segments > a.segments);
        Ok(())
    }
}
