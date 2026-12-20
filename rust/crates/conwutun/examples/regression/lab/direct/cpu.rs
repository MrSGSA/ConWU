//! Sample each process at the same relative steady-state boundaries without
//! waking the hot path. The old whole-run process counter remains independent.
use super::*;
use cpu_time::ProcessTime;
use serde::Deserialize;
use std::sync::mpsc::{self, RecvTimeoutError};

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Cost {
    pub cpu_us: u64,
    pub wall_us: u64,
    pub peak_ppm: u64,
    pub worst_late_us: u64,
}
impl Cost {
    pub fn cores(&self) -> Result<f64> {
        ensure!(self.wall_us > 0);
        Ok(self.cpu_us as f64 / self.wall_us as f64)
    }
}
pub(super) struct Sampler {
    signal: mpsc::Sender<()>,
    worker: Option<thread::JoinHandle<Result<Cost>>>,
}
impl Sampler {
    pub fn start(at: Instant, seconds: usize) -> Self {
        let (signal, stop) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut c = Cost::default();
            let mut prev: Option<(Instant, ProcessTime)> = None;
            for i in 0..=seconds {
                let target = at + Duration::from_secs(i as u64 + 1);
                match stop.recv_timeout(target.saturating_duration_since(Instant::now())) {
                    Err(RecvTimeoutError::Timeout) => {}
                    _ => bail!("cancelled CPU window"),
                }
                let now = Instant::now();
                let counter = ProcessTime::now();
                let late = now.saturating_duration_since(target).as_micros() as u64;
                c.worst_late_us = c.worst_late_us.max(late);
                if let Some((wall, cpu)) = prev {
                    let us = (now - wall).as_micros() as u64;
                    ensure!(us != 0, "clock error");
                    let busy = counter.duration_since(cpu).as_micros() as u64;
                    c.cpu_us += busy;
                    c.wall_us += us;
                    c.peak_ppm = c.peak_ppm.max(busy * 1_000_000 / us);
                }
                prev = Some((now, counter));
            }
            Ok(c)
        });
        Self {
            signal,
            worker: Some(worker),
        }
    }
    pub fn finish(mut self) -> Result<Cost> {
        self.worker
            .take()
            .unwrap()
            .join()
            .map_err(|_| anyhow::anyhow!("CPU sampler panicked"))?
    }
}
impl Drop for Sampler {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            let _ = self.signal.send(());
            let _ = worker.join();
        }
    }
}

/// Give infrequent application and control alarms a longer margin. For rate
/// credit, reserve at most half a packet of serialization and replenish a
/// bounded fraction of elapsed time. Sleeping cannot grant unbounded bytes.
#[derive(Default)]
pub(super) struct Guard {
    previous: u64,
    credit: u64,
}
impl Guard {
    pub fn margin(&mut self, now: u64, rate: u64, release: bool) -> u64 {
        let elapsed = now.saturating_sub(self.previous);
        self.previous = now;
        self.credit = (self.credit + elapsed / 8).min(250);
        if release {
            250
        } else {
            self.credit.min(serialization(load::VIDEO_IP, rate) / 2)
        }
    }
    pub fn charged(&mut self, us: u64) {
        self.credit = self.credit.saturating_sub(us);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credit_is_limited_even_when_waiters_wake_together() {
        let mut g = Guard::default();
        let mut busy = 0;
        for i in 0..10_000 {
            let t = g.margin(1000 + i * 100, 60_000_000, false);
            assert!(t <= 80);
            g.charged(t);
            busy += t;
        }
        assert!(busy <= 125_250);
        assert_eq!(g.margin(2_000_000, 60_000_000, true), 250);
        g.charged(10_000);
        assert_eq!(g.margin(2_000_000, 60_000_000, false), 0);
    }
}
