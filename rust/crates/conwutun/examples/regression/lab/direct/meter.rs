//! Optional, independent accounting thread. Never feeds bytes to the CT codec.
use super::*;
use serde::Deserialize;

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct Observation {
    pub packets: u64,
    pub ip_bytes: u64,
    pub ring_drops: u64,
    pub thread_cpu_us: u64,
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use conwutun_platform::PacketMeter;
    use std::sync::atomic::{AtomicBool, Ordering};
    pub(crate) struct Guard {
        stop: Arc<AtomicBool>,
        task: Option<thread::JoinHandle<Result<Observation>>>,
    }
    impl Guard {
        pub(super) fn enter(mut m: PacketMeter) -> Self {
            let stop = Arc::new(AtomicBool::new(false));
            let halt = stop.clone();
            let task = thread::spawn(move || -> Result<Observation> {
                let start = cpu_time::ThreadTime::now();
                let mut out = Observation::default();
                while !halt.load(Ordering::Acquire) {
                    let (n, len) = m.batch()?;
                    out.packets += n;
                    out.ip_bytes += len;
                }
                out.ring_drops = m.drops()?.into();
                out.thread_cpu_us = start.elapsed().as_micros() as u64;
                Ok(out)
            });
            Self {
                stop,
                task: Some(task),
            }
        }
        pub(super) fn finish(mut self) -> Result<Observation> {
            self.stop.store(true, Ordering::Release);
            self.task
                .take()
                .unwrap()
                .join()
                .map_err(|_| anyhow::anyhow!("observer panicked"))?
        }
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(t) = self.task.take() {
                let _ = t.join();
            }
        }
    }
    pub(super) fn begin(cfg: &Config, case: Case, i: usize, mmap: bool) -> Result<Option<Guard>> {
        if case.link
            || std::env::var_os("CT1_PACKET_METER").is_none()
            || (mmap && std::env::var_os("CT1_COMPARE_MMAP").is_none())
        {
            return Ok(None);
        }
        ensure!(
            std::env::var("CT1_PACKET_METER").as_deref() == Ok("veth")
                && !cfg.client
                && cfg.local.to_string() == "192.0.2.2"
                && lab_pair(cfg.local, cfg.peer),
            "observer requires isolated receiver"
        );
        let port = if case.datagram() {
            cfg.port + 2 * i as u16 + 1
        } else {
            cfg.port
        };
        Ok(Some(Guard::enter(PacketMeter::new(
            port,
            case.datagram(),
            mmap,
        )?)))
    }
}
pub(super) fn observe(
    cfg: &Config,
    case: Case,
    index: usize,
    run: impl FnOnce() -> Result<Arrivals>,
) -> Result<Arrivals> {
    #[cfg(target_os = "linux")]
    {
        let meter = linux::begin(cfg, case, index, false)?;
        let mmap = linux::begin(cfg, case, index, true)?;
        let mut r = run()?;
        r.stats.observation = meter.map(|guard| guard.finish()).transpose()?;
        r.stats.mmap = mmap.map(|g| g.finish()).transpose()?;
        Ok(r)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (cfg, case, index);
        ensure!(
            std::env::var_os("CT1_PACKET_METER").is_none(),
            "AF_PACKET requires Linux"
        );
        run()
    }
}
