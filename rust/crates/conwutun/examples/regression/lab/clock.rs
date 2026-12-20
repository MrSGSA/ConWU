//! Separate timer calibration, end-to-end N0 and driver measurements.
use super::*;
use conwutun_platform::{Priority, Timer};
use cpu_time::ProcessTime;
use serde_json::json;
use std::thread;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Mode {
    Legacy,
    Precise,
    Live,
}
impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Self::Legacy => "std",
            Self::Live => {
                if cfg!(windows) {
                    "qos-games-250"
                } else {
                    "nanosleep"
                }
            }
            Self::Precise => {
                if cfg!(windows) {
                    "hires"
                } else {
                    "nanosleep"
                }
            }
        }
    }
}
pub struct Deadline {
    timer: Option<Timer>,
    _priority: Option<Priority>,
    _live: Option<conwutun_platform::Scope>,
    mode: Mode,
}
impl Deadline {
    pub fn new(mode: Mode, boost: bool) -> Result<Self> {
        Ok(Self {
            timer: (mode != Mode::Legacy).then(Timer::new).transpose()?,
            _live: (cfg!(windows) && mode == Mode::Live)
                .then(|| {
                    conwutun_platform::Scope::enter(conwutun_platform::Options {
                        normal: true,
                        period: true,
                        qos: true,
                        mmcss: true,
                    })
                })
                .transpose()?,
            mode,
            _priority: boost.then(Priority::scoped).transpose()?,
        })
    }
    pub fn pacing(&self, target: Instant) -> Result<()> {
        if cfg!(windows) && self.mode == Mode::Live {
            guarded_wait(self, target, 250)
        } else {
            self.wait(target)
        }
    }
    pub fn wait(&self, target: Instant) -> Result<()> {
        if let Some(d) = target.checked_duration_since(Instant::now()) {
            if let Some(timer) = &self.timer {
                timer.wait(d)?;
            } else {
                thread::sleep(d);
            }
        }
        Ok(())
    }
}
pub fn probe(dir: &Path) -> Result<()> {
    let mut table = Table::new(dir, "timer.csv")?;
    let mut modes = vec![(Mode::Legacy, false)];
    if cfg!(windows) {
        modes.extend([
            (Mode::Precise, false),
            (Mode::Legacy, true),
            (Mode::Precise, true),
        ]);
    }
    let mut samples: Vec<Vec<_>> = vec![vec![]; modes.len()];
    let mut cpu = vec![0u128; modes.len()];
    let mut wall = vec![0u128; modes.len()];
    let interval = [125, 250, 500, 750, 1000, 1750, 3000, 5000];
    for block in 0..12 {
        for j in 0..modes.len() {
            let i = (block + j) % modes.len();
            let (mode, boost) = modes[i];
            let wait = Deadline::new(mode, boost)?;
            let begin = Instant::now();
            let active = ProcessTime::now();
            for k in 0..64 {
                let us = interval[(k + block) % interval.len()];
                let target = Instant::now() + Duration::from_micros(us);
                wait.wait(target)?;
                let at = Instant::now();
                ensure!(at >= target, "early wake");
                samples[i].push((us, (at - target).as_micros() as u64));
            }
            cpu[i] += active.elapsed().as_micros();
            wall[i] += begin.elapsed().as_micros();
        }
    }
    for (i, (mode, boost)) in modes.into_iter().enumerate() {
        for d in std::iter::once(0).chain(interval) {
            let mut v = samples[i]
                .iter()
                .filter(|(us, _)| d == 0 || *us == d)
                .map(|v| v.1)
                .collect::<Vec<_>>();
            v.sort_unstable();
            let q = |p: usize| v[(v.len() * p).div_ceil(100) - 1];
            table.write(
                &json!({"method":mode.name(),"priority":if boost{"above"}else{"normal"},
                "requested_us":d,"n":v.len(),"p50_us":q(50),"p95_us":q(95),"p99_us":q(99),
                "max_us":q(100),"cpu_us":cpu[i] as u64,"wall_us":wall[i] as u64,
                "resolution_100ns":conwutun_platform::resolution().map(|x|x.2)}),
            )?;
            if d == 0 {
                eprintln!(
                    "{} boost={} response p50={}us p99={}us",
                    mode.name(),
                    boost,
                    q(50),
                    q(99)
                );
            }
        }
    }
    Ok(())
}

#[derive(Default)]
pub struct Residency {
    pub spin_us: u64,
    pub sleep_us: u64,
    pub spins: u64,
    pub sleeps: u64,
}
impl Residency {
    pub fn block(&mut self, clock: &Deadline, target: Instant, guard_us: u64) -> Result<()> {
        let begin = Instant::now();
        if target <= begin {
            return Ok(());
        }
        let remaining = target - begin;
        let margin = if !cfg!(windows) || remaining > Duration::from_millis(10) {
            Duration::ZERO
        } else {
            Duration::from_micros(guard_us.min(250)).min(remaining)
        };
        let mut awake = begin;
        if remaining > margin {
            clock.wait(target - margin)?;
            awake = Instant::now();
            self.sleep_us += (awake - begin).as_micros() as u64;
            self.sleeps += 1;
        }
        if awake < target {
            while Instant::now() < target {
                std::hint::spin_loop();
            }
            self.spin_us += awake.elapsed().as_micros() as u64;
            self.spins += 1;
        }
        Ok(())
    }
}
fn guarded_wait(clock: &Deadline, target: Instant, guard_us: u64) -> Result<()> {
    let now = Instant::now();
    if now >= target {
        return Ok(());
    }
    let remaining = target - now;
    let margin = if remaining > Duration::from_millis(10) {
        Duration::ZERO
    } else {
        Duration::from_micros(guard_us.min(450)).min(remaining)
    };
    if remaining > margin {
        clock.wait(target - margin)?;
    }
    while Instant::now() < target {
        std::hint::spin_loop();
    }
    Ok(())
}

pub fn controls(dir: &Path) -> Result<()> {
    use conwutun_platform::{Options, Scope, snapshot};
    let basic = Options::default();
    let normal = Options {
        normal: true,
        ..basic
    };
    let period = Options {
        period: true,
        ..basic
    };
    let combined = Options {
        normal: true,
        ..period
    };
    let qos = Options {
        qos: true,
        ..combined
    };
    let games = Options { mmcss: true, ..qos };
    let cases = &[
        ("hr", basic, 0),
        ("normal", normal, 0),
        ("period", period, 0),
        ("normal-period", combined, 0),
        ("qos", qos, 0),
        ("games", games, 0),
        ("qos-250", qos, 250),
        ("games-250", games, 250),
    ];
    let mut table = Table::new(dir, "conditions.csv")?;
    let initial = snapshot();
    let mut samples = vec![Vec::new(); cases.len()];
    let mut cpus = vec![0; cases.len()];
    let mut walls = vec![0; cases.len()];
    let mut states = vec![initial; cases.len()];
    let mut errors = vec![false; cases.len()];
    for round in 0..12 {
        for j in 0..cases.len() {
            let idx = (round + j) % cases.len();
            if errors[idx] {
                continue;
            }
            let (name, options, guard) = cases[idx];
            {
                let _scope = match Scope::enter(options) {
                    Ok(s) => s,
                    Err(err) => {
                        errors[idx] = true;
                        eprintln!("{name} not available: {err}");
                        continue;
                    }
                };
                states[idx] = snapshot();
                let timer = Deadline::new(Mode::Precise, false)?;
                let t = Instant::now();
                let c = ProcessTime::now();
                for k in 0..80 {
                    let duration = [125, 250, 500, 750, 1000, 1750, 3000, 5000][(round + k) % 8];
                    let target = Instant::now() + Duration::from_micros(duration);
                    guarded_wait(&timer, target, guard)?;
                    samples[idx].push(target.elapsed().as_micros() as u64);
                }
                cpus[idx] += c.elapsed().as_micros() as u64;
                walls[idx] += t.elapsed().as_micros() as u64;
            }
            ensure!(snapshot() == initial, "process control not restored");
        }
    }
    for (i, (name, _, guard)) in cases.iter().enumerate() {
        if errors[i] {
            continue;
        }
        let v = &mut samples[i];
        v.sort_unstable();
        let q = |p: usize| v[(v.len() * p).div_ceil(100) - 1];
        let state = states[i];
        let cpu = cpus[i] as f64 / walls[i] as f64;
        eprintln!(
            "{name} class={} p50={} p95={} p99={} cpu={:.4}",
            state.0,
            q(50),
            q(95),
            q(99),
            cpu
        );
        table.write(&json!({"case":name, "guard_us":guard,"priority_class":state.0, "power_control":state.1.map(|x|x.0), "power_state":state.1.map(|x|x.1),
            "cpu_us":cpus[i],"wall_us":walls[i],"n":v.len(),"p50_us":q(50),"p95_us":q(95),"p99_us":q(99),"max_us":q(100),
            "restored":1}))?;
    }
    Ok(())
}
// M0c-1 N0 compare, including idle CPU under the same local policy.
pub fn idle(dir: &Path) -> Result<()> {
    let mut table = Table::new(dir, "idle.csv")?;
    for mode in [Mode::Legacy, Mode::Live] {
        let before = conwutun_platform::snapshot();
        let (c, w) = {
            let timer = Deadline::new(mode, false)?;
            let start = Instant::now();
            let cpu = ProcessTime::now();
            for i in 1..=20 {
                timer.pacing(start + Duration::from_millis(250 * i))?;
            }
            let c = cpu.elapsed().as_micros() as u64;
            let w = start.elapsed().as_micros() as u64;
            (c, w)
        };
        ensure!(before == conwutun_platform::snapshot());
        table.write(&json!({"method":mode.name(),"cpu_us":c,"wall_us":w,"restored":1}))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restores_on_error_and_never_returns_early() -> Result<()> {
        let before = conwutun_platform::snapshot();
        let trial = || -> Result<()> {
            let timer = Deadline::new(Mode::Live, false)?;
            let target = Instant::now() + Duration::from_micros(1200);
            timer.pacing(target)?;
            ensure!(Instant::now() >= target);
            anyhow::bail!("fixture-error")
        };
        assert_eq!(trial().unwrap_err().to_string(), "fixture-error");
        assert_eq!(before, conwutun_platform::snapshot());
        Ok(())
    }
}
