use super::*;
use serde_json::{Value, json};
pub const CENSORED: u64 = 1_000_000;
/// Upper edge of each 10 µs bin. Loss or delay >= 1 s is retained in the last bin.
pub struct Histogram {
    bins: Vec<u32>,
    n: u64,
    peak: u64,
}
impl Default for Histogram {
    fn default() -> Self {
        Self {
            bins: vec![0; 100_001],
            n: 0,
            peak: 0,
        }
    }
}
impl Histogram {
    pub fn push(&mut self, us: u64) {
        self.bins[us.min(CENSORED).div_ceil(10) as usize] += 1;
        self.n += 1;
        self.peak = self.peak.max(us);
    }
    pub fn q(&self, percent: u64) -> u64 {
        let aim = (self.n * percent).div_ceil(100);
        let mut total = 0;
        for (i, &n) in self.bins.iter().enumerate() {
            total += n as u64;
            if total >= aim {
                return i as u64 * 10;
            }
        }
        CENSORED
    }
}
#[derive(Default, Clone)]
struct ResultFrame {
    on_time: [u16; 3],
    ready_us: u64,
}
#[derive(Default)]
pub struct Summary {
    pub encoded_bytes_s: u64,
    pub input: u64,
    pub delivered: u64,
    pub expired: u64,
    pub full: u64,
    pub tail: u64,
    pub impaired: u64,
    pub unrepaired: u64,
    pub retx: u64,
    pub bytes: u64,
    pub batches: u64,
    pub max_batch: usize,
    pub audio: u64,
    pub audio_late: u64,
    pub video: u64,
    pub video_late: u64,
    pub burst: u64,
    pub burst_late: u64,
    pub ctrl: u64,
    pub ctrl_missing: u64,
    pub forward: Histogram,
    pub sender: Histogram,
    pub ctrl_rtt: Histogram,
    pub reverse: Histogram,
    pub rev_lost: u64,
    pub audio_delay: Histogram,
    pub video_queue: Histogram,
    pub queue: Histogram,
    pub max_jobs: usize,
    pub max_unsent: u64,
    pub alert: Option<u64>,
    pub target_bps: u64,
    pub target_video_bps: u64,
    pub n3_times: Vec<u64>,
    pub n3_burst: u32,
    pub seed: u64,
    pub start: u64,
    pub seconds: usize,
    pub v: Option<Variant>,
    pub under_pressure: u64,
    frames: Vec<ResultFrame>,
}
fn frac(n: u64, d: u64) -> f64 {
    if d == 0 {
        0.0
    } else {
        (n as f64 * 1e8 / d as f64).round() / 1e8
    }
}
impl Summary {
    pub fn new(start: u64, seconds: usize, seed: u64, v: Variant) -> Self {
        Self {
            encoded_bytes_s: load::SOURCE,
            v: Some(v),
            start,
            seconds,
            seed,
            frames: vec![ResultFrame::default(); seconds * load::FPS],
            ..Self::default()
        }
    }
    pub fn offered(&mut self, u: Unit) {
        self.input += 1;
        match u.class {
            Class::Interactive => self.ctrl += 1,
            Class::Audio => self.audio += 1,
            Class::Video => {
                self.video += 1;
                self.burst += u.burst() as u64;
            }
            _ => unreachable!(),
        }
    }
    pub fn sender_wait(&mut self, u: Unit, t: u64) {
        let dt = t.saturating_sub(u.born);
        match u.class {
            Class::Interactive => self.sender.push(dt),
            Class::Video => self.video_queue.push(dt),
            _ => {}
        }
    }
    /// delay = excess over unloaded propagation. Censored measurements
    /// stay in their original denominator, including missing control.
    pub fn finish(&mut self, u: Unit, delay: Option<u64>, back: u64) {
        let d = delay.unwrap_or(CENSORED);
        self.delivered += delay.is_some() as u64;
        match u.class {
            Class::Interactive => {
                self.ctrl_missing += (delay.is_none() || d >= CENSORED) as u64;
                self.forward.push(d);
                self.ctrl_rtt.push(d.saturating_add(back).min(CENSORED));
            }
            Class::Audio => {
                self.audio_delay.push(d);
                self.audio_late += (d > 20_000) as u64;
            }
            Class::Video => {
                let late = d > 25_000;
                self.video_late += late as u64;
                self.burst_late += (u.burst() && late) as u64;
                if d <= 41_666 {
                    let index =
                        u.index as usize - self.start as usize / SECOND as usize * load::FPS;
                    let frame = &mut self.frames[index];
                    frame.on_time[0] += (d <= 16_666) as u16;
                    frame.on_time[1] += (!late) as u16;
                    frame.on_time[2] += 1;
                    // Conservative completion bound includes the last timely shard.
                    if !late {
                        frame.ready_us = frame.ready_us.max(d);
                    }
                }
            }
            _ => unreachable!(),
        }
    }
    pub fn lose(&mut self, u: Unit, reason: Loss) {
        match reason {
            Loss::Full => self.full += 1,
            Loss::Deadline => self.expired += 1,
            Loss::Tail => self.tail += 1,
            Loss::Physical => self.unrepaired += 1,
        }
        if matches!(reason, Loss::Full | Loss::Deadline) && u.class == Class::Interactive {
            self.sender.push(CENSORED);
        }
        self.finish(u, None, 0);
    }
    pub fn row(&self, scenario: &str, phase: usize, base: u64) -> Result<Value> {
        let v = self.v.unwrap();
        let expected = self.seconds as u64;
        ensure!(
            self.ctrl == expected * 120
                && self.audio == expected * 200
                && self.video + self.ctrl + self.audio == self.input,
            "source ledger"
        );
        ensure!(
            self.delivered + self.full + self.expired + self.tail + self.unrepaired == self.input,
            "terminal ledger"
        );
        ensure!(
            self.forward.n == self.ctrl
                && self.sender.n == self.ctrl
                && self.audio_delay.n == self.audio,
            "histogram mismatch"
        );
        let mut bad = [0u64; 3];
        let mut bytes = 0u64;
        let mut burst_bad = 0u64;
        let mut longest = 0;
        let mut freezes = [0u64; 3];
        let mut run = 0usize;
        let mut late_truth = 0u64;
        let mut pieces = 0u64;
        let mut lost_burst = 0u64;
        let mut success5 = 0usize;
        let mut event = 0;
        let mut recovery = Histogram::default();
        let mut needed = 0u64;
        for (i, f) in self.frames.iter().enumerate() {
            let index = i + self.start as usize / SECOND as usize * load::FPS;
            let frame = Frame::at_rate(index, self.seed, self.encoded_bytes_s);
            let k = frame.data;
            ensure!(f.on_time[2] <= frame.total, "duplicate video");
            needed += frame.total as u64;
            if frame.burst {
                pieces += frame.total as u64;
                lost_burst += (frame.total - f.on_time[1]) as u64;
            }
            late_truth += (frame.total - f.on_time[1]) as u64;
            for (l, c) in bad.iter_mut().zip(f.on_time) {
                *l += (c < k) as u64;
            }
            let born = media_time(index);
            if f.on_time[1] < k {
                burst_bad += frame.burst as u64;
                run += 1;
                longest = longest.max(run);
                success5 = 0;
            } else {
                bytes += frame.payload as u64;
                for (counter, bound) in freezes.iter_mut().zip([6, 12, 30]) {
                    *counter += (run > bound) as u64;
                }
                run = 0;
                success5 += 1;
                if success5 >= 5 {
                    while let Some(&when) = self.n3_times.get(event) {
                        if media_time(index - 4) < when {
                            break;
                        }
                        recovery.push((born + base + f.ready_us).saturating_sub(when));
                        event += 1;
                    }
                }
            }
        }
        for (counter, bound) in freezes.iter_mut().zip([6, 12, 30]) {
            *counter += (run > bound) as u64;
        }
        while event < self.n3_times.len() {
            recovery.push(CENSORED);
            event += 1;
        }
        ensure!(
            needed == self.video
                && self.burst == pieces
                && lost_burst == self.burst_late
                && self.video_late == late_truth,
            "frame truth"
        );
        let frames = self.frames.len() as u64;
        let mut row = json!({
            "scenario":scenario,"phase":phase,"variant":v.label(),"seed":self.seed,"seconds":self.seconds,
            "input":self.input,"delivered":self.delivered,"full":self.full,"expiry":self.expired,"tail":self.tail,
            "physical":self.impaired,"unrepaired":self.unrepaired,"retransmit":self.retx,"wire_bytes":self.bytes,
            "batches":self.batches,"max_batch":self.max_batch,"max_jobs":self.max_jobs,"unsent_peak_us":self.max_unsent,
            "ctrl":self.ctrl,"ctrl_missing":self.ctrl_missing,"control_p50_us":self.forward.q(50),"control_p99_us":self.forward.q(99),
            "control_sender_p99_us":self.sender.q(99),"rtt_p50_us":self.ctrl_rtt.q(50),"rtt_p99_us":self.ctrl_rtt.q(99),
            "reverse_p99_us":self.reverse.q(99),"reverse_missing":self.rev_lost,
            "audio":self.audio,"audio_late":self.audio_late,"audio_p99_us":self.audio_delay.q(99),
            "video":self.video,"video_late":self.video_late,"video_queue_p99_us":self.video_queue.q(99),
            "link_queue_p99_us":self.queue.q(99),"burst":self.burst,"burst_late":self.burst_late,
            "burst_miss":frac(self.burst_late,self.burst),"burst_frames_lost":burst_bad,"frames":frames,
            "frame_lost":bad[1],"fec_miss":frac(bad[1],frames),"fec_2t":frac(bad[0],frames),"fec_5t":frac(bad[2],frames),
            "good_bytes":bytes,"good_mbps":frac(bytes*8,expected*SECOND),
            "wire_mbps":frac(self.bytes*8,expected*SECOND),
            "longest_bad_frames":longest,"freeze50":freezes[0],"freeze100":freezes[1],"freeze250":freezes[2],
            "n3_events":self.n3_times.len(),"n3_burst_events":self.n3_burst,
            "recovery5_p95_us":(!self.n3_times.is_empty()).then(||recovery.q(95)),
            "alert_us":self.alert,"target_bps":self.target_bps,"suggest_video_bps":self.target_video_bps,"backpressure":self.under_pressure
        });
        if self.reverse.n == 0 {
            row["reverse_p99_us"] = Value::Null;
            row["reverse_missing"] = Value::Null;
        }
        Ok(row)
    }
}
#[derive(Clone, Copy)]
pub enum Loss {
    Full,
    Deadline,
    Tail,
    Physical,
}
