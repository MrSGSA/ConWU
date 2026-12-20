use super::*;
pub const FPS: usize = 120;
pub const K_BYTES: usize = 1104;
pub const LARGE_K: usize = 96;
pub const SECOND: u64 = 1_000_000;
pub const VIDEO_IP: usize = 1196;
pub const INPUT_IP: usize = 92;
pub const AUDIO_IP: usize = 180;
pub const SOURCE: u64 = 4_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    pub payload: u32,
    pub data: u16,
    pub total: u16,
    pub burst: bool,
}
impl Frame {
    #[cfg(test)]
    pub fn for_index(i: usize, seed: u64) -> Self {
        Self::at_rate(i, seed, SOURCE)
    }
    pub fn at_rate(i: usize, seed: u64, encoded_bytes_s: u64) -> Self {
        // One large frame. Fifty-nine 27-fragment frames, remaining
        // 60 frames divide the exact remainder without cumulative drift.
        let mut pos = i % FPS;
        let burst = pos == 0;
        let large = LARGE_K * K_BYTES * encoded_bytes_s as usize / SOURCE as usize;
        let small = 27 * K_BYTES * encoded_bytes_s as usize / SOURCE as usize;
        let remaining = encoded_bytes_s as usize - large - 59 * small;
        let payload = if burst {
            large
        } else {
            pos = (pos - 1 + ((i / FPS) as u64 + seed) as usize % 119) % 119;
            if pos % 2 == 1 {
                small
            } else {
                let j = pos / 2;
                (j + 1) * remaining / 60 - j * remaining / 60
            }
        };
        let data = payload.div_ceil(K_BYTES) as u16;
        Self {
            payload: payload as u32,
            data,
            total: data + data.div_ceil(5),
            burst,
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct Unit {
    pub class: Class,
    pub index: u32,
    pub part: u16,
    pub born: u64,
}
impl Unit {
    pub fn ip_len(self) -> usize {
        match self.class {
            Class::Interactive => INPUT_IP,
            Class::Audio => AUDIO_IP,
            Class::Video => VIDEO_IP,
            _ => unreachable!(),
        }
    }
    pub fn cost(self, variant: Variant) -> usize {
        self.ip_len() + variant.overhead()
    }
    pub fn job(self, variant: Variant) -> Job<Self> {
        Job {
            class: self.class,
            flow: self.class as u16,
            born: self.born,
            cost: self.cost(variant),
            value: self,
        }
    }
    pub fn burst(self) -> bool {
        self.class == Class::Video && (self.index as usize).is_multiple_of(FPS)
    }
    pub fn order_id(self) -> u64 {
        (self.index as u64) << 20 | (self.class as u64) << 16 | self.part as u64
    }
}
pub fn mix(mut z: u64) -> u64 {
    // Non-cryptographic, exclusively for loss, phase and jitter fixtures.
    z = z.wrapping_add(0x9e3779b97f4a7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
}
pub fn media_time(i: usize) -> u64 {
    i as u64 * SECOND / FPS as u64
}
/// At most one frame at a time, identical trace in all branches.
pub struct Source {
    frame: usize,
    ctrl: usize,
    audio: usize,
    seed: u64,
    duration: u64,
    phase: u64,
    encoded_bytes_s: u64,
}
impl Source {
    pub fn new(seconds: usize, seed: u64) -> Self {
        Self {
            encoded_bytes_s: SOURCE,
            frame: 0,
            ctrl: 0,
            audio: 0,
            seed,
            duration: seconds as u64 * SECOND,
            phase: 400 + mix(seed) % 7500,
        }
    }
    pub fn rate(mut self, bytes: u64) -> Self {
        assert!((125_000..=SOURCE).contains(&bytes));
        self.encoded_bytes_s = bytes;
        self
    }
    pub fn time(&self) -> u64 {
        let t = media_time(self.frame)
            .min(media_time(self.ctrl) + self.phase)
            .min(self.audio as u64 * 5000);
        if t >= self.duration { u64::MAX } else { t }
    }
    pub fn emit(&mut self, mut f: impl FnMut(Unit)) {
        let born = self.time();
        if born == u64::MAX {
            return;
        }
        if born == media_time(self.ctrl) + self.phase {
            f(Unit {
                class: Class::Interactive,
                index: self.ctrl as u32,
                part: 0,
                born,
            });
            self.ctrl += 1;
        }
        if born == self.audio as u64 * 5000 {
            f(Unit {
                class: Class::Audio,
                index: self.audio as u32,
                part: 0,
                born,
            });
            self.audio += 1;
        }
        if born == media_time(self.frame) {
            let frame = Frame::at_rate(self.frame, self.seed, self.encoded_bytes_s);
            for part in 0..frame.total {
                f(Unit {
                    class: Class::Video,
                    index: self.frame as u32,
                    part,
                    born,
                });
            }
            self.frame += 1;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_ladder() {
        for mbps in 1..=32 {
            for seed in 16301..=16303 {
                let bytes = mbps * 125000;
                let mut total = 0;
                for i in 120..240 {
                    let f = Frame::at_rate(i, seed, bytes);
                    total += u64::from(f.payload);
                    assert!(f.total > f.data && f.data > 0);
                    if mbps == 32 {
                        assert_eq!(f, Frame::for_index(i, seed))
                    }
                }
                assert_eq!(total, bytes)
            }
        }
    }
    #[test]
    fn exact_load() {
        for seed in 16301..=16310 {
            let mut source = Source::new(2, seed);
            let mut counts = [0; 5];
            let mut previous = 0;
            while source.time() != u64::MAX {
                source.emit(|u| {
                    assert!(u.born >= previous);
                    previous = u.born;
                    counts[u.class as usize] += 1;
                })
            }
            assert_eq!((counts[1], counts[2]), (240, 400));
            for second in 0..2 {
                let frames = (second * 120..(second + 1) * 120)
                    .map(|i| Frame::for_index(i, seed))
                    .collect::<Vec<_>>();
                assert_eq!(frames.iter().map(|f| f.payload as u64).sum::<u64>(), SOURCE);
                assert_eq!(frames.iter().filter(|f| f.burst).count(), 1);
                assert_eq!(frames[0].data, 96);
                assert_eq!(frames[0].total, 116);
            }
        }
    }
}
