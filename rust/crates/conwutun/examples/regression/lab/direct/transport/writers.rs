//! A single pacing budget, one owned write buffer per TCP lane. A blocked
//! write never holds either a codec lock or the other lane's credit.
use super::*;
use std::io;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
const CAPACITY: usize = 4 * BUFFER;
struct Batch {
    buf: [u8; CAPACITY],
    n: usize,
    measured: bool,
    start: Instant,
}
struct Finished {
    lane: usize,
    job: Box<Batch>,
    elapsed: u64,
    result: io::Result<()>,
}
struct Pipe {
    free: Option<Box<Batch>>,
    tx: SyncSender<Box<Batch>>,
}
pub(super) struct Writers {
    lanes: Vec<Pipe>,
    done: Receiver<Finished>,
}
impl Writers {
    pub fn new<'a, 'b>(
        scope: &'a thread::Scope<'a, 'b>,
        paths: &[Path],
        out: &mut Sender,
        lowat: usize,
    ) -> Result<Self> {
        let (tx, done) = mpsc::sync_channel(2);
        let mut lanes = Vec::new();
        for (lane, p) in paths.iter().enumerate() {
            let Carrier::Stream(s, _) = &p.c else {
                continue;
            };
            let low = if lowat == 0 {
                None
            } else {
                conwutun_platform::notsent_lowat(s, lowat)?
            };
            if lane > 0 {
                ensure!(low == out.notsent);
            }
            out.notsent = low;
            let mut stream = s.try_clone()?;
            let reply = tx.clone();
            let (q, rx) = mpsc::sync_channel::<Box<Batch>>(1);
            scope.spawn(move || {
                while let Ok(job) = rx.recv() {
                    let result = stream.write_all(&job.buf[..job.n]);
                    let elapsed = job.start.elapsed().as_micros() as u64;
                    let failed = result.is_err();
                    if reply
                        .send(Finished {
                            lane,
                            job,
                            elapsed,
                            result,
                        })
                        .is_err()
                        || failed
                    {
                        break;
                    }
                }
            });
            lanes.push(Pipe {
                free: Some(Box::new(Batch {
                    buf: [0; CAPACITY],
                    n: 0,
                    measured: false,
                    start: Instant::now(),
                })),
                tx: q,
            });
        }
        Ok(Self { lanes, done })
    }
    fn complete(&mut self, item: Finished, out: &mut Sender) -> Result<()> {
        item.result?;
        if item.job.measured {
            out.write.push(item.elapsed);
            out.blocked[item.lane] += u64::from(item.elapsed >= 2_000);
        }
        ensure!(
            self.lanes[item.lane].free.replace(item.job).is_none(),
            "writer double return"
        );
        Ok(())
    }
    pub fn mask(&mut self, v: Variant, out: &mut Sender) -> Result<[bool; 5]> {
        while let Ok(item) = self.done.try_recv() {
            self.complete(item, out)?;
        }
        Ok(Class::ALL.map(|c| self.lanes.is_empty() || self.lanes[v.lane(c)].free.is_some()))
    }
    pub fn busy(&self) -> bool {
        self.lanes.iter().any(|p| p.free.is_none())
    }
    pub fn submit(&mut self, lane: usize, b: &[u8], measured: bool) -> Result<()> {
        let p = &mut self.lanes[lane];
        let mut job = p.free.take().context("writer busy")?;
        job.buf[..b.len()].copy_from_slice(b);
        job.n = b.len();
        job.measured = measured;
        job.start = Instant::now();
        p.tx.try_send(job)
            .map_err(|_| anyhow::anyhow!("writer closed"))
    }
    pub fn wait(&mut self, limit: Duration, out: &mut Sender) -> Result<()> {
        match self.done.recv_timeout(limit) {
            Ok(item) => self.complete(item, out),
            Err(RecvTimeoutError::Timeout) => Ok(()),
            Err(RecvTimeoutError::Disconnected) => bail!("writer terminated"),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn saturated_video_lane_cannot_delay_interactive() {
        let mut q = model::Queue::new(Variant::TS2, 60_000_000, SESSION);
        let unit = |class| Unit {
            class,
            born: 10,
            index: 0,
            part: 0,
        };
        assert!(q.push(unit(Class::Video), 10).is_ok());
        assert!(q.push(unit(Class::Interactive), 10).is_ok());
        q.writable = Class::ALL.map(|c| Variant::TS2.lane(c) == 0);
        assert_eq!(q.pop(10).class, Class::Interactive);
        assert_eq!(q.next(10), u64::MAX);
        let mut expired = 0;
        q.expire(25_010, |u| {
            assert_eq!(u.class, Class::Video);
            expired += 1
        });
        assert_eq!(expired, 1);
        assert_eq!(q.len(), 0);
    }
}
