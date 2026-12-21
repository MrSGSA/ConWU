//! Absolute launch times for retransmission of a *single* signed tuple.
//! There is no new mapping, target, or speculative SYN-ACK in this schedule.
use super::admit::OpenDeadline;
use anyhow::{Result, ensure};
use conwutun_platform::StreamLink;
use serde_json::Value;
use std::time::{Duration, Instant};

pub(super) struct Opening {
    pub next: Instant,
    epoch: Instant,
    sent: usize,
    // Each participant may use its signed short TTL at most once.
    limited_at: Option<usize>,
    delay_us: [u64; 3],
}

impl Opening {
    pub fn new(fields: &Value, slot: usize, v4: bool, epoch: Instant) -> Result<Self> {
        let mut delay_us = [0; 3];
        let mut limited_at = None;
        if v4 && let Some(prime) = fields["prime"].as_u64() {
            let lead = fields["leadUs"].as_u64().unwrap_or_default();
            ensure!(prime < 2 && (17_000..=100_000).contains(&lead));
            if prime as usize == slot {
                limited_at = Some(0);
                if fields["reverse"] == true {
                    delay_us[1] = lead
                }
            } else {
                delay_us[0] = lead;
                if fields["reverse"] == true {
                    limited_at = Some(1)
                }
            }
        } else if v4 && let Some(fast) = fields["retrySide"].as_u64() {
            // The observer RTT difference is not a path delay measurement.
            // First try clock zero. Only if it fails, try both signs.
            let skew = fields["retrySkewUs"].as_u64().unwrap_or_default();
            ensure!(fast < 2 && (8_000..=65_000).contains(&skew));
            delay_us[if fast as usize == slot { 1 } else { 2 }] = skew;
        }
        Ok(Self {
            next: epoch + Duration::from_micros(delay_us[0]),
            epoch,
            sent: 0,
            limited_at,
            delay_us,
        })
    }
    fn advance(&mut self, now: Instant) {
        self.sent += 1;
        let skew = self.delay_us.get(self.sent).copied().unwrap_or(0);
        let planned = self.epoch + Duration::from_micros(300_000 * self.sent as u64 + skew);
        self.next = planned.max(now + Duration::from_millis(180));
    }
    pub fn poll(&mut self, raw: &mut StreamLink) -> std::io::Result<bool> {
        let original = self.next;
        let ready = raw.poll_open(&mut self.next, self.limited_at == Some(self.sent))?;
        if self.next != original {
            self.advance(Instant::now());
        }
        Ok(ready)
    }
    pub fn establish(mut self, raw: &mut StreamLink, end: Instant) -> Result<()> {
        while Instant::now() < end {
            if self.poll(raw)? {
                return Ok(());
            }
            let until = self.next.min(end);
            raw.wait(
                None,
                until
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(15)),
            )?;
        }
        Err(OpenDeadline.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn short_ttl_changes_side_once_and_never_moves_to_ipv6() {
        let t = Instant::now();
        let proof = json!({"prime":1,"leadUs":32000,"reverse":true});
        for i in 0..2 {
            let mut a = Opening::new(&proof, i, true, t).unwrap();
            assert_eq!(a.limited_at, Some(1 - i));
            assert_eq!(
                a.next - t,
                Duration::from_millis(if i == 0 { 32 } else { 0 })
            );
            a.advance(a.next);
            assert_eq!(
                a.next - t,
                Duration::from_millis(if i == 0 { 300 } else { 332 })
            );
            a.advance(a.next);
            assert_eq!(a.next - t, Duration::from_millis(600));
            let v6 = Opening::new(&proof, i, false, t).unwrap();
            assert!(v6.limited_at.is_none() && v6.next == t);
        }
    }
    #[test]
    fn only_retries_shift_and_late_work_cannot_compress_them() {
        let t = Instant::now();
        let p = json!({"retrySide":0,"retrySkewUs":18000});
        let mut a = Opening::new(&p, 0, true, t).unwrap();
        assert_eq!(a.next, t);
        a.advance(t);
        assert_eq!(a.next - t, Duration::from_millis(318));
        a.advance(t + Duration::from_millis(520));
        assert_eq!(a.next - t, Duration::from_millis(700));
        assert!(Opening::new(&json!({"retrySide":1,"retrySkewUs":66000}), 1, true, t).is_err());
    }
}
