//! Separate cipher primitive comparison. Does not change the selected Noise suite.
use super::*;
use cpu_time::ProcessTime;
use rand::RngCore;
use ring::aead::{AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use std::hint::black_box;

pub fn run(dir: &Path) -> Result<()> {
    let mut table = Table::new(dir, "cipher.csv")?;
    let mut trace = Vec::new();
    let mut src = Source::new(1, 16301);
    while src.time() != u64::MAX {
        src.emit(|u| trace.push(u.ip_len() + 12));
    }
    for rep in 0..5 {
        for idx in 0..2 {
            let (label, suite) = if (rep + idx) % 2 == 0 {
                ("chacha20-poly1305", &CHACHA20_POLY1305)
            } else {
                ("aes-128-gcm", &AES_128_GCM)
            };
            let mut key = [0; 32];
            rand::rngs::OsRng.fill_bytes(&mut key);
            let k = LessSafeKey::new(UnboundKey::new(suite, &key[..suite.key_len()]).unwrap());
            let mut work = [17u8; 1500];
            let mut pn = 0u64;
            let mut pass = |rounds: usize| -> Result<()> {
                for &size in trace.iter().cycle().take(rounds * trace.len()) {
                    pn += 1;
                    let make = || {
                        let mut n = [0u8; 12];
                        n[4..].copy_from_slice(&pn.to_be_bytes());
                        Nonce::assume_unique_for_key(n)
                    };
                    let tag = k
                        .seal_in_place_separate_tag(
                            make(),
                            Aad::empty(),
                            black_box(&mut work[..size]),
                        )
                        .map_err(|_| anyhow::anyhow!("seal"))?;
                    work[size..size + 16].copy_from_slice(tag.as_ref());
                    let p = k
                        .open_in_place(make(), Aad::empty(), black_box(&mut work[..size + 16]))
                        .map_err(|_| anyhow::anyhow!("open"))?;
                    ensure!(p.len() == size && p[0] == 17);
                }
                Ok(())
            };
            pass(4)?;
            let start = Instant::now();
            let begin = ProcessTime::now();
            pass(120)?;
            let cpu = begin.elapsed();
            let wall = start.elapsed();
            ensure!(work[0] == 17);
            table.write(&serde_json::json!({"rep":rep,"suite":label,
                "records":120*trace.len(),"cpu_us":cpu.as_micros() as u64,
                "wall_us":wall.as_micros() as u64,
                "cpu_ns_pair":cpu.as_nanos() as u64/(120*trace.len() as u64)}))?;
        }
    }
    Ok(())
}
