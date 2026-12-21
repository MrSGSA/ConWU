//! Optional last-success hints, no endpoint storage or authority reuse.
use super::*;
use crate::coord::{MemberFile, identity};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};
const DOMAIN: &[u8] = b"ConWU-CT1-exit-hint";
const AGE_MS: u64 = 600_000;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    key: String,
    method: String,
    hops: Option<u8>,
    expires: String,
    sig: String,
}
pub struct History {
    dir: PathBuf,
    key: String,
}
impl History {
    pub fn new(root: &Path, label: &str, m: &MemberFile, e: &Evidence, mode: &str) -> Result<Self> {
        ensure!(
            !label.is_empty()
                && label.len() <= 128
                && root.is_dir()
                && !root.symlink_metadata()?.is_symlink(),
            "explicit history directory and exit label required"
        );
        let d = &m.public.directory;
        let input = serde_json::json!([
            label,
            d.network,
            d.revision,
            m.slot,
            d.members[m.slot as usize].sources,
            m.public.service,
            e.receipts[0].observed.ip(),
            e.mapping.family(),
            mode,
            e.service_base
        ]);
        let key = hex::encode(crate::hash(&[DOMAIN, &canon(&input)?]));
        Ok(Self {
            dir: root.canonicalize()?,
            key,
        })
    }
    fn path(&self) -> PathBuf {
        self.dir.join(format!("ct1-{}.json", self.key))
    }
    fn load(&self, m: &MemberFile, now: u64) -> Result<Record> {
        let p = self.path();
        ensure!(p.symlink_metadata()?.is_file());
        let r: Record = identity::read(&p)?;
        let (data, sig) = unsigned(&serde_json::to_value(&r)?, "sig")?;
        verify(m.key()?.verifying_key(), DOMAIN, &data, &sig)?;
        ensure!(
            r.key == self.key
                && dec(&r.expires)? > now
                && dec(&r.expires)? <= now + AGE_MS
                && r.hops.is_none_or(|n| (2..=5).contains(&n))
                && !r.method.is_empty(),
            "stale hint"
        );
        Ok(r)
    }
    pub fn recall(&self, m: &MemberFile, now: u64, e: &mut Evidence) {
        if let Ok(r) = self.load(m, now) {
            e.cached = true;
            e.prior_strategy = Some(r.method);
            e.nat_exit_hops = e.nat_exit_hops.or(r.hops);
        }
    }
    pub fn save(&self, m: &MemberFile, now: u64, e: &Evidence, method: &str) -> Result<()> {
        ensure!(
            !e.probe_only && !method.starts_with("stop") && !method.is_empty(),
            "no successful media"
        );
        let mut r = Record {
            key: self.key.clone(),
            method: method.into(),
            // Only the manual M1 hint may be cached. The TTL witness is
            // evidence about a single flight and route, never a later one.
            hops: e.nat_exit_hops.filter(|&n| {
                (2..=5).contains(&n) && e.udp.as_ref().and_then(|u| u.hops()) != Some(n)
            }),
            expires: (now + AGE_MS).to_string(),
            sig: String::new(),
        };
        r.sig = sign(
            &m.key()?,
            DOMAIN,
            &unsigned(&serde_json::to_value(&r)?, "sig")?.0,
        );
        let p = self.path();
        if p.try_exists()? {
            ensure!(p.symlink_metadata()?.is_file(), "hint path conflict");
            let prev: Record = identity::read(&p)?;
            let (data, sig) = unsigned(&serde_json::to_value(&prev)?, "sig")?;
            verify(m.key()?.verifying_key(), DOMAIN, &data, &sig)?;
            ensure!(prev.key == self.key);
        }
        let tmp = self.dir.join(format!(".ct1-{}.tmp", id()));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        let result = (|| -> Result<()> {
            file.write_all(&canon(&r)?)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp, p)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result
    }
}
