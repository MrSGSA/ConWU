//! Self-hosted CT-001 coordinator. No desktop daemon, peer carrier or TUN startup.
use anyhow::{Result, bail};
fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let cmd = match args.next().as_deref() {
        Some("build-info") => {
            println!(
                "{}",
                serde_json::json!({"package":"conwutun-coordinator","version":include_str!("../../../../release-version.txt").trim(),
                "platform":std::env::consts::OS,"architecture":std::env::consts::ARCH})
            );
            return Ok(());
        }
        Some("issue") => "nat-issue",
        Some("serve") => "nat-serve",
        Some("check") => "nat-check",
        Some("--help" | "-h") | None => {
            println!(
                "conwutun-coordinator issue --config CONFIG.json --dir NEW\nconwutun-coordinator check|serve --service NEW/service.json --owner PIN"
            );
            return Ok(());
        }
        _ => bail!("expected issue, check or serve"),
    };
    conwutun::stream::run(std::iter::once(cmd.to_owned()).chain(args))
}
