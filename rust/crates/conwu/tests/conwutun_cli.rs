//! Cross-platform CLI contract. No listener or network access is needed.
use anyhow::Result;
use conwutun::coord::codec::id;
use serde_json::{Value, json};
use std::{fs, path::PathBuf, process::Command};

const BIN: &str = env!("CARGO_BIN_EXE_conwu");
const BASE: &str = "https://ct1.invalid:24443/owner/lab";

struct TestKit(PathBuf);
impl Drop for TestKit {
    fn drop(&mut self) {
        for name in ["client.json", "server.json", "service.json"] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}

#[test]
fn probe_rejects_invalid_configuration_before_control_and_has_one_json_result() -> Result<()> {
    let kit = TestKit(std::env::temp_dir().join(format!("ct1-{}", id())));
    let issued = Command::new(BIN)
        .args(["nat-issue", "--dir"])
        .arg(&kit.0)
        .args([
            "--coordinator",
            BASE,
            "--ip",
            "203.0.113.2",
            "--second-ip",
            "203.0.113.3",
            "--client-ip",
            "10.221.1.2",
            "--server-ip",
            "10.221.2.2",
        ])
        .output()?;
    assert!(issued.status.success(), "{:?}", issued.stderr);
    let row = String::from_utf8(issued.stdout)?;
    let info: Value = serde_json::from_str(row.trim().strip_prefix("ISSUED ").unwrap())?;
    let owner = info["owner"].as_str().unwrap();
    for (pin, args, reason) in [
        (
            "wrong",
            vec![],
            "owner, coordinator or member scope mismatch",
        ),
        (
            owner,
            vec!["--nat-exit-hops", "6"],
            "nat_exit_hops must be 2..5",
        ),
        (owner, vec!["--generation", "0"], "member source"),
        (owner, vec!["--role", "server"], "member role differs"),
        (
            owner,
            vec!["--owner", "again"],
            "duplicate or malformed argument",
        ),
        (
            owner,
            vec!["--peer", "example.invalid"],
            "unsupported options",
        ),
    ] {
        let r = Command::new(BIN)
            .args([
                "nat-probe",
                "--coordinator",
                BASE,
                "--owner",
                pin,
                "--member",
            ])
            .arg(kit.0.join("client.json"))
            .args(args)
            .output()?;
        assert_eq!(r.status.code(), Some(1));
        assert!(String::from_utf8(r.stderr)?.contains(reason), "{reason}");
        assert_eq!(
            serde_json::from_slice::<Value>(&r.stdout)?,
            json!({
                "kind": "ct1/nat-probe/1", "authenticated": false, "mapping": null,
                "reason": "configuration_or_control", "window_target_ms": 300
            })
        );
    }
    Ok(())
}

#[test]
fn direct_probe_never_bypasses_endpoint_and_secret_checks() -> Result<()> {
    for target in [
        "1.1.1.1:30400",
        "10.1.1.1:22",
        "10.1.1.1:3388",
        "10.1.1.1:3389",
        "10.1.1.1:65535",
        "127.0.0.1:30400",
        "10.1.1.255:30400",
        "169.254.169.254:30400",
        "224.0.0.1:30400",
        "[::1]:30400",
        "[fd00:ec2::254]:30400",
        "[fe80::1]:30400",
        "[ff02::1]:30400",
    ] {
        let local = if target.starts_with('[') {
            "[2001:db8:1::2]:30400"
        } else {
            "10.1.1.2:30400"
        };
        let r = Command::new(BIN)
            .args([
                "conwutun", "client", "--local", local, "--peer", target, "--probe",
            ])
            .output()?;
        let detail = String::from_utf8(r.stderr)?;
        assert!(!r.status.success() && r.stdout.is_empty());
        assert!(
            detail.contains("non-reserved ports") || detail.contains("reserved control port"),
            "{target}: {detail}"
        );
    }
    let mut cmd = Command::new(BIN);
    cmd.args([
        "conwutun",
        "client",
        "--local",
        "10.1.1.1:30400",
        "--peer",
        "10.1.1.2:30400",
        "--probe",
    ]);
    let r = cmd.output()?;
    assert!(!r.status.success() && String::from_utf8(r.stderr)?.contains("--key-file required"));
    let r = cmd.arg("--probe").output()?;
    assert!(!r.status.success() && String::from_utf8(r.stderr)?.contains("duplicate"));
    Ok(())
}
