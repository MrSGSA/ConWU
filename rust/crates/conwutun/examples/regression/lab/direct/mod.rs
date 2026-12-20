//! Consented benchmark with optional temporary signed membership. No installed settings.
use super::*;
use anyhow::bail;
use conwutun::{
    direct_auth::{Invitation, Session},
    plan::Lane,
    redundancy::{Gate, Policy, Repeater},
};
use cpu_time::ProcessTime;
use serde_json::{Value, json};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::{
    io::{ErrorKind, Read},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{Arc, Mutex},
    thread,
};
use zeroize::Zeroizing;
mod control;
mod cpu;
mod ledger;
mod meter;
mod signed;
mod transport;
use control::{Control, Start};
use ledger::{Arrivals, Sender, Trace};
use transport::Path;

const SEED: u64 = 16301;
const MISSING: u32 = u32::MAX;
const WAIT: Duration = Duration::from_secs(8);
const T: &[Variant] = &[Variant::TF, Variant::TF2, Variant::TS, Variant::TS2];
const D: &[Variant] = &[Variant::DF, Variant::DS];

#[derive(Clone, Copy)]
struct Case {
    v: Variant,
    link: bool,
    udp: bool,
    overlay: Option<&'static str>,
}
impl Case {
    fn name(self) -> &'static str {
        self.overlay.unwrap_or_else(|| self.v.label())
    }
    fn kind(self) -> &'static str {
        if self.overlay.is_some() {
            "virtual-IP-app-UDP"
        } else if self.udp {
            "standard-UDP"
        } else if self.link {
            "AF_PACKET-veth-non-IP"
        } else if self.v.datagram() {
            "isolated-UDP-substitute"
        } else {
            "OS-TCP"
        }
    }
    fn datagram(self) -> bool {
        self.overlay.is_some() || self.v.datagram()
    }
}

struct Config {
    client: bool,
    local: IpAddr,
    peer: IpAddr,
    port: u16,
    seconds: usize,
    seed: u64,
    out: PathBuf,
    suite: String,
    scenario: String,
    rate: u64,
    pmtu: usize,
    encoded: u64,
    cc: String,
    lowat: Option<usize>,
    diag: bool,
    gate: u8,
    delay: u64,
    cases: Vec<Case>,
}
fn valid(ip: IpAddr) -> bool {
    !ip.is_multicast()
        && !ip.is_unspecified()
        && match ip {
            IpAddr::V4(i) => !i.is_broadcast() && i.octets()[0] != 0 && i.octets()[0] < 224,
            IpAddr::V6(i) => i.to_ipv4_mapped().is_none() && !i.is_unicast_link_local(),
        }
}
fn lab_pair(a: IpAddr, b: IpAddr) -> bool {
    if a.is_loopback() && b.is_loopback() {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        let pair = [a.to_string(), b.to_string()];
        if pair
            .iter()
            .all(|p| matches!(p.as_str(), "192.0.2.1" | "192.0.2.2"))
            && a != b
        {
            // procfs is relative to the caller's network namespace. A shared
            // sysfs mount can still list the host devices after unshare -n.
            return fs::read_to_string("/proc/net/dev").is_ok_and(|data| {
                let names = data
                    .lines()
                    .filter_map(|line| line.split_once(':').map(|p| p.0.trim()))
                    .collect::<Vec<_>>();
                names.len() == 2
                    && names.contains(&"lo")
                    && names.contains(&if pair[0] == "192.0.2.1" {
                        "ctgen0"
                    } else {
                        "ctsvc0"
                    })
            }) && fs::read_to_string("/proc/net/route").is_ok_and(|s| {
                !s.lines()
                    .any(|row| row.split_whitespace().nth(1) == Some("00000000"))
            });
        }
    }
    false
}
fn cases(s: &str, isolated: bool) -> Result<Vec<Case>> {
    let modes: &[Variant] = match s {
        "t" => T,
        "tf" => &[Variant::TF],
        "tf2" => &[Variant::TF2],
        "ts" => &[Variant::TS],
        "ts2" => &[Variant::TS2],
        "d" => D,
        "df" | "auto" => &[Variant::DF],
        "ds" => &[Variant::DS],
        "d-lab" if isolated => D,
        #[cfg(target_os = "linux")]
        "d-veth" if isolated => D,
        "all-lab" if isolated => &Variant::ALL[2..],
        "overlay-tcp" | "overlay-cwf1" | "overlay-phantun" | "overlay-mimic" => {
            let name = match s {
                "overlay-tcp" => "v1.6.3/TCP",
                "overlay-cwf1" => "v1.6.3/CWF1",
                "overlay-phantun" => "v1.6.3/Phantun",
                _ => "v1.6.3/Mimic",
            };
            return Ok(vec![Case {
                v: Variant::DF,
                link: false,
                udp: false,
                overlay: Some(name),
            }]);
        }
        _ => bail!("invalid suite or D outside an isolated fixture"),
    };
    Ok(modes
        .iter()
        .map(|&v| Case {
            v,
            overlay: None,
            link: s == "d-veth",
            udp: matches!(s, "d" | "df" | "ds" | "auto"),
        })
        .collect())
}
fn parameter<T: std::str::FromStr>(name: &str, default: T) -> Result<T> {
    match std::env::var(name) {
        Ok(s) => s.parse().ok().with_context(|| format!("invalid {name}")),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(_) => bail!("invalid {name}"),
    }
}
impl Config {
    fn parse(args: &[String]) -> Result<Self> {
        ensure!(
            args.len() == 7,
            "server|client LOCAL_IP PEER_IP PORT SUITE MEASURE_SECONDS NEW_DIR"
        );
        let client = args[0] == "client";
        let local: IpAddr = args[1].parse()?;
        let peer: IpAddr = args[2].parse()?;
        let port: u16 = args[3].parse()?;
        ensure!(
            valid(local)
                && valid(peer)
                && local.is_ipv6() == peer.is_ipv6()
                && local.is_loopback() == peer.is_loopback()
                && (local != peer || local.is_loopback())
                && (1024..=65520).contains(&port),
            "explicit unicast IP pair and base port 1024..65520 required"
        );
        let suite = args[4].clone();
        ensure!(
            !suite.starts_with("overlay-") || local.is_ipv4(),
            "the legacy virtual IP is IPv4"
        );
        let seconds: usize = args[5].parse()?;
        let rate = parameter("CT1_RATE_MBPS", 60u64)?;
        let delay = parameter("CT1_COPY_US", 2000u64)?;
        let mbps = parameter("CT1_VIDEO_MBPS", 32u64)?;
        ensure!((1..=32).contains(&mbps), "source 1..32 Mbps");
        let cc = parameter("CT1_CC", String::from("default"))?;
        let diag = parameter("CT1_TCP_DIAG", 0u8)?;
        let gate = parameter("CT1_VIDEO_GATE", 0u8)?;
        ensure!(
            gate == 0
                || (gate <= 2
                    && cfg!(target_os = "linux")
                    && matches!(suite.as_str(), "tf2" | "ts2")),
            "video gate needs isolated Linux L1"
        );
        let low = parameter("CT1_LOWAT", String::from("pacer"))?;
        let lowat = match low.as_str() {
            "pacer" => None,
            "os" => Some(0),
            _ => {
                let v = low.parse::<usize>()?;
                ensure!((1024..=131072).contains(&v));
                Some(v)
            }
        };
        ensure!(matches!(cc.as_str(), "default" | "reno" | "cubic" | "bbr") && diag < 2);
        ensure!(
            cfg!(target_os = "linux") || (cc == "default" && diag == 0 && lowat.is_none()),
            "TCP diagnostics require Linux"
        );
        let pmtu = parameter("CT1_PMTU", 1500usize)?;
        ensure!((1280..=9000).contains(&pmtu), "CT1_PMTU");
        ensure!(
            (1..=120).contains(&seconds)
                && (45..=1000).contains(&rate)
                && (delay == 0 || Policy::paired(delay).is_ok()),
            "duration 1..120 s, rate 45..1000 Mbps, copy 0 or 1000..2000 us"
        );
        let isolated = lab_pair(local, peer);
        let cases = cases(&suite, isolated)?;
        ensure!(
            suite != "d-veth" || (isolated && !local.is_loopback()),
            "d-veth requires the disposable veth pair"
        );
        let scenario = std::env::var("CT1_CASE").unwrap_or_else(|_| "direct".to_owned());
        ensure!(
            matches!(
                scenario.as_str(),
                "direct" | "N0" | "N2-netem" | "N3-6-veth" | "smoke"
            ),
            "case"
        );
        Ok(Self {
            client,
            local,
            peer,
            port,
            seconds,
            seed: {
                let n = parameter("CT1_SEED", SEED)?;
                ensure!(n <= u32::MAX as u64, "seed");
                n
            },
            out: args[6].as_str().into(),
            suite,
            scenario,
            rate: rate * 1_000_000,
            pmtu,
            encoded: mbps * 125000,
            cc,
            diag: diag == 1,
            gate,
            lowat,
            delay,
            cases,
        })
    }
    fn scope(&self) -> String {
        format!(
            "ct1/direct/v2/{}/{}/{}/{}/{}/{}/{}/{}/{}",
            self.suite,
            self.scenario,
            self.port,
            self.seconds,
            self.rate,
            self.delay,
            self.seed,
            self.pmtu,
            self.encoded
        )
    }
    fn duration(&self) -> Duration {
        Duration::from_secs(self.seconds as u64 + 2)
    }
    fn listen(&self) -> Result<Option<TcpListener>> {
        if self.client {
            return Ok(None);
        }
        let tcp = TcpListener::bind((self.local, self.port))?;
        tcp.set_nonblocking(true)?;
        eprintln!("listening on {} (single invited peer)", tcp.local_addr()?);
        Ok(Some(tcp))
    }
    fn tcp(&self, listener: Option<&TcpListener>) -> Result<TcpStream> {
        let s = if let Some(l) = listener {
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                ensure!(!conwutun_platform::interrupted(), "interrupted");
                ensure!(Instant::now() < deadline, "peer accept deadline");
                match l.accept() {
                    Ok((s, peer)) if peer.ip() == self.peer => break s,
                    Ok(_) => continue,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(3))
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        } else {
            let addr = SocketAddr::new(self.peer, self.port);
            let s = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
            s.bind(&SocketAddr::new(self.local, 0).into())?;
            s.connect_timeout(&addr.into(), WAIT)?;
            s.into()
        };
        s.set_nonblocking(false)?;
        s.set_read_timeout(Some(WAIT))?;
        s.set_write_timeout(Some(WAIT))?;
        s.set_nodelay(true)?;
        ensure!(s.local_addr()?.ip() == self.local && s.peer_addr()?.ip() == self.peer);
        Ok(s)
    }
    fn udp(&self, index: usize) -> Result<UdpSocket> {
        let p = self.port + 2 * index as u16 + 1;
        let s = UdpSocket::bind((self.local, p + u16::from(self.client)))?;
        s.connect((self.peer, p + u16::from(!self.client)))?;
        let sock = SockRef::from(&s);
        sock.set_recv_buffer_size(1 << 20)?;
        sock.set_send_buffer_size(1 << 20)?;
        s.set_read_timeout(Some(Duration::from_millis(25)))?;
        s.set_write_timeout(Some(Duration::from_millis(100)))?;
        Ok(s)
    }
}

fn json_file(path: &std::path::Path, v: &Value) -> Result<()> {
    let mut file = OpenOptions::new().create_new(true).write(true).open(path)?;
    serde_json::to_writer_pretty(&mut file, v)?;
    writeln!(file)?;
    Ok(())
}
pub(super) fn run(args: &[String]) -> Result<()> {
    if args == ["keygen"] {
        println!("{}", Invitation::generate().export_once().as_str());
        return Ok(());
    }
    let cfg = Config::parse(args)?;
    let (invite, mut enrolled) = signed::enroll(&cfg)?;
    fs::create_dir(&cfg.out).context("new result directory required")?;
    json_file(
        &cfg.out.join("manifest.json"),
        &json!({
            "format":"CT1-M0c1/1","os":std::env::consts::OS,"arch":std::env::consts::ARCH,
            "role":if cfg.client{"client"}else{"server"},"case":cfg.scenario,"suite":cfg.suite,
            "ip_version":if cfg.local.is_ipv4(){4}else{6},"port":cfg.port,
            "seed":cfg.seed,"seconds":cfg.seconds,"warm_s":1,"tail_s":1,"fps":120,
            "encoded_bytes_s":cfg.encoded,"cc_requested":cfg.cc,"lowat_requested":cfg.lowat,"tcp_diagnostics":cfg.diag,"video_gate":cfg.gate,"control_hz":120,"audio_us":5000,
            "pacer_bps":cfg.rate,"path_mtu":cfg.pmtu,"d_control_delay_us":cfg.delay,
            "enrollment":if enrolled.is_some(){"signed-directory"}else{"ephemeral-invitation"},"one_way":"minimum-RTT midpoint estimate; excess over half min RTT",
            "rtt":"client monotonic from source release; missing censored at 1 s",
            "application":"synthetic UDP; FEC k-of-n readiness only",
            "selection":if cfg.suite=="auto"{"requested only, see signed-0.json and rows"}else{"fixed"},
            "variants":cfg.cases.iter().map(|c|json!({"variant":c.name(),"transport":c.kind()})).collect::<Vec<_>>()
        }),
    )?;
    let mut table = Table::new(&cfg.out, "direct.csv")?;
    let mut rows = Vec::new();
    let listener = cfg.listen()?;
    let mut ctl = Control::new(&cfg, &invite, listener.as_ref())?;
    for (index, &case) in cfg.cases.iter().enumerate() {
        ensure!(!conwutun_platform::interrupted(), "interrupted");
        let before = conwutun_platform::snapshot();
        let (case, paths) = if let Some(member) = &mut enrolled {
            signed::open(member, &cfg, &ctl, listener.as_ref(), case, index)?
        } else {
            (
                case,
                ctl.open(&cfg, &invite, listener.as_ref(), case, index)
                    .with_context(|| format!("{} setup", case.name()))?,
            )
        };
        let _application_lease = paths[0].retain_application()?;
        let tag = case.name();
        let trace = Arc::new(Trace::new(cfg.seconds, cfg.seed, cfg.encoded));
        let sync = ctl.start()?;
        let row = if cfg.client {
            let out = transport::generate(&cfg, case, paths, trace, sync)
                .with_context(|| format!("{tag} send"))?;
            let received = ctl.download(out.trace.len())?;
            let drift = ctl.drift(sync)?;
            let value = out.summarize(&cfg, case, received, sync, drift)?;
            ctl.send(&serde_json::to_vec(&value)?)?;
            ctl.expect(b"verified")?;
            value
        } else {
            let delivery = meter::observe(&cfg, case, index, || {
                transport::collect(&cfg, case, paths, trace.clone(), sync)
            })
            .with_context(|| format!("{tag} receive"))?;
            ctl.upload(&delivery)?;
            ctl.drift(sync)?;
            let value: Value = serde_json::from_slice(&ctl.recv()?)?;
            ledger::validate(&cfg, case, &trace, &delivery, &value)?;
            ctl.send(b"verified")?;
            value
        };
        ensure!(
            before == conwutun_platform::snapshot(),
            "timer controls not restored"
        );
        eprintln!(
            "{} {} RTT-p99={} us control-missing={} video={} Mbps",
            tag,
            case.kind(),
            row["rtt_p99_us"],
            row["ctrl_missing"],
            row["good_mbps"]
        );
        table.write(&row)?;
        rows.push(row);
    }
    json_file(
        &cfg.out.join("summary.json"),
        &json!({"format":"CT1-M0c1/1","rows":rows}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn routed_d_requires_explicit_unicast_and_fixtures_remain_isolated() {
        for ip in [
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!valid(ip.parse().unwrap()));
        }
        assert!(
            cases("d", false)
                .unwrap()
                .iter()
                .all(|c| c.udp && c.datagram())
        );
        assert!(cases("all-lab", false).is_err() && cases("d-lab", false).is_err());
        assert!(cases("d-veth", false).is_err());
        let argv = [
            "server",
            "127.0.0.1",
            "127.0.0.1",
            "49000",
            "d-veth",
            "4",
            "new",
        ]
        .map(str::to_owned);
        assert!(Config::parse(&argv).is_err());
        assert_eq!(cases("t", false).unwrap().len(), 4);
        assert!(cases("overlay-unknown", true).is_err());
        assert!(cases("all-lab", true).unwrap().len() == 6);
    }
}
