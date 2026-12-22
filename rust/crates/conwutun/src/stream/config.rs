use crate::{
    direct_auth::Invitation,
    engine::Five,
    wire::{Class, Profile},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
};
use zeroize::Zeroizing;

pub const HELP: &str = "conwu conwutun keygen
conwu conwutun server|client --local IP:PORT --peer IP:PORT --key-file FILE
  [--profile d-fast|d-stealth|udp|t-dual] [--vip IPv4 --peer-vip IPv4]
  [--base 47989|48289] [--path-mtu 1280..1500] [--pacing-mbps 60] [--seconds N] [--probe]
conwu conwutun --config FILE
conwu nat-probe --coordinator HTTPS_URL --member FILE --owner PIN [--role client|server] [--json]
conwu nat-connect --coordinator HTTPS_URL --member FILE --owner PIN --tag FRESH_NAME [--role client|server]
  [--profile d-fast|d-stealth] [--rounds interactive|background|pre-punch] [--auto-map] [--tcp-only] [--nat-exit-hops 2..5]
  [--base 47989|48289] [--probe] [--seconds N] [--path-mtu 1280..1500] [--pacing-mbps 60]
  [--history EXISTING_DIR --network-id LOCAL_LABEL] [--generation 1]
conwutun-coordinator issue --config FILE --dir NEW
conwutun-coordinator check|serve --service FILE --owner PIN
Use authorized private IPv4 or explicit unicast IPv6 for direct mode. The server also uses TCP port+1.
Use a protected key file, never pass credentials on the command line. --probe does not open a TUN.
NAT observations never grant candidate authority. A fresh countersigned plan is required.";

#[derive(Debug, Clone)]
pub(super) struct Config {
    pub client: bool,
    pub local: SocketAddr,
    pub peer: SocketAddr,
    pub vip: Ipv4Addr,
    pub other: Ipv4Addr,
    pub base: u16,
    pub mode: String,
    pub profile: Profile,
    pub rate: u64,
    pub ceiling: usize,
    pub seconds: u64,
    pub probe: bool,
    pub udp: bool,
    pub pre_punch: bool,
    pub(super) key_file: Option<String>,
}
impl Config {
    pub fn parse(mut a: impl Iterator<Item = String>) -> Result<Self> {
        let client = match a.next().as_deref() {
            Some("client") => true,
            Some("server") => false,
            _ => anyhow::bail!("{HELP}"),
        };
        let mut o = BTreeMap::new();
        let mut probe = false;
        while let Some(name) = a.next() {
            if name == "--probe" {
                ensure!(!probe, "duplicate --probe");
                probe = true;
                continue;
            }
            ensure!(
                matches!(
                    name.as_str(),
                    "--local"
                        | "--peer"
                        | "--vip"
                        | "--peer-vip"
                        | "--base"
                        | "--profile"
                        | "--path-mtu"
                        | "--pacing-mbps"
                        | "--seconds"
                        | "--key-file"
                ),
                "unknown argument, see --help"
            );
            ensure!(
                o.insert(name, a.next().context("missing option value")?)
                    .is_none(),
                "duplicate option"
            );
        }
        let local: SocketAddr = o.remove("--local").context("--local")?.parse()?;
        let peer: SocketAddr = o.remove("--peer").context("--peer")?.parse()?;
        ensure!(
            conwutun_platform::private_pair(local, peer),
            "expected an authorized LAN or IPv6 pair on non-reserved ports"
        );
        let control = if client { peer } else { local };
        ensure!(
            crate::nat::media_port(control.port() + 1),
            "reserved control port"
        );
        let ips = ["10.233.0.1", "10.233.0.2"];
        let vip: Ipv4Addr = o
            .get("--vip")
            .map_or(ips[client as usize], String::as_str)
            .parse()?;
        let other: Ipv4Addr = o
            .get("--peer-vip")
            .map_or(ips[!client as usize], String::as_str)
            .parse()?;
        ensure!(
            vip != other
                && [vip, other].iter().all(|i| i.is_private()
                    && !matches!(i.octets()[3], 0 | 255)
                    && local.ip() != *i
                    && peer.ip() != *i),
            "two distinct private virtual addresses required"
        );
        let base: u16 = o.get("--base").map_or("47989", String::as_str).parse()?;
        ensure!(
            matches!(base, 47989 | 48289),
            "supported Sunshine port sets are 47989 or 48289"
        );
        let mode = o.remove("--profile").unwrap_or_else(|| "d-fast".into());
        let profile = match mode.as_str() {
            "d-fast" | "udp" => Profile::DFast,
            "d-stealth" => Profile::DStealth,
            "t-dual" => Profile::TF,
            _ => anyhow::bail!("unknown media profile"),
        };
        let mbps: u64 = o
            .get("--pacing-mbps")
            .map_or("60", String::as_str)
            .parse()?;
        ensure!((1..=1000).contains(&mbps), "invalid pacing rate");
        let ceiling: usize = o.get("--path-mtu").map_or("1500", String::as_str).parse()?;
        ensure!(
            (1280..=1500).contains(&ceiling),
            "path MTU must be 1280..1500"
        );
        let seconds: u64 = o
            .get("--seconds")
            .map_or(if probe { "3" } else { "0" }, String::as_str)
            .parse()?;
        ensure!(
            seconds < 8 * 3600 && (!probe || seconds > 0),
            "invalid duration"
        );
        Ok(Self {
            ceiling,
            client,
            local,
            peer,
            vip,
            other,
            base,
            udp: mode == "udp",
            mode,
            profile,
            rate: mbps * 1_000_000,
            seconds,
            probe,
            pre_punch: false,
            key_file: o.remove("--key-file"),
        })
    }
    pub fn invitation(&self) -> Result<Invitation> {
        use std::io::Read;
        let file = self.key_file.as_ref().context("--key-file required")?;
        let mut key = Zeroizing::new(String::new());
        std::fs::File::open(file)?
            .take(129)
            .read_to_string(&mut key)?;
        ensure!(key.len() <= 128, "oversized key file");
        Invitation::from_hex(key.trim())
    }
    pub fn pair<T: Copy>(&self, local: T, peer: T) -> [T; 2] {
        if self.client {
            [local, peer]
        } else {
            [peer, local]
        }
    }
    pub fn scope(&self) -> String {
        let [c, s] = self.pair(self.local, self.peer);
        let [a, b] = self.pair(self.vip, self.other);
        format!(
            "ConWU stream/1|{c}|{s}|{a}|{b}|{}|{}|{}|{}",
            self.mode, self.base, self.rate, self.probe
        )
    }
    pub fn adapter(&self) -> String {
        let id = crate::hash(&[
            b"stream-adapter-v1",
            &self.vip.octets(),
            &self.other.octets(),
        ]);
        format!("ct1{}", hex::encode(&id[..5]))
    }
    pub fn required(&self) -> usize {
        let v6 = self.local.is_ipv6();
        1280 + self.profile.ct_cost()
            + if self.udp {
                if v6 { 48 } else { 28 }
            } else {
                self.profile.outer_cost(v6)
            }
    }
    // Enforce the server end of a Sunshine port pair, independently on both
    // sides. No general forwarding, peer discovery, GUI or admin access.
    pub fn classify(&self, ip: &[u8], outbound: bool) -> Result<Class> {
        let (proto, (src, sport), (dst, dport)) = Five::parse(ip)?.endpoints();
        ensure!(
            (src, dst)
                == if outbound {
                    (self.vip, self.other)
                } else {
                    (self.other, self.vip)
                },
            "wrong virtual pair"
        );
        let (host, guest) = if self.client == outbound {
            (dport, sport)
        } else {
            (sport, dport)
        };
        ensure!(
            guest >= 1024 && !matches!(guest, 47990 | 48290),
            "unexpected client port"
        );
        match (proto, i32::from(host) - i32::from(self.base)) {
            (17, 9 | 11) if self.client == outbound => Ok(Class::Interactive),
            (17, 9) => Ok(Class::Video),
            (17, 10 | 21) => Ok(Class::Interactive),
            (17, 11) => Ok(Class::Audio),
            (6, -5 | 0 | 21) => Ok(Class::Other),
            _ => anyhow::bail!("not a Sunshine media port"),
        }
    }
}
