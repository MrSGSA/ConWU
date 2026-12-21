//! Narrow capability consumed by the driver. The main crate already checks
//! offers, receipts, clock, lease and policy. Repeat identity, H and pair
//! checks here so that no public constructor takes an arbitrary destination.
pub mod batch;
pub mod motion;
pub mod profile;
mod proof;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub fn unicast(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v) => {
            v.octets()[0] != 0
                && v.octets()[0] < 224
                && !v.is_link_local()
                && v.octets()[3] != 255
                && !matches!(
                    v.octets(),
                    [100, 100, 100, 200]
                        | [168, 63, 129, 16]
                        | [192, 0, 0, _]
                        | [192, 88, 99, _]
                        | [198, 18..=19, _, _]
                )
        }
        IpAddr::V6(v) => {
            (v.is_unique_local() || v.segments()[0] >> 13 == 1)
                && v.segments() != [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254]
                && v.segments() != [0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254]
                && v.segments()[0] != 0x2002
                && v.segments()[..2] != [0x2001, 0]
        }
    }
}
pub fn media_port(p: u16) -> bool {
    (1024..65535).contains(&p)
        && !matches!(p,
        1080|1145|1433|1521|2049|2375|2376|3000|3128|3306|3389|4443|5432|
        5900..=5909|5985|5986|6379|6443|8000|8080|8081|8443|8888|9000|
        9090|9200|11211|27017|47984..=48010|48284..=48310)
}

// The planner and the final driver boundary must agree on both slots.
pub fn fixture_source(i: usize, v6: bool) -> IpAddr {
    if v6 {
        std::net::Ipv6Addr::new(0x2001, 0xdb8, 1 + i as u16, 0, 0, 0, 0, 2).into()
    } else {
        std::net::Ipv4Addr::new(10, 221, 1 + i as u8, 2).into()
    }
}
pub fn fixture_observers(v6: bool) -> [IpAddr; 2] {
    [2, 3].map(|n| {
        if v6 {
            std::net::Ipv6Addr::new(0x2001, 0xdb8, 9, 0, 0, 0, 0, n).into()
        } else {
            std::net::Ipv4Addr::new(203, 0, 113, n as u8).into()
        }
    })
}
pub fn fixture_pair(slot: usize, ip: IpAddr) -> bool {
    slot < 2
        && match ip {
            IpAddr::V4(v) => v.octets() == [[192, 0, 2, 1], [198, 51, 100, 1]][slot],
            IpAddr::V6(_) => ip == fixture_source(slot, true),
        }
}

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "invalid CT1 signed pair")
}
fn verify(pk: &str, domain: &[u8], message: &[u8], sig: &str) -> io::Result<()> {
    let decode = |s: &str| B64.decode(s).map_err(|_| denied());
    let key = VerifyingKey::from_sec1_bytes(&decode(pk)?).map_err(|_| denied())?;
    let sig = Signature::from_slice(&decode(sig)?).map_err(|_| denied())?;
    key.verify(&[domain, b"\0", message].concat(), &sig)
        .map_err(|_| denied())
}
fn text(v: &Value) -> io::Result<&str> {
    v.as_str().ok_or_else(denied)
}
fn now_ms() -> io::Result<u128> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| denied())?
        .as_millis())
}

/// Move-only and short-lived. The original signed directory and plan bytes
/// must be supplied exactly as verified by the JCS client.
pub struct Permit {
    pub(crate) local: SocketAddr,
    pub(crate) peer: SocketAddr,
    source: IpAddr,
    control: IpAddr,
    pub(crate) options: bool,
    fixture: bool,
    pub(crate) hops: Option<u8>,
    pub(crate) lane: Option<(Vec<batch::Candidate>, bool, u32, u16)>,
    issued: Instant,
    pub(crate) expires: u128,
    alternate: Option<Box<Self>>,
}
impl Permit {
    pub fn verify(
        owner: &str,
        dir: &[u8],
        sig: &str,
        plan: &[u8],
        approvals: &[String; 2],
        slot: u8,
    ) -> io::Result<Self> {
        if slot > 1 || dir.len() > 16384 || plan.len() > 32768 {
            return Err(denied());
        }
        verify(owner, b"ConWU-CT1-directory", dir, sig)?;
        let d: Value = serde_json::from_slice(dir).map_err(|_| denied())?;
        let p: Value = serde_json::from_slice(plan).map_err(|_| denied())?;
        let hash = Sha256::new()
            .chain_update(b"ConWU-CT1-plan\0")
            .chain_update(plan)
            .finalize();
        let now = now_ms()?;
        let multiple = !p["nat"]["batch"].is_null();
        let directory_expiry = text(&d["expiresMs"])?
            .parse::<u128>()
            .map_err(|_| denied())?;
        let expires = text(&p["validUntilMs"])?
            .parse::<u128>()
            .map_err(|_| denied())?;
        if d["owner"] != owner
            || d["closed"] != false
            || expires <= now
            || expires > directory_expiry
            || expires > now + 25_000
            || (!multiple && p["limits"]["pairCount"] != 1)
            || p["candidates"].as_array().is_none_or(|v| v.len() != 1)
            || p["candidates"][0]["method"] != "sim_open"
            || p["nat"]["mappings"].as_array().is_none_or(|v| v.len() != 2)
            || d["v"] != 1
            || p["v"] != 1
            || d["network"] != p["network"]
            || d["revision"] != p["revision"]
            || d["nat"].is_null()
            || p["carrier"] != "raw-ct1"
            || p["planVersion"] != 1
            || p["lane"] != 0
            || (!multiple && (p["budget"]["first"] != 1 || p["budget"]["second"] != 0))
            || p["requiredSecurity"] != "mutual"
            || p["policyI"] != p["selected"]
            || p["policyR"] != p["selected"]
            || !p["nat"]["reason"].is_null()
            || p["nat"]["fixture"] != d["nat"]["fixture"]
            || d["members"][0]["key"] == d["members"][1]["key"]
            || d["members"][0]["device"] == d["members"][1]["device"]
        {
            return Err(denied());
        }
        let fixture = d["nat"]["fixture"].as_bool().ok_or_else(denied)?;
        let observers: [SocketAddr; 6] =
            serde_json::from_value(d["nat"]["observers"].clone()).map_err(|_| denied())?;
        let endpoints: [SocketAddr; 2] =
            serde_json::from_value(p["nat"]["endpoints"].clone()).map_err(|_| denied())?;
        let hops: [Option<u8>; 2] =
            serde_json::from_value(p["nat"]["natExitHops"].clone()).map_err(|_| denied())?;
        let v6 = observers[0].is_ipv6();
        let dual = !v6 && endpoints[0].is_ipv6();
        let port = d["basePort"]
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .ok_or_else(denied)?;
        if (!fixture
            && (d["nat"]["candidateAuthority"] != true || p["nat"]["candidateAuthority"] != true))
            || (fixture && d["nat"]["candidateAuthority"] == true)
            || observers[0].ip() == observers[1].ip()
            || observers[1].is_ipv6() != v6
            || observers.iter().enumerate().any(|(i, a)| {
                !unicast(a.ip())
                    || a.ip() != observers[i % 2].ip()
                    || *a != SocketAddr::new(a.ip(), a.port())
                    || (fixture && a.ip() != fixture_observers(v6)[i % 2])
                    || !media_port(a.port())
                    || a.port() == port
                    || observers[0].port().checked_add((i / 2) as u16) != Some(a.port())
            })
        {
            return Err(denied());
        }
        let mut sources = [observers[0].ip(); 2];
        for (i, signature) in approvals.iter().enumerate() {
            let m = &d["members"][i];
            verify(text(&m["key"])?, b"ConWU-CT1-ready", &hash, signature)?;
            let ep = endpoints[i];
            let mapping = &p["nat"]["mappings"][i];
            let owned: Vec<IpAddr> =
                serde_json::from_value(m["sources"].clone()).map_err(|_| denied())?;
            let source = *owned.first().ok_or_else(denied)?;
            if owned.len() != 1
                && !(!v6
                    && owned.len() == 2
                    && owned[1].is_ipv6()
                    && unicast(owned[1])
                    && if fixture {
                        owned[1] == fixture_source(i, true)
                    } else {
                        d["nat"]["observerV6"].is_string()
                    })
                || dual && (owned.len() != 2 || ep != SocketAddr::new(owned[1], port))
            {
                return Err(denied());
            }
            sources[i] = source;
            let observed = mapping["kind"] == "Eim" && mapping["port"] == ep.port();
            let predicted =
                !v6 && matches!(mapping["kind"].as_str(), Some("DeltaEdm" | "PbaSequential"));
            if m["revoked"] != false
                || m["slot"] != i
                || source.is_ipv6() != v6
                || ep.is_ipv6() != (v6 || dual)
                || !unicast(source)
                || source == endpoints[1 - i].ip()
                || hops[i].is_some_and(|n| {
                    if fixture {
                        !(2..=5).contains(&n)
                    } else {
                        !(1..=8).contains(&n)
                    }
                })
                || (fixture
                    && (source != fixture_source(i, v6)
                        || (!multiple && !fixture_pair(i, ep.ip()))))
                || !unicast(ep.ip())
                || !media_port(ep.port())
                || ep != SocketAddr::new(ep.ip(), ep.port())
                || observers.iter().any(|s| s.ip() == ep.ip())
                || !(observed || predicted || multiple || dual)
            {
                return Err(denied());
            }
        }
        let options = match text(&p["selected"])? {
            "D-Fast" => false,
            "D-Stealth" => true,
            _ => return Err(denied()),
        };
        let i = usize::from(slot);
        let peer = endpoints[1 - i];
        if endpoints[0].ip() == endpoints[1].ip() || !media_port(port) {
            return Err(denied());
        }
        let schedule = if multiple || dual || !fixture || !p["mappingProof"].is_null() {
            if v6 && multiple {
                return Err(denied());
            }
            proof::check(&d, &p, port, expires, endpoints, dual)?
        } else {
            None
        };
        // The alternate is part of the same H. Derive it here from the
        // verified TCP proof, never from a second caller-supplied target.
        let alternate = if !p["paths"]["ipv4"].is_null() {
            let q: [SocketAddr; 2] =
                serde_json::from_value(p["paths"]["ipv4"].clone()).map_err(|_| denied())?;
            if !dual
                || fixture
                || multiple
                || p["paths"]["tcp"] != true
                || q[0].ip() == q[1].ip()
                || q.iter().enumerate().any(|(j, ep)| {
                    !ep.is_ipv4()
                        || !media_port(ep.port())
                        || !unicast(ep.ip())
                        || sources[1 - j] == ep.ip()
                        || p["nat"]["mappings"][j]["kind"] != "Eim"
                        || p["nat"]["vip"]
                            .as_array()
                            .is_none_or(|v| v.iter().any(|ip| *ip == ep.ip().to_string()))
                        || p["mappingProof"][j].as_array().is_none_or(|v| {
                            v.len() != 6 || v.iter().any(|r| r["observed"] != ep.to_string())
                        })
                })
            {
                return Err(denied());
            }
            Some(Box::new(Self {
                local: SocketAddr::new(sources[i], port),
                source: sources[i],
                peer: q[1 - i],
                control: observers[0].ip(),
                options,
                fixture,
                hops: hops[i],
                lane: None,
                issued: Instant::now(),
                expires,
                alternate: None,
            }))
        } else {
            None
        };
        Ok(Self {
            alternate,
            local: SocketAddr::new(if dual { endpoints[i].ip() } else { sources[i] }, port),
            source: sources[i],
            peer,
            control: observers[0].ip(),
            options,
            fixture,
            hops: hops[i].filter(|_| peer.is_ipv4()),
            lane: schedule.map(|mut s| {
                (
                    std::mem::take(&mut s.lanes[i]),
                    s.batch.anchor as usize == i,
                    s.batch.end_ms(),
                    s.batch.step_ms,
                )
            }),
            issued: Instant::now(),
            expires,
        })
    }
    pub fn take_ipv4(&mut self) -> Option<Self> {
        self.alternate.take().map(|v| *v)
    }
    pub(crate) fn bind(self, local: SocketAddr, observer: SocketAddr) -> io::Result<Self> {
        if self.issued.elapsed().as_millis() > 500
            || self.expires <= now_ms()?
            || observer.ip() != self.control
            || self.source != local.ip()
            || self.local.port() == local.port()
        {
            return Err(denied());
        }
        if self.fixture {
            fixture_scope()?;
        }
        Ok(self)
    }
}
#[cfg(not(target_os = "linux"))]
fn fixture_scope() -> io::Result<()> {
    Err(denied())
}
#[cfg(target_os = "linux")]
fn fixture_scope() -> io::Result<()> {
    use std::fs;
    if fs::read_link("/proc/self/ns/net")? == fs::read_link("/proc/1/ns/net")? {
        return Err(denied());
    }
    // sysfs may still describe the parent namespace. procfs is per task.
    let devices = fs::read_to_string("/proc/net/dev")?;
    let names: Vec<_> = devices
        .lines()
        .skip(2)
        .filter_map(|s| s.split_once(':').map(|v| v.0.trim()))
        .collect();
    if names.len() != 2 || !names.contains(&"ctedge") || !names.contains(&"lo") {
        return Err(denied());
    }
    for l in fs::read_to_string("/proc/net/route")?.lines().skip(1) {
        let parts: Vec<_> = l.split_whitespace().collect();
        if parts.len() < 8 || parts[7] == "00000000" {
            return Err(denied());
        }
    }
    for l in fs::read_to_string("/proc/net/ipv6_route")?.lines() {
        let parts: Vec<_> = l.split_whitespace().collect();
        if parts.len() < 10 || (parts[1] == "00" && parts.last() != Some(&"lo")) {
            return Err(denied());
        }
    }
    Ok(())
}
