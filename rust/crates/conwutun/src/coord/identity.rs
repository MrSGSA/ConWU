//! Expiring, owner-pinned two-member directory with separate service credentials.
//! The owner signs once during provisioning, then the owner key is dropped.
//! No member private key, enrollment secret or media key goes to the service.
use super::{codec::*, *};
use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    net::{IpAddr, SocketAddr},
    path::Path,
};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

pub const DIR: &[u8] = b"ConWU-CT1-directory";
pub const REQUEST: &[u8] = b"ConWU-CT1-request";
pub const OBSERVE: &[u8] = b"ConWU-CT1-observe";

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Member {
    pub slot: u8,
    pub device: String,
    pub key: String,
    pub revoked: bool,
    pub sources: Vec<IpAddr>,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Directory {
    pub v: u8,
    pub network: String,
    pub revision: String,
    pub closed: bool,
    pub owner: String,
    pub members: [Member; 2],
    pub base_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat: Option<crate::nat::Authority>,
    pub expires_ms: String,
    pub sig: String,
}
pub fn allowed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            !a.is_broadcast() && !a.is_link_local() && a.octets()[0] != 0 && a.octets()[0] < 224
        }
        IpAddr::V6(a) => {
            a.to_ipv4_mapped().is_none()
                && !a.is_multicast()
                && !a.is_unicast_link_local()
                && !a.is_unspecified()
        }
    }
}
impl Directory {
    pub fn check(&self, owner: &str, now_ms: u64) -> Result<()> {
        ensure!(
            self.v == 1
                && self.owner == owner
                && self.network.len() == 32
                && self
                    .network
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "directory identity"
        );
        ensure!(
            dec(&self.revision)? > 0
                && dec(&self.expires_ms)? > now_ms
                && (1024..=65520).contains(&self.base_port),
            "expired or invalid directory"
        );
        let (data, sig) = unsigned(&serde_json::to_value(self)?, "sig")?;
        verify(&vk(owner)?, DIR, &data, &sig)?;
        if let Some(nat) = &self.nat {
            nat.check(self)?;
        }
        for (i, m) in self.members.iter().enumerate() {
            ensure!(
                m.slot as usize == i && bytes::<16>(&m.device)? != [0; 16] && vk(&m.key).is_ok(),
                "member"
            );
            ensure!(
                (1..=2).contains(&m.sources.len()) && m.sources.iter().copied().all(allowed),
                "invalid member source"
            );
        }
        ensure!(
            self.members[0].device != self.members[1].device
                && self.members[0].key != self.members[1].key,
            "same member"
        );
        Ok(())
    }
    pub fn live(&self, now_ms: u64) -> Result<()> {
        ensure!(
            !self.closed
                && self.members.iter().all(|m| !m.revoked)
                && dec(&self.expires_ms)? > now_ms,
            "expired, closed or revoked"
        );
        Ok(())
    }
    pub fn newer(&self, next: &Self, now_ms: u64) -> Result<()> {
        next.check(&self.owner, now_ms)?;
        ensure!(
            next.network == self.network && dec(&next.revision)? > dec(&self.revision)?,
            "directory rollback"
        );
        Ok(())
    }
    fn issue(&mut self, owner: &SigningKey) -> Result<()> {
        let (data, _) = unsigned(&serde_json::to_value(&self)?, "sig")?;
        self.sig = sign(owner, DIR, &data);
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Public {
    pub base: String,
    pub address: IpAddr,
    pub tls: String,
    pub owner: String,
    pub service: String,
    pub directory: Directory,
}
pub struct Endpoint {
    pub addr: SocketAddr,
    pub name: String,
    pub authority: String,
    pub prefix: String,
}
impl Public {
    pub fn endpoint(&self) -> Result<Endpoint> {
        let url = Url::parse(&self.base)?;
        ensure!(
            url.scheme() == "https"
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && allowed(self.address),
            "expected HTTPS and explicit address"
        );
        let name = match url.host().context("host")? {
            url::Host::Domain(d) => d.to_owned(),
            url::Host::Ipv4(v) => v.to_string(),
            url::Host::Ipv6(v) => v.to_string(),
        };
        if let Ok(literal) = name.parse::<IpAddr>() {
            ensure!(literal == self.address, "literal address differs")
        }
        let port = url.port_or_known_default().context("port")?;
        ensure!(port != 0, "port");
        let authority = url[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
        let prefix = format!("{}/ct/v1/", url.path().trim_end_matches('/'));
        ensure!(prefix.len() <= 512, "prefix");
        Ok(Endpoint {
            addr: SocketAddr::new(self.address, port),
            name,
            authority,
            prefix,
        })
    }
    pub fn validate(&self, now_ms: u64) -> Result<Endpoint> {
        self.directory.check(&self.owner, now_ms)?;
        self.directory.live(now_ms)?;
        vk(&self.service)?;
        let endpoint = self.endpoint()?;
        if let Some(n) = &self.directory.nat {
            ensure!(
                n.service == self.service
                    && n.base == self.base
                    && n.observers[0].ip() == endpoint.addr.ip()
                    && !n.observers.contains(&endpoint.addr)
                    && (endpoint.addr.port() == 443
                        || crate::nat::media_port(endpoint.addr.port()))
                    && endpoint.addr.port() != self.directory.base_port
                    && n.tls_digest == b64(crate::hash(&[&unb64(&self.tls)?])),
                "altered observer directory"
            );
        }
        Ok(endpoint)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceFile {
    pub public: Public,
    pub direct: bool,
    pub signing: String,
    pub tls_key: String,
}
impl Drop for ServiceFile {
    fn drop(&mut self) {
        self.signing.zeroize();
        self.tls_key.zeroize();
    }
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MemberFile {
    pub public: Public,
    pub slot: u8,
    pub private: String,
    pub bootstrap: String,
    #[serde(default)]
    pub companion_cert: String,
    #[serde(default)]
    pub companion_key: Option<String>,
}
impl Drop for MemberFile {
    fn drop(&mut self) {
        self.private.zeroize();
        self.bootstrap.zeroize();
        self.companion_key.zeroize();
    }
}
impl MemberFile {
    pub fn key(&self) -> Result<SigningKey> {
        let key = secret(&self.private)?;
        ensure!(
            self.slot < 2 && pk(&key) == self.public.directory.members[self.slot as usize].key,
            "wrong member"
        );
        Ok(key)
    }
}
pub fn secret(s: &str) -> Result<SigningKey> {
    let raw = Zeroizing::new(bytes::<32>(s)?);
    Ok(SigningKey::from_slice(raw.as_slice())?)
}
pub fn read<T: serde::de::DeserializeOwned>(p: &Path) -> Result<T> {
    let mut data = Zeroizing::new(Vec::new());
    fs::File::open(p)?.take(65537).read_to_end(&mut data)?;
    ensure!(data.len() <= 65536);
    decode(&parse(&data)?)
}
fn save(p: &Path, t: &impl Serialize) -> Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let b = Zeroizing::new(serde_json::to_vec(t)?);
    opts.open(p)?.write_all(&b)?;
    Ok(())
}
pub struct NatScope {
    pub udp_port: Option<u16>,
    pub local_pair: bool,
    pub fixture: bool,
    pub observer_v6: Option<IpAddr>,
    pub lifetime_hours: u16,
}
pub struct Kit {
    pub service: ServiceFile,
    pub members: [MemberFile; 2],
    #[cfg(test)]
    pub(super) owner: SigningKey,
}
impl Kit {
    pub fn issue(
        base: &str,
        address: IpAddr,
        sources: [Vec<IpAddr>; 2],
        port: u16,
        direct: bool,
    ) -> Result<Self> {
        Self::issue_inner(base, address, sources, port, direct, None)
    }
    pub fn issue_nat(
        base: &str,
        addresses: [IpAddr; 2],
        observer_port: u16,
        sources: [IpAddr; 2],
        data_port: u16,
        fixture: bool,
    ) -> Result<Self> {
        Self::issue_nat_sources(
            base,
            addresses,
            observer_port,
            sources.map(|ip| vec![ip]),
            data_port,
            fixture,
        )
    }
    pub fn issue_nat_sources(
        base: &str,
        addresses: [IpAddr; 2],
        observer_port: u16,
        sources: [Vec<IpAddr>; 2],
        data_port: u16,
        fixture: bool,
    ) -> Result<Self> {
        Self::provision(
            base,
            addresses,
            observer_port,
            sources,
            data_port,
            NatScope {
                udp_port: None,
                local_pair: false,
                fixture,
                observer_v6: None,
                lifetime_hours: 4,
            },
        )
    }
    pub fn provision(
        base: &str,
        addresses: [IpAddr; 2],
        observer_port: u16,
        sources: [Vec<IpAddr>; 2],
        data_port: u16,
        scope: NatScope,
    ) -> Result<Self> {
        ensure!(
            (1..=24 * 30).contains(&scope.lifetime_hours),
            "lifetime must be 1..720 hours"
        );
        ensure!((1025..=65532).contains(&observer_port));
        ensure!(
            scope.udp_port.is_none_or(|p| (1025..=65532).contains(&p)
                && !scope.fixture
                && addresses[0].is_ipv4()),
            "invalid UDP port or scope"
        );
        let observers = std::array::from_fn(|i| {
            SocketAddr::new(addresses[i % 2], observer_port + (i / 2) as u16)
        });
        Self::issue_inner(
            base,
            addresses[0],
            sources,
            data_port,
            true,
            Some((observers, scope)),
        )
    }
    fn issue_inner(
        base: &str,
        address: IpAddr,
        sources: [Vec<IpAddr>; 2],
        port: u16,
        direct: bool,
        nat: Option<([SocketAddr; crate::nat::COUNT], NatScope)>,
    ) -> Result<Self> {
        let new_key = || SigningKey::random(&mut rand::rngs::OsRng);
        let owner = new_key();
        let service = new_key();
        let signers = [new_key(), new_key()];
        let mut directory = Directory {
            v: 1,
            network: hex::encode(crate::random_id()),
            revision: "1".into(),
            closed: false,
            owner: pk(&owner),
            base_port: port,
            nat: None,
            expires_ms: (unix_ms()? + 4 * 3_600_000).to_string(),
            members: std::array::from_fn(|i| Member {
                slot: i as u8,
                device: id(),
                key: pk(&signers[i]),
                revoked: false,
                sources: sources[i].clone(),
            }),
            sig: String::new(),
        };
        directory.issue(&owner)?;
        let mut public = Public {
            base: base.into(),
            address,
            tls: String::new(),
            owner: pk(&owner),
            service: pk(&service),
            directory,
        };
        let endpoint = public.validate(unix_ms()?)?;
        let pair = rcgen::generate_simple_self_signed(vec![endpoint.name])?;
        public.tls = b64(pair.cert.der());
        if let Some((observers, scope)) = nat {
            public.directory.expires_ms =
                (unix_ms()? + u64::from(scope.lifetime_hours) * 3_600_000).to_string();
            public.directory.nat = Some(crate::nat::Authority {
                service: public.service.clone(),
                base: public.base.clone(),
                tls_digest: b64(crate::hash(&[pair.cert.der().as_ref()])),
                observers,
                local_pair: scope.local_pair,
                udp_observers: scope.udp_port.map(|p| {
                    std::array::from_fn(|i| SocketAddr::new(observers[i].ip(), p + (i / 2) as u16))
                }),
                candidate_authority: !scope.fixture,
                observer_v6: scope
                    .observer_v6
                    .map(|ip| SocketAddr::new(ip, observers[0].port())),
                fixture: scope.fixture,
            });
            public.directory.issue(&owner)?;
            public.validate(unix_ms()?)?;
        }
        let bootstrap = crate::direct_auth::Invitation::generate().export_once();
        let companion = rcgen::generate_simple_self_signed(vec!["projection.conwu".to_owned()])?;
        Ok(Self {
            members: std::array::from_fn(|i| MemberFile {
                slot: i as u8,
                private: b64(signers[i].to_bytes()),
                public: public.clone(),
                bootstrap: bootstrap.to_string(),
                companion_cert: b64(companion.cert.der()),
                companion_key: (i == 1).then(|| b64(companion.key_pair.serialize_der())),
            }),
            service: ServiceFile {
                public,
                direct,
                signing: b64(service.to_bytes()),
                tls_key: b64(pair.key_pair.serialize_der()),
            },
            #[cfg(test)]
            owner,
        })
    }
    pub fn write(&self, dir: &Path) -> Result<()> {
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut b = builder;
            b.mode(0o700);
            b
        };
        builder.create(dir)?;
        save(&dir.join("service.json"), &self.service)?;
        save(&dir.join("client.json"), &self.members[0])?;
        save(&dir.join("server.json"), &self.members[1])
    }
}
#[cfg(test)]
pub(super) fn resign(dir: &mut Directory, owner: &SigningKey) -> Result<()> {
    dir.issue(owner)
}
