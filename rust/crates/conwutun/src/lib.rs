//! ConWU CT-001. Authenticated desktop transport, coordination and NAT policy.
#![forbid(unsafe_code)]
#![recursion_limit = "256"]

pub mod audit;
#[cfg(any(target_os = "linux", windows))]
pub mod bridge;
pub mod budget;
pub mod carrier;
pub mod channel;
pub mod cold;
pub mod coord;
pub mod direct_auth;
pub mod engine;
pub mod live;
pub mod nat;
pub mod plan;
pub mod redundancy;
pub mod route;
pub mod schedule;
#[cfg(any(target_os = "linux", windows))]
pub mod stream;
pub mod wire;

pub type Id = [u8; 16];
pub type Digest = [u8; 32];
pub(crate) fn random_id() -> Id {
    use rand::Rng;
    rand::rngs::OsRng.r#gen()
}
pub(crate) fn hash(parts: &[&[u8]]) -> Digest {
    use sha2::{Digest, Sha256};
    let mut d = Sha256::new();
    for b in parts {
        d.update(b);
    }
    d.finalize().into()
}
