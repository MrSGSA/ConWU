//! Self-hosted CT-001 coordinator with pinned TLS, direct observations and no packet relay.
mod book;
mod client;
pub mod codec;
pub mod execute;
mod http;
pub(crate) use http::Transport;
pub mod identity;
mod instance;
pub mod plan;
use anyhow::{Context, Result, bail, ensure};
pub(crate) use client::ReconnectLease;
pub use client::{Client, Clock};
pub use http::Server;
#[cfg(any(windows, target_os = "linux"))]
pub(crate) use http::provider;
pub use identity::{Kit, MemberFile, ServiceFile};
pub use instance::{Envelope, Instance};
use serde_json::{Value, json};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub fn unix_ms() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}
#[derive(Clone, Debug)]
pub struct Reply {
    pub status: u16,
    pub value: Value,
}
impl Reply {
    pub fn ok(value: Value) -> Self {
        Self { status: 200, value }
    }
    pub fn err(status: u16, reason: &str) -> Self {
        Self {
            status,
            value: json!({"reason":reason}),
        }
    }
    pub fn accept(self) -> Result<Value> {
        ensure!(
            matches!(self.status, 200 | 201 | 204),
            "CT HTTP {} ({})",
            self.status,
            self.value
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("unexpected")
        );
        Ok(self.value)
    }
}
#[cfg(test)]
mod tests;
