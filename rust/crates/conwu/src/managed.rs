//! Watch the authenticated directory and refresh each peer's rendezvous data.
use crate::runtime::{Engine, Running};
use anyhow::{Result, ensure};
use conwu_core::{identity::Profile, metadata::Snapshot};
use std::{sync::Arc, time::{Duration, Instant}};
use uuid::Uuid;

struct WatchCursor {
    epoch: Uuid,
    cursor: i64,
    unsupported: bool,
}
async fn snapshot(
    http: &reqwest::Client,
    settings: &crate::model::Settings,
    profile: &Profile,
    boot: Uuid,
    watch: &mut WatchCursor,
) -> Result<Snapshot> {
    let base = url::Url::parse(&settings.service)?;
    let auth = hex::encode_upper(profile.pair.key("discovery-auth"));
    let mut watched = !watch.unsupported;
    let response = if watched {
        let request =
            crate::coordinator::WatchRequest::create(profile, boot, watch.epoch, watch.cursor)?;
        let response = http
            .post(base.join(&format!("v3/mesh/{}/watch", profile.pair.network))?)
            .timeout(Duration::from_secs(35))
            .bearer_auth(&auth)
            .json(&request)
            .send()
            .await?;
        if matches!(response.status().as_u16(), 404 | 405) {
            watch.unsupported = true;
            watched = false;
            http.get(base.join(&format!("v3/mesh/{}", profile.pair.network))?)
                .bearer_auth(&auth)
                .send()
                .await?
        } else {
            response
        }
    } else {
        http.get(base.join(&format!("v3/mesh/{}", profile.pair.network))?)
            .bearer_auth(&auth)
            .send()
            .await?
    }
    .error_for_status()?;
    use futures_util::StreamExt;
    let mut stream = response.bytes_stream();
    let mut bytes = vec![];
    while let Some(part) = stream.next().await {
        bytes.extend_from_slice(&part?);
        ensure!(bytes.len() <= 196608, "打洞快照过大");
    }
    if watched {
        let reply: crate::coordinator::WatchResponse = conwu_core::parse_rest(&bytes)?;
        ensure!(
            !reply.server_epoch.is_nil()
                && reply.cursor >= 0
                && reply.changes.len() <= 128
                && (reply.server_epoch != watch.epoch
                    || reply.cursor >= watch.cursor
                    || reply.reset)
                && (reply.server_epoch == watch.epoch || reply.reset),
            "协调等待游标无效"
        );
        watch.epoch = reply.server_epoch;
        watch.cursor = reply.cursor;
        Ok(reply.snapshot)
    } else {
        Ok(conwu_core::parse_rest(&bytes)?)
    }
}
pub async fn run(engine: Arc<Engine>, running: Arc<Running>) {
    let mut next_error = Instant::now();
    let mut http: Option<(String, reqwest::Client)> = None;
    let mut watch = WatchCursor { epoch: Uuid::nil(), cursor: 0, unsupported: false };
    loop {
        tokio::select! {
            _ = running.cancel.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_millis(350)) => {},
        }
        if running.pair_delivery_pending() { continue; }
        let n = running.config.read().unwrap().clone();
        if n.settings.existing_only() || n.settings.discovery_mode != "coordinator"
            || n.settings.service.is_empty() || n.paused
        {
            continue;
        }
        let Some(profile) = n.profile.as_ref() else { continue };
        if crate::runtime::remote_member(profile).is_none() || !running.managed_discovery_ready(&n) {
            continue;
        }
        let result: Result<()> = async {
            let key = format!("{}/{}", n.settings.service, n.settings.certificate_pin);
            if http.as_ref().is_none_or(|(saved, _)| *saved != key) {
                http = Some((key, crate::transport::pinned_http(&n.settings.certificate_pin)?));
                watch = WatchCursor { epoch: Uuid::nil(), cursor: 0, unsupported: false };
            }
            let client = &http.as_ref().unwrap().1;
            let state = tokio::select! {
                _ = running.cancel.cancelled() => return Ok(()),
                result = snapshot(client, &n.settings, profile, running.boot, &mut watch) => result,
            };
            if !running.managed_discovery_ready(&n) { return Ok(()); }
            let state = state?;
            conwu_core::metadata::successor(&state.directory, profile.directory.as_ref().unwrap())?;
            engine.note_peer_snapshot(&running, profile, &state);
            if watch.unsupported {
                tokio::select! {
                    _ = running.cancel.cancelled() => {},
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {},
                }
            }
            Ok(())
        }.await;
        if let Err(error) = result {
            if next_error <= Instant::now() {
                let _ = engine.events.try_send(crate::runtime::Event::Log {
                    level: "WARN".into(),
                    text: format!("网络 {} 受管打洞暂未完成：{error}", n.name),
                });
                next_error = Instant::now() + Duration::from_secs(30);
            }
        }
    }
}
