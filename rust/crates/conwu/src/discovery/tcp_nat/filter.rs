use super::{Observers, check_route, valid};
use crate::discovery::{reusable_tcp_v4, tcp_ipv4_route};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
    sync::Semaphore,
    time::{Instant, timeout},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

const PREFIX: [u8; 4] = *b"CNF1";
const REQUEST: usize = 21;
const RESPONSE: usize = 28;
const CALLBACK_BUDGET: Duration = Duration::from_millis(800);
const CONTROL_BUDGET: Duration = Duration::from_secs(5);
const RATE_WINDOW: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
pub(crate) struct Settings(Observers);

impl Settings {
    pub(crate) fn parse(config: &Value) -> Result<Option<Self>> {
        if config.is_null() {
            return Ok(None);
        }
        let listen = config["listen"]
            .as_str()
            .context("缺少 TCP NAT 过滤监听地址")?;
        let sources = config["sources"]
            .as_array()
            .context("缺少 TCP NAT 过滤来源列表")?;
        let mut args = vec![listen.to_owned()];
        for source in sources {
            args.push(
                source
                    .as_str()
                    .context("TCP NAT 过滤来源需要 IPv4:端口")?
                    .to_owned(),
            );
        }
        let settings = Self::parse_args(&args)?;
        ensure!(
            settings.endpoint().port() >= 1024,
            "TCP NAT 过滤监听端口范围为 1024–65535"
        );
        Ok(Some(settings))
    }

    pub(super) fn parse_args(args: &[String]) -> Result<Self> {
        ensure!(args.len() >= 2, "TCP NAT 过滤诊断至少需要一个对照来源");
        Ok(Self(Observers::parse(args)?))
    }

    pub(crate) fn endpoint(self) -> SocketAddrV4 {
        self.0.primary
    }

    fn sources(self) -> [Option<SocketAddrV4>; 2] {
        [self.0.same_ip, self.0.different_ip]
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Callback {
    Unavailable = 0,
    Verified = 1,
    NoResponse = 2,
    ConnectFailed = 3,
    ChallengeFailed = 4,
}

impl Callback {
    fn from_wire(value: u8) -> Result<Self> {
        Ok(match value {
            0 => Self::Unavailable,
            1 => Self::Verified,
            2 => Self::NoResponse,
            3 => Self::ConnectFailed,
            4 => Self::ChallengeFailed,
            _ => anyhow::bail!("TCP NAT 过滤回报无效"),
        })
    }

    fn verdict(self, observed: bool) -> &'static str {
        match (self, observed) {
            (Self::Verified, true) => "accepted",
            (Self::NoResponse, false) => "no_callback",
            _ => "unknown",
        }
    }
}

async fn callback(source: SocketAddrV4, remote: SocketAddrV4, nonce: &[u8]) -> Callback {
    let opened = async {
        let socket = TcpSocket::new_v4()?;
        socket2::SockRef::from(&socket).set_linger(Some(Duration::ZERO))?;
        socket.bind(source.into())?;
        socket.connect(remote.into()).await
    };
    let mut socket = match timeout(CALLBACK_BUDGET, opened).await {
        Ok(Ok(socket)) => socket,
        Ok(Err(_)) => return Callback::ConnectFailed,
        Err(_) => return Callback::NoResponse,
    };
    let exchange = async {
        let mut echo = [0; 16];
        socket.write_all(nonce).await?;
        socket.read_exact(&mut echo).await?;
        Ok::<_, std::io::Error>(echo == nonce)
    };
    if matches!(timeout(CALLBACK_BUDGET, exchange).await, Ok(Ok(true))) {
        Callback::Verified
    } else {
        Callback::ChallengeFailed
    }
}

async fn handle(mut control: TcpStream, remote: SocketAddrV4, settings: Settings) -> Result<()> {
    let mut request = [0; REQUEST];
    control.read_exact(&mut request).await?;
    ensure!(
        request[..4] == PREFIX && matches!(request[20], 1..=3),
        "TCP NAT 过滤请求无效"
    );
    let mut response = [0; RESPONSE];
    response[..20].copy_from_slice(&request[..20]);
    response[22..26].copy_from_slice(&remote.ip().octets());
    response[26..28].copy_from_slice(&remote.port().to_be_bytes());
    for (index, source) in settings.sources().into_iter().enumerate() {
        // Call back only the observed TCP peer, from an operator-configured source.
        if let Some(source) = source.filter(|_| request[20] & (1 << index) != 0) {
            response[20 + index] = callback(source, remote, &request[4..20]).await as u8;
        }
    }
    control.write_all(&response).await?;
    Ok(())
}

pub(crate) async fn serve(listener: TcpListener, settings: Settings, stop: CancellationToken) {
    let gate = Arc::new(Semaphore::new(1));
    let tasks = TaskTracker::new();
    let mut recent = HashMap::new();
    loop {
        let accepted = tokio::select! {
            _ = stop.cancelled() => break,
            accepted = listener.accept() => accepted,
        };
        let (control, SocketAddr::V4(remote)) = (match accepted {
            Ok(pair) => pair,
            Err(error) => {
                tracing::warn!(%error, "TCP NAT 过滤诊断监听已停止");
                break;
            }
        }) else {
            continue;
        };
        if !valid(remote) {
            continue;
        }
        let Ok(permit) = gate.clone().try_acquire_owned() else {
            continue;
        };
        let now = Instant::now();
        recent.retain(|_, last| now.duration_since(*last) < RATE_WINDOW);
        if recent.len() >= 64 || recent.contains_key(remote.ip()) {
            continue;
        }
        recent.insert(*remote.ip(), now);
        let stop = stop.clone();
        tasks.spawn(async move {
            let _permit = permit;
            tokio::select! {
                _ = stop.cancelled() => {},
                _ = timeout(CONTROL_BUDGET, handle(control, remote, settings)) => {},
            }
        });
    }
    drop(listener);
    tasks.close();
    tasks.wait().await;
}

async fn receive_challenge(mut socket: TcpStream, nonce: &[u8]) -> Result<()> {
    let mut incoming = [0; 16];
    socket.read_exact(&mut incoming).await?;
    ensure!(incoming == nonce, "TCP NAT 过滤挑战不匹配");
    socket.write_all(nonce).await?;
    Ok(())
}

async fn observe(
    settings: Settings,
    mapping_local: Option<SocketAddrV4>,
) -> Result<(Value, Value)> {
    let primary = settings.endpoint();
    let route = tcp_ipv4_route(primary).await?;
    let mut sources = settings.sources();
    for source in &mut sources {
        if let Some(endpoint) = source
            && check_route(*endpoint, route).await.is_err()
        {
            *source = None;
        }
    }
    let mask = u8::from(sources[0].is_some()) | (u8::from(sources[1].is_some()) << 1);
    ensure!(mask != 0, "TCP NAT 过滤对照来源使用不同出口");

    let listener = reusable_tcp_v4()?;
    let local = SocketAddrV4::new(route.source, 0);
    listener.bind(&local.into())?;
    listener.listen(4)?;
    let listener = TcpListener::from_std(listener.into())?;
    let SocketAddr::V4(local) = listener.local_addr()? else {
        anyhow::bail!("TCP NAT 过滤需要 IPv4 源端口");
    };
    ensure!(
        Some(local) != mapping_local,
        "TCP NAT 过滤租约与映射诊断端口重合"
    );
    let control = reusable_tcp_v4()?;
    control.bind(&local.into())?;
    let mut control = TcpSocket::from_std_stream(control.into())
        .connect(primary.into())
        .await?;
    let nonce = conwu_core::crypto::random::<16>();
    let mut request = [0; REQUEST];
    request[..4].copy_from_slice(&PREFIX);
    request[4..20].copy_from_slice(&nonce);
    request[20] = mask;
    control.write_all(&request).await?;

    let mut observed = [false; 2];
    let mut reply = [0; RESPONSE];
    // Retain the same read future across accepts because read_exact is not cancel-safe.
    {
        let response = control.read_exact(&mut reply);
        tokio::pin!(response);
        loop {
            tokio::select! {
                result = &mut response => {
                    result?;
                    break;
                }
                inbound = listener.accept() => {
                    let (socket, source) = inbound?;
                    let Some(index) = sources.iter().position(|item| item.map(SocketAddr::V4) == Some(source)) else {
                        continue;
                    };
                    if !observed[index] {
                        observed[index] = matches!(timeout(CALLBACK_BUDGET, receive_challenge(socket, &nonce)).await, Ok(Ok(())));
                    }
                }
            }
        }
    }
    ensure!(reply[..20] == request[..20], "TCP NAT 过滤回报挑战不匹配");
    ensure!(
        check_route(primary, route).await.is_ok(),
        "TCP NAT 过滤出口已改变"
    );
    let mapped = SocketAddrV4::new(
        Ipv4Addr::new(reply[22], reply[23], reply[24], reply[25]),
        u16::from_be_bytes([reply[26], reply[27]]),
    );
    ensure!(valid(mapped), "TCP NAT 过滤回报的外部端点无效");
    let [same, cross] = [0, 1].map(|index| {
        if sources[index].is_some() {
            Callback::from_wire(reply[20 + index])
        } else {
            Ok(Callback::Unavailable)
        }
    });
    let (same, cross) = (same?, cross?);
    Ok((
        json!({
            "sameIpDifferentPort": same.verdict(observed[0]),
            "differentIpSamePort": cross.verdict(observed[1]),
        }),
        json!({
            "state": "observed", "primary": primary, "local": local, "mapped": mapped,
            "interface": route.interface,
            "sameIpDifferentPort": {"source": sources[0], "callback": same, "challengeObserved": observed[0]},
            "differentIpSamePort": {"source": sources[1], "callback": cross, "challengeObserved": observed[1]},
        }),
    ))
}

pub(super) async fn diagnose(
    settings: Settings,
    mapping_local: Option<SocketAddrV4>,
) -> (Value, Value) {
    if let Ok(Ok(result)) = timeout(CONTROL_BUDGET, observe(settings, mapping_local)).await {
        return result;
    }
    (
        json!({"sameIpDifferentPort": "unknown", "differentIpSamePort": "unknown"}),
        json!({"state": "unavailable", "primary": settings.endpoint()}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn loopback() -> Result<(TcpListener, TcpListener, Settings)> {
        let primary = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let alternate = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let settings = Settings::parse_args(&[
            primary.local_addr()?.to_string(),
            alternate.local_addr()?.to_string(),
        ])?;
        Ok((primary, alternate, settings))
    }

    #[tokio::test]
    async fn filter_callback_reaches_the_independent_source_lease() -> Result<()> {
        let (primary, alternate, settings) = loopback().await?;
        drop(alternate);
        let stop = CancellationToken::new();
        let task = tokio::spawn(serve(primary, settings, stop.clone()));
        let (verdicts, details) = diagnose(settings, Some("127.0.0.1:1".parse()?)).await;
        stop.cancel();
        task.await?;
        assert_eq!(details["state"], "observed", "{details}");
        assert_eq!(details["local"], details["mapped"]);
        assert_eq!(verdicts["sameIpDifferentPort"], "accepted");
        assert_eq!(verdicts["differentIpSamePort"], "unknown");
        Ok(())
    }

    #[tokio::test]
    async fn filter_report_requires_observing_the_challenge() -> Result<()> {
        let (primary, _alternate, settings) = loopback().await?;
        let forged = async {
            let (mut control, remote) = primary.accept().await?;
            let mut request = [0; REQUEST];
            control.read_exact(&mut request).await?;
            let mut reply = [0; RESPONSE];
            reply[..20].copy_from_slice(&request[..20]);
            reply[20] = Callback::Verified as u8;
            reply[22..26].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
            reply[26..28].copy_from_slice(&remote.port().to_be_bytes());
            control.write_all(&reply).await
        };
        let (server, (verdicts, details)) =
            tokio::join!(timeout(CONTROL_BUDGET, forged), diagnose(settings, None));
        server??;
        assert_eq!(details["state"], "observed", "{details}");
        assert_eq!(verdicts["sameIpDifferentPort"], "unknown");
        Ok(())
    }
}
