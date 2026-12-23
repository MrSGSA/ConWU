//! Desktop CT-001 jobs use the main settings, operation queue and shutdown
//! tracker. No legacy pairing code, discovery listener or helper owns their NIC.
use crate::{
    model::{Network, Settings},
    runtime::Engine,
    store::Store,
};
use anyhow::{Context, Result, ensure};
use conwutun::{
    coord::{MemberFile, identity, unix_ms},
    stream,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Profile {
    #[default]
    #[serde(rename = "d-fast")]
    Fast,
    #[serde(rename = "d-stealth")]
    Stealth,
    Udp,
    #[serde(rename = "t-dual")]
    Dual,
}
impl Profile {
    fn name(self) -> &'static str {
        match self {
            Self::Fast => "d-fast",
            Self::Stealth => "d-stealth",
            Self::Udp => "udp",
            Self::Dual => "t-dual",
        }
    }
}
#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Role {
    Client,
    Server,
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "mode",
    rename_all = "lowercase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
enum Connection {
    Direct {
        local: SocketAddr,
        peer: SocketAddr,
        vip: Option<Ipv4Addr>,
        peer_vip: Option<Ipv4Addr>,
    },
    Coordinator {
        base_url: String,
        owner: String,
        tag: String,
        nat_exit_hops: Option<u8>,
        #[serde(default)]
        background: bool,
        #[serde(default, rename = "pre_punch", alias = "prePunch")]
        pre_punch: bool,
        #[serde(default)]
        auto_map: bool,
    },
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Config {
    role: Role,
    #[serde(default)]
    profile: Profile,
    credential: String,
    connection: Connection,
    base: Option<u16>,
    path_mtu: Option<u16>,
    pacing_mbps: Option<u16>,
    #[serde(default)]
    probe: bool,
    seconds: Option<u64>,
}
// The short desktop form is a selection, never a source of authority. An
// unbound draft may be saved. It cannot start a worker or reserve a port.
pub(crate) fn validate_selection(settings: &Settings) -> Result<()> {
    ensure!(matches!(settings.ct_profile, Some(Profile::Fast | Profile::Stealth)),
        "请在 Conwutun 模式中选择快速或隐蔽");
    ensure!(settings.manual_endpoint.is_empty() && settings.certificate_pin.is_empty()
        && !settings.pkarr_publish && !settings.coordinator_backup,
        "Conwutun 只使用已授权的配对信息");
    match settings.connection_source.as_str() {
        "existing" => {
            ensure!(settings.discovery_mode == "existing" && settings.service.is_empty()
                && settings.existing_entries.len() <= 1, "已有入口应与本机授权一致");
            for entry in &settings.existing_entries {
                let address: SocketAddr = crate::discovery::with_port(&entry.source, settings.listen_port)
                    .parse().context("请填写本机已授权的 IPv4 或 IPv6 地址")?;
                ensure!(entry.peer_slot == 0 && address.port() >= 1024,
                    "已有入口须为本机已授权的地址和端口");
            }
        }
        "custom" => {
            ensure!(settings.discovery_mode == "coordinator" && settings.existing_entries.is_empty(),
                "自主打洞使用已授权的协调服务器");
            if !settings.service.is_empty() {
                let url = url::Url::parse(&settings.service)?;
                ensure!(settings.service.len() <= 2113 && url.scheme() == "https" && url.host().is_some()
                    && url.username().is_empty() && url.password().is_none() && url.query().is_none()
                    && url.fragment().is_none(), "请填写有效的 HTTPS 协调服务器地址");
            }
        }
        _ => anyhow::bail!("请选择自主打洞或已有入口"),
    }
    if let Some(config) = &settings.conwutun {
        ensure!(Some(config.profile) == settings.ct_profile
            && matches!(config.connection, Connection::Direct { .. }) == settings.existing_only(),
            "连接策略与已授权的配对信息不符");
    }
    Ok(())
}

/// Select only an existing binding of this configuration, or the single
/// administrator-provisioned template for this strategy. The member file is
/// independently checked against the template's Owner Pin on every start.
pub(crate) fn bind_selection(
    store: &Store,
    settings: &mut Settings,
    previous: Option<&Settings>,
    required: bool,
) -> Result<()> {
    let Some(profile) = settings.ct_profile else { return Ok(()) };
    ensure!(settings.is_ct(), "当前协议不使用 Conwutun 模式");
    validate_selection(settings)?;
    let direct = settings.existing_only();
    let existing = previous.filter(|s| s.is_ct()).and_then(|s| s.conwutun.as_deref())
        .filter(|c| matches!(c.connection, Connection::Direct { .. }) == direct);
    let mut cfg = if let Some(original) = existing {
        original.clone()
    } else {
        let name = if direct { "ct-direct.json" } else { "ct-coordinator.json" };
        let file = store.checked_file(name)?;
        if !file.try_exists()? {
            ensure!(!required, "这台设备没有匹配的 Conwutun 授权，请先完成双机授权");
            settings.conwutun = None;
            return Ok(());
        }
        crate::store::reject_link(&file)?;
        ensure!(file.is_file() && std::fs::metadata(&file)?.len() <= 65_536, "本机授权配置无效");
        let template: Settings = serde_json::from_slice(&std::fs::read(file)?)
            .context("无法读取本机授权配置")?;
        template.ct_config()?.clone()
    };
    cfg.profile = profile;
    cfg.validate()?;
    cfg.validate_service_credential()?;
    ensure!(matches!(cfg.connection, Connection::Direct { .. }) == direct, "本机授权与连接策略不符");
    ensure!(settings.requested_virtual_ip.is_empty() || settings.requested_virtual_ip == cfg.pair()[0].to_string(),
        "虚拟 IP 必须与本机授权一致");
    settings.direct_mode = direct;
    settings.tcp_stun.clear();
    match &cfg.connection {
        Connection::Direct { local, .. } => {
            if let Some(input) = settings.existing_entries.first() {
                // A provisioned pair may omit the port, but the signed
                // local endpoint is still the only permissible address.
                let address = crate::discovery::with_port(&input.source, local.port());
                ensure!(address.parse::<SocketAddr>()? == *local, "已有入口与本机授权不符");
            }
            settings.listen_port = local.port();
            settings.existing_entries = vec![crate::model::Entry { peer_slot: 0, source: local.to_string() }];
        }
        Connection::Coordinator { base_url, owner, .. } => {
            ensure!(settings.service.is_empty() || settings.service.trim_end_matches('/') == base_url.trim_end_matches('/'),
                "协调服务器与本机授权不符");
            settings.service = base_url.clone();
            let member = store.checked_file(&cfg.credential)?;
            if member.is_file() {
                let file = cfg.checked_member(&member, base_url, owner)?;
                settings.listen_port = file.public.directory.base_port;
                let auth = file.public.directory.nat.as_ref().context("未授权观测地址")?;
                settings.tcp_stun = auth.observers.iter().map(ToString::to_string).collect();
            }
        }
    }
    settings.conwutun = Some(Box::new(cfg));
    Ok(())
}

impl Config {
    pub(crate) fn direct_ports(&self) -> impl Iterator<Item = u16> {
        let local = match &self.connection {
            Connection::Direct { local, .. } => Some(local.port()),
            _ => None,
        };
        local.into_iter().chain(
            local
                .filter(|_| self.role == Role::Server)
                .and_then(|port| port.checked_add(1)),
        )
    }
    pub(crate) fn pair(&self) -> [Ipv4Addr; 2] {
        let a = Ipv4Addr::new(10, 233, 0, 1);
        let b = Ipv4Addr::new(10, 233, 0, 2);
        let [local, peer] = if self.role == Role::Client {
            [b, a]
        } else {
            [a, b]
        };
        match self.connection {
            Connection::Direct { vip, peer_vip, .. } => {
                [vip.unwrap_or(local), peer_vip.unwrap_or(peer)]
            }
            Connection::Coordinator { .. } => [local, peer],
        }
    }
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            (1..=128).contains(&self.credential.len())
                && !self.credential.starts_with('.')
                && self
                    .credential
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
            "凭据须使用同目录下的单个文件名"
        );
        ensure!(
            matches!(self.base, None | Some(47989 | 48289))
                && self.path_mtu.is_none_or(|n| (1280..=1500).contains(&n))
                && self.pacing_mbps.is_none_or(|n| (1..=1000).contains(&n))
                && self.seconds.is_none_or(|n| (1..14400).contains(&n)),
            "无效的串流参数"
        );
        match &self.connection {
            Connection::Direct { .. } => {
                stream::validate_direct(self.arguments(Path::new(&self.credential))?.into_iter())?;
            }
            Connection::Coordinator {
                base_url,
                owner,
                tag,
                nat_exit_hops,
                background,
                pre_punch,
                auto_map,
            } => {
                ensure!(
                    !(*background && *pre_punch) && !(self.probe && (*pre_punch || *auto_map)),
                    "预打洞与 background 模式互斥，探测模式不能预打洞或申请映射"
                );
                let url = url::Url::parse(base_url)?;
                ensure!(
                    url.scheme() == "https"
                        && url.host().is_some()
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.query().is_none()
                        && url.fragment().is_none(),
                    "协调器必须使用 HTTPS 基址"
                );
                conwutun::coord::codec::vk(owner)?;
                conwutun::coord::plan::Intent::open(tag).check()?;
                ensure!(
                    nat_exit_hops.is_none_or(|n| (2..=5).contains(&n)),
                    "无效网关跳数"
                );
                ensure!(
                    matches!(self.profile, Profile::Fast | Profile::Stealth),
                    "协调模式只支持 D 档。UDP 自动切换需要独立的签名观测"
                );
            }
        }
        Ok(())
    }
    fn arguments(&self, file: &Path) -> Result<Vec<String>> {
        let file = file.to_str().context("无效凭据路径")?.to_owned();
        let mut args = match &self.connection {
            Connection::Direct { local, peer, .. } => {
                let [vip, other] = self.pair();
                vec![
                    if self.role == Role::Client {
                        "client"
                    } else {
                        "server"
                    }
                    .into(),
                    "--local".into(),
                    local.to_string(),
                    "--peer".into(),
                    peer.to_string(),
                    "--vip".into(),
                    vip.to_string(),
                    "--peer-vip".into(),
                    other.to_string(),
                    "--key-file".into(),
                    file,
                ]
            }
            Connection::Coordinator {
                base_url,
                owner,
                tag,
                nat_exit_hops,
                background,
                pre_punch,
                auto_map,
            } => {
                let mut a = vec![
                    "nat-connect".into(),
                    "--role".into(),
                    if self.role == Role::Client {
                        "client"
                    } else {
                        "server"
                    }
                    .into(),
                    "--coordinator".into(),
                    base_url.clone(),
                    "--member".into(),
                    file,
                    "--owner".into(),
                    owner.clone(),
                    "--tag".into(),
                    tag.clone(),
                ];
                if let Some(n) = nat_exit_hops {
                    a.extend(["--nat-exit-hops".into(), n.to_string()]);
                }
                if *auto_map {
                    a.push("--auto-map".into());
                }
                if *pre_punch {
                    a.extend(["--rounds".into(), "pre-punch".into()]);
                }
                if *background {
                    a.extend(["--rounds".into(), "background".into()]);
                }
                a
            }
        };
        args.extend(["--profile".into(), self.profile.name().into()]);
        for (key, value) in [
            ("--base", self.base),
            ("--path-mtu", self.path_mtu),
            ("--pacing-mbps", self.pacing_mbps),
        ] {
            if let Some(n) = value {
                args.extend([key.into(), n.to_string()]);
            }
        }
        if let Some(n) = self.seconds {
            args.extend(["--seconds".into(), n.to_string()]);
        }
        if self.probe {
            args.push("--probe".into());
        }
        Ok(args)
    }
    fn validate_service_credential(&self) -> Result<()> {
        ensure!(self.credential.starts_with("ct-")
            && (self.credential.ends_with(".key") || self.credential.ends_with(".json")),
            "后台凭据仅接受数据目录下的 ct-*.key 或 ct-*.json");
        Ok(())
    }

    fn checked_member(&self, path: &Path, base: &str, owner: &str) -> Result<MemberFile> {
        let file: MemberFile = identity::read(path)?;
        ensure!(
            file.slot == u8::from(self.role == Role::Server)
                && file.public.owner == owner && file.public.base == base,
            "成员角色、Owner Pin 或基址不符"
        );
        file.public.validate(unix_ms()?)?;
        ensure!(
            file.public.directory.nat.as_ref().is_some_and(|n| n.candidate_authority && !n.fixture),
            "该目录未授予正式候选权限"
        );
        file.key()?;
        Ok(file)
    }

    fn prepare(&self, path: &Path) -> Result<Vec<String>> {
        self.validate()?;
        crate::store::reject_link(path)?;
        ensure!(path.is_file(), "缺少凭据文件");
        match &self.connection {
            Connection::Coordinator {
                base_url, owner, ..
            } => {
                self.checked_member(path, base_url, owner)?;
            }
            Connection::Direct { .. } => {
                ensure!(std::fs::metadata(path)?.len() <= 128, "直连凭据过大");
                let value = zeroize::Zeroizing::new(std::fs::read_to_string(path)?);
                conwutun::direct_auth::Invitation::from_hex(value.trim())?;
            }
        }
        self.arguments(path)
    }
}

pub(crate) fn command(action: Option<&str>, args: Vec<String>) -> Result<()> {
    if matches!(args.as_slice(),[one] if one=="--help" || one=="-h") {
        return stream::run(std::iter::empty());
    }
    if action.is_none()
        && let [flag, file] = args.as_slice()
        && flag == "--config"
    {
        let path = std::path::absolute(file)?;
        ensure!(std::fs::metadata(&path)?.len() <= 65536, "配置过大");
        let settings: Settings = serde_json::from_slice(&std::fs::read(&path)?)?;
        settings.validate()?;
        let options = settings.ct_config()?;
        let path = path.with_file_name(&options.credential);
        return stream::run(options.prepare(&path)?.into_iter());
    }
    stream::run(action.map(str::to_owned).into_iter().chain(args))
}

#[derive(Default)]
struct State {
    connected: bool,
    terminal: bool,
    adapter: bool,
    detail: String,
    since: i64,
    connected_at: Option<std::time::Instant>,
    ipv6: bool,
    total: stream::Traffic,
    session: stream::Traffic,
}
impl State {
    fn event(&mut self, event: stream::Status) {
        match event {
            stream::Status::AdapterReady => self.adapter = true,
            stream::Status::Connected { ipv6 } => {
                self.connected = true;
                self.ipv6 = ipv6;
                self.detail = "已通过双向路径验证".into();
                self.since = conwu_core::unix_seconds();
                self.connected_at = Some(std::time::Instant::now());
            }
            stream::Status::Sample(sample) => self.session = sample,
            stream::Status::Disconnected => {
                self.connected = false;
                self.since = 0;
                self.connected_at = None;
                self.total.sent += self.session.sent;
                self.total.received += self.session.received;
                self.total.dropped += self.session.dropped;
                self.session = Default::default();
            }
        }
    }
}
struct Job {
    params: RwLock<(Config, bool, Vec<String>)>,
    epoch: AtomicU64,
    state: RwLock<State>,
    stop: CancellationToken,
    done: CancellationToken,
}
impl Job {
    fn work(self: Arc<Self>) {
        let _done = self.done.clone().drop_guard();
        let job = self.clone();
        let mut runtime = stream::Runtime::with_status(move |event| {
            job.state.write().unwrap().event(event);
        });
        let mut waiting = None;
        while !self.stop.is_cancelled() {
            let epoch = self.epoch.load(Ordering::Acquire);
            let (config, paused, args) = self.params.read().unwrap().clone();
            if paused || waiting == Some(epoch) {
                std::thread::sleep(Duration::from_millis(80));
                continue;
            }
            {
                let mut state = self.state.write().unwrap();
                state.terminal = false;
                state.detail = "等待对端并验证授权".into();
            }
            let worker = self.clone();
            let result = stream::with_cancel(
                move || worker.stop.is_cancelled() || worker.epoch.load(Ordering::Acquire) != epoch,
                || runtime.attempt(args.into_iter()),
            );
            if self.stop.is_cancelled() || self.epoch.load(Ordering::Acquire) != epoch {
                continue;
            }
            let terminal = config.probe
                || config.seconds.is_some()
                || result.as_ref().is_err_and(stream::terminal);
            {
                let mut state = self.state.write().unwrap();
                state.terminal = terminal;
                state.detail = match result {
                    Ok(()) if terminal => "会话已完成".into(),
                    Err(e) if terminal => format!("会话已停止，{e}"),
                    _ if state.adapter => "对端离线，保留适配器等待重连".into(),
                    Err(e) => format!("等待重试，{e}"),
                    _ => "等待重新建立连接".into(),
                };
            }
            if terminal {
                waiting = Some(epoch);
            }
            let pre_punch = matches!(
                config.connection,
                Connection::Coordinator {
                    pre_punch: true,
                    ..
                }
            );
            for _ in 0..runtime.retry_ticks(pre_punch) {
                if self.stop.is_cancelled() || self.epoch.load(Ordering::Acquire) != epoch {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}
pub(crate) struct Registry {
    store: Arc<Store>,
    jobs: RwLock<HashMap<String, Arc<Job>>>,
}
impl Registry {
    pub(crate) fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            jobs: Default::default(),
        }
    }
    pub(crate) fn active(&self, id: &str) -> bool {
        self.jobs
            .read()
            .unwrap()
            .get(id)
            .is_some_and(|j| !j.done.is_cancelled() && !j.stop.is_cancelled())
    }
    pub(crate) fn applied(&self, n: &Network) -> bool {
        let Ok(cfg) = n.settings.ct_config() else {
            return false;
        };
        self.jobs.read().unwrap().get(&n.id).map_or(n.paused, |j| {
            let params = j.params.read().unwrap();
            !j.done.is_cancelled()
                && !j.stop.is_cancelled()
                && params.0 == *cfg
                && params.1 == n.paused
        })
    }
    pub(crate) fn status(&self, n: &Network, out: &mut Value) {
        let Ok(c) = n.settings.ct_config() else {
            return;
        };
        let job = self.jobs.read().unwrap().get(&n.id).cloned();
        let guard = job.as_ref().map(|job| job.state.read().unwrap());
        let initial = State {
            detail: "尚未启动，请核对本机凭据与启动日志后重试".into(),
            ..Default::default()
        };
        let state = guard.as_deref().unwrap_or(&initial);
        let active = n.enabled
            && !n.paused
            && job
                .as_ref()
                .is_some_and(|j| !j.done.is_cancelled() && !j.stop.is_cancelled());
        let live = active && state.connected;
        let ready = state.adapter && job.as_ref().is_some_and(|j| !j.done.is_cancelled());
        let detail = if !n.enabled {
            "已停止"
        } else if n.paused {
            "暂停"
        } else {
            &state.detail
        };
        let [vip, peer] = c.pair();
        let server = c.role == Role::Server;
        let elapsed = state.connected_at.map_or(0, |at| at.elapsed().as_millis());
        let phase = if live {
            "Connected"
        } else if n.paused {
            "Paused"
        } else if !active || state.terminal {
            "Stopped"
        } else {
            "WaitingPeer"
        };
        let transport = match (live, state.ipv6) {
            (true, true) => "IPv6",
            (true, false) => "IPv4",
            _ => "Unknown",
        };
        let name = if n.peer_name.is_empty() {
            if server { "客户端" } else { "串流主机" }
        } else {
            n.peer_name.as_str()
        };
        out["networkId"] = json!(n.id);
        out["virtualIp"] = json!(vip);
        out["isOwner"] = json!(server);
        out["state"] = json!(detail);
        out["networkDirect"] = json!(matches!(c.connection, Connection::Direct { .. }));
        out["connection"] =
            json!({"phase":phase,"detail":detail,"elapsedMs":if live {elapsed}else{0}});
        out["totalPeers"] = json!(1);
        out["directPeers"] = json!(usize::from(live));
        out["adapter"] = json!({"ready":ready,"state":if ready{"Ready"}else{"Stopped"},
            "provider":if cfg!(windows){"Official.Wintun"}else{"Linux.TUN"}});
        out["peers"] = json!([{"virtualIp":peer,"connected":live,"connectedSince":if live {state.since}else{0},
            "name":name,"deviceId":format!("ct-{}",n.id),"slot":u8::from(!server),"outerTarget":transport,
            "actualTransport":"conwutun","profile":c.profile.name(),"phase":phase,
            "connection":out["connection"],
            "sentBytes":state.total.sent+state.session.sent,"receivedBytes":state.total.received+state.session.received,
            "droppedPackets":state.total.dropped+state.session.dropped,
            "rttMs":state.session.rtt_us.filter(|_|live).map(|us|us as f64/1000.0)}]);
    }
    /// Validate edits before persisting a new revision. The worker also verifies
    /// the credential on every attempt so replacement never skips admission.
    pub(crate) async fn prepare(&self, engine: &Engine, network: &Network) -> Result<Vec<String>> {
        ensure!(
            network.created_here && network.profile.is_none(),
            "Conwutun 须使用独立的本地网络记录"
        );
        let cfg = network.settings.ct_config()?.clone();
        cfg.validate()?;
        ensure!(!engine.memory || cfg.probe, "内存模式只能执行无网卡探测");
        cfg.validate_service_credential()?;
        if let Some(job) = self.jobs.read().unwrap().get(&network.id) {
            ensure!(
                !job.stop.is_cancelled() && !job.done.is_cancelled(),
                "上个会话仍在退出"
            );
            let params = job.params.read().unwrap();
            ensure!(
                params.0.pair() == cfg.pair()
                    && params.0.role == cfg.role
                    && params.0.probe == cfg.probe,
                "更换角色、虚拟地址或探测模式前请先停止网络"
            );
            // Suspension must work even if a credential just expired.
            if network.paused && params.0 == cfg {
                return Ok(params.2.clone());
            }
        }
        let path = self.store.checked_file(&cfg.credential)?;
        ensure!(path.is_file(), "本机双机授权尚未就绪");
        let tcp_only = network.settings.ct_profile.is_some() && matches!(cfg.connection, Connection::Coordinator { .. });
        let mut args = tokio::task::spawn_blocking(move || cfg.prepare(&path)).await??;
        if tcp_only {
            args.push("--tcp-only".into());
        }
        Ok(args)
    }
    pub(crate) async fn install(&self, engine: &Engine, network: &Network) -> Result<()> {
        let args = self.prepare(engine, network).await?;
        let cfg = network.settings.ct_config()?.clone();
        let paused = network.paused;
        let prior = self.jobs.read().unwrap().get(&network.id).cloned();
        if let Some(job) = prior {
            ensure!(!job.stop.is_cancelled(), "上个会话仍在退出");
            let mut params = job.params.write().unwrap();
            *params = (cfg, paused, args);
            job.epoch.fetch_add(1, Ordering::AcqRel);
            return Ok(());
        }
        let job = Arc::new(Job {
            params: RwLock::new((cfg, paused, args)),
            epoch: AtomicU64::new(1),
            state: Default::default(),
            stop: engine.cancel.child_token(),
            done: CancellationToken::new(),
        });
        {
            let mut jobs = self.jobs.write().unwrap();
            ensure!(!jobs.contains_key(&network.id), "网络正在启动");
            jobs.insert(network.id.clone(), job.clone());
        }
        engine.tracker.spawn_blocking(move || job.work());
        Ok(())
    }
    pub(crate) async fn remove(&self, id: &str) -> Result<()> {
        let job = self.jobs.read().unwrap().get(id).cloned();
        if let Some(job) = job {
            job.stop.cancel();
            tokio::time::timeout(Duration::from_secs(35), job.done.cancelled())
                .await
                .context("等待 Conwutun 释放")?;
            let mut jobs = self.jobs.write().unwrap();
            if jobs.get(id).is_some_and(|j| Arc::ptr_eq(j, &job)) {
                jobs.remove(id);
            }
        }
        Ok(())
    }
}
