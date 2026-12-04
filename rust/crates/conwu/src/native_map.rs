//! Retained source socket + shared capture + prepared workers for FakeTCP SO.
//! The ordinary entry path remains available on the same public receiver.
use crate::{
    discovery::{self, TcpObservation},
    native::{Attachment, Descriptor},
    runtime::Engine,
    transport::Pipe,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{net::UdpSocket, process::Command, sync::mpsc};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
use uuid::Uuid;

pub struct Mapping {
    rounds: Mutex<RoundCounts>,
    tracker: TaskTracker,
    workers_tracker: TaskTracker,
    pub local: SocketAddr,
    pub observer: Option<SocketAddr>,
    target: Option<SocketAddr>,
    components: PathBuf,
    lease: Uuid,
    pub(crate) generation: Uuid,
    observation: tokio::sync::Mutex<Option<TcpObservation>>,
    mapped: Mutex<LastObservation>,
    workers: tokio::sync::Mutex<HashMap<SocketAddr, Worker>>,
    pub peers: Arc<Mutex<HashMap<SocketAddr, SocketAddr>>>,
    pub cancel: CancellationToken,
    _firewall: Option<crate::raw::Firewall>,
    _reservation: Option<socket2::Socket>,
    #[cfg(windows)]
    capture: Arc<crate::capture::Owner>,
}

enum PortLease {
    Observed(TcpObservation),
    Reserved(socket2::Socket),
}

#[path = "../../../../transport/phantun/conwu-phantun/src/round_counts.rs"]
pub(crate) mod round_counts;
use round_counts::RoundCounts;

pub(crate) struct ReflexiveSyns {
    pub(crate) incoming: mpsc::Receiver<SocketAddr>,
    #[cfg(target_os = "linux")]
    _stop: tokio_util::sync::DropGuard,
    #[cfg(target_os = "linux")]
    _firewall: crate::raw::Firewall,
}

fn component(components: &std::path::Path) -> PathBuf {
    components.join(if cfg!(windows) { "udp2raw-native.exe" } else { "udp2raw-native" })
}
#[derive(Clone, Copy)]
struct LastObservation {
    endpoint: SocketAddr,
    confirmed: Instant,
    available: bool,
}
struct Worker {
    attachment: Arc<Attachment>,
    client: bool,
    bridge: SocketAddr,
    app: Option<Arc<UdpSocket>>,
    stop: CancellationToken,
    last: Arc<Mutex<Instant>>,
    candidate_pipe: Option<CancellationToken>,
    #[cfg(windows)]
    session: Arc<crate::capture::Session>,
}

pub(crate) type PeerAddresses = Arc<Mutex<HashMap<SocketAddr, SocketAddr>>>;

#[derive(Clone)]
pub(crate) struct CollisionBridge {
    pub socket: SocketAddr,
    pub peers: PeerAddresses,
}

impl Worker {
    fn has_candidate_pipe(&self) -> bool {
        self.candidate_pipe.as_ref().is_some_and(|pipe| !pipe.is_cancelled())
    }

    fn live(&self, idle_limit: Duration) -> bool {
        !self.attachment.cancel.is_cancelled()
            && (self.has_candidate_pipe() || self.last.lock().unwrap().elapsed() < idle_limit)
    }
}

impl Mapping {
    pub(crate) async fn check_ipv6_component(engine: &Engine) -> Result<()> {
        let mut command = Command::new(component(&engine.components));
        command.arg("--native-info").kill_on_drop(true);
        #[cfg(windows)]
        command.creation_flags(0x08000000);
        let output = tokio::time::timeout(Duration::from_secs(2), command.output()).await??;
        ensure!(output.status.success() && serde_json::from_slice::<serde_json::Value>(&output.stdout)?["ipv6DirectAttach"] == 1,
            "FakeTCP 组件未提供 IPv6 直连接入");
        Ok(())
    }

    pub async fn open(
        engine: &Engine,
        port: u16,
        target: Option<SocketAddr>,
        stun: &[String],
        parent: &CancellationToken,
    ) -> Result<Arc<Self>> {
        let observed = discovery::observe_tcp(port, stun, engine, "faketcp").await?;
        Self::from_lease(engine, PortLease::Observed(observed), target, Arc::default(), None, parent)
    }

    pub(crate) async fn fresh_sender(&self, engine: &Engine) -> Result<Arc<Self>> {
        let source = SocketAddr::new(self.local.ip(), 0);
        let observer = self.observer.context("FakeTCP 缺少 IPv4 观察端点")?;
        let target = self.target.context("FakeTCP 缺少监听数据桥")?;
        let observed = tokio::time::timeout(discovery::TCP_OBSERVER_ATTEMPT,
            discovery::observe_tcp_from(source, observer)).await??;
        let firewall = crate::raw::Firewall::open("faketcp", true, observed.local, target)?;
        firewall.protect(observed.local, observed.observer)?;
        Self::from_lease(engine, PortLease::Observed(observed), Some(target), self.peers.clone(), Some(firewall), &self.cancel)
    }

    pub(crate) fn bind_direct(
        engine: &Engine,
        source: SocketAddr,
        target: Option<SocketAddr>,
        peer: SocketAddr,
        parent: &CancellationToken,
    ) -> Result<Arc<Self>> {
        ensure!(!source.ip().is_unspecified() && (target.is_some() || source.is_ipv4() == peer.is_ipv4()),
            "FakeTCP 直连源地址无效");
        let domain = socket2::Domain::for_address(source);
        let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        if source.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        socket.bind(&source.into())?;
        let local = socket.local_addr()?.as_socket().context("FakeTCP 直连租约地址无效")?;
        let firewall = crate::raw::Firewall::open("faketcp", target.is_some(), local, peer)?;
        Self::from_lease(engine, PortLease::Reserved(socket), target, Arc::default(), Some(firewall), parent)
    }

    fn from_lease(
        engine: &Engine,
        lease: PortLease,
        target: Option<SocketAddr>,
        peers: Arc<Mutex<HashMap<SocketAddr, SocketAddr>>>,
        firewall: Option<crate::raw::Firewall>,
        parent: &CancellationToken,
    ) -> Result<Arc<Self>> {
        let (local, observed, reservation) = match lease {
            PortLease::Observed(observed) => (observed.local, Some(observed), None),
            PortLease::Reserved(socket) => {
                let local = socket.local_addr()?.as_socket().context("FakeTCP 租约地址无效")?;
                (local, None, Some(socket))
            }
        };
        let observer = observed.as_ref().map(|path| path.observer);
        let mapped = observed.as_ref().map_or(local, |path| path.mapped);
        let cancel = parent.child_token();
        let accept_unknown = target.is_some() && (reservation.is_some() || firewall.is_none());
        #[cfg(windows)]
        let capture = crate::capture::Owner::open(&engine.components, local, observer, &cancel)?;
        let events = engine.events.clone();
        let mapping = Arc::new(Self {
            rounds: Mutex::new(RoundCounts::new(move |value| {
                if let Some(event) = crate::raw::round_summary("faketcp", &value)
                    && let Err(mpsc::error::TrySendError::Full(event)) = events.try_send(event) {
                    let events = events.clone();
                    tokio::spawn(async move { let _ = events.send(event).await; });
                }
            })),
            tracker: engine.tracker.clone(),
            workers_tracker: TaskTracker::new(),
            local,
            observer,
            target,
            components: engine.components.clone(),
            lease: Uuid::new_v4(),
            generation: Uuid::new_v4(),
            observation: tokio::sync::Mutex::new(observed),
            mapped: Mutex::new(LastObservation { endpoint: mapped, confirmed: Instant::now(), available: observer.is_some() }),
            workers: tokio::sync::Mutex::new(HashMap::new()),
            peers,
            cancel,
            _firewall: firewall,
            _reservation: reservation,
            #[cfg(windows)]
            capture,
        });
        #[cfg(windows)]
        let unknown = accept_unknown.then(|| mapping.capture.watch_unknown(None)).transpose()?;
        #[cfg(target_os = "linux")]
        let unknown = accept_unknown.then(|| linux_incoming(local, None, mapping.cancel.clone(), &mapping.workers_tracker)).transpose()?;
        if let Some(mut unknown) = unknown {
            let weak = Arc::downgrade(&mapping);
            let stop = mapping.cancel.clone();
            mapping.workers_tracker.spawn(async move {
                let mut rate = (Instant::now(), 0u8);
                loop {
                    let peer = tokio::select! {_=stop.cancelled()=>break,p=unknown.recv()=>match p{Some(p)=>p,None=>break}};
                    if rate.0.elapsed() > Duration::from_secs(1) {
                        rate = (Instant::now(), 0);
                    }
                    if rate.1 >= 2 {
                        continue;
                    }
                    rate.1 += 1;
                    let Some(mapping) = weak.upgrade() else { break };
                    if mapping.workers.lock().await.contains_key(&peer) {
                        continue;
                    }
                    let _ = mapping.punch(peer, false, &[], false).await;
                }
            });
        }
        let weak = Arc::downgrade(&mapping);
        let stop = mapping.cancel.clone();
        mapping.workers_tracker.spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {
                        let Some(mapping) = weak.upgrade() else { break };
                        mapping.rounds.lock().unwrap().flush(false);
                    }
                }
            }
        });
        Ok(mapping)
    }

    pub(crate) fn reflexive_syns(&self, peer: SocketAddr) -> Result<ReflexiveSyns> {
        let IpAddr::V4(ip) = peer.ip() else { anyhow::bail!("FakeTCP 偏口观察需要 IPv4"); };
        ensure!(self.target.is_none() && self.local.is_ipv4() && !self.cancel.is_cancelled(),
            "FakeTCP 偏口观察需要有效的加入端接入");
        #[cfg(windows)]
        {
            Ok(ReflexiveSyns { incoming: self.capture.watch_unknown(Some(IpAddr::V4(ip)))? })
        }
        #[cfg(target_os = "linux")]
        {
            let observer = self.observer.context("FakeTCP 缺少 IPv4 观察端点")?;
            let firewall = crate::raw::Firewall::open_for_peer("faketcp", false, self.local, peer, Some(ip))?;
            firewall.protect(self.local, observer)?;
            let stop = self.cancel.child_token();
            let incoming = linux_incoming(self.local, Some(IpAddr::V4(ip)), stop.clone(), &self.workers_tracker)?;
            Ok(ReflexiveSyns { incoming, _stop: stop.drop_guard(), _firewall: firewall })
        }
    }
    pub fn mapped(&self) -> SocketAddr {
        self.mapped.lock().unwrap().endpoint
    }
    pub fn observed_endpoint(&self) -> Option<SocketAddr> {
        let last = self.mapped.lock().unwrap();
        last.available.then_some(last.endpoint)
    }
    pub(crate) fn observation(&self) -> &tokio::sync::Mutex<Option<TcpObservation>> {
        &self.observation
    }
    pub fn status(&self) -> serde_json::Value {
        let workers=self.workers.try_lock().ok().map(|workers|workers.values().map(|w|{
            let mut value=serde_json::json!({"peer":w.attachment.descriptor.peer,"protocolClient":w.client,"armed":!w.attachment.cancel.is_cancelled(),"generation":self.generation});
            #[cfg(windows)]{value["capture"]=w.session.status();}
            value
        }).collect::<Vec<_>>()).unwrap_or_default();
        serde_json::json!({"backend":"prepared-start","local":self.local,"mapped":self.mapped(),"observer":self.observer,"workers":workers})
    }
    pub async fn refresh(&self) -> Result<SocketAddr> {
        let observer = self.observer.context("FakeTCP 缺少 IPv4 观察端点")?;
        let mut observed = self.observation.lock().await;
        let last = *self.mapped.lock().unwrap();
        ensure!(!self.cancel.is_cancelled(), "同源接收器已关闭");
        if last.available && last.confirmed.elapsed() < Duration::from_secs(4) {
            return Ok(last.endpoint);
        }
        match discovery::renew_native_observation(&mut observed, self.local, observer).await {
            Ok(mapped) => {
                *self.mapped.lock().unwrap() = LastObservation { endpoint: mapped, confirmed: Instant::now(), available: true };
                Ok(mapped)
            }
            Err(error) => {
                let grace = Duration::from_secs(30);
                self.mapped.lock().unwrap().available = false;
                if last.confirmed.elapsed() >= grace && !self.workers.lock().await.values().any(|worker| worker.live(grace)) {
                    self.cancel.cancel();
                }
                Err(error.context("同源 STUN 暂未确认公网候选"))
            }
        }
    }
    pub async fn prepare(
        &self,
        peer: SocketAddr,
        client: bool,
        learning: bool,
    ) -> Result<Arc<Attachment>> {
        self.prepare_worker(peer, client, learning, false, None).await
    }

    pub(crate) async fn prepare_burst(&self, peer: SocketAddr, client: bool) -> Result<Arc<Attachment>> {
        self.prepare_worker(peer, client, false, true, None).await
    }

    pub(crate) async fn prepare_temporary_sender(self: &Arc<Self>, peer: SocketAddr) -> Result<Arc<Attachment>> {
        // The round may time out while the child is connecting to its control
        // socket. Keep preparation alive so close can cancel and join it.
        let mapping = self.clone();
        self.workers_tracker.spawn(async move { mapping.prepare_burst(peer, false).await }).await?
    }

    pub(crate) async fn prepare_worker(&self, peer: SocketAddr, client: bool, learning: bool, fresh: bool, round: Option<Uuid>) -> Result<Arc<Attachment>> {
        self.prepare_tracked(peer, client, learning, fresh, round, None).await
    }

    pub(crate) async fn prepare_collision(
        &self, peer: SocketAddr, bridge: Option<&CollisionBridge>, round: Uuid,
    ) -> Result<Arc<Attachment>> {
        self.prepare_tracked(peer, bridge.is_none(), false, true, Some(round), Some(bridge)).await
    }

    async fn prepare_tracked(
        &self, peer: SocketAddr, client: bool, learning: bool, fresh: bool, round: Option<Uuid>,
        collision: Option<Option<&CollisionBridge>>,
    ) -> Result<Arc<Attachment>> {
        let mut reused = false;
        let result = self.prepare_inner(peer, client, learning, fresh, collision, &mut reused).await;
        if let Some(id) = round.filter(|id| !id.is_nil()) {
            let stats = self.rounds.lock().unwrap().command(&id.simple().to_string(), peer, reused, result.is_err());
            if let Ok(attachment) = &result {
                // A reused worker keeps its original round's observations.
                let _ = attachment.round_stats.set(stats.clone());
                #[cfg(windows)]
                if let Some(session) = crate::capture::find(&attachment.descriptor) {
                    let _ = session.round_stats.set(stats);
                }
            }
        }
        result
    }

    async fn prepare_inner(&self, peer: SocketAddr, client: bool, learning: bool, fresh: bool,
        collision: Option<Option<&CollisionBridge>>, reused: &mut bool,
    ) -> Result<Arc<Attachment>> {
        ensure!(
            peer.is_ipv4() == self.local.is_ipv4()
                && Some(peer) != self.observer
                && peer != self.local
                && (peer.is_ipv4() || !learning && conwu_core::code::valid_endpoint(&peer))
                && !self.cancel.is_cancelled(),
            "FakeTCP 同步候选无效"
        );
        let mut workers = self.workers.lock().await;
        ensure!(!self.cancel.is_cancelled(), "FakeTCP 同源接收器已退出");
        if let Some(old) = workers.get(&peer) {
            ensure!(collision.is_none() || !old.live(Duration::from_secs(12)), "FakeTCP 对端已有活跃承载");
            if collision.is_none() && old.live(Duration::from_secs(12))
                && old.client == client
                && !(fresh && old.attachment.started())
            {
                *reused = true;
                return Ok(old.attachment.clone());
            }
            ensure!(old.attachment.cancel.is_cancelled() || !old.has_candidate_pipe(),
                "FakeTCP 对端已有正在使用的候选桥");
        }
        if let Some(old) = workers.remove(&peer) {
            old.stop.cancel();
            old.attachment.close().await?;
        }
        let stale = workers
            .iter()
            .filter(|(_, w)| !w.live(Duration::from_secs(30)))
            .map(|(p, _)| *p)
            .collect::<Vec<_>>();
        for peer in stale {
            if let Some(old) = workers.remove(&peer) {
                old.stop.cancel();
                old.attachment.close().await?;
            }
        }
        ensure!(workers.len() < 8, "同源 FakeTCP 准备资源已达到上限");
        let descriptor = Descriptor {
            attach: Uuid::new_v4(),
            lease: self.lease,
            generation: self.generation,
            local: self.local,
            observer: self.observer,
            peer,
            server: !client,
            broker: cfg!(windows),
            wire_metadata: cfg!(windows) && learning,
            peer_reflexive: cfg!(windows) && learning,
        };
        #[cfg(windows)]
        let session = self.capture.register(descriptor.clone())?;
        // Collision workers serve one candidate's bridge or a dedicated client pipe.
        let (target, addresses) = match collision {
            None => (self.target, self.peers.clone()),
            Some(None) => (None, self.peers.clone()),
            Some(Some(bridge)) => (Some(bridge.socket), bridge.peers.clone()),
        };
        let proxy = if target.is_some() { Some(crate::raw::bind_bridge().await?) } else { None };
        let bridge = if client {
            let reserve = UdpSocket::bind("127.0.0.1:0").await?;
            reserve.local_addr()?
        } else {
            proxy.as_ref().context("FakeTCP 缺少监听数据桥")?.local_addr()?
        };
        let executable = component(&self.components);
        ensure!(executable.is_file(), "缺少 FakeTCP prepared-start 组件");
        let mut command = Command::new(executable);
        command
            .current_dir(&self.components)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let bind = if client { bridge } else { self.local };
        let remote = if client { peer } else { bridge };
        command.args([
            if client { "-c" } else { "-s" },
            "-l",
            &bind.to_string(),
            "-r",
            &remote.to_string(),
            "-k",
            conwu_core::pairing::CARRIAGE_KEY,
            "--raw-mode",
            "faketcp",
            "--fix-gro",
            "--seq-mode",
            "3",
            "--hb-len",
            crate::raw::FAKETCP_HEARTBEAT_LEN,
            "--fake-http",
            "test.ustc.edu.cn",
            "--log-level",
            "2",
            "--disable-color",
        ]);
        command.env("STREAMLINK_ALLOW_DRIVER_INSTALL", "0");
        if collision.is_some() { command.env("CONWU_NATIVE_COLLISION", "1"); }
        else { command.env_remove("CONWU_NATIVE_COLLISION"); }
        let attachment = Attachment::prepare(
            command,
            descriptor,
            &std::env::temp_dir(),
            &self.cancel,
            #[cfg(windows)]
            Some(session.clone()),
        )
        .await?;
        let stop = attachment.cancel.child_token();
        let last = Arc::new(Mutex::new(Instant::now()));
        if let (true, Some(target), Some(proxy)) = (client, target, &proxy) {
            proxy.connect(bridge).await?;
            let relay = crate::raw::bind_bridge().await?;
            relay.connect(target).await?;
            let relay_address = relay.local_addr()?;
            addresses.lock().unwrap().insert(relay_address, peer);
            let app = proxy.clone();
            let token = stop.clone();
            let last = last.clone();
            let peers = addresses;
            self.workers_tracker.spawn(async move {
                let mut incoming = [0; 2049];
                let mut outgoing = [0; 2049];
                loop {
                    tokio::select! {_=token.cancelled()=>break,r=app.recv(&mut incoming)=>match r{Ok(n)if n<=2048=>{*last.lock().unwrap()=Instant::now();if relay.send(&incoming[..n]).await.is_err(){break}},_=>break},
                    r=relay.recv(&mut outgoing)=>match r{Ok(n)if n<=2048=>{*last.lock().unwrap()=Instant::now();if app.send(&outgoing[..n]).await.is_err(){break}},_=>break}}
                }
                peers.lock().unwrap().remove(&relay_address);
            });
        } else if let (false, Some(target), Some(proxy)) = (client, target, &proxy) {
            let token = stop.clone();
            let ingress = proxy.clone();
            let last = last.clone();
            let tracker = self.workers_tracker.clone();
            self.workers_tracker.spawn(async move {
                let mut relays: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
                let mut incoming = [0; 2049];
                loop {
                    let received = tokio::select! {_=token.cancelled()=>break,r=ingress.recv_from(&mut incoming)=>r};
                    let Ok((n, from)) = received else { break };
                    if n > 2048 || !from.ip().is_loopback() {
                        continue;
                    }
                    *last.lock().unwrap() = Instant::now();
                    if !relays.contains_key(&from) {
                        if relays.len() >= 32 {
                            continue;
                        }
                        let Ok(relay) = crate::raw::bind_bridge().await else {
                            break;
                        };
                        if relay.connect(target).await.is_err() {
                            break;
                        }
                        let Ok(local) = relay.local_addr() else { break };
                        addresses.lock().unwrap().insert(local, peer);
                        let receiver = relay.clone();
                        let sender = ingress.clone();
                        let stop = token.clone();
                        let addresses = addresses.clone();
                        let last = last.clone();
                        tracker.spawn(async move {
                            let mut bytes = [0; 2049];
                            loop {
                                let r = tokio::select! {_=stop.cancelled()=>break,r=receiver.recv(&mut bytes)=>r};
                                match r {
                                    Ok(n) if n <= 2048 => {
                                        *last.lock().unwrap() = Instant::now();
                                        if sender.send_to(&bytes[..n], from).await.is_err() {
                                            break;
                                        }
                                    }
                                    _ => break,
                                }
                            }
                            addresses.lock().unwrap().remove(&local);
                        });
                        relays.insert(from, relay);
                    }
                    if relays[&from].send(&incoming[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
        workers.insert(
            peer,
            Worker {
                attachment: attachment.clone(),
                client,
                bridge,
                app: if client { proxy } else { None },
                stop,
                last,
                candidate_pipe: None,
                #[cfg(windows)]
                session,
            },
        );
        Ok(attachment)
    }
    pub async fn punch(
        &self,
        peer: SocketAddr,
        client: bool,
        greeting: &[u8],
        learning: bool,
    ) -> Result<()> {
        let attachment = self.prepare(peer, client, learning).await?;
        self.start_punch(peer, greeting, &attachment).await
    }

    pub(crate) async fn punch_registered(&self, peer: SocketAddr, client: bool, greeting: &[u8]) -> Result<()> {
        let attachment = self.prepare_burst(peer, client).await?;
        self.start_punch(peer, greeting, &attachment).await
    }

    pub(crate) async fn start_punch(&self, peer: SocketAddr, greeting: &[u8], attachment: &Attachment) -> Result<()> {
        attachment.start().await?;
        if !greeting.is_empty() {
            let workers = self.workers.lock().await;
            if let Some(app) = workers.get(&peer).and_then(|w| w.app.clone()) {
                app.send(greeting).await?;
            }
        }
        Ok(())
    }
    pub async fn client_pipe(
        &self,
        peer: SocketAddr,
        learning: bool,
        parent: &CancellationToken,
    ) -> Result<Pipe> {
        let attachment = self.prepare(peer, true, learning).await?;
        let socket = self.client_socket(peer, &attachment).await?;
        Ok(crate::raw::udp_pipe(socket, parent, &self.tracker))
    }
    pub(crate) async fn candidate_pipe(
        &self,
        peer: SocketAddr,
        guard: crate::raw::Firewall,
        learning: bool,
        parent: &CancellationToken, round: Uuid,
    ) -> Result<Pipe> {
        let attachment = self.prepare_worker(peer, true, learning, false, Some(round)).await?;
        self.leased_candidate_pipe(peer, attachment, Some(guard), parent).await
    }

    pub(crate) async fn member_candidate_pipe(
        &self,
        peer: SocketAddr,
        parent: &CancellationToken,
    ) -> Result<Pipe> {
        let attachment = self.prepare_burst(peer, true).await?;
        self.leased_candidate_pipe(peer, attachment, None, parent).await
    }

    pub(crate) async fn leased_candidate_pipe(
        &self,
        peer: SocketAddr,
        attachment: Arc<Attachment>,
        guard: Option<crate::raw::Firewall>,
        parent: &CancellationToken,
    ) -> Result<Pipe> {
        let socket = self.client_socket(peer, &attachment).await?;
        let mut workers = self.workers.lock().await;
        let worker = workers.get_mut(&peer)
            .filter(|worker| Arc::ptr_eq(&worker.attachment, &attachment))
            .context("原生准备已取消")?;
        ensure!(!worker.has_candidate_pipe(), "FakeTCP 对端已有正在使用的候选桥");
        let lease = attachment.cancel.clone().drop_guard();
        let pipe = crate::raw::udp_pipe(socket, parent, &self.tracker);
        let stop = pipe.cancel.clone();
        worker.candidate_pipe = Some(stop.clone());
        drop(workers);
        self.tracker.spawn(async move {
            let _guard = guard;
            let _lease = lease;
            stop.cancelled().await;
        });
        Ok(pipe)
    }
    async fn client_socket(
        &self,
        peer: SocketAddr,
        attachment: &Arc<Attachment>,
    ) -> Result<Arc<UdpSocket>> {
        attachment.start().await?;
        let bridge = self
            .workers
            .lock()
            .await
            .get(&peer)
            .filter(|worker| Arc::ptr_eq(&worker.attachment, attachment))
            .context("原生准备已取消")?
            .bridge;
        let socket = crate::raw::bind_bridge().await?;
        socket.connect(bridge).await?;
        Ok(socket)
    }
    pub(crate) async fn selected_candidate_peer(&self, announced: SocketAddr) -> SocketAddr {
        #[cfg(windows)]
        if let Some(worker) = self.workers.lock().await.get(&announced) {
            worker.session.freeze();
            return worker.session.peer();
        }
        announced
    }
    pub(crate) async fn retire_candidate(&self, peer: SocketAddr) -> Result<()> {
        self.retire_prepared(peer, None).await
    }

    pub(crate) async fn retire_prepared(&self, peer: SocketAddr, expected: Option<&Arc<Attachment>>) -> Result<()> {
        let mut workers = self.workers.lock().await;
        if expected.is_some_and(|expected| workers.get(&peer).is_none_or(|worker| !Arc::ptr_eq(&worker.attachment, expected))) {
            return Ok(());
        }
        let worker = workers.remove(&peer);
        drop(workers);
        if let Some(worker) = worker {
            worker.stop.cancel();
            worker.attachment.close().await?;
        }
        Ok(())
    }
    pub async fn freeze(&self, peer: SocketAddr) {
        #[cfg(windows)]
        for worker in self.workers.lock().await.values() {
            if worker.session.peer() == peer {
                worker.session.freeze();
            }
        }
        #[cfg(not(windows))]
        let _ = peer;
    }
    pub(crate) async fn finish(&self) {
        while let Err(error) = self.close().await {
            tracing::debug!(reason = %crate::logging::redact(&error.to_string()), "等待 FakeTCP 同源接收器退出");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    async fn close(&self) -> Result<()> {
        self.cancel.cancel();
        {
            let mut workers = self.workers.lock().await;
            let closing = workers.values().map(|worker| async move {
                worker.stop.cancel();
                worker.attachment.close().await
            });
            for result in futures_util::future::join_all(closing).await {
                result?;
            }
            workers.clear();
        }
        self.workers_tracker.close();
        self.workers_tracker.wait().await;
        self.rounds.lock().unwrap().flush(true);
        #[cfg(windows)]
        self.capture.close().await?;
        if let Some(observed) = self.observation.lock().await.take() {
            if let Ok(stream) = observed.stream.into_std() {
                let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
            }
        }
        Ok(())
    }
}
impl Drop for Mapping {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[cfg(target_os = "linux")]
fn linux_incoming(
    local: SocketAddr,
    peer_ip: Option<IpAddr>,
    stop: CancellationToken,
    tracker: &TaskTracker,
) -> Result<mpsc::Receiver<SocketAddr>> {
    use std::os::fd::AsRawFd;
    let ethertype = if local.is_ipv4() { libc::ETH_P_IP } else { libc::ETH_P_IPV6 };
    let socket = socket2::Socket::new(
        socket2::Domain::from(libc::AF_PACKET),
        socket2::Type::RAW,
        Some(socket2::Protocol::from(
            (ethertype as u16).to_be() as i32
        )),
    )?;
    socket.set_nonblocking(true)?;
    let (tx, rx) = mpsc::channel(16);
    tracker.spawn_blocking(move || {
        let mut bytes = vec![0u8; 65549];
        while !stop.is_cancelled() {
            let mut poll = libc::pollfd {
                fd: socket.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            if unsafe { libc::poll(&mut poll, 1, 100) } <= 0 {
                continue;
            }
            let n = unsafe {
                libc::recv(
                    socket.as_raw_fd(),
                    bytes.as_mut_ptr().cast(),
                    bytes.len(),
                    0,
                )
            };
            if n < 54 {
                continue;
            }
            let n = n as usize;
            let ip = if bytes[12..14] == [0x81, 0] || bytes[12..14] == [0x88, 0xa8] {
                18
            } else {
                14
            };
            if n < ip + 40 {
                continue;
            }
            let p = &bytes[ip..n];
            let (at, total, origin, destination) = match (p[0] >> 4, local.ip()) {
                (4, std::net::IpAddr::V4(_)) if p[9] == 6 && u16::from_be_bytes([p[6], p[7]]) & 0x3fff == 0 => {
                    let origin = std::net::Ipv4Addr::new(p[12], p[13], p[14], p[15]);
                    let destination = std::net::Ipv4Addr::new(p[16], p[17], p[18], p[19]);
                    ((p[0] & 15) as usize * 4, u16::from_be_bytes([p[2], p[3]]) as usize, origin.into(), destination.into())
                }
                (6, std::net::IpAddr::V6(_)) if p[6] == 6 => {
                    let origin = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&p[8..24]).unwrap());
                    let destination = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&p[24..40]).unwrap());
                    (40, 40 + u16::from_be_bytes([p[4], p[5]]) as usize, origin.into(), destination.into())
                }
                _ => continue,
            };
            if at < 20 || p.len() < at + 20 {
                continue;
            }
            let header = (p[at + 12] >> 4) as usize * 4;
            if header < 20
                || p.len() < at + header
                || p[at + 13] != 2
                || total != at + header
                || peer_ip.is_some_and(|ip| origin != ip || p[at + 8..at + 12] != [0; 4])
            {
                continue;
            }
            let target = SocketAddr::new(
                destination,
                u16::from_be_bytes([p[at + 2], p[at + 3]]),
            );
            if target != local {
                continue;
            }
            let source = SocketAddr::new(
                origin,
                u16::from_be_bytes([p[at], p[at + 1]]),
            );
            if source.port() != 0 {
                let _ = tx.try_send(source);
            }
        }
    });
    Ok(rx)
}
