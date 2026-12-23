//! A minimum, userspace TCP based datagram stack
//!
//! # Overview
//!
//! `fake-tcp` is a reusable library that implements a minimum TCP stack in
//! user space using the Tun interface. It allows programs to send datagrams
//! as if they are part of a TCP connection. `fake-tcp` has been tested to
//! be able to pass through a variety of NAT and stateful firewalls while
//! fully preserves certain desirable behavior such as out of order delivery
//! and no congestion/flow controls.
//!
//! # Core Concepts
//!
//! The core of the `fake-tcp` crate compose of two structures. [`Stack`] and
//! [`Socket`].
//!
//! ## [`Stack`]
//!
//! [`Stack`] represents a virtual TCP stack that operates at
//! Layer 3. It is responsible for:
//!
//! * TCP active and passive open and handshake
//! * `RST` handling
//! * Interact with the Tun interface at Layer 3
//! * Distribute incoming datagrams to corresponding [`Socket`]
//!
//! ## [`Socket`]
//!
//! [`Socket`] represents a TCP connection. It registers the identifying
//! tuple `(src_ip, src_port, dest_ip, dest_port)` inside the [`Stack`] so
//! so that incoming packets can be distributed to the right [`Socket`] with
//! using a channel. It is also what the client should use for
//! sending/receiving datagrams.
//!
//! # Examples
//!
//! Please see [`client.rs`](https://github.com/dndx/phantun/blob/main/phantun/src/bin/client.rs)
//! and [`server.rs`](https://github.com/dndx/phantun/blob/main/phantun/src/bin/server.rs) files
//! from the `phantun` crate for how to use this library in client/server mode, respectively.

#![cfg_attr(feature = "benchmark", feature(test))]

pub mod datagram;
pub mod packet;
pub mod tun;

#[cfg(test)]
mod regression;

use bytes::{Bytes, BytesMut};
use log::{error, info, trace, warn};
use packet::*;
use pnet_packet::{Packet, tcp};
use rand::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{
    Arc, RwLock,
    atomic::{AtomicU32, Ordering},
};
use tokio::sync::broadcast;
use tokio::sync::{mpsc, watch};
use tokio::time;
use tun::TunDevice;

const TIMEOUT: time::Duration = time::Duration::from_secs(1);
const RETRIES: usize = 6;
const MPMC_BUFFER_LEN: usize = 512;
const MPSC_BUFFER_LEN: usize = 128;
const MAX_UNACKED_LEN: u32 = 128 * 1024 * 1024; // 128MB
const MAX_CONNECTIONS: usize = 64;
const MAX_CONNECTIONS_PER_IP: usize = 32;
const MAX_CANDIDATE_CONNECTIONS: usize = 512;
const MAX_QUIET_TUPLES: usize = 512;
const PROBE_DEADLINE: time::Duration = time::Duration::from_secs(8);

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
struct AddrTuple {
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
}

impl AddrTuple {
    fn new(local_addr: SocketAddr, remote_addr: SocketAddr) -> AddrTuple {
        AddrTuple {
            local_addr,
            remote_addr,
        }
    }
}

struct Shared {
    ct: bool,
    tuples: RwLock<Tuples>,
    listening: RwLock<HashSet<u16>>,
    tun: Vec<Arc<dyn TunDevice>>,
    ready: mpsc::Sender<Socket>,
    tuples_purge: broadcast::Sender<AddrTuple>,
    failure: watch::Sender<Option<String>>,
}

#[derive(Default)]
struct Tuples {
    active: HashMap<AddrTuple, flume::Sender<Bytes>>,
    passive: HashSet<AddrTuple>,
    quiet: HashMap<AddrTuple, time::Instant>,
}

impl Tuples {
    fn insert(&mut self, tuple: AddrTuple, incoming: flume::Sender<Bytes>) {
        self.quiet.remove(&tuple);
        assert!(self.active.insert(tuple, incoming).is_none());
    }

    fn quiet_for_delayed_packets(&mut self, tuple: AddrTuple) {
        let now = time::Instant::now();
        self.quiet.retain(|_, until| *until > now);
        if self.quiet.len() >= MAX_QUIET_TUPLES
            && let Some(oldest) = self.quiet.iter().min_by_key(|(_, until)| *until).map(|(key, _)| key.clone())
        {
            self.quiet.remove(&oldest);
        }
        self.quiet.insert(tuple, now + PROBE_DEADLINE);
    }
}

pub struct Stack {
    shared: Arc<Shared>,
    local_ip: Ipv4Addr,
    local_ip6: Option<Ipv6Addr>,
    ready: mpsc::Receiver<Socket>,
}

pub enum State {
    Idle,
    SynSent,
    SynReceived,
    Established,
}

fn advance_edge(edge: &AtomicU32, next: u32) -> bool {
    edge.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |previous| {
        (next.wrapping_sub(previous) as i32 > 0).then_some(next)
    }).is_ok()
}

#[test]
fn ct_ack_never_rewinds_across_gaps_or_wrap() {
    let edge = AtomicU32::new(u32::MAX - 30);
    assert!(advance_edge(&edge, 128));
    assert!(!advance_edge(&edge, u32::MAX - 5));
    assert!(!advance_edge(&edge, 128));
    assert_eq!(edge.load(Ordering::Relaxed), 128);
    assert!(advance_edge(&edge, 180));
}

pub struct Socket {
    shared: Arc<Shared>,
    tun: Arc<dyn TunDevice>,
    incoming: flume::Receiver<Bytes>,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    seq: AtomicU32,
    ack: AtomicU32,
    last_ack: AtomicU32,
    state: State,
    handshake_ack: u32,
    handshake_seq: u32,
    registered: bool,
    quiet_on_drop: bool,
}

/// A socket that represents a unique TCP connection between a server and client.
///
/// The `Socket` object itself satisfies `Sync` and `Send`, which means it can
/// be safely called within an async future.
///
/// To close a TCP connection that is no longer needed, simply drop this object
/// out of scope.
impl Socket {
    pub fn remote_addr(&self)->SocketAddr {self.remote_addr}

    fn new(
        shared: Arc<Shared>,
        tun: Arc<dyn TunDevice>,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        ack: Option<u32>,
        state: State,
    ) -> (Socket, flume::Sender<Bytes>) {
        let (incoming_tx, incoming_rx) = flume::bounded(MPMC_BUFFER_LEN);
        // Legacy Phantun listeners require zero. CT has an independent
        // listener and a fresh sequence space on every tuple incarnation.
        let isn = if shared.ct { rand::random::<u32>().max(1) } else { 0 };

        (
            Socket {
                shared,
                tun,
                incoming: incoming_rx,
                local_addr,
                remote_addr,
                seq: AtomicU32::new(isn),
                handshake_seq: isn.wrapping_add(1),
                ack: AtomicU32::new(ack.unwrap_or(0)),
                last_ack: AtomicU32::new(ack.unwrap_or(0)),
                state,
                handshake_ack: ack.unwrap_or(0),
                registered: true,
                quiet_on_drop: false,
            },
            incoming_tx,
        )
    }

    fn build_tcp_packet(&self, flags: u8, payload: Option<&[u8]>) -> Bytes {
        self.build_tcp_packet_with_ttl(flags, payload, None)
    }

    fn build_tcp_packet_with_ttl(&self, flags: u8, payload: Option<&[u8]>, opening_ttl: Option<u8>) -> Bytes {
        let ack = self.ack.load(Ordering::Relaxed);
        self.last_ack.store(ack, Ordering::Relaxed);

        packet::build_tcp_packet_with_ttl(
            self.local_addr,
            self.remote_addr,
            self.seq.load(Ordering::Relaxed),
            ack,
            flags,
            payload,
            opening_ttl,
        )
    }

    /// Sends a datagram to the other end.
    ///
    /// This method takes `&self`, and it can be called safely by multiple threads
    /// at the same time.
    ///
    /// A return of `None` means the Tun socket returned an error
    /// and this socket must be closed.
    pub async fn send(&self, payload: &[u8]) -> Option<()> {
        let overhead = if self.local_addr.is_ipv4() { 40 } else { 60 };
        if payload.len() > MAX_PACKET_LEN - overhead {
            return None;
        }
        match self.state {
            State::Established => {
                let mut flags = tcp::TcpFlags::ACK;
                if (self.shared.ct || self.local_addr.is_ipv6()) && !payload.is_empty() {
                    // CT and IPv6 segments carry separate datagram records.
                    // Flush it at the receive offload boundary.
                    flags |= tcp::TcpFlags::PSH;
                }
                let buf = self.build_tcp_packet(flags, Some(payload));
                self.seq.fetch_add(payload.len() as u32, Ordering::Relaxed);
                self.tun.send(&buf).await.ok().and(Some(()))
            }
            _ => unreachable!(),
        }
    }

    /// Attempt to receive a datagram from the other end.
    ///
    /// This method takes `&self`, and it can be called safely by multiple threads
    /// at the same time.
    ///
    /// A return of `None` means the TCP connection is broken
    /// and this socket must be closed.
    pub async fn recv(&self, buf: &mut [u8]) -> Option<usize> {
        match self.state {
            State::Established => {
                self.incoming.recv_async().await.ok().and_then(|raw_buf| {
                    let (_, tcp_packet) = parse_ip_packet(&raw_buf)?;

                    if (tcp_packet.get_flags() & tcp::TcpFlags::RST) != 0 {
                        // A delayed reset from a previous use of this tuple must
                        // not retire a newly established session.
                        if tcp_packet.get_sequence() != self.ack.load(Ordering::Relaxed) {
                            return Some(0);
                        }
                        info!("Connection {} reset by peer", self);
                        return None;
                    }

                    if tcp_packet.get_flags() & tcp::TcpFlags::SYN != 0 {
                        if tcp_packet.get_flags() & tcp::TcpFlags::ACK != 0
                            && tcp_packet.get_sequence().wrapping_add(1) == self.handshake_ack {
                            let ack = build_tcp_packet(self.local_addr,self.remote_addr,self.handshake_seq,self.handshake_ack,tcp::TcpFlags::ACK,None);
                            let _ = self.tun.try_send(&ack);
                        }
                        return Some(0);
                    }
                    let payload = tcp_packet.payload();
                    if payload.len() > buf.len() {
                        return Some(0);
                    }

                    let new_ack = tcp_packet.get_sequence().wrapping_add(payload.len() as u32);
                    let last_ask = self.last_ack.load(Ordering::Relaxed);
                    let ack_due = if self.shared.ct {
                        // Retire a gap without reassembly. Late datagrams are
                        // still handed to the parent's authenticated PN window.
                        !payload.is_empty() && advance_edge(&self.ack, new_ack)
                            && new_ack.wrapping_sub(last_ask) >= 32 * 1024
                    } else {
                        self.ack.store(new_ack, Ordering::Relaxed);
                        new_ack.wrapping_sub(last_ask) > MAX_UNACKED_LEN
                    };
                    if ack_due {
                        let buf = self.build_tcp_packet(tcp::TcpFlags::ACK, None);
                        if let Err(e) = self.tun.try_send(&buf) {
                            // This should not really happen as we have not sent anything for
                            // quite some time...
                            info!("Connection {} unable to send idling ACK back: {}", self, e)
                        }
                    }

                    buf[..payload.len()].copy_from_slice(payload);

                    Some(payload.len())
                })
            }
            _ => unreachable!(),
        }
    }

    async fn accept(mut self) {
        for _ in 0..RETRIES {
            match self.state {
                State::Idle => {
                    let buf = self.build_tcp_packet(tcp::TcpFlags::SYN | tcp::TcpFlags::ACK, None);
                    // ACK set by constructor
                    if let Err(error) = self.tun.send(&buf).await {
                        warn!("Unable to send SYN+ACK: {}", error);
                        return;
                    }
                    self.state = State::SynReceived;
                    info!("Sent SYN + ACK to client");
                }
                State::SynReceived => {
                    let res = time::timeout(TIMEOUT, self.incoming.recv_async()).await;
                    if let Ok(buf) = res {
                        let Ok(buf) = buf else {
                            return;
                        };
                        let Some((_, tcp_packet)) = parse_ip_packet(&buf) else {
                            continue;
                        };

                        if (tcp_packet.get_flags() & tcp::TcpFlags::RST) != 0 {
                            return;
                        }

                        if tcp_packet.get_flags() == tcp::TcpFlags::ACK
                            && tcp_packet.get_acknowledgement()
                                == self.seq.load(Ordering::Relaxed).wrapping_add(1)
                        {
                            // found our ACK
                            self.seq.fetch_add(1, Ordering::Relaxed);
                            self.state = State::Established;

                            info!("Connection from {:?} established", self.remote_addr);
                            let ready = self.shared.ready.clone();
                            if let Err(e) = ready.send(self).await {
                                error!("Unable to send accepted socket to ready queue: {}", e);
                            }
                            return;
                        }
                    } else {
                        info!("Waiting for client ACK timed out");
                        self.state = State::Idle;
                    }
                }
                _ => unreachable!(),
            }
        }
    }

    async fn connect(
        &mut self,
        options: HandshakeOptions,
        mut observe: impl FnMut(HandshakeObservation),
    ) -> Option<()> {
        // Keep the original ISN across crossed SYNs and retransmissions. Both
        // ends may actively open the tuple while retaining their own wire.
        let step_timeout = options
            .retry_interval_ms
            .or_else(|| (options.max_syn_attempts == Some(1)).then_some(options.timeout_ms).flatten())
            .map(time::Duration::from_millis)
            .unwrap_or(TIMEOUT);
        let mut attempts = 0;
        let mut syn_ack_attempts = 0;
        loop {
            let crossed = matches!(self.state, State::SynReceived);
            let (attempt, limit) = match options.max_syn_attempts {
                Some(_) if crossed => (&mut syn_ack_attempts, RETRIES),
                Some(limit) => (&mut attempts, usize::from(limit)),
                None => (&mut attempts, RETRIES),
            };
            if *attempt >= limit {
                return None;
            }
            *attempt += 1;
            let flags = if crossed {
                tcp::TcpFlags::SYN | tcp::TcpFlags::ACK
            } else { self.state = State::SynSent; tcp::TcpFlags::SYN };
            let opening_ttl = if !crossed && *attempt == 1 { options.opening_ttl } else { None };
            self.tun.send(&self.build_tcp_packet_with_ttl(flags, None, opening_ttl)).await.ok()?;
            if *attempt == 1 && !crossed {
                observe(HandshakeObservation::FirstSyn);
            }
            let buf = match time::timeout(step_timeout, self.incoming.recv_async()).await {
                Ok(Ok(buf)) => buf,
                Ok(Err(_)) => return None,
                Err(_) => {
                    if *attempt == limit { observe(HandshakeObservation::Timeout); }
                    continue;
                }
            };
            let Some((_, packet)) = parse_ip_packet(&buf) else { continue; };
            let flags = packet.get_flags();
            observe(if flags & tcp::TcpFlags::RST != 0 { HandshakeObservation::Reset } else { HandshakeObservation::Response });
            if flags & (tcp::TcpFlags::RST | tcp::TcpFlags::FIN) != 0 { return None; }
            let expected = self.seq.load(Ordering::Relaxed).wrapping_add(1);
            if flags == tcp::TcpFlags::SYN {
                self.ack.store(packet.get_sequence().wrapping_add(1), Ordering::Relaxed);
                self.state = State::SynReceived;
                continue;
            }
            let synack = flags == (tcp::TcpFlags::SYN | tcp::TcpFlags::ACK);
            let crossed_ack = matches!(self.state, State::SynReceived) && flags == tcp::TcpFlags::ACK
                && packet.get_sequence() == self.ack.load(Ordering::Relaxed);
            if packet.get_acknowledgement() != expected || !(synack || crossed_ack) { continue; }
            if synack {
                if matches!(self.state, State::SynReceived) && packet.get_sequence().wrapping_add(1) != self.ack.load(Ordering::Relaxed) { continue; }
                self.ack.store(packet.get_sequence().wrapping_add(1), Ordering::Relaxed);
            }
            self.seq.store(expected, Ordering::Relaxed);
            self.handshake_ack = self.ack.load(Ordering::Relaxed);
            self.tun.send(&self.build_tcp_packet(tcp::TcpFlags::ACK, None)).await.ok()?;
            self.state = State::Established;
            return Some(());
        }
    }

    fn release(&mut self, quiet: bool) -> bool {
        if !std::mem::replace(&mut self.registered, false) {
            return false;
        }
        let tuple = AddrTuple::new(self.local_addr, self.remote_addr);
        {
            let mut tuples = self.shared.tuples.write().unwrap();
            assert!(tuples.active.remove(&tuple).is_some());
            tuples.passive.remove(&tuple);
            if quiet && !matches!(self.state, State::Idle) {
                // Retire the active slot immediately and ignore delayed packets
                // from this handshake until an explicit new open or expiry.
                tuples.quiet_for_delayed_packets(tuple.clone());
            }
        }
        let _ = self.shared.tuples_purge.send(tuple);

        let sent_reset = !quiet && {
            let buf = build_tcp_packet(
                self.local_addr,
                self.remote_addr,
                self.seq.load(Ordering::Relaxed),
                0,
                tcp::TcpFlags::RST,
                None,
            );
            self.tun.try_send(&buf).inspect_err(|e| {
                warn!("Unable to send RST to remote end: {}", e);
            }).is_ok()
        };
        info!("Fake TCP connection to {} closed", self);
        sent_reset
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        self.release(self.quiet_on_drop);
    }
}

impl fmt::Display for Socket {
    /// User-friendly string representation of the socket
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "(Fake TCP connection from {} to {})",
            self.local_addr, self.remote_addr
        )
    }
}

/// A userspace TCP state machine
impl Stack {
    /// Create a new stack, `tun` is an array of [`TunDevice`](tun::TunDevice).
    pub fn new(
        tun: Vec<Arc<dyn TunDevice>>,
        local_ip: Ipv4Addr,
        local_ip6: Option<Ipv6Addr>,
    ) -> Stack {
        Self::with_datagrams(tun, local_ip, local_ip6, false)
    }

    pub fn with_datagrams(
        tun: Vec<Arc<dyn TunDevice>>,
        local_ip: Ipv4Addr,
        local_ip6: Option<Ipv6Addr>,
        ct: bool,
    ) -> Stack {
        let (ready_tx, ready_rx) = mpsc::channel(MPSC_BUFFER_LEN);
        let (tuples_purge_tx, _tuples_purge_rx) = broadcast::channel(1024);
        let (failure, _) = watch::channel(None);
        let shared = Arc::new(Shared {
            ct,
            tuples: RwLock::new(Tuples::default()),
            tun: tun.clone(),
            listening: RwLock::new(HashSet::new()),
            ready: ready_tx,
            tuples_purge: tuples_purge_tx.clone(),
            failure,
        });

        for t in tun {
            tokio::spawn(Stack::reader_task(
                t,
                shared.clone(),
                tuples_purge_tx.subscribe(),
            ));
        }

        Stack {
            shared,
            local_ip,
            local_ip6,
            ready: ready_rx,
        }
    }

    /// A lost capture device is fatal to this carrier, not a silent listener.
    pub fn failures(&self) -> watch::Receiver<Option<String>> {
        self.shared.failure.subscribe()
    }

    /// Listens for incoming connections on the given `port`.
    pub fn listen(&mut self, port: u16) {
        assert!(self.shared.listening.write().unwrap().insert(port));
    }

    /// Accepts an incoming connection.
    pub async fn accept(&mut self) -> Socket {
        self.ready.recv().await.unwrap()
    }

    /// Connects to the remote end. `None` returned means
    /// the connection attempt failed.
    pub async fn connect(&mut self, addr: SocketAddr) -> Option<Socket> {
        let mut rng = SmallRng::from_os_rng();
        for local_port in rng.random_range(32768..=60999)..=60999 {
            let local_addr = SocketAddr::new(
                if addr.is_ipv4() {
                    IpAddr::V4(self.local_ip)
                } else {
                    IpAddr::V6(self.local_ip6.expect("IPv6 local address undefined"))
                },
                local_port,
            );
            let tuple = AddrTuple::new(local_addr, addr);
            let mut sock;

            {
                let mut tuples = self.shared.tuples.write().unwrap();
                if tuples.active.contains_key(&tuple) {
                    trace!(
                        "Fake TCP connection to {}, local port number {} already in use, trying another one",
                        addr, local_port
                    );
                    continue;
                }

                let incoming;
                (sock, incoming) = Socket::new(
                    self.shared.clone(),
                    self.shared.tun.choose(&mut rng).unwrap().clone(),
                    local_addr,
                    addr,
                    None,
                    State::Idle,
                );

                tuples.insert(tuple, incoming);
            }

            return sock.connect(HandshakeOptions::default(), |_| {}).await.map(|_| sock);
        }

        error!(
            "Fake TCP connection to {} failed, emphemeral port number exhausted",
            addr
        );
        None
    }

    /// Connect using the source port held exclusively by the ConWU parent.
    /// This never allocates a second kernel TCP socket or changes a NAT helper.
    pub fn connector(&self) -> Connector {
        Connector {
            shared: self.shared.clone(),
            local_ip: self.local_ip,
            local_ip6: self.local_ip6,
        }
    }
    pub async fn connect_from(&self, addr: SocketAddr, port: u16) -> Option<Socket> {
        self.connector().connect_from(addr,port).await
    }

    async fn reader_task(
        tun: Arc<dyn TunDevice>,
        shared: Arc<Shared>,
        mut tuples_purge: broadcast::Receiver<AddrTuple>,
    ) {
        let mut tuples: HashMap<AddrTuple, flume::Sender<Bytes>> = HashMap::new();

        loop {
            let mut buf = BytesMut::zeroed(MAX_PACKET_LEN);

            tokio::select! {
                size = tun.recv(&mut buf) => {
                    let size = match size {
                        Ok(size) => size,
                        Err(error) => {
                            shared.failure.send_replace(Some(error.to_string()));
                            return;
                        },
                    };
                    buf.truncate(size);
                    let buf = buf.freeze();

                    match parse_ip_packet(&buf) {
                        Some((ip_packet, tcp_packet)) => {
                            let local_addr =
                                SocketAddr::new(ip_packet.get_destination(), tcp_packet.get_destination());
                            let remote_addr = SocketAddr::new(ip_packet.get_source(), tcp_packet.get_source());

                            let tuple = AddrTuple::new(local_addr, remote_addr);
                            if let Some(c) = tuples.get(&tuple) {
                                // This is a datagram carrier. A stalled peer
                                // must not block capture for every other peer.
                                let _ = c.try_send(buf);
                                continue;
                            } else {
                                trace!("Cache miss, checking the shared tuples table for connection");
                                let sender = {
                                    let tuples = shared.tuples.read().unwrap();
                                    if tuples.quiet.get(&tuple).is_some_and(|until| *until > time::Instant::now()) {
                                        continue;
                                    }
                                    tuples.active.get(&tuple).cloned()
                                };

                                if let Some(c) = sender {
                                    trace!("Storing connection information into local tuples");
                                    tuples.insert(tuple, c.clone());
                                    // Closing a peer can race this lookup.
                                    let _ = c.try_send(buf);
                                    continue;
                                }
                            }

                            if tcp_packet.get_flags() == tcp::TcpFlags::SYN
                                && shared
                                    .listening
                                    .read()
                                    .unwrap()
                                    .contains(&tcp_packet.get_destination())
                            {
                                // SYN seen on listening socket
                                if (tcp_packet.get_sequence() != 0) == shared.ct && tcp_packet.payload().is_empty() {
                                    let mut tuples = shared.tuples.write().unwrap();
                                    // Locally scheduled active opens have their own bounded pool.
                                    // They cannot consume the listener's admission quota.
                                    if tuples.passive.len() >= MAX_CONNECTIONS
                                        || tuples.passive.iter().filter(|t| t.remote_addr.ip() == remote_addr.ip()).count() >= MAX_CONNECTIONS_PER_IP
                                        || tuples.active.contains_key(&tuple)
                                        || tuples.quiet.get(&tuple).is_some_and(|until| *until > time::Instant::now()) {
                                        continue;
                                    }
                                    let (sock, incoming) = Socket::new(
                                        shared.clone(),
                                        tun.clone(),
                                        local_addr,
                                        remote_addr,
                                        Some(tcp_packet.get_sequence().wrapping_add(1)),
                                        State::Idle,
                                    );
                                    tuples.passive.insert(tuple.clone());
                                    tuples.insert(tuple, incoming);
                                    drop(tuples);
                                    tokio::spawn(sock.accept());
                                } else {
                                    trace!("Bad TCP SYN packet from {}, sending RST", remote_addr);
                                    let buf = build_tcp_packet(
                                        local_addr,
                                        remote_addr,
                                        0,
                                        tcp_packet.get_sequence().wrapping_add(tcp_packet.payload().len() as u32).wrapping_add(1),
                                        tcp::TcpFlags::RST | tcp::TcpFlags::ACK,
                                        None,
                                    );
                                    let _ = shared.tun[0].try_send(&buf);
                                }
                            } else if (tcp_packet.get_flags() & tcp::TcpFlags::RST) == 0 {
                                info!("Unknown TCP packet from {}, sending RST", remote_addr);
                                let buf = build_tcp_packet(
                                    local_addr,
                                    remote_addr,
                                    tcp_packet.get_acknowledgement(),
                                    tcp_packet.get_sequence().wrapping_add(tcp_packet.payload().len() as u32),
                                    tcp::TcpFlags::RST | tcp::TcpFlags::ACK,
                                    None,
                                );
                                let _ = shared.tun[0].try_send(&buf);
                            }
                        }
                        None => {
                            continue;
                        }
                    }
                },
                tuple = tuples_purge.recv() => {
                    match tuple {
                        Ok(tuple) => { tuples.remove(&tuple); },
                        // Several network exits may exceed the broadcast ring.
                        // The shared map remains authoritative; rebuild caches.
                        Err(broadcast::error::RecvError::Lagged(_)) => tuples.clear(),
                        Err(broadcast::error::RecvError::Closed) => return,
                    }
                }
            }
        }
    }
}

/// Active opens can run alongside the listener without borrowing its accept queue.
pub enum HandshakeObservation {
    FirstSyn,
    Response,
    Reset,
    ResetSent,
    Timeout,
    Cancelled,
}

#[derive(Clone, Copy, Default)]
pub struct HandshakeOptions {
    pub max_syn_attempts: Option<u8>,
    pub suppress_timeout_rst: bool,
    pub timeout_ms: Option<u64>,
    pub retry_interval_ms: Option<u64>,
    pub candidate_capacity: Option<usize>,
    pub opening_ttl: Option<u8>,
}

impl HandshakeOptions {
    /// The overall deadline for one candidate, including any retransmissions.
    pub fn deadline(&self) -> Option<time::Duration> {
        match self.timeout_ms {
            None => Some(PROBE_DEADLINE),
            Some(timeout @ 1..=10_000) => Some(time::Duration::from_millis(timeout)),
            Some(_) => None,
        }
    }
}

#[derive(Clone)]
pub struct Connector {
    shared: Arc<Shared>,
    local_ip: Ipv4Addr,
    local_ip6: Option<Ipv6Addr>,
}
impl Connector {
    /// An incoming handshake owns this tuple until the listener accepts it or it expires.
    pub fn has_passive_tuple(&self, local: SocketAddr, remote: SocketAddr) -> bool {
        self.shared.tuples.read().unwrap().passive.contains(&AddrTuple::new(local, remote))
    }

    pub async fn connect_from(&self, addr: SocketAddr, port: u16) -> Option<Socket> {
        self.connect_reporting_syn(addr, port, || {}).await
    }

    pub async fn connect_reporting_syn(
        &self, addr: SocketAddr, port: u16, on_syn: impl FnOnce(),
    ) -> Option<Socket> {
        self.connect_observed(addr, port, on_syn, |_| {}).await
    }

    pub async fn connect_observed(
        &self, addr: SocketAddr, port: u16, on_syn: impl FnOnce(), mut observe: impl FnMut(HandshakeObservation),
    ) -> Option<Socket> {
        let mut socket = self.open(addr, port)?;
        let mut on_syn = Some(on_syn);
        socket.connect(HandshakeOptions::default(), |observation| match observation {
            HandshakeObservation::FirstSyn => {
                if let Some(report) = on_syn.take() {
                    report();
                }
            }
            observation => observe(observation),
        }).await.map(|_| socket)
    }

    pub async fn connect_candidate(
        &self,
        addr: SocketAddr,
        port: u16,
        options: HandshakeOptions,
        cancelled: impl Future<Output = ()>,
        mut observe: impl FnMut(HandshakeObservation),
    ) -> Option<Socket> {
        if options.max_syn_attempts == Some(0) {
            return None;
        }
        let deadline = options.deadline()?;
        let limit = options
            .candidate_capacity
            .unwrap_or(MAX_CONNECTIONS)
            .min(MAX_CANDIDATE_CONNECTIONS);
        let mut socket = self.open_with_limit(addr, port, limit)?;
        // A sibling can win while this future is suspended in connect. Dropping
        // the unfinished candidate must obey the same reset policy as cancellation.
        socket.quiet_on_drop = options.suppress_timeout_rst;
        let mut timed_out = false;
        let opened = tokio::select! {
            biased;
            () = cancelled => {
                socket.release(true);
                observe(HandshakeObservation::Cancelled);
                return None;
            }
            result = time::timeout(deadline, socket.connect(options, |observation| {
                timed_out |= matches!(observation, HandshakeObservation::Timeout);
                observe(observation);
            })) => result,
        };
        match opened {
            Ok(Some(())) => {
                socket.quiet_on_drop = false;
                return Some(socket);
            }
            Ok(None) => {}
            Err(_) => {
                timed_out = true;
                observe(HandshakeObservation::Timeout);
            }
        }
        if socket.release(timed_out && options.suppress_timeout_rst) {
            observe(HandshakeObservation::ResetSent);
        }
        None
    }

    fn open(&self, addr: SocketAddr, port: u16) -> Option<Socket> {
        self.open_with_limit(addr, port, MAX_CONNECTIONS)
    }

    fn open_with_limit(&self, addr: SocketAddr, port: u16, limit: usize) -> Option<Socket> {
        if port == 0 {
            return None;
        }
        let ip = if addr.is_ipv4() {
            IpAddr::V4(self.local_ip)
        } else {
            IpAddr::V6(self.local_ip6?)
        };
        let local = SocketAddr::new(ip, port);
        let tuple = AddrTuple::new(local, addr);
        let mut tuples = self.shared.tuples.write().unwrap();
        if tuples.active.len() >= limit || tuples.active.contains_key(&tuple) {
            return None;
        }
        let (socket, incoming) = Socket::new(
            self.shared.clone(),
            self.shared.tun[0].clone(),
            local,
            addr,
            None,
            State::Idle,
        );
        tuples.insert(tuple, incoming);
        Some(socket)
    }
}
