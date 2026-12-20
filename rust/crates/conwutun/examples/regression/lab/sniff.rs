//! An opt-in WinDivert check on two fresh loopback sockets. It never
//! impersonates another endpoint and is not a CT data transport.
use super::*;

/// Send distinct D records in each direction. The payload is
/// consumed only from the connected TCP stream, never from WinDivert.
#[cfg(windows)]
fn exchange(
    c: &mut std::net::TcpStream,
    s: &mut std::net::TcpStream,
    profile: Option<Profile>,
    v6: bool,
) -> Result<[Vec<u8>; 2]> {
    use conwutun::engine::{Five, checksum};
    use std::io::Read;
    let mut pair = profile.map(Pair::lab).transpose()?;
    let mut sent = [Vec::new(), Vec::new()];
    for (i, output) in sent.iter_mut().enumerate() {
        let mut ip = [0u8; 1280];
        bench::packet(
            Unit {
                class: Class::Video,
                index: 1,
                part: 0,
                born: 100,
            },
            i as u64,
            &mut ip,
        );
        ip[2..4].copy_from_slice(&1280u16.to_be_bytes());
        ip[24..26].copy_from_slice(&1260u16.to_be_bytes());
        ip[10..12].fill(0);
        let sum = checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&sum.to_be_bytes());
        Five::parse(&ip)?;
        let p = Packet {
            kind: Kind::Data,
            class: Class::Video,
            flow: 3,
            seq: 0,
            tick: 1,
            body: &ip,
        };
        if let Some(ref mut pair) = pair {
            let mut raw = [0u8; BUFFER];
            ensure!(pair.ends[i].set_budget(1500, v6)? == 1280);
            let n = pair.ends[i].seal(p, &mut raw)?;
            ensure!(n == 1280 + pair.ready.profile().ct_cost());
            output.extend_from_slice(&raw[..n]);
        } else {
            output.resize(97, 0x5a);
        }
        let (from, to) = if i == 0 {
            (&mut *c, &mut *s)
        } else {
            (&mut *s, &mut *c)
        };
        from.write_all(output)?;
        let mut read = vec![0; output.len()];
        to.read_exact(&mut read)?;
        ensure!(read == *output);
        if let Some(ref mut pair) = pair {
            let mut seen = false;
            pair.ends[1 - i].receive(&read, |q| {
                ensure!(!seen && q == p);
                seen = true;
                Ok(())
            })?;
            ensure!(seen);
        }
    }
    Ok(sent)
}

#[cfg(windows)]
fn one(dir: &mut Table, lib: &Path, v6: bool, profile: Option<Profile>) -> Result<()> {
    use conwutun::audit::{ACK, FIN, Observed, RST, SYN, Tracking};
    use socket2::{Domain, Protocol, Socket, Type};
    use std::{
        io::Read,
        net::{Shutdown, TcpListener, TcpStream},
    };
    let addr = if v6 { "[::1]:0" } else { "127.0.0.1:0" };
    let listener = TcpListener::bind(addr)?;
    let target = listener.local_addr()?;
    let client = Socket::new(
        Domain::for_address(target),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    client.bind(&addr.parse::<std::net::SocketAddr>()?.into())?;
    let source = client
        .local_addr()?
        .as_socket()
        .context("fixture address")?;
    let observer = conwutun_platform::LocalCapture::open(lib, source, target)?;
    let timeout = Duration::from_secs(2);
    client.connect_timeout(&target.into(), timeout)?;
    let mut c: TcpStream = client.into();
    let (mut s, who) = listener.accept()?;
    ensure!(who == source);
    for stream in [&c, &s] {
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        stream.set_nodelay(true)?;
    }
    let sent = exchange(&mut c, &mut s, profile, v6)?;
    let mut buf = [0u8; 16];
    c.shutdown(Shutdown::Write)?;
    ensure!(s.read(&mut buf)? == 0);
    s.shutdown(Shutdown::Write)?;
    ensure!(c.read(&mut buf)? == 0);
    std::thread::sleep(Duration::from_millis(50));
    let mut stat = [0usize; 12];
    let mut trace = Tracking::default();
    // Replay in observation order, one synthetic tick per packet. Do not
    // refresh the strict table with checksum-offloaded IPv4 headers.
    let mut table = conwutun::audit::TraceTable::new(1, 256, 256)?;
    let mut checked = None;
    let mut invalid_table = false;
    let mut sums = [0usize; 5];
    let mut matched = [0usize; 2];
    let mut largest = 0;
    let mut segments = 0;
    let mut in_order = true;
    observer.drain(|ip, ip_flag, tcp_flag| {
        stat[0] += 1;
        let Ok(p) = Observed::inspect(ip) else {
            stat[1] += 1;
            return;
        };
        if (p.src, p.dst) != (source, target) && (p.src, p.dst) != (target, source) {
            stat[1] += 1;
            return;
        }
        sums[0] += usize::from(p.ip_ok == Some(true));
        sums[1] += usize::from(p.tcp_ok);
        sums[2] += usize::from(ip_flag);
        sums[3] += usize::from(tcp_flag);
        sums[4] += usize::from(!v6 && ip[10..12] == [0, 0]);
        if !invalid_table {
            match table.inspect(stat[0] as u64, ip) {
                Ok(state) => checked = Some(state),
                Err(_) => invalid_table = true,
            }
        }
        stat[2] += usize::from(p.verified());
        stat[3] += usize::from(p.flags & (SYN | ACK) == SYN);
        stat[4] += usize::from(p.flags & (SYN | ACK) == (SYN | ACK));
        stat[5] +=
            usize::from(p.flags & ACK != 0 && p.flags & (FIN | SYN | RST) == 0 && p.payload == 0);
        stat[6] += usize::from(p.flags & FIN != 0);
        stat[7] += usize::from(p.flags & RST != 0);
        stat[8] += p.payload;
        if p.payload > 0 {
            largest = largest.max(ip.len());
            segments += 1;
            let i = usize::from(p.src != source);
            let from = matched[i];
            let to = from + p.payload;
            if sent[i].get(from..to) == Some(&ip[ip.len() - p.payload..]) {
                matched[i] = to;
            } else {
                in_order = false;
            }
        }
        stat[9] += usize::from(trace.observe(p).is_err());
        stat[10] += usize::from(p.options.mss.is_some());
        stat[11] += usize::from(p.options.timestamps.is_some());
    })?;
    let [
        count,
        malformed,
        verified,
        syn,
        synack,
        ack,
        fin,
        rst,
        bytes,
        exceptions,
        mss,
        ts,
    ] = stat;
    let payload_exact = in_order && matched == [sent[0].len(), sent[1].len()];
    let row = serde_json::json!({"ip":if v6 {6}else{4},"observed":count,"malformed":malformed,
        "transport":"OS-TCP-loopback","content":profile.map(|v|format!("{v:?}")).unwrap_or_else(||"plain".into()),
        "verified_table":if invalid_table { None } else { checked.map(|s|format!("{s:?}")) },
        "payload_exact":payload_exact,"largest_ip":largest,"payload_segments":segments,"inner_ip":profile.map(|_|1280),
        "ipv4_header_valid":(!v6).then_some(sums[0]),"tcp_checksum_valid":sums[1],
        "driver_ip_valid":(!v6).then_some(sums[2]),"driver_tcp_valid":sums[3],
        "ipv4_checksum_zero":(!v6).then_some(sums[4]),
        "checksum_verified":verified,"checksum_unverified":count-malformed-verified,
        "syn":syn,"syn_ack":synack,"ack_only":ack,"fin":fin,"rst":rst,
        "tcp_payload_bytes":bytes,"mss_options":mss,"timestamp_options":ts,
        "trace_exceptions":exceptions,"trace_stage":format!("{:?}",trace.stage()),
        "sniff":true,"no_install":true,"recv_only":true,"echo_ok":true,"handle_closed":true});
    eprintln!("{row}");
    dir.write(&row)?;
    ensure!(
        malformed == 0
            && syn > 0
            && synack > 0
            && ack > 0
            && payload_exact
            && bytes == sent[0].len() + sent[1].len()
            && sums[1] == count
            && fin >= 2
            && rst == 0
            && exceptions == 0
            && trace.stage() == conwutun::audit::Stage::Closed,
        "incomplete loopback observation"
    );
    Ok(())
}
#[cfg(windows)]
pub(super) fn run(dir: &Path) -> Result<()> {
    let lib = PathBuf::from(
        std::env::var_os("CT1_WINDIVERT_DLL")
            .context("set the pinned WinDivert DLL absolute path")?,
    );
    let mut table = Table::new(dir, "windivert.csv")?;
    for v6 in [false, true] {
        ensure!(!conwutun_platform::interrupted(), "interrupted");
        one(&mut table, &lib, v6, None)?;
    }
    let mut full = Table::new(dir, "windivert-payload.csv")?;
    for mode in [Profile::DFast, Profile::DStealth] {
        for v6 in [false, true] {
            ensure!(!conwutun_platform::interrupted(), "interrupted");
            one(&mut full, &lib, v6, Some(mode))?;
        }
    }
    ensure!(!conwutun_platform::interrupted(), "interrupted");
    Ok(())
}
#[cfg(not(windows))]
pub(super) fn run(_: &Path) -> Result<()> {
    anyhow::bail!("Windows only")
}
