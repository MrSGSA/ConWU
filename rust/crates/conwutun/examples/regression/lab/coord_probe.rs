//! In-process HTTPS fixture. Real TLS sockets, no files for secrets.
use super::*;
use conwutun::coord::{Client, Kit, Server};
use serde_json::json;
use std::net::TcpListener;
pub(super) fn probe(out: &std::path::Path) -> Result<()> {
    let mut rows = Vec::new();
    for (address, direct, prefix) in [
        ("127.0.0.1", false, "/my/prefix/"),
        ("::1", true, "/lab/edge/"),
    ] {
        let ip = address.parse()?;
        let l = TcpListener::bind((ip, 0))?;
        let k = Kit::issue(
            &format!("https://ct1.invalid:{}{prefix}", l.local_addr()?.port()),
            ip,
            [vec![ip], vec![ip]],
            43120,
            direct,
        )?;
        let mut server = Server::on(&k.service, l)?;
        for member in &k.members {
            let mut c = Client::open(member, 1, ip)?;
            let port = if direct {
                Some(c.observe()?["port"].as_u64().context("port")?)
            } else {
                let e = c.prepare(
                    "ticket",
                    "AAAAAAAAAAAAAAAAAAAAAA",
                    json!({"nonce":conwutun::coord::codec::id()}),
                )?;
                let r = c.submit(&e)?;
                ensure!(
                    r.status == 422
                        && r.value.get("observedPort") == Some(&serde_json::Value::Null)
                );
                None
            };
            ensure!(c.local()?.ip() == ip);
            rows.push(json!({"slot":member.slot,"family":if ip.is_ipv6(){6}else{4},"prefix":prefix,
                "instance":c.clock.instance,"samples":3,"uncertaintyUs":c.clock.uncertainty(),"rttUs":c.clock.rtt_us,
                "observedPort":port,"mapping":"unknown","observer":if direct{"signed"}else{"proxy_disabled"}}));
        }
        server.shutdown()?;
        ensure!(!server.running());
    }
    let mut f = OpenOptions::new().write(true).create_new(true).open(out)?;
    serde_json::to_writer_pretty(
        &mut f,
        &json!({"format":"CT1/HTTPS/1","os":std::env::consts::OS,"rows":rows}),
    )?;
    writeln!(f)?;
    Ok(())
}
