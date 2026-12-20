use super::*;
use conwutun::coord::{Client, Kit, MemberFile, Server, ServiceFile, identity};
use serde_json::json;
use std::{net::IpAddr, path::Path};
pub(super) fn run(args: &[String]) -> Result<()> {
    match args {
        [_, op, out] if op == "check" => return super::coord_probe::probe(Path::new(out)),
        [_, op, base, address, ip0, ip1, port, kind, dir] if op == "issue" => {
            let parse = |a: &str| -> Result<Vec<IpAddr>> {
                Ok(a.split(',')
                    .map(str::parse)
                    .collect::<std::result::Result<_, _>>()?)
            };
            ensure!(matches!(kind.as_str(), "direct" | "proxy"));
            let kit = Kit::issue(
                base,
                address.parse()?,
                [parse(ip0)?, parse(ip1)?],
                port.parse()?,
                kind == "direct",
            )?;
            kit.write(Path::new(dir))?;
            println!(
                "{}",
                json!({"network":kit.service.public.directory.network,"expiresMs":kit.service.public.directory.expires_ms,
                "ownerPin":kit.service.public.owner,"temporary":true})
            );
        }
        [_, op, path, seconds] if op == "serve" => {
            let cfg: ServiceFile = identity::read(Path::new(path))?;
            let seconds = seconds.parse::<u64>()?;
            ensure!((1..=14400).contains(&seconds));
            let mut server = Server::launch(&cfg)?;
            let end = Instant::now() + Duration::from_secs(seconds);
            eprintln!("temporary HTTPS ready");
            while Instant::now() < end && !conwutun_platform::interrupted() {
                ensure!(server.running(), "coordinator stopped");
                std::thread::sleep(Duration::from_millis(40));
            }
            server.shutdown()?;
        }
        [_, op, path] if op == "probe" => {
            let cfg: MemberFile = identity::read(Path::new(path))?;
            cfg.key()?;
            let mut client = Client::open(
                &cfg,
                1,
                cfg.public.directory.members[cfg.slot as usize].sources[0],
            )?;
            let direct = !client.capabilities["observers"]
                .as_array()
                .context("observers")?
                .is_empty();
            let seen = if direct {
                Some(client.observe()?["port"].as_u64().context("port")?)
            } else {
                None
            };
            println!(
                "{}",
                json!({"instance":client.clock.instance,"samples":3,"delayUs":client.clock.rtt_us,"uncertaintyUs":client.clock.uncertainty(),
                "verifiedPort":seen,"mapping":"unknown","slot":cfg.slot})
            );
        }
        _ => anyhow::bail!(
            "coord issue HTTPS_BASE SERVER_IP SOURCE0[,ALT] SOURCE1[,ALT] DATA_PORT direct|proxy NEW_DIR | coord serve service.json SECONDS | coord probe member.json"
        ),
    }
    Ok(())
}
