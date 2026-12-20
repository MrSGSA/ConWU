//! Run the exact same source and ledger using approved peer paths.
use super::*;
use conwutun::{
    coord::{MemberFile, identity, plan::Intent},
    live::{Endpoint, Request},
    plan::Policy,
};

pub(super) fn enroll(cfg: &Config) -> Result<(Invitation, Option<Endpoint>)> {
    if let Some(path) = std::env::var_os("CT1_MEMBER_FILE") {
        let role: MemberFile = identity::read(std::path::Path::new(&path))?;
        ensure!(cfg.client == (role.slot == 0), "wrong role file");
        ensure!(
            cfg.cases
                .iter()
                .all(|c| !c.link && c.overlay.is_none() && (c.udp || !c.datagram())),
            "signed suites only"
        );
        let member = Endpoint::open(&role, cfg.local, cfg.peer, 1)?;
        ensure!(member.port == cfg.port, "port differs from authorization");
        return Ok((Invitation::from_hex(&role.bootstrap)?, Some(member)));
    }
    ensure!(cfg.suite != "auto", "auto requires signed enrollment");
    let secret = Zeroizing::new(std::env::var("CT1_LAB_KEY").context("missing lab credentials")?);
    Ok((Invitation::from_hex(&secret)?, None))
}

pub(super) fn open(
    member: &mut Endpoint,
    cfg: &Config,
    control: &Control,
    l: Option<&TcpListener>,
    mut case: Case,
    index: usize,
) -> Result<(Case, Vec<Path>)> {
    let requested = case.v.profile().context("profile")?;
    let policy = if cfg.suite == "auto" {
        if parameter("CT1_T_ONLY", 0u8)? == 1 {
            Policy::MOBILE
        } else {
            Policy::DESKTOP
        }
    } else {
        Policy {
            profiles: requested.bit(),
            ..Policy::only(requested)
        }
    };
    let mut paths = vec![];
    let mut intent = Intent::open(&format!("{}/{index}", cfg.scope()));
    for lane in 0..=usize::from(case.v.dual()) {
        let mut req = Request::new(intent.clone(), policy);
        req.parent = control.session_id();
        req.mtu = cfg.pmtu;
        req.required = load::VIDEO_IP;
        let mut path = member.connect(l, req)?;
        if cfg.suite == "auto" {
            case.v = match path.grant.selected() {
                Profile::DFast => Variant::DF,
                Profile::DStealth => Variant::DS,
                Profile::TF => Variant::TF,
                Profile::TS => Variant::TS,
            };
            case.udp = case.v.datagram();
        }
        ensure!(Some(path.grant.selected()) == case.v.profile());
        if lane == 0 {
            intent = path
                .grant
                .next(&format!("{}/{index}/l1", cfg.scope()), "addLane", path.pid);
        }
        if let Some(d) = path.udp.take() {
            paths.push(Path::dgram(d, path.channel, path.pid));
        } else {
            path.io.set_read_timeout(Some(Duration::from_millis(250)))?;
            path.io.set_write_timeout(Some(WAIT))?;
            paths.push(Path::tcp(path.io, path.channel));
        }
    }
    json_file(
        &cfg.out.join(format!("signed-{index}.json")),
        &json!({"events":member.events,"selected":case.name(),"state":"WON"}),
    )?;
    member.events.clear();
    Ok((case, paths))
}
