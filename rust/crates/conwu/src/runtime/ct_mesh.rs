//! Conwutun Profile D on a verified desktop route. Pairing, liveness and
//! negotiation use the authenticated member link. IP data can only enter
//! through the independently authenticated CT/1 packet-number window.
//! Nothing in this exchange opens a socket or authorizes a new candidate.
use super::{Link, Profile, Settings, c, link, remote_member};
use anyhow::{Context, Result, ensure};
use conwutun::{
    channel::{BUFFER, Channel, MemberExchange, MemberKeys},
    wire::{Class, Kind, Packet, Profile as Mode},
};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

pub(super) const PREFIX: &[u8] = b"CTM1";
type Epochs = ([u8; 16], [u8; 16]);
type Pin = [u8; 32];

#[derive(Serialize, Deserialize)]
enum Flight {
    Hello { mode: u8, key: Pin },
    Accept { key: Pin, signature: String },
    Start { signature: String, first: String },
    Finish { second: String },
}

enum Pending {
    Hello {
        mode: Mode,
        keys: MemberKeys,
    },
    Accept {
        mode: Mode,
        keys: MemberKeys,
        peer: Pin,
        digest: Pin,
    },
    Start(Box<MemberExchange>),
}

struct Active {
    channel: Channel,
    since: Instant,
    seq: u32,
}

impl Active {
    fn rotate(&mut self) -> Result<bool> {
        self.channel
            .check_age(self.since.elapsed().as_micros() as u64)
    }
}

#[derive(Default)]
pub(super) struct Session {
    epochs: Option<Epochs>,
    round: u64,
    pending: Option<Pending>,
    // Cache only one request/response. A retry is re-encrypted by Link,
    // but does not generate fresh Noise keys or reset replay counters.
    request: Vec<u8>,
    response: Vec<u8>,
    active: Option<Active>,
    began: Option<Instant>,
}

fn mode(settings: &Settings) -> Option<Mode> {
    use crate::ct_desktop::Profile;
    match settings.ct_profile? {
        Profile::Fast => Some(Mode::DFast),
        Profile::Stealth => Some(Mode::DStealth),
        _ => None,
    }
}

fn digest(
    profile: &Profile,
    epochs: Epochs,
    round: u64,
    mode: Mode,
    pins: [Pin; 2],
) -> Result<Pin> {
    profile.validate()?;
    let directory = profile.directory.as_ref().context("成员目录不可用")?;
    ensure!(directory.members.len() == 2 && profile.pair.mode == "conwutun");
    let (a, b) = if profile.owner_private.is_empty() {
        (epochs.1, epochs.0)
    } else {
        epochs
    };
    Ok(c::hash(serde_json::to_vec(&(
        "ConWU-CT1-member-plan-v1",
        &profile.pair.network,
        &profile.owner_key,
        &directory.signature,
        a,
        b,
        round,
        mode as u8,
        pins,
    ))?))
}

fn encode(round: u64, frame: Flight) -> Result<Vec<u8>> {
    let mut bytes = PREFIX.to_vec();
    serde_json::to_writer(&mut bytes, &(round, frame))?;
    ensure!(bytes.len() <= link::MTU);
    Ok(bytes)
}

impl Session {
    pub(super) fn bind(&mut self, link: &Link) -> Option<Epochs> {
        let epochs = (link.epoch(), link.remote_epoch()?);
        if self.epochs != Some(epochs) {
            *self = Self {
                epochs: Some(epochs),
                ..Default::default()
            };
        }
        Some(epochs)
    }

    pub(super) fn tick(
        &mut self,
        link: &Link,
        settings: &Settings,
        owner: bool,
    ) -> Option<Vec<u8>> {
        self.bind(link)?;
        if !owner || !link.connected() {
            return None;
        }
        let mode = mode(settings)?;
        if self.pending.is_some()
            && self
                .began
                .is_some_and(|t| t.elapsed() < Duration::from_secs(15))
        {
            return Some(self.response.clone());
        }
        if self.pending.is_none()
            && let Some(active) = self.active.as_mut()
            && active.channel.profile() == mode
            && matches!(active.rotate(), Ok(false))
        {
            return None;
        }
        let keys = MemberKeys::generate().ok()?;
        let round = self.round.checked_add(1)?;
        let hello = encode(
            round,
            Flight::Hello {
                mode: mode as u8,
                key: keys.public(),
            },
        )
        .ok()?;
        self.round = round;
        self.pending = Some(Pending::Hello { mode, keys });
        self.began = Some(Instant::now());
        self.request.clear();
        self.response = hello.clone();
        Some(hello)
    }

    pub(super) fn control(
        &mut self,
        link: &Link,
        profile: &Profile,
        payload: &[u8],
    ) -> Option<Vec<u8>> {
        self.receive_control(link, profile, payload).ok().flatten()
    }

    fn receive_control(
        &mut self,
        link: &Link,
        profile: &Profile,
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        ensure!(link.connected() && payload.len() <= link::MTU);
        let epochs = self.bind(link).context("未建立对端身份")?;
        let data = payload.strip_prefix(PREFIX).context("CTM1")?;
        if self.request == payload {
            return Ok((!self.response.is_empty()).then(|| self.response.clone()));
        }
        let (round, flight): (u64, Flight) = serde_json::from_slice(data)?;
        let owner = !profile.owner_private.is_empty();
        let remote = remote_member(profile).context("缺少对端成员")?;
        let response = match flight {
            Flight::Hello { mode, key } => {
                ensure!(!owner && round > self.round);
                let mode = match mode {
                    0 => Mode::DFast,
                    1 => Mode::DStealth,
                    _ => anyhow::bail!("不支持的 Conwutun 模式"),
                };
                let keys = MemberKeys::generate()?;
                let h = digest(profile, epochs, round, mode, [key, keys.public()])?;
                let signature = c::sign(&profile.signing_private, &h)?;
                let response = encode(
                    round,
                    Flight::Accept {
                        key: keys.public(),
                        signature,
                    },
                )?;
                self.round = round;
                self.pending = Some(Pending::Accept {
                    mode,
                    keys,
                    peer: key,
                    digest: h,
                });
                self.began = Some(Instant::now());
                response
            }
            Flight::Accept { key, signature } => {
                ensure!(owner && round == self.round);
                let Some(Pending::Hello { mode, keys }) = self.pending.as_ref() else {
                    return Ok(None);
                };
                let h = digest(profile, epochs, round, *mode, [keys.public(), key])?;
                ensure!(c::verify(&remote.signing_key, &h, &signature));
                let signature = c::sign(&profile.signing_private, &h)?;
                let mut exchange = keys.member_exchange(*mode, &key, &h, true)?;
                let response = encode(
                    round,
                    Flight::Start {
                        signature,
                        first: c::b64(&exchange.write()?),
                    },
                )?;
                self.pending = Some(Pending::Start(Box::new(exchange)));
                response
            }
            Flight::Start { signature, first } => {
                ensure!(!owner && round == self.round);
                let Some(Pending::Accept {
                    mode,
                    keys,
                    peer,
                    digest: h,
                }) = self.pending.as_ref()
                else {
                    return Ok(None);
                };
                ensure!(
                    self.began
                        .is_some_and(|t| t.elapsed() < Duration::from_secs(15))
                );
                ensure!(c::verify(&remote.signing_key, h, &signature));
                let mut exchange = keys.member_exchange(*mode, peer, h, false)?;
                exchange.read(&c::unb64(&first)?)?;
                let response = encode(
                    round,
                    Flight::Finish {
                        second: c::b64(&exchange.write()?),
                    },
                )?;
                self.activate(exchange.finish()?);
                response
            }
            Flight::Finish { second } => {
                ensure!(owner && round == self.round);
                let Some(Pending::Start(exchange)) = self.pending.as_mut() else {
                    return Ok(None);
                };
                exchange.read(&c::unb64(&second)?)?;
                let Some(Pending::Start(exchange)) = self.pending.take() else {
                    unreachable!()
                };
                self.activate(exchange.finish()?);
                Vec::new()
            }
        };
        self.request = payload.to_vec();
        self.response = response;
        Ok((!self.response.is_empty()).then(|| self.response.clone()))
    }

    fn activate(&mut self, channel: Channel) {
        self.active = Some(Active {
            channel,
            since: Instant::now(),
            seq: 0,
        });
        self.pending = None;
        self.began = None;
    }

    pub(super) fn active_profile(&self) -> Option<crate::ct_desktop::Profile> {
        use crate::ct_desktop::Profile;
        match self.active.as_ref()?.channel.profile() {
            Mode::DFast => Some(Profile::Fast),
            Mode::DStealth => Some(Profile::Stealth),
            _ => None,
        }
    }

    pub(super) fn ready(&self) -> bool {
        self.active
            .as_ref()
            .is_some_and(|a| a.since.elapsed() < Duration::from_secs(8 * 3600))
    }

    pub(super) fn seal(&mut self, ip: &[u8]) -> Option<Vec<u8>> {
        let active = self.active.as_mut()?;
        active.rotate().ok()?;
        let packet = Packet {
            kind: Kind::Data,
            class: Class::Other,
            flow: 1,
            seq: active.seq,
            tick: 0,
            body: ip,
        };
        let mut wire = [0; BUFFER];
        let len = active.channel.seal(packet, &mut wire).ok()?;
        active.seq += 1;
        Some(wire[..len].to_vec())
    }

    pub(super) fn open(&mut self, bytes: &[u8]) -> Option<link::Received> {
        let active = self.active.as_mut()?;
        active.rotate().ok()?;
        let mut packet = None;
        active
            .channel
            .receive(bytes, |p| {
                ensure!(p.kind == Kind::Data);
                packet = Some(p.body.to_vec());
                Ok(())
            })
            .ok()?;
        Some(link::Received {
            authenticated: true,
            packet: Some(packet?),
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ct_desktop::Profile::{Fast, Stealth};

    fn links(a: &Profile, b: &Profile) -> Result<(Link, Link)> {
        let mut owner = Link::new(a.member.slot, b.member.slot, *a.shared_key(&b.member)?)?;
        let mut guest = Link::new(b.member.slot, a.member.slot, *b.shared_key(&a.member)?)?;
        let hello = owner.hello()?;
        let ack = guest.receive(&hello, false).reply.unwrap();
        let done = owner.receive(&ack, false).reply.unwrap();
        assert!(
            guest.receive(&done, false).authenticated && owner.connected() && guest.connected()
        );
        Ok((owner, guest))
    }

    fn packet(value: u8) -> [u8; 1280] {
        let mut ip = [value; 1280];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&1280u16.to_be_bytes());
        ip
    }

    #[test]
    fn signed_profiles_tolerate_loss_reordering_rekey_and_restart() -> Result<()> {
        let mut host = Profile::create("conwutun")?;
        let guest = Profile::import(&host.issue(None)?.export()?)?;
        let (a, b) = links(&host, &guest)?;
        let (mut tx, mut rx) = (Session::default(), Session::default());
        let mut stale: Option<Vec<u8>> = None;
        let mut old_finish: Option<Vec<u8>> = None;
        for (profile, magic) in [(Fast, 0xd1), (Stealth, 0xd2)] {
            let settings = Settings {
                path_selection: "conwutun-only".into(),
                ct_mesh: true,
                ct_profile: Some(profile),
                ..Default::default()
            };
            let hello = tx.tick(&a, &settings, true).unwrap();
            assert!(rx.tick(&b, &settings, false).is_none());
            let accept = rx.control(&b, &guest, &hello).unwrap();
            assert_eq!(tx.tick(&a, &settings, true).unwrap(), hello);
            assert_eq!(rx.control(&b, &guest, &hello).unwrap(), accept);
            let bad = encode(
                tx.round,
                Flight::Accept {
                    key: [2; 32],
                    signature: String::new(),
                },
            )?;
            assert!(tx.control(&a, &host, &bad).is_none());
            let start = tx.control(&a, &host, &accept).unwrap();
            assert_eq!(tx.control(&a, &host, &accept).unwrap(), start);
            let finish = rx.control(&b, &guest, &start).unwrap();
            assert_eq!(tx.tick(&a, &settings, true).unwrap(), start);
            if let Some(old) = old_finish.as_ref() {
                assert!(tx.control(&a, &host, old).is_none());
                assert!(tx.pending.is_some());
            }
            assert_eq!(rx.control(&b, &guest, &start).unwrap(), finish);
            tx.control(&a, &host, &finish);
            assert!(tx.ready() && rx.ready());
            assert!(tx.active_profile() == Some(profile) && rx.active_profile() == Some(profile));
            assert!(tx.tick(&a, &settings, true).is_none());
            if let Some(old) = stale.as_ref() {
                assert!(rx.open(old).is_none());
            }
            let _lost = tx.seal(&packet(1)).unwrap();
            let late = tx.seal(&packet(2)).unwrap();
            let next = tx.seal(&packet(3)).unwrap();
            assert_eq!(next[..2], [0xc7, magic]);
            assert_eq!(next.len(), 1280 + if profile == Fast { 44 } else { 60 });
            let mut damaged = next.clone();
            damaged[44] ^= 1;
            assert!(rx.open(&damaged).is_none());
            assert_eq!(rx.open(&next).unwrap().packet.unwrap(), packet(3));
            assert_eq!(rx.open(&late).unwrap().packet.unwrap(), packet(2));
            rx.control(&b, &guest, &start);
            assert!(rx.open(&next).is_none());
            assert_eq!(
                tx.open(&rx.seal(&packet(4)).unwrap())
                    .unwrap()
                    .packet
                    .unwrap(),
                packet(4)
            );
            old_finish = Some(finish);
            stale = tx.seal(&packet(5));
        }
        let (_, new) = links(&host, &guest)?;
        rx.bind(&new);
        assert!(!rx.ready() && rx.open(&stale.unwrap()).is_none());
        Ok(())
    }
}
