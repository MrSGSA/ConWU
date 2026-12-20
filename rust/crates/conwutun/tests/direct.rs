use anyhow::{Result, ensure};
use conwutun::{
    channel::{BUFFER, Channel},
    direct_auth::{Invitation, Session},
    plan::Lane,
    wire::{Kind, Packet, Profile},
};
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::Duration,
};
fn test_pair(v: Profile, v6: bool) -> Result<()> {
    let listener = TcpListener::bind(if v6 { "[::1]:0" } else { "127.0.0.1:0" })?;
    let ep = listener.local_addr()?;
    let invitation = Invitation::generate();
    let guest = Invitation::from_hex(&invitation.export_once())?;
    let setup = move |mut s: TcpStream, client: bool, invite: &Invitation| -> Result<_> {
        s.set_read_timeout(Some(Duration::from_secs(4)))?;
        s.set_write_timeout(Some(Duration::from_secs(4)))?;
        s.set_nodelay(true)?;
        let mut auth = Session::establish(&mut s, invite, client, b"direct-test")?;
        let (mut c, pid) = Channel::direct_connect(&mut s, &mut auth, client, v, Lane::L0)?;
        let data = Packet::system(Kind::Challenge, 11, &pid);
        let mut buf = [0; BUFFER];
        if client {
            let n = c.seal(data, &mut buf)?;
            for b in buf[..n].chunks(7) {
                s.write_all(b)?;
            }
        } else {
            let mut received = false;
            while !received {
                let n = s.read(&mut buf)?;
                ensure!(n > 0);
                c.receive(&buf[..n], |p| {
                    ensure!(p == data);
                    received = true;
                    Ok(())
                })?;
            }
        }
        Ok(pid)
    };
    let server = std::thread::spawn(move || setup(listener.accept()?.0, false, &invitation));
    let c = setup(TcpStream::connect(ep)?, true, &guest);
    let s = server.join().unwrap();
    assert_eq!(c?, s?);
    Ok(())
}
#[test]
fn tcp_separate_keys_real_ipv4_ipv6() -> Result<()> {
    for v in [Profile::TF, Profile::TS] {
        for v6 in [false, true] {
            test_pair(v, v6)?;
        }
    }
    Ok(())
}
#[test]
fn wrong_invitation_or_wrong_scope_never_enrolls() -> Result<()> {
    for mismatch in [false, true] {
        let local = TcpListener::bind("127.0.0.1:0")?;
        let ep = local.local_addr()?;
        let invite = Invitation::generate();
        let guest = if mismatch {
            Invitation::generate()
        } else {
            Invitation::from_hex(&invite.export_once())?
        };
        let t = std::thread::spawn(move || {
            let mut s = local.accept().unwrap().0;
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            Session::establish(&mut s, &invite, false, b"scopeA").is_err()
        });
        let mut s = TcpStream::connect(ep)?;
        s.set_read_timeout(Some(Duration::from_secs(3)))?;
        assert!(
            Session::establish(
                &mut s,
                &guest,
                true,
                if mismatch { b"scopeA" } else { b"scopeB" }
            )
            .is_err()
        );
        assert!(t.join().unwrap());
    }
    assert!(Invitation::from_hex(&"00".repeat(32)).is_err());
    Ok(())
}

#[test]
fn authenticated_control_rejects_replay_reflection_truncation_and_oversize() -> Result<()> {
    use std::io::Cursor;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let key = Invitation::generate();
    let remote = Invitation::from_hex(&key.export_once())?;
    let peer = std::thread::spawn(move || -> Result<_> {
        let (mut s, _) = listener.accept()?;
        s.set_read_timeout(Some(Duration::from_secs(2)))?;
        Session::establish(&mut s, &remote, false, b"ledger")
    });
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut local = Session::establish(&mut s, &key, true, b"ledger")?;
    let mut remote = peer.join().unwrap()?;
    let mut v = Vec::new();
    assert!(local.write(&mut v, &vec![0; 65_537]).is_err() && v.is_empty());
    local.write(&mut v, b"hello")?;
    assert!(local.read(&mut Cursor::new(&v)).is_err());
    assert!(remote.read(&mut Cursor::new(&v[..v.len() - 1])).is_err());
    assert!(
        remote
            .read(&mut Cursor::new(65_537u32.to_be_bytes()))
            .is_err()
    );
    let mut bad = v.clone();
    bad[4] ^= 1;
    assert!(remote.read(&mut Cursor::new(&bad)).is_err());
    assert_eq!(remote.read(&mut Cursor::new(&v))?, b"hello");
    assert!(remote.read(&mut Cursor::new(&v)).is_err());
    let mut second = Vec::new();
    local.write(&mut second, b"next")?;
    assert_eq!(remote.read(&mut Cursor::new(second))?, b"next");
    Ok(())
}
