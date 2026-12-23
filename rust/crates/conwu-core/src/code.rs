use anyhow::{Result, ensure};
use std::net::{IpAddr, SocketAddr};
const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectCode {
    pub endpoint: SocketAddr,
    pub mode: String,
    pub room: String,
    pub punch: bool,
    pub coordinator: bool,
}
pub fn valid_mode(mode: &str) -> bool {
    stream_mode(mode) || raw_tcp_mode(mode)
}
pub fn stream_mode(mode: &str) -> bool {
    mode == "tcp"
}
pub fn ipv6_entry_mode(mode: &str) -> bool {
    matches!(mode, "tcp" | "conwutun")
}
pub fn supports_coordinated_direct_paths(mode: &str) -> bool {
    valid_mode(mode)
}
pub fn raw_tcp_mode(mode: &str) -> bool {
    legacy_raw_prediction(mode) || mode == "conwutun"
}
/// Only the two original carriers negotiate the legacy prediction rounds.
/// CT/1 batches require their own signed plan and observation receipts.
pub fn legacy_raw_prediction(mode: &str) -> bool {
    matches!(mode, "phantun" | "mimic")
}
pub fn valid_endpoint(e: &SocketAddr) -> bool {
    if e.port() == 0 {
        return false;
    }
    match e.ip() {
        IpAddr::V4(ip) => {
            let b = ip.octets();
            b[0] > 0
                && b[0] < 224
                && b[0] != 127
                && !(b[0] == 169 && b[1] == 254)
                && !(b[0] == 192 && b[1] == 0 && b[2] == 0)
        }
        IpAddr::V6(ip) => {
            let b = ip.octets();
            // The first 96 bits also exclude :: and ::1.
            b[..12] != [0; 12]
                && !ip.is_multicast()
                && ip.to_ipv4_mapped().is_none()
                && (b[0] != 0xfe || b[1] & 0x80 == 0)
                && matches!(e,SocketAddr::V6(e)if e.scope_id()==0)
        }
    }
}
pub fn global_ipv6(ip: std::net::Ipv6Addr) -> bool {
    let b = ip.octets();
    b[0] & 0xe0 == 0x20
        && !(b[0] == 0x20 && b[1] == 2)
        && !(b[..2] == [0x20, 1] && b[2] < 2)
        && b[..4] != [0x20, 1, 0x0d, 0xb8]
        && !(b[0] == 0x3f && b[1] == 0xff && b[2] & 0xf0 == 0)
}
fn crc(bytes: &[u8]) -> u8 {
    let mut crc = 0u8;
    for b in bytes {
        crc ^= b;
        for _ in 0..8 {
            crc = if crc & 128 != 0 {
                (crc << 1) ^ 7
            } else {
                crc << 1
            };
        }
    }
    crc
}
// Give CT its own checksum domain. Header slots 5 and 13 alone would
// otherwise revive retired invitation formats. This is only a typo check.
// Device authentication remains mandatory after parsing the locator.
fn checksum(bits: &[bool], mode: &str) -> u8 {
    crc(&bytes(bits)) ^ if mode == "conwutun" { 0xc1 } else { 0 }
}
fn bits(value: u128, n: usize, out: &mut Vec<bool>) {
    for i in (0..n).rev() {
        out.push((value >> i) & 1 == 1)
    }
}
fn bytes(bits: &[bool]) -> Vec<u8> {
    let pad = (8 - bits.len() % 8) % 8;
    let mut out = vec![0; (bits.len() + pad) / 8];
    for (i, b) in bits.iter().enumerate() {
        if *b {
            out[(pad + i) / 8] |= 1 << (7 - (pad + i) % 8)
        }
    }
    out
}
fn take(bits: &[bool], at: &mut usize, n: usize) -> u128 {
    let mut v = 0;
    for b in &bits[*at..*at + n] {
        v = (v << 1) | u128::from(*b);
    }
    *at += n;
    v
}
impl DirectCode {
    pub fn locator_only(&self) -> bool {
        self.coordinator && !self.punch && supports_coordinated_direct_paths(&self.mode)
            && self.endpoint.is_ipv4() && self.endpoint.ip().is_unspecified() && self.endpoint.port() != 0
    }

    pub fn issue(&self) -> Result<String> {
        ensure!(
            (valid_endpoint(&self.endpoint) || self.locator_only())
                && self.room.len() == 6
                && self.room.bytes().all(|b| b.is_ascii_digit()),
            "invalid direct-code endpoint or room"
        );
        let (header, coordinated) = match self.mode.as_str() {
            "tcp" => (4, 14),
            "conwutun" => (5, 13),
            "phantun" => (6, 12),
            "mimic" => (7, 10),
            _ => anyhow::bail!("unknown carrier"),
        };
        let mut out = vec![];
        match self.endpoint.ip() {
            IpAddr::V4(ip) => {
                let h = if self.coordinator {
                    ensure!(!self.punch, "invalid assistance mode");
                    coordinated
                } else if self.punch {
                    ensure!(
                        header == 7,
                        "first pairing discovery is not supported by this carrier"
                    );
                    9
                } else {
                    header
                };
                bits(h, 4, &mut out);
                bits(u32::from(ip) as u128, 32, &mut out);
            }
            IpAddr::V6(ip) => {
                ensure!(
                    ipv6_entry_mode(&self.mode) && !self.punch && !self.coordinator,
                    "invalid IPv6 direct-code mode or flags"
                );
                bits(1, 4, &mut out);
                bits(header, 4, &mut out);
                bits(u128::from(ip), 128, &mut out);
            }
        }
        bits(self.endpoint.port() as u128, 16, &mut out);
        bits(self.room.parse::<u128>()?, 20, &mut out);
        let crc = checksum(&out, &self.mode);
        bits(crc as u128, 8, &mut out);
        let text: Vec<char> = out
            .chunks_exact(5)
            .map(|b| {
                let mut n = 0;
                for x in b {
                    n = n * 2 + usize::from(*x)
                }
                ALPHABET[n] as char
            })
            .collect();
        Ok(text
            .chunks(4)
            .map(|g| g.iter().collect::<String>())
            .collect::<Vec<_>>()
            .join("-"))
    }
    pub fn import(text: &str) -> Result<Self> {
        ensure!(text.len() <= 64, "direct code is too long");
        let mut value = vec![];
        for c in text.chars() {
            if c == '-' || c.is_whitespace() {
                continue;
            }
            let c = match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                c => c,
            };
            let d = ALPHABET
                .iter()
                .position(|b| *b == c as u8)
                .filter(|_| c.is_ascii())
                .ok_or_else(|| anyhow::anyhow!("invalid direct-code symbol"))?;
            bits(d as u128, 5, &mut value);
        }
        ensure!(
            matches!(value.len(), 80 | 180),
            "direct code must contain 16 or 36 symbols"
        );
        let mut at = 0;
        let header = take(&value, &mut at, 4) as u8;
        let (mode, address, punch, coordinator) = if value.len() == 180 {
            ensure!(header == 1, "unsupported IPv6 code version");
            let mode = match take(&value, &mut at, 4) {
                4 => "tcp",
                5 => "conwutun",
                _ => anyhow::bail!("unsupported IPv6 carrier"),
            };
            (
                mode,
                IpAddr::V6(take(&value, &mut at, 128).into()),
                false,
                false,
            )
        } else {
            let mode = match header {
                4 | 14 => "tcp",
                5 | 13 => "conwutun",
                6 | 12 => "phantun",
                7 | 9 | 10 => "mimic",
                _ => anyhow::bail!("unsupported direct-code carrier"),
            };
            (
                mode,
                IpAddr::V4((take(&value, &mut at, 32) as u32).into()),
                header == 9,
                header >= 10,
            )
        };
        let port = take(&value, &mut at, 16) as u16;
        let room = take(&value, &mut at, 20);
        let expected = checksum(&value[..at], mode);
        ensure!(take(&value, &mut at, 8) as u8 == expected, "direct-code checksum mismatch");
        let code = Self {
            endpoint: SocketAddr::new(address, port),
            mode: mode.into(),
            room: format!("{room:06}"),
            punch,
            coordinator,
        };
        ensure!(
            room < 1_000_000 && (valid_endpoint(&code.endpoint) || code.locator_only()),
            "invalid direct-code locator"
        );
        Ok(code)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wire_vectors() {
        for (endpoint, mode, text) in [
            ("203.0.113.10:42000", "phantun", "DJR0-E45A-840Y-4G1R"),
            ("203.0.113.10:42000", "mimic", "FJR0-E45A-840Y-4G5X"),
            ("[2606:4700:4700::1111]:443", "tcp", "2GK0-CHR0-8W00-0000-0000-0000-248G-3ERY-4G1Z"),
        ] {
            let c = DirectCode {
                endpoint: endpoint.parse().unwrap(),
                mode: mode.into(),
                room: "123456".into(),
                punch: false,
                coordinator: false,
            };
            assert_eq!(c.issue().unwrap(), text);
            assert_eq!(DirectCode::import(text).unwrap(), c);
        }
    }

    #[test]
    fn conwutun_addresses_round_trip() -> Result<()> {
        for addr in ["203.0.113.10:42000", "[2606:4700:4700::1111]:44680"] {
            let code = DirectCode { endpoint: addr.parse()?, mode: "conwutun".into(),
                room: "123456".into(), punch: false, coordinator: false };
            assert_eq!(DirectCode::import(&code.issue()?)?, code);
        }
        Ok(())
    }

    #[test]
    fn retired_codes_are_rejected() {
        assert!(DirectCode::import("5JR0-E45A-840Y-4G12").is_err());
        assert!(DirectCode::import("7JR0-E45A-840Y-4G57").is_err());
        assert!(DirectCode::import("BJR0-E45A-840Y-4G5G").is_err());
        assert!(DirectCode::import("HJR0-E45A-840Y-4G0V").is_err());
        assert!(DirectCode::import("QJR0-E45A-840Y-4G4K").is_err());
        assert!(DirectCode::import("VJR0-E45A-840Y-4G44").is_err());
        assert!(DirectCode::import("ZJR0-E45A-840Y-4G49").is_err());
        assert!(DirectCode::import("2MK0-CHR0-8W00-0000-0000-0000-248G-3ERY-4G2V").is_err());
    }

    #[test]
    fn locator_only_room_keeps_sixteen_symbols() -> Result<()> {
        for mode in ["tcp", "phantun", "mimic", "conwutun"] {
            let code = DirectCode { endpoint: "0.0.0.0:1145".parse()?, mode: mode.into(),
                room: "123456".into(), punch: false, coordinator: true };
            let text = code.issue()?;
            assert_eq!(text.bytes().filter(|&byte| byte != b'-').count(), 16);
            assert_eq!(DirectCode::import(&text)?, code);
            assert!(DirectCode { coordinator: false, ..code.clone() }.issue().is_err());
            assert!(DirectCode { mode: "invalid".into(), ..code }.issue().is_err());
        }
        Ok(())
    }
}
