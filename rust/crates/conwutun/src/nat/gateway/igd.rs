//! Unicast-only IGD. LOCATION and controlURL are never resolved via DNS,
//! redirected, proxied, or allowed to select a host other than the router.
use super::*;
use std::io::{Read, Write};
use std::net::TcpStream;
use url::{Host, Url};

const MAX: usize = 48 * 1024;
fn url_checked(u: Url, router: Ipv4Addr) -> Result<Url> {
    ensure!(
        u.scheme() == "http"
            && u.host() == Some(Host::Ipv4(router))
            && u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none()
            && u.as_str().len() <= 1024
            && u.port_or_known_default()
                .is_some_and(|p| p == 80 || media_port(p)),
        "foreign IGD"
    );
    Ok(u)
}
fn http(b: Binding, u: &Url, soap: Option<(&str, String)>) -> Result<(u16, String)> {
    let port = u.port_or_known_default().context("IGD port")?;
    let host = SocketAddr::new(b.router.into(), port);
    let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    s.bind(&SocketAddr::new(b.ip.into(), 0).into())?;
    s.set_ttl_v4(1)?;
    s.connect_timeout(&host.into(), TIMEOUT)?;
    let mut s: TcpStream = s.into();
    ensure!(s.peer_addr()? == host);
    s.set_write_timeout(Some(TIMEOUT))?;
    let path = &u[url::Position::BeforePath..url::Position::AfterQuery];
    let common = format!("{path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    let request = match soap {
        Some((action, body)) => format!(
            "POST {common}SOAPAction: \"{action}\"\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
        None => format!("GET {common}\r\n"),
    };
    s.write_all(request.as_bytes())?;
    let deadline = std::time::Instant::now() + TIMEOUT;
    let mut data = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        s.set_read_timeout(Some(
            deadline
                .checked_duration_since(std::time::Instant::now())
                .context("IGD deadline")?,
        ))?;
        let n = s.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ensure!(data.len() + n <= MAX);
        data.extend_from_slice(&buf[..n]);
        if let Some(k) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&data[..k])?;
            if let Some(len) = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
            {
                let size = len.1.trim().parse::<usize>()?;
                ensure!(size <= MAX);
                if data.len() >= k + 4 + size {
                    break;
                }
            }
        }
    }
    let mut headers = [httparse::EMPTY_HEADER; 48];
    let mut r = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(n) = r.parse(&data)? else {
        bail!("short IGD response")
    };
    let status = r.code.context("HTTP result")?;
    ensure!(matches!(status, 200 | 500));
    let mut body = &data[n..];
    let mut plain = Vec::new();
    if headers.iter().any(|h| {
        h.name.eq_ignore_ascii_case("Transfer-Encoding") && h.value.eq_ignore_ascii_case(b"chunked")
    }) {
        loop {
            let httparse::Status::Complete((skip, size)) = httparse::parse_chunk_size(body)
                .map_err(|_| anyhow::anyhow!("invalid chunk size"))?
            else {
                bail!("incomplete chunk")
            };
            if size == 0 {
                break;
            }
            let end = skip
                .checked_add(usize::try_from(size)?)
                .context("chunk overflow")?;
            ensure!(end <= body.len() && body.get(end..end + 2) == Some(b"\r\n"));
            plain.extend_from_slice(&body[skip..end]);
            body = &body[end + 2..];
        }
        body = &plain;
    }
    Ok((status, std::str::from_utf8(body)?.to_owned()))
}

fn field<'a>(doc: &'a roxmltree::Document<'_>, name: &str) -> Result<&'a str> {
    let mut values = doc.descendants().filter(|n| n.has_tag_name(name));
    let value = values
        .next()
        .and_then(|n| n.text())
        .context("missing IGD field")?;
    ensure!(values.next().is_none());
    Ok(value.trim())
}

// Only NoSuchEntryInArray proves absence. A transient SOAP fault must
// propagate so that Drop can retry the ownership check before deleting.
fn absent(status: u16, reply: &str) -> Result<bool> {
    if status == 200 {
        return Ok(false);
    }
    ensure!(
        status == 500 && field(&roxmltree::Document::parse(reply)?, "errorCode")? == "714",
        "IGD lookup failed"
    );
    Ok(true)
}

pub(super) struct Control {
    binding: Binding,
    url: Url,
    service: String,
    tag: String,
}
impl Control {
    pub(super) fn discover(binding: Binding, nonce: [u8; 12]) -> Result<Self> {
        let query = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: {}:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n",
            binding.router
        );
        let bytes = binding.exchange(1900, query.as_bytes(), TIMEOUT)?;
        let reply = std::str::from_utf8(&bytes)?;
        ensure!(reply.starts_with("HTTP/1.1 200 "));
        let (_, loc) = reply
            .lines()
            .filter_map(|v| v.split_once(':'))
            .find(|(h, _)| h.eq_ignore_ascii_case("location"))
            .context("no LOCATION")?;
        let base = url_checked(Url::parse(loc.trim())?, binding.router)?;
        let (status, desc) = http(binding, &base, None)?;
        ensure!(status == 200);
        let doc = roxmltree::Document::parse(&desc)?;
        let base = if let Some(url) = doc
            .descendants()
            .find(|n| n.has_tag_name("URLBase"))
            .and_then(|n| n.text())
        {
            url_checked(Url::parse(url.trim())?, binding.router)?
        } else {
            base
        };
        for node in doc.descendants().filter(|n| n.has_tag_name("service")) {
            let child = |tag: &str| {
                node.children()
                    .find(|n| n.has_tag_name(tag))
                    .and_then(|n| n.text())
                    .map(str::trim)
            };
            let Some(service) = child("serviceType") else {
                continue;
            };
            if !matches!(
                service,
                "urn:schemas-upnp-org:service:WANIPConnection:1"
                    | "urn:schemas-upnp-org:service:WANIPConnection:2"
                    | "urn:schemas-upnp-org:service:WANPPPConnection:1"
            ) {
                continue;
            }
            let url = url_checked(
                base.join(child("controlURL").context("IGD URL")?)?,
                binding.router,
            )?;
            return Ok(Self {
                binding,
                url,
                service: service.to_owned(),
                tag: format!("CT1-{}", hex::encode(nonce)),
            });
        }
        bail!("no supported IGD")
    }
    fn call(&self, op: &str, extra: &str) -> Result<(u16, String)> {
        let b = self.binding;
        let protocol = if b.protocol == 6 { "TCP" } else { "UDP" };
        let port = b.internal;
        let service = &self.service;
        let msg = format!(
            r#"<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:{op} xmlns:u="{service}"><NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>{protocol}</NewProtocol>{extra}</u:{op}></s:Body></s:Envelope>"#
        );
        http(b, &self.url, Some((&format!("{service}#{op}"), msg)))
    }
    pub(super) fn free(&self) -> Result<bool> {
        let (status, reply) = self.call("GetSpecificPortMappingEntry", "")?;
        absent(status, &reply)
    }
    // None is a foreign or absent entry. Some(0) is our own entry
    // without proof of a finite, enabled lease. It still needs deletion.
    fn our_lifetime(&self) -> Result<Option<u32>> {
        let (status, reply) = self.call("GetSpecificPortMappingEntry", "")?;
        if absent(status, &reply)? {
            return Ok(None);
        }
        let doc = roxmltree::Document::parse(&reply)?;
        if field(&doc, "NewInternalClient")?.parse::<Ipv4Addr>()? != self.binding.ip
            || field(&doc, "NewInternalPort")?.parse::<u16>()? != self.binding.internal
            || field(&doc, "NewPortMappingDescription")? != self.tag
        {
            return Ok(None);
        }
        let enabled = matches!(field(&doc, "NewEnabled"), Ok("1" | "true"));
        let remaining = field(&doc, "NewLeaseDuration")
            .ok()
            .and_then(|s| s.parse().ok());
        Ok(Some(if enabled { remaining.unwrap_or(0) } else { 0 }))
    }
    pub(super) fn add(&self, initial: bool) -> Result<u32> {
        ensure!(
            initial || self.our_lifetime()?.is_some_and(|n| n > 0),
            "IGD ownership changed"
        );
        let b = self.binding;
        let args = format!(
            "<NewInternalPort>{}</NewInternalPort><NewInternalClient>{}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{}</NewPortMappingDescription><NewLeaseDuration>{LIFE}</NewLeaseDuration>",
            b.internal, b.ip, self.tag
        );
        // A closed connection may mean the action succeeded and only
        // its HTTP reply was lost. The random ownership tag must still
        // match. Never accept silence as evidence of a successful renewal.
        match self.call("AddPortMapping", &args) {
            Ok((status, _)) => ensure!(status == 200),
            Err(e) if !initial => return Err(e),
            Err(_) => {}
        }
        self.our_lifetime()?.context("missing IGD ownership")
    }
    pub(super) fn remove(&self) -> Result<()> {
        if self.our_lifetime()?.is_some() {
            ensure!(self.call("DeletePortMapping", "")?.0 == 200);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transient_fault_does_not_confirm_deletion() {
        assert!(absent(500, "<r><errorCode>714</errorCode></r>").unwrap());
        assert!(!absent(200, "<r/>").unwrap());
        for body in [
            "<r/>",
            "<r><errorCode>501</errorCode></r>",
            "<r><errorCode>714</errorCode><errorCode>714</errorCode></r>",
        ] {
            assert!(absent(500, body).is_err());
        }
    }
    #[test]
    fn no_proxy_dns_metadata_or_foreign_control_target() {
        let g = [192, 168, 1, 1].into();
        for u in [
            "http://192.168.1.2/upnp",
            "http://example.invalid/",
            "http://169.254.169.254/",
            "http://user@192.168.1.1/",
            "http://192.168.1.1:3389/",
            "https://192.168.1.1/",
        ] {
            assert!(url_checked(u.parse().unwrap(), g).is_err());
        }
        assert!(url_checked("http://192.168.1.1:5000/control".parse().unwrap(), g).is_ok());
    }
}
