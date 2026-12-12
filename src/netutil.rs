//! Minimal CIDR matching and client IP resolution behind trusted proxies.

use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    /// Parses `10.0.0.0/8`, `::1/128` or a bare address (host route).
    pub fn parse(raw: &str) -> Option<Self> {
        let (addr, prefix) = match raw.split_once('/') {
            Some((a, p)) => (a.parse::<IpAddr>().ok()?, Some(p.parse::<u8>().ok()?)),
            None => (raw.parse::<IpAddr>().ok()?, None),
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        (prefix <= max).then_some(Self { addr, prefix })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, canonical(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(self.prefix)).unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(self.prefix)).unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for IpNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// IPv4-mapped IPv6 addresses are treated as IPv4.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// Resolves the client address. `X-Forwarded-For` is only honoured when the
/// direct peer is a trusted proxy; the right-most untrusted hop wins so a
/// client cannot spoof its address by prepending entries.
pub fn client_ip(peer: Option<IpAddr>, forwarded_for: Option<&str>, trusted: &[IpNet]) -> Option<IpAddr> {
    let peer = peer.map(canonical)?;
    let is_trusted = |ip: IpAddr| trusted.iter().any(|net| net.contains(ip));
    if !is_trusted(peer) {
        return Some(peer);
    }
    let Some(header) = forwarded_for else {
        return Some(peer);
    };
    let mut candidate = peer;
    for hop in header.rsplit(',') {
        match hop.trim().parse::<IpAddr>() {
            Ok(ip) => {
                let ip = canonical(ip);
                candidate = ip;
                if !is_trusted(ip) {
                    return Some(ip);
                }
            }
            Err(_) => return Some(candidate),
        }
    }
    Some(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))
    }

    #[test]
    fn cidr_matching() {
        let net = IpNet::parse("10.0.0.0/8");
        assert!(net.is_some_and(|n| n.contains(ip("10.1.2.3"))));
        assert!(net.is_some_and(|n| !n.contains(ip("11.0.0.1"))));
        assert!(IpNet::parse("::1").is_some_and(|n| n.contains(ip("::1"))));
        assert!(IpNet::parse("0.0.0.0/0").is_some_and(|n| n.contains(ip("8.8.8.8"))));
        assert!(IpNet::parse("10.0.0.0/33").is_none());
        assert!(IpNet::parse("127.0.0.1/32").is_some_and(|n| n.contains(ip("::ffff:127.0.0.1"))));
    }

    #[test]
    fn forwarded_for_only_from_trusted_peers() {
        let trusted = IpNet::parse("172.16.0.0/12").into_iter().collect::<Vec<_>>();
        // Untrusted peer: header ignored.
        assert_eq!(client_ip(Some(ip("8.8.8.8")), Some("1.1.1.1"), &trusted), Some(ip("8.8.8.8")));
        // Trusted peer: right-most untrusted hop.
        assert_eq!(
            client_ip(Some(ip("172.17.0.1")), Some("6.6.6.6, 9.9.9.9, 172.18.0.2"), &trusted),
            Some(ip("9.9.9.9"))
        );
        // Garbage entry stops the walk.
        assert_eq!(client_ip(Some(ip("172.17.0.1")), Some("bogus"), &trusted), Some(ip("172.17.0.1")));
    }
}
