//! Overlay and instance-subnet allocation. Node `n` (n ≥ 1, never reused
//! while its record exists) gets overlay address `overlay.base + n` and
//! instance subnet `instance.base + n·256` (`/24`).

use std::fmt;
use std::net::Ipv4Addr;

/// An IPv4 network in CIDR notation (host bits must be zero).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Cidr {
    base: u32,
    prefix: u8,
}

impl Ipv4Cidr {
    pub const ZERO: Self = Self { base: 0, prefix: 0 };

    pub fn parse(text: &str) -> Option<Self> {
        let (addr, prefix) = text.trim().split_once('/')?;
        let addr: Ipv4Addr = addr.parse().ok()?;
        let prefix: u8 = prefix.parse().ok()?;
        if prefix > 32 {
            return None;
        }
        let base = u32::from(addr);
        (base & !Self::mask(prefix) == 0).then_some(Self { base, prefix })
    }

    fn mask(prefix: u8) -> u32 {
        if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix)) }
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// Number of addresses.
    pub fn size(&self) -> u64 {
        1u64 << (32 - u32::from(self.prefix))
    }

    pub fn overlaps(&self, other: &Ipv4Cidr) -> bool {
        let prefix = self.prefix.min(other.prefix);
        let mask = Self::mask(prefix);
        self.base & mask == other.base & mask
    }

    pub fn contains(&self, addr: Ipv4Addr) -> bool {
        u32::from(addr) & Self::mask(self.prefix) == self.base
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.base), self.prefix)
    }
}

/// Address plan of the fleet.
#[derive(Clone, Copy, Debug)]
pub struct Ipam {
    pub overlay: Ipv4Cidr,
    pub instances: Ipv4Cidr,
}

impl Ipam {
    /// How many node indexes fit (index 0 is never used: it would be the
    /// network address / the first subnet).
    pub fn capacity(&self) -> u32 {
        let overlay_hosts = self.overlay.size().saturating_sub(2);
        let subnets = (self.instances.size() / 256).saturating_sub(1);
        u32::try_from(overlay_hosts.min(subnets)).unwrap_or(u32::MAX)
    }

    /// The overlay address of node index 1: the first node, the server itself when self-hosted.
    pub fn first_overlay_address(overlay: Ipv4Cidr) -> Option<Ipv4Addr> {
        (overlay.size() >= 4).then(|| Ipv4Addr::from(overlay.base + 1))
    }

    pub fn overlay_address(&self, index: u32) -> Option<Ipv4Addr> {
        (index >= 1 && index <= self.capacity()).then(|| Ipv4Addr::from(self.overlay.base + index))
    }

    pub fn instance_subnet(&self, index: u32) -> Option<Ipv4Cidr> {
        (index >= 1 && index <= self.capacity())
            .then(|| Ipv4Cidr { base: self.instances.base + (index << 8), prefix: 24 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(text: &str) -> Ipv4Cidr {
        Ipv4Cidr::parse(text).unwrap_or(Ipv4Cidr::ZERO)
    }

    #[test]
    fn parsing() {
        assert_eq!(cidr("10.90.0.0/16").to_string(), "10.90.0.0/16");
        assert!(Ipv4Cidr::parse("10.90.0.1/16").is_none());
        assert!(Ipv4Cidr::parse("10.90.0.0/33").is_none());
        assert!(Ipv4Cidr::parse("fd00::/8").is_none());
        assert!(cidr("10.96.0.0/12").overlaps(&cidr("10.100.0.0/16")));
        assert!(!cidr("10.96.0.0/12").overlaps(&cidr("10.90.0.0/16")));
        assert!(cidr("10.90.0.0/16").contains(Ipv4Addr::new(10, 90, 3, 4)));
    }

    #[test]
    fn allocation() {
        let ipam = Ipam { overlay: cidr("10.90.0.0/16"), instances: cidr("10.96.0.0/12") };
        assert_eq!(ipam.capacity(), 4095);
        assert_eq!(ipam.overlay_address(7), Some(Ipv4Addr::new(10, 90, 0, 7)));
        assert_eq!(ipam.instance_subnet(7).map(|c| c.to_string()).as_deref(), Some("10.96.7.0/24"));
        assert_eq!(ipam.instance_subnet(4095).map(|c| c.to_string()).as_deref(), Some("10.111.255.0/24"));
        assert_eq!(ipam.overlay_address(0), None);
        assert_eq!(ipam.overlay_address(4096), None);
        let small = Ipam { overlay: cidr("10.90.0.0/29"), instances: cidr("10.96.0.0/16") };
        assert_eq!(small.capacity(), 6);
    }
}
