//! IP address helper.

use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpVersion {
    V4 = 4,
    V6 = 6,
}

/// Returns the IP version, or `None` for an invalid address.
pub fn ip_version(ip: &str) -> Option<IpVersion> {
    if ip.parse::<Ipv6Addr>().is_ok() {
        Some(IpVersion::V6)
    } else if ip.parse::<Ipv4Addr>().is_ok() {
        Some(IpVersion::V4)
    } else {
        None
    }
}

/// IPv4 address as an unsigned 32-bit number.
pub fn ip_long(ip: &str) -> Option<u32> {
    ip.parse::<Ipv4Addr>().ok().map(u32::from)
}

/// IPv6 address as eight 16-bit groups, e.g. `2600:3c00::` -> `[0x2600, 0x3c00, 0, 0, 0, 0, 0, 0]`.
pub fn ip6_array(ip: &str) -> Option<[u16; 8]> {
    ip.parse::<Ipv6Addr>().ok().map(|a| a.segments())
}

/// Canonical (compressed, lowercase) text form of an IPv6 address.
pub fn normalize_ipv6(ip: &str) -> Option<String> {
    ip.parse::<Ipv6Addr>().ok().map(|a| a.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version() {
        assert_eq!(ip_version("66.249.76.243"), Some(IpVersion::V4));
        assert_eq!(ip_version("2600:3c00::"), Some(IpVersion::V6));
        assert_eq!(ip_version("not an ip"), None);
        assert_eq!(ip_version(""), None);
    }

    #[test]
    fn long() {
        assert_eq!(ip_long("66.249.76.243"), Some(1_123_634_419));
        assert_eq!(ip_long("255.255.255.255"), Some(u32::MAX));
    }

    #[test]
    fn ipv6() {
        assert_eq!(
            ip6_array("2600:3c00::"),
            Some([0x2600, 0x3c00, 0, 0, 0, 0, 0, 0])
        );
        assert_eq!(
            normalize_ipv6("2001:0DB8:0000:0000:0000:0000:0000:0001").as_deref(),
            Some("2001:db8::1")
        );
    }
}
