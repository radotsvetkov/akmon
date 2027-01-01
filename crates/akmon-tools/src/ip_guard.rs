//! Address checks behind the `web_fetch` SSRF guard.
//!
//! [`refuse_host`] judges the host written in a URL. [`GuardedResolver`] judges the addresses a name
//! resolves to at connection time, so a public name that points at an internal address is refused
//! too.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::Host;

const LOOPBACK: &str = "localhost URLs are not permitted";
const PRIVATE: &str = "private network URLs are not permitted";
const LINK_LOCAL: &str = "link-local URLs are not permitted (potential cloud metadata endpoint)";
const METADATA: &str = "cloud metadata endpoint blocked";
const SPECIAL: &str = "special-purpose network addresses are not permitted";

/// Why `host` must not be fetched, or `None` when it looks public.
pub(crate) fn refuse_host(host: &Host<&str>) -> Option<&'static str> {
    let name = match host {
        Host::Ipv4(v4) => return refuse_v4(*v4),
        Host::Ipv6(v6) => return refuse_v6(*v6),
        Host::Domain(name) => name.trim_end_matches('.').to_ascii_lowercase(),
    };
    if name == "localhost" || name.ends_with(".localhost") {
        return Some(LOOPBACK);
    }
    if matches!(
        name.as_str(),
        "metadata.google.internal" | "metadata.goog" | "metadata"
    ) {
        return Some(METADATA);
    }
    name.parse::<IpAddr>().ok().and_then(refuse_ip)
}

/// Why `ip` must not be contacted, or `None` for a public address.
pub(crate) fn refuse_ip(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => refuse_v4(v4),
        IpAddr::V6(v6) => refuse_v6(v6),
    }
}

fn refuse_v4(ip: Ipv4Addr) -> Option<&'static str> {
    match ip.octets() {
        // AWS/GCP/Azure, Azure platform endpoint, Alibaba.
        [169, 254, 169, 254] | [168, 63, 129, 16] | [100, 100, 100, 200] => Some(METADATA),
        [127, ..] => Some(LOOPBACK),
        // "This network": 0.0.0.0 reaches the local host on most systems.
        [0, ..] => Some(LOOPBACK),
        [169, 254, ..] => Some(LINK_LOCAL),
        _ if ip.is_private() => Some(PRIVATE),
        // Carrier-grade NAT.
        [100, 64..=127, ..] => Some(PRIVATE),
        // Protocol assignments, documentation, benchmarking, multicast, reserved and broadcast.
        [192, 0, 0 | 2, _]
        | [198, 18 | 19, ..]
        | [198, 51, 100, _]
        | [203, 0, 113, _]
        | [224..=255, ..] => Some(SPECIAL),
        _ => None,
    }
}

fn refuse_v6(ip: Ipv6Addr) -> Option<&'static str> {
    let s = ip.segments();
    let v4 = |hi: u16, lo: u16| {
        let ([a, b], [c, d]) = (hi.to_be_bytes(), lo.to_be_bytes());
        refuse_v4(Ipv4Addr::new(a, b, c, d))
    };
    if ip.is_loopback() || ip.is_unspecified() {
        return Some(LOOPBACK);
    }
    match s {
        // IPv4-mapped, and the deprecated IPv4-compatible form.
        [0, 0, 0, 0, 0, 0 | 0xffff, hi, lo] => v4(hi, lo),
        // NAT64 and 6to4 embed the IPv4 address that is really contacted.
        [0x64, 0xff9b, 0, 0, 0, 0, hi, lo] => v4(hi, lo),
        [0x2002, hi, lo, ..] => v4(hi, lo),
        [0xfe80..=0xfebf, ..] => Some(LINK_LOCAL),
        // Unique local and the deprecated site-local range.
        [0xfc00..=0xfdff | 0xfec0..=0xfeff, ..] => Some(PRIVATE),
        // Local NAT64, IPv4-translated, discard, Teredo and other assignments, documentation,
        // multicast.
        [0x64, 0xff9b, ..]
        | [0, 0, 0, 0, 0xffff, 0, ..]
        | [0x100, 0, 0, 0, ..]
        | [0x2001, 0..=0x1ff, ..]
        | [0x2001, 0xdb8, ..]
        | [0x3fff, ..]
        | [0xff00..=0xffff, ..] => Some(SPECIAL),
        _ => None,
    }
}

/// System resolver that refuses `host` when any of its addresses is not public.
///
/// Other names pass unchecked: with an HTTP proxy configured, the only name looked up here is the
/// proxy, which is usually internal on purpose.
pub(crate) struct GuardedResolver {
    /// Host of the URL being fetched.
    pub(crate) host: String,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let guarded = name
            .as_str()
            .trim_end_matches('.')
            .eq_ignore_ascii_case(self.host.trim_end_matches('.'));
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            if guarded && let Some(why) = addrs.iter().find_map(|a| refuse_ip(a.ip())) {
                return Err(format!("host resolves to an internal address: {why}").into());
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr as _;

    #[test]
    fn internal_addresses_are_refused_in_every_notation() {
        for ip in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "100.100.100.200",
            "127.1.2.3",
            "168.63.129.16",
            "169.254.1.1",
            "172.31.0.1",
            "192.0.0.1",
            "192.168.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::127.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b:1::1",
            "2002:7f00:1::",
            "2001::1",
            "2001:db8::1",
            "fe80::1",
            "fec0::1",
            "fd00:ec2::254",
            "ff02::1",
        ] {
            assert!(refuse_ip(ip.parse().expect("ip")).is_some(), "{ip}");
        }
    }

    #[test]
    fn public_addresses_are_accepted() {
        for ip in [
            "1.1.1.1",
            "100.63.0.1",
            "100.128.0.1",
            "172.32.0.1",
            "192.0.1.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:1.1.1.1",
            "64:ff9b::1.1.1.1",
        ] {
            assert_eq!(refuse_ip(ip.parse().expect("ip")), None, "{ip}");
        }
    }

    #[tokio::test]
    async fn resolver_refuses_the_target_but_not_other_names() {
        let lookup = |host: &str| {
            GuardedResolver { host: host.into() }
                .resolve(Name::from_str("localhost").expect("name"))
        };
        let Err(e) = lookup("LOCALHOST").await else {
            panic!("expected refusal");
        };
        assert!(e.to_string().contains("internal address"), "{e}");
        assert!(lookup("public.example").await.is_ok());
    }
}
