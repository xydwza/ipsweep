//! The machine's own IPv4 interfaces, and which one carries the default route.
//!
//! Read from the kernel directly: `getifaddrs` for the addresses and netmasks,
//! `/proc/net/route` for the default route. Neither needs root and neither
//! shells out to `ip`.
//!
//! `getifaddrs` comes from `libc`, which this crate already depends on, so no
//! new dependency is added to list addresses. The obvious candidate, the
//! `if-addrs` crate, is a thin wrapper around this same call — a wrapper is not
//! worth a new entry in the tree when the call is twenty lines.

use std::net::Ipv4Addr;

const ROUTE_PATH: &str = "/proc/net/route";

/// `RTF_UP`: the route is usable. A withdrawn route is still listed.
const RTF_UP: u32 = 0x0001;

/// One local IPv4 address and the interface carrying it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Iface {
    pub name: String,
    pub addr: Ipv4Addr,
    /// Prefix length, from the interface's netmask.
    pub prefix: u8,
}

impl Iface {
    /// The network this address sits on.
    pub fn network(&self) -> Ipv4Addr {
        network(self.addr, self.prefix)
    }

    /// `192.168.1.0/24`.
    pub fn cidr(&self) -> String {
        format!("{}/{}", self.network(), self.prefix)
    }
}

/// The netmask for a prefix length, as a host-order `u32`.
///
/// `/0` is a real prefix and would otherwise shift a `u32` by 32, which panics
/// in debug and is undefined in release.
pub fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix.min(32))
    }
}

/// The network an address belongs to. `/32` keeps the address as it is, `/0`
/// collapses to `0.0.0.0`.
pub fn network(addr: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(addr) & mask(prefix))
}

/// Every local IPv4 address, one entry per interface.
///
/// An interface with several IPv4 addresses gets one entry each, and an
/// interface with none (a down link, or IPv6-only) gets none.
pub fn interfaces() -> Vec<Iface> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills in a list this process owns, which is released
    // with freeifaddrs below. A non-zero return means it filled in nothing.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return out;
    }
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: `cur` is a node of the list getifaddrs just returned, and the
        // loop walks it with `ifa_next` until null.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_addr.is_null() || ifa.ifa_netmask.is_null() {
            continue;
        }
        // SAFETY: both pointers are non-null; the family is what decides
        // whether the sockaddr_in cast below is valid.
        if unsafe { (*ifa.ifa_addr).sa_family as i32 } != libc::AF_INET {
            continue;
        }
        // SAFETY: the family is AF_INET, so both pointers are sockaddr_in.
        let (addr, netmask) = unsafe {
            (
                (*(ifa.ifa_addr as *const libc::sockaddr_in))
                    .sin_addr
                    .s_addr,
                (*(ifa.ifa_netmask as *const libc::sockaddr_in))
                    .sin_addr
                    .s_addr,
            )
        };
        // s_addr is big-endian in memory; from_be gives the number whose value
        // is the address.
        // SAFETY: ifa_name is a NUL-terminated C string owned by the list.
        let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        out.push(Iface {
            name,
            addr: Ipv4Addr::from(u32::from_be(addr)),
            prefix: u32::from_be(netmask).count_ones() as u8,
        });
    }
    // SAFETY: head is what getifaddrs returned, freed exactly once.
    unsafe { libc::freeifaddrs(head) };
    out
}

/// The interface the kernel routes everything else through.
pub fn default_route() -> Option<String> {
    std::fs::read_to_string(ROUTE_PATH)
        .ok()
        .and_then(|text| parse_default_route(&text))
}

/// Pick the default route out of a `/proc/net/route` listing.
///
/// Columns: `Iface Destination Gateway Flags RefCnt Use Metric Mask ...`, with
/// the addresses in little-endian hex. A default route is the one that matches
/// everything: no destination bits and no mask.
pub fn parse_default_route(text: &str) -> Option<String> {
    let mut best: Option<(u32, &str)> = None;
    // First line is the column header.
    for line in text.lines().skip(1) {
        let mut f = line.split_whitespace();
        let (Some(iface), Some(dest), Some(_gw), Some(flags), _, _, Some(metric), Some(mask)) = (
            f.next(),
            f.next(),
            f.next(),
            f.next(),
            f.next(),
            f.next(),
            f.next(),
            f.next(),
        ) else {
            continue;
        };
        let (Ok(dest), Ok(flags), Ok(metric), Ok(mask)) = (
            u32::from_str_radix(dest, 16),
            u32::from_str_radix(flags, 16),
            metric.parse::<u32>(),
            u32::from_str_radix(mask, 16),
        ) else {
            continue;
        };
        if dest != 0 || mask != 0 || flags & RTF_UP == 0 {
            continue;
        }
        // A machine can hold several defaults with different metrics, and the
        // kernel uses the lowest. Picking the first would follow the file's
        // order instead, which is not the same thing.
        if best.is_none_or(|(m, _)| metric < m) {
            best = Some((metric, iface));
        }
    }
    best.map(|(_, iface)| iface.to_string())
}

/// The interfaces as the picker shows them: the default route's first, then
/// the rest by name.
///
/// The second field says whether that entry carries the default route, so a
/// caller does not have to match names itself.
pub fn picker(ifaces: &[Iface], default: Option<&str>) -> Vec<(Iface, bool)> {
    let mut out: Vec<(Iface, bool)> = ifaces
        .iter()
        .map(|i| (i.clone(), default == Some(i.name.as_str())))
        .collect();
    // By name first, then the default floated to the top. Both sorts are
    // stable, so the name order survives inside each group and a machine with
    // several interfaces still lists them the same way every run.
    out.sort_by(|a, b| a.0.name.cmp(&b.0.name));
    out.sort_by_key(|(_, is_default)| !*is_default);
    out
}

/// One picker entry, e.g. `wlan0  192.168.1.0/24`.
///
/// ASCII only: the picker is rendered in a proportional font, and no bundled
/// face is guaranteed to carry a marker symbol. See `app::SAFE_GLYPHS`.
pub fn picker_label(iface: &Iface, is_default: bool) -> String {
    if is_default {
        format!("{}  {}  (default route)", iface.name, iface.cidr())
    } else {
        format!("{}  {}", iface.name, iface.cidr())
    }
}

/// This machine's interfaces, default route first. Logs one line and returns an
/// empty list when nothing can be enumerated: the picker is a convenience, and
/// the application has to work without it.
pub fn local() -> Vec<(Iface, bool)> {
    let ifaces = interfaces();
    if ifaces.is_empty() {
        eprintln!("ipsweep: no local IPv4 interfaces found, the target picker is empty");
    }
    let default = default_route();
    picker(&ifaces, default.as_deref())
}

/// The default route's network in CIDR form, for prefilling the Targets field.
pub fn default_cidr(ifaces: &[(Iface, bool)]) -> Option<String> {
    ifaces
        .iter()
        .find(|(_, is_default)| *is_default)
        .map(|(iface, _)| iface.cidr())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, addr: [u8; 4], prefix: u8) -> Iface {
        Iface {
            name: name.to_string(),
            addr: Ipv4Addr::from(addr),
            prefix,
        }
    }

    const HEADER: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";

    // ---- network arithmetic ----

    #[test]
    fn the_network_masks_off_the_host_bits() {
        assert_eq!(
            network(Ipv4Addr::new(192, 168, 1, 11), 24),
            Ipv4Addr::new(192, 168, 1, 0)
        );
        assert_eq!(
            network(Ipv4Addr::new(10, 20, 30, 40), 8),
            Ipv4Addr::new(10, 0, 0, 0)
        );
        assert_eq!(
            network(Ipv4Addr::new(172, 16, 5, 5), 12),
            Ipv4Addr::new(172, 16, 0, 0)
        );
    }

    #[test]
    fn a_slash_32_is_the_address_itself() {
        let addr = Ipv4Addr::new(192, 168, 1, 11);
        assert_eq!(mask(32), u32::MAX);
        assert_eq!(network(addr, 32), addr);
    }

    /// `/0` would shift a u32 by 32. That panics in debug and is undefined in
    /// release, so it is the one prefix that must be special-cased.
    #[test]
    fn a_slash_0_is_everything() {
        assert_eq!(mask(0), 0);
        assert_eq!(
            network(Ipv4Addr::new(192, 168, 1, 11), 0),
            Ipv4Addr::UNSPECIFIED
        );
    }

    #[test]
    fn an_address_already_on_the_boundary_is_unchanged() {
        for addr in [
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(10, 0, 0, 0),
            Ipv4Addr::new(0, 0, 0, 0),
        ] {
            assert_eq!(network(addr, 24), network(network(addr, 24), 24));
        }
        assert_eq!(
            network(Ipv4Addr::new(192, 168, 1, 0), 24),
            Ipv4Addr::new(192, 168, 1, 0)
        );
    }

    #[test]
    fn a_prefix_beyond_32_is_clamped_rather_than_overflowing() {
        assert_eq!(mask(33), u32::MAX);
        assert_eq!(mask(255), u32::MAX);
    }

    #[test]
    fn a_cidr_uses_the_network_not_the_address() {
        assert_eq!(
            iface("wlan0", [192, 168, 1, 11], 24).cidr(),
            "192.168.1.0/24"
        );
        assert_eq!(
            iface("br-iot", [192, 168, 14, 10], 24).cidr(),
            "192.168.14.0/24"
        );
        assert_eq!(iface("lo", [127, 0, 0, 1], 8).cidr(), "127.0.0.0/8");
    }

    // ---- default route ----

    #[test]
    fn the_default_route_is_the_one_that_matches_everything() {
        let text = format!(
            "{HEADER}\
             wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
             wlan0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0\n\
             br-iot\t000EA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
        );
        assert_eq!(parse_default_route(&text).as_deref(), Some("wlan0"));
    }

    /// A route that is down is still in the file, and is not the default route.
    #[test]
    fn a_withdrawn_default_route_is_ignored() {
        let text = format!(
            "{HEADER}\
             wlan0\t00000000\t0101A8C0\t0002\t0\t0\t600\t00000000\t0\t0\t0\n"
        );
        assert_eq!(parse_default_route(&text), None);
    }

    /// Two defaults: the kernel uses the lower metric, not the first line.
    #[test]
    fn the_lowest_metric_wins_among_several_defaults() {
        let text = format!(
            "{HEADER}\
             wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
             eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
        );
        assert_eq!(parse_default_route(&text).as_deref(), Some("eth0"));
    }

    #[test]
    fn a_header_only_route_table_has_no_default_route() {
        assert_eq!(parse_default_route(HEADER), None);
        assert_eq!(parse_default_route(""), None);
    }

    #[test]
    fn malformed_route_lines_are_skipped_not_fatal() {
        let text = format!(
            "{HEADER}\
             not a route\n\
             \n\
             wlan0\tzzzzzzzz\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
             eth0\t00000000\t0101A8C0\t0003\t0\t0\tnope\t00000000\t0\t0\t0\n\
             virbr0\t00000000\t00000000\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
        );
        // The one well-formed default route still wins.
        assert_eq!(parse_default_route(&text).as_deref(), Some("virbr0"));
    }

    // ---- picker ----

    #[test]
    fn the_default_route_interface_comes_first_and_is_marked() {
        let ifaces = vec![
            iface("wlan0", [192, 168, 1, 11], 24),
            iface("br-iot", [192, 168, 14, 10], 24),
            iface("virbr0", [192, 168, 122, 1], 24),
        ];
        let listed = picker(&ifaces, Some("wlan0"));
        let names: Vec<&str> = listed.iter().map(|(i, _)| i.name.as_str()).collect();
        assert_eq!(names, ["wlan0", "br-iot", "virbr0"]);
        assert!(listed[0].1, "the first entry is the default route");
        assert!(listed[1..].iter().all(|(_, d)| !*d));

        // The default route is not always the alphabetically first name.
        let listed = picker(&ifaces, Some("virbr0"));
        let names: Vec<&str> = listed.iter().map(|(i, _)| i.name.as_str()).collect();
        assert_eq!(names, ["virbr0", "br-iot", "wlan0"]);
    }

    /// No default route (or a name that is not among the addresses) leaves
    /// every entry unmarked, in plain name order.
    #[test]
    fn without_a_default_route_the_list_is_just_sorted_by_name() {
        let ifaces = vec![
            iface("wlan0", [192, 168, 1, 11], 24),
            iface("br-iot", [192, 168, 14, 10], 24),
        ];
        for default in [None, Some("eth9")] {
            let listed = picker(&ifaces, default);
            let names: Vec<&str> = listed.iter().map(|(i, _)| i.name.as_str()).collect();
            assert_eq!(names, ["br-iot", "wlan0"], "default={default:?}");
            assert!(listed.iter().all(|(_, d)| !*d));
        }
    }

    #[test]
    fn an_empty_interface_list_yields_an_empty_picker() {
        assert!(picker(&[], Some("wlan0")).is_empty());
        assert_eq!(default_cidr(&[]), None);
    }

    #[test]
    fn the_picker_label_names_the_interface_its_network_and_the_default_route() {
        let wlan = iface("wlan0", [192, 168, 1, 11], 24);
        assert_eq!(
            picker_label(&wlan, true),
            "wlan0  192.168.1.0/24  (default route)"
        );
        assert_eq!(picker_label(&wlan, false), "wlan0  192.168.1.0/24");
        // ASCII, so no bundled face has to carry a symbol for it.
        assert!(picker_label(&wlan, true).is_ascii());
    }

    #[test]
    fn the_prefill_is_the_default_routes_network() {
        let ifaces = vec![
            iface("wlan0", [192, 168, 1, 11], 24),
            iface("br-iot", [192, 168, 14, 10], 24),
        ];
        let listed = picker(&ifaces, Some("br-iot"));
        assert_eq!(default_cidr(&listed).as_deref(), Some("192.168.14.0/24"));
    }

    // ---- this machine ----

    /// Enumerating the real interfaces is allowed to return anything, or
    /// nothing: the test only pins that it never panics and never produces a
    /// nonsense prefix. Nothing here depends on this machine's setup.
    #[test]
    fn enumerating_this_machine_is_safe() {
        for iface in interfaces() {
            assert!(!iface.name.is_empty());
            assert!(iface.prefix <= 32, "{iface:?}");
        }
        for (iface, _) in local() {
            assert!(iface.prefix <= 32, "{iface:?}");
        }
    }
}
