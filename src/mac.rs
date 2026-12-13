//! MAC addresses, read from the kernel neighbour table.
//!
//! `/proc/net/arp` is world-readable, so this needs no root, no raw sockets and
//! no ARP requests of our own — the TCP probes the scan is already making are
//! what populates the table in the first place.

use std::collections::HashMap;
use std::net::Ipv4Addr;

const ARP_PATH: &str = "/proc/net/arp";

/// `ATF_COM`: the kernel has a complete entry. Without it the hardware address
/// column is a placeholder.
const ATF_COM: u32 = 0x2;

/// The whole neighbour table, `ip -> mac`. An unreadable file is an empty
/// table, not an error: a host with no entry simply has no MAC to show.
pub fn read_table() -> HashMap<Ipv4Addr, [u8; 6]> {
    std::fs::read_to_string(ARP_PATH)
        .map(|text| parse_table(&text))
        .unwrap_or_default()
}

fn parse_table(text: &str) -> HashMap<Ipv4Addr, [u8; 6]> {
    // First line is the column header.
    text.lines().skip(1).filter_map(parse_line).collect()
}

/// One row: `IP address  HW type  Flags  HW address  Mask  Device`.
fn parse_line(line: &str) -> Option<(Ipv4Addr, [u8; 6])> {
    let mut f = line.split_whitespace();
    let ip: Ipv4Addr = f.next()?.parse().ok()?;
    let _hw_type = f.next()?;
    let flags = u32::from_str_radix(f.next()?.trim_start_matches("0x"), 16).ok()?;
    if flags & ATF_COM == 0 {
        return None;
    }
    parse_mac(f.next()?).map(|mac| (ip, mac))
}

/// Six colon-separated octets. `00:00:00:00:00:00` is what the kernel writes
/// while an entry is still being resolved, so it means "no MAC", not a device
/// with the all-zero address.
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut seen = 0;
    for (i, part) in s.split(':').enumerate() {
        if i >= mac.len() || part.len() != 2 {
            return None;
        }
        mac[i] = u8::from_str_radix(part, 16).ok()?;
        seen = i + 1;
    }
    (seen == mac.len() && mac != [0; 6]).then_some(mac)
}

/// Lowercase, colon-separated, as the kernel writes it.
pub fn text(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str =
        "IP address       HW type     Flags       HW address            Mask     Device\n";

    #[test]
    fn a_resolved_entry_yields_its_mac() {
        let table = parse_table(&format!(
            "{HEADER}192.168.1.254    0x1         0x2         00:00:5e:00:53:01     *        eth0\n"
        ));
        assert_eq!(
            table.get(&Ipv4Addr::new(192, 168, 1, 254)),
            Some(&[0x00, 0x00, 0x5e, 0x00, 0x53, 0x01])
        );
    }

    #[test]
    fn an_incomplete_entry_is_no_mac() {
        // The all-zero address is the kernel's placeholder, and the flags say
        // the entry is not resolved yet either.
        let table = parse_table(&format!(
            "{HEADER}192.168.1.7      0x1         0x0         00:00:00:00:00:00     *        eth0\n"
        ));
        assert!(table.is_empty());
        // Complete flags but a zero address: still no MAC.
        assert_eq!(parse_mac("00:00:00:00:00:00"), None);
    }

    #[test]
    fn a_malformed_line_is_skipped() {
        let table = parse_table(&format!(
            "{HEADER}\
             not an arp line\n\
             \n\
             192.168.1.1      0x1         0x2         zz:zz:zz:zz:zz:zz     *        eth0\n\
             192.168.1.2      0x1         0x2         00:00:5e:00:53        *        eth0\n\
             192.168.1.3      0x1         0x2         00:00:5e:00:53:01:00  *        eth0\n\
             192.168.1.9      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0\n"
        ));
        assert_eq!(table.len(), 1, "only the well-formed row counts");
        assert!(table.contains_key(&Ipv4Addr::new(192, 168, 1, 9)));
    }

    #[test]
    fn a_header_only_table_is_empty() {
        assert!(parse_table(HEADER).is_empty());
    }

    #[test]
    fn macs_render_lowercase() {
        assert_eq!(
            text(&[0x00, 0x00, 0x5e, 0x00, 0x53, 0x01]),
            "00:00:5e:00:53:01"
        );
    }
}
