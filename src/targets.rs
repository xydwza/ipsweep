//! Target expression parsing: CIDR, last-octet range, single IP, and lists of
//! any of those separated by commas or whitespace.

use std::net::Ipv4Addr;

/// Hard cap on one parsed target list. A fat-fingered `10.0.0.0/8` would
/// otherwise allocate a 16-million entry table before the user notices.
pub const MAX_TARGETS: usize = 1 << 20;

/// Expand a user expression into a sorted, de-duplicated host list.
pub fn parse_targets(input: &str) -> Result<Vec<Ipv4Addr>, String> {
    let mut out = Vec::new();
    for tok in input
        .split([',', ' ', '\t', '\n', '\r'])
        .filter(|t| !t.is_empty())
    {
        parse_one(tok, &mut out)?;
    }
    if out.is_empty() {
        return Err("no targets given".to_string());
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

fn check_room(already: usize, extra: usize) -> Result<(), String> {
    if already + extra > MAX_TARGETS {
        return Err(format!(
            "too many targets: this expression needs {} addresses, limit is {MAX_TARGETS}",
            already + extra
        ));
    }
    Ok(())
}

fn parse_one(tok: &str, out: &mut Vec<Ipv4Addr>) -> Result<(), String> {
    if let Some((addr, bits)) = tok.split_once('/') {
        let ip: Ipv4Addr = addr
            .parse()
            .map_err(|_| format!("invalid CIDR address '{tok}'"))?;
        let bits: u32 = bits
            .parse()
            .map_err(|_| format!("invalid CIDR prefix length '{tok}' (expected 0-32)"))?;
        if bits > 32 {
            return Err(format!("CIDR prefix length must be 0-32: '{tok}'"));
        }
        let mask = if bits == 0 {
            0
        } else {
            u32::MAX << (32 - bits)
        };
        let start = u32::from(ip) & mask;
        let end = start | !mask;
        // Check the size before expanding: pushing 16M entries and then
        // erroring would cost ~64 MiB for nothing.
        check_room(out.len(), (end - start) as usize + 1)?;
        for v in start..=end {
            out.push(Ipv4Addr::from(v));
        }
        return Ok(());
    }

    if let Some((head, tail)) = tok.split_once('-') {
        let ip: Ipv4Addr = head
            .parse()
            .map_err(|_| format!("invalid range start '{tok}' (expected 192.168.1.1-254)"))?;
        let last: u32 = tail.parse().map_err(|_| {
            format!("invalid range end '{tok}' (expected a last octet, e.g. 192.168.1.1-254)")
        })?;
        if last > 255 {
            return Err(format!("range end must be 0-255: '{tok}'"));
        }
        let o = ip.octets();
        let first = u32::from(o[3]);
        if last < first {
            return Err(format!("range end is before range start: '{tok}'"));
        }
        check_room(out.len(), (last - first) as usize + 1)?;
        for l in first..=last {
            out.push(Ipv4Addr::new(o[0], o[1], o[2], l as u8));
        }
        return Ok(());
    }

    let ip: Ipv4Addr = tok
        .parse()
        .map_err(|_| format!("invalid IP address '{tok}'"))?;
    out.push(ip);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Vec<Ipv4Addr> {
        parse_targets(s).unwrap()
    }

    #[test]
    fn single_ip() {
        assert_eq!(v("127.0.0.1"), vec![Ipv4Addr::new(127, 0, 0, 1)]);
    }

    #[test]
    fn cidr_slash_30() {
        assert_eq!(
            v("192.168.1.0/30"),
            vec![
                Ipv4Addr::new(192, 168, 1, 0),
                Ipv4Addr::new(192, 168, 1, 1),
                Ipv4Addr::new(192, 168, 1, 2),
                Ipv4Addr::new(192, 168, 1, 3),
            ]
        );
    }

    #[test]
    fn cidr_masks_host_bits() {
        // 192.168.1.77/30 is the same network as 192.168.1.76/30.
        assert_eq!(
            v("192.168.1.77/30"),
            vec![
                Ipv4Addr::new(192, 168, 1, 76),
                Ipv4Addr::new(192, 168, 1, 77),
                Ipv4Addr::new(192, 168, 1, 78),
                Ipv4Addr::new(192, 168, 1, 79),
            ]
        );
        assert_eq!(v("192.168.1.77/30"), v("192.168.1.76/30"));
    }

    #[test]
    fn cidr_slash_32_is_one_host() {
        assert_eq!(v("10.1.2.3/32"), vec![Ipv4Addr::new(10, 1, 2, 3)]);
    }

    #[test]
    fn last_octet_range() {
        assert_eq!(
            v("192.168.1.1-3"),
            vec![
                Ipv4Addr::new(192, 168, 1, 1),
                Ipv4Addr::new(192, 168, 1, 2),
                Ipv4Addr::new(192, 168, 1, 3),
            ]
        );
    }

    #[test]
    fn single_host_range_is_allowed() {
        assert_eq!(v("10.0.0.5-5"), vec![Ipv4Addr::new(10, 0, 0, 5)]);
    }

    #[test]
    fn comma_and_space_list() {
        assert_eq!(
            v("127.0.0.2, 127.0.0.1  127.0.0.3"),
            vec![
                Ipv4Addr::new(127, 0, 0, 1),
                Ipv4Addr::new(127, 0, 0, 2),
                Ipv4Addr::new(127, 0, 0, 3),
            ]
        );
    }

    #[test]
    fn duplicates_are_removed() {
        assert_eq!(
            v("127.0.0.1,127.0.0.1 127.0.0.1/32"),
            vec![Ipv4Addr::new(127, 0, 0, 1)]
        );
    }

    #[test]
    fn invalid_input_is_an_error_not_a_panic() {
        for bad in [
            "",
            "   ",
            "not-an-ip",
            "999.1.1.1",
            "192.168.1.1-",
            "192.168.1.1-999",
            "192.168.1.9-1",
            "192.168.1.1/33",
            "192.168.1.1/abc",
            "192.168.1/24",
            "-5",
            "/24",
        ] {
            assert!(parse_targets(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn oversize_input_is_rejected() {
        // /8 expands past MAX_TARGETS; we must refuse rather than allocate.
        let err = parse_targets("10.0.0.0/8").unwrap_err();
        assert!(err.contains("too many targets"), "got: {err}");
    }
}
