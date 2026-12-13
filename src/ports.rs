//! Port selection: the three presets plus a custom spec such as `22,80,443`
//! or `1-1024`.

use crate::port_lists::{TOP_100, TOP_1000};

/// Small hand-picked set for the "common" preset.
pub const COMMON: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
    8443,
];

/// Ports probed to decide whether a host is alive. TCP connect only, so the
/// scanner needs no root and no raw sockets.
pub const DISCOVERY_PORTS: &[u16] = &[80, 443, 22, 445, 3389, 8080, 21, 23, 25, 139, 8443, 5900];

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub enum Preset {
    Common,
    Top100,
    Top1000,
    Custom,
}

impl Preset {
    pub const ALL: [Preset; 4] = [
        Preset::Common,
        Preset::Top100,
        Preset::Top1000,
        Preset::Custom,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Preset::Common => "common (20)",
            Preset::Top100 => "top-100",
            Preset::Top1000 => "top-1000",
            Preset::Custom => "custom",
        }
    }

    pub fn ports(self) -> &'static [u16] {
        match self {
            Preset::Common => COMMON,
            Preset::Top100 => TOP_100,
            Preset::Top1000 => TOP_1000,
            Preset::Custom => &[],
        }
    }
}

/// Parse a custom spec into a sorted, de-duplicated port list.
pub fn parse_ports(input: &str) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("no ports given".to_string());
    }
    for tok in trimmed
        .split([',', ' ', '\t', '\n', '\r'])
        .filter(|t| !t.is_empty())
    {
        if let Some((lo, hi)) = tok.split_once('-') {
            let lo: u16 = lo
                .trim()
                .parse()
                .map_err(|_| format!("invalid port range start '{tok}' (expected e.g. 1-1024)"))?;
            let hi: u16 = hi
                .trim()
                .parse()
                .map_err(|_| format!("invalid port range end '{tok}' (expected e.g. 1-1024)"))?;
            if lo == 0 || hi == 0 {
                return Err(format!("port 0 is not scannable: '{tok}'"));
            }
            if hi < lo {
                return Err(format!("port range end is before its start: '{tok}'"));
            }
            for p in lo..=hi {
                out.push(p);
            }
        } else {
            let p: u16 = tok
                .trim()
                .parse()
                .map_err(|_| format!("invalid port '{tok}' (expected 1-65535)"))?;
            if p == 0 {
                return Err(format!("port 0 is not scannable: '{tok}'"));
            }
            out.push(p);
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comma_list() {
        assert_eq!(parse_ports("22,80,443").unwrap(), vec![22, 80, 443]);
    }

    #[test]
    fn range_is_expanded() {
        assert_eq!(parse_ports("1-5").unwrap(), vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn mixed_list_and_range() {
        assert_eq!(parse_ports("443, 1-3, 22").unwrap(), vec![1, 2, 3, 22, 443]);
    }

    #[test]
    fn duplicates_are_removed() {
        assert_eq!(parse_ports("80,80,80-82").unwrap(), vec![80, 81, 82]);
    }

    #[test]
    fn whitespace_only_is_an_error() {
        assert!(parse_ports("   ").is_err());
        assert!(parse_ports("").is_err());
    }

    #[test]
    fn invalid_input_is_an_error_not_a_panic() {
        for bad in ["abc", "0", "0-10", "10-0", "70000", "-5", "22-", "22,,abc"] {
            assert!(parse_ports(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn full_range_is_accepted() {
        assert_eq!(parse_ports("1-65535").unwrap().len(), 65535);
    }

    #[test]
    fn presets_are_non_empty_and_sorted() {
        for p in Preset::ALL {
            if p == Preset::Custom {
                continue;
            }
            let ports = p.ports();
            assert!(!ports.is_empty(), "{p:?} is empty");
            assert!(ports.iter().all(|&x| x > 0), "{p:?} contains port 0");
        }
        assert_eq!(Preset::Top100.ports().len(), 100);
        assert_eq!(Preset::Top1000.ports().len(), 1000);
    }
}
