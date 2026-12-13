//! MAC vendor lookup from the bundled IEEE OUI table.
//!
//! The table is committed at `assets/mac-vendors.txt` and read from disk at
//! runtime — never fetched. A port scanner is most useful on the networks where
//! there is no internet to fetch anything from.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Parsed on first use, not at startup: a user who never scans never pays for
/// the table, and a scan that finds no MAC address never reads the file.
static TABLE: OnceLock<Option<Vendors>> = OnceLock::new();

/// The organisation that owns `mac`, if the table has an assignment for it.
pub fn lookup(mac: &[u8; 6]) -> Option<&'static str> {
    TABLE.get_or_init(Vendors::load).as_ref()?.lookup(mac)
}

/// Shown when there is a MAC but no owner to name, because the address is
/// locally administered.
pub const RANDOMIZED: &str = "randomized";
/// Shown when there is a MAC, it is globally unique, and the table has no row
/// for its prefix.
pub const UNKNOWN: &str = "unknown";

/// Whether `mac` is locally administered: bit 1 of the first octet.
///
/// Phones and laptops set this to randomise their address, and the IEEE
/// registry never assigns a locally administered prefix, so for these "no
/// vendor" means "this address has no owner" rather than "our table is missing
/// a row". A user who cannot tell those apart concludes the database is broken.
pub fn is_local(mac: &[u8; 6]) -> bool {
    mac[0] & 0x02 != 0
}

/// What the Vendor column, and the exports, show for a row.
///
/// Four cases, and the distinction is the point:
///
/// - empty: no MAC at all. The host is behind a router or has no neighbour
///   entry. Normal, not an error.
/// - `randomized`: the address is locally administered, so no registry can
///   resolve it.
/// - `unknown`: the address is globally unique but its prefix is not in the
///   table.
/// - anything else: the vendor.
pub fn cell(mac: Option<&[u8; 6]>, vendor: Option<&'static str>) -> &'static str {
    let Some(mac) = mac else {
        return "";
    };
    if is_local(mac) {
        return RANDOMIZED;
    }
    vendor.unwrap_or(UNKNOWN)
}

/// Whether a Vendor cell names an owner, rather than saying why it cannot.
///
/// Only a name is sorted by name; the other three cases carry no name and sort
/// last, exactly like an empty value.
pub fn is_name(text: &str) -> bool {
    !text.is_empty() && text != RANDOMIZED && text != UNKNOWN
}

/// The bundled IEEE registry: one line per assignment, `PREFIX<TAB>Name`,
/// sorted by prefix.
struct Vendors {
    /// The file, kept whole and leaked for the life of the process. Splitting
    /// it into tens of thousands of `String`s would copy every name for no
    /// gain; `starts` indexes into this instead.
    text: &'static str,
    /// Byte offset of the start of each usable line, in file order.
    starts: Vec<u32>,
}

impl Vendors {
    /// Read the table from the first place it exists. A missing file is not an
    /// error: the vendor column just stays empty, and the scan is unaffected.
    fn load() -> Option<Vendors> {
        Vendors::load_from(&candidates())
    }

    fn load_from(paths: &[PathBuf]) -> Option<Vendors> {
        for path in paths {
            match std::fs::read_to_string(path) {
                Ok(text) => return Some(Vendors::parse(text.leak())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => eprintln!("ipsweep: cannot read {}: {e}", path.display()),
            }
        }
        eprintln!("ipsweep: no MAC vendor table found, the vendor column stays empty");
        None
    }

    fn parse(text: &'static str) -> Vendors {
        let mut starts = Vec::new();
        let mut off = 0usize;
        for line in text.split_inclusive('\n') {
            if usable(line.trim_end()) {
                starts.push(off as u32);
            }
            off += line.len();
        }
        Vendors { text, starts }
    }

    /// The line at index `i`.
    fn line(&self, i: usize) -> Option<&'static str> {
        let start = *self.starts.get(i)? as usize;
        let end = self
            .starts
            .get(i + 1)
            .map_or(self.text.len(), |&e| e as usize);
        Some(self.text[start..end].trim_end())
    }

    /// The prefix of the line that starts at `start`. Only called on lines
    /// `parse` accepted, so the tab is always there.
    fn prefix_at(&self, start: usize) -> &'static str {
        self.text[start..]
            .split_once('\t')
            .map_or("", |(prefix, _)| prefix)
    }

    /// The most specific assignment covering `mac`.
    ///
    /// A MAC carries twelve hex digits, so it can be matched against a 6-digit
    /// MA-L, a 7-digit MA-M or a 9-digit MA-S assignment. Every line whose
    /// prefix extends the leading six digits is contiguous — the file is sorted
    /// — so one short forward scan from the lower bound finds the longest one.
    fn lookup(&self, mac: &[u8; 6]) -> Option<&'static str> {
        let full = mac.iter().map(|b| format!("{b:02X}")).collect::<String>();
        let block = &full[..6];
        let mut i = self
            .starts
            .partition_point(|&s| self.prefix_at(s as usize) < block);
        let mut best: Option<(&'static str, &'static str)> = None;
        while let Some((prefix, name)) = self.line(i).and_then(|l| l.split_once('\t')) {
            if !prefix.starts_with(block) {
                break;
            }
            // Only an assignment the whole MAC falls inside counts: a sub-block
            // covers a sixteenth or a four-thousandth of its parent, not all
            // of it, so a neighbour in the same MA-L block must not inherit it.
            if full.starts_with(prefix) && best.is_none_or(|(p, _)| prefix.len() > p.len()) {
                best = Some((prefix, name));
            }
            i += 1;
        }
        best.map(|(_, name)| name)
    }
}

/// A line counts only with an uppercase 6, 7 or 9 hex-digit prefix and a name.
/// A stray line would break the sorted order the search relies on.
fn usable(line: &str) -> bool {
    match line.split_once('\t') {
        Some((prefix, name)) => {
            matches!(prefix.len(), 6 | 7 | 9)
                && prefix
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
                && !name.is_empty()
        }
        None => false,
    }
}

/// Where the table lives, most specific first. The install step puts it under
/// `share/ipsweep` beside the binary's prefix, and a checkout has it in
/// `assets/`.
fn candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        if let Some(prefix) = dir.parent() {
            out.push(prefix.join("share/ipsweep/mac-vendors.txt"));
        }
        out.push(dir.join("mac-vendors.txt"));
    }
    out.push(Path::new("assets/mac-vendors.txt").to_path_buf());
    out.push(Path::new("/usr/share/ipsweep/mac-vendors.txt").to_path_buf());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac;

    fn table(text: &'static str) -> Vendors {
        Vendors::parse(text)
    }

    fn mac(s: &str) -> [u8; 6] {
        mac::parse_mac(s).unwrap()
    }

    const SAMPLE: &str = "\
000000\tXEROX CORPORATION
00005E\tMAGNA CARTA
00005E1\tSub Block Ltd
00005E123\tDeeper Block Ltd
AABBCC\tSOMEBODY ELSE
";

    #[test]
    fn a_known_prefix_resolves() {
        let t = table(SAMPLE);
        assert_eq!(t.lookup(&mac("00:00:5e:00:53:01")), Some("MAGNA CARTA"));
        assert_eq!(
            t.lookup(&mac("00:00:00:11:22:33")),
            Some("XEROX CORPORATION")
        );
        assert_eq!(t.lookup(&mac("aa:bb:cc:00:00:01")), Some("SOMEBODY ELSE"));
    }

    #[test]
    fn the_longest_matching_assignment_wins() {
        // The same six-digit block carries an MA-L, an MA-M and an MA-S
        // assignment, so the MAC's remaining digits decide which one applies.
        let t = table(SAMPLE);
        assert_eq!(
            t.lookup(&mac("00:00:5e:12:34:56")),
            Some("Deeper Block Ltd")
        );
        assert_eq!(t.lookup(&mac("00:00:5e:1a:00:00")), Some("Sub Block Ltd"));
        assert_eq!(t.lookup(&mac("00:00:5e:00:00:00")), Some("MAGNA CARTA"));
        // A neighbour in the same MA-L block must not inherit a sub-block
        // assignment that covers only part of it.
        assert_eq!(t.lookup(&mac("00:00:5e:20:00:00")), Some("MAGNA CARTA"));
    }

    #[test]
    fn an_unknown_prefix_yields_nothing() {
        let t = table(SAMPLE);
        assert_eq!(t.lookup(&mac("de:ad:be:ef:00:01")), None);
        // Just past the end of a prefix run, and just before its start.
        assert_eq!(t.lookup(&mac("00:00:5f:00:00:01")), None);
        assert_eq!(t.lookup(&mac("00:00:5d:00:00:01")), None);
    }

    #[test]
    fn lines_without_a_usable_prefix_are_dropped() {
        let t = table(
            "38F3A\tTOO SHORT\n\
             ZZZZZZ\tNOT HEX\n\
             00005e\tLOWERCASE\n\
             00005ECD\tTEN DIGITS\n\
             00005E\t\n\
             00005E\tGOOD\n",
        );
        assert_eq!(t.starts.len(), 1, "only the well-formed line is indexed");
        assert_eq!(t.lookup(&mac("00:00:5e:00:00:01")), Some("GOOD"));
    }

    // ---- the four cases the Vendor column can show ----

    #[test]
    fn no_mac_is_an_empty_cell() {
        // Behind a router, or no neighbour entry. Normal, not an error.
        assert_eq!(cell(None, None), "");
        // Even a stale name cannot survive a missing MAC: without the address
        // there is nothing to attribute it to.
        assert_eq!(cell(None, Some("MAGNA CARTA")), "");
    }

    #[test]
    fn a_locally_administered_mac_is_randomized() {
        // 4a:e6:eb:... and b2:58:5f:... are real randomised addresses seen on
        // a home LAN. Bit 1 of the first octet is what makes them local.
        for text in [
            "4a:e6:eb:60:51:02",
            "b2:58:5f:c7:eb:5a",
            "02:00:00:00:00:01",
        ] {
            let m = mac(text);
            assert!(is_local(&m), "{text} should be locally administered");
            assert_eq!(cell(Some(&m), None), RANDOMIZED, "{text}");
            // A local address has no owner, so a table hit must not win.
            assert_eq!(cell(Some(&m), Some("SOMEONE")), RANDOMIZED, "{text}");
        }
        // The all-zero first octet, and the documentation MAC, are global.
        assert!(!is_local(&mac("00:00:5e:00:53:01")));
        assert!(!is_local(&mac("00:11:22:33:44:55")));
    }

    #[test]
    fn a_global_mac_with_no_assignment_is_unknown() {
        // First octet even with bit 1 clear, so this one really is globally
        // unique. (The classic de:ad:be:ef is not: 0xde has bit 1 set, so it is
        // locally administered and lands in the case above.)
        let m = mac("00:00:5f:00:00:01");
        assert!(!is_local(&m));
        assert_eq!(cell(Some(&m), None), UNKNOWN);
        assert!(is_local(&mac("de:ad:be:ef:00:01")));
    }

    #[test]
    fn a_global_mac_with_an_assignment_shows_the_vendor() {
        let m = mac("00:00:5e:00:53:01");
        assert_eq!(cell(Some(&m), Some("MAGNA CARTA")), "MAGNA CARTA");
    }

    #[test]
    fn only_a_vendor_name_counts_as_a_name() {
        for text in ["", RANDOMIZED, UNKNOWN] {
            assert!(!is_name(text), "{text:?} carries no name");
        }
        assert!(is_name("MAGNA CARTA"));
        // A vendor whose name happens to look like a status word is still a
        // name: only the exact literals are reserved.
        assert!(is_name("Unknown Inc."));
    }

    #[test]
    fn a_missing_table_file_is_tolerated() {
        // Every candidate missing: loading fails, and every lookup answers
        // "no vendor" rather than panicking.
        let missing = [
            PathBuf::from("/nonexistent/ipsweep/mac-vendors.txt"),
            PathBuf::from("/nonexistent/ipsweep/other.txt"),
        ];
        assert!(Vendors::load_from(&missing).is_none());

        // An empty table behaves the same way.
        let t = table("");
        assert_eq!(t.lookup(&mac("00:00:5e:00:00:01")), None);
        assert_eq!(t.starts.len(), 0);
    }

    #[test]
    fn every_candidate_is_an_absolute_path_or_a_checkout_relative_one() {
        let list = candidates();
        assert!(list.len() >= 2);
        assert!(list.iter().any(|p| p.ends_with("assets/mac-vendors.txt")));
    }
}
