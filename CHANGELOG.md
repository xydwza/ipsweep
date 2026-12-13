# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-13

First public release. The name, the columns and the desktop integration are
settled, so the project is published now rather than after more features.

### Changed

- Renamed the project to `ipsweep`, crate and binary alike. The previous
  working name collided with an unrelated, well-known scanner, which made the
  repository hard to find and easy to confuse.

  The rename landed before the first release: there are no published crates, no
  release artefacts and no tags under the old name, so nothing is broken for
  anyone.

- The desktop entry now declares a single main category, `Network`. It carried
  `Network;Security;Utility;`, and `desktop-file-validate` reported that a
  second main category can make the application appear twice in the menu.
- The desktop entry's `Exec` is now plain `ipsweep`, not an absolute path. The
  absolute path named the author's home directory in a published file and only
  worked on the machine it was written on. The binary now has to be installed
  into a directory on `PATH`; the README says so.

### Added

- Sortable results table. Every column header (Status, IP, Hostname, Open ports,
  MAC, Vendor, Latency) is clickable: the first click sorts ascending, the
  second descending, the third clears the sort back to natural order. The active
  column shows a ▲ or ▼ marker.
- An "Only alive" toggle that hides dead rows. It changes the table only;
  Export CSV and Export TXT still contain every scanned host.
- `ScanState::generation`, bumped on every result write, so the UI can tell
  that the result set moved without diffing it.
- ICMP echo host discovery, tried before the TCP probes and falling back to
  them when the ping goes unanswered. One ping is far cheaper than connecting
  to a dozen ports, so a scan of mostly dead hosts spends far less time waiting
  on closed ports, and a host that answers a ping but exposes no TCP port now
  counts as alive.

  Unprivileged ICMP needs `net.ipv4.ping_group_range` to cover the user's
  group. Where it does not, or where the kernel refuses the socket, the scan
  logs once, says so in the status bar and continues with TCP-only discovery —
  a scan never fails because ping is unavailable.

  One ICMP client is created per scan and shared by every host, and the ping
  takes a permit from the same concurrency budget as the TCP probes, so neither
  the socket count nor the in-flight operation count grows.
- mDNS and NetBIOS device name resolution, asked in that order after reverse
  DNS, for hosts that answered. Reverse DNS alone left the Hostname column
  empty on a home LAN: routers publish no PTR records for DHCP clients, and
  systemd's NSS module answers the synthetic `_gateway` for the default route.
  A name starting with `_` is now rejected outright, and the first source that
  yields a usable name wins — the sources are never concatenated.

  mDNS is link-local, so it is only asked from an interface whose address is in
  the target's subnet. Both protocols share a socket pool per scan rather than a
  socket per host, and every name lookup holds one of the 16 DNS permits, so
  name resolution cannot starve the port scan. Stop interrupts either protocol
  immediately; mDNS waits about 700 ms and NetBIOS about 1000 ms.
- An application icon, `assets/ipsweep.svg`, and a desktop entry,
  `id.devzone.ipsweep.desktop`. The window's app id is now
  `id.devzone.ipsweep` to match the desktop file name: GNOME on Wayland matches
  a running window to its entry by app id, and without this the icon shows in
  the menu but not on the window.
- MAC address and MAC vendor columns, so the table carries the same
  identification Angry IP Scanner does. The MAC is read from the kernel
  neighbour table, `/proc/net/arp`, which needs no root and no ARP request of
  our own: the TCP connections the scan already makes are what create the
  entries. The table is re-read at most every 250 ms, because re-reading it per
  completed host would be quadratic on a `/16`.

  The vendor comes from `assets/mac-vendors.txt`, a committed trim of the IEEE
  OUI registry covering MA-L, MA-M and MA-S. It is parsed on first use, and the
  application never makes a network request to resolve a vendor. A missing file
  leaves the column empty and the scan unaffected.
- `tools/update-mac-vendors.sh`, which downloads the three IEEE CSVs and
  rewrites `assets/mac-vendors.txt` sorted by prefix. Run by hand; the result is
  committed, so a build needs no network.

### Notes

- Device names are resolved from three sources in a fixed order — reverse DNS,
  mDNS, NetBIOS — and the first usable one wins. A name starting with `_` is
  not a name: RFC 1123 forbids it, and systemd's NSS module synthesises
  `_gateway` for the default route, which used to be shown as the router's
  hostname.
- Host discovery is now ICMP first, TCP second. Only a genuine echo reply
  counts as a ping answer: surge-ping also delivers ICMP errors from routers on
  the path, and those say nothing about the target being up.
- Sorting compares values, not text: IPs numerically, status by alive/dead,
  ports by count and then lowest port, latency numerically, MACs by address,
  hostnames and vendor names case-insensitively. Rows with no value (no
  latency, no hostname, no MAC, no vendor) always sort last, in both
  directions.
- The MAC and vendor columns are empty for routed targets. A MAC is only
  visible on the same layer-2 segment, and where a router is in the path the
  address shown is the router's.
- The display order is an index vector rebuilt at most once per frame, so the
  table stays virtualised and a /16 range does not re-sort per row.

## [0.1.0] - 2026-12-13

First release. MVP scope: a light TCP connect scanner with an egui front end.

### Added

- Target input accepting CIDR (`192.168.1.0/24`), last-octet range
  (`192.168.1.1-254`), single addresses, and comma- or space-separated lists.
  Malformed input is reported in the UI instead of panicking, and a single
  expression may expand to at most 1,048,576 addresses.
- Port selection: `common`, `top-100` and `top-1000` presets (derived from the
  nmap-services frequency table) plus a custom spec such as `22,80,443` or
  `1-1024`.
- TCP connect scan on tokio with bounded concurrency and a configurable
  per-connection timeout. No root, no raw sockets, no ICMP.
- TCP-only host discovery: the first of a handful of common ports to connect
  marks a host alive and supplies its latency.
- Live results table with status, IP, reverse-DNS hostname, open ports and
  latency, virtualised so large ranges stay cheap to render.
- Progress display with done/total, elapsed time, alive count and open-port
  count, plus Start and Stop. Stop cancels in-flight work promptly.
- CSV and TXT export.
- Dark theme.
