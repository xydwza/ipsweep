# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-13

A usability release. Nothing about the scan itself changed; what changed is how
much of the screen a person has to hold in their head — the glyphs that used to
be missing, the address they had to type by hand, the blank cell that read as a
broken database, and the settings they had to re-enter every launch.

### Fixed

- Sort arrows and the Start/Stop icons no longer render as missing-glyph boxes.
  `▲` and `▼` exist only in the monospace face, so they showed as tofu in the
  proportional table header. The sort marker is now a filled triangle, and the
  Stop button a cross, both **painted** rather than typed, so no font decision
  can break them. The non-ASCII that remains in the UI is limited to two
  codepoints, both carried by every face in the family chain, and a test holds
  the file to that list.
- The Start button's icon pointed **up** and was not green, so it read as a sort
  marker rather than a play control. It is now a green triangle pointing right,
  painted like the other two, and it greys out with the button while a scan runs.
- The window's close button was drawn as a **filled square**, and the window
  carried minimize and maximize buttons the desktop had not asked for. `eframe`
  depends on `winit` with default features off, which leaves out
  `wayland-csd-adwaita`; with no server-side decorations from the compositor,
  `winit` fell back to a frame that hard-codes Close as a filled rectangle.
  Turning the feature on gives the real Adwaita frame, so the button is a cross
  and the set of buttons follows the desktop's own window-button setting.
- The MAC vendor table was read from disk at startup, and the installed binary
  never found it: the paths it tried were beside the binary's prefix and under
  the working directory, neither of which exists for a binary in `/usr/local/bin`
  launched from the application menu. Every host therefore came out `unknown` or
  `randomized`, which looked like a broken database rather than a missing file.
  The table is now compiled into the binary, so it cannot be absent, and the
  install step that copied it no longer exists.

### Added

- **Interface picker** beside Targets. Lists the machine's IPv4 interfaces as
  `wlan0  192.168.1.0/24`, the default route's interface first and marked;
  choosing one fills the Targets field. The default route is found by reading
  `/proc/net/route`, and the addresses by `getifaddrs` — no root, and no
  shelling out to `ip`. On a first launch the default route's network is
  prefilled, and typed input is never overwritten.
- **Vendor column distinguishes four cases** instead of leaving a blank:
  empty (no MAC at all), `randomized` (locally administered, so no registry can
  name it), `unknown` (globally unique, prefix not in the table), and the vendor
  name. The blank cell was being read as a broken database when it was in fact
  three different answers. Only a real name sorts by name; the other three sort
  last in both directions. The exports carry the same literal.
- **A second neighbour-table read when a scan ends**, filling rows that still
  have no MAC. A row can be written before the kernel records the neighbour the
  scan's own probe created, which made a Vendor cell look like missing data when
  the data was only late. One read per scan, never per row, and an existing MAC
  is never overwritten.
- **Search box.** Case-insensitive substring match across IP, hostname, MAC,
  vendor, open ports and status, composing with the alive-only toggle and the
  sort. It filters the table only: the exports still contain every host.
- **Row context menu** (right-click): Copy IP, Copy MAC, Copy hostname, Open in
  browser, Wake-on-LAN, and Scan only this host. Entries whose data is missing
  are disabled rather than hidden, so the menu always has the same shape.
- **Wake-on-LAN**, sending the magic packet to `255.255.255.255:9` and to the
  host's own address from an unprivileged UDP socket. Enabled only when the row
  has a MAC.
- **Settings persist** between runs through eframe's storage: Targets, port
  preset, custom port text, timeout, concurrency, alive-only, and the sort
  column and direction. Results are deliberately not saved. The stored values
  are clamped on load, because the file is plain text a user can edit.
- **Hosts per second and a remaining-time estimate** in the progress bar. Both
  appear only once at least one host has finished: a rate needs a measurement,
  and a number invented from zero completed hosts would be a guess printed as a
  fact. Nothing divides by zero at the start of a scan.

### Changed

- `eframe` now enables its `persistence` feature, and `serde` is a direct
  dependency. Both were already in the tree underneath `persistence`, so the
  build gains no new code — only a name for what was already there.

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
