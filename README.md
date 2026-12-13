# ipsweep

A lightweight native-Rust TCP port scanner with a small egui desktop front end.
Think "Angry IP Scanner, but pure Rust and cheap on CPU and RAM".

Ports are scanned with TCP connect, and host discovery adds an unprivileged
ICMP echo, so it runs as a normal user: no root and no raw sockets. When the
kernel will not hand out a ping socket, discovery falls back to TCP probes.

## Build

```sh
cargo build --release
```

Binary: `target/release/ipsweep`. Needs a GPU/software OpenGL context
(`glow`); on Linux, X11 or Wayland.

## Use

1. **Targets** — one or more of:
   - CIDR: `192.168.1.0/24`
   - last-octet range: `192.168.1.1-254`
   - single address: `10.0.0.5`
   - a comma- or space-separated list of the above: `10.0.0.1, 10.0.0.0/30`

   Bad input is reported in the status line; it never panics.

   Next to the field is an **interface picker**, so the usual target can be
   chosen instead of typed. It lists this machine's IPv4 interfaces as
   `wlan0  192.168.1.0/24`, with the one carrying the **default route first and
   marked**; choosing one puts its network into the Targets field. The field
   stays the source of truth — the picker is only a shortcut for typing the
   CIDR, and it never overwrites text you are editing. On a first launch the
   default route's network is prefilled for the same reason: the network you
   are on is almost always the one you want.
2. **Ports** — a preset (`common`, `top-100`, `top-1000`) or a custom spec:
   `22,80,443` or `1-1024`.
3. **Timeout / Concurrency** — per-connection timeout in ms, and how many
   connections may be in flight at once.
4. **Start / Stop** — Stop cancels promptly; it does not wait for the current
   scan to finish.
5. **Sort / filter** — click a column header to sort ascending, again to
   reverse, a third time to clear. The marker beside the title is drawn, not
   typed, so it can never appear as a missing-glyph box. Tick **Only alive** to
   hide dead hosts.
6. **Search** — a substring match, case-insensitive, across **IP, hostname,
   MAC, vendor, open ports and status**, so a host can be found without knowing
   which column holds the answer. It composes with **Only alive** and with the
   sort. Like the sort and the alive-only toggle it changes the table only, so
   exports still contain every scanned host.
7. **Export CSV / Export TXT** — writes `results.csv` / `results.txt` into the
   current working directory. The status line shows the absolute path.

While a scan runs, the progress bar shows the elapsed time, the **hosts per
second** measured so far and the **time left** at that rate. Both appear only
once at least one host has finished, because a rate needs a measurement — an
estimate invented from zero completed hosts would be a guess printed as a fact.

**Right-click a result row** for its context menu:

| Entry | What it does |
| --- | --- |
| Copy IP | Puts the address on the clipboard. |
| Copy MAC | The hardware address, when the row has one. |
| Copy hostname | The resolved name, when the row has one. |
| Open in browser | `http://<ip>` through `xdg-open`. |
| Wake-on-LAN | Sends the magic packet to `255.255.255.255:9` **and** to the host's own address. Only enabled when the row has a MAC. |
| Scan only this host | Replaces Targets with that one address. |

An entry whose data is missing is **disabled, not hidden**: the menu keeps the
same shape every time, so it is clear that Wake-on-LAN exists and why it is not
available on this row.

Wake-on-LAN is a plain UDP datagram from an unprivileged socket — no root, no
raw sockets. It is sent twice because a sleeping machine does not answer ARP and
so cannot be addressed by IP, and because some networks filter broadcast while a
stale ARP entry still points at the right port. It only ever wakes a host you
picked out of your own results.

**Settings are remembered** between runs: Targets, the port preset, the custom
port text, timeout, concurrency, the alive-only toggle, and the sort column and
direction. eframe writes them to `~/.local/share/id.devzone.ipsweep/app.ron` —
that directory comes from the application id, `id.devzone.ipsweep`, so it is
not the `~/.local/share/ipsweep/` the vendor table is installed into. The file
is written every 30 seconds and on a clean close; an idle window keeps asking
for a frame so that the periodic write actually happens, rather than only
landing if you close the window properly.

**Results are deliberately not saved** — a stale table that looks live is worse
than an empty one, and the point of a scan is that its answer is current. The
settings file is plain text, so it is treated as untrusted input: the timeout
and concurrency are clamped to the ranges the widgets use, and a hand-edited
zero cannot make every probe fail.

The results table is virtualised: only visible rows are laid out, so a `/16`
range scrolls without the UI stalling. Its columns are **Status, IP, Hostname,
Open ports, MAC, Vendor, Latency**, and every one of them is sortable.

### How "alive" is decided

Host discovery runs in two steps, cheapest first:

1. **ICMP echo.** One ping is far cheaper than connecting to a dozen TCP ports,
   so it goes first and one probe is enough — this is a scanner, not a monitor.
   If the echo comes back, the host is alive and the round trip becomes the
   latency. Only a real echo reply counts; an ICMP error from a router on the
   path (time exceeded, destination unreachable) says nothing about the target.
2. **TCP probes.** If the ping went unanswered, the host is probed on a handful
   of common ports (80, 443, 22, 445, 3389, 8080, 21, 23, 25, 139, 8443, 5900).
   The first one that connects marks the host alive and supplies the latency;
   the rest are aborted.

A host that answers neither is dead. A host can be alive and still show no open
ports: it answered a ping but listens on nothing inside the selected port list.

**ICMP needs no root here, but it can be unavailable.** Unprivileged ping relies
on the kernel's `net.ipv4.ping_group_range`. On a system where that range
excludes your group — or on a kernel that refuses the socket — the ping socket
cannot be opened. ipsweep then logs once, disables ICMP for the whole scan, says
so in the status bar, and runs TCP-only discovery. A scan never fails because
ping is unavailable, which is what keeps the app root-free everywhere.

Reverse DNS runs only for hosts that answered, capped at 16 concurrent
lookups, and never on the UI thread.

### How a hostname is decided

Reverse DNS is not enough on a home LAN. The router publishes no PTR records
for DHCP clients, and systemd's NSS module answers `_gateway` for the default
route — a synthetic placeholder, not a name. So an alive host is asked three
ways, in order, and **the first source that yields a usable name wins**; the
answers are never concatenated.

1. **Reverse DNS** (PTR). Kept, and still the most trustworthy answer when a
   real record exists.
2. **mDNS** — a PTR query for `<reversed-ip>.in-addr.arpa` to `224.0.0.251:5353`,
   TTL 1. mDNS is link-local, so the query is only sent from an interface whose
   address is in the target's subnet; a target on no local link is not asked at
   all, rather than sent out the wrong interface.
3. **NetBIOS** — an NBSTAT node-status query to `<ip>:137`, taking the first
   unique entry with the workstation suffix `0x00`.

A name starting with `_` is rejected: RFC 1123 forbids it, and that is exactly
what systemd synthesises. So `_gateway` falls through to the next source
instead of being shown as the router's hostname.

Both protocols share one socket pool per scan (not one socket per host, which
would exhaust file descriptors on a `/16`), and every name lookup holds one of
the same 16 permits reverse DNS uses, so name resolution cannot starve the port
scan. mDNS waits about 700 ms and NetBIOS about 1000 ms, and Stop interrupts
either immediately.

### How the MAC address and its vendor are decided

**MAC.** Read from the kernel neighbour table, `/proc/net/arp`, which is
world-readable. No root, no raw sockets, and no ARP requests of our own: the
TCP connections the scan is already making are what create the entries. A
hardware address of `00:00:00:00:00:00` is the kernel's placeholder for an
entry still being resolved, so it is treated as no address, and so is any row
without the `ATF_COM` flag.

The table is re-read at most every 250 ms rather than once per completed host,
because re-reading it per host would be quadratic on the `/16` this scanner is
meant to handle.

**Vendor.** Looked up in `assets/mac-vendors.txt`, a copy of the IEEE OUI
registry that ships with the program. The application reads it from disk and
**never makes a network request** to resolve a vendor — a scanner is most
useful on exactly the networks that have no internet. The table is parsed on
first use, so a session that finds no MAC address never reads it at all; if the
file is missing, the Vendor column simply stays empty and the scan is
unaffected.

**The Vendor column shows four distinct things**, and the distinction is the
point — a blank cell that could mean any of them reads as "the database is
broken":

| Cell | Meaning |
| --- | --- |
| *(empty)* | The row has **no MAC at all**. The host is behind a router or has no neighbour entry yet. Normal, not an error. |
| `randomized` | The MAC is **locally administered** (bit 1 of the first octet set), so no registry can ever name it. Phones and laptops set this to avoid tracking. |
| `unknown` | The MAC is globally unique but its prefix is **not in the table**. A recently assigned block, or a table that predates the device. |
| the vendor name | The table has an assignment for the prefix. |

The empty and the `unknown` cases are what the layer-2 caveat above produces;
`randomized` is what a privacy-preserving device produces. Only a real vendor
name is sorted by name — the other three carry no name and sort last, in both
directions, exactly like any other missing value. The exports contain the same
literal string the table shows.

The table holds three registries: MA-L (6 hex digits), MA-M (7) and MA-S (9).
A MAC carries all twelve hex digits, so the longest assignment that the whole
address falls inside wins. That matters: a sub-block covers a sixteenth or a
four-thousandth of its parent block, and a neighbour elsewhere in the parent
block must not inherit it.

To refresh it:

```sh
./tools/update-mac-vendors.sh
```

The script downloads the three IEEE CSVs, trims them, sorts them by prefix and
rewrites `assets/mac-vendors.txt`. It is idempotent and prints the number of
prefixes it wrote. The file is committed, so a normal build needs no network.

**One more read when the scan ends.** The neighbour table is re-read once after
the last host completes, and every row still without a MAC is filled from it. A
row can be written before the kernel has recorded the neighbour entry the scan's
own probe created — the 250 ms staleness cap makes that likely on a fast scan —
so without this pass a Vendor cell would read as missing data when the data was
only late. It happens once per scan, never per row, and a row that already has a
MAC is never overwritten.

**Layer-2 caveat.** A MAC address is only visible for a host on the **same
layer-2 segment**. With a router in between, the entry in your neighbour table
is the router's MAC, and hosts behind it have no entry at all. That is why the
MAC and Vendor columns are empty for routed targets: expected, not a failure.
It also means a MAC can mislead — the entry for a host one hop away is the
router, and a host reached over a VPN or a tunnel has none.

Locally administered addresses (the second-least-significant bit of the first
octet set) have no IEEE assignment by design, so a device using a randomised
MAC shows `randomized` rather than a name.

## Install for the current user

No sudo, home directory only:

```sh
cargo build --release
install -Dm755 target/release/ipsweep ~/.local/bin/ipsweep
install -Dm644 id.devzone.ipsweep.desktop ~/.local/share/applications/id.devzone.ipsweep.desktop
install -Dm644 assets/ipsweep.svg ~/.local/share/icons/hicolor/scalable/apps/ipsweep.svg
install -Dm644 assets/mac-vendors.txt ~/.local/share/ipsweep/mac-vendors.txt
update-desktop-database ~/.local/share/applications 2>/dev/null || true
gtk-update-icon-cache -f -t ~/.local/share/icons/hicolor 2>/dev/null || true
```

The binary must land in a directory on your `PATH`, because the desktop entry
runs plain `ipsweep` rather than an absolute path — that is what makes the file
portable and keeps a home directory out of a published repository. `~/.local/bin`
is the usual choice; check it is on your `PATH` (`echo "$PATH"`), and if it is
not, add it in your shell profile or install somewhere that already is.

The vendor table goes under `~/.local/share/ipsweep/`, which the program looks
for beside the binary's prefix. It is also found at `assets/mac-vendors.txt`
when running from a checkout, and at `/usr/share/ipsweep/mac-vendors.txt` for a
system-wide install. If none of them exists, the Vendor column stays empty and
everything else works.

The window's app id is `id.devzone.ipsweep`, to match the desktop file name.
GNOME on Wayland matches a running window to its desktop entry by app id, so if
the two disagree the icon appears in the menu but not on the window.

## Limitations (v0.3.0)

Explicitly not implemented, by design:

- No ARP requests of our own, and no MAC vendor lookup over the network. MACs
  come from the kernel neighbour table, which only knows hosts on the same
  layer-2 segment.
- No UDP scanning.
- No ICMP-based traceroute or TTL reporting. ICMP is used only for host
  discovery, and only for an echo reply; nothing else is read from the packet.
- No plugins or "fetchers" (no TTL, no HTTP title, no SMB share enumeration).
- No saved/favourite ranges, no profiles. The interface picker is a shortcut
  for typing a CIDR, not a stored list.
- CSV and TXT export only. No XML.
- No command runner.
- One dark theme. Not configurable.
- Wake-on-LAN sends the magic packet; it cannot confirm the host woke. There is
  no "wake and wait" and no check that the port is forwarded.
- The search box is a substring match over the table's own columns. No
  wildcards, no regular expressions, no field-specific syntax.
- No result history: results are not persisted, so closing the window discards
  them.

Other known limits:

- A single target expression may expand to at most 1,048,576 addresses.
- Ranges are written as a last-octet span (`192.168.1.1-254`). Full-form
  ranges (`192.168.1.1-192.168.1.20`) are rejected.
- Parsed targets are sorted and de-duplicated, so the input order is not kept.
- Export writes to a fixed filename in the current directory; there is no
  file picker.
- "Dead" means the host answered neither an ICMP echo nor any TCP probe. A
  host that drops both, or sits behind a filter that drops both, is reported
  dead.
- Unprivileged ICMP depends on `net.ipv4.ping_group_range`. Where it excludes
  your group, discovery is TCP-only and a host that answers pings but no TCP
  probe is reported dead. The status bar says when this happened.
- mDNS is asked with the unicast-response bit set, so the answer comes back to
  the querying socket. A responder that ignores that bit and answers by
  multicast to port 5353 is not heard. In practice avahi, mDNSResponder and
  Android's responder all honour it.
- NetBIOS is a Windows protocol. A host with file sharing off, or with NetBIOS
  disabled, answers nothing — that is not an error, it just leaves the host
  unnamed.
- Names are only looked up for hosts that answered. A dead host stays unnamed,
  which is also the reason the Hostname column is often empty on a first scan
  of a foreign network.
- MAC addresses are only known for hosts on the same layer-2 segment, so the
  column is empty for every routed target. Where a router is in the path, the
  address shown is the router's, not the host's.
- The vendor table is a snapshot of the IEEE registry taken when
  `tools/update-mac-vendors.sh` was last run. A recently assigned prefix shows
  `unknown`, and a device using a randomised locally-administered MAC shows
  `randomized` — neither is a failure of the table.
- The interface picker reads the address list once at startup, so an interface
  that comes up or goes down while the window is open is not picked up until a
  restart.
- Interface enumeration and the default route are read from `getifaddrs` and
  `/proc/net/route`, which are Linux. On a system where neither can be read the
  picker is empty and the Targets field starts blank; the scan itself is
  unaffected.
- "Open in browser" shells out to `xdg-open`. On a desktop without it, the
  status line reports that the browser could not be started.
- The hosts-per-second rate and the ETA are measured over the whole run, not
  over a moving window, so they are a little pessimistic after a slow start and
  never recover the estimate. They appear only after the first host finishes.
- Settings are stored under `~/.local/share/id.devzone.ipsweep/app.ron`, a
  directory eframe derives from the application id. They are not portable
  between machines, and deleting the file resets them to the first-launch
  defaults. They are written every 30 seconds and on a clean close, so a
  process killed before either happens loses the changes made since the last
  write.

## Tests

```sh
cargo test
```

Unit tests cover target parsing (CIDR, range, list, invalid, oversize) and
port-spec parsing (list, range, invalid), plus CSV/TXT rendering. Name tests
feed synthetic mDNS and NBSTAT packets, including compression pointers, a
pointer loop and truncated replies. MAC tests feed synthetic neighbour tables,
and vendor tests a synthetic registry. Engine tests use loopback only.

Interface tests run against a synthetic `/proc/net/route` and a synthetic
interface list — never this machine's real interfaces — and cover the default
route being selected by metric, a withdrawn route being ignored, malformed lines
being skipped, and network-address arithmetic for `/24`, `/8`, `/12`, `/32`,
`/0` and an address already on the boundary. Glyph tests pin the triangle's
apex and the cross's strokes, so a drawn sort marker or Stop button cannot
silently change shape.

Two tests guard the missing-glyph bug that v0.3.0 fixed: one asserts that every
non-ASCII codepoint in `src/app.rs` is on a documented allow-list, each entry
naming the bundled face that carries it; the other asserts that the characters
which used to be typed (`U+25B2`, `U+25BC`, `U+25A0`) are gone. Search tests
check a match in each column, case-insensitivity, composition with the
alive-only toggle and the sort, and that a filter never changes an export.
Settings tests round-trip through the same `set_value`/`get_value` pair eframe
uses, and check that a hand-edited file is clamped. Rate and ETA are tested at
the first moment, when nothing has finished yet.


## Licence

MIT. See [LICENSE](LICENSE).
