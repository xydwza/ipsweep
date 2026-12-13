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
2. **Ports** — a preset (`common`, `top-100`, `top-1000`) or a custom spec:
   `22,80,443` or `1-1024`.
3. **Timeout / Concurrency** — per-connection timeout in ms, and how many
   connections may be in flight at once.
4. **Start / Stop** — Stop cancels promptly; it does not wait for the current
   scan to finish.
5. **Sort / filter** — click a column header to sort ascending, again to
   reverse, a third time to clear. Tick **Only alive** to hide dead hosts.
   Both change the table only, so exports still contain every scanned host.
6. **Export CSV / Export TXT** — writes `results.csv` / `results.txt` into the
   current working directory. The status line shows the absolute path.

The results table is virtualised: only visible rows are laid out, so a `/16`
range scrolls without the UI stalling.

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

## Limitations (v0.1.0)

Explicitly not implemented, by design:

- No MAC address or vendor lookup, and no ARP.
- No UDP scanning.
- No ICMP-based traceroute or TTL reporting. ICMP is used only for host
  discovery, and only for an echo reply; nothing else is read from the packet.
- No plugins or "fetchers" (no NetBIOS name, no TTL, no HTTP title).
- No saved/favourite ranges, no profiles.
- CSV and TXT export only. No XML.
- No command runner.
- One dark theme. Not configurable.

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

## Tests

```sh
cargo test
```

Unit tests cover target parsing (CIDR, range, list, invalid, oversize) and
port-spec parsing (list, range, invalid), plus CSV/TXT rendering. Engine tests
use loopback only.

## Licence

MIT. See [LICENSE](LICENSE).
