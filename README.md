# ipsweep

A lightweight native-Rust TCP port scanner with a small egui desktop front end.
Think "Angry IP Scanner, but pure Rust and cheap on CPU and RAM".

Everything is TCP connect scanning, so it runs as a normal user: no root, no
raw sockets, no ICMP.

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

There is no ping. Each host gets a TCP connect probe to a handful of common
ports (80, 443, 22, 445, 3389, 8080, 21, 23, 25, 139, 8443, 5900). The first
one that connects marks the host alive and supplies the latency; the rest are
aborted. A host that refuses or times out on all of them is reported dead.
A host can therefore be alive but show no open ports, if it listens on
something outside the discovery set and outside the selected port list.

Reverse DNS runs only for hosts that answered, capped at 16 concurrent
lookups, and never on the UI thread.

## Limitations (v0.1.0)

Explicitly not implemented, by design:

- No MAC address or vendor lookup, and no ARP.
- No UDP scanning.
- No ICMP ping. Host discovery is TCP-only.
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
- A "dead" verdict is a TCP-only verdict. A host that silently drops SYN
  packets and exposes no probed port will be reported dead.

## Tests

```sh
cargo test
```

Unit tests cover target parsing (CIDR, range, list, invalid, oversize) and
port-spec parsing (list, range, invalid), plus CSV/TXT rendering. Engine tests
use loopback only.

## Licence

MIT. See [LICENSE](LICENSE).
