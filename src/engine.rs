//! The scan engine. Runs on the tokio runtime; the UI only ever reads the
//! shared state, so it can never block on I/O.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use surge_ping::{Client, Config, IcmpPacket, PingIdentifier, PingSequence};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::mac;
use crate::names::{Resolver, usable_name};
use crate::vendors;

/// Ports are probed in batches of this many per host, so a `1-65535` spec
/// cannot spawn 65k tasks at once.
const PORT_BATCH: usize = 32;
/// Concurrent reverse lookups. DNS is slow and mostly one host at a time.
const DNS_CONCURRENCY: usize = 16;
/// How stale the neighbour table may be. Re-reading `/proc/net/arp` for every
/// completed host would be quadratic on a /16; this caps it at a handful of
/// reads a second, which is still fresh enough to see an entry our own probes
/// just created.
const ARP_REFRESH: Duration = Duration::from_millis(250);

/// One probe is enough: this is a scanner, not a monitor.
const PING_PAYLOAD: [u8; 32] = [0; 32];
/// Every concurrent pinger shares one socket, and surge-ping demultiplexes
/// replies by (target address, identifier, sequence). The targets in flight
/// are always distinct, so one constant identifier cannot collide.
const PING_IDENT: PingIdentifier = PingIdentifier(0);
/// ICMPv4 echo reply. surge-ping hands back every packet that matches the
/// request, including the errors an intermediate router sends (time exceeded,
/// destination unreachable), and those say nothing about the target being up.
const ICMPV4_ECHO_REPLY: u8 = 0;
const ICMPV6_ECHO_REPLY: u8 = 129;

/// Cancellation flag shared by the UI and every scan task. A `watch` channel
/// is race-free: a Stop pressed before a task starts awaiting is still seen,
/// unlike a bare `Notify`.
pub type Cancel = watch::Receiver<bool>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Pending,
    Alive,
    Dead,
}

#[derive(Clone, Debug)]
pub struct HostRow {
    pub ip: Ipv4Addr,
    pub status: Status,
    pub open_ports: Vec<u16>,
    pub latency_ms: Option<f32>,
    pub hostname: Option<String>,
    /// Only visible for hosts on the same layer-2 segment; a routed host has
    /// no neighbour entry, which is expected rather than an error.
    pub mac: Option<[u8; 6]>,
    /// Borrowed from the vendor table, which lives for the whole process, so
    /// this costs one pointer per row instead of a copy of the name.
    pub vendor: Option<&'static str>,
}

impl HostRow {
    fn pending(ip: Ipv4Addr) -> Self {
        Self {
            ip,
            status: Status::Pending,
            open_ports: Vec::new(),
            latency_ms: None,
            hostname: None,
            mac: None,
            vendor: None,
        }
    }
}

#[derive(Default)]
pub struct ScanState {
    pub rows: Vec<HostRow>,
    pub done: usize,
    pub running: bool,
    pub started: Option<Instant>,
    pub ended: Option<Instant>,
    /// Bumped on every row write. The UI re-sorts only when this changes, so
    /// a running scan costs one sort per frame instead of one per result.
    pub generation: u64,
    /// Set when the ICMP socket could not be opened, so this scan is running
    /// TCP-only discovery. Surfaced in the UI: silently degrading would make
    /// the results look wrong for no visible reason.
    pub ping_unavailable: bool,
}

impl ScanState {
    pub fn total(&self) -> usize {
        self.rows.len()
    }

    pub fn alive_count(&self) -> usize {
        self.rows
            .iter()
            .filter(|r| r.status == Status::Alive)
            .count()
    }

    pub fn open_port_count(&self) -> usize {
        self.rows.iter().map(|r| r.open_ports.len()).sum()
    }

    pub fn elapsed(&self) -> Duration {
        match (self.started, self.ended) {
            (Some(s), Some(e)) => e.saturating_duration_since(s),
            (Some(s), None) => s.elapsed(),
            _ => Duration::ZERO,
        }
    }
}

pub struct ScanConfig {
    pub targets: Vec<Ipv4Addr>,
    pub ports: Vec<u16>,
    /// Ports raced to decide a host is alive when ICMP did not answer.
    pub discovery_ports: Vec<u16>,
    pub timeout: Duration,
    pub concurrency: usize,
}

/// Build the pending rows for a target list. Allocation happens once, up
/// front, so the UI can render the full table while the scan fills it in.
pub fn new_state(targets: &[Ipv4Addr]) -> ScanState {
    ScanState {
        rows: targets.iter().copied().map(HostRow::pending).collect(),
        done: 0,
        running: true,
        started: Some(Instant::now()),
        ended: None,
        generation: 0,
        ping_unavailable: false,
    }
}

/// Open the one ICMP socket this scan will use.
///
/// Unprivileged ping needs `net.ipv4.ping_group_range` to cover our group.
/// Where it does not, or on a kernel that refuses the socket outright, this
/// returns `None` and the scan quietly falls back to TCP discovery. Losing
/// ping must never cost the user a scan.
fn open_ping() -> Option<Client> {
    match Client::new(&Config::default()) {
        Ok(client) => Some(client),
        Err(err) => {
            eprintln!("ipsweep: ICMP unavailable, host discovery falls back to TCP only: {err}");
            None
        }
    }
}

/// Run a scan on the runtime. Cancelling the returned handle's channel stops
/// it promptly.
pub fn spawn(
    rt: &tokio::runtime::Handle,
    state: Arc<RwLock<ScanState>>,
    cancel: Cancel,
    cfg: ScanConfig,
) -> tokio::task::JoinHandle<()> {
    rt.spawn(async move {
        let ping = open_ping();
        if ping.is_none() {
            state.write().unwrap().ping_unavailable = true;
        }
        run(state, cancel, cfg, ping).await;
    })
}

/// Test-only entry point that runs without an ICMP client, standing in for a
/// machine where the socket could not be opened.
#[cfg(test)]
pub fn spawn_tcp_only(
    rt: &tokio::runtime::Handle,
    state: Arc<RwLock<ScanState>>,
    cancel: Cancel,
    cfg: ScanConfig,
) -> tokio::task::JoinHandle<()> {
    rt.spawn(run(state, cancel, cfg, None))
}

/// Everything the per-host tasks share. One allocation per scan, handed out
/// as an `Arc`, instead of cloning the port list and timeout per host.
struct Ctx {
    state: Arc<RwLock<ScanState>>,
    ports: Vec<u16>,
    discovery_ports: Vec<u16>,
    timeout: Duration,
    sem: Arc<Semaphore>,
    dns_sem: Arc<Semaphore>,
    cancel: Cancel,
    /// One client per scan, shared by every host: it wraps a single socket and
    /// a single receive task. A socket per host would be slower than the TCP
    /// probe it replaces and would exhaust file descriptors on a /16.
    ping: Option<Client>,
    /// The mDNS and NetBIOS sockets, likewise one pool per scan.
    resolver: Arc<Resolver>,
    /// Shared so a /16 does not re-read the table once per host.
    arp: Arc<Mutex<Arp>>,
}

/// The neighbour table, re-read no more often than `ARP_REFRESH`.
///
/// A plain `Mutex`, not an async one: the critical section is a hash lookup
/// and, at most once per refresh window, a small read from procfs.
#[derive(Default)]
struct Arp {
    table: HashMap<Ipv4Addr, [u8; 6]>,
    read_at: Option<Instant>,
}

impl Arp {
    fn lookup(&mut self, ip: Ipv4Addr) -> Option<[u8; 6]> {
        if self.read_at.is_none_or(|t| t.elapsed() >= ARP_REFRESH) {
            self.table = mac::read_table();
            self.read_at = Some(Instant::now());
        }
        self.table.get(&ip).copied()
    }
}

fn cancelled(cancel: &Cancel) -> bool {
    *cancel.borrow()
}

async fn run(
    state: Arc<RwLock<ScanState>>,
    mut cancel: Cancel,
    cfg: ScanConfig,
    ping: Option<Client>,
) {
    let permits = cfg.concurrency.max(1);
    let total = cfg.targets.len();
    let ctx = Arc::new(Ctx {
        state: state.clone(),
        ports: cfg.ports,
        discovery_ports: cfg.discovery_ports,
        timeout: cfg.timeout,
        sem: Arc::new(Semaphore::new(permits)),
        dns_sem: Arc::new(Semaphore::new(DNS_CONCURRENCY)),
        cancel: cancel.clone(),
        ping,
        resolver: Arc::new(Resolver::new()),
        arp: Arc::new(Mutex::new(Arp::default())),
    });

    let mut set: JoinSet<()> = JoinSet::new();
    let mut next = 0usize;

    loop {
        if cancelled(&cancel) {
            set.abort_all();
            break;
        }
        while set.len() < permits && next < total {
            let ip = cfg.targets[next];
            let index = next;
            next += 1;
            let ctx = ctx.clone();
            set.spawn(async move { scan_host(ctx, index, ip).await });
        }

        if set.is_empty() {
            break;
        }

        tokio::select! {
            _ = set.join_next() => {}
            Ok(()) = cancel.changed() => {
                set.abort_all();
                break;
            }
        }
    }
    // Drain so aborted tasks have dropped their sockets before we report done.
    while set.join_next().await.is_some() {}

    // A row can be written before the kernel has recorded the neighbour our own
    // probe created: the 250 ms staleness cap on the per-row lookup makes that
    // likely on a fast scan, which is why a Vendor cell would read as missing
    // data when the data was only late. One more read, once, closes that gap.
    if state.read().unwrap().rows.iter().any(|r| r.mac.is_none()) {
        backfill_macs(&state, &mac::read_table());
    }

    let mut st = state.write().unwrap();
    st.running = false;
    st.ended = Some(Instant::now());
}

/// Fill in the MAC for every row that still has none. Returns how many it
/// filled.
///
/// A row that already has one is left alone: the scan's own reading is the one
/// that belongs to that host, and overwriting it could only lose information.
fn backfill_macs(state: &RwLock<ScanState>, table: &HashMap<Ipv4Addr, [u8; 6]>) -> usize {
    let mut st = state.write().unwrap();
    let mut filled = 0;
    for row in st.rows.iter_mut().filter(|r| r.mac.is_none()) {
        if let Some(mac) = table.get(&row.ip).copied() {
            row.mac = Some(mac);
            row.vendor = vendors::lookup(&mac);
            filled += 1;
        }
    }
    if filled > 0 {
        // Rows moved, so the UI has to rebuild its display order.
        st.generation = st.generation.wrapping_add(1);
    }
    filled
}

async fn scan_host(ctx: Arc<Ctx>, index: usize, ip: Ipv4Addr) {
    let Ctx {
        state,
        ports,
        discovery_ports,
        timeout,
        sem,
        dns_sem,
        cancel,
        ping,
        resolver,
        arp,
    } = ctx.as_ref();
    let mut latency = None;

    // ICMP echo first: one packet is far cheaper than connecting to a dozen
    // ports. The permit keeps ICMP inside the same concurrency budget as the
    // TCP probes, so adding ping does not raise the in-flight count.
    if let Some(client) = ping {
        let Ok(_permit) = sem.clone().acquire_owned().await else {
            return;
        };
        latency = ping_once(client, ip, *timeout, cancel).await;
    }

    // Stop pressed during the ping: leave the row pending, the scan is over.
    if cancelled(cancel) {
        return;
    }

    // Fall back to the TCP probe list when the ping went unanswered.
    if latency.is_none() {
        let mut probes = JoinSet::new();
        for &p in discovery_ports {
            let sem = sem.clone();
            let timeout = *timeout;
            probes.spawn(async move {
                let _permit = sem.acquire_owned().await.ok()?;
                probe(ip, p, timeout).await
            });
        }
        while let Some(res) = probes.join_next().await {
            if let Ok(Some(ms)) = res {
                latency = Some(ms);
                break;
            }
        }
        probes.abort_all();
        while probes.join_next().await.is_some() {}
    }

    let alive = latency.is_some();
    let mut open_ports = Vec::new();

    if alive {
        for batch in ports.chunks(PORT_BATCH) {
            if cancelled(cancel) {
                break;
            }
            let mut batch_set = JoinSet::new();
            for &p in batch {
                let sem = sem.clone();
                let timeout = *timeout;
                batch_set.spawn(async move {
                    let _permit = sem.acquire_owned().await.ok()?;
                    probe(ip, p, timeout).await.map(|ms| (p, ms))
                });
            }
            while let Some(res) = batch_set.join_next().await {
                if let Ok(Some((p, ms))) = res {
                    open_ports.push(p);
                    latency = Some(latency.map_or(ms, |l: f32| l.min(ms)));
                }
            }
        }
        open_ports.sort_unstable();
        open_ports.dedup();
    }

    // The kernel learned the MAC from the very connections we just made, so
    // this reads the neighbour table rather than probing anything itself.
    let mac = arp.lock().unwrap().lookup(ip);

    {
        let mut st = state.write().unwrap();
        if let Some(row) = st.rows.get_mut(index) {
            row.status = if alive { Status::Alive } else { Status::Dead };
            row.open_ports = open_ports;
            row.latency_ms = latency;
            row.mac = mac;
            row.vendor = mac.as_ref().and_then(vendors::lookup);
        }
        st.done += 1;
        st.generation = st.generation.wrapping_add(1);
    }

    if alive {
        resolve_hostname(
            state.clone(),
            index,
            ip,
            dns_sem.clone(),
            resolver.clone(),
            cancel.clone(),
        )
        .await;
    }
}

/// A hostname, from the first source that yields a usable one.
///
/// Reverse DNS first because a real PTR record is the most trustworthy answer,
/// then mDNS, then NetBIOS. Sources are never concatenated: `a.local` and
/// `A-LAPTOP` are the same machine, not a compound name.
async fn resolve_hostname(
    state: Arc<RwLock<ScanState>>,
    index: usize,
    ip: Ipv4Addr,
    dns_sem: Arc<Semaphore>,
    resolver: Arc<Resolver>,
    cancel: Cancel,
) {
    // The permit is held across all three sources, so name lookups cannot
    // outnumber the DNS limit and starve the port scan.
    let Ok(_permit) = dns_sem.acquire_owned().await else {
        return;
    };

    let mut name = None;
    if let Ok(Ok(raw)) =
        tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&IpAddr::V4(ip))).await
    {
        name = usable_name(&raw);
    }
    if name.is_none() && !cancelled(&cancel) {
        name = resolver.mdns(ip, &cancel).await;
    }
    if name.is_none() && !cancelled(&cancel) {
        name = resolver.netbios(ip, &cancel).await;
    }

    let Some(name) = name else {
        return;
    };
    let mut st = state.write().unwrap();
    if let Some(row) = st.rows.get_mut(index) {
        row.hostname = Some(name);
    }
    st.generation = st.generation.wrapping_add(1);
}

/// One ICMP echo. `Some(rtt)` only for a genuine echo reply: an error packet
/// from a router on the path proves nothing about the target.
async fn ping_once(
    client: &Client,
    ip: Ipv4Addr,
    timeout: Duration,
    cancel: &Cancel,
) -> Option<f32> {
    let mut pinger = client.pinger(IpAddr::V4(ip), PING_IDENT).await;
    pinger.timeout(timeout);
    let started = Instant::now();
    let mut cancel = cancel.clone();
    let reply = tokio::select! {
        reply = pinger.ping(PingSequence(0), &PING_PAYLOAD) => reply,
        _ = cancel.changed() => return None,
    };
    match reply {
        Ok((packet, _)) if is_echo_reply(&packet) => Some(started.elapsed().as_secs_f32() * 1000.0),
        _ => None,
    }
}

fn is_echo_reply(packet: &IcmpPacket) -> bool {
    match packet {
        IcmpPacket::V4(p) => p.get_icmp_type().0 == ICMPV4_ECHO_REPLY,
        IcmpPacket::V6(p) => p.get_icmpv6_type().0 == ICMPV6_ECHO_REPLY,
    }
}

async fn probe(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<f32> {
    let start = Instant::now();
    match tokio::time::timeout(timeout, TcpStream::connect((ip, port))).await {
        Ok(Ok(_stream)) => Some(start.elapsed().as_secs_f32() * 1000.0),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(ports: Vec<u16>, discovery: Vec<u16>) -> ScanConfig {
        ScanConfig {
            targets: vec![Ipv4Addr::LOCALHOST],
            ports,
            discovery_ports: discovery,
            timeout: Duration::from_millis(500),
            concurrency: 32,
        }
    }

    /// A loopback listener that accepts everything, so a TCP probe connects.
    async fn accepting_listener() -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                if listener.accept().await.is_err() {
                    break;
                }
            }
        });
        port
    }

    /// A port nothing listens on. Bound then dropped.
    fn dead_port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    /// Run one scan to completion and hand back its first row.
    async fn scan_first_row(cfg: ScanConfig, tcp_only: bool) -> HostRow {
        let state = Arc::new(RwLock::new(new_state(&cfg.targets)));
        let (_tx, rx) = watch::channel(false);
        let rt = tokio::runtime::Handle::current();
        let handle = if tcp_only {
            spawn_tcp_only(&rt, state.clone(), rx, cfg)
        } else {
            spawn(&rt, state.clone(), rx, cfg)
        };
        handle.await.unwrap();

        let st = state.read().unwrap();
        assert!(!st.running, "scan never reported itself finished");
        assert_eq!(st.done, st.rows.len(), "scan did not finish every host");
        st.rows[0].clone()
    }

    // ---- host discovery ----

    /// Loopback only, per the project's "never scan a real network" rule.
    #[tokio::test]
    async fn finds_an_open_loopback_port() {
        let port = accepting_listener().await;
        let row = scan_first_row(cfg(vec![port], vec![port]), false).await;

        assert_eq!(row.status, Status::Alive);
        assert!(row.open_ports.contains(&port), "{row:?}");
        assert!(row.latency_ms.is_some());
    }

    #[tokio::test]
    async fn closed_port_is_not_reported_open() {
        let port = dead_port();
        // 127.0.0.2 rather than .1: the loopback alias keeps us off the real
        // network while making the refused-connection path the common case.
        let target = Ipv4Addr::new(127, 0, 0, 2);
        let row = scan_first_row(
            ScanConfig {
                targets: vec![target],
                ports: vec![port],
                discovery_ports: vec![port],
                timeout: Duration::from_millis(500),
                concurrency: 32,
            },
            false,
        )
        .await;

        assert!(
            !row.open_ports.contains(&port),
            "closed port reported open: {row:?}"
        );
    }

    /// Unprivileged ICMP needs `net.ipv4.ping_group_range` to cover our group.
    /// Where it does not, the scanner degrades rather than fails, so there is
    /// nothing to assert and the test steps aside.
    #[tokio::test]
    async fn unprivileged_ping_to_loopback_is_answered() {
        let Some(client) = open_ping() else {
            eprintln!("skipping: no unprivileged ICMP socket on this host");
            return;
        };
        let (_tx, cancel) = watch::channel(false);
        let rtt = ping_once(
            &client,
            Ipv4Addr::LOCALHOST,
            Duration::from_secs(2),
            &cancel,
        )
        .await;

        let rtt = rtt.expect("loopback echo was not answered");
        assert!((0.0..1000.0).contains(&rtt), "implausible rtt: {rtt}");
    }

    /// The whole point of the change: a host that answers a ping counts as
    /// alive even when no TCP port is reachable. Both port lists are empty, so
    /// the ping is the only thing that can produce a verdict.
    #[tokio::test]
    async fn icmp_alone_marks_a_host_alive() {
        if open_ping().is_none() {
            eprintln!("skipping: no unprivileged ICMP socket on this host");
            return;
        }
        let with_icmp = scan_first_row(cfg(vec![], vec![]), false).await;
        assert_eq!(with_icmp.status, Status::Alive, "{with_icmp:?}");
        assert!(with_icmp.latency_ms.is_some());

        // Same scan with the ICMP client removed: nothing can reach the host,
        // so the difference is entirely the ping.
        let without_icmp = scan_first_row(cfg(vec![], vec![]), true).await;
        assert_eq!(without_icmp.status, Status::Dead, "{without_icmp:?}");
    }

    /// The fallback path: the ping went unanswered, but a TCP probe connects.
    /// Loopback always answers ICMP, so "unanswered" is forced by scanning with
    /// no ICMP client — the same `latency.is_none()` branch a timeout takes.
    #[tokio::test]
    async fn falls_back_to_tcp_when_the_ping_goes_unanswered() {
        let port = accepting_listener().await;
        let row = scan_first_row(cfg(vec![port], vec![port]), true).await;

        assert_eq!(row.status, Status::Alive, "{row:?}");
        assert!(row.open_ports.contains(&port));
        assert!(
            row.latency_ms.is_some(),
            "the TCP probe supplies the latency"
        );
    }

    /// Losing ICMP must not cost the scan: it has to finish, and reach the same
    /// alive/dead verdicts the TCP probes reach on their own.
    #[tokio::test]
    async fn tcp_only_discovery_still_completes_and_matches_tcp_verdicts() {
        let open_port = accepting_listener().await;
        let live = Ipv4Addr::LOCALHOST;
        // A different loopback address with nothing listening on that port.
        let dead = Ipv4Addr::new(127, 0, 0, 2);

        let state = Arc::new(RwLock::new(new_state(&[live, dead])));
        let (_tx, rx) = watch::channel(false);
        let handle = spawn_tcp_only(
            &tokio::runtime::Handle::current(),
            state.clone(),
            rx,
            ScanConfig {
                targets: vec![live, dead],
                ports: vec![open_port],
                discovery_ports: vec![open_port],
                timeout: Duration::from_millis(500),
                concurrency: 32,
            },
        );
        handle.await.unwrap();

        let st = state.read().unwrap();
        assert!(!st.running);
        assert_eq!(st.done, 2, "a scan without ICMP must still finish");
        assert_eq!(st.rows[0].status, Status::Alive, "{:?}", st.rows[0]);
        assert_eq!(st.rows[1].status, Status::Dead, "{:?}", st.rows[1]);
        assert!(st.rows[1].open_ports.is_empty());
    }

    // ---- the end-of-scan neighbour pass ----

    /// The gap this closes: a scan can finish a row before the kernel has
    /// written the neighbour entry, which reads as "our table is missing a
    /// row" when the data was only late.
    #[test]
    fn the_final_pass_fills_rows_that_had_no_mac_yet() {
        let state = RwLock::new(new_state(&[
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
        ]));
        let known = [0x00, 0x00, 0x5e, 0x00, 0x53, 0x01];
        {
            let mut st = state.write().unwrap();
            st.rows[0].mac = Some(known);
            st.rows[0].vendor = Some("FIRST");
        }
        let before = state.read().unwrap().generation;

        let mut table = HashMap::new();
        // A different address for a row that already has one: it must lose.
        table.insert(
            Ipv4Addr::new(10, 0, 0, 1),
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        );
        table.insert(Ipv4Addr::new(10, 0, 0, 2), known);
        // An entry for a host that is not in the scan at all.
        table.insert(
            Ipv4Addr::new(10, 0, 0, 9),
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
        );

        assert_eq!(backfill_macs(&state, &table), 1);
        let st = state.read().unwrap();
        assert_eq!(st.rows[1].mac, Some(known), "the empty row was not filled");
        assert_eq!(st.rows[0].mac, Some(known), "the known row was overwritten");
        assert_eq!(st.rows[0].vendor, Some("FIRST"));
        assert_ne!(
            st.generation, before,
            "a filled row must bump the generation, or the UI will not re-sort"
        );
    }

    #[test]
    fn the_final_pass_is_silent_when_there_is_nothing_to_fill() {
        let state = RwLock::new(new_state(&[Ipv4Addr::new(10, 0, 0, 1)]));
        state.write().unwrap().rows[0].mac = Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let before = state.read().unwrap().generation;

        let mut table = HashMap::new();
        table.insert(
            Ipv4Addr::new(10, 0, 0, 1),
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        );
        assert_eq!(backfill_macs(&state, &table), 0);
        assert_eq!(
            state.read().unwrap().generation,
            before,
            "no row changed, so the UI must not re-sort"
        );
    }

    #[test]
    fn the_final_pass_against_an_empty_table_changes_nothing() {
        let state = RwLock::new(new_state(&[Ipv4Addr::new(10, 0, 0, 1)]));
        let before = state.read().unwrap().generation;
        assert_eq!(backfill_macs(&state, &HashMap::new()), 0);
        let st = state.read().unwrap();
        assert!(st.rows[0].mac.is_none());
        assert_eq!(st.generation, before);
    }

    #[tokio::test]
    async fn cancel_stops_the_scan_early() {
        let port = accepting_listener().await;

        // Many targets, long timeout: without cancellation this would run for
        // far longer than the assertion below allows.
        let targets: Vec<Ipv4Addr> = (1..=200u8).map(|n| Ipv4Addr::new(127, 0, 0, n)).collect();
        let state = Arc::new(RwLock::new(new_state(&targets)));
        let (tx, rx) = watch::channel(false);
        let handle = spawn(
            &tokio::runtime::Handle::current(),
            state.clone(),
            rx,
            ScanConfig {
                targets,
                ports: vec![port],
                discovery_ports: vec![port],
                timeout: Duration::from_secs(30),
                concurrency: 4,
            },
        );

        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("scan did not stop within 5s of cancellation")
            .unwrap();

        let st = state.read().unwrap();
        assert!(!st.running);
        assert!(st.done < 200, "cancelled scan finished everything");
    }
}
