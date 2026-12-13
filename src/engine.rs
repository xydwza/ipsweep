//! The scan engine. Runs on the tokio runtime; the UI only ever reads the
//! shared state, so it can never block on I/O.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

use crate::ports::DISCOVERY_PORTS;

/// Ports are probed in batches of this many per host, so a `1-65535` spec
/// cannot spawn 65k tasks at once.
const PORT_BATCH: usize = 32;
/// Concurrent reverse lookups. DNS is slow and mostly one host at a time.
const DNS_CONCURRENCY: usize = 16;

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
}

impl HostRow {
    fn pending(ip: Ipv4Addr) -> Self {
        Self {
            ip,
            status: Status::Pending,
            open_ports: Vec::new(),
            latency_ms: None,
            hostname: None,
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
    rt.spawn(run(state, cancel, cfg))
}

/// Everything the per-host tasks share. One allocation per scan, handed out
/// as an `Arc`, instead of cloning the port list and timeout per host.
struct Ctx {
    state: Arc<RwLock<ScanState>>,
    ports: Vec<u16>,
    timeout: Duration,
    sem: Arc<Semaphore>,
    dns_sem: Arc<Semaphore>,
    cancel: Cancel,
}

fn cancelled(cancel: &Cancel) -> bool {
    *cancel.borrow()
}

async fn run(state: Arc<RwLock<ScanState>>, mut cancel: Cancel, cfg: ScanConfig) {
    let permits = cfg.concurrency.max(1);
    let total = cfg.targets.len();
    let ctx = Arc::new(Ctx {
        state: state.clone(),
        ports: cfg.ports,
        timeout: cfg.timeout,
        sem: Arc::new(Semaphore::new(permits)),
        dns_sem: Arc::new(Semaphore::new(DNS_CONCURRENCY)),
        cancel: cancel.clone(),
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

    let mut st = state.write().unwrap();
    st.running = false;
    st.ended = Some(Instant::now());
}

async fn scan_host(ctx: Arc<Ctx>, index: usize, ip: Ipv4Addr) {
    let Ctx {
        state,
        ports,
        timeout,
        sem,
        dns_sem,
        cancel,
    } = ctx.as_ref();
    let mut latency = None;

    // Host discovery: race the probe ports, keep the first success.
    let mut probes = JoinSet::new();
    for &p in DISCOVERY_PORTS {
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

    {
        let mut st = state.write().unwrap();
        if let Some(row) = st.rows.get_mut(index) {
            row.status = if alive { Status::Alive } else { Status::Dead };
            row.open_ports = open_ports;
            row.latency_ms = latency;
        }
        st.done += 1;
        st.generation = st.generation.wrapping_add(1);
    }

    if alive {
        resolve_hostname(state.clone(), index, ip, dns_sem.clone()).await;
    }
}

/// Reverse DNS, off the blocking pool so it never stalls the runtime.
async fn resolve_hostname(
    state: Arc<RwLock<ScanState>>,
    index: usize,
    ip: Ipv4Addr,
    dns_sem: Arc<Semaphore>,
) {
    let Ok(_permit) = dns_sem.acquire_owned().await else {
        return;
    };
    let Ok(Ok(name)) =
        tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&IpAddr::V4(ip))).await
    else {
        return;
    };
    let mut st = state.write().unwrap();
    if let Some(row) = st.rows.get_mut(index) {
        row.hostname = Some(name);
    }
    st.generation = st.generation.wrapping_add(1);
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
    use std::net::Ipv4Addr;

    fn cfg(ports: Vec<u16>) -> ScanConfig {
        ScanConfig {
            targets: vec![Ipv4Addr::LOCALHOST],
            ports,
            timeout: Duration::from_millis(500),
            concurrency: 32,
        }
    }

    /// Loopback only, per the project's "never scan a real network" rule.
    #[tokio::test]
    async fn finds_an_open_loopback_port() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                if listener.accept().await.is_err() {
                    break;
                }
            }
        });

        let state = Arc::new(RwLock::new(new_state(&[Ipv4Addr::LOCALHOST])));
        let (_tx, rx) = watch::channel(false);
        let handle = spawn(
            &tokio::runtime::Handle::current(),
            state.clone(),
            rx,
            cfg(vec![port]),
        );
        handle.await.unwrap();

        let st = state.read().unwrap();
        assert!(!st.running);
        assert_eq!(st.done, 1);
        assert_eq!(st.rows[0].status, Status::Alive);
        assert!(st.rows[0].open_ports.contains(&port), "{:?}", st.rows[0]);
        assert!(st.rows[0].latency_ms.is_some());
    }

    #[tokio::test]
    async fn closed_port_is_not_reported_open() {
        // Bind then drop, to get a port nothing is listening on.
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        // 127.0.0.2 rather than .1: the loopback alias keeps us off the real
        // network while making the refused-connection path the common case.
        let target = Ipv4Addr::new(127, 0, 0, 2);
        let state = Arc::new(RwLock::new(new_state(&[target])));
        let (_tx, rx) = watch::channel(false);
        let handle = spawn(
            &tokio::runtime::Handle::current(),
            state.clone(),
            rx,
            ScanConfig {
                targets: vec![target],
                ports: vec![port],
                timeout: Duration::from_millis(500),
                concurrency: 32,
            },
        );
        handle.await.unwrap();

        let st = state.read().unwrap();
        assert_eq!(st.done, 1);
        assert!(
            !st.rows[0].open_ports.contains(&port),
            "closed port reported open: {:?}",
            st.rows[0]
        );
    }

    #[tokio::test]
    async fn cancel_stops_the_scan_early() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                if listener.accept().await.is_err() {
                    break;
                }
            }
        });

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
