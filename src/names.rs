//! Device name resolution beyond reverse DNS.
//!
//! Reverse DNS is close to useless on a home LAN: the router publishes no PTR
//! records for DHCP clients, and systemd's NSS module synthesises `_gateway`
//! for the default route. mDNS and NetBIOS both answer real names without root,
//! so they are asked too. Everything here is hand-rolled — the queries are
//! small and the parsers are the interesting part.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::Mutex;

use crate::engine::Cancel;

const MDNS_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_PORT: u16 = 5353;
const NETBIOS_PORT: u16 = 137;

/// mDNS is link-local and answered fast, or not at all.
const MDNS_TIMEOUT: Duration = Duration::from_millis(700);
/// NetBIOS is slower and lossy, so it gets a little longer.
const NETBIOS_TIMEOUT: Duration = Duration::from_millis(1000);

/// Sockets kept idle per pool. Only `DNS_CONCURRENCY` lookups run at once and
/// each holds at most one socket per pool, so the pool can never run dry.
const POOL_MAX: usize = 16;

/// DNS record types we ask about.
const TYPE_PTR: u16 = 12;
const TYPE_NBSTAT: u16 = 0x0021;

/// Names are resolved for hosts that answered, so the count is bounded by the
/// scan; the transaction id keeps a late reply off the wrong socket.
static NETBIOS_TXID: AtomicU16 = AtomicU16::new(1);

/// A name we are willing to show the user.
///
/// RFC 1123 forbids a label starting with an underscore, which is exactly what
/// systemd's NSS module emits for `_gateway` and `_localdnsstub`. A reverse
/// lookup that hands back the address itself is also not a name.
pub fn usable_name(raw: &str) -> Option<String> {
    let name = raw.trim().trim_end_matches('.');
    if name.is_empty() || name.parse::<IpAddr>().is_ok() {
        return None;
    }
    let ok = name
        .split('.')
        .all(|l| !l.is_empty() && !l.starts_with('_') && !l.starts_with('-') && !l.ends_with('-'));
    if !ok
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
    {
        return None;
    }
    name.chars()
        .any(|c| c.is_ascii_alphabetic())
        .then(|| name.to_string())
}

/// Idle UDP sockets shared by a whole scan. A socket per host per protocol
/// would exhaust file descriptors on a /16, which is most of the point of
/// scanning one.
struct Pool {
    /// Send multicast out this interface. `None` for unicast protocols, where
    /// the routing table already knows the way.
    iface: Option<Ipv4Addr>,
    idle: Mutex<Vec<UdpSocket>>,
}

impl Pool {
    fn new(iface: Option<Ipv4Addr>) -> Self {
        Self {
            iface,
            idle: Mutex::new(Vec::new()),
        }
    }

    async fn checkout(&self) -> Option<UdpSocket> {
        if let Some(sock) = self.idle.lock().await.pop() {
            return Some(sock);
        }
        self.open()
    }

    async fn checkin(&self, sock: UdpSocket) {
        let mut idle = self.idle.lock().await;
        if idle.len() < POOL_MAX {
            idle.push(sock);
        }
    }

    fn open(&self) -> Option<UdpSocket> {
        let sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .ok()?;
        if let Some(iface) = self.iface {
            // Pinning the outgoing interface is the whole reason mDNS works at
            // all here: the route to a multicast group is otherwise whatever
            // the default route says, which may be a different link entirely.
            sock.set_multicast_if_v4(&iface).ok()?;
        }
        sock.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into())
            .ok()?;
        // Required before handing the socket to tokio: `from_std` refuses a
        // blocking socket and panics rather than returning an error.
        sock.set_nonblocking(true).ok()?;
        UdpSocket::from_std(sock.into()).ok()
    }
}

/// The interfaces mDNS can leave through, with a socket pool for each.
pub struct Mdns {
    ifaces: Vec<(Ipv4Addr, Ipv4Addr, Pool)>,
}

impl Mdns {
    /// Enumerated once per scan. Empty when the machine exposes no usable IPv4
    /// interface, in which case mDNS is never attempted.
    pub fn new() -> Self {
        Self::with_ifaces(local_ipv4_networks())
    }

    fn with_ifaces(ifaces: Vec<(Ipv4Addr, Ipv4Addr)>) -> Self {
        Self {
            ifaces: ifaces
                .into_iter()
                .map(|(addr, mask)| (addr, mask, Pool::new(Some(addr))))
                .collect(),
        }
    }

    /// The interface whose subnet holds `ip`. A target on no local link gets no
    /// query: sending it out the wrong interface is worse than not asking.
    fn pool_for(&self, ip: Ipv4Addr) -> Option<&Pool> {
        self.ifaces
            .iter()
            .find(|(addr, mask, _)| same_subnet(ip, *addr, *mask))
            .map(|(_, _, pool)| pool)
    }
}

fn same_subnet(ip: Ipv4Addr, iface: Ipv4Addr, mask: Ipv4Addr) -> bool {
    if mask == Ipv4Addr::UNSPECIFIED || iface == Ipv4Addr::UNSPECIFIED {
        return false;
    }
    let mask = u32::from(mask);
    u32::from(ip) & mask == u32::from(iface) & mask
}

/// Name resolution for a whole scan. Built once and shared, like the ICMP
/// client, so the sockets are not per host.
pub struct Resolver {
    mdns: Mdns,
    netbios: Pool,
}

impl Resolver {
    pub fn new() -> Self {
        Self {
            mdns: Mdns::new(),
            netbios: Pool::new(None),
        }
    }

    /// mDNS PTR for the address. `None` if the target is on no local subnet,
    /// nothing answers, or the socket cannot be opened.
    pub async fn mdns(&self, ip: Ipv4Addr, cancel: &Cancel) -> Option<String> {
        let pool = self.mdns.pool_for(ip)?;
        let sock = pool.checkout().await?;
        let want = ptr_name(ip);
        let query = mdns_query(&want);
        let mut stop = cancel.clone();
        let found = tokio::select! {
            found = mdns_round(&sock, &query, &want) => found,
            _ = stop.changed() => None,
        };
        pool.checkin(sock).await;
        found
    }

    /// NetBIOS node status (NBSTAT) for the address.
    pub async fn netbios(&self, ip: Ipv4Addr, cancel: &Cancel) -> Option<String> {
        let sock = self.netbios.checkout().await?;
        let txid = NETBIOS_TXID.fetch_add(1, Ordering::Relaxed);
        let query = netbios_query(txid);
        let mut stop = cancel.clone();
        let found = tokio::select! {
            found = netbios_round(&sock, &query, txid, ip) => found,
            _ = stop.changed() => None,
        };
        self.netbios.checkin(sock).await;
        found
    }
}

impl Default for Resolver {
    fn default() -> Self {
        Self::new()
    }
}

/// One mDNS query and its reply, or nothing by the deadline.
///
/// The query sets the unicast-response bit, so the answer comes back to this
/// socket's ephemeral port rather than to the group, where every other querier
/// on the link would see it.
///
/// shortcut: a responder that ignores the unicast-response bit answers by
/// multicast to port 5353, which we never bound; upgrade by binding 5353 with
/// SO_REUSEADDR alongside avahi if that turns out to happen in practice.
async fn mdns_round(sock: &UdpSocket, query: &[u8], want: &str) -> Option<String> {
    let deadline = Instant::now() + MDNS_TIMEOUT;
    sock.send_to(query, SocketAddr::from((MDNS_GROUP, MDNS_PORT)))
        .await
        .ok()?;
    let mut buf = [0u8; 1500];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        let (n, _) = tokio::time::timeout(left, sock.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        if let Some(name) = parse_mdns_ptr(&buf[..n], want) {
            return Some(name);
        }
    }
}

async fn netbios_round(sock: &UdpSocket, query: &[u8], txid: u16, ip: Ipv4Addr) -> Option<String> {
    let deadline = Instant::now() + NETBIOS_TIMEOUT;
    sock.send_to(query, SocketAddr::from((ip, NETBIOS_PORT)))
        .await
        .ok()?;
    let mut buf = [0u8; 1500];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        let (n, from) = tokio::time::timeout(left, sock.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        // The socket is shared, so a reply from anyone else is not ours.
        if from.ip() != IpAddr::V4(ip) {
            continue;
        }
        if let Some(name) = parse_nbstat(&buf[..n], txid) {
            return Some(name);
        }
    }
}

// ---------------------------------------------------------------- queries --

/// `<reversed-ip>.in-addr.arpa`, the name a PTR record is stored under.
fn ptr_name(ip: Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
}

fn mdns_query(name: &str) -> Vec<u8> {
    let mut q = vec![0u8; 12]; // ID 0, flags 0, QDCOUNT 0
    q[5] = 1;
    encode_name(name, &mut q);
    q.extend_from_slice(&TYPE_PTR.to_be_bytes());
    // IN with the top bit set: RFC 6762's "reply by unicast, please".
    q.extend_from_slice(&0x8001u16.to_be_bytes());
    q
}

fn encode_name(name: &str, out: &mut Vec<u8>) {
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

/// A 50-byte NBSTAT query for the wildcard name `*`.
fn netbios_query(txid: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(50);
    q.extend_from_slice(&txid.to_be_bytes());
    q.extend_from_slice(&0u16.to_be_bytes()); // flags: query
    q.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    q.extend_from_slice(&[0; 6]); // AN, NS, AR counts
    // NetBIOS names are 16 bytes encoded as 32 characters, each nibble offset
    // from 'A'. The wildcard is '*' followed by fifteen zero bytes, which comes
    // out as "CK" and then thirty 'A's.
    q.push(32);
    q.extend_from_slice(b"CK");
    q.extend_from_slice(&[b'A'; 30]);
    q.push(0);
    q.extend_from_slice(&TYPE_NBSTAT.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
    q
}

// ---------------------------------------------------------------- parsers --

/// Read a DNS name at `off`, returning it and the offset just past it.
///
/// A length byte with its top two bits set is a compression pointer: the low
/// 14 bits are an absolute offset to jump to. A malformed reply is not an
/// error, it just has no name — so every read is bounds-checked and a pointer
/// chain is capped rather than trusted to terminate.
fn read_name(buf: &[u8], off: usize) -> Option<(String, usize)> {
    const MAX_JUMPS: usize = 32;
    let mut out = String::new();
    let mut off = off;
    let mut after = None;
    let mut jumps = 0;

    loop {
        let len = *buf.get(off)?;
        if len & 0xC0 == 0xC0 {
            let lo = *buf.get(off + 1)? as usize;
            if after.is_none() {
                after = Some(off + 2);
            }
            jumps += 1;
            if jumps > MAX_JUMPS {
                return None;
            }
            off = ((len & 0x3F) as usize) << 8 | lo;
            continue;
        }
        if len == 0 {
            if out.is_empty() {
                return None;
            }
            return Some((out, after.unwrap_or(off + 1)));
        }
        let len = len as usize;
        let label = buf.get(off + 1..off + 1 + len)?;
        if !out.is_empty() {
            out.push('.');
        }
        out.extend(label.iter().map(|&b| b as char));
        off += 1 + len;
    }
}

/// Skip a name and the four bytes of QTYPE/QCLASS that follow it.
fn skip_question(buf: &[u8], off: usize) -> Option<usize> {
    let (_, end) = read_name(buf, off)?;
    (end + 4 <= buf.len()).then_some(end + 4)
}

fn read_u16(buf: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*buf.get(off)?, *buf.get(off + 1)?]))
}

/// The PTR target that answers `want`, from an mDNS reply.
fn parse_mdns_ptr(buf: &[u8], want: &str) -> Option<String> {
    let qd = read_u16(buf, 4)? as usize;
    let an = read_u16(buf, 6)? as usize;
    let mut off = 12;
    for _ in 0..qd {
        off = skip_question(buf, off)?;
    }
    for _ in 0..an {
        let (owner, next) = read_name(buf, off)?;
        let rtype = read_u16(buf, next)?;
        let rdlen = read_u16(buf, next + 8)? as usize;
        let rd = next + 10;
        let end = rd.checked_add(rdlen)?;
        if end > buf.len() {
            return None;
        }
        if rtype == TYPE_PTR && owner.eq_ignore_ascii_case(want) {
            let (target, _) = read_name(buf, rd)?;
            if let Some(name) = usable_name(&target) {
                return Some(name);
            }
        }
        off = end;
    }
    None
}

/// The computer name out of an NBSTAT reply.
fn parse_nbstat(buf: &[u8], txid: u16) -> Option<String> {
    if read_u16(buf, 0)? != txid || read_u16(buf, 6)? == 0 {
        return None;
    }
    // Question: the encoded NetBIOS name, then QTYPE and QCLASS. Replies echo
    // the question, but a reply without one is still readable.
    let off = if read_u16(buf, 4)? > 0 {
        skip_question(buf, 12)?
    } else {
        12
    };
    // Answer: the same name echoed back, then TYPE, CLASS, TTL, RDLENGTH.
    let (_, next) = read_name(buf, off)?;
    let rdlen = read_u16(buf, next + 8)? as usize;
    let rd = next + 10;
    let names = buf.get(rd..rd.checked_add(rdlen)?)?;
    parse_nbstat_names(names)
}

/// NBSTAT RDATA: a count, then 18 bytes per name (15 of text, a suffix byte
/// and two flag bytes). The workstation name is the first unique entry with
/// suffix 0x00; a reply with nothing but group or service names has no name.
fn parse_nbstat_names(rdata: &[u8]) -> Option<String> {
    let count = *rdata.first()? as usize;
    for i in 0..count {
        let base = 1 + i * 18;
        let entry = rdata.get(base..base + 18)?;
        let suffix = entry[15];
        let flags = u16::from_be_bytes([entry[16], entry[17]]);
        if suffix != 0x00 || flags & 0x8000 != 0 {
            continue;
        }
        // NetBIOS pads with spaces; anything below 0x20 is padding too.
        let end = entry[..15]
            .iter()
            .position(|&b| b < 0x20 || b == 0x7f)
            .unwrap_or(15);
        let name: String = entry[..end].iter().map(|&b| b as char).collect();
        let name = name.trim();
        if !name.is_empty() {
            return Some(name.to_string());
        }
    }
    None
}

// ------------------------------------------------------------ interfaces --

/// Local IPv4 addresses with their netmasks, so we can tell which link a
/// target sits on before sending mDNS to it.
#[cfg(unix)]
fn local_ipv4_networks() -> Vec<(Ipv4Addr, Ipv4Addr)> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills a list that freeifaddrs releases below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return out;
    }
    let mut cur = head;
    while !cur.is_null() {
        // SAFETY: the list getifaddrs built; ifa_next is null at the end.
        let ifa = unsafe { &*cur };
        if !ifa.ifa_addr.is_null()
            && unsafe { (*ifa.ifa_addr).sa_family } == libc::AF_INET as libc::sa_family_t
        {
            // SAFETY: AF_INET means these are sockaddr_in.
            let addr = unsafe {
                (*(ifa.ifa_addr as *const libc::sockaddr_in))
                    .sin_addr
                    .s_addr
            };
            let mask = if ifa.ifa_netmask.is_null() {
                0
            } else {
                unsafe {
                    (*(ifa.ifa_netmask as *const libc::sockaddr_in))
                        .sin_addr
                        .s_addr
                }
            };
            // to_ne_bytes keeps the network-order bytes as they arrived.
            out.push((
                Ipv4Addr::from(addr.to_ne_bytes()),
                Ipv4Addr::from(mask.to_ne_bytes()),
            ));
        }
        cur = unsafe { (*cur).ifa_next };
    }
    // SAFETY: the list getifaddrs allocated above.
    unsafe { libc::freeifaddrs(head) };
    out
}

#[cfg(not(unix))]
fn local_ipv4_networks() -> Vec<(Ipv4Addr, Ipv4Addr)> {
    // No interface enumeration, so mDNS is skipped rather than guessed at.
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- name filter ----

    #[test]
    fn systemd_synthetic_names_are_rejected() {
        // The whole reason this filter exists: systemd's NSS module answers
        // with `_gateway` for the default route, which is not a hostname.
        assert_eq!(usable_name("_gateway"), None);
        assert_eq!(usable_name("_localdnsstub"), None);
        assert_eq!(usable_name("host._tcp.local"), None);
    }

    #[test]
    fn real_names_are_kept() {
        assert_eq!(usable_name("router.local"), Some("router.local".into()));
        assert_eq!(usable_name("SMBSHARE"), Some("SMBSHARE".into()));
        // A trailing dot is the FQDN form, not part of the name.
        assert_eq!(usable_name("nas.lan."), Some("nas.lan".into()));
    }

    #[test]
    fn addresses_and_junk_are_not_names() {
        assert_eq!(usable_name("192.168.1.1"), None);
        assert_eq!(usable_name("   "), None);
        assert_eq!(usable_name("-bad-"), None);
        assert_eq!(usable_name("a..b"), None);
    }

    // ---- mDNS ----

    /// Encode `name` as the owner name of a reply, then one PTR answer whose
    /// target is either written out in full or compressed into a pointer.
    fn mdns_reply(owner: &str, target: Option<&str>, pointer: Option<u16>) -> Vec<u8> {
        let mut p = vec![0u8; 12];
        p[2] = 0x84; // response, authoritative
        p[7] = 1; // ANCOUNT
        let owner_at = p.len();
        encode_name(owner, &mut p);
        p.extend_from_slice(&TYPE_PTR.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes()); // class IN
        p.extend_from_slice(&0u32.to_be_bytes()); // ttl
        let rdata = match (target, pointer) {
            (_, Some(off)) => vec![0xC0 | (off >> 8) as u8, off as u8],
            (Some(t), None) => {
                let mut r = Vec::new();
                encode_name(t, &mut r);
                r
            }
            (None, None) => vec![0],
        };
        p.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        p.extend_from_slice(&rdata);
        assert_eq!(owner_at, 12);
        p
    }

    #[test]
    fn mdns_ptr_is_read() {
        let reply = mdns_reply("8.1.168.192.in-addr.arpa", Some("pixel-8.local"), None);
        assert_eq!(
            parse_mdns_ptr(&reply, "8.1.168.192.in-addr.arpa"),
            Some("pixel-8.local".into())
        );
    }

    #[test]
    fn mdns_ptr_through_a_compression_pointer_is_read() {
        // The target name is the owner name again, written as a pointer back
        // to offset 12 — the shape every real responder produces.
        let reply = mdns_reply("8.1.168.192.in-addr.arpa", None, Some(12));
        assert_eq!(
            parse_mdns_ptr(&reply, "8.1.168.192.in-addr.arpa"),
            Some("8.1.168.192.in-addr.arpa".into())
        );
    }

    #[test]
    fn a_looping_pointer_is_not_followed_forever() {
        // A reply whose rdata is a pointer to itself: without a jump cap this
        // never returns.
        let mut reply = mdns_reply("8.1.168.192.in-addr.arpa", None, Some(12));
        let rd = reply.len() - 2;
        reply[rd] = 0xC0 | (rd >> 8) as u8;
        reply[rd + 1] = rd as u8;
        assert_eq!(parse_mdns_ptr(&reply, "8.1.168.192.in-addr.arpa"), None);
    }

    #[test]
    fn mdns_answers_for_another_name_are_ignored() {
        let reply = mdns_reply("8.1.168.192.in-addr.arpa", Some("someone-else.local"), None);
        assert_eq!(parse_mdns_ptr(&reply, "9.1.168.192.in-addr.arpa"), None);
    }

    #[test]
    fn truncated_mdns_reply_is_no_name() {
        let reply = mdns_reply("8.1.168.192.in-addr.arpa", Some("pixel-8.local"), None);
        for cut in 1..reply.len() {
            // Only a panic-free `None` is required; a prefix may still be a
            // valid packet with no PTR in it.
            let _ = parse_mdns_ptr(&reply[..cut], "8.1.168.192.in-addr.arpa");
        }
    }

    // ---- NetBIOS ----

    fn nbstat_reply(txid: u16, names: &[(&str, u8, u16)]) -> Vec<u8> {
        let mut p = vec![0u8; 12];
        p[..2].copy_from_slice(&txid.to_be_bytes());
        p[2] = 0x84;
        p[7] = 1; // ANCOUNT
        let encoded = |p: &mut Vec<u8>| {
            p.push(32);
            p.extend_from_slice(b"CK");
            p.extend_from_slice(&[b'A'; 30]);
            p.push(0);
        };
        encoded(&mut p);
        p.extend_from_slice(&TYPE_NBSTAT.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&0u32.to_be_bytes());
        let mut rd = vec![names.len() as u8];
        for (name, suffix, flags) in names {
            let mut entry = [0x20u8; 15];
            entry[..name.len()].copy_from_slice(name.as_bytes());
            rd.extend_from_slice(&entry);
            rd.push(*suffix);
            rd.extend_from_slice(&flags.to_be_bytes());
        }
        p.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        p.extend_from_slice(&rd);
        p
    }

    #[test]
    fn nbstat_yields_the_computer_name() {
        let reply = nbstat_reply(
            7,
            &[
                ("SMBSHARE", 0x00, 0x0000),
                ("WORKGROUP", 0x00, 0x8000),
                ("SMBSHARE", 0x20, 0x0000),
            ],
        );
        assert_eq!(parse_nbstat(&reply, 7), Some("SMBSHARE".into()));
    }

    #[test]
    fn nbstat_without_a_workstation_name_is_no_name() {
        // Only a group entry and a service suffix: nothing to show.
        let reply = nbstat_reply(7, &[("WORKGROUP", 0x00, 0x8000), ("HOST", 0x20, 0x0000)]);
        assert_eq!(parse_nbstat(&reply, 7), None);
        // Blank padding is not a name either.
        let reply = nbstat_reply(7, &[("", 0x00, 0x0000)]);
        assert_eq!(parse_nbstat(&reply, 7), None);
    }

    #[test]
    fn nbstat_reply_to_another_transaction_is_ignored() {
        let reply = nbstat_reply(7, &[("SMBSHARE", 0x00, 0x0000)]);
        assert_eq!(parse_nbstat(&reply, 8), None);
    }

    #[test]
    fn truncated_nbstat_reply_is_no_name() {
        let reply = nbstat_reply(7, &[("SMBSHARE", 0x00, 0x0000)]);
        for cut in 1..reply.len() {
            let _ = parse_nbstat(&reply[..cut], 7);
        }
    }

    // ---- interface selection ----

    #[test]
    fn target_on_a_local_subnet_picks_that_interface() {
        let mdns = Mdns::with_ifaces(vec![
            (Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(255, 0, 0, 0)),
            (
                Ipv4Addr::new(192, 168, 1, 20),
                Ipv4Addr::new(255, 255, 255, 0),
            ),
        ]);
        let pool = mdns.pool_for(Ipv4Addr::new(192, 168, 1, 8)).unwrap();
        assert_eq!(pool.iface, Some(Ipv4Addr::new(192, 168, 1, 20)));
    }

    #[test]
    fn target_outside_every_local_subnet_gets_no_mdns() {
        let mdns = Mdns::with_ifaces(vec![(
            Ipv4Addr::new(192, 168, 1, 20),
            Ipv4Addr::new(255, 255, 255, 0),
        )]);
        assert!(mdns.pool_for(Ipv4Addr::new(192, 168, 2, 8)).is_none());
    }

    #[test]
    fn an_unusable_interface_matches_nothing() {
        // 0.0.0.0/0 would otherwise match every target on the planet.
        let mdns = Mdns::with_ifaces(vec![(Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED)]);
        assert!(mdns.pool_for(Ipv4Addr::new(8, 8, 8, 8)).is_none());
    }

    // ---- queries ----

    #[test]
    fn the_nbstat_query_is_the_standard_fifty_bytes() {
        let q = netbios_query(0x1234);
        assert_eq!(q.len(), 50);
        assert_eq!(&q[..2], &[0x12, 0x34]);
        assert_eq!(q[12], 32);
        assert_eq!(&q[13..15], b"CK");
        assert_eq!(q[45], 0);
        assert_eq!(&q[46..48], &[0x00, 0x21]);
    }

    #[test]
    fn the_mdns_query_asks_for_a_unicast_ptr() {
        let q = mdns_query("8.1.168.192.in-addr.arpa");
        assert_eq!(q[5], 1); // QDCOUNT
        assert_eq!(&q[q.len() - 4..], &[0x00, 0x0C, 0x80, 0x01]);
    }

    #[test]
    fn ptr_names_are_reversed() {
        assert_eq!(
            ptr_name(Ipv4Addr::new(192, 168, 1, 8)),
            "8.1.168.192.in-addr.arpa"
        );
    }
}
