//! Wake-on-LAN: the magic packet, and sending it.
//!
//! A plain UDP datagram to port 9, from an unprivileged socket. No root, no raw
//! sockets, and nothing here is a scan: it only ever wakes a host the user
//! picked out of their own results.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};

/// The port the magic packet is conventionally sent to. 9 is the discard port,
/// which is what makes it harmless if nothing is listening.
pub const PORT: u16 = 9;
/// The packet: six 0xFF bytes, then the MAC sixteen times.
pub const PACKET_LEN: usize = 6 + 16 * 6;

/// The magic packet for `mac`: six 0xFF bytes followed by the address sixteen
/// times.
pub fn magic(mac: &[u8; 6]) -> [u8; PACKET_LEN] {
    let mut packet = [0xFFu8; PACKET_LEN];
    for slot in packet[6..].as_chunks_mut::<6>().0 {
        slot.copy_from_slice(mac);
    }
    packet
}

/// Wake `mac`, by way of `host`.
///
/// Sent twice: once to the broadcast address, because a sleeping machine does
/// not answer ARP and so cannot be addressed by IP, and once to the host's own
/// address, for the networks where broadcast is filtered but a stale ARP entry
/// still points at the right port.
pub fn send(mac: &[u8; 6], host: Ipv4Addr) -> std::io::Result<()> {
    let packet = magic(mac);
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    // Both sends are best-effort: one of the two reaching the host is enough,
    // so a failure on the first is only reported if the second fails too.
    socket.set_broadcast(true)?;
    let broadcast = socket.send_to(&packet, SocketAddr::from((Ipv4Addr::BROADCAST, PORT)));
    let direct = socket.send_to(&packet, SocketAddr::from((host, PORT)));
    match (broadcast, direct) {
        (Err(e), Err(_)) => Err(e),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: [u8; 6] = [0x00, 0x00, 0x5e, 0x00, 0x53, 0x01];

    #[test]
    fn the_packet_starts_with_six_ff_bytes() {
        let packet = magic(&MAC);
        assert_eq!(&packet[..6], &[0xFF; 6]);
    }

    #[test]
    fn the_mac_appears_sixteen_times_after_the_preamble() {
        let packet = magic(&MAC);
        assert_eq!(packet.len(), PACKET_LEN);
        assert_eq!(packet[6..].len(), 16 * 6);
        for (i, slot) in packet[6..].as_chunks::<6>().0.iter().enumerate() {
            assert_eq!(slot, &MAC, "copy {i} of the address is wrong");
        }
    }

    #[test]
    fn a_different_mac_gives_a_different_packet() {
        let other = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        assert_ne!(magic(&MAC), magic(&other));
        assert_eq!(magic(&other)[6..12], other);
    }

    /// The whole packet is the preamble and the address, nothing else.
    #[test]
    fn nothing_else_is_in_the_packet() {
        let packet = magic(&MAC);
        assert_eq!(
            packet.iter().filter(|b| **b == 0xFF).count(),
            6,
            "only the preamble is 0xFF"
        );
    }
}
