//! Microsoft-Windows-Kernel-Network, IPv4 / IPv6:
//!   12 / 28  TCP connected (outbound)
//!   15 / 31  TCP accepted (inbound)
//!   13 / 29  TCP disconnected
//!   42 / 58  UDP datagram sent

use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::EventRecord;
use std::net::{IpAddr, SocketAddr};

use super::{provider, time, Event, Sender};
use crate::types::Direction;

pub fn make(out: Sender) -> Provider {
    provider("7dd42a49-5329-4832-8dfd-43d979153a88", 0x10 | 0x20,
        &[12, 13, 15, 28, 29, 31, 42, 58], out, parse)
}

/// IPv4 traffic on an IPv6 socket has addresses like `::ffff:1.2.3.4`.
/// Show and match these as IPv4.
pub fn normalize(a: SocketAddr) -> SocketAddr { SocketAddr::new(a.ip().to_canonical(), a.port()) }

fn parse(record: &EventRecord, p: &Parser) -> Option<Event> {
    // `s` is the local side and `d` the remote side, for accepts too.
    let addr = |ip: &str, port: &str| -> Option<SocketAddr> {
        let ip: IpAddr = p.try_parse(ip).ok()?;
        // Ports are in network byte order.
        let port: u16 = p.try_parse(port).ok()?;
        Some(normalize(SocketAddr::new(ip, port.swap_bytes())))
    };
    let (local, remote) = (addr("saddr", "sport")?, addr("daddr", "dport")?);
    let time = time(record);
    let id = record.event_id();
    if matches!(id, 13 | 29) { return Some(Event::TcpClose { time, local, remote }); }
    let pid: u32 = p.try_parse("PID").ok()?;
    Some(match id {
        42 | 58 => Event::UdpSend { pid, time, local, remote },
        _ => Event::TcpOpen {
            pid, time, local, remote,
            direction: if matches!(id, 15 | 31) { Direction::Inbound } else { Direction::Outbound },
        },
    })
}
