//! Snapshots of the system's TCP and UDP tables, with owning PIDs.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use windows::Win32::Foundation::{BOOL, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

/// Values of `MIB_TCP_STATE`.
pub const TCP_LISTEN: u32 = 2;
pub const TCP_TIME_WAIT: u32 = 11;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TcpRow {
    pub pid: u32,
    pub state: u32,
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct UdpRow {
    pub pid: u32,
    pub local: SocketAddr,
}

/// Read an IP Helper table: a `u32` row count followed by rows of `T`.
///
/// # Safety
/// `call` must fill the given buffer with such a table and never write more
/// than the given size, and `T` must be valid for any bit pattern.
unsafe fn table<T: Copy>(call: impl Fn(Option<*mut c_void>, *mut u32) -> u32) -> Vec<T> {
    let mut size = 0u32;
    // The table can grow between the size query and the read.
    let mut buf: Vec<u32> = Vec::new();
    for _ in 0..8 {
        let ptr = (!buf.is_empty()).then(|| buf.as_mut_ptr().cast::<c_void>());
        let status = call(ptr, &mut size);
        if status == ERROR_INSUFFICIENT_BUFFER.0 {
            size = size.saturating_add(4096);
            buf = vec![0u32; size as usize / 4 + 1];
            continue;
        }
        if status != NO_ERROR.0 || buf.is_empty() { return Vec::new(); }
        // Row types are made of u32 and byte fields, so rows start right
        // after the count.
        let room = (buf.len() - 1) * 4 / std::mem::size_of::<T>();
        let count = (buf[0] as usize).min(room);
        let rows = buf[1..].as_ptr().cast::<T>();
        // SAFETY: `count` rows fit inside `buf`; reads are unaligned-safe.
        return (0..count).map(|i| unsafe { rows.add(i).read_unaligned() }).collect();
    }
    Vec::new()
}

// Addresses and ports are stored in network byte order.
fn v4(addr: u32, port: u32) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::from(addr.to_ne_bytes())), u16::from_be(port as u16))
}
fn v6(addr: [u8; 16], port: u32) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(Ipv6Addr::from(addr)), u16::from_be(port as u16))
}

/// All TCP endpoints, including listening ones.
pub fn tcp_table() -> Vec<TcpRow> {
    let get = |family: u32| move |p: Option<*mut c_void>, size: *mut u32| {
        // SAFETY: `table` passes a buffer of `*size` bytes, or null.
        unsafe { GetExtendedTcpTable(p, size, BOOL(0), family, TCP_TABLE_OWNER_PID_ALL, 0) }
    };
    // SAFETY: OWNER_PID_ALL yields exactly these plain-data row types.
    let (a, b) = unsafe {
        (table::<MIB_TCPROW_OWNER_PID>(get(AF_INET.0 as u32)),
         table::<MIB_TCP6ROW_OWNER_PID>(get(AF_INET6.0 as u32)))
    };
    a.into_iter().map(|r| TcpRow {
        pid: r.dwOwningPid,
        state: r.dwState,
        local: v4(r.dwLocalAddr, r.dwLocalPort),
        remote: v4(r.dwRemoteAddr, r.dwRemotePort),
    }).chain(b.into_iter().map(|r| TcpRow {
        pid: r.dwOwningPid,
        state: r.dwState,
        local: v6(r.ucLocalAddr, r.dwLocalPort),
        remote: v6(r.ucRemoteAddr, r.dwRemotePort),
    })).collect()
}

/// All bound UDP sockets.
pub fn udp_table() -> Vec<UdpRow> {
    let get = |family: u32| move |p: Option<*mut c_void>, size: *mut u32| {
        // SAFETY: `table` passes a buffer of `*size` bytes, or null.
        unsafe { GetExtendedUdpTable(p, size, BOOL(0), family, UDP_TABLE_OWNER_PID, 0) }
    };
    // SAFETY: OWNER_PID yields exactly these plain-data row types.
    let (a, b) = unsafe {
        (table::<MIB_UDPROW_OWNER_PID>(get(AF_INET.0 as u32)),
         table::<MIB_UDP6ROW_OWNER_PID>(get(AF_INET6.0 as u32)))
    };
    a.into_iter().map(|r| UdpRow { pid: r.dwOwningPid, local: v4(r.dwLocalAddr, r.dwLocalPort) })
        .chain(b.into_iter()
            .map(|r| UdpRow { pid: r.dwOwningPid, local: v6(r.ucLocalAddr, r.dwLocalPort) }))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    #[test]
    fn own_sockets_are_listed_with_correct_addresses() {
        let me = std::process::id();
        for ip in ["127.0.0.1:0", "[::1]:0"] {
            let Ok(l) = TcpListener::bind(ip) else { continue };
            let server = l.local_addr().unwrap();
            let c = TcpStream::connect(server).unwrap();
            let t = tcp_table();
            assert!(t.iter().any(|r| r.pid == me && r.state == TCP_LISTEN && r.local == server));
            assert!(t.iter().any(|r| r.pid == me && r.remote == server
                && r.local == c.local_addr().unwrap()));
            let u = UdpSocket::bind(ip).unwrap();
            let local = u.local_addr().unwrap();
            assert!(udp_table().iter().any(|r| r.pid == me && r.local == local));
        }
    }
}
