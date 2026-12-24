//! TCP connections and UDP rows, and the ports programs listened on.

use std::net::SocketAddr;

use crate::time::{to_unix_ms, TICKS_PER_SEC};
use crate::types::*;

use super::Store;

/// A UDP row ends after this long without a datagram.
const UDP_IDLE: u64 = 60 * TICKS_PER_SEC;

impl Store {
    fn add_connection(&mut self, mut c: Connection) -> RowId {
        c.id = self.connections.next_id();
        c.dns = self.dns_for(c.process, c.local.ip(), c.remote.ip(), c.time);
        let id = c.id;
        self.add_ref(c.process);
        if let Some(old) = self.connections.push(c) {
            self.evicted += 1;
            self.release(old.process);
            self.drop_bookmark(RowKind::Connection, old.id);
            let key = (old.local, old.remote);
            if self.open_tcp.get(&key) == Some(&old.id) { self.open_tcp.remove(&key); }
            let key = (old.process, old.local, old.remote);
            if self.udp.get(&key).is_some_and(|(id, _)| *id == old.id) { self.udp.remove(&key); }
        }
        id
    }

    fn new_connection(
        process: ProcessId, time: u64, protocol: Protocol, direction: Direction,
        local: SocketAddr, remote: SocketAddr,
    ) -> Connection {
        Connection {
            id: 0, process, time: to_unix_ms(time), protocol, direction,
            state: match protocol {
                Protocol::Tcp => ConnectionState::Open,
                Protocol::Udp => ConnectionState::Stateless,
            },
            local, remote, end_time: None, datagrams: 0, existed_at_start: false, dns: None,
        }
    }

    /// A connection found open when capture started.
    pub fn tcp_existing(
        &mut self, process: ProcessId, time_ms: u64, local: SocketAddr, remote: SocketAddr,
    ) {
        if self.open_tcp.contains_key(&(local, remote)) { return; }
        let mut c = Self::new_connection(
            process, 0, Protocol::Tcp, Direction::Unknown, local, remote);
        c.time = time_ms;
        c.existed_at_start = true;
        let id = self.add_connection(c);
        self.open_tcp.insert((local, remote), id);
    }

    pub fn tcp_opened(
        &mut self, process: ProcessId, time: u64, direction: Direction,
        local: SocketAddr, remote: SocketAddr,
    ) {
        let key = (local, remote);
        if let Some(id) = self.open_tcp.get(&key).copied() {
            // Opened while capture was starting: seen in the snapshot, and
            // now its own event has arrived.
            let snapshot = self.connections.get(id)
                .is_some_and(|c| c.existed_at_start && c.direction == Direction::Unknown);
            if snapshot {
                let time = to_unix_ms(time);
                let dns = self.dns_for(process, local.ip(), remote.ip(), time);
                if let Some(c) = self.connections.edit(id) {
                    c.direction = direction;
                    c.time = time;
                    c.existed_at_start = false;
                    c.dns = dns;
                }
                return;
            }
            // The address pair is in use again, so the old connection is
            // closed even though its disconnect was not seen.
            if let Some(c) = self.connections.edit(id) { c.state = ConnectionState::Closed; }
        }
        let c = Self::new_connection(process, time, Protocol::Tcp, direction, local, remote);
        let id = self.add_connection(c);
        self.open_tcp.insert(key, id);
    }

    pub fn tcp_closed(&mut self, time: u64, local: SocketAddr, remote: SocketAddr) {
        match self.open_tcp.remove(&(local, remote)).and_then(|id| self.connections.edit(id)) {
            Some(c) => {
                c.state = ConnectionState::Closed;
                c.end_time = Some(to_unix_ms(time));
            }
            None => self.unmatched_disconnects += 1,
        }
    }

    pub fn udp_sent(&mut self, process: ProcessId, time: u64, local: SocketAddr, remote: SocketAddr) {
        let key = (process, local, remote);
        let current = self.udp.get(&key).copied()
            .filter(|(_, last)| time.saturating_sub(*last) <= UDP_IDLE);
        let id = match current {
            Some((id, _)) => id,
            None => self.add_connection(Self::new_connection(
                process, time, Protocol::Udp, Direction::Outbound, local, remote)),
        };
        self.udp.insert(key, (id, time));
        if let Some(c) = self.connections.edit(id) {
            c.datagrams += 1;
            c.end_time = Some(to_unix_ms(time));
        }
    }

    pub fn set_listeners(&mut self, listeners: Vec<Listener>) {
        for l in &listeners { self.add_ref(l.process); }
        for l in std::mem::replace(&mut self.listeners, listeners) { self.release(l.process); }
        self.listeners_changed = true;
    }
}
