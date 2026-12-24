//! The bounded, in-memory capture.
//!
//! Connections and lookups refer to process records by id, so details that
//! arrive late, such as a hash, show up on existing rows. When a limit is
//! reached the oldest rows are dropped and counted. Processes are dropped
//! only when they have exited and nothing refers to them.

mod connections;
mod dns;
mod processes;
mod rows;
mod saving;
#[cfg(test)]
mod tests;

use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::program::icon;
use crate::types::*;

pub use processes::NewProcess;
pub use saving::MOST_BOOKMARKS;

use processes::Entry;
use rows::Rows;

/// A panic while the lock was held must not end the capture, so a
/// poisoned lock is still used.
pub fn lock(store: &Arc<Mutex<Store>>) -> MutexGuard<'_, Store> {
    store.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub connections: usize,
    pub lookups: usize,
    /// Exceeded only by processes that are running or referred to.
    pub processes: usize,
}

impl Default for Limits {
    fn default() -> Self { Self { connections: 100_000, lookups: 100_000, processes: 20_000 } }
}

/// Everything that changed since the previous call. Rows may be new or
/// updated; match them by id.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Changes {
    /// Discard everything shown so far before applying the rest.
    pub reset: bool,
    pub processes: Vec<Process>,
    /// New ones only. They stay valid until a reset.
    pub icons: Vec<Icon>,
    /// For processes without one. Sent with a reset, if Windows has it.
    pub default_icon: Option<String>,
    pub connections: Vec<Connection>,
    pub lookups: Vec<DnsLookup>,
    pub listeners: Option<Vec<Listener>>,
    /// All of them, if any changed.
    pub bookmarks: Option<Vec<Bookmark>>,
    pub removed_processes: Vec<ProcessId>,
    /// Rows with a lower id have been dropped.
    pub first_connection: RowId,
    pub first_lookup: RowId,
}

pub struct Store {
    limits: Limits,
    processes: BTreeMap<ProcessId, Entry>,
    next_process: ProcessId,
    /// The latest process known to hold each PID.
    by_pid: HashMap<u32, ProcessId>,
    by_identity: HashMap<(u32, u64), ProcessId>,
    prune_at: usize,
    connections: Rows<Connection>,
    lookups: Rows<DnsLookup>,
    listeners: Vec<Listener>,
    icons: Vec<Arc<str>>,
    icon_ids: HashMap<Arc<str>, IconId>,
    icon_bytes: usize,
    icons_sent: usize,
    /// Open TCP connections by (local, remote).
    open_tcp: HashMap<(SocketAddr, SocketAddr), RowId>,
    /// Latest UDP row, and the time of its last datagram.
    udp: HashMap<(ProcessId, SocketAddr, SocketAddr), (RowId, u64)>,
    lookups_by_address: HashMap<IpAddr, VecDeque<RowId>>,

    bookmarks: BTreeMap<(RowKind, RowId), Bookmark>,

    reset: bool,
    listeners_changed: bool,
    bookmarks_changed: bool,
    /// Processes or bookmarks changed since the capture was saved.
    changed: bool,
    dirty_processes: HashSet<ProcessId>,
    removed_processes: Vec<ProcessId>,

    /// Rows dropped because a limit was reached.
    pub evicted: u64,
    /// Disconnects with no matching open connection.
    pub unmatched_disconnects: u64,
}

impl Store {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            processes: BTreeMap::new(),
            next_process: 1,
            by_pid: HashMap::new(),
            by_identity: HashMap::new(),
            prune_at: limits.processes,
            connections: Rows::new(limits.connections),
            lookups: Rows::new(limits.lookups),
            listeners: Vec::new(),
            icons: Vec::new(),
            icon_ids: HashMap::new(),
            icon_bytes: 0,
            icons_sent: 0,
            open_tcp: HashMap::new(),
            udp: HashMap::new(),
            lookups_by_address: HashMap::new(),
            bookmarks: BTreeMap::new(),
            reset: true,
            listeners_changed: true,
            bookmarks_changed: true,
            changed: false,
            dirty_processes: HashSet::new(),
            removed_processes: Vec::new(),
            evicted: 0,
            unmatched_disconnects: 0,
        }
    }

    /// Forget everything. Used when a capture starts.
    pub fn reset(&mut self) {
        self.clear_rows();
        self.processes.clear();
        self.by_pid.clear();
        self.by_identity.clear();
        self.icons.clear();
        self.icon_ids.clear();
        self.icon_bytes = 0;
        self.prune_at = self.limits.processes;
        self.evicted = 0;
        self.unmatched_disconnects = 0;
        self.request_all();
    }

    /// Remove events but keep running processes, so capture can go on.
    pub fn clear(&mut self) {
        self.clear_rows();
        for e in self.processes.values_mut() { e.refs = 0; }
        let running: HashSet<ProcessId> = self.processes.iter()
            .filter(|(id, e)| self.is_running(**id, e)).map(|(id, _)| *id).collect();
        let parents: Vec<_> = running.iter().filter_map(|id| self.processes[id].row.parent).collect();
        // Keep the ancestry of running processes.
        let mut keep: HashSet<ProcessId> = HashSet::new();
        for mut next in parents.into_iter().map(Some) {
            while let Some(id) = next.filter(|id| keep.insert(*id)) {
                next = self.processes.get(&id).and_then(|e| e.row.parent);
            }
        }
        self.processes.retain(|id, _| running.contains(id) || keep.contains(id));
        let left = &self.processes;
        self.by_pid.retain(|_, id| left.contains_key(id));
        self.by_identity.retain(|_, id| left.contains_key(id));
        let links: Vec<_> = self.processes.values().filter_map(|e| e.row.parent)
            .chain(self.listeners.iter().map(|l| l.process)).collect();
        for id in links { self.add_ref(id); }
        self.prune_at = self.limits.processes.max(self.processes.len());
        // A listener's process may have exited and been dropped.
        self.listeners.retain(|l| self.processes.contains_key(&l.process));
        self.request_all();
    }

    fn clear_rows(&mut self) {
        self.connections.clear();
        self.lookups.clear();
        self.open_tcp.clear();
        self.udp.clear();
        self.lookups_by_address.clear();
        self.bookmarks.clear();
    }

    pub fn row_count(&self) -> usize { self.connections.rows.len() + self.lookups.rows.len() }

    /// Make the next `take_changes` return the whole capture.
    pub fn request_all(&mut self) {
        self.reset = true;
        self.bookmarks_changed = true;
        self.listeners_changed = true;
        self.icons_sent = 0;
        self.removed_processes.clear();
        self.dirty_processes = self.processes.keys().copied().collect();
        self.connections.mark_all();
        self.lookups.mark_all();
    }

    pub fn take_changes(&mut self) -> Changes {
        let mut ids: Vec<_> = self.dirty_processes.drain().collect();
        ids.sort_unstable();
        let sent = std::mem::replace(&mut self.icons_sent, self.icons.len());
        Changes {
            default_icon: if self.reset { icon::windows_default().map(Into::into) } else { None },
            icons: self.icons[sent..].iter().zip(sent as IconId..)
                .map(|(data, id)| Icon { id, data: data.to_string() }).collect(),
            reset: std::mem::take(&mut self.reset),
            processes: ids.iter().filter_map(|id| Some(self.processes.get(id)?.row.clone())).collect(),
            connections: self.connections.take_dirty(),
            lookups: self.lookups.take_dirty(),
            listeners: std::mem::take(&mut self.listeners_changed).then(|| self.listeners.clone()),
            bookmarks: std::mem::take(&mut self.bookmarks_changed)
                .then(|| self.bookmarks.values().cloned().collect()),
            removed_processes: std::mem::take(&mut self.removed_processes),
            first_connection: self.connections.first,
            first_lookup: self.lookups.first,
        }
    }
}
