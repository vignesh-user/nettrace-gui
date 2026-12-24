//! Process records. PID and start time together identify a process.

use std::sync::Arc;

use nettrace_winapi::process::Details;

use crate::complete::NOT_GIVEN;
use crate::time::{to_unix_ms, TICKS_PER_SEC};
use crate::types::*;

use super::Store;

/// For all icons together. Further programs show none.
pub(super) const ICON_BYTES: usize = 16 * 1024 * 1024;

pub(super) struct Entry {
    pub(super) row: Process,
    /// FILETIME; 0 if unknown.
    pub(super) start: u64,
    pub(super) exit: Option<u64>,
    pub(super) nt_path: Option<String>,
    /// Connections, lookups, listeners and children pointing here.
    pub(super) refs: u32,
}

/// What is known about a process when it is first recorded.
pub struct NewProcess {
    pub pid: u32,
    pub start: u64,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub nt_path: Option<String>,
    pub path: Option<String>,
    /// Why there are no details, for those that do not follow.
    pub why: &'static str,
}

/// Note why details are missing, and forget it for those that are not.
fn explain(row: &mut Process, why: &str) {
    for (name, missing) in [("start_time", row.start_time.is_none()), ("parent_pid", row.parent_pid.is_none()),
        ("path", row.path.is_none()), ("command_line", row.command_line.is_none()), ("user", row.user.is_none())] {
        if missing { row.missing.insert(name.into(), why.into()); } else { row.missing.remove(name); }
    }
}

impl Store {
    fn edit(&mut self, id: ProcessId) -> Option<&mut Entry> {
        let e = self.processes.get_mut(&id)?;
        self.dirty_processes.insert(id);
        self.changed = true;
        Some(e)
    }

    pub(super) fn add_ref(&mut self, id: ProcessId) {
        if let Some(e) = self.processes.get_mut(&id) { e.refs += 1; }
    }

    pub(super) fn release(&mut self, id: ProcessId) {
        if let Some(e) = self.processes.get_mut(&id) { e.refs = e.refs.saturating_sub(1); }
    }

    /// If another process has the PID now, this one is gone even if its exit
    /// was not seen.
    pub(super) fn is_running(&self, id: ProcessId, e: &Entry) -> bool {
        e.exit.is_none() && self.holder(e.row.pid) == Some(id)
    }

    /// The process that most recently held a PID.
    pub fn holder(&self, pid: u32) -> Option<ProcessId> { self.by_pid.get(&pid).copied() }

    /// Did this process exit well before `time`? Then an event for its PID
    /// belongs to some other process.
    pub fn exited_before(&self, id: ProcessId, time: u64) -> bool {
        self.processes.get(&id).and_then(|e| e.exit)
            .is_some_and(|exit| time > exit + 5 * TICKS_PER_SEC)
    }

    /// Record a process, or find the existing record for the same PID and
    /// start time. Returns its id and whether it is new.
    pub fn add_process(&mut self, p: NewProcess) -> (ProcessId, bool) {
        if p.start != 0 {
            if let Some(id) = self.by_identity.get(&(p.pid, p.start)).copied() {
                self.by_pid.insert(p.pid, id);
                return (id, false);
            }
        }
        // A parent cannot be younger than its child. If the PID's holder is,
        // the real parent is gone and its PID was reused.
        let parent = p.parent_pid.filter(|pp| *pp != 0).and_then(|pp| self.holder(pp))
            .filter(|id| {
                let s = self.processes[id].start;
                s == 0 || p.start == 0 || s <= p.start
            });
        let id = self.next_process;
        self.next_process += 1;
        let mut row = Process {
            id,
            pid: p.pid,
            start_time: (p.start != 0).then(|| to_unix_ms(p.start)),
            exit_time: None,
            parent_pid: p.parent_pid,
            parent,
            name: p.name,
            path: p.path,
            command_line: None,
            user: None,
            hash: FileHash::Unavailable("The path of the program file is not known".into()),
            signature: Signature::Unavailable { reason: "The path of the program file is not known".into() },
            services: Vec::new(),
            missing: Default::default(),
            icon: None,
        };
        explain(&mut row, p.why);
        self.processes.insert(id, Entry {
            row,
            start: p.start,
            exit: None,
            nt_path: p.nt_path,
            refs: 0,
        });
        if let Some(parent) = parent { self.add_ref(parent); }
        self.by_pid.insert(p.pid, id);
        if p.start != 0 { self.by_identity.insert((p.pid, p.start), id); }
        self.dirty_processes.insert(id);
        self.changed = true;
        self.prune_processes();
        (id, true)
    }

    /// Add details read from the running process, if it is the same one.
    pub fn add_details(&mut self, id: ProcessId, d: &Details, path: Option<String>) -> bool {
        let same = self.processes.get(&id).is_some_and(|e| e.start != 0 && e.start == d.start);
        if !same { return false; }
        let Some(e) = self.edit(id) else { return false };
        if d.cmdline.is_some() { e.row.command_line = d.cmdline.clone(); }
        if d.user.is_some() { e.row.user = d.user.clone(); }
        if e.nt_path.is_none() {
            e.nt_path = d.nt_path.clone();
            e.row.path = path;
        }
        explain(&mut e.row, NOT_GIVEN);
        true
    }

    /// The holder of this PID, if some of these services are not recorded yet.
    pub fn lacks_services(&self, pid: u32, services: &[Service]) -> Option<ProcessId> {
        let id = self.holder(pid)?;
        let row = &self.processes[&id].row;
        services.iter().any(|s| !row.services.contains(s)).then_some(id)
    }

    /// Add services of the process that started at `start`, if that is this
    /// one. Those that stop stay, since earlier rows can be theirs.
    pub fn add_services(&mut self, id: ProcessId, start: u64, services: Vec<Service>) {
        if !self.processes.get(&id).is_some_and(|e| e.start != 0 && e.start == start) { return; }
        let Some(e) = self.edit(id) else { return };
        for s in services {
            if !e.row.services.contains(&s) { e.row.services.push(s); }
        }
    }

    pub fn nt_path(&self, id: ProcessId) -> Option<&str> {
        self.processes.get(&id)?.nt_path.as_deref()
    }

    /// `id` stands for PID and start time, so only the path needs checking.
    pub fn set_file(
        &mut self, id: ProcessId, nt_path: &str, hash: FileHash, signature: Signature,
        icon: Option<Arc<str>>,
    ) {
        if self.nt_path(id) != Some(nt_path) { return; }
        let icon = icon.and_then(|i| self.icon_id(i));
        if let Some(e) = self.edit(id) {
            e.row.hash = hash;
            e.row.signature = signature;
            e.row.icon = icon;
        }
    }

    fn icon_id(&mut self, icon: Arc<str>) -> Option<IconId> {
        if let Some(id) = self.icon_ids.get(&icon) { return Some(*id); }
        if self.icon_bytes + icon.len() > ICON_BYTES { return None; }
        let id = self.icons.len() as IconId;
        self.icon_bytes += icon.len();
        self.icons.push(icon.clone());
        self.icon_ids.insert(icon, id);
        Some(id)
    }

    pub fn process_exited(&mut self, pid: u32, start: u64, time: u64) {
        let id = self.by_identity.get(&(pid, start)).copied().or_else(|| {
            self.holder(pid).filter(|id| self.processes[id].start == 0)
        });
        if let Some(e) = id.and_then(|id| self.edit(id)) {
            e.exit = Some(time);
            e.row.exit_time = Some(to_unix_ms(time));
        }
    }

    fn prune_processes(&mut self) {
        if self.processes.len() <= self.prune_at { return; }
        let batch = (self.limits.processes / 10).max(1);
        let gone: Vec<ProcessId> = self.processes.iter()
            .filter(|(id, e)| e.refs == 0 && !self.is_running(**id, e))
            .map(|(id, _)| *id).take(batch).collect();
        for id in &gone {
            let Some(e) = self.processes.remove(id) else { continue };
            if let Some(p) = e.row.parent { self.release(p); }
            if self.holder(e.row.pid) == Some(*id) { self.by_pid.remove(&e.row.pid); }
            self.by_identity.remove(&(e.row.pid, e.start));
            self.dirty_processes.remove(id);
        }
        self.evicted += gone.len() as u64;
        self.removed_processes.extend(gone);
        // If little could go, do not search again for every new process.
        self.prune_at = self.limits.processes.max(self.processes.len() + batch / 2);
        // Nobody is collecting changes: start over rather than grow.
        if self.removed_processes.len() > self.limits.processes { self.request_all(); }
    }
}
