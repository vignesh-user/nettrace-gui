//! Start, Stop, Clear, Save, Open and read a capture. All of them can be
//! repeated for the life of the app.

use serde::Serialize;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use nettrace_winapi::etw::Lost;
use nettrace_winapi::process::DebugPrivilege;

use crate::etw::session::{Session, SessionError, SESSION_NAME};
use crate::etw::{Counters, Event, Sender};
use crate::file::{self, About, FileInfo, HashCheck, Saved};
use crate::program::hash::Hasher;
use crate::store::{lock, Changes, Limits, Store};
use crate::time::{now_unix_ms, to_iso};
use crate::types::{RowId, RowKind};
use crate::worker::Worker;

const QUEUE_DEPTH: usize = 32_768;
/// Time for flushed events to reach the callbacks before the session ends.
const DRAIN: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureState {
    Idle,
    Running,
    /// Windows or another tool ended the session. Call `stop` to finish.
    Interrupted,
}

#[derive(Clone, Debug, Serialize)]
pub struct Status {
    pub state: CaptureState,
    #[serde(flatten)]
    pub about: About,
    /// The saved capture that is shown instead of one made here.
    pub file: Option<FileInfo>,
    /// There is something that closing would lose.
    pub unsaved: bool,
}

struct Running {
    session: Session,
    worker: JoinHandle<()>,
    out: Sender,
    /// Only while capturing, to read the details of all processes.
    _privilege: DebugPrivilege,
}

pub struct Engine {
    store: Arc<Mutex<Store>>,
    hasher: Hasher,
    running: Option<Running>,
    counters: Arc<Counters>,
    lost: Lost,
    /// Set while a saved capture is shown.
    opened: Option<(About, FileInfo)>,
    limits: Limits,
    host: String,
    account: Option<String>,
    started: Option<u64>,
    stopped: Option<u64>,
}

impl Engine {
    pub fn new(limits: Limits) -> std::io::Result<Self> {
        let store = Arc::new(Mutex::new(Store::new(limits)));
        Ok(Self {
            hasher: Hasher::start(store.clone())?,
            store,
            running: None,
            counters: Arc::default(),
            lost: Lost::default(),
            opened: None,
            limits,
            account: nettrace_winapi::process::query(std::process::id()).ok().and_then(|d| d.user),
            host: nettrace_winapi::system::host_name().unwrap_or_else(|| "unknown".into()),
            started: None,
            stopped: None,
        })
    }

    /// Start a new capture. This discards the previous one, but only once
    /// the ETW session is running, so a failed start loses nothing.
    pub fn start(&mut self) -> Result<(), SessionError> {
        if self.running.is_some() { return Err(SessionError::AlreadyCapturing); }
        let (tx, rx) = sync_channel(QUEUE_DEPTH);
        let counters = Arc::new(Counters::default());
        let out = Sender { tx, counters: counters.clone() };

        // One process snapshot on each side of the session start: the first
        // has processes that exit during it, the second those that started
        // just before it. Events wait in the queue meanwhile.
        let privilege = DebugPrivilege::enable();
        let worker = Worker::new(self.store.clone(), self.hasher.clone());
        let before = worker.running_processes();
        let session = Session::start(&out)?;
        lock(&self.store).reset();
        worker.record_processes(before);
        worker.record_processes(worker.running_processes());
        worker.snapshot_connections();
        let for_worker = counters.clone();
        let worker = std::thread::Builder::new().name("worker".into())
            .spawn(move || worker.run(rx, for_worker))?;

        self.opened = None;
        self.counters = counters;
        self.lost = Lost::default();
        self.started = Some(now_unix_ms());
        self.stopped = None;
        self.running = Some(Running { session, worker, out, _privilege: privilege });
        Ok(())
    }

    /// Stop, after processing everything captured so far.
    pub fn stop(&mut self) -> Result<(), SessionError> {
        let Some(r) = self.running.take() else { return Ok(()) };
        self.stopped = Some(now_unix_ms());
        if nettrace_winapi::etw::flush(SESSION_NAME) { std::thread::sleep(DRAIN); }
        self.read_lost();
        let result = r.session.stop();
        // The worker empties the queue, so this cannot block for good.
        let _ = r.out.tx.send(Event::Shutdown);
        let _ = r.worker.join();
        result
    }

    /// Remove all events. A running capture continues.
    pub fn clear(&mut self) {
        // The processes of a saved capture say nothing about this computer.
        if self.opened.take().is_some() { lock(&self.store).reset(); } else { lock(&self.store).clear(); }
    }

    /// Write the capture to `path`, which may still be running. The caller has
    /// asked before replacing a file. A name ending in `.jsonl` gets the events
    /// for other tools, which NetTrace cannot open, so the capture stays unsaved.
    pub fn save(&mut self, path: &Path) -> Result<Saved, String> {
        let about = About {
            saved: Some(now_unix_ms()), saved_by: self.account.clone(), ..self.about()
        };
        if file::is_events(path) {
            let rows = lock(&self.store).rows();
            return file::write(path, &about, rows);
        }
        let rows = {
            // From here on, changes count as not saved.
            let mut s = lock(&self.store);
            s.set_unsaved(false);
            s.rows()
        };
        let saved = file::write(path, &about, rows).inspect_err(|_| lock(&self.store).set_unsaved(true))?;
        if self.opened.is_some() {
            let info = FileInfo { name: file::file_name(path), sha256: saved.sha256.clone(), check: HashCheck::Match };
            self.opened = Some((about, info));
        }
        Ok(saved)
    }

    /// Show a saved capture instead of the present one, which is kept if this
    /// fails. Works without Administrator rights.
    pub fn open(&mut self, path: &Path) -> Result<(), String> {
        if self.running.is_some() { return Err("Stop the capture before opening another one.".into()); }
        let (about, rows, info) = file::read(path, &self.limits)?;
        lock(&self.store).load(rows);
        (self.started, self.stopped) = (None, None);
        self.counters = Arc::default();
        self.lost = Lost::default();
        self.opened = Some((about, info));
        Ok(())
    }

    /// For a file to save to, such as `PC-1_2026-12-23_042149Z.json`.
    pub fn suggested_name(&self) -> String {
        if let Some((_, file)) = &self.opened { return file.name.clone(); }
        let host: String = self.host.chars().filter(|c| c.is_alphanumeric() || "-_".contains(*c)).collect();
        let time = to_iso(self.started.unwrap_or_else(now_unix_ms));
        format!("{host}_{}_{}Z.json", &time[..10], time[11..19].replace(':', ""))
    }

    pub fn is_unsaved(&self) -> bool { lock(&self.store).is_unsaved() }

    /// Mark a row, change its note, or remove the mark with `None`.
    pub fn set_bookmark(&self, kind: RowKind, row: RowId, note: Option<String>) -> Result<(), String> {
        lock(&self.store).set_bookmark(kind, row, note)
    }

    /// Rows added or changed since the previous call.
    pub fn take_changes(&self) -> Changes { lock(&self.store).take_changes() }

    /// Make the next `take_changes` return the whole capture.
    pub fn resend_all(&self) { lock(&self.store).request_all(); }

    fn read_lost(&mut self) {
        if let Some(l) = nettrace_winapi::etw::lost(SESSION_NAME) { self.lost = l; }
    }

    pub fn status(&mut self) -> Status {
        let state = match &self.running {
            None => CaptureState::Idle,
            Some(r) if r.session.is_running() => CaptureState::Running,
            Some(_) => CaptureState::Interrupted,
        };
        if state == CaptureState::Running { self.read_lost(); }
        Status {
            state,
            about: self.about(),
            file: self.opened.as_ref().map(|(_, file)| file.clone()),
            unsaved: self.is_unsaved(),
        }
    }

    fn about(&self) -> About {
        if let Some((about, _)) = &self.opened { return about.clone(); }
        let c = &self.counters;
        let get = |n: &std::sync::atomic::AtomicU64| n.load(Ordering::Relaxed);
        let store = lock(&self.store);
        About {
            host: self.host.clone(),
            analyst: self.account.clone(),
            tool_version: env!("CARGO_PKG_VERSION").into(),
            saved: None,
            saved_by: None,
            own_pid: std::process::id(),
            started: self.started,
            stopped: self.stopped,
            events: get(&c.received),
            lost_events: self.lost.events.into(),
            lost_buffers: self.lost.buffers.into(),
            dropped_events: get(&c.queue_dropped) + get(&c.unreadable) + get(&c.failed),
            evicted: store.evicted,
            unmatched_disconnects: store.unmatched_disconnects,
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) { let _ = self.stop(); }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_open_bookmark_and_clear_without_administrator_rights() {
        let mut e = Engine::new(Limits::default()).unwrap();
        let name = e.suggested_name();
        assert!(name.ends_with("Z.json") && name.contains("_20") && !name.contains(':'), "{name}");
        let folder = std::env::temp_dir().join(format!("nettrace-engine-{}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        let path = folder.join("a.json");
        lock(&e.store).udp_sent(1, 134_000_000_000_000_000,
            "10.0.0.1:5".parse().unwrap(), "9.9.9.9:53".parse().unwrap());
        assert!(e.status().unsaved);
        assert!(e.save(&folder.join("none").join("a.json")).is_err() && e.status().unsaved);
        std::fs::write(&path, "{}").unwrap();
        assert!(e.open(&path).unwrap_err().contains("not a NetTrace capture"));
        e.save(&path).unwrap();
        assert!(!e.status().unsaved);
        assert!(e.status().file.is_none() && lock(&e.store).row_count() == 1, "kept after a failure");

        let id = lock(&e.store).add_process(crate::store::NewProcess {
            pid: 7, start: 0, parent_pid: None, name: "a.exe".into(), nt_path: None, path: None, why: "" }).0;
        e.clear();
        let id = if lock(&e.store).rows().processes.iter().any(|p| p.id == id) { id } else { panic!("process gone") };
        lock(&e.store).udp_sent(id, 134_000_000_000_000_000,
            "10.0.0.1:5".parse().unwrap(), "9.9.9.9:53".parse().unwrap());
        let row = lock(&e.store).rows().connections[0].id;
        e.set_bookmark(RowKind::Connection, row, Some("note".into())).unwrap();
        e.save(&path).unwrap();

        let mut other = Engine::new(Limits::default()).unwrap();
        other.open(&path).unwrap();
        let (s, c) = (other.status(), other.take_changes());
        let file = s.file.unwrap();
        assert_eq!((file.name.as_str(), file.check, s.unsaved), ("a.json", HashCheck::Match, false));
        assert_eq!((s.about.host.as_str(), s.about.analyst.is_some()), (e.host.as_str(), true));
        assert!(c.reset && c.connections[0].id == row && c.bookmarks.unwrap()[0].note == "note");
        other.set_bookmark(RowKind::Connection, row, None).unwrap();
        assert!(other.status().unsaved);
        let events = other.save(&folder.join("a.JSONL")).unwrap();
        assert!(events.events && other.status().unsaved && other.suggested_name() == "a.json");
        assert!(other.open(&folder.join("a.JSONL")).unwrap_err().contains("for other tools"));
        assert!(!other.save(&path).unwrap().events);
        assert!(!other.status().unsaved && other.suggested_name() == "a.json");
        other.clear();
        let c = other.take_changes();
        assert!(other.status().file.is_none() && c.processes.is_empty() && c.connections.is_empty());
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
