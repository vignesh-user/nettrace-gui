//! Applies queued events to the store, in the order ETW delivered them.
//!
//! Because one thread does this in order, a process start is always applied
//! before the events that follow it. Windows is asked for process details
//! without holding the store's lock, so the UI never waits for that.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nettrace_winapi::process::{self, Details, Entry, Unread};
use nettrace_winapi::{net, services, system};

use crate::complete::{DENIED, FAILED, GONE, NOT_GIVEN};
use crate::etw::{count, dns, network::normalize, Counters, Event};
use crate::program::hash::Hasher;
use crate::program::paths;
use crate::store::{lock, NewProcess, Store};
use crate::time::{now_unix_ms, TICKS_PER_SEC};
use crate::types::{Listener, ProcessId, Protocol, Service};

/// A process starts before its services do, and can get more of them later.
const SERVICES_EVERY: Duration = Duration::from_secs(3);

type Read = Result<Details, Unread>;
type Query = Box<dyn Fn(u32) -> Read + Send>;

fn reason(why: Unread) -> &'static str {
    match why { Unread::Gone => GONE, Unread::Denied => DENIED, Unread::Failed => FAILED }
}

pub struct Worker {
    store: Arc<Mutex<Store>>,
    hasher: Hasher,
    drives: Vec<(String, String)>,
    query: Query,
}

impl Worker {
    pub fn new(store: Arc<Mutex<Store>>, hasher: Hasher) -> Self {
        Self { store, hasher, drives: system::drives(), query: Box::new(process::query) }
    }

    pub fn run(self, rx: Receiver<Event>, counters: Arc<Counters>) {
        self.record_services(services::running());
        let mut looked = Instant::now();
        loop {
            let next = rx.recv_timeout(SERVICES_EVERY);
            if looked.elapsed() >= SERVICES_EVERY {
                self.record_services(services::running());
                looked = Instant::now();
            }
            let e = match next {
                Ok(Event::Shutdown) | Err(RecvTimeoutError::Disconnected) => return,
                Err(RecvTimeoutError::Timeout) => continue,
                Ok(e) => e,
            };
            if catch_unwind(AssertUnwindSafe(|| self.apply(e))).is_err() { count(&counters.failed); }
        }
    }

    // ── Snapshots at start ──

    pub fn running_processes(&self) -> Vec<(Entry, Read)> {
        let mut all: Vec<_> = process::list().into_iter().filter(|e| e.pid != 0)
            .map(|e| { let d = (self.query)(e.pid); (e, d) }).collect();
        // Parents first, so children can be linked to them.
        all.sort_by_key(|(_, d)| d.as_ref().map_or(0, |d| d.start));
        all
    }

    pub fn record_processes(&self, all: Vec<(Entry, Read)>) {
        for (e, d) in all { self.record(e.pid, Some(e.parent_pid), Some(e.name), d.as_ref().map_err(|e| *e)); }
    }

    pub fn snapshot_connections(&self) {
        let now = now_unix_ms();
        let mut listeners = Vec::new();
        for r in net::tcp_table() {
            // Connections in TIME_WAIT are over and belong to no process.
            if r.pid == 0 || r.state == net::TCP_TIME_WAIT { continue; }
            let process = self.owner(r.pid, u64::MAX);
            let local = normalize(r.local);
            if r.state == net::TCP_LISTEN {
                listeners.push(Listener { process, protocol: Protocol::Tcp, local });
            } else {
                lock(&self.store).tcp_existing(process, now, local, normalize(r.remote));
            }
        }
        for r in net::udp_table() {
            if r.pid == 0 { continue; }
            let process = self.owner(r.pid, u64::MAX);
            listeners.push(Listener { process, protocol: Protocol::Udp, local: normalize(r.local) });
        }
        lock(&self.store).set_listeners(listeners);
    }

    fn record_services(&self, all: Vec<services::Running>) {
        let mut by_pid: HashMap<u32, Vec<Service>> = HashMap::new();
        for s in all {
            by_pid.entry(s.pid).or_default().push(Service { name: s.name, display_name: s.display_name });
        }
        for (pid, services) in by_pid {
            let Some(id) = lock(&self.store).lacks_services(pid, &services) else { continue };
            // The PID may belong to a new process whose start is still in the
            // queue. Ask who holds it now.
            if let Ok(d) = (self.query)(pid) { lock(&self.store).add_services(id, d.start, services); }
        }
    }

    // ── Events ──

    fn apply(&self, e: Event) {
        match e {
            Event::ProcessStart { pid, start, parent_pid, nt_path } => {
                self.on_start(pid, start, parent_pid, nt_path);
            }
            Event::ProcessStop { pid, start, time } => {
                lock(&self.store).process_exited(pid, start, time);
            }
            Event::TcpOpen { pid, time, direction, local, remote } => {
                let p = self.owner(pid, time);
                lock(&self.store).tcp_opened(p, time, direction, local, remote);
            }
            Event::TcpClose { time, local, remote } => {
                lock(&self.store).tcp_closed(time, local, remote);
            }
            Event::UdpSend { pid, time, local, remote } => {
                let p = self.owner(pid, time);
                lock(&self.store).udp_sent(p, time, local, remote);
            }
            Event::Dns { status: dns::REJECTED, .. } => {}
            Event::Dns { pid, time, query, record_type, status, results } => {
                let p = self.owner(pid, time);
                lock(&self.store).add_lookup(
                    p, time, query, dns::type_name(record_type), status, dns::parse_results(&results));
            }
            Event::Shutdown => {}
        }
    }

    /// The base record comes from the event, so a process that is already
    /// gone still has a name, path, parent and start time.
    fn on_start(&self, pid: u32, start: u64, parent_pid: u32, nt_path: String) {
        // Read details first: a short-lived process may exit any moment.
        let details = (self.query)(pid);
        self.ensure_known(parent_pid, start);
        let nt_path = Some(nt_path).filter(|p| !p.is_empty());
        let mut s = lock(&self.store);
        let (id, is_new) = s.add_process(NewProcess {
            pid,
            start,
            parent_pid: Some(parent_pid),
            name: nt_path.as_deref().map_or("unknown", paths::file_name).to_string(),
            path: nt_path.as_deref().map(|p| paths::to_win32(p, &self.drives)),
            nt_path,
            // Details of a later holder of the PID do not count either.
            why: details.as_ref().map_or_else(|e| reason(*e), |_| GONE),
        });
        if !is_new { return; }
        if let Ok(d) = &details { s.add_details(id, d, self.win32(d)); }
        self.request_hash(&mut s, id);
    }

    fn win32(&self, d: &Details) -> Option<String> {
        d.nt_path.as_deref().map(|p| paths::to_win32(p, &self.drives))
    }

    fn request_hash(&self, s: &mut Store, id: ProcessId) {
        // The hasher needs the store's lock to answer, so the state set here
        // cannot overwrite its result.
        if let Some(p) = s.nt_path(id).map(str::to_string) {
            let (hash, signature) = self.hasher.request(id, &p);
            s.set_file(id, &p, hash, signature, None);
        }
    }

    /// Record a process from its live details.
    fn record(
        &self, pid: u32, parent_pid: Option<u32>, name: Option<String>, d: Result<&Details, Unread>,
    ) -> ProcessId {
        let why = d.map_or_else(reason, |_| NOT_GIVEN);
        let d = d.ok();
        let nt_path = d.and_then(|d| d.nt_path.clone());
        let name = nt_path.as_deref().map(|p| paths::file_name(p).to_string())
            .or(name).unwrap_or_else(|| "unknown".into());
        let mut s = lock(&self.store);
        // Windows gives no start time for a few protected processes. A
        // second snapshot must not add those again.
        if d.is_none() {
            if let Some(id) = s.holder(pid) { return id; }
        }
        let (id, is_new) = s.add_process(NewProcess {
            pid,
            start: d.map_or(0, |d| d.start),
            parent_pid,
            name,
            path: d.and_then(|d| self.win32(d)),
            nt_path,
            why,
        });
        if is_new {
            if let Some(d) = d { s.add_details(id, d, None); }
            self.request_hash(&mut s, id);
        }
        id
    }

    /// The process that held `pid` at `time`.
    fn owner(&self, pid: u32, time: u64) -> ProcessId {
        {
            let s = lock(&self.store);
            if let Some(id) = s.holder(pid) {
                if time == u64::MAX || !s.exited_before(id, time) { return id; }
            }
        }
        // No record, which means its start event was missed. Accept the
        // current holder only if it already existed when the event happened.
        let details = (self.query)(pid);
        let why = details.as_ref().map_or_else(|e| reason(*e), |_| GONE);
        if let Some(d) = details.ok().filter(|d| existed_at(d, time)) {
            return self.record(pid, d.parent_pid, None, Ok(&d));
        }
        // Keep the event rather than lose it.
        lock(&self.store).add_process(NewProcess {
            pid, start: 0, parent_pid: None, name: "unknown".into(), nt_path: None, path: None, why,
        }).0
    }

    fn ensure_known(&self, pid: u32, child_start: u64) {
        if pid == 0 || lock(&self.store).holder(pid).is_some() { return; }
        if let Some(d) = (self.query)(pid).ok().filter(|d| d.start <= child_start) {
            self.record(pid, d.parent_pid, None, Ok(&d));
        }
    }
}

/// Allows a second for clock adjustments between the two sources.
fn existed_at(d: &Details, time: u64) -> bool { d.start <= time.saturating_add(TICKS_PER_SEC) }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{Changes, Limits};
    use crate::types::{Direction, FileHash};

    const T: u64 = 134_000_000_000_000_000;

    fn worker(query: impl Fn(u32) -> Option<Details> + Send + 'static) -> Worker {
        let store = Arc::new(Mutex::new(Store::new(Limits::default())));
        Worker {
            hasher: Hasher::start(store.clone()).unwrap(),
            store,
            drives: vec![(r"\Device\HarddiskVolume1".into(), "C:".into())],
            query: Box::new(move |pid| query(pid).ok_or(Unread::Gone)),
        }
    }

    fn details(start: u64) -> Details {
        Details {
            start, parent_pid: Some(1), nt_path: Some(r"\Device\HarddiskVolume1\live.exe".into()),
            cmdline: Some("live.exe -a".into()), user: Some(r"D\u".into()),
        }
    }

    fn start(pid: u32, start: u64) -> Event {
        Event::ProcessStart {
            pid, start, parent_pid: 1, nt_path: r"\Device\HarddiskVolume1\Windows\cmd.exe".into(),
        }
    }

    fn open(pid: u32, time: u64) -> Event {
        Event::TcpOpen {
            pid, time, direction: Direction::Outbound,
            local: "10.0.0.1:5000".parse().unwrap(), remote: "9.9.9.9:443".parse().unwrap(),
        }
    }

    fn run(w: &Worker, events: Vec<Event>) -> Changes {
        for e in events { w.apply(e); }
        lock(&w.store).take_changes()
    }

    #[test]
    fn process_already_gone_keeps_what_the_event_said() {
        let c = run(&worker(|_| None), vec![start(7, T), open(7, T + 5)]);
        let p = &c.processes[0];
        assert_eq!((p.name.as_str(), p.path.as_deref()), ("cmd.exe", Some(r"C:\Windows\cmd.exe")));
        assert_eq!((p.parent_pid, &p.command_line, &p.user), (Some(1), &None, &None));
        assert_eq!(c.connections[0].process, p.id);
        assert_eq!(p.missing.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect::<Vec<_>>(), [("command_line", GONE), ("user", GONE)]);
        let mut denied = worker(|_| None);
        denied.query = Box::new(|_| Err(Unread::Denied));
        let c = run(&denied, vec![open(7, T)]);
        assert_eq!(c.processes[0].missing.values().collect::<Vec<_>>(), [DENIED; 5]);
    }

    #[test]
    fn details_of_a_later_holder_of_the_pid_are_ignored() {
        let c = run(&worker(|pid| (pid == 7).then(|| details(T + 1))), vec![start(7, T)]);
        assert_eq!((c.processes[0].name.as_str(), &c.processes[0].command_line), ("cmd.exe", &None));
        let c = run(&worker(|pid| (pid == 7).then(|| details(T))), vec![start(7, T)]);
        assert_eq!(c.processes[0].command_line.as_deref(), Some("live.exe -a"));
        assert!(c.processes[0].missing.is_empty());
    }

    #[test]
    fn event_without_a_start_uses_the_live_process_only_if_old_enough() {
        let c = run(&worker(|_| Some(details(T))), vec![open(7, T + 5)]);
        assert_eq!(c.processes[0].name, "live.exe");
        let c = run(&worker(|_| Some(details(T + 5 * TICKS_PER_SEC))), vec![open(7, T)]);
        assert_eq!((c.processes[0].name.as_str(), c.processes[0].start_time), ("unknown", None));
        assert_eq!(c.connections.len(), 1);
    }

    #[test]
    fn event_long_after_exit_is_not_given_to_the_exited_process() {
        let stop = Event::ProcessStop { pid: 7, start: T, time: T + 1 };
        let late = T + 60 * TICKS_PER_SEC;
        let c = run(&worker(|_| None), vec![start(7, T), stop, open(7, late), open(7, late + 1)]);
        assert_eq!(c.processes.len(), 2);
        assert!(c.connections.iter().all(|x| x.process == c.processes[1].id));
        assert_eq!(c.processes[1].name, "unknown");
    }

    #[test]
    fn rejected_dns_call_is_not_shown_as_a_failed_lookup() {
        let dns = |status, results: &str| Event::Dns {
            pid: 7, time: T, query: "a.example".into(), record_type: 28, status,
            results: results.into(),
        };
        let c = run(&worker(|_| None), vec![dns(87, ""), dns(0, "::ffff:9.9.9.9;"), dns(9003, "")]);
        assert_eq!(c.lookups.iter().map(|l| l.status).collect::<Vec<_>>(), [0, 9003]);
    }

    #[test]
    fn services_go_to_the_process_that_holds_the_pid_and_stay() {
        let w = worker(|pid| Some(details(if pid == 7 { T } else { T + 1 })));
        let mut c = run(&w, vec![start(7, T), start(8, T)]);
        // The hash thread reports on both processes at a time of its own.
        let (mut hashed, limit) = (0, Instant::now() + Duration::from_secs(10));
        loop {
            hashed += c.processes.iter().filter(|p| !matches!(p.hash, FileHash::Pending)).count();
            if hashed == 2 { break; }
            assert!(Instant::now() < limit, "no answer from the hash thread");
            std::thread::sleep(Duration::from_millis(1));
            c = run(&w, vec![]);
        }
        let service = |pid, name: &str| services::Running { pid, name: name.into(), display_name: "x".into() };
        w.record_services(vec![service(7, "a"), service(8, "other"), service(9, "unknown"), service(7, "b")]);
        w.record_services(vec![service(7, "b"), service(7, "c")]);
        let c = run(&w, vec![]);
        let names: Vec<_> = c.processes.iter().map(|p| (p.pid, p.services.iter().map(|s| s.name.as_str()).collect::<Vec<_>>())).collect();
        assert_eq!(names, [(7, vec!["a", "b", "c"])]);
        w.record_services(vec![service(7, "a")]);
        assert!(run(&w, vec![]).processes.is_empty(), "nothing new, nothing sent");
    }

    #[test]
    fn snapshot_twice_records_each_process_once() {
        let mut w = worker(|_| None);
        w.query = Box::new(process::query);
        w.record_processes(w.running_processes());
        let first = lock(&w.store).take_changes().processes;
        let me = first.iter().find(|p| p.pid == std::process::id()).unwrap();
        assert!(me.command_line.is_some() && me.user.is_some() && me.parent.is_some());
        let mut pids: Vec<_> = first.iter().map(|p| p.pid).collect();
        pids.sort_unstable();
        pids.dedup();
        assert_eq!(pids.len(), first.len());
        w.record_processes(w.running_processes());
        let ids: Vec<_> = first.iter().map(|p| p.id).collect();
        // Processes that started in between are the only new ones.
        let new = lock(&w.store).take_changes().processes.into_iter()
            .filter(|p| !ids.contains(&p.id)).filter(|p| pids.contains(&p.pid)).count();
        assert_eq!(new, 0);
    }
}
