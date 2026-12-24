//! Checks against real ETW.
//!
//! `live_capture` needs Administrator and takes well under a minute. It
//! looks up two names and opens one connection to example.com; everything
//! else stays on this computer.
//!   cargo test -p nettrace-core --test live_capture -- --ignored --nocapture

use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::{EventRecord, UserTrace};
use nettrace_core::*;
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::sleep;
use std::time::{Duration, Instant};

const CLI_SESSION: &str = "NetTrace";
const GOOD_NAME: &str = "example.com";
const BAD_NAME: &str = "nettrace-check.invalid";

#[derive(Default)]
struct Report { failed: Vec<String> }

impl Report {
    fn check(&mut self, name: &str, ok: bool) {
        println!("[{}] {name}", if ok { "PASS" } else { "FAIL" });
        if !ok { self.failed.push(name.to_string()); }
    }
}

/// What a UI would hold after applying every batch of changes.
#[derive(Default)]
struct View {
    processes: BTreeMap<u64, Process>,
    connections: BTreeMap<u64, Connection>,
    lookups: BTreeMap<u64, DnsLookup>,
    listeners: Vec<Listener>,
}

impl View {
    fn update(&mut self, e: &Engine) {
        let c = e.take_changes();
        if c.reset { *self = Self::default(); }
        self.processes.extend(c.processes.into_iter().map(|p| (p.id, p)));
        self.connections.extend(c.connections.into_iter().map(|p| (p.id, p)));
        self.lookups.extend(c.lookups.into_iter().map(|p| (p.id, p)));
        if let Some(l) = c.listeners { self.listeners = l; }
    }
    fn wait(&mut self, e: &Engine, secs: u64, f: impl Fn(&Self) -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(secs);
        loop {
            self.update(e);
            if f(self) { return true; }
            if Instant::now() >= end { return false; }
            sleep(Duration::from_millis(50));
        }
    }
    fn process(&self, pid: u32) -> Option<&Process> {
        self.processes.values().rev().find(|p| p.pid == pid)
    }
    fn pid_of(&self, id: u64) -> u32 { self.processes.get(&id).map_or(0, |p| p.pid) }
    fn find(&self, f: impl Fn(&Connection) -> bool) -> Option<&Connection> {
        self.connections.values().rev().find(|c| f(c))
    }
}

fn logman(args: &[&str]) -> bool {
    Command::new("logman").args(args).stdout(Stdio::null()).stderr(Stdio::null())
        .status().is_ok_and(|s| s.success())
}
fn session_exists(name: &str) -> bool { logman(&["query", name, "-ets"]) }

/// Raw events for our own test traffic, to document what Windows sends.
fn probe(lines: Arc<Mutex<Vec<String>>>, ports: Arc<Mutex<Vec<u16>>>) -> Option<UserTrace> {
    let out = lines.clone();
    let net = Provider::by_guid("7dd42a49-5329-4832-8dfd-43d979153a88").any(0x30)
        .add_callback(move |r: &EventRecord, s: &SchemaLocator| {
            if !matches!(r.event_id(), 12 | 13 | 15 | 17 | 28 | 29 | 31 | 42 | 58) { return; }
            let Ok(schema) = s.event_schema(r) else { return };
            let p = Parser::create(r, &schema);
            let port = |n| p.try_parse::<u16>(n).map(u16::swap_bytes).unwrap_or(0);
            let (sp, dp) = (port("sport"), port("dport"));
            if !ports.lock().unwrap().iter().any(|x| *x == sp || *x == dp) { return; }
            let ip = |n| p.try_parse::<IpAddr>(n).map(|i| i.to_string()).unwrap_or_default();
            out.lock().unwrap().push(format!("net {} pid={} s={}:{sp} d={}:{dp}", r.event_id(),
                p.try_parse::<u32>("PID").unwrap_or(0), ip("saddr"), ip("daddr")));
        }).build();
    let dns = Provider::by_guid("1c95126e-7eea-49a9-a3fe-a378b03ddb4d")
        .add_callback(move |r: &EventRecord, s: &SchemaLocator| {
            if !matches!(r.event_id(), 3008 | 3018 | 3020) { return; }
            let Ok(schema) = s.event_schema(r) else { return };
            let p = Parser::create(r, &schema);
            let name: String = p.try_parse("QueryName").unwrap_or_default();
            if !name.starts_with(GOOD_NAME) && !name.starts_with(BAD_NAME) { return; }
            let status = p.try_parse::<u32>("QueryStatus").or_else(|_| p.try_parse("Status"));
            lines.lock().unwrap().push(format!(
                "dns {} header_pid={} client_pid={:?} {name} type={} status={status:?} results={:?}",
                r.event_id(), r.process_id(), p.try_parse::<u32>("ClientPID").ok(),
                p.try_parse::<u32>("QueryType").unwrap_or(0),
                p.try_parse::<String>("QueryResults").unwrap_or_default()));
        }).build();
    UserTrace::new().named("NetTraceGUI-Probe".into()).enable(net).enable(dns)
        .start_and_process().ok()
}

#[test]
fn without_admin_start_fails_clearly_every_time() {
    if is_elevated() { return; }
    let mut e = Engine::new(Limits::default()).unwrap();
    for _ in 0..2 { assert_eq!(e.start(), Err(SessionError::AccessDenied)); }
    assert_eq!(e.status().state, CaptureState::Idle);
    assert!(e.stop().is_ok());
}

#[test]
#[ignore = "needs Administrator"]
fn live_capture() {
    assert!(is_elevated(), "run this from an elevated terminal");
    let mut r = Report::default();
    let me = std::process::id();
    let mut e = Engine::new(Limits::default()).unwrap();
    let mut v = View::default();

    // Open before the capture starts.
    let old_server = TcpListener::bind("127.0.0.1:0").unwrap();
    let old_addr = old_server.local_addr().unwrap();
    let old = TcpStream::connect(old_addr).unwrap();
    let old_local = old.local_addr().unwrap();

    let made_cli = !session_exists(CLI_SESSION)
        && logman(&["create", "trace", CLI_SESSION, "-rt", "-ets"]);
    let orphan = session_exists(SESSION_NAME)
        || logman(&["create", "trace", SESSION_NAME, "-rt", "-ets"]);

    let t = Instant::now();
    let started = e.start();
    if let Err(x) = &started { println!("start error: {x}"); }
    r.check("starts, replacing a leftover session", orphan && started.is_ok());
    println!("       start took {} ms", t.elapsed().as_millis());
    assert!(started.is_ok());
    r.check("second start is refused", e.start() == Err(SessionError::AlreadyCapturing));

    let raw = Arc::new(Mutex::new(Vec::new()));
    let ports = Arc::new(Mutex::new(Vec::new()));
    let probe = probe(raw.clone(), ports.clone());

    // ── Snapshot ──
    v.update(&e);
    r.check("open connection is listed with unknown direction", v.find(|c| c.local == old_local
        && c.remote == old_addr && c.existed_at_start && c.direction == Direction::Unknown
        && v.pid_of(c.process) == me).is_some());
    r.check("listening port is listed", v.listeners.iter()
        .any(|l| l.local == old_addr && v.pid_of(l.process) == me));
    let total = v.processes.len();
    let named = v.processes.values().filter(|p| p.user.is_some()).count();
    println!("       {total} processes, {named} with a user");
    println!("       parent of this process: {:?}", v.process(me).and_then(|p| p.parent)
        .and_then(|id| v.processes.get(&id)).map(|p| &p.name));
    r.check("nearly all processes have a user", named * 10 >= total * 9);
    let system = v.processes.values().find(|p| p.name.eq_ignore_ascii_case("csrss.exe"));
    println!("       {system:?}");
    r.check("processes of other accounts have a path, start time and user",
        system.is_some_and(|p| p.path.is_some() && p.start_time.is_some() && p.user.is_some()));
    r.check("whatever is missing has a reason", v.processes.values().all(|p|
        p.path.is_some() != p.missing.contains_key("path") && p.user.is_some() != p.missing.contains_key("user")));
    r.check("System has a record", v.process(4).is_some());
    let user = |name: &str| v.processes.values()
        .find(|p| p.name.eq_ignore_ascii_case(name)).and_then(|p| p.user.clone());
    println!("       services.exe runs as {:?}", user("services.exe"));
    drop(old);
    drop(old_server);
    r.check("its disconnect is captured", v.wait(&e, 5, |v| v.find(|c| c.local == old_local)
        .is_some_and(|c| c.state == ConnectionState::Closed && c.end_time.is_some())));

    // ── Processes ──
    let mut child = Command::new("cmd").args(["/c", "exit"]).spawn().unwrap();
    let pid = child.id();
    child.wait().unwrap();
    r.check("short-lived process: name, parent, exit and hash", v.wait(&e, 8, |v| {
        v.process(pid).is_some_and(|p| p.name.eq_ignore_ascii_case("cmd.exe")
            && p.parent.is_some_and(|id| v.pid_of(id) == me)
            && p.exit_time.is_some() && matches!(p.hash, FileHash::Sha256(_)))
    }));
    println!("       {:?}", v.process(pid));

    let args = format!(r#"/k rem "two  words" é😀 {}"#, "x".repeat(6000));
    let mut child = Command::new("cmd").raw_arg(&args)
        .stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
    let pid = child.id();
    r.check("command line is exact, with quotes", v.wait(&e, 5, |v| v.process(pid)
        .and_then(|p| p.command_line.as_ref()).is_some_and(|c| c.ends_with(&args))));
    r.check("  user is DOMAIN\\name", v.process(pid).and_then(|p| p.user.as_ref())
        .is_some_and(|u| u.contains('\\')));
    let _ = child.kill();
    let _ = child.wait();

    // ── Connections ──
    for ip in ["127.0.0.1:0", "[::1]:0"] {
        let l = TcpListener::bind(ip).unwrap();
        let server = l.local_addr().unwrap();
        ports.lock().unwrap().push(server.port());
        let c = TcpStream::connect(server).unwrap();
        let client = c.local_addr().unwrap();
        let (mut s, _) = l.accept().unwrap();
        let _ = s.write_all(b"x");
        sleep(Duration::from_millis(100));
        drop(c);
        drop(s);
        let seen = |v: &View, d: Direction, local: SocketAddr, remote: SocketAddr| {
            v.find(|c| c.direction == d && c.local == local && c.remote == remote
                && c.source() == client && c.destination() == server
                && c.state == ConnectionState::Closed && v.pid_of(c.process) == me).is_some()
        };
        r.check(&format!("outbound TCP {server}, opened and closed"),
            v.wait(&e, 5, |v| seen(v, Direction::Outbound, client, server)));
        r.check(&format!("inbound TCP {server}, opened and closed"),
            v.wait(&e, 5, |v| seen(v, Direction::Inbound, server, client)));

        let (a, b) = (UdpSocket::bind(ip).unwrap(), UdpSocket::bind(ip).unwrap());
        let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        ports.lock().unwrap().push(b_addr.port());
        for _ in 0..3 { a.send_to(b"x", b_addr).unwrap(); }
        r.check(&format!("UDP to {b_addr}: one row, 3 datagrams"), v.wait(&e, 5, |v|
            v.find(|c| c.protocol == Protocol::Udp && c.remote == b_addr
                && c.local.port() == a_addr.port()).is_some_and(|c| c.datagrams == 3)));
    }

    // ── DNS ──
    let online = (GOOD_NAME, 80).to_socket_addrs().ok()
        .and_then(|mut a| a.find(|a| a.is_ipv4()));
    let _ = (BAD_NAME, 80).to_socket_addrs();
    r.check("failed lookup is captured for this process", v.wait(&e, 5, |v| v.lookups.values()
        .any(|l| l.query == BAD_NAME && l.status == 9003 && v.pid_of(l.process) == me)));
    r.check("  and not with a false extra failure",
        !v.lookups.values().any(|l| l.status == 87));
    if let Some(a) = online {
        r.check("successful lookup is captured for this process", v.wait(&e, 5, |v|
            v.lookups.values().any(|l| l.query == GOOD_NAME && l.status == 0
                && l.addresses().any(|ip| ip == a.ip()) && v.pid_of(l.process) == me)));
        let _ = TcpStream::connect_timeout(&a, Duration::from_secs(3));
        r.check("connection shows the looked-up name", v.wait(&e, 5, |v|
            v.find(|c| c.remote == a && v.pid_of(c.process) == me).and_then(|c| c.dns.as_ref())
                .is_some_and(|d| d.name == GOOD_NAME && d.same_process)));
    } else {
        println!("[SKIP] {GOOD_NAME} could not be resolved; successful DNS not checked");
    }

    // ── Clear, stop, restart ──
    e.clear();
    v.update(&e);
    r.check("clear removes earlier events but keeps processes",
        !v.connections.values().any(|c| c.remote == old_addr) && v.process(me).is_some());

    if let Some(p) = probe { sleep(Duration::from_millis(1200)); let _ = p.stop(); }

    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let last = l.local_addr().unwrap();
    let _c = TcpStream::connect(last).unwrap();
    r.check("stops cleanly", e.stop().is_ok());
    v.update(&e);
    r.check("connection made just before stop is captured",
        v.find(|c| c.remote == last && c.direction == Direction::Outbound).is_some());
    println!("       {:?}", e.status());
    r.check("no events were lost", { let s = e.status();
        s.about.lost_events + s.about.lost_buffers + s.about.dropped_events == 0 });
    r.check("session is gone after stop", !session_exists(SESSION_NAME));

    for n in 1..=3 {
        let ok = e.start().is_ok();
        let mut c = Command::new("cmd").args(["/c", "exit"]).spawn().unwrap();
        let id = c.id();
        let _ = c.wait();
        let works = v.wait(&e, 5, |v| v.process(id).is_some_and(|p| p.exit_time.is_some()));
        r.check(&format!("restart {n}: fresh capture works and stops"),
            ok && works && v.process(pid).is_none() && e.stop().is_ok());
    }

    r.check("the CLI's NetTrace session was left alone", session_exists(CLI_SESSION));
    if made_cli { logman(&["stop", CLI_SESSION, "-ets"]); }

    println!("\n--- raw events for the test traffic (this process is {me}) ---");
    for line in raw.lock().unwrap().iter() { println!("{line}"); }
    assert!(r.failed.is_empty(), "failed: {:#?}", r.failed);
}
