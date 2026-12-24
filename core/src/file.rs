//! Saved captures: one JSON file, and its SHA-256 in a second file beside it.
//! The same data can also be written as events for other tools, one per line.
//!
//! A file to be opened is untrusted. It is limited in size and checked in
//! full before anything on screen is replaced. The hash shows damage and
//! careless changes; whoever can change one file can change both.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufWriter, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::thread;

use crate::complete::{self, Context, Row, UNKNOWN};
use crate::store::{Limits, MOST_BOOKMARKS};
use crate::time::parse_optional;
use crate::types::*;

const FORMAT: &str = "nettrace-capture";
const VERSION: u32 = 1;
/// Largest file that is opened. A full capture is a few hundred megabytes.
const LARGEST: u64 = 1 << 30;
/// Running processes and those with activity can exceed the store's limit.
const MOST_PROCESSES: usize = 250_000;
/// What is written at once, in bytes.
const BUFFER: usize = 256 * 1024;
/// The window counts with whole numbers up to 2^53.
const HIGHEST_ID: u64 = 1 << 50;
/// Reasons kept in memory. All others follow from the rows.
const REASONS: [&str; 5] = ["start_time", "parent_pid", "path", "command_line", "user"];

/// Where a capture comes from and how complete it is.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct About {
    pub host: String,
    /// The account NetTrace ran as.
    pub analyst: Option<String>,
    pub tool_version: String,
    #[serde(default, deserialize_with = "parse_optional")]
    pub started: Option<u64>,
    /// `None` in a file saved while the capture was running.
    #[serde(default, deserialize_with = "parse_optional")]
    pub stopped: Option<u64>,
    #[serde(default, deserialize_with = "parse_optional")]
    pub saved: Option<u64>,
    /// Not always the analyst who captured it.
    pub saved_by: Option<String>,
    /// NetTrace's own PID, to recognise its rows.
    pub own_pid: u32,
    pub events: u64,
    /// Events ETW could not deliver.
    pub lost_events: u64,
    /// Whole ETW buffers lost, each with an unknown number of events.
    pub lost_buffers: u64,
    /// Events dropped because processing could not keep up, or that could
    /// not be read.
    pub dropped_events: u64,
    /// Rows removed because a limit was reached.
    pub evicted: u64,
    pub unmatched_disconnects: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
pub struct Rows {
    pub processes: Vec<Process>,
    pub connections: Vec<Connection>,
    #[serde(rename = "dns_lookups")]
    pub lookups: Vec<DnsLookup>,
    #[serde(rename = "listening_ports")]
    pub listeners: Vec<Listener>,
    #[serde(default)]
    pub bookmarks: Vec<Bookmark>,
}

/// The files written.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Saved {
    pub path: String,
    pub sha256: String,
    /// Events for other tools, not a capture that can be opened again.
    pub events: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HashCheck {
    Match,
    /// The capture or its hash file was changed or damaged.
    Mismatch,
    /// There is no hash file.
    Missing,
}

/// The file being viewed.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct FileInfo { pub name: String, pub sha256: String, pub check: HashCheck }

fn beside(path: &Path, ending: &str) -> PathBuf {
    let mut name = OsString::from(path);
    name.push(ending);
    name.into()
}

pub fn file_name(path: &Path) -> String {
    path.file_name().unwrap_or_default().to_string_lossy().into_owned()
}

// ── Writing ──

/// Sits below the buffer, since hashing many small pieces is slow.
struct Hashing { file: File, hash: Sha256 }

impl Write for Hashing {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.file.write(bytes)?;
        self.hash.update(&bytes[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> { self.file.flush() }
}

/// One row per line, so that ordinary text tools are of use.
fn list<T>(
    out: &mut impl Write, name: &str, rows: &[T], complete: impl Fn(&T) -> io::Result<Row>, end: &str,
) -> io::Result<()> {
    write!(out, "\"{name}\": [")?;
    for (i, row) in rows.iter().enumerate() {
        out.write_all(if i == 0 { b"\n" } else { b",\n" })?;
        serde_json::to_writer(&mut *out, &complete(row)?)?;
    }
    write!(out, "\n]{end}\n")
}

fn write_json(out: &mut impl Write, about: &About, rows: &Rows) -> io::Result<()> {
    let context = Context::new(rows);
    writeln!(out, "{{\n\"format\": \"{FORMAT}\",\n\"format_version\": {VERSION},")?;
    for (name, value) in complete::about(about)? { writeln!(out, "\"{name}\": {value},")?; }
    list(out, "processes", &rows.processes, complete::process, ",")?;
    list(out, "connections", &rows.connections, |c| context.connection(c), ",")?;
    list(out, "dns_lookups", &rows.lookups, |l| context.lookup(l), ",")?;
    list(out, "listening_ports", &rows.listeners, |l| context.listener(l), ",")?;
    list(out, "bookmarks", &rows.bookmarks, complete::bookmark, "")?;
    writeln!(out, "}}")
}

/// One event per line, with the same rows as the capture. Every line says what
/// it is and which computer it is from, since tools mix lines of many files.
fn write_events(out: &mut impl Write, about: &About, rows: &Rows) -> io::Result<()> {
    let context = Context::new(rows);
    let mut line = |event_type: &str, row: Row| -> io::Result<()> {
        let mut event = Row::new();
        event.insert("event_type".into(), event_type.into());
        event.insert("host".into(), about.host.as_str().into());
        event.extend(row);
        serde_json::to_writer(&mut *out, &event)?;
        out.write_all(b"\n")
    };
    line("capture", complete::about(about)?)?;
    for p in &rows.processes { line("process", complete::process(p)?)?; }
    for c in &rows.connections { line("connection", context.connection(c)?)?; }
    for l in &rows.lookups { line("dns_lookup", context.lookup(l)?)?; }
    for l in &rows.listeners { line("listening_port", context.listener(l)?)?; }
    for b in &rows.bookmarks { line("bookmark", complete::bookmark(b)?)?; }
    Ok(())
}

/// Is this the name of a file with events for other tools?
pub fn is_events(path: &Path) -> bool { path.extension().is_some_and(|e| e.eq_ignore_ascii_case("jsonl")) }

/// Write a file under another name first, so that a failure never damages
/// one that is already there. Returns the hash of what was written.
fn replace(path: &Path, fill: impl FnOnce(&mut BufWriter<Hashing>) -> io::Result<()>) -> io::Result<String> {
    let part = beside(path, &format!(".{}.part", std::process::id()));
    // Fails if it exists, even as a link to somewhere else.
    let file = File::create_new(&part)?;
    let write = || {
        let mut out = BufWriter::with_capacity(BUFFER, Hashing { file, hash: Sha256::new() });
        fill(&mut out)?;
        let Hashing { file, hash } = out.into_inner().map_err(|e| e.into_error())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&part, path)?;
        Ok(format!("{:x}", hash.finalize()))
    };
    write().inspect_err(|_| { let _ = fs::remove_file(&part); })
}

/// Still being worked out when the capture was saved.
fn settle(processes: &mut [Process]) {
    let why = || "not finished when the capture was saved".to_string();
    for p in processes {
        if p.hash == FileHash::Pending { p.hash = FileHash::Unavailable(why()); }
        if p.signature == Signature::Pending { p.signature = Signature::Unavailable { reason: why() }; }
    }
}

/// The caller has asked before replacing `path`.
pub fn write(path: &Path, about: &About, mut rows: Rows) -> Result<Saved, String> {
    settle(&mut rows.processes);
    let hash_path = beside(path, ".sha256");
    if hash_path.exists() && !path.exists() {
        return Err(format!("{} already exists and belongs to another file. Choose another name.",
            file_name(&hash_path)));
    }
    let events = is_events(path);
    let sha256 = replace(path, |out| if events { write_events(out, about, &rows) } else { write_json(out, about, &rows) })
        .map_err(|e| format!("The capture was not saved: {e}"))?;
    // The format of sha256sum, which can check it.
    replace(&hash_path, |out| writeln!(out, "{sha256} *{}", file_name(path)))
        .map_err(|e| format!("The capture was saved, but not its hash file: {e}"))?;
    Ok(Saved { path: path.to_string_lossy().into_owned(), sha256, events })
}

// ── Reading ──

pub fn read(path: &Path, limits: &Limits) -> Result<(About, Rows, FileInfo), String> {
    if is_events(path) {
        return Err("This file has events for other tools. NetTrace opens captures, which end in .json.".into());
    }
    let mut bytes = Vec::new();
    File::open(path).and_then(|f| f.take(LARGEST + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("The file could not be read: {e}"))?;
    if bytes.len() as u64 > LARGEST { return Err("The file is too large to be a NetTrace capture.".into()); }
    let (sha256, parsed) = thread::scope(|s| {
        let hash = s.spawn(|| format!("{:x}", Sha256::digest(&bytes)));
        let parsed = parse(&bytes, limits);
        (hash.join().expect("hashing cannot fail"), parsed)
    });
    let (about, rows) = parsed?;
    let check = check(&beside(path, ".sha256"), &sha256);
    Ok((about, rows, FileInfo { name: file_name(path), sha256, check }))
}

fn check(hash_path: &Path, sha256: &str) -> HashCheck {
    let mut text = Vec::new();
    match File::open(hash_path).and_then(|f| f.take(4096).read_to_end(&mut text)) {
        Err(e) if e.kind() == ErrorKind::NotFound => HashCheck::Missing,
        Ok(_) if text.get(..64).is_some_and(|t| t.eq_ignore_ascii_case(sha256.as_bytes()))
            && text.get(64).is_none_or(|c| c.is_ascii_whitespace()) => HashCheck::Match,
        _ => HashCheck::Mismatch,
    }
}

#[derive(Deserialize)]
struct Head { format: String, format_version: u32 }

/// Reads the text once per part, all at the same time. What a part does not
/// know is skipped without using memory.
fn parse(bytes: &[u8], limits: &Limits) -> Result<(About, Rows), String> {
    let (head, about, rows) = thread::scope(|s| {
        let head = s.spawn(|| serde_json::from_slice::<Head>(bytes));
        let about = s.spawn(|| serde_json::from_slice::<About>(bytes));
        let rows = serde_json::from_slice::<Rows>(bytes);
        (head.join().expect("reading cannot panic"), about.join().expect("reading cannot panic"), rows)
    });
    let head = head.ok().filter(|h| h.format == FORMAT)
        .ok_or("This is not a NetTrace capture, or it is damaged.")?;
    if head.format_version != VERSION {
        return Err("This capture was saved by a newer version of NetTrace.".into());
    }
    let damaged = |e: serde_json::Error| format!("The capture is damaged: {e}");
    let about = about.map_err(damaged)?;
    let mut rows = rows.map_err(damaged)?;
    validate(&rows, limits).map_err(|e| format!("The capture is damaged: {e}"))?;
    for p in &mut rows.processes {
        if let FileHash::Unavailable(reason) = &mut p.hash {
            if reason.is_empty() { *reason = p.missing.remove("hash").unwrap_or_else(|| UNKNOWN.into()); }
        }
        p.missing.retain(|name, _| REASONS.contains(&name.as_str()));
    }
    settle(&mut rows.processes);
    Ok((about, rows))
}

/// What the store and the window rely on.
fn validate(rows: &Rows, limits: &Limits) -> Result<(), &'static str> {
    if rows.connections.len() > limits.connections || rows.lookups.len() > limits.lookups
        || rows.processes.len() > MOST_PROCESSES || rows.listeners.len() > MOST_PROCESSES
        || rows.bookmarks.len() > MOST_BOOKMARKS { return Err("it has too many rows"); }

    let consecutive = |mut ids: Box<dyn Iterator<Item = u64> + '_>| {
        let Some(first) = ids.next() else { return true };
        (1..HIGHEST_ID).contains(&first) && ids.zip(first + 1..).all(|(id, expected)| id == expected)
    };
    if !consecutive(Box::new(rows.connections.iter().map(|c| c.id)))
        || !consecutive(Box::new(rows.lookups.iter().map(|l| l.id))) {
        return Err("its rows are not in order");
    }
    let mut seen = HashSet::new();
    if !rows.processes.iter().all(|p| p.id < HIGHEST_ID && seen.insert(p.id)) {
        return Err("its processes cannot be told apart");
    }
    // A row whose process is not in the file is fine: it is shown as unknown.
    let is_hash = |h: &FileHash| match h {
        FileHash::Sha256(h) => h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()),
        _ => true,
    };
    if !rows.processes.iter().all(|p| is_hash(&p.hash)) { return Err("a hash is not valid"); }
    let first = |kind| match kind {
        RowKind::Connection => (rows.connections.first().map(|c| c.id), rows.connections.len()),
        RowKind::Lookup => (rows.lookups.first().map(|l| l.id), rows.lookups.len()),
    };
    let marks_a_row = |b: &Bookmark| {
        let (id, len) = first(b.kind);
        id.is_some_and(|id| (id..id + len as u64).contains(&b.row))
    };
    if !rows.bookmarks.iter().all(marks_a_row) { return Err("a bookmark has no row"); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_797_999_709_287;

    /// A folder of its own, removed at the end.
    struct Folder(PathBuf);
    impl Folder {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("nettrace-test-{}-{name}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn names(&self) -> Vec<String> {
            let mut all: Vec<_> = fs::read_dir(&self.0).unwrap().map(|e| file_name(&e.unwrap().path())).collect();
            all.sort();
            all
        }
    }
    impl Drop for Folder { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

    fn process(id: u64) -> Process {
        Process {
            id, pid: 70, start_time: Some(T), exit_time: None, parent_pid: Some(4), parent: None,
            name: "a\u{202e}\"\u{1f600}.exe".into(), path: Some(r"C:\a b.exe".into()),
            command_line: Some("a \"b\"\n\u{0}".into()), user: Some(r"D\u".into()),
            hash: FileHash::Sha256("ab".repeat(32)),
            signature: Signature::Valid { signer: "S".into(), issuer: "I".into(), catalog: true },
            services: vec![Service { name: "Dnscache".into(), display_name: "DNS Client".into() }],
            missing: Default::default(), icon: None,
        }
    }

    fn connection(id: u64) -> Connection {
        Connection {
            id, process: 3, time: T, protocol: Protocol::Udp, direction: Direction::Inbound,
            state: ConnectionState::Stateless, local: "10.0.0.1:53".parse().unwrap(),
            remote: "[fe80::1%12]:9".parse().unwrap(), end_time: Some(T + 1), datagrams: 2,
            existed_at_start: false,
            dns: Some(DnsLink { name: "a.example".into(), lookup: 9, same_process: true }),
        }
    }

    fn sample() -> (About, Rows) {
        let about = About {
            host: "PC".into(), analyst: Some(r"D\u".into()), started: Some(T), stopped: None,
            own_pid: 5, events: 12, lost_events: 1, ..About::default()
        };
        let lookup = DnsLookup {
            id: 9, process: 3, time: T, query: "a.example".into(), record_type: "A".into(), status: 0,
            answers: vec![DnsAnswer { record_type: None, value: "fe80::1".into() }],
        };
        let rows = Rows {
            processes: vec![process(3), Process { hash: FileHash::Unavailable("x".into()), signature: Signature::Unsigned, ..process(4) }],
            connections: vec![connection(41), connection(42)],
            lookups: vec![lookup],
            listeners: vec![Listener { process: 3, protocol: Protocol::Tcp, local: "[::]:80".parse().unwrap() }],
            bookmarks: vec![Bookmark { kind: RowKind::Connection, row: 42, note: "odd \u{e9}".into(), time: T }],
        };
        (about, rows)
    }

    fn text(about: &About, rows: &Rows) -> String {
        let mut out = Vec::new();
        write_json(&mut out, about, rows).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn a_saved_capture_opens_the_same() {
        let folder = Folder::new("same");
        let path = folder.0.join("case 1.json");
        let (about, rows) = sample();
        let saved = write(&path, &about, rows.clone()).unwrap();
        assert_eq!(folder.names(), ["case 1.json", "case 1.json.sha256"]);
        let (about2, rows2, file) = read(&path, &Limits::default()).unwrap();
        assert_eq!((about2, rows2), (about.clone(), rows.clone()));
        assert_eq!((file.check, &file.sha256), (HashCheck::Match, &saved.sha256));
        assert_eq!(fs::read_to_string(folder.0.join("case 1.json.sha256")).unwrap(),
            format!("{} *case 1.json\n", saved.sha256));
        // Replacing both is fine once the analyst agreed to it.
        write(&path, &about, Rows::default()).unwrap();
        assert_eq!(read(&path, &Limits::default()).unwrap().1, Rows::default());
        assert_eq!(folder.names().len(), 2);
    }

    #[test]
    fn times_are_text_and_icons_are_left_out() {
        let (about, mut rows) = sample();
        rows.processes[0].icon = Some(1);
        let json = text(&about, &rows);
        for part in [r#""started": "2026-12-23T04:21:49.287Z""#, r#""stopped": null"#, "\"format\": \"nettrace-capture\"",
            r#""end_time":"2026-12-23T04:21:49.288Z""#, "{\"id\":41,"] {
            assert!(json.contains(part), "{part} in {json}");
        }
        assert!(!json.contains("icon") && !json.contains(&T.to_string()));
    }

    fn events(about: &About, rows: &Rows) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        write_events(&mut out, about, rows).unwrap();
        String::from_utf8(out).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    }

    /// Rows with everything that can be empty.
    fn gaps() -> (About, Rows) {
        let (about, mut rows) = sample();
        rows.processes[1] = Process {
            start_time: None, parent_pid: None, path: None, command_line: None, user: None,
            missing: REASONS.iter().map(|n| (n.to_string(), "denied".to_string())).collect(), ..rows.processes[1].clone()
        };
        rows.connections[0] = Connection { process: 4, dns: None, end_time: None, ..rows.connections[0].clone() };
        rows.connections[1].process = 99;
        rows.lookups[0].answers.clear();
        rows.lookups[0].status = 9003;
        (about, rows)
    }

    #[test]
    fn rows_are_complete_on_their_own() {
        let (about, rows) = sample();
        let json: serde_json::Value = serde_json::from_str(&text(&about, &rows)).unwrap();
        let c = &json["connections"][0];
        // Inbound, so the source is the remote side.
        for (name, want) in [("process_name", "a\u{202e}\"\u{1f600}.exe"), ("path", r"C:\a b.exe"), ("user", r"D\u"),
            ("signer", "S"), ("domain_name", "a.example"), ("source_ip", "fe80::1"), ("destination_ip", "10.0.0.1"),
            ("local", "10.0.0.1:53"), ("remote", "[fe80::1%12]:9"), ("command_line", "a \"b\"\n\u{0}")] {
            assert_eq!(c[name], want, "{name}");
        }
        assert_eq!((&c["pid"], &c["source_port"], &c["destination_port"]), (&70.into(), &9.into(), &53.into()));
        assert_eq!(c["sha256"].as_str().unwrap().len(), 64);
        assert!(c.get("missing").is_none());
        assert_eq!(json["dns_lookups"][0]["process_name"], c["process_name"]);
        assert_eq!(json["listening_ports"][0]["pid"], 70);
        assert_eq!(json["missing"]["stopped"], "The capture was still running when it was saved");
    }

    #[test]
    fn every_empty_field_says_why() {
        let (about, rows) = gaps();
        let all = events(&about, &rows);
        for e in &all {
            for (name, value) in e.as_object().unwrap() {
                let why = &e["missing"][name];
                assert_eq!(value.is_null(), why.is_string() && name != "answers" && name != "hash", "{name} in {e}");
            }
        }
        let find = |kind: &str, n: usize| all.iter().filter(|e| e["event_type"] == kind).nth(n).unwrap();
        let p = find("process", 1);
        assert_eq!((&p["missing"]["path"], &p["missing"]["hash"], &p["hash"]["value"]), (&"denied".into(), &"x".into(), &serde_json::Value::Null));
        let c = find("connection", 0);
        assert_eq!((&c["missing"]["sha256"], &c["missing"]["signer"], &c["missing"]["user"]), (&"x".into(), &"Not signed".into(), &"denied".into()));
        assert_eq!(c["missing"]["domain_name"], "No matching lookup seen");
        assert_eq!(find("connection", 1)["missing"]["pid"], "This process is not in the capture");
        assert!(find("dns_lookup", 0)["missing"]["answers"].as_str().unwrap().contains("9003"));
        // Opened again, the reasons are the same.
        let json = text(&about, &rows);
        let (about2, rows2) = parse(json.as_bytes(), &Limits::default()).unwrap();
        assert_eq!((&about2, &rows2), (&about, &rows));
        assert_eq!(text(&about2, &rows2), json);
    }

    #[test]
    fn why_there_is_no_domain_name() {
        let (about, mut rows) = sample();
        let on = |process, local: &str, remote: &str| Connection {
            process, dns: None, direction: Direction::Outbound, local: local.parse().unwrap(), remote: remote.parse().unwrap(), ..connection(0)
        };
        rows.processes[1].services.clear();
        // Process 3 is the DNS Client service, which does not count.
        rows.connections = vec![on(3, "10.0.0.1:5", "9.9.9.9:53"), on(4, "10.0.0.1:5", "9.9.9.9:443"), on(4, "10.0.0.1:5", "9.9.9.9:53"),
            on(4, "10.0.0.1:5", "10.0.0.1:80")];
        let why: Vec<_> = events(&about, &rows).iter().filter(|e| e["event_type"] == "connection")
            .map(|e| e["missing"]["domain_name"].as_str().unwrap()[..9].to_string()).collect();
        assert_eq!(why, ["No matchi", "Not known", "Not known", "Not shown"]);
    }

    #[test]
    fn events_have_one_line_each_and_the_fields_of_the_capture() {
        let (about, mut rows) = sample();
        rows.processes[0].command_line = Some("x".repeat(32_000));
        let json: serde_json::Value = serde_json::from_str(&text(&about, &rows)).unwrap();
        let all = events(&about, &rows);
        assert_eq!(all.len(), 1 + 2 + 2 + 1 + 1 + 1);
        for (list, kind) in [("processes", "process"), ("connections", "connection"), ("dns_lookups", "dns_lookup"),
            ("listening_ports", "listening_port"), ("bookmarks", "bookmark")] {
            let events: Vec<_> = all.iter().filter(|e| e["event_type"] == kind).cloned().map(|mut e| {
                assert_eq!(e["host"], "PC");
                e.as_object_mut().unwrap().retain(|k, _| k != "event_type" && k != "host");
                e
            }).collect();
            assert_eq!(json[list], serde_json::Value::from(events), "{list}");
        }
        // Whole in the process, and only pointed to from its rows.
        assert_eq!(all[1]["command_line"].as_str().unwrap().len(), 32_000);
        assert!(all[3]["command_line"].is_null() && all[3]["missing"]["command_line"].as_str().unwrap().ends_with("id 3"));
    }

    /// Files to try in other tools: a snapshot of this computer, and a capture
    /// as large as they get. They go into the folder in NETTRACE_SAMPLES.
    #[test]
    #[ignore = "writes large files"]
    fn samples_for_other_tools() {
        use crate::{program::hash::Hasher, store::{lock, Store}, worker::Worker};
        let folder = PathBuf::from(std::env::var("NETTRACE_SAMPLES").unwrap());
        let store = std::sync::Arc::new(std::sync::Mutex::new(Store::new(Limits::default())));
        let worker = Worker::new(store.clone(), Hasher::start(store.clone()).unwrap());
        worker.record_processes(worker.running_processes());
        worker.snapshot_connections();
        for _ in 0..200 {
            if !lock(&store).rows().processes.iter().any(|p| p.hash == FileHash::Pending) { break; }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let (about, small) = (sample().0, lock(&store).rows());
        let limits = Limits::default();
        let (_, mut large) = sample();
        large.bookmarks.clear();
        large.processes[0].command_line = Some("\"a\" ".repeat(280));
        large.connections = (1..=limits.connections as u64).map(connection).collect();
        large.lookups = (1..=limits.lookups as u64).map(|id| DnsLookup { id, ..large.lookups[0].clone() }).collect();
        for (name, rows) in [("small", small), ("large", large)] {
            for ending in ["json", "jsonl"] {
                let path = folder.join(format!("{name}.{ending}"));
                let start = std::time::Instant::now();
                write(&path, &about, rows.clone()).unwrap();
                println!("{name}.{ending}: {} MB written in {:?}", fs::metadata(&path).unwrap().len() >> 20, start.elapsed());
            }
            let start = std::time::Instant::now();
            let opened = read(&folder.join(format!("{name}.json")), &limits).unwrap().1;
            println!("{name}.json: opened in {:?}", start.elapsed());
            assert_eq!(opened.connections, rows.connections);
        }
    }

    #[test]
    fn files_from_before_reasons_were_saved_still_open() {
        let (about, rows) = sample();
        let json = text(&about, &rows).replace(r#""value":null}"#, r#""value":"x"}"#).replace(r#""missing":"#, r#""old":"#);
        let p = &parse(json.as_bytes(), &Limits::default()).unwrap().1.processes[1];
        assert_eq!((&p.hash, p.missing.len()), (&FileHash::Unavailable("x".into()), 0));
    }

    #[test]
    fn files_from_before_services_were_recorded_still_open() {
        let (about, rows) = sample();
        let json = text(&about, &rows).replace(r#""services":[{"name":"Dnscache","display_name":"DNS Client"}]"#, r#""x":0"#);
        assert!(!json.contains("services"));
        assert!(parse(json.as_bytes(), &Limits::default()).unwrap().1.processes[0].services.is_empty());
    }

    #[test]
    fn unfinished_hashes_are_not_left_pending() {
        let folder = Folder::new("pending");
        let path = folder.0.join("a.json");
        let (about, mut rows) = sample();
        rows.processes[0].hash = FileHash::Pending;
        rows.processes[0].signature = Signature::Pending;
        write(&path, &about, rows).unwrap();
        let p = &read(&path, &Limits::default()).unwrap().1.processes[0];
        assert!(matches!((&p.hash, &p.signature), (FileHash::Unavailable(_), Signature::Unavailable { .. })));
    }

    #[test]
    fn changes_and_a_missing_hash_file_are_noticed() {
        let folder = Folder::new("changed");
        let (path, hash) = (folder.0.join("a.json"), folder.0.join("a.json.sha256"));
        let (about, rows) = sample();
        write(&path, &about, rows).unwrap();
        let check = || read(&path, &Limits::default()).unwrap().2.check;
        let good = fs::read_to_string(&hash).unwrap();
        for (text, want) in [(good.to_uppercase(), HashCheck::Match), (good[..64].into(), HashCheck::Match),
            (String::new(), HashCheck::Mismatch), (good[..63].into(), HashCheck::Mismatch),
            (format!("{}0", &good[..64]), HashCheck::Mismatch)] {
            fs::write(&hash, &text).unwrap();
            assert_eq!(check(), want, "{text}");
        }
        fs::write(&hash, &good).unwrap();
        let changed = fs::read_to_string(&path).unwrap().replace("10.0.0.1", "10.0.0.2");
        fs::write(&path, changed).unwrap();
        assert_eq!(check(), HashCheck::Mismatch);
        fs::remove_file(&hash).unwrap();
        assert_eq!(check(), HashCheck::Missing);
    }

    #[test]
    fn nothing_is_replaced_by_surprise_or_by_a_failure() {
        let folder = Folder::new("replace");
        let (about, rows) = sample();
        fs::write(folder.0.join("b.json.sha256"), "other").unwrap();
        assert!(write(&folder.0.join("b.json"), &about, rows.clone()).unwrap_err().contains("already exists"));
        assert_eq!(folder.names(), ["b.json.sha256"]);
        let path = folder.0.join("c.json");
        fs::write(&path, "old").unwrap();
        assert!(replace(&path, |out| { out.write_all(b"new")?; Err(io::Error::other("disk full")) }).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "old");
        assert!(write(&folder.0.join("none").join("d.json"), &about, rows).unwrap_err().contains("not saved"));
        assert_eq!(folder.names(), ["b.json.sha256", "c.json"]);
    }

    #[test]
    fn damaged_or_hostile_files_are_refused() {
        let (about, rows) = sample();
        let good = text(&about, &rows);
        let limits = Limits { connections: 2, lookups: 1, processes: 1 };
        let error = |json: &str| parse(json.as_bytes(), &limits).unwrap_err();
        assert!(parse(good.as_bytes(), &limits).is_ok());
        for (from, to, why) in [
            ("nettrace-capture", "other", "not a NetTrace"),
            ("\"format_version\": 1", "\"format_version\": 2", "newer version"),
            ("{\"id\":42", "{\"id\":43", "not in order"),
            ("{\"id\":41", "{\"id\":0", "not in order"),
            ("{\"id\":41", "{\"id\":18446744073709551615", "not in order"),
            ("{\"id\":4,", "{\"id\":3,", "told apart"),
            ("{\"id\":4,", "{\"id\":18446744073709551615,", "told apart"),
            ("abab", "zzzz", "hash is not valid"),
            ("\"row\":42", "\"row\":43", "no row"),
            ("\"kind\":\"connection\"", "\"kind\":\"lookup\"", "no row"),
            ("10.0.0.1:53", "10.0.0.1", "damaged"),
            ("2026-12-23T", "2026-13-23T", "damaged"),
            ("\"pid\":70", "\"pid\":-1", "damaged"),
        ] {
            assert!(good.contains(from), "{from}");
            let e = error(&good.replace(from, to));
            assert!(e.contains(why), "{from} > {to}: {e}");
        }
        for json in ["", "{}", "[]", "null", &good[..good.len() / 2], &"[".repeat(100_000)] {
            error(json);
        }
        let (_, mut rows) = sample();
        rows.connections.push(connection(43));
        assert!(error(&text(&about, &rows)).contains("too many rows"));
    }
}
