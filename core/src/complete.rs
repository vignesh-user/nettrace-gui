//! Rows for saved files that make sense on their own, for tools that cannot
//! look up a process by its `id`. Every empty field says why in `missing`.
//!
//! The fields of the row itself keep their names and values. What is added is
//! ignored when NetTrace opens the file.

use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::io;

use crate::file::{About, Rows};
use crate::time::to_iso;
use crate::types::*;

pub type Row = Map<String, Value>;
/// A value, or why there is none.
type Known = Result<Value, String>;

/// Fields with a time: numbers in memory, text in the file.
const TIMES: [&str; 7] = ["time", "start_time", "exit_time", "end_time", "started", "stopped", "saved"];
/// Longest text of a process repeated in its rows, in bytes of JSON. With a
/// long command line in every row, a file could become too large to open.
const LONGEST: usize = 2000;

// Why a process has no details. The window shows them too.
pub const GONE: &str = "The process ended before it could be read";
pub const DENIED: &str = "Windows did not allow access to this process";
pub const FAILED: &str = "Windows could not read this process";
pub const NOT_GIVEN: &str = "Windows did not give it";
pub const UNKNOWN: &str = "The reason is not known";

// Why there is no domain name. `DetailsTabs.tsx` has the same rules and sentences,
// and a test there compares them.
const OWN_ADDRESS: &str = "Not shown, because this is the computer's own address";
const ASKS_ITSELF: &str = "Not known. This program contacts DNS servers directly, and Windows does not record those lookups";
const NO_LOOKUP: &str = "No matching lookup seen";

/// As JSON with readable times, without what means nothing outside the window.
fn object(value: &impl Serialize) -> io::Result<Row> {
    let Value::Object(mut fields) = serde_json::to_value(value)? else {
        return Err(io::Error::other("not an object"));
    };
    fields.shift_remove("icon");
    for name in TIMES {
        if let Some(v) = fields.get_mut(name) {
            if let Some(ms) = v.as_u64() { *v = to_iso(ms).into(); }
        }
    }
    Ok(fields)
}

/// Adds `missing` with the reasons for all empty fields.
fn finish(mut row: Row, mut why: HashMap<&str, String>) -> Row {
    let missing: Row = row.iter().filter(|(_, v)| v.is_null() || v.as_array().is_some_and(Vec::is_empty))
        .filter_map(|(name, v)| match why.remove(name.as_str()) {
            Some(reason) => Some((name.clone(), reason.into())),
            // An empty list is an answer, unless there is more to say.
            None => v.is_null().then(|| (name.clone(), UNKNOWN.into())),
        }).collect();
    if !missing.is_empty() { row.insert("missing".into(), missing.into()); }
    row
}

pub fn about(a: &About) -> io::Result<Row> {
    Ok(finish(object(a)?, HashMap::from([
        ("analyst", "Windows did not give the account".into()),
        ("saved_by", "Windows did not give the account".into()),
        ("started", "No capture was started".into()),
        ("stopped", if a.started.is_some() { "The capture was still running when it was saved" }
            else { "No capture was started" }.into()),
    ])))
}

pub fn process(p: &Process) -> io::Result<Row> {
    let mut row = object(p)?;
    row.shift_remove("missing");
    let mut why: HashMap<&str, String> = p.missing.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    why.insert("exit_time", "No exit seen".into());
    why.insert("parent", match p.parent_pid {
        Some(0) => "Windows reports no parent process",
        _ => "The parent process was no longer running, or is not known",
    }.into());
    if let FileHash::Unavailable(reason) = &p.hash {
        if let Some(value) = row.get_mut("hash").and_then(|h| h.get_mut("value")) { *value = Value::Null; }
        let mut row = finish(row, why);
        let missing = row.entry("missing").or_insert_with(|| Row::new().into());
        if let Some(m) = missing.as_object_mut() { m.insert("hash".into(), reason.clone().into()); }
        return Ok(row);
    }
    Ok(finish(row, why))
}

/// What the rows of a process say about it.
fn describe(p: &Process) -> Vec<(&'static str, Known)> {
    let detail = |name: &'static str, value: &Option<String>| {
        let known = match value {
            None => Err(p.missing.get(name).cloned().unwrap_or_else(|| UNKNOWN.into())),
            Some(text) => {
                let text = Value::from(text.as_str());
                if text.to_string().len() > LONGEST {
                    Err(format!("Too long to repeat here. It is in the process with id {}", p.id))
                } else { Ok(text) }
            }
        };
        (name, known)
    };
    vec![
        ("process_name", Ok(p.name.as_str().into())),
        ("pid", Ok(p.pid.into())),
        detail("path", &p.path),
        detail("command_line", &p.command_line),
        detail("user", &p.user),
        ("sha256", match &p.hash {
            FileHash::Sha256(h) => Ok(h.as_str().into()),
            FileHash::Unavailable(reason) => Err(reason.clone()),
            FileHash::Pending => Err("Not calculated yet".into()),
        }),
        // Only a signer who is proven. The process has the others.
        ("signer", match &p.signature {
            Signature::Valid { signer, .. } => Ok(signer.as_str().into()),
            Signature::Unsigned => Err("Not signed".into()),
            Signature::Invalid { reason, .. } => Err(format!("The signature is not valid: {reason}")),
            Signature::Unavailable { reason } => Err(reason.clone()),
            Signature::Pending => Err("Not checked yet".into()),
        }),
    ]
}

const FIELDS: [&str; 7] = ["process_name", "pid", "path", "command_line", "user", "sha256", "signer"];

/// What rows need to know about the rest of the capture.
pub struct Context {
    processes: HashMap<ProcessId, Vec<(&'static str, Known)>>,
    /// Programs that ask DNS servers themselves.
    ask_dns: HashSet<ProcessId>,
}

impl Context {
    pub fn new(rows: &Rows) -> Self {
        // The DNS Client service asks for everyone, and its lookups are recorded.
        let client: HashSet<_> = rows.processes.iter()
            .filter(|p| p.services.iter().any(|s| s.name.eq_ignore_ascii_case("dnscache"))).map(|p| p.id).collect();
        Self {
            processes: rows.processes.iter().map(|p| (p.id, describe(p))).collect(),
            ask_dns: rows.connections.iter()
                .filter(|c| c.direction != Direction::Inbound && c.remote.port() == 53)
                .map(|c| c.process).filter(|p| !client.contains(p)).collect(),
        }
    }

    fn add_process(&self, id: ProcessId, row: &mut Row, why: &mut HashMap<&str, String>) {
        let Some(fields) = self.processes.get(&id) else {
            for name in FIELDS {
                row.insert(name.into(), Value::Null);
                why.insert(name, "This process is not in the capture".into());
            }
            return;
        };
        for (name, known) in fields {
            row.insert((*name).into(), known.as_ref().cloned().unwrap_or_default());
            if let Err(reason) = known { why.insert(*name, reason.clone()); }
        }
    }

    fn no_name(&self, c: &Connection) -> &'static str {
        if c.local.ip() == c.remote.ip() { OWN_ADDRESS }
        else if self.ask_dns.contains(&c.process) { ASKS_ITSELF }
        else { NO_LOOKUP }
    }

    pub fn connection(&self, c: &Connection) -> io::Result<Row> {
        let mut row = object(c)?;
        let mut why = HashMap::from([
            ("end_time", "No end seen".to_string()),
            ("dns", self.no_name(c).into()),
            ("domain_name", self.no_name(c).into()),
        ]);
        self.add_process(c.process, &mut row, &mut why);
        let (source, destination) = (c.source(), c.destination());
        row.insert("domain_name".into(), c.dns.as_ref().map(|d| d.name.as_str()).into());
        row.insert("source_ip".into(), source.ip().to_string().into());
        row.insert("source_port".into(), source.port().into());
        row.insert("destination_ip".into(), destination.ip().to_string().into());
        row.insert("destination_port".into(), destination.port().into());
        Ok(finish(row, why))
    }

    pub fn lookup(&self, l: &DnsLookup) -> io::Result<Row> {
        let mut row = object(l)?;
        let mut why = HashMap::from([("answers", match l.status {
            0 => "The lookup worked, but gave no answers".to_string(),
            status => format!("The lookup failed with Windows DNS status {status}"),
        })]);
        self.add_process(l.process, &mut row, &mut why);
        Ok(finish(row, why))
    }

    pub fn listener(&self, l: &Listener) -> io::Result<Row> {
        let mut row = object(l)?;
        let mut why = HashMap::new();
        self.add_process(l.process, &mut row, &mut why);
        Ok(finish(row, why))
    }
}

pub fn bookmark(b: &Bookmark) -> io::Result<Row> { object(b) }
