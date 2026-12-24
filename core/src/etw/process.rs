//! Microsoft-Windows-Kernel-Process: start (1) and stop (2).
//! The start event has no command line.

use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::EventRecord;

use super::{provider, time, Event, Sender};

pub fn make(out: Sender) -> Provider {
    provider("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716", 0x10, &[1, 2], out, parse)
}

fn parse(record: &EventRecord, p: &Parser) -> Option<Event> {
    let pid = p.try_parse("ProcessID").ok()?;
    let start = p.try_parse("CreateTime").ok()?;
    if record.event_id() == 2 {
        return Some(Event::ProcessStop { pid, start, time: time(record) });
    }
    Some(Event::ProcessStart {
        pid,
        start,
        parent_pid: p.try_parse("ParentProcessID").ok()?,
        nt_path: p.try_parse("ImageName").unwrap_or_default(),
    })
}
