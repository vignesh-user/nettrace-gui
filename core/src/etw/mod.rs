//! ETW providers. Callbacks parse the payload and queue an `Event`; they
//! never block, write files or touch the store.

pub mod dns;
pub mod network;
pub mod process;
pub mod session;

use ferrisetw::parser::Parser;
use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::EventRecord;
use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::Arc;

use crate::types::Direction;

/// Times are FILETIMEs from the event itself.
#[derive(Debug, PartialEq)]
pub enum Event {
    ProcessStart { pid: u32, start: u64, parent_pid: u32, nt_path: String },
    ProcessStop { pid: u32, start: u64, time: u64 },
    TcpOpen { pid: u32, time: u64, direction: Direction, local: SocketAddr, remote: SocketAddr },
    TcpClose { time: u64, local: SocketAddr, remote: SocketAddr },
    UdpSend { pid: u32, time: u64, local: SocketAddr, remote: SocketAddr },
    Dns { pid: u32, time: u64, query: String, record_type: u32, status: u32, results: String },
    /// Finish everything queued before this, then exit.
    Shutdown,
}

#[derive(Default)]
pub struct Counters {
    pub received: AtomicU64,
    /// The worker could not keep up, or has ended.
    pub queue_dropped: AtomicU64,
    /// The event did not have the expected fields.
    pub unreadable: AtomicU64,
    /// Processing the event failed.
    pub failed: AtomicU64,
}

pub fn count(c: &AtomicU64) { c.fetch_add(1, Ordering::Relaxed); }

#[derive(Clone)]
pub struct Sender {
    pub tx: SyncSender<Event>,
    pub counters: Arc<Counters>,
}

impl Sender {
    /// Never blocks.
    fn send(&self, e: Event) {
        count(&self.counters.received);
        if self.tx.try_send(e).is_err() { count(&self.counters.queue_dropped); }
    }
}

type Parse = fn(&EventRecord, &Parser) -> Option<Event>;

fn provider(guid: &str, keywords: u64, ids: &'static [u16], out: Sender, parse: Parse) -> Provider {
    let callback = move |record: &EventRecord, schemas: &SchemaLocator| {
        if !ids.contains(&record.event_id()) { return; }
        let parsed = catch_unwind(AssertUnwindSafe(|| {
            let schema = schemas.event_schema(record).ok()?;
            parse(record, &Parser::create(record, &schema))
        }));
        match parsed {
            Ok(Some(e)) => out.send(e),
            _ => count(&out.counters.unreadable),
        }
    };
    let mut b = Provider::by_guid(guid)
        // ETW drops other events at the source. Without this, every TCP data
        // transfer would pass through the session's buffers.
        .add_filter(EventFilter::ByEventIds(ids.to_vec()))
        .add_callback(callback);
    if keywords != 0 { b = b.any(keywords); }
    b.build()
}

fn time(record: &EventRecord) -> u64 { record.raw_timestamp() as u64 }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_event_that_nobody_takes_is_counted() {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let s = Sender { tx, counters: Arc::default() };
        let count = |c: &AtomicU64| c.load(Ordering::Relaxed);
        s.send(Event::Shutdown);
        assert_eq!(count(&s.counters.queue_dropped), 0);
        s.send(Event::Shutdown);
        assert_eq!(count(&s.counters.queue_dropped), 1, "the queue is full");
        drop(rx);
        s.send(Event::Shutdown);
        assert_eq!((count(&s.counters.received), count(&s.counters.queue_dropped)), (3, 2), "the worker is gone");
    }
}
