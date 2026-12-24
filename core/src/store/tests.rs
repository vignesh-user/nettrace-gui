use std::net::SocketAddr;

use nettrace_winapi::process::Details;

use super::processes::ICON_BYTES;
use super::saving::LONGEST_NOTE;
use super::*;
use crate::time::{to_unix_ms, TICKS_PER_SEC};

const S: u64 = TICKS_PER_SEC;
const T: u64 = 13_400_000_000 * S;

fn store() -> Store { Store::new(Limits::default()) }
fn addr(s: &str) -> SocketAddr { s.parse().unwrap() }

fn add(s: &mut Store, pid: u32, start: u64, parent: u32) -> ProcessId {
    s.add_process(NewProcess {
        pid, start, parent_pid: Some(parent), name: format!("p{pid}"),
        nt_path: Some(r"\Device\HarddiskVolume1\a.exe".into()), path: None, why: "gone",
    }).0
}

fn details(start: u64) -> Details {
    Details { start, parent_pid: None, nt_path: None,
        cmdline: Some("a \"b c\"".into()), user: Some(r"D\u".into()) }
}

fn lookup(s: &mut Store, p: ProcessId, t: u64, name: &str, ip: &str) {
    let a = DnsAnswer { record_type: None, value: ip.into() };
    s.add_lookup(p, t, name.into(), "A".into(), 0, vec![a]);
}

#[test]
fn reused_pid_is_a_new_process_and_old_rows_keep_theirs() {
    let mut s = store();
    let a = add(&mut s, 7, T, 0);
    s.tcp_opened(a, T + 1, Direction::Outbound, addr("1.1.1.1:5"), addr("2.2.2.2:80"));
    s.process_exited(7, T, T + 2);
    let b = add(&mut s, 7, T + 3, 0);
    assert_ne!(a, b);
    assert_eq!(s.holder(7), Some(b));
    s.process_exited(7, T, T + 4);
    assert!(s.processes[&b].exit.is_none());
    assert_eq!(s.connections.get(1).unwrap().process, a);
    assert_eq!(add(&mut s, 7, T + 3, 0), b);
}

fn set_hash(s: &mut Store, id: ProcessId, path: &str, hash: FileHash) {
    s.set_file(id, path, hash, Signature::Unsigned, None);
}

#[test]
fn details_and_hash_apply_only_to_the_right_process() {
    let mut s = store();
    let a = add(&mut s, 7, T, 0);
    assert!(!s.add_details(a, &details(T + 1), None));
    assert!(s.add_details(a, &details(T), None));
    set_hash(&mut s, a, r"\Device\HarddiskVolume1\other.exe", FileHash::Pending);
    assert!(matches!(s.processes[&a].row.hash, FileHash::Unavailable(_)));
    set_hash(&mut s, a, r"\Device\HarddiskVolume1\a.exe", FileHash::Sha256("h".into()));
    let row = &s.processes[&a].row;
    assert_eq!(row.signature, Signature::Unsigned);
    assert_eq!(row.hash, FileHash::Sha256("h".into()));
    assert_eq!(row.command_line.as_deref(), Some("a \"b c\""));
}

#[test]
fn icons_are_shared_sent_once_and_sent_again_on_request() {
    let mut s = store();
    let path = r"\Device\HarddiskVolume1\a.exe";
    for (pid, icon) in [(1, "x"), (2, "x"), (3, "y")] {
        let p = add(&mut s, pid, T, 0);
        s.set_file(p, path, FileHash::Pending, Signature::Unsigned, Some(icon.into()));
    }
    let c = s.take_changes();
    let sent: Vec<_> = c.icons.iter().map(|i| (i.id, i.data.as_str())).collect();
    assert_eq!(sent, [(0, "x"), (1, "y")]);
    assert_eq!(c.processes.iter().map(|p| p.icon).collect::<Vec<_>>(), [Some(0), Some(0), Some(1)]);
    let c = s.take_changes();
    assert!(c.icons.is_empty() && c.default_icon.is_none());
    s.clear();
    assert_eq!(s.take_changes().icons.len(), 2);
    s.reset();
    assert!(s.take_changes().icons.is_empty());
    let p = add(&mut s, 1, T, 0);
    let huge = "z".repeat(ICON_BYTES + 1);
    s.set_file(p, path, FileHash::Pending, Signature::Unsigned, Some(huge.into()));
    assert_eq!(s.take_changes().processes[0].icon, None);
}

#[test]
fn late_hash_updates_an_already_reported_process() {
    let mut s = store();
    let a = add(&mut s, 7, T, 0);
    assert!(s.take_changes().reset);
    set_hash(&mut s, a, r"\Device\HarddiskVolume1\a.exe", FileHash::Sha256("h".into()));
    let c = s.take_changes();
    assert!(!c.reset && c.connections.is_empty() && c.listeners.is_none());
    assert_eq!(c.processes.len(), 1);
    assert_eq!(s.take_changes().processes.len(), 0);
}

#[test]
fn younger_holder_of_the_parent_pid_is_not_the_parent() {
    let mut s = store();
    let p = add(&mut s, 1, T, 0);
    let c = add(&mut s, 2, T + 1, 1);
    assert_eq!(s.processes[&c].row.parent, Some(p));
    add(&mut s, 1, T + 5, 0);
    let c = add(&mut s, 3, T + 2, 1);
    assert_eq!(s.processes[&c].row.parent, None);
    assert_eq!(s.processes[&c].row.parent_pid, Some(1));
}

#[test]
fn inbound_source_is_the_remote_host() {
    let mut s = store();
    let p = add(&mut s, 7, T, 0);
    let (l, r) = (addr("10.0.0.1:445"), addr("10.0.0.9:50000"));
    s.tcp_opened(p, T, Direction::Inbound, l, r);
    let c = s.connections.get(1).unwrap();
    assert_eq!((c.source(), c.destination()), (r, l));
    s.tcp_closed(T + 3 * S, l, r);
    let c = s.connections.get(1).unwrap();
    assert_eq!((c.state, c.end_time), (ConnectionState::Closed, Some(to_unix_ms(T + 3 * S))));
    s.tcp_closed(T + 4 * S, l, r);
    assert_eq!(s.unmatched_disconnects, 1);
}

#[test]
fn existing_connection_has_unknown_direction_until_its_event_arrives() {
    let mut s = store();
    let p = add(&mut s, 7, T, 0);
    let (l, r) = (addr("10.0.0.1:5000"), addr("10.0.0.9:443"));
    s.tcp_existing(p, 1000, l, r);
    s.tcp_existing(p, 1000, l, r);
    assert_eq!(s.connections.rows.len(), 1);
    let c = s.connections.get(1).unwrap();
    assert_eq!((c.direction, c.source(), c.existed_at_start), (Direction::Unknown, l, true));
    s.tcp_opened(p, T, Direction::Outbound, l, r);
    assert_eq!(s.connections.rows.len(), 1);
    let c = s.connections.get(1).unwrap();
    assert_eq!((c.direction, c.existed_at_start), (Direction::Outbound, false));
    s.tcp_opened(p, T + S, Direction::Outbound, l, r);
    assert_eq!(s.connections.rows.len(), 2);
    assert_eq!(s.connections.get(1).unwrap().state, ConnectionState::Closed);
}

#[test]
fn udp_rows_count_datagrams_and_split_after_idle() {
    let mut s = store();
    let p = add(&mut s, 7, T, 0);
    let q = add(&mut s, 8, T, 0);
    let (l, r) = (addr("10.0.0.1:5000"), addr("9.9.9.9:53"));
    s.udp_sent(p, T, l, r);
    s.udp_sent(p, T + 60 * S, l, r);
    s.udp_sent(q, T + 60 * S, l, r);
    s.udp_sent(p, T + 120 * S + 1, l, r);
    let n: Vec<_> = s.connections.rows.iter().map(|c| (c.process, c.datagrams)).collect();
    assert_eq!(n, [(p, 2), (q, 1), (p, 1)]);
}

#[test]
fn dns_prefers_same_process_and_never_uses_later_lookups() {
    let mut s = store();
    let (a, b) = (add(&mut s, 7, T, 0), add(&mut s, 8, T, 0));
    let (l, r) = (addr("10.0.0.1:5000"), addr("9.9.9.9:443"));
    s.tcp_opened(a, T, Direction::Outbound, l, r);
    lookup(&mut s, a, T + S, "a.example", "9.9.9.9");
    lookup(&mut s, b, T + 2 * S, "b.example", "9.9.9.9");
    assert_eq!(s.connections.get(1).unwrap().dns, None);
    let name = |s: &mut Store, p| {
        s.tcp_opened(p, T + 3 * S, Direction::Outbound, l, r);
        s.connections.rows.back().unwrap().dns.clone().map(|d| (d.name, d.same_process))
    };
    assert_eq!(name(&mut s, a), Some(("a.example".into(), true)));
    assert_eq!(name(&mut s, b), Some(("b.example".into(), true)));
    let c = add(&mut s, 9, T, 0);
    assert_eq!(name(&mut s, c), Some(("b.example".into(), false)));
}

#[test]
fn own_addresses_get_no_domain_name() {
    let mut s = store();
    let p = add(&mut s, 7, T, 0);
    lookup(&mut s, p, T, "..localmachine", "10.0.0.1");
    s.tcp_opened(p, T + S, Direction::Outbound, addr("10.0.0.1:5000"), addr("10.0.0.1:80"));
    s.tcp_opened(p, T + S, Direction::Outbound, addr("10.0.0.2:5000"), addr("10.0.0.1:80"));
    let names: Vec<_> = s.connections.rows.iter().map(|c| c.dns.is_some()).collect();
    assert_eq!(names, [false, true]);
}

#[test]
fn unsaved_changes_and_bookmarks() {
    let mut s = Store::new(Limits { connections: 2, lookups: 2, processes: 10 });
    let p = add(&mut s, 7, T, 0);
    assert!(!s.is_unsaved(), "nothing to lose");
    let open = |s: &mut Store, port| {
        s.tcp_opened(p, T, Direction::Outbound, addr(&format!("1.1.1.1:{port}")), addr("2.2.2.2:80"));
    };
    open(&mut s, 1);
    assert!(s.is_unsaved());
    s.set_unsaved(false);
    assert!(!s.is_unsaved());
    s.set_bookmark(RowKind::Connection, 1, Some(" odd ".into())).unwrap();
    assert!(s.is_unsaved());
    assert!(s.set_bookmark(RowKind::Connection, 2, Some(String::new())).is_err());
    assert!(s.set_bookmark(RowKind::Lookup, 1, Some(String::new())).is_err());
    assert_eq!(s.take_changes().bookmarks.unwrap()[0].note, "odd");
    assert_eq!(s.take_changes().bookmarks, None);
    s.set_unsaved(false);
    s.tcp_closed(T, addr("1.1.1.1:1"), addr("2.2.2.2:80"));
    assert!(s.is_unsaved());
    open(&mut s, 2);
    open(&mut s, 3);
    assert_eq!(s.take_changes().bookmarks, Some(vec![]), "its row was dropped");
    s.set_bookmark(RowKind::Connection, 3, Some("x".repeat(5000))).unwrap();
    assert_eq!(s.rows().bookmarks[0].note.len(), LONGEST_NOTE);
    s.set_bookmark(RowKind::Connection, 3, None).unwrap();
    assert!(s.rows().bookmarks.is_empty());
}

#[test]
fn limits_drop_oldest_rows_and_count_them() {
    let mut s = Store::new(Limits { connections: 2, lookups: 2, processes: 10 });
    let p = add(&mut s, 7, T, 0);
    for port in 1..=5 {
        s.tcp_opened(p, T, Direction::Outbound,
            addr(&format!("1.1.1.1:{port}")), addr("2.2.2.2:80"));
        lookup(&mut s, p, T, "x", &format!("3.3.3.{port}"));
    }
    assert_eq!(s.evicted, 6);
    assert_eq!((s.open_tcp.len(), s.lookups_by_address.len()), (2, 2));
    assert_eq!(s.processes[&p].refs, 4);
    let c = s.take_changes();
    assert_eq!((c.first_connection, c.connections.len()), (4, 2));
    s.tcp_closed(T, addr("1.1.1.1:1"), addr("2.2.2.2:80"));
    assert_eq!(s.unmatched_disconnects, 1);
}

#[test]
fn only_exited_unreferenced_processes_are_dropped() {
    let mut s = Store::new(Limits { connections: 9, lookups: 9, processes: 10 });
    let used = add(&mut s, 1, T, 0);
    s.tcp_opened(used, T, Direction::Outbound, addr("1.1.1.1:1"), addr("2.2.2.2:80"));
    s.process_exited(1, T, T + 1);
    let running = add(&mut s, 2, T, 0);
    for pid in 10..100 {
        add(&mut s, pid, T, 2);
        s.process_exited(pid, T, T + 1);
    }
    assert!(s.processes.contains_key(&used) && s.processes.contains_key(&running));
    assert!(s.processes.len() <= 12, "{}", s.processes.len());
    assert!(s.by_pid.len() == s.processes.len() && s.by_identity.len() == s.processes.len());
    assert!(s.evicted > 0);
}

#[test]
fn clear_keeps_running_processes_and_their_ancestry() {
    let mut s = store();
    let grand = add(&mut s, 1, T, 0);
    let parent = add(&mut s, 2, T + 1, 1);
    let child = add(&mut s, 3, T + 2, 2);
    let gone = add(&mut s, 4, T + 2, 2);
    for (pid, st) in [(1, T), (2, T + 1), (4, T + 2)] { s.process_exited(pid, st, T + 9); }
    s.tcp_opened(gone, T, Direction::Outbound, addr("1.1.1.1:1"), addr("2.2.2.2:80"));
    s.clear();
    let c = s.take_changes();
    assert!(c.reset && c.connections.is_empty());
    assert_eq!(c.processes.iter().map(|p| p.id).collect::<Vec<_>>(), [grand, parent, child]);
    s.tcp_opened(child, T, Direction::Outbound, addr("1.1.1.1:1"), addr("2.2.2.2:80"));
    assert_eq!(s.take_changes().connections[0].id, 2);
}

#[test]
fn reset_forgets_processes_but_never_reuses_ids() {
    let mut s = store();
    let a = add(&mut s, 7, T, 0);
    s.reset();
    assert_eq!(s.holder(7), None);
    assert_ne!(add(&mut s, 7, T, 0), a);
}
