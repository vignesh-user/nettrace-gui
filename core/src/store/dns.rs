//! DNS lookups, and which of them gave a connection its domain name.

use std::collections::HashSet;
use std::net::IpAddr;

use crate::time::to_unix_ms;
use crate::types::*;

use super::Store;

/// Lookups remembered per address, newest kept.
const LOOKUPS_PER_ADDRESS: usize = 256;

impl Store {
    /// The latest earlier lookup that returned this address, preferring one
    /// by the same process. Never a guess: no match gives `None`. Nor do this
    /// computer's own addresses get a name: Windows looks them up itself, as
    /// `..localmachine`, which would read like a strange domain.
    pub(super) fn dns_for(&self, process: ProcessId, local: IpAddr, ip: IpAddr, time_ms: u64) -> Option<DnsLink> {
        if local == ip { return None; }
        let earlier = || self.lookups_by_address.get(&ip).into_iter().flatten().rev()
            .filter_map(|id| self.lookups.get(*id))
            .filter(|l| l.time <= time_ms);
        let l = earlier().find(|l| l.process == process).or_else(|| earlier().next())?;
        Some(DnsLink { name: l.query.clone(), lookup: l.id, same_process: l.process == process })
    }

    pub fn add_lookup(
        &mut self, process: ProcessId, time: u64, query: String, record_type: String,
        status: u32, answers: Vec<DnsAnswer>,
    ) {
        let id = self.lookups.next_id();
        let row = DnsLookup {
            id, process, time: to_unix_ms(time), query, record_type, status, answers,
        };
        let addresses: HashSet<IpAddr> = row.addresses().collect();
        for ip in addresses {
            let ids = self.lookups_by_address.entry(ip).or_default();
            ids.push_back(id);
            if ids.len() > LOOKUPS_PER_ADDRESS { ids.pop_front(); }
        }
        self.add_ref(process);
        if let Some(old) = self.lookups.push(row) {
            self.evicted += 1;
            self.release(old.process);
            self.drop_bookmark(RowKind::Lookup, old.id);
            for ip in old.addresses() {
                if let Some(ids) = self.lookups_by_address.get_mut(&ip) {
                    ids.retain(|id| *id != old.id);
                    if ids.is_empty() { self.lookups_by_address.remove(&ip); }
                }
            }
        }
    }
}
