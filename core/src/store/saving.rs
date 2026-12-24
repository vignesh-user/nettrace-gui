//! Bookmarks, and what goes into a saved file or comes from one.

use crate::file::Rows as SavedRows;
use crate::time::now_unix_ms;
use crate::types::*;

use super::processes::Entry;
use super::Store;

pub const MOST_BOOKMARKS: usize = 10_000;
/// In characters.
pub(super) const LONGEST_NOTE: usize = 2000;

impl Store {
    /// Is there anything that closing would lose?
    pub fn is_unsaved(&self) -> bool {
        self.row_count() > 0 && (self.changed || self.connections.changed || self.lookups.changed)
    }

    pub fn set_unsaved(&mut self, unsaved: bool) {
        self.changed = unsaved;
        self.connections.changed = unsaved;
        self.lookups.changed = unsaved;
    }

    /// Everything a saved file contains.
    pub fn rows(&self) -> SavedRows {
        SavedRows {
            processes: self.processes.values().map(|e| e.row.clone()).collect(),
            connections: self.connections.rows.iter().cloned().collect(),
            lookups: self.lookups.rows.iter().cloned().collect(),
            listeners: self.listeners.clone(),
            bookmarks: self.bookmarks.values().cloned().collect(),
        }
    }

    /// Show a saved capture instead of this one. Its rows are checked: see
    /// `file::read`. Its processes are not looked up on this computer.
    pub fn load(&mut self, saved: SavedRows) {
        self.reset();
        for row in saved.processes {
            self.next_process = self.next_process.max(row.id + 1);
            self.processes.insert(row.id, Entry { row, start: 0, exit: None, nt_path: None, refs: 0 });
        }
        if let Some(c) = saved.connections.first() { self.connections.first = c.id; }
        if let Some(l) = saved.lookups.first() { self.lookups.first = l.id; }
        self.connections.rows = saved.connections.into();
        self.lookups.rows = saved.lookups.into();
        self.listeners = saved.listeners;
        self.bookmarks = saved.bookmarks.into_iter().map(|b| ((b.kind, b.row), b)).collect();
        self.request_all();
        self.set_unsaved(false);
    }

    /// Mark a row, change its note, or remove the mark with `None`.
    pub fn set_bookmark(&mut self, kind: RowKind, row: RowId, note: Option<String>) -> Result<(), String> {
        let key = (kind, row);
        match note {
            None => { self.bookmarks.remove(&key); }
            Some(note) => {
                let exists = match kind {
                    RowKind::Connection => self.connections.get(row).is_some(),
                    RowKind::Lookup => self.lookups.get(row).is_some(),
                };
                if !exists { return Err("This row was removed to limit memory use.".into()); }
                let note: String = note.trim().chars().take(LONGEST_NOTE).collect();
                if let Some(b) = self.bookmarks.get_mut(&key) {
                    b.note = note;
                } else if self.bookmarks.len() < MOST_BOOKMARKS {
                    self.bookmarks.insert(key, Bookmark { kind, row, note, time: now_unix_ms() });
                } else {
                    return Err(format!("There can be at most {MOST_BOOKMARKS} bookmarks."));
                }
            }
        }
        self.bookmarks_changed = true;
        self.changed = true;
        Ok(())
    }

    /// The marked row had to go.
    pub(super) fn drop_bookmark(&mut self, kind: RowKind, row: RowId) {
        self.bookmarks_changed |= self.bookmarks.remove(&(kind, row)).is_some();
    }
}
