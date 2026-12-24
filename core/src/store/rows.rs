//! A bounded list of rows, oldest first.

use std::collections::{HashSet, VecDeque};

use crate::types::RowId;

/// Rows with consecutive ids. Ids are never reused, even after `clear`.
pub(super) struct Rows<T> {
    pub(super) rows: VecDeque<T>,
    pub(super) first: RowId,
    max: usize,
    dirty: HashSet<RowId>,
    /// Since the capture was saved.
    pub(super) changed: bool,
}

impl<T: Clone> Rows<T> {
    pub(super) fn new(max: usize) -> Self {
        Self { rows: VecDeque::new(), first: 1, max: max.max(1), dirty: HashSet::new(), changed: false }
    }
    fn index(&self, id: RowId) -> Option<usize> {
        id.checked_sub(self.first).map(|i| i as usize).filter(|i| *i < self.rows.len())
    }
    pub(super) fn get(&self, id: RowId) -> Option<&T> { self.rows.get(self.index(id)?) }
    /// Marks the row as changed.
    pub(super) fn edit(&mut self, id: RowId) -> Option<&mut T> {
        let i = self.index(id)?;
        self.dirty.insert(id);
        self.changed = true;
        self.rows.get_mut(i)
    }
    pub(super) fn next_id(&self) -> RowId { self.first + self.rows.len() as u64 }
    /// Returns the oldest row if it had to go.
    pub(super) fn push(&mut self, row: T) -> Option<T> {
        self.dirty.insert(self.next_id());
        self.changed = true;
        self.rows.push_back(row);
        if self.rows.len() <= self.max { return None; }
        self.dirty.remove(&self.first);
        self.first += 1;
        self.rows.pop_front()
    }
    pub(super) fn clear(&mut self) {
        self.first = self.next_id();
        self.rows.clear();
        self.dirty.clear();
    }
    pub(super) fn mark_all(&mut self) { self.dirty.extend(self.first..self.first + self.rows.len() as u64); }
    pub(super) fn take_dirty(&mut self) -> Vec<T> {
        let mut ids: Vec<_> = self.dirty.drain().collect();
        ids.sort_unstable();
        ids.into_iter().filter_map(|id| self.get(id).cloned()).collect()
    }
}
