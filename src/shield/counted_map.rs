//! A concurrent map that keeps its own entry count.
//!
//! The rate-limit maps compare their size with a cap or a high-water mark on
//! the request path, and `scc::HashMap::len` scans every bucket. The count is
//! kept beside the map instead and is exact as long as entries are added and
//! removed only through these methods (an `OccupiedEntry` is used to read and
//! update a value, never to remove it).

use std::fmt;
use std::hash::Hash;
use std::sync::atomic::{AtomicUsize, Ordering};

use scc::hash_map::{Entry, OccupiedEntry, VacantEntry};
use scc::{Equivalent, HashMap};

/// A concurrent map with an O(1) [`len`](Self::len).
pub(crate) struct CountedMap<K, V> {
    map: HashMap<K, V>,
    /// Entries in `map`. Changed only while the bucket of the entry is locked
    /// (or, for `retain`, after its pass), so it never goes below zero.
    len: AtomicUsize,
}

/// A key's place in a [`CountedMap`], holding its bucket lock.
pub(crate) enum MapEntry<'a, K: Eq + Hash, V> {
    Occupied(OccupiedEntry<'a, K, V>),
    Vacant(VacantSlot<'a, K, V>),
}

/// A key not in the map; [`insert`](Self::insert) adds it and counts it.
pub(crate) struct VacantSlot<'a, K: Eq + Hash, V> {
    entry: VacantEntry<'a, K, V>,
    len: &'a AtomicUsize,
}

impl<'a, K: Eq + Hash, V> VacantSlot<'a, K, V> {
    /// Store `value` for the key, returning the new entry.
    pub(crate) fn insert(self, value: V) -> OccupiedEntry<'a, K, V> {
        self.len.fetch_add(1, Ordering::Relaxed);
        self.entry.insert_entry(value)
    }
}

impl<K: Eq + Hash, V> CountedMap<K, V> {
    pub(crate) fn new() -> Self {
        Self {
            map: HashMap::new(),
            len: AtomicUsize::new(0),
        }
    }

    /// Number of entries.
    pub(crate) fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }

    /// The entry for `key`, locked for reading and updating its value.
    pub(crate) fn get<Q>(&self, key: &Q) -> Option<OccupiedEntry<'_, K, V>>
    where
        Q: Equivalent<K> + Hash + ?Sized,
    {
        self.map.get_sync(key)
    }

    /// The place of `key`, occupied or not, locked until the result is dropped.
    pub(crate) fn entry(&self, key: K) -> MapEntry<'_, K, V> {
        match self.map.entry_sync(key) {
            Entry::Occupied(o) => MapEntry::Occupied(o),
            Entry::Vacant(entry) => MapEntry::Vacant(VacantSlot {
                entry,
                len: &self.len,
            }),
        }
    }

    /// Remove `key`, returning its value.
    pub(crate) fn remove<Q>(&self, key: &Q) -> Option<V>
    where
        Q: Equivalent<K> + Hash + ?Sized,
    {
        let (_, value) = self.map.remove_sync(key)?;
        self.len.fetch_sub(1, Ordering::Relaxed);
        Some(value)
    }

    /// Keep only the entries `keep` accepts.
    pub(crate) fn retain(&self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        let mut removed = 0usize;
        self.map.retain_sync(|key, value| {
            let kept = keep(key, value);
            removed += usize::from(!kept);
            kept
        });
        self.len.fetch_sub(removed, Ordering::Relaxed);
    }

    /// Call `f` on every entry.
    pub(crate) fn for_each(&self, mut f: impl FnMut(&K, &V)) {
        self.map.iter_sync(|key, value| {
            f(key, value);
            true
        });
    }

    /// Store `value` for `key`, replacing any value it had.
    #[cfg(test)]
    pub(crate) fn upsert(&self, key: K, value: V) {
        match self.entry(key) {
            MapEntry::Occupied(mut o) => {
                o.insert(value);
            }
            MapEntry::Vacant(v) => {
                v.insert(value);
            }
        }
    }
}

impl<K: Eq + Hash + fmt::Debug, V: fmt::Debug> fmt::Debug for CountedMap<K, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CountedMap")
            .field("len", &self.len())
            .field("map", &self.map)
            .finish()
    }
}

#[cfg(test)]
mod tests;
