//! Thread-safe, weight-bounded LRU cache. The disk is opened read-only, so cached values never go stale; the bound only
//! limits memory use.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::sync::Mutex;

struct Inner<K, V> {
    map: HashMap<K, (V, u64, u64)>, // value, weight, tick
    order: BTreeMap<u64, K>,        // tick → key, oldest first
    tick: u64,
    total: u64,
}

pub struct LruCache<K, V> {
    inner: Mutex<Inner<K, V>>,
    capacity: u64,
    weight: fn(&V) -> u64,
}

impl<K: Eq + Hash + Clone, V: Clone> LruCache<K, V> {
    /// `capacity`: total weight bound (entry count when every weight is 1).
    pub fn new(capacity: u64) -> Self {
        Self::with_weight(capacity, |_| 1)
    }

    pub fn with_weight(capacity: u64, weight: fn(&V) -> u64) -> Self {
        Self {
            inner: Mutex::new(Inner { map: HashMap::new(), order: BTreeMap::new(), tick: 0, total: 0 }),
            capacity,
            weight,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner<K, V>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn len(&self) -> usize {
        self.lock().map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self, key: &K) -> Option<V> {
        let mut g = self.lock();
        let inner = &mut *g;
        inner.tick += 1;
        let tick = inner.tick;
        let (v, _, t) = inner.map.get_mut(key)?;
        let old = std::mem::replace(t, tick);
        let v = v.clone();
        if let Some(k) = inner.order.remove(&old) {
            inner.order.insert(tick, k);
        }
        Some(v)
    }

    pub fn add(&self, key: K, value: V) {
        let w = (self.weight)(&value).max(1);
        if w > self.capacity {
            return; // a value larger than the whole bound is not cached
        }
        let mut g = self.lock();
        let inner = &mut *g;
        if inner.map.contains_key(&key) {
            return;
        }
        inner.tick += 1;
        let tick = inner.tick;
        inner.order.insert(tick, key.clone());
        inner.map.insert(key, (value, w, tick));
        inner.total += w;
        while inner.total > self.capacity {
            let Some((_, k)) = inner.order.pop_first() else { break };
            if let Some((_, w, _)) = inner.map.remove(&k) {
                inner.total -= w;
            }
        }
    }

    /// Drops an entry (used only by the write session's view: cache of changed records).
    pub fn remove(&self, key: &K) {
        let mut g = self.lock();
        if let Some((_, w, t)) = g.map.remove(key) {
            g.order.remove(&t);
            g.total -= w;
        }
    }

    pub fn clear(&self) {
        let mut g = self.lock();
        g.map.clear();
        g.order.clear();
        g.total = 0;
    }

    /// Produces and adds the value when missing. The factory runs outside the lock (the same key may be produced twice;
    /// harmless).
    pub fn get_or_add<E>(&self, key: K, factory: impl FnOnce(&K) -> Result<V, E>) -> Result<V, E> {
        if let Some(v) = self.get(&key) {
            return Ok(v);
        }
        let v = factory(&key)?;
        self.add(key, v.clone());
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evicts_least_recent() {
        let c = LruCache::new(2);
        c.add(1, "a");
        c.add(2, "b");
        assert_eq!(c.get(&1), Some("a"));
        c.add(3, "c");
        assert_eq!(c.get(&2), None);
        assert_eq!(c.get(&1), Some("a"));
        assert_eq!(c.get(&3), Some("c"));
        c.remove(&1);
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn weight_bound() {
        let c: LruCache<u32, Vec<u8>> = LruCache::with_weight(10, |v| v.len() as u64);
        c.add(1, vec![0; 11]);
        assert!(c.is_empty());
        c.add(2, vec![0; 6]);
        c.add(3, vec![0; 6]);
        assert_eq!(c.len(), 1);
        assert!(c.get(&3).is_some());
    }
}
