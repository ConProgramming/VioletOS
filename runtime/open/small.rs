//! A sorted table for a handful of rows with text keys: a BTreeMap's order and
//! calls in a fraction of its code. The compiler makes a new copy of BTreeMap
//! (about 4 KB) for every type kept in one. Insert and remove move the rows
//! after theirs, so a table that can grow to thousands (fs.rs) stays a BTreeMap.
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Debug)]
pub struct Small<V> {
    rows: Vec<(String, V)>,
}
impl<V> Default for Small<V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<V> Small<V> {
    pub const fn new() -> Self {
        Small { rows: Vec::new() }
    }
    /// Where `key` is, or where it would go.
    fn find(&self, key: &str) -> Result<usize, usize> {
        self.rows.binary_search_by(|(k, _)| k.as_str().cmp(key))
    }
    pub fn get(&self, key: &str) -> Option<&V> {
        self.find(key).ok().map(|i| &self.rows[i].1)
    }
    pub fn contains_key(&self, key: &str) -> bool {
        self.find(key).is_ok()
    }
    /// The value `key` had.
    pub fn insert(&mut self, key: String, value: V) -> Option<V> {
        match self.find(&key) {
            Ok(i) => Some(core::mem::replace(&mut self.rows[i].1, value)),
            Err(i) => {
                self.rows.insert(i, (key, value));
                None
            }
        }
    }
    pub fn remove(&mut self, key: &str) -> Option<V> {
        self.find(key).ok().map(|i| self.rows.remove(i).1)
    }
    pub fn clear(&mut self) {
        self.rows.clear();
    }
    pub fn len(&self) -> usize {
        self.rows.len()
    }
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
    pub fn iter(&self) -> impl Iterator<Item = (&String, &V)> {
        self.rows.iter().map(|(k, v)| (k, v))
    }
    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.rows.iter().map(|(k, _)| k)
    }
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.rows.iter().map(|(_, v)| v)
    }
    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.rows.iter_mut().map(|(_, v)| v)
    }
}
impl<V> core::ops::Index<&str> for Small<V> {
    type Output = V;
    fn index(&self, key: &str) -> &V {
        self.get(key).expect("no such row")
    }
}
