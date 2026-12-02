//! Per-Context registry of handle Names, auth values, and flush ownership.

use std::collections::BTreeMap;

use crate::command::structures::{Auth, Name, NvPublic};

/// What the Context knows about one handle.
#[derive(Default, Clone)]
pub(crate) struct HandleEntry {
    /// Name used for cpHash / rpHash, when known.
    pub name: Option<Name>,
    /// authValue (trailing zeros stripped) used for password / HMAC auth.
    pub auth: Auth,
    /// Flush on `Context` drop (created and owned by this Context).
    pub flush: bool,
    /// Cached NV public area, so Name refreshes after WRITTEN / lock changes.
    pub nv_public: Option<NvPublic>,
}

#[derive(Default)]
pub(crate) struct HandleRegistry {
    entries: BTreeMap<u32, HandleEntry>,
}

impl HandleRegistry {
    /// Get or create the entry for `handle`; `flush` is sticky once set.
    pub fn register(&mut self, handle: u32, flush: bool) -> &mut HandleEntry {
        let e = self.entries.entry(handle).or_default();
        e.flush |= flush;
        e
    }

    pub fn get(&self, handle: u32) -> Option<&HandleEntry> {
        self.entries.get(&handle)
    }

    pub fn get_mut(&mut self, handle: u32) -> Option<&mut HandleEntry> {
        self.entries.get_mut(&handle)
    }

    pub fn remove(&mut self, handle: u32) -> Option<HandleEntry> {
        self.entries.remove(&handle)
    }

    /// Tracked NV indexes with a cached public area.
    pub fn nv_indexes(&self) -> impl Iterator<Item = (u32, &NvPublic)> {
        self.entries
            .iter()
            .filter_map(|(h, e)| e.nv_public.as_ref().map(|p| (*h, p)))
    }

    /// Handles to flush on drop.
    pub fn owned(&self) -> Vec<u32> {
        self.entries
            .iter()
            .filter(|(_, e)| e.flush)
            .map(|(h, _)| *h)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_and_remove() {
        let mut m = HandleRegistry::default();
        m.register(0x8000_0000, true);
        m.register(0x8000_0000, false);
        m.register(0x0150_0000, false).name = Some(Name::try_from(vec![0, 0x0B]).unwrap());
        assert_eq!(m.owned(), vec![0x8000_0000]);
        assert!(m.get(0x0150_0000).unwrap().name.is_some());
        m.get_mut(0x0150_0000).unwrap().flush = true;
        assert_eq!(m.owned().len(), 2);
        assert!(m.remove(0x8000_0000).is_some());
        assert!(m.get(0x8000_0000).is_none());
    }
}
