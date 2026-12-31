//! Case-insensitive preprocessor symbol table ([`DefineMap`]) with O(1) fast slots
//! for hot dynamic predefines (`__LINE__`, `__FILE__`, `__MACRO__`, scope symbols).

use std::fmt::Write as _;

use indexmap::IndexMap;

use crate::ascii_ci::{AsciiCi, AsciiCiRef};
use crate::error::{NsiError, Result, SourceSpan};

use super::MAX_DEFINE_STORAGE_BYTES;

/// Dedicated O(1) slots for hot built-in predefines so per-line/file/macro/scope
/// updates never mutate or shift the underlying `IndexMap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
enum FastSlot {
    Line = 0,
    File = 1,
    FileDir = 2,
    Timestamp = 3,
    Macro = 4,
    Global = 5,
    Section = 6,
    Function = 7,
    PageEx = 8,
    Uninstall = 9,
}

impl FastSlot {
    const COUNT: usize = 10;
    const NAMES: [&'static str; Self::COUNT] = [
        "__LINE__",
        "__FILE__",
        "__FILEDIR__",
        "__TIMESTAMP__",
        "__MACRO__",
        "__GLOBAL__",
        "__SECTION__",
        "__FUNCTION__",
        "__PAGEEX__",
        "__UNINSTALL__",
    ];

    #[inline]
    fn from_name(name: &str) -> Option<Self> {
        let b = name.as_bytes();
        if b.len() < 8
            || b[0] != b'_'
            || b[1] != b'_'
            || b[b.len() - 2] != b'_'
            || b[b.len() - 1] != b'_'
        {
            return None;
        }
        if name.eq_ignore_ascii_case("__LINE__") {
            Some(Self::Line)
        } else if name.eq_ignore_ascii_case("__FILE__") {
            Some(Self::File)
        } else if name.eq_ignore_ascii_case("__FILEDIR__") {
            Some(Self::FileDir)
        } else if name.eq_ignore_ascii_case("__TIMESTAMP__") {
            Some(Self::Timestamp)
        } else if name.eq_ignore_ascii_case("__MACRO__") {
            Some(Self::Macro)
        } else if name.eq_ignore_ascii_case("__GLOBAL__") {
            Some(Self::Global)
        } else if name.eq_ignore_ascii_case("__SECTION__") {
            Some(Self::Section)
        } else if name.eq_ignore_ascii_case("__FUNCTION__") {
            Some(Self::Function)
        } else if name.eq_ignore_ascii_case("__PAGEEX__") {
            Some(Self::PageEx)
        } else if name.eq_ignore_ascii_case("__UNINSTALL__") {
            Some(Self::Uninstall)
        } else {
            None
        }
    }
}

/// Case-insensitive symbol definition table (`DefineList` port) with zero-allocation lookups
/// and O(1) fast-path slots for hot dynamic predefines (`__LINE__`, `__FILE__`, `__MACRO__`, etc.).
#[derive(Debug, Clone, Default)]
pub struct DefineMap {
    /// Keyed by case-insensitive `AsciiCi` (preserving original symbol casing) -> value.
    inner: IndexMap<AsciiCi, String>,
    /// O(1) direct storage for hot dynamic predefines.
    fast: [Option<String>; FastSlot::COUNT],
    /// Cumulative stored bytes across `inner` keys/values (for OOM protection).
    total_bytes: usize,
}

impl DefineMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Current cumulative stored bytes across user-defined symbols.
    #[inline]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Look up symbol value (case-insensitive, zero allocation, O(1)).
    pub fn get(&self, name: &str) -> Option<&str> {
        if let Some(slot) = FastSlot::from_name(name) {
            return self.fast[slot as usize].as_deref();
        }
        self.inner.get(&AsciiCiRef(name)).map(String::as_str)
    }

    /// Returns `true` if `name` is defined (case-insensitive, zero allocation, O(1)).
    pub fn contains(&self, name: &str) -> bool {
        if let Some(slot) = FastSlot::from_name(name) {
            return self.fast[slot as usize].is_some();
        }
        self.inner.contains_key(&AsciiCiRef(name))
    }

    /// Add a symbol only if not already defined. Returns `true` if added, `false` if already exists.
    pub fn add(&mut self, name: impl Into<String>, value: impl Into<String>) -> bool {
        let name = name.into();
        if let Some(slot) = FastSlot::from_name(&name) {
            let entry = &mut self.fast[slot as usize];
            if entry.is_some() {
                return false;
            }
            *entry = Some(value.into());
            return true;
        }
        if self.inner.contains_key(&AsciiCiRef(&name)) {
            return false;
        }
        let value = value.into();
        self.total_bytes = self
            .total_bytes
            .saturating_add(name.len())
            .saturating_add(value.len());
        self.inner.insert(AsciiCi::new(name), value);
        true
    }

    /// Set or replace a symbol unconditionally.
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        let value = value.into();
        if let Some(slot) = FastSlot::from_name(&name) {
            self.fast[slot as usize] = Some(value);
            return;
        }
        if let Some(slot) = self.inner.get_mut(&AsciiCiRef(&name)) {
            self.total_bytes = self
                .total_bytes
                .saturating_sub(slot.len())
                .saturating_add(value.len());
            *slot = value;
        } else {
            self.total_bytes = self
                .total_bytes
                .saturating_add(name.len())
                .saturating_add(value.len());
            self.inner.insert(AsciiCi::new(name), value);
        }
    }

    /// Check whether setting `name` to `value` would stay within [`MAX_DEFINE_STORAGE_BYTES`],
    /// and apply it if so.
    pub(crate) fn try_set(
        &mut self,
        name: impl Into<String>,
        value: impl Into<String>,
        span: &SourceSpan,
    ) -> Result<()> {
        let name = name.into();
        let value = value.into();
        if FastSlot::from_name(&name).is_none() {
            let projected = if let Some(existing) = self.inner.get(&AsciiCiRef(&name)) {
                self.total_bytes
                    .saturating_sub(existing.len())
                    .saturating_add(value.len())
            } else {
                self.total_bytes
                    .saturating_add(name.len())
                    .saturating_add(value.len())
            };
            if projected > MAX_DEFINE_STORAGE_BYTES {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!(
                        "preprocessor symbol table exceeded maximum storage budget ({MAX_DEFINE_STORAGE_BYTES} bytes)"
                    ),
                ));
            }
        }
        self.set(name, value);
        Ok(())
    }

    /// Check whether adding `name` with `value` stays within [`MAX_DEFINE_STORAGE_BYTES`].
    /// Returns `Ok(true)` if added, `Ok(false)` if already defined, `Err` if budget exceeded.
    pub(crate) fn try_add(
        &mut self,
        name: impl Into<String>,
        value: impl Into<String>,
        span: &SourceSpan,
    ) -> Result<bool> {
        let name = name.into();
        if self.contains(&name) {
            return Ok(false);
        }
        let value = value.into();
        if FastSlot::from_name(&name).is_none() {
            let projected = self
                .total_bytes
                .saturating_add(name.len())
                .saturating_add(value.len());
            if projected > MAX_DEFINE_STORAGE_BYTES {
                return Err(NsiError::preproc(
                    span.clone(),
                    format!(
                        "preprocessor symbol table exceeded maximum storage budget ({MAX_DEFINE_STORAGE_BYTES} bytes)"
                    ),
                ));
            }
        }
        Ok(self.add(name, value))
    }

    /// Remove a symbol if present in O(1). Returns `true` if it existed.
    pub fn remove(&mut self, name: &str) -> bool {
        if let Some(slot) = FastSlot::from_name(name) {
            return self.fast[slot as usize].take().is_some();
        }
        if let Some((k, v)) = self.inner.swap_remove_entry(&AsciiCiRef(name)) {
            self.total_bytes = self
                .total_bytes
                .saturating_sub(k.as_str().len().saturating_add(v.len()));
            true
        } else {
            false
        }
    }

    /// Update `__LINE__` in-place in O(1), reusing its string buffer without mutating `IndexMap`.
    pub(crate) fn set_line_in_place(&mut self, prefix: Option<&str>, line: usize) {
        let slot = &mut self.fast[FastSlot::Line as usize];
        let buf = slot.get_or_insert_with(|| String::with_capacity(16));
        buf.clear();
        match prefix {
            Some(prev) => {
                let _ = write!(buf, "{prev}.{line}");
            }
            None => {
                let _ = write!(buf, "{line}");
            }
        }
    }

    /// Snapshot the current `__LINE__` value (for saving once per file/macro stream).
    pub(crate) fn snapshot_line(&self) -> Option<String> {
        self.fast[FastSlot::Line as usize].clone()
    }

    /// Restore `__LINE__` in O(1) without touching `IndexMap`.
    pub(crate) fn restore_line(&mut self, prev: Option<String>) {
        self.fast[FastSlot::Line as usize] = prev;
    }

    /// Iterate over `(name, value)` pairs, including active built-in fast-slot symbols.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        let fast_iter = self.fast.iter().enumerate().filter_map(|(idx, val)| {
            val.as_deref().map(|v| (FastSlot::NAMES[idx], v))
        });
        self.inner
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .chain(fast_iter)
    }
}
