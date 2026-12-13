//! NSIS wizard page structure (`struct page`), `PF_*` flags, and `PWP_*` window procs.

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use super::cursor::{CursorReader, CursorWriter};
use super::error::FormatError;

/// Serialized byte size of a single `Page` entry (16 `i32`s = 64 bytes).
pub const PAGE_SIZE: usize = 64;

// Page window proc IDs (`PWP_*` in `Source/exehead/fileform.h`, standard NSIS v3.12).
pub const PWP_LICENSE: i32 = 0;
pub const PWP_SELCOM: i32 = 1;
pub const PWP_DIR: i32 = 2;
pub const PWP_INSTFILES: i32 = 3;
pub const PWP_UNINST: i32 = 4;
pub const PWP_COMPLETED: i32 = 5;
pub const PWP_CUSTOM: i32 = 6;

/// Strongly-typed NSIS page window proc identifier (`PWP_*`).
#[repr(i32)]
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum PageWndProc {
    License = PWP_LICENSE,
    SelCom = PWP_SELCOM,
    Dir = PWP_DIR,
    InstFiles = PWP_INSTFILES,
    Uninst = PWP_UNINST,
    Completed = PWP_COMPLETED,
    Custom = PWP_CUSTOM,
}

impl PageWndProc {
    /// Converts a raw `i32` (`PWP_*`) to `PageWndProc`.
    pub const fn from_i32(value: i32) -> Option<Self> {
        match value {
            PWP_LICENSE => Some(Self::License),
            PWP_SELCOM => Some(Self::SelCom),
            PWP_DIR => Some(Self::Dir),
            PWP_INSTFILES => Some(Self::InstFiles),
            PWP_UNINST => Some(Self::Uninst),
            PWP_COMPLETED => Some(Self::Completed),
            PWP_CUSTOM => Some(Self::Custom),
            _ => None,
        }
    }

    /// Returns the raw `i32` discriminant.
    pub const fn to_i32(self) -> i32 {
        self as i32
    }
}

// Page flags (`PF_*` in `Source/exehead/fileform.h`).
pub const PF_LICENSE_SELECTED: u32 = 1;
pub const PF_NEXT_ENABLE: u32 = 2;
pub const PF_CANCEL_ENABLE: u32 = 4;
pub const PF_BACK_SHOW: u32 = 8; // Must match SW_SHOWNA
pub const PF_LICENSE_STREAM: u32 = 16;
pub const PF_LICENSE_FORCE_SELECTION: u32 = 32;
pub const PF_LICENSE_NO_FORCE_SELECTION: u32 = 64;
pub const PF_NO_NEXT_FOCUS: u32 = 128;
pub const PF_BACK_ENABLE: u32 = 256;
pub const PF_PAGE_EX: u32 = 512;
pub const PF_DIR_NO_BTN_DISABLE: u32 = 1024;

/// Exact binary match to `struct page` in `Source/exehead/fileform.h` (64 bytes on disk).
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct Page {
    /// Dialog resource ID (`-1` for `PWP_COMPLETED` or `PWP_CUSTOM`).
    pub dlg_id: i32,
    /// Built-in page window proc (`PWP_*`).
    pub wndproc_id: i32,
    /// Entry index of the pre-create callback (or custom show callback), `-1` if unset.
    pub prefunc: i32,
    /// Entry index of the show callback, `-1` if unset.
    pub showfunc: i32,
    /// Entry index of the leave callback, `-1` if unset.
    pub leavefunc: i32,
    /// Page behavior flags (`PF_*`).
    pub flags: u32,
    /// Caption string offset / negative langstring index.
    pub caption: i32,
    /// Back button text string offset / negative langstring index.
    pub back: i32,
    /// Next button text string offset / negative langstring index.
    pub next: i32,
    /// Alternate "click next" text string offset / negative langstring index.
    pub clicknext: i32,
    /// Cancel button text string offset / negative langstring index.
    pub cancel: i32,
    /// Page-specific parameters (5 `i32`s).
    pub parms: [i32; 5],
}

impl Default for Page {
    fn default() -> Self {
        Self {
            dlg_id: 0,
            wndproc_id: 0,
            prefunc: -1,
            showfunc: -1,
            leavefunc: -1,
            flags: 0,
            caption: 0,
            back: 0,
            next: 0,
            clicknext: 0,
            cancel: 0,
            parms: [0; 5],
        }
    }
}

impl Page {
    /// Returns the typed `PageWndProc` if `wndproc_id` is a known `PWP_*` value.
    pub const fn wndproc(&self) -> Option<PageWndProc> {
        PageWndProc::from_i32(self.wndproc_id)
    }

    /// Serializes `Page` into 64 little-endian bytes matching `page_writer::write`.
    pub fn to_le_bytes(&self) -> [u8; PAGE_SIZE] {
        let mut out = [0u8; PAGE_SIZE];
        let mut w = CursorWriter::new(&mut out);
        w.write_i32(self.dlg_id);
        w.write_i32(self.wndproc_id);
        w.write_i32(self.prefunc);
        w.write_i32(self.showfunc);
        w.write_i32(self.leavefunc);
        w.write_u32(self.flags);
        w.write_i32(self.caption);
        w.write_i32(self.back);
        w.write_i32(self.next);
        w.write_i32(self.clicknext);
        w.write_i32(self.cancel);
        w.write_i32_slice(&self.parms);
        debug_assert_eq!(w.position(), PAGE_SIZE);
        out
    }

    /// Deserializes `Page` from at least 64 little-endian bytes.
    pub fn from_le_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut r = CursorReader::new(bytes, PAGE_SIZE)?;
        Ok(Self {
            dlg_id: r.read_i32(),
            wndproc_id: r.read_i32(),
            prefunc: r.read_i32(),
            showfunc: r.read_i32(),
            leavefunc: r.read_i32(),
            flags: r.read_u32(),
            caption: r.read_i32(),
            back: r.read_i32(),
            next: r.read_i32(),
            clicknext: r.read_i32(),
            cancel: r.read_i32(),
            parms: r.read_i32_array::<5>(),
        })
    }
}
