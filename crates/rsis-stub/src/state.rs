//! Central runtime state container (`StubState`) for the modern `RSISPAK` v1 Win32 stub.
//!
//! All active runtime callbacks (Win32 `DialogProc` / `WndProc`, `install_thread_proc`,
//! `nsDialogs`, `StartMenu`, and `NativeCustom` handlers) receive a shared `&StubState` —
//! NEVER an aliasing `&mut StubState`.
//!
//! Synchronization model (strict partial lock order: `ui_state` -> `vm_state` -> `upgrade_state`;
//! leaf locks `container`, `ctl_colors`, `nsdialogs`, `startmenu`, `active_workers` are never held
//! across Win32 UI/messaging calls or nested with other domain locks):
//! - Read-only manifest & metadata (`manifest`, `overlay_flags`, `is_uninstaller`, `hinstance`,
//!   `os_info`, `real_cmds`) are finalized before `ActiveStateGuard::install_arc`.
//! - Cross-thread UI handles, progress counters, and flags (`hwnd_*`, `hicon`, `ui_dlg_visible`,
//!   `quit_flag`, `progress_bar_*`, `last_progress_scaled`) use lock-free atomics.
//! - Dedicated `container: Win32Mutex<Option<ContainerReader>>` serializes concurrent worker and
//!   GUI extractions cleanly instead of returning `None`.
//! - Dedicated `ctl_colors: Win32Mutex<CtlColorsTable>` eliminates unlocked `*mut RuntimeCtlColors`
//!   aliasing and `UnsafeCell`.

use std::ffi::c_void;
use std::ops::{Deref, DerefMut};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;

use rsis_core::common::{
    CtlColorsSpec, CustomControlKind, ExecFlagId, OverwriteMode, RegView, REGROOTVIEW32,
    REGROOTVIEW64,
};
use rsis_core::identity::BinarySignatureState;
use rsis_core::pak::FLAG_UNINSTALLER;
use rsis_core::vm::{
    BuiltinId, ManifestSection, RsisInstallReceipt, RsisManifest, StringTemplate, TemplatePart,
    UiBackdrop, UiCornerPreference, UiStringId, DEFAULT_BRANDING_VERSION,
};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HMODULE, HWND, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Graphics::Gdi::{DeleteObject, HBITMAP, HBRUSH, HFONT};
use windows_sys::Win32::Storage::FileSystem::FindClose;
use windows_sys::Win32::System::Threading::{GetCurrentThreadId, WaitForSingleObject};
use windows_sys::Win32::UI::Controls::{HIMAGELIST, HTREEITEM};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DestroyCursor, DestroyIcon, DestroyWindow, DispatchMessageW, MsgWaitForMultipleObjects,
    PeekMessageW, TranslateMessage, HCURSOR, HICON, MSG, PM_REMOVE, QS_ALLINPUT, WNDPROC,
};

use crate::container::{ContainerReader, ImageSource, LoadedContainer, SolidVerifyCtx};
use crate::nsdialogs::NsDialogsState;
use crate::resource_ids::MSG_GENERIC_ERROR;
use crate::startmenu::StartMenuState;
use crate::tchar::{i64tostr, iptrtostr, replace_all_str, str_contains_sub, strtoi64};
use crate::win32_util::{
    resolve_known_folder_id, OsInfo, Win32Mutex, Win32MutexGuard, DEL_DIR, DEL_REBOOT, DEL_RECURSE,
};

// Built-in global slot indices (`0..32`) matching `rsis::ir::variable`.
pub const INST_0: u16 = 0;
pub const INST_CMDLINE: u16 = 20;
pub const INST_INSTDIR: u16 = 21;
pub const INST_OUTDIR: u16 = 22;
pub const INST_EXEDIR: u16 = 23;
pub const INST_LANG: u16 = 24;
pub const INST_TEMP: u16 = 25;
pub const INST_PLUGINSDIR: u16 = 26;
pub const INST_EXEPATH: u16 = 27;
pub const INST_EXEFILE: u16 = 28;
pub const INST_HWNDPARENT: u16 = 29;
pub const INST_CLICK: u16 = 30;
pub const INST_OUTDIR_ORIG: u16 = 31;
pub const INST_BASE_VARS_NUM: usize = 32;

/// Recursion depth guard for nested `TemplatePart::LangStr` evaluation.
const MAX_TEMPLATE_DEPTH: usize = 16;

/// Pure-Rust runtime execution flags (replacing legacy C `exec_flags_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecFlags {
    pub autoclose: i32,
    pub all_user_var: i32,
    pub exec_error: i32,
    pub abort: i32,
    pub exec_reboot: i32,
    pub reboot_called: i32,
    pub cur_insttype: i32,
    pub silent: i32,
    pub instdir_error: i32,
    pub rtl: i32,
    pub errlvl: i32,
    pub alter_reg_view: i32,
    pub status_update: i32,
    pub skip_files: i32,
    pub overwrite_mode: OverwriteMode,
}

impl Default for ExecFlags {
    fn default() -> Self {
        Self {
            autoclose: 0,
            all_user_var: 0,
            exec_error: 0,
            abort: 0,
            exec_reboot: 0,
            reboot_called: 0,
            cur_insttype: 0,
            silent: 0,
            instdir_error: 0,
            rtl: 0,
            errlvl: -1,
            alter_reg_view: RegView::Default.to_u8() as i32,
            status_update: 0,
            skip_files: 1,
            overwrite_mode: OverwriteMode::On,
        }
    }
}

impl ExecFlags {
    pub fn get_field(&self, id: ExecFlagId) -> i32 {
        match id {
            ExecFlagId::AutoClose => self.autoclose,
            ExecFlagId::AllUserVar => self.all_user_var,
            ExecFlagId::ExecError => self.exec_error,
            ExecFlagId::Abort => self.abort,
            ExecFlagId::ExecReboot => self.exec_reboot,
            ExecFlagId::RebootCalled => self.reboot_called,
            ExecFlagId::CurInstType => self.cur_insttype,
            ExecFlagId::Silent => self.silent,
            ExecFlagId::InstDirError => self.instdir_error,
            ExecFlagId::Rtl => self.rtl,
            ExecFlagId::ErrLvl => self.errlvl,
            ExecFlagId::AlterRegView => self.alter_reg_view,
            ExecFlagId::StatusUpdate => self.status_update,
            ExecFlagId::SkipFiles => self.skip_files,
        }
    }

    pub fn set_field(&mut self, id: ExecFlagId, val: i32) {
        match id {
            ExecFlagId::AutoClose => self.autoclose = val,
            ExecFlagId::AllUserVar => self.all_user_var = val,
            ExecFlagId::ExecError => self.exec_error = val,
            ExecFlagId::Abort => self.abort = val,
            ExecFlagId::ExecReboot => self.exec_reboot = val,
            ExecFlagId::RebootCalled => self.reboot_called = val,
            ExecFlagId::CurInstType => self.cur_insttype = val,
            ExecFlagId::Silent => self.silent = val,
            ExecFlagId::InstDirError => self.instdir_error = val,
            ExecFlagId::Rtl => self.rtl = val,
            ExecFlagId::ErrLvl => self.errlvl = val,
            ExecFlagId::AlterRegView => self.alter_reg_view = val,
            ExecFlagId::StatusUpdate => self.status_update = val,
            ExecFlagId::SkipFiles => self.skip_files = val,
        }
    }

    /// Converts `alter_reg_view` (`RegView` discriminant, `REGROOTVIEW32`/`64`, or raw
    /// `KEY_WOW64_*` bits) into Win32 `KEY_WOW64_32KEY` (`0x200`) / `KEY_WOW64_64KEY` (`0x100`) / `0` SAM bits.
    pub fn reg_view_sam_bits(&self) -> i32 {
        match self.alter_reg_view {
            0 => 0,     // RegView::Default
            1 => 0x200, // RegView::View32 -> KEY_WOW64_32KEY
            2 => 0x100, // RegView::View64 -> KEY_WOW64_64KEY
            0x100 => 0x100,
            0x200 => 0x200,
            32 => 0x200,
            64 => 0x100,
            v if v == REGROOTVIEW32 as i32 => 0x200,
            v if v == REGROOTVIEW64 as i32 => 0x100,
            _ => 0,
        }
    }
}

/// Compact linear-scan associative table backed by `Vec<(K, V)>` for small handle/control maps
/// (eliminates heavy `BTreeMap` monomorphization bloat in the stub binary).
#[derive(Clone)]
pub struct SmallMap<K, V>(Vec<(K, V)>);

impl<K, V> Default for SmallMap<K, V> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<K: Copy + PartialEq, V> SmallMap<K, V> {
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    pub fn get(&self, key: K) -> Option<&V> {
        for (k, v) in &self.0 {
            if *k == key {
                return Some(v);
            }
        }
        None
    }

    pub fn get_mut(&mut self, key: K) -> Option<&mut V> {
        for (k, v) in &mut self.0 {
            if *k == key {
                return Some(v);
            }
        }
        None
    }

    pub fn insert(&mut self, key: K, value: V) {
        if let Some(slot) = self.get_mut(key) {
            *slot = value;
        } else {
            self.0.push((key, value));
        }
    }

    pub fn remove(&mut self, key: K) -> Option<V> {
        let pos = self.0.iter().position(|(k, _)| *k == key)?;
        Some(self.0.swap_remove(pos).1)
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }

    pub fn iter(&self) -> std::slice::Iter<'_, (K, V)> {
        self.0.iter()
    }

    pub fn take_entries(&mut self) -> Vec<(K, V)> {
        std::mem::take(&mut self.0)
    }
}

impl<K: Copy + PartialEq, V: Default> SmallMap<K, V> {
    pub fn entry_or_default(&mut self, key: K) -> &mut V {
        if let Some(pos) = self.0.iter().position(|(k, _)| *k == key) {
            return &mut self.0[pos].1;
        }
        self.0.push((key, V::default()));
        let last = self.0.len() - 1;
        &mut self.0[last].1
    }
}

/// Sorted `String`-keyed map backed by `Vec<(String, V)>`, matching `BTreeMap<String, V>` ordering
/// and equality semantics without `BTreeMap` / `drift::sort` code bloat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortedStrMap<V>(Vec<(String, V)>);

impl<V> Default for SortedStrMap<V> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<V> SortedStrMap<V> {
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Constructs a map from entries already guaranteed to be in strictly ascending key order.
    pub fn from_sorted_vec(entries: Vec<(String, V)>) -> Self {
        Self(entries)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn find_idx(&self, key: &str) -> Result<usize, usize> {
        let mut lo = 0usize;
        let mut hi = self.0.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            match self.0[mid].0.as_str().cmp(key) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Ok(mid),
            }
        }
        Err(lo)
    }

    pub fn get(&self, key: &str) -> Option<&V> {
        self.find_idx(key).ok().map(|i| &self.0[i].1)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.find_idx(key).is_ok()
    }

    pub fn insert(&mut self, key: String, val: V) {
        match self.find_idx(&key) {
            Ok(i) => self.0[i].1 = val,
            Err(i) => self.0.insert(i, (key, val)),
        }
    }

    pub fn remove(&mut self, key: &str) -> Option<V> {
        let i = self.find_idx(key).ok()?;
        Some(self.0.remove(i).1)
    }

    pub fn iter(&self) -> std::slice::Iter<'_, (String, V)> {
        self.0.iter()
    }
}

/// Thread-safe (`Send + Sync`) owned runtime value stored in `StubCore::globals`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum GlobalValue {
    #[default]
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    List(Vec<GlobalValue>),
    Map(SortedStrMap<GlobalValue>),
}

impl GlobalValue {
    pub fn to_string_val(&self) -> String {
        match self {
            Self::Null => String::new(),
            Self::Bool(b) => {
                if *b {
                    String::from("1")
                } else {
                    String::from("0")
                }
            }
            Self::Int(i) => i64tostr(*i),
            Self::Str(s) => s.clone(),
            Self::List(items) => {
                let mut out = String::new();
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&item.to_string_val());
                }
                out
            }
            Self::Map(_) => String::from("[object]"),
        }
    }

    pub fn to_i64(&self) -> i64 {
        match self {
            Self::Null => 0,
            Self::Bool(b) => i64::from(*b),
            Self::Int(i) => *i,
            Self::Str(s) => strtoi64(s),
            Self::List(v) => v.len() as i64,
            Self::Map(m) => m.len() as i64,
        }
    }

    pub fn is_truthy(&self) -> bool {
        match self {
            Self::Null => false,
            Self::Bool(b) => *b,
            Self::Int(i) => *i != 0,
            Self::Str(s) => !s.is_empty() && s != "0",
            Self::List(v) => !v.is_empty(),
            Self::Map(m) => !m.is_empty(),
        }
    }
}

/// Runtime control color record stored exclusively in `StubState`'s HWND-keyed map (never
/// aliased into `GWLP_USERDATA`) for `WM_CTLCOLOR*`.
pub struct RuntimeCtlColors {
    pub text: u32,
    pub bkc: u32,
    pub bkb: HBRUSH,
    pub lb_style: u32,
    pub bkmode: i32,
    pub flags: u32,
    pub last_bk_color: Option<u32>,
}

// SAFETY: `RuntimeCtlColors` is only mutated on the GUI thread inside `handle_static_bk_color`
// and dropped after all dialog windows have been destroyed.
unsafe impl Send for RuntimeCtlColors {}
unsafe impl Sync for RuntimeCtlColors {}

impl RuntimeCtlColors {
    pub fn from_spec(spec: CtlColorsSpec) -> Self {
        Self {
            text: spec.text,
            bkc: spec.background,
            bkb: null_mut(),
            lb_style: spec.brush_style,
            bkmode: spec.bk_mode,
            flags: spec.flags,
            last_bk_color: None,
        }
    }
}

impl Drop for RuntimeCtlColors {
    fn drop(&mut self) {
        if !self.bkb.is_null() {
            unsafe {
                DeleteObject(self.bkb as _);
            }
            self.bkb = null_mut();
        }
    }
}

/// Runtime section combining immutable/mutable [`ManifestSection`] fields with evaluated display name.
#[derive(Debug, Clone)]
pub struct RuntimeSection {
    pub meta: ManifestSection,
    pub name: String,
}

impl RuntimeSection {
    pub fn from_manifest(meta: ManifestSection) -> Self {
        Self {
            meta,
            name: String::new(),
        }
    }
}

/// Component selection page transient UI state (`sel_proc`).
pub struct SelComState {
    pub tree_items: Vec<HTREEITEM>,
    pub image_list: HIMAGELIST,
    pub old_tree_wndproc: WNDPROC,
    pub last_selected_tree_item: isize,
}

// SAFETY: `SelComState` is accessed under `Win32Mutex` and only used by GUI window procs.
unsafe impl Send for SelComState {}

impl Default for SelComState {
    fn default() -> Self {
        Self {
            tree_items: Vec::new(),
            image_list: 0,
            old_tree_wndproc: None,
            last_selected_tree_item: -1,
        }
    }
}

/// Live control binding on a `PageKind::NativeCustom` / `Finish` page.
#[derive(Clone)]
pub struct NativeCustomControl {
    pub id: String,
    pub ctl_id: i32,
    pub kind: CustomControlKind,
    pub hwnd: HWND,
    pub bind_global: Option<u16>,
    pub on_change_func: Option<u32>,
    pub on_click_func: Option<u32>,
    pub link_url: Option<String>,
}

// SAFETY: Win32 `HWND` values are process-global handles serialized by `Win32Mutex`.
unsafe impl Send for NativeCustomControl {}

/// Managed Win32 file, search, heap, and font/image handles owned by the VM.
pub struct ManagedResources {
    pub open_files: SmallMap<i64, HANDLE>,
    pub next_file_id: i64,
    pub open_finds: SmallMap<i64, HANDLE>,
    pub next_find_id: i64,
    pub system_heap: SmallMap<i64, Vec<u8>>,
    pub next_heap_id: i64,
    pub system_reg_stack: Vec<String>,
    pub created_fonts: Vec<HFONT>,
    pub hwnd_fonts: SmallMap<usize, HFONT>,
    pub created_bitmaps: Vec<HBITMAP>,
    pub created_icons: Vec<HICON>,
    pub created_cursors: Vec<HCURSOR>,
    pub restart_manager_sessions: SmallMap<u32, String>,
}

// SAFETY: Win32 kernel/GDI handles are serialized under `Win32Mutex`.
unsafe impl Send for ManagedResources {}

impl Default for ManagedResources {
    fn default() -> Self {
        Self {
            open_files: SmallMap::new(),
            next_file_id: 1,
            open_finds: SmallMap::new(),
            next_find_id: 1,
            system_heap: SmallMap::new(),
            next_heap_id: 0x0001_0000,
            system_reg_stack: Vec::new(),
            created_fonts: Vec::new(),
            hwnd_fonts: SmallMap::new(),
            created_bitmaps: Vec::new(),
            created_icons: Vec::new(),
            created_cursors: Vec::new(),
            restart_manager_sessions: SmallMap::new(),
        }
    }
}

impl ManagedResources {
    /// Tracks a per-HWND font, freeing any previous font assigned to the same window.
    pub fn set_hwnd_font(&mut self, hwnd: HWND, hfont: HFONT) {
        if hwnd.is_null() || hfont.is_null() {
            return;
        }
        if let Some(prev) = self.hwnd_fonts.remove(hwnd as usize) {
            if !prev.is_null() && prev != hfont {
                unsafe {
                    DeleteObject(prev as _);
                }
            }
        }
        self.hwnd_fonts.insert(hwnd as usize, hfont);
    }

    /// Frees the tracked font associated with `hwnd`, if any.
    pub fn free_hwnd_font(&mut self, hwnd: HWND) {
        if let Some(prev) = self.hwnd_fonts.remove(hwnd as usize) {
            if !prev.is_null() {
                unsafe {
                    DeleteObject(prev as _);
                }
            }
        }
    }

    /// Replaces a previously owned bitmap handle, freeing the old one when superseded.
    pub fn replace_bitmap(&mut self, prev: HBITMAP, new_bm: HBITMAP) {
        if !prev.is_null() && prev != new_bm {
            if let Some(pos) = self.created_bitmaps.iter().position(|&b| b == prev) {
                self.created_bitmaps.swap_remove(pos);
                unsafe {
                    DeleteObject(prev as _);
                }
            }
        }
        if !new_bm.is_null() && !self.created_bitmaps.contains(&new_bm) {
            self.created_bitmaps.push(new_bm);
        }
    }

    pub fn close_all(&mut self) {
        let files = self.open_files.take_entries();
        for (_, h) in files {
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(h);
                }
            }
        }
        let finds = self.open_finds.take_entries();
        for (_, h) in finds {
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                unsafe {
                    FindClose(h);
                }
            }
        }
        let fonts = std::mem::take(&mut self.created_fonts);
        for f in fonts {
            if !f.is_null() {
                unsafe {
                    DeleteObject(f as _);
                }
            }
        }
        let hwnd_fonts = self.hwnd_fonts.take_entries();
        for (_, f) in hwnd_fonts {
            if !f.is_null() {
                unsafe {
                    DeleteObject(f as _);
                }
            }
        }
        let bitmaps = std::mem::take(&mut self.created_bitmaps);
        for b in bitmaps {
            if !b.is_null() {
                unsafe {
                    DeleteObject(b as _);
                }
            }
        }
        let icons = std::mem::take(&mut self.created_icons);
        for ico in icons {
            if !ico.is_null() {
                unsafe {
                    DestroyIcon(ico);
                }
            }
        }
        let cursors = std::mem::take(&mut self.created_cursors);
        for cur in cursors {
            if !cur.is_null() {
                unsafe {
                    DestroyCursor(cur);
                }
            }
        }
        self.system_heap.clear();
        self.system_reg_stack.clear();
        let rm_sessions = self.restart_manager_sessions.take_entries();
        if !rm_sessions.is_empty() {
            if let Some(fp) = crate::win32_util::get_system_proc("RSTRTMGR", "RmEndSession") {
                type RmEndSessionFn = unsafe extern "system" fn(u32) -> u32;
                let end_session: RmEndSessionFn = unsafe { std::mem::transmute(fp) };
                for (handle, _) in rm_sessions {
                    unsafe {
                        let _ = end_session(handle);
                    }
                }
            }
        }
    }
}

/// Mutable VM runtime state protected by `StubState::vm_state` (`Win32Mutex`).
pub struct VmRuntimeState {
    pub globals: Vec<GlobalValue>,
    pub nsis_stack: Vec<String>,
    pub exec_flags: ExecFlags,
    pub exec_flags_last_used: ExecFlags,
    pub exec_flags_hack: ExecFlags,
    pub resources: ManagedResources,
}

/// Mutable UI/wizard runtime state protected by `StubState::ui_state` (`Win32Mutex`).
pub struct UiRuntimeState {
    pub page_flags: Vec<u32>,
    pub sections: Vec<RuntimeSection>,
    pub inst_types: Vec<String>,
    pub cur_lang_idx: usize,
    pub dlg_offset: i32,
    pub caption: String,
    pub app_name_override: Option<String>,
    pub cur_page: i32,
    pub retcode: i32,
    pub delta: i32,
    pub status_tmp: String,
    pub selcom: SelComState,
    pub custom_controls: Vec<NativeCustomControl>,
    pub custom_page_idx: Option<usize>,
    pub mui2_full_window: bool,
    pub dark_mode: bool,
    pub backdrop: UiBackdrop,
    pub corner_preference: UiCornerPreference,
    pub accent_color: Option<u32>,
    pub min_window_size: (i32, i32),
    pub header_bmp_right_anchored: Option<bool>,
    pub async_done_callbacks: Vec<u32>,
    pub pending_status_updates: Vec<(i32, String)>,
    pub dir_dont_set_def_style: bool,
    pub lic_ignore_wm_command: bool,
    pub lic_stream_bytes: Vec<u8>,
    pub lic_stream_pos: usize,
}

/// Mutable upgrade/receipt/signature cache protected by `StubState::upgrade_state` (`Win32Mutex`).
#[derive(Default)]
pub struct UpgradeRuntimeState {
    pub pending_receipt: RsisInstallReceipt,
    pub deferred_inplace_receipt: Option<RsisInstallReceipt>,
    pub deferred_inplace_arp_key: Option<(rsis_core::common::RegRoot, String)>,
    pub upgrade_auth_failure: Option<UpgradeAuthFailureInfo>,
    pub cached_self_sig: Option<BinarySignatureState>,
}

/// Structured diagnostic details captured when `HostOp::UpgradePrevious` blocks an upgrade
/// due to cryptographic publisher, signature, app ID, downgrade, or legacy verification failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeAuthFailureInfo {
    pub code: u32,
    pub app_name: String,
    pub existing_version: String,
    pub incoming_version: String,
    pub existing_app_id: String,
    pub incoming_app_id: String,
    pub existing_path: String,
    pub existing_sig: &'static str,
    pub incoming_sig: &'static str,
    pub existing_spki: String,
    pub incoming_spki: String,
}

/// RAII lease holding the dedicated `StubState::container` mutex so concurrent workers
/// (`install_thread_proc`, `async_worker_thread_proc`, GUI image loads) serialize cleanly instead
/// of returning `None`, without blocking `ui_state` or `vm_state`.
pub struct ContainerLease<'a> {
    guard: Win32MutexGuard<'a, Option<ContainerReader>>,
}

impl Deref for ContainerLease<'_> {
    type Target = ContainerReader;
    #[inline]
    fn deref(&self) -> &ContainerReader {
        self.guard.as_ref().unwrap()
    }
}

impl DerefMut for ContainerLease<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut ContainerReader {
        self.guard.as_mut().unwrap()
    }
}

/// Per-HWND color binding stored safely inside `CtlColorsTable` (never in `GWLP_USERDATA` and
/// never exposed as unlocked `*mut RuntimeCtlColors`).
enum HwndCtlColorEntry {
    Owned(RuntimeCtlColors),
    Manifest(usize),
}

// SAFETY: `RuntimeCtlColors` is only mutated under `StubState::ctl_colors` mutex and dropped on
// control teardown / state drop.
unsafe impl Send for HwndCtlColorEntry {}

struct CtlColorsTable {
    manifest: Box<[RuntimeCtlColors]>,
    hwnd_map: SmallMap<usize, HwndCtlColorEntry>,
}

/// Central runtime state of an executing RSIS installer or uninstaller stub.
pub struct StubState {
    // Immutable after startup / `apply_loaded_container` (before `ActiveStateGuard::install_arc`).
    pub overlay_flags: u32,
    pub is_uninstaller: bool,
    pub manifest: RsisManifest,
    pub hinstance: HMODULE,
    pub os_info: OsInfo,
    pub real_cmds: String,

    // Lock-protected HWND-keyed `RuntimeCtlColors` table (zero `UnsafeCell`, zero leaked raw ptrs).
    ctl_colors: Win32Mutex<CtlColorsTable>,

    // Lock-free cross-thread UI handles, progress counters, & atomic flags.
    hwnd_parent: AtomicPtr<c_void>,
    hwnd_cur: AtomicPtr<c_void>,
    hwnd_bg: AtomicPtr<c_void>,
    hwnd_ok: AtomicPtr<c_void>,
    hwnd_cancel: AtomicPtr<c_void>,
    hwnd_inst_list: AtomicPtr<c_void>,
    hwnd_inst_text: AtomicPtr<c_void>,
    hwnd_inst_button: AtomicPtr<c_void>,
    hwnd_tooltip: AtomicPtr<c_void>,
    hwnd_tooltip_owner: AtomicPtr<c_void>,
    hicon: AtomicPtr<c_void>,
    ui_dlg_visible: AtomicBool,
    quit_flag: AtomicI32,
    shutting_down: AtomicBool,
    gui_thread_id: AtomicU32,
    progress_bar_pos: AtomicI32,
    progress_bar_len: AtomicI32,
    last_progress_scaled: AtomicUsize,
    active_workers: Win32Mutex<Vec<usize>>,

    // Native built-in plugin UI states (short-lived locks, never held across Win32 calls).
    pub nsdialogs: Win32Mutex<NsDialogsState>,
    pub startmenu: Win32Mutex<StartMenuState>,

    // Dedicated container lock so concurrent extraction serializes cleanly.
    container: Win32Mutex<Option<ContainerReader>>,

    // Focused non-overlapping domain locks (strict lock order: ui_state -> vm_state -> upgrade_state).
    ui_state: Win32Mutex<UiRuntimeState>,
    vm_state: Win32Mutex<VmRuntimeState>,
    upgrade_state: Win32Mutex<UpgradeRuntimeState>,
}

// SAFETY:
// - Immutable fields (`overlay_flags`, `is_uninstaller`, `manifest`, `hinstance`, `os_info`,
//   `real_cmds`) are only mutated via `&mut StubState` prior to `ActiveStateGuard::install_arc`.
// - UI handles, progress counters, & flags use atomic operations.
// - All mutable domain states (`ctl_colors`, `container`, `ui_state`, `vm_state`, `upgrade_state`,
//   `nsdialogs`, `startmenu`, `active_workers`) are serialized by `Win32Mutex`.
unsafe impl Send for StubState {}
unsafe impl Sync for StubState {}

/// Shared `Arc<StubState>` bridge so Win32 callbacks and worker threads always hold strong
/// ownership of `StubState` (eliminating raw `AtomicPtr<StubState>` UAF hazards).
#[cfg(not(test))]
static ACTIVE_STATE_ARC: Win32Mutex<Option<Arc<StubState>>> = Win32Mutex::new(None);

#[cfg(test)]
thread_local! {
    /// Per-thread active `Arc<StubState>` in unit tests so parallel `cargo test` threads never
    /// race or restore dangling pointers across non-LIFO drop orders.
    static ACTIVE_STATE_ARC_TLS: std::cell::RefCell<Option<Arc<StubState>>> = const { std::cell::RefCell::new(None) };
}

/// Installs an `Arc<StubState>` as the active callback bridge target and restores the previous
/// `Arc` on drop.
pub struct ActiveStateGuard<'a> {
    prev_arc: Option<Arc<StubState>>,
    _marker: std::marker::PhantomData<&'a Arc<StubState>>,
}

impl<'a> ActiveStateGuard<'a> {
    /// Installs an `Arc<StubState>` so both Win32 callbacks and worker threads hold strong
    /// ownership without any raw pointer dereference or shutdown UAF.
    pub fn install_arc(state: &'a Arc<StubState>) -> Self {
        #[cfg(not(test))]
        let prev_arc = ACTIVE_STATE_ARC.lock().replace(Arc::clone(state));
        #[cfg(test)]
        let prev_arc = ACTIVE_STATE_ARC_TLS.with(|cell| cell.borrow_mut().replace(Arc::clone(state)));
        Self {
            prev_arc,
            _marker: std::marker::PhantomData,
        }
    }
}

impl Drop for ActiveStateGuard<'_> {
    fn drop(&mut self) {
        #[cfg(not(test))]
        {
            *ACTIVE_STATE_ARC.lock() = self.prev_arc.take();
        }
        #[cfg(test)]
        {
            ACTIVE_STATE_ARC_TLS.with(|cell| {
                *cell.borrow_mut() = self.prev_arc.take();
            });
        }
    }
}

/// Clones the active `Arc<StubState>` if installed via [`ActiveStateGuard::install_arc`].
#[inline]
pub fn clone_active_state_arc() -> Option<Arc<StubState>> {
    #[cfg(not(test))]
    {
        ACTIVE_STATE_ARC.lock().as_ref().map(Arc::clone)
    }
    #[cfg(test)]
    {
        ACTIVE_STATE_ARC_TLS.with(|cell| cell.borrow().as_ref().map(Arc::clone))
    }
}

/// Invokes `f` with a strongly-held `&StubState` (`Arc<StubState>` clone) if active.
#[inline]
pub fn with_active_state<R>(f: impl FnOnce(&StubState) -> R) -> Option<R> {
    let arc = clone_active_state_arc()?;
    Some(f(&arc))
}

impl StubState {
    /// Creates an initial `StubState` prior to loading the `RSISPAK` container.
    pub fn new(hinstance: HMODULE, os_info: OsInfo) -> Self {
        let globals = vec![GlobalValue::Str(String::new()); INST_BASE_VARS_NUM];
        Self {
            overlay_flags: 0,
            is_uninstaller: false,
            manifest: RsisManifest::default(),
            hinstance,
            os_info,
            real_cmds: String::new(),
            ctl_colors: Win32Mutex::new(CtlColorsTable {
                manifest: Vec::new().into_boxed_slice(),
                hwnd_map: SmallMap::new(),
            }),
            hwnd_parent: AtomicPtr::new(null_mut()),
            hwnd_cur: AtomicPtr::new(null_mut()),
            hwnd_bg: AtomicPtr::new(null_mut()),
            hwnd_ok: AtomicPtr::new(null_mut()),
            hwnd_cancel: AtomicPtr::new(null_mut()),
            hwnd_inst_list: AtomicPtr::new(null_mut()),
            hwnd_inst_text: AtomicPtr::new(null_mut()),
            hwnd_inst_button: AtomicPtr::new(null_mut()),
            hwnd_tooltip: AtomicPtr::new(null_mut()),
            hwnd_tooltip_owner: AtomicPtr::new(null_mut()),
            hicon: AtomicPtr::new(null_mut()),
            ui_dlg_visible: AtomicBool::new(false),
            quit_flag: AtomicI32::new(0),
            shutting_down: AtomicBool::new(false),
            gui_thread_id: AtomicU32::new(unsafe { GetCurrentThreadId() }),
            progress_bar_pos: AtomicI32::new(0),
            progress_bar_len: AtomicI32::new(0),
            last_progress_scaled: AtomicUsize::new(usize::MAX),
            active_workers: Win32Mutex::new(Vec::new()),
            nsdialogs: Win32Mutex::new(NsDialogsState::default()),
            startmenu: Win32Mutex::new(StartMenuState::default()),
            container: Win32Mutex::new(None),
            ui_state: Win32Mutex::new(UiRuntimeState {
                page_flags: Vec::new(),
                sections: Vec::new(),
                inst_types: Vec::new(),
                cur_lang_idx: 0,
                dlg_offset: 0,
                caption: String::from(MSG_GENERIC_ERROR),
                app_name_override: None,
                cur_page: -1,
                retcode: 0,
                delta: 0,
                status_tmp: String::new(),
                selcom: SelComState::default(),
                custom_controls: Vec::new(),
                custom_page_idx: None,
                mui2_full_window: false,
                dark_mode: false,
                backdrop: UiBackdrop::None,
                corner_preference: UiCornerPreference::Default,
                accent_color: None,
                min_window_size: (0, 0),
                header_bmp_right_anchored: None,
                async_done_callbacks: Vec::new(),
                pending_status_updates: Vec::new(),
                dir_dont_set_def_style: false,
                lic_ignore_wm_command: false,
                lic_stream_bytes: Vec::new(),
                lic_stream_pos: 0,
            }),
            vm_state: Win32Mutex::new(VmRuntimeState {
                globals,
                nsis_stack: Vec::new(),
                exec_flags: ExecFlags::default(),
                exec_flags_last_used: ExecFlags::default(),
                exec_flags_hack: ExecFlags::default(),
                resources: ManagedResources::default(),
            }),
            upgrade_state: Win32Mutex::new(UpgradeRuntimeState::default()),
        }
    }

    /// Populates `StubState` from a loaded `RSISPAK` v1 container (called once before
    /// `ActiveStateGuard::install_arc`).
    pub fn apply_loaded_container(&mut self, loaded: LoadedContainer) {
        self.overlay_flags = loaded.effective_flags;
        self.is_uninstaller = (loaded.overlay.header.flags & FLAG_UNINSTALLER) != 0;
        self.apply_manifest(loaded.manifest, Some(loaded.reader));
    }

    /// Populates `StubState` from an [`RsisManifest`] and optional [`ContainerReader`].
    pub fn apply_manifest(&mut self, manifest: RsisManifest, reader: Option<ContainerReader>) {
        let needed_globals = (manifest.num_globals as usize).max(INST_BASE_VARS_NUM);
        let manifest_colors = manifest
            .ctl_colors
            .iter()
            .copied()
            .map(RuntimeCtlColors::from_spec)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        self.ctl_colors.get_mut().manifest = manifest_colors;

        let page_flags: Vec<u32> = manifest.pages.iter().map(|p| p.flags).collect();
        let sections = manifest
            .sections
            .iter()
            .cloned()
            .map(RuntimeSection::from_manifest)
            .collect();
        let inst_types_len = manifest.inst_types.len();

        self.manifest = manifest;

        let vm = self.vm_state.get_mut();
        if vm.globals.len() < needed_globals {
            vm.globals
                .resize(needed_globals, GlobalValue::Str(String::new()));
        }
        let ui = self.ui_state.get_mut();
        ui.page_flags = page_flags;
        ui.sections = sections;
        ui.inst_types = vec![String::new(); inst_types_len];
        *self.container.get_mut() = reader;
    }

    /// Acquires the short-lived `UiRuntimeState` lock (lock order 1).
    /// Callers MUST drop the guard before Win32 UI/messaging calls or VM callbacks.
    #[inline]
    pub fn lock_ui(&self) -> Win32MutexGuard<'_, UiRuntimeState> {
        self.ui_state.lock()
    }

    /// Acquires the short-lived `VmRuntimeState` lock (lock order 2).
    /// Callers MUST drop the guard before Win32 UI/messaging calls or VM callbacks.
    #[inline]
    pub fn lock_vm(&self) -> Win32MutexGuard<'_, VmRuntimeState> {
        self.vm_state.lock()
    }

    /// Acquires the short-lived `UpgradeRuntimeState` lock (lock order 3).
    #[allow(dead_code)]
    #[inline]
    pub fn lock_upgrade(&self) -> Win32MutexGuard<'_, UpgradeRuntimeState> {
        self.upgrade_state.lock()
    }

    /// Acquires the dedicated `ContainerReader` mutex so concurrent extractions serialize cleanly.
    pub fn take_container(&self) -> Option<ContainerLease<'_>> {
        let guard = self.container.lock();
        if guard.is_some() {
            Some(ContainerLease { guard })
        } else {
            None
        }
    }

    /// Clones the pinned backing [`ImageSource`] of the running executable (if loaded).
    pub fn container_image_source(&self) -> Option<ImageSource> {
        self.container.lock().as_ref().map(|c| c.image_source())
    }

    // ---- Lock-free atomic progress counters (`ARCH-PERF-01`) ----

    #[inline]
    pub fn progress_bar_pos(&self) -> i32 {
        self.progress_bar_pos.load(Ordering::Acquire)
    }

    #[allow(dead_code)]
    #[inline]
    pub fn set_progress_bar_pos(&self, v: i32) {
        self.progress_bar_pos.store(v, Ordering::Release);
    }

    #[inline]
    pub fn inc_progress_bar_pos(&self) -> i32 {
        self.progress_bar_pos.fetch_add(1, Ordering::AcqRel) + 1
    }

    #[inline]
    pub fn progress_bar_len(&self) -> i32 {
        self.progress_bar_len.load(Ordering::Acquire)
    }

    #[allow(dead_code)]
    #[inline]
    pub fn set_progress_bar_len(&self, v: i32) {
        self.progress_bar_len.store(v, Ordering::Release);
    }

    #[inline]
    pub fn last_progress_scaled(&self) -> usize {
        self.last_progress_scaled.load(Ordering::Acquire)
    }

    #[inline]
    pub fn swap_last_progress_scaled(&self, v: usize) -> usize {
        self.last_progress_scaled.swap(v, Ordering::AcqRel)
    }

    #[inline]
    pub fn reset_progress(&self, total_len: i32) {
        self.progress_bar_pos.store(0, Ordering::Release);
        self.progress_bar_len.store(total_len, Ordering::Release);
        self.last_progress_scaled.store(usize::MAX, Ordering::Release);
    }

    /// Extracts an embedded datablock asset into memory (up to `max_bytes`).
    pub fn extract_asset_bytes(&self, asset_id: u32, max_bytes: usize) -> Option<Vec<u8>> {
        let mut lease = self.take_container()?;
        lease
            .extract_asset_to_vec(asset_id, max_bytes, SolidVerifyCtx::default())
            .ok()
    }

    #[inline]
    pub fn hwnd_tooltip(&self) -> HWND {
        self.hwnd_tooltip.load(Ordering::Acquire) as HWND
    }

    #[inline]
    pub fn set_hwnd_tooltip(&self, h: HWND) {
        self.hwnd_tooltip.store(h, Ordering::Release);
    }

    #[inline]
    pub fn hwnd_tooltip_owner(&self) -> HWND {
        self.hwnd_tooltip_owner.load(Ordering::Acquire) as HWND
    }

    #[inline]
    pub fn set_hwnd_tooltip_owner(&self, h: HWND) {
        self.hwnd_tooltip_owner.store(h, Ordering::Release);
    }

    #[inline]
    pub fn set_gui_thread_id(&self, tid: u32) {
        self.gui_thread_id.store(tid, Ordering::Release);
    }

    #[inline]
    pub fn is_gui_thread(&self) -> bool {
        let gui_tid = self.gui_thread_id.load(Ordering::Acquire);
        gui_tid == 0 || gui_tid == unsafe { GetCurrentThreadId() }
    }

    #[inline]
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    #[inline]
    pub fn request_shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
    }

    /// Tracks a spawned worker thread handle, reaping already-completed handles first.
    pub fn track_worker_thread(&self, handle: HANDLE) {
        if handle.is_null() {
            return;
        }
        const WAIT_OBJECT_0: u32 = 0;
        let mut workers = self.active_workers.lock();
        let mut i = 0;
        while i < workers.len() {
            let h = workers[i] as HANDLE;
            if unsafe { WaitForSingleObject(h, 0) } == WAIT_OBJECT_0 {
                unsafe {
                    CloseHandle(h);
                }
                workers.swap_remove(i);
            } else {
                i += 1;
            }
        }
        workers.push(handle as usize);
    }

    /// Signals shutdown and waits up to `timeout_ms` for all tracked worker threads to exit.
    ///
    /// When called on the GUI thread, uses `MsgWaitForMultipleObjects` and pumps queued Win32
    /// messages so worker threads performing synchronous `SendMessageW` calls cannot deadlock.
    /// Returns `true` if every tracked worker exited cleanly.
    pub fn wait_for_workers(&self, timeout_ms: u32) -> bool {
        self.request_shutdown();
        let handles: Vec<usize> = {
            let mut workers = self.active_workers.lock();
            std::mem::take(&mut *workers)
        };
        if handles.is_empty() {
            return true;
        }
        const WAIT_OBJECT_0: u32 = 0;
        let on_gui = self.is_gui_thread();
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms as u64);
        let mut remaining = Vec::new();
        for raw in handles {
            let h = raw as HANDLE;
            let exited = loop {
                let wait_ms = deadline
                    .saturating_duration_since(std::time::Instant::now())
                    .as_millis()
                    .min(u32::MAX as u128) as u32;
                let res = if on_gui {
                    unsafe { MsgWaitForMultipleObjects(1, &h, 0, wait_ms, QS_ALLINPUT) }
                } else {
                    unsafe { WaitForSingleObject(h, wait_ms) }
                };
                if res == WAIT_OBJECT_0 {
                    break true;
                }
                if on_gui && res == WAIT_OBJECT_0 + 1 {
                    unsafe {
                        let mut msg: MSG = std::mem::zeroed();
                        while PeekMessageW(&mut msg, null_mut(), 0, 0, PM_REMOVE) != 0 {
                            TranslateMessage(&msg);
                            DispatchMessageW(&msg);
                        }
                    }
                    if std::time::Instant::now() >= deadline {
                        break unsafe { WaitForSingleObject(h, 0) } == WAIT_OBJECT_0;
                    }
                    continue;
                }
                break false;
            };
            if exited {
                unsafe {
                    CloseHandle(h);
                }
            } else {
                remaining.push(raw);
            }
        }
        let all_done = remaining.is_empty();
        if !all_done {
            let mut workers = self.active_workers.lock();
            workers.extend(remaining);
        }
        all_done
    }

    #[inline]
    pub fn ui_flags(&self) -> u32 {
        self.manifest.ui_flags
    }

    // ---- Lock-free UI handles & atomic flags ----

    #[inline]
    pub fn hwnd_parent(&self) -> HWND {
        self.hwnd_parent.load(Ordering::Acquire)
    }

    pub fn set_hwnd_parent(&self, h: HWND) {
        self.hwnd_parent.store(h, Ordering::Release);
        self.set_var_str(INST_HWNDPARENT as usize, &iptrtostr(h as isize));
    }

    #[inline]
    pub fn hwnd_cur(&self) -> HWND {
        self.hwnd_cur.load(Ordering::Acquire)
    }
    #[inline]
    pub fn set_hwnd_cur(&self, h: HWND) {
        self.hwnd_cur.store(h, Ordering::Release);
    }
    #[inline]
    pub fn swap_hwnd_cur(&self, h: HWND) -> HWND {
        self.hwnd_cur.swap(h, Ordering::AcqRel)
    }
    #[inline]
    pub fn hwnd_bg(&self) -> HWND {
        self.hwnd_bg.load(Ordering::Acquire)
    }
    #[inline]
    pub fn set_hwnd_bg(&self, h: HWND) {
        self.hwnd_bg.store(h, Ordering::Release);
    }
    #[inline]
    pub fn hwnd_ok(&self) -> HWND {
        self.hwnd_ok.load(Ordering::Acquire)
    }
    #[inline]
    pub fn set_hwnd_ok(&self, h: HWND) {
        self.hwnd_ok.store(h, Ordering::Release);
    }
    #[inline]
    pub fn hwnd_cancel(&self) -> HWND {
        self.hwnd_cancel.load(Ordering::Acquire)
    }
    #[inline]
    pub fn set_hwnd_cancel(&self, h: HWND) {
        self.hwnd_cancel.store(h, Ordering::Release);
    }
    #[inline]
    pub fn hwnd_inst_list(&self) -> HWND {
        self.hwnd_inst_list.load(Ordering::Acquire)
    }
    #[inline]
    pub fn set_hwnd_inst_list(&self, h: HWND) {
        self.hwnd_inst_list.store(h, Ordering::Release);
    }
    #[inline]
    pub fn hwnd_inst_text(&self) -> HWND {
        self.hwnd_inst_text.load(Ordering::Acquire)
    }
    #[inline]
    pub fn set_hwnd_inst_text(&self, h: HWND) {
        self.hwnd_inst_text.store(h, Ordering::Release);
    }
    #[inline]
    pub fn hwnd_inst_button(&self) -> HWND {
        self.hwnd_inst_button.load(Ordering::Acquire)
    }
    #[inline]
    pub fn set_hwnd_inst_button(&self, h: HWND) {
        self.hwnd_inst_button.store(h, Ordering::Release);
    }
    #[inline]
    pub fn hicon(&self) -> HICON {
        self.hicon.load(Ordering::Acquire)
    }
    #[inline]
    pub fn set_hicon(&self, h: HICON) {
        self.hicon.store(h, Ordering::Release);
    }
    #[inline]
    pub fn ui_dlg_visible(&self) -> bool {
        self.ui_dlg_visible.load(Ordering::Acquire)
    }
    #[inline]
    pub fn set_ui_dlg_visible(&self, v: bool) {
        self.ui_dlg_visible.store(v, Ordering::Release);
    }
    #[inline]
    pub fn quit_flag(&self) -> i32 {
        self.quit_flag.load(Ordering::Acquire)
    }
    #[inline]
    pub fn set_quit_flag(&self, v: i32) {
        self.quit_flag.store(v, Ordering::Release);
    }
    #[inline]
    pub fn inc_quit_flag(&self) {
        self.quit_flag.fetch_add(1, Ordering::AcqRel);
    }

    // ---- Solid verify context ----

    pub fn solid_verify_ctx(&self) -> SolidVerifyCtx {
        let silent = self.exec_flags_snapshot().silent != 0;
        let parent_visible = !self.hwnd_parent().is_null() && self.ui_dlg_visible();
        SolidVerifyCtx {
            hinstance: self.hinstance,
            show_verify_dlg: !silent && !parent_visible,
        }
    }

    // ---- Synchronized `ExecFlags` accessors ----

    #[inline]
    pub fn exec_flags_snapshot(&self) -> ExecFlags {
        self.vm_state.lock().exec_flags
    }

    #[inline]
    pub fn with_exec_flags<R>(&self, f: impl FnOnce(&mut ExecFlags) -> R) -> R {
        let mut vm = self.vm_state.lock();
        f(&mut vm.exec_flags)
    }

    #[inline]
    pub fn add_exec_error(&self, delta: i32) {
        if delta != 0 {
            self.with_exec_flags(|ef| ef.exec_error = ef.exec_error.wrapping_add(delta));
        }
    }

    #[inline]
    pub fn add_exec_reboot(&self, delta: i32) {
        if delta != 0 {
            self.with_exec_flags(|ef| ef.exec_reboot = ef.exec_reboot.wrapping_add(delta));
        }
    }

    #[inline]
    pub fn get_flag_by_id(&self, id: ExecFlagId) -> i32 {
        self.exec_flags_snapshot().get_field(id)
    }

    // ---- Typed globals & synchronized BuiltinId accessors ----

    pub fn get_global(&self, slot: usize) -> GlobalValue {
        if slot == INST_HWNDPARENT as usize {
            let h = self.hwnd_parent();
            if !h.is_null() {
                return GlobalValue::Str(iptrtostr(h as isize));
            }
        }
        let vm = self.vm_state.lock();
        vm.globals.get(slot).cloned().unwrap_or(GlobalValue::Null)
    }

    pub fn set_global(&self, slot: usize, value: GlobalValue) {
        let mut vm = self.vm_state.lock();
        if slot >= vm.globals.len() {
            if slot > u16::MAX as usize {
                return;
            }
            vm.globals.resize(slot + 1, GlobalValue::Null);
        }
        vm.globals[slot] = value;
    }

    pub fn get_var_str(&self, slot: usize) -> String {
        self.get_global(slot).to_string_val()
    }

    pub fn set_var_str(&self, slot: usize, value: &str) {
        self.set_global(slot, GlobalValue::Str(value.to_string()));
    }

    /// Reads a [`BuiltinId`] runtime variable, synchronized with global slots `20..32` and `ExecFlags`.
    pub fn load_builtin(&self, id: BuiltinId) -> GlobalValue {
        match id {
            BuiltinId::InstDir => GlobalValue::Str(self.instdir()),
            BuiltinId::OutDir => GlobalValue::Str(self.outdir()),
            BuiltinId::OrigOutDir => GlobalValue::Str(self.orig_outdir()),
            BuiltinId::ExeDir => GlobalValue::Str(self.exedir()),
            BuiltinId::ExePath => GlobalValue::Str(self.exe_path()),
            BuiltinId::ExeFile => GlobalValue::Str(self.exe_file()),
            BuiltinId::TempDir => GlobalValue::Str(self.temp_dir_var()),
            BuiltinId::PluginsDir => GlobalValue::Str(self.plugins_dir()),
            BuiltinId::Language => GlobalValue::Str(self.language()),
            BuiltinId::CmdLine => GlobalValue::Str(self.cmdline()),
            BuiltinId::HwndParent => GlobalValue::Int(self.hwnd_parent() as isize as i64),
            BuiltinId::ClickText => GlobalValue::Str(self.get_var_str(INST_CLICK as usize)),
            BuiltinId::AppName => {
                if let Some(ref name) = self.ui_state.lock().app_name_override {
                    return GlobalValue::Str(name.clone());
                }
                GlobalValue::Str(self.resolve_ui_string(UiStringId::Name))
            }
            BuiltinId::Silent => GlobalValue::Bool(self.exec_flags_snapshot().silent != 0),
            BuiltinId::RebootFlag => GlobalValue::Bool(self.exec_flags_snapshot().exec_reboot != 0),
            BuiltinId::ErrorFlag => GlobalValue::Bool(self.exec_flags_snapshot().exec_error != 0),
            BuiltinId::AbortFlag => GlobalValue::Bool(self.exec_flags_snapshot().abort != 0),
            BuiltinId::InstDirError => {
                GlobalValue::Int(self.exec_flags_snapshot().instdir_error as i64)
            }
            BuiltinId::ShellContextAllUsers => {
                GlobalValue::Bool(self.exec_flags_snapshot().all_user_var != 0)
            }
            BuiltinId::RegView => {
                GlobalValue::Int(self.exec_flags_snapshot().alter_reg_view as i64)
            }
            BuiltinId::OverwriteMode => {
                GlobalValue::Int(self.exec_flags_snapshot().overwrite_mode.to_u8() as i64)
            }
            BuiltinId::DetailsPrint => {
                GlobalValue::Int(self.exec_flags_snapshot().status_update as i64)
            }
            BuiltinId::AllowSkipFiles => {
                GlobalValue::Bool(self.exec_flags_snapshot().skip_files != 0)
            }
            BuiltinId::AutoClose => GlobalValue::Bool(self.exec_flags_snapshot().autoclose != 0),
            BuiltinId::CurrentPage => GlobalValue::Int(self.ui_state.lock().cur_page as i64),
        }
    }

    /// Writes a [`BuiltinId`] runtime variable, keeping global slots `20..32` and `ExecFlags` in sync.
    pub fn store_builtin(&self, id: BuiltinId, val: GlobalValue) {
        match id {
            BuiltinId::InstDir => self.set_instdir(&val.to_string_val()),
            BuiltinId::OutDir => self.set_outdir(&val.to_string_val()),
            BuiltinId::OrigOutDir => self.set_orig_outdir(&val.to_string_val()),
            BuiltinId::ExeDir => self.set_exedir(&val.to_string_val()),
            BuiltinId::ExePath => self.set_exe_path(&val.to_string_val()),
            BuiltinId::ExeFile => self.set_exe_file(&val.to_string_val()),
            BuiltinId::TempDir => self.set_temp_dir_var(&val.to_string_val()),
            BuiltinId::PluginsDir => self.set_plugins_dir(&val.to_string_val()),
            BuiltinId::Language => self.set_language_var(&val.to_string_val()),
            BuiltinId::CmdLine => self.set_cmdline(&val.to_string_val()),
            BuiltinId::HwndParent => self.set_hwnd_parent(val.to_i64() as isize as HWND),
            BuiltinId::ClickText => self.set_var_str(INST_CLICK as usize, &val.to_string_val()),
            BuiltinId::AppName => {
                let s = val.to_string_val();
                let mut ui = self.ui_state.lock();
                ui.caption = s.clone();
                ui.app_name_override = Some(s);
            }
            BuiltinId::Silent => {
                let s = i32::from(val.is_truthy());
                self.with_exec_flags(|ef| ef.silent = s);
            }
            BuiltinId::RebootFlag => {
                let r = i32::from(val.is_truthy());
                self.with_exec_flags(|ef| ef.exec_reboot = r);
            }
            BuiltinId::ErrorFlag => {
                let e = i32::from(val.is_truthy());
                self.with_exec_flags(|ef| ef.exec_error = e);
            }
            BuiltinId::AbortFlag => {
                let a = i32::from(val.is_truthy());
                self.with_exec_flags(|ef| ef.abort = a);
            }
            BuiltinId::InstDirError => {
                let v = val.to_i64() as i32;
                self.with_exec_flags(|ef| ef.instdir_error = v);
            }
            BuiltinId::ShellContextAllUsers => {
                let v = i32::from(val.is_truthy());
                self.with_exec_flags(|ef| ef.all_user_var = v);
            }
            BuiltinId::RegView => {
                let v = val.to_i64() as i32;
                let mut vm = self.vm_state.lock();
                if v == RegView::LastUsed.to_u8() as i32 {
                    vm.exec_flags.alter_reg_view = vm.exec_flags_last_used.alter_reg_view;
                } else {
                    vm.exec_flags_last_used.alter_reg_view = vm.exec_flags.alter_reg_view;
                    vm.exec_flags.alter_reg_view = v;
                }
            }
            BuiltinId::OverwriteMode => {
                let mode = OverwriteMode::from_u8(val.to_i64() as u8).unwrap_or(OverwriteMode::On);
                self.with_exec_flags(|ef| ef.overwrite_mode = mode);
            }
            BuiltinId::DetailsPrint => {
                let v = val.to_i64() as i32;
                let mut vm = self.vm_state.lock();
                if v < 0 {
                    vm.exec_flags.status_update = vm.exec_flags_last_used.status_update;
                } else {
                    vm.exec_flags_last_used.status_update = vm.exec_flags.status_update;
                    vm.exec_flags.status_update = v;
                }
            }
            BuiltinId::AllowSkipFiles => {
                let v = i32::from(val.is_truthy());
                self.with_exec_flags(|ef| ef.skip_files = v);
            }
            BuiltinId::AutoClose => {
                let v = i32::from(val.is_truthy());
                self.with_exec_flags(|ef| ef.autoclose = v);
            }
            BuiltinId::CurrentPage => {
                self.ui_state.lock().cur_page = val.to_i64() as i32;
            }
        }
    }

    // ---- NSIS string stack (`NsisPush` / `NsisPop` / `NsisExch`) ----

    pub fn nsis_push(&self, text: String) {
        self.vm_state.lock().nsis_stack.push(text);
    }

    pub fn nsis_pop(&self) -> Option<String> {
        self.vm_state.lock().nsis_stack.pop()
    }

    pub fn nsis_exch(&self, depth: usize) -> Result<(), ()> {
        let mut vm = self.vm_state.lock();
        let len = vm.nsis_stack.len();
        if len == 0 || depth >= len {
            return Err(());
        }
        if depth == 0 {
            return Ok(());
        }
        let top_idx = len - 1;
        let other_idx = top_idx - depth;
        vm.nsis_stack.swap(top_idx, other_idx);
        Ok(())
    }

    // ---- Convenience accessors for well-known built-in variables ----

    pub fn caption(&self) -> String {
        self.ui_state.lock().caption.clone()
    }
    pub fn cmdline(&self) -> String {
        self.get_var_str(INST_CMDLINE as usize)
    }
    pub fn set_cmdline(&self, s: &str) {
        self.set_var_str(INST_CMDLINE as usize, s);
    }
    pub fn instdir(&self) -> String {
        self.get_var_str(INST_INSTDIR as usize)
    }
    pub fn set_instdir(&self, s: &str) {
        self.set_var_str(INST_INSTDIR as usize, s);
    }
    pub fn outdir(&self) -> String {
        self.get_var_str(INST_OUTDIR as usize)
    }
    pub fn set_outdir(&self, s: &str) {
        self.set_var_str(INST_OUTDIR as usize, s);
    }
    pub fn orig_outdir(&self) -> String {
        self.get_var_str(INST_OUTDIR_ORIG as usize)
    }
    pub fn set_orig_outdir(&self, s: &str) {
        self.set_var_str(INST_OUTDIR_ORIG as usize, s);
    }
    pub fn exedir(&self) -> String {
        self.get_var_str(INST_EXEDIR as usize)
    }
    pub fn set_exedir(&self, s: &str) {
        self.set_var_str(INST_EXEDIR as usize, s);
    }
    pub fn language(&self) -> String {
        self.get_var_str(INST_LANG as usize)
    }
    pub fn set_language_var(&self, s: &str) {
        self.set_var_str(INST_LANG as usize, s);
    }
    pub fn temp_dir_var(&self) -> String {
        self.get_var_str(INST_TEMP as usize)
    }
    pub fn set_temp_dir_var(&self, s: &str) {
        self.set_var_str(INST_TEMP as usize, s);
    }
    pub fn plugins_dir(&self) -> String {
        self.get_var_str(INST_PLUGINSDIR as usize)
    }
    pub fn set_plugins_dir(&self, s: &str) {
        self.set_var_str(INST_PLUGINSDIR as usize, s);
    }
    pub fn exe_path(&self) -> String {
        self.get_var_str(INST_EXEPATH as usize)
    }
    pub fn set_exe_path(&self, s: &str) {
        self.set_var_str(INST_EXEPATH as usize, s);
    }
    pub fn exe_file(&self) -> String {
        self.get_var_str(INST_EXEFILE as usize)
    }
    pub fn set_exe_file(&self, s: &str) {
        self.set_var_str(INST_EXEFILE as usize, s);
    }

    // ---- Structured `StringTemplate`, `LangStr`, and `UiStringId` evaluation ----

    /// Evaluates a structured [`StringTemplate`] without legacy byte escape sequences.
    pub fn eval_string_template(&self, tmpl: &StringTemplate) -> String {
        self.eval_string_template_depth(tmpl, 0)
    }

    fn eval_string_template_depth(&self, tmpl: &StringTemplate, depth: usize) -> String {
        if depth >= MAX_TEMPLATE_DEPTH || tmpl.0.is_empty() {
            return String::new();
        }
        let mut out = String::new();
        let ef = self.exec_flags_snapshot();
        let all_users = ef.all_user_var != 0;
        let reg_view = ef.reg_view_sam_bits();
        let hwnd = self.hwnd_parent();
        for part in &tmpl.0 {
            match part {
                TemplatePart::Literal(s) => out.push_str(s),
                TemplatePart::Global(slot) => {
                    out.push_str(&self.get_var_str(*slot as usize));
                }
                TemplatePart::KnownFolder(kf) => {
                    out.push_str(&resolve_known_folder_id(
                        *kf,
                        hwnd,
                        all_users,
                        &self.os_info,
                        reg_view,
                    ));
                }
                TemplatePart::LangStr(slot) => {
                    out.push_str(&self.resolve_lang_string_depth(*slot, depth + 1));
                }
            }
        }
        out
    }

    /// Resolves a per-language string slot (`manifest.languages[cur_lang].strings[slot]`).
    pub fn resolve_lang_string(&self, slot: u32) -> String {
        self.resolve_lang_string_depth(slot, 0)
    }

    fn resolve_lang_string_depth(&self, slot: u32, depth: usize) -> String {
        if depth >= MAX_TEMPLATE_DEPTH {
            return String::new();
        }
        let cur_lang_idx = self.ui_state.lock().cur_lang_idx;
        let tmpl = self
            .manifest
            .languages
            .get(cur_lang_idx)
            .and_then(|lang| lang.strings.get(slot as usize))
            .or_else(|| {
                self.manifest
                    .languages
                    .first()
                    .and_then(|lang| lang.strings.get(slot as usize))
            });
        match tmpl {
            Some(t) => self.eval_string_template_depth(t, depth),
            None => String::new(),
        }
    }

    /// Resolves a built-in [`UiStringId`] from the active language table, falling back to clean
    /// RSIS English defaults with placeholder substitution.
    pub fn resolve_ui_string(&self, id: UiStringId) -> String {
        self.resolve_ui_string_depth(id, 0)
    }

    fn resolve_ui_string_depth(&self, id: UiStringId, depth: usize) -> String {
        if depth >= MAX_TEMPLATE_DEPTH {
            return String::new();
        }
        let cur_lang_idx = self.ui_state.lock().cur_lang_idx;
        let slot = self
            .manifest
            .languages
            .get(cur_lang_idx)
            .and_then(|lang| lang.builtin_slots[id.as_index()])
            .or_else(|| {
                self.manifest
                    .languages
                    .first()
                    .and_then(|lang| lang.builtin_slots[id.as_index()])
            });
        if let Some(s) = slot {
            return self.resolve_lang_string_depth(s, depth + 1);
        }

        let mut raw = String::from(id.default_english());
        if id == UiStringId::Branding {
            raw = replace_all_str(&raw, "%s", DEFAULT_BRANDING_VERSION);
        }
        if id != UiStringId::Name
            && (str_contains_sub(&raw, "$(^Name)") || str_contains_sub(&raw, "$(^NameDA)"))
        {
            let name = self.resolve_ui_string_depth(UiStringId::Name, depth + 1);
            let name_da = replace_all_str(&name, "&", "&&");
            raw = replace_all_str(&raw, "$(^NameDA)", &name_da);
            raw = replace_all_str(&raw, "$(^Name)", &name);
        }
        if str_contains_sub(&raw, "$_CLICK") {
            let click = self.get_var_str(INST_CLICK as usize);
            raw = replace_all_str(&raw, "$_CLICK", &click);
        }
        if str_contains_sub(&raw, "$0") {
            let v0 = self.get_var_str(INST_0 as usize);
            raw = replace_all_str(&raw, "$0", &v0);
        }
        raw
    }

    /// Returns `true` if `resolve_ui_string(id)` yields a non-empty string.
    pub fn has_ui_string(&self, id: UiStringId) -> bool {
        !self.resolve_ui_string(id).is_empty()
    }

    /// Evaluates an optional [`StringTemplate`], returning an empty string if `None`.
    pub fn resolve_opt_template(&self, opt: Option<&StringTemplate>) -> String {
        match opt {
            Some(t) => self.eval_string_template(t),
            None => String::new(),
        }
    }

    /// Evaluates an optional [`StringTemplate`], falling back to a [`UiStringId`] if `None`.
    pub fn resolve_opt_template_or_ui(
        &self,
        opt: Option<&StringTemplate>,
        fallback: UiStringId,
    ) -> String {
        match opt {
            Some(t) => self.eval_string_template(t),
            None => self.resolve_ui_string(fallback),
        }
    }

    // ---- Lock-protected HWND-keyed `RuntimeCtlColors` table (zero raw pointers) ----

    /// Binds `hwnd` to a manifest `CtlColors` table entry by index (or removes the binding if out
    /// of bounds).
    pub fn set_hwnd_manifest_ctl_color(&self, hwnd: HWND, idx: usize) {
        if hwnd.is_null() {
            return;
        }
        let mut tbl = self.ctl_colors.lock();
        if idx < tbl.manifest.len() {
            tbl.hwnd_map
                .insert(hwnd as usize, HwndCtlColorEntry::Manifest(idx));
        } else {
            let _ = tbl.hwnd_map.remove(hwnd as usize);
        }
    }

    /// Sets or updates a per-HWND `RuntimeCtlColors` entry in-place, freeing any superseded
    /// `HBRUSH` safely under `self.ctl_colors` mutex.
    pub fn set_hwnd_ctl_color(&self, hwnd: HWND, spec: CtlColorsSpec) {
        if hwnd.is_null() {
            return;
        }
        let mut tbl = self.ctl_colors.lock();
        if let Some(HwndCtlColorEntry::Owned(existing)) = tbl.hwnd_map.get_mut(hwnd as usize) {
            *existing = RuntimeCtlColors::from_spec(spec);
            return;
        }
        tbl.hwnd_map.insert(
            hwnd as usize,
            HwndCtlColorEntry::Owned(RuntimeCtlColors::from_spec(spec)),
        );
    }

    /// Runs `f` with exclusive synchronized access to the `RuntimeCtlColors` record associated
    /// with `hwnd` (if any). Never leaks raw pointers across lock release.
    pub fn with_hwnd_ctl_color<R>(
        &self,
        hwnd: HWND,
        f: impl FnOnce(&mut RuntimeCtlColors) -> R,
    ) -> Option<R> {
        if hwnd.is_null() {
            return None;
        }
        let mut tbl = self.ctl_colors.lock();
        let CtlColorsTable { manifest, hwnd_map } = &mut *tbl;
        match hwnd_map.get_mut(hwnd as usize)? {
            HwndCtlColorEntry::Owned(c) => Some(f(c)),
            HwndCtlColorEntry::Manifest(idx) => manifest.get_mut(*idx).map(f),
        }
    }

    /// Returns `true` if `hwnd` currently has a `RuntimeCtlColors` binding.
    #[cfg(test)]
    pub fn has_hwnd_ctl_color(&self, hwnd: HWND) -> bool {
        if hwnd.is_null() {
            return false;
        }
        self.ctl_colors.lock().hwnd_map.get(hwnd as usize).is_some()
    }

    /// Releases the per-HWND `RuntimeCtlColors` record (and its brush) for a destroyed control.
    pub fn free_hwnd_ctl_color(&self, hwnd: HWND) {
        if !hwnd.is_null() {
            let _ = self.ctl_colors.lock().hwnd_map.remove(hwnd as usize);
        }
    }

    // ---- Tracked GDI / Icon Handle Validation ----

    pub fn is_tracked_font(&self, hfont: HFONT) -> bool {
        if hfont.is_null() {
            return false;
        }
        let vm = self.vm_state.lock();
        vm.resources.created_fonts.contains(&hfont)
            || vm.resources.hwnd_fonts.iter().any(|&(_, f)| f == hfont)
    }

    pub fn is_tracked_image(&self, img_type: u32, handle: *mut c_void) -> bool {
        if handle.is_null() {
            return false;
        }
        if img_type == 1 /* IMAGE_ICON */ && handle == (self.hicon() as *mut c_void) {
            return true;
        }
        let vm = self.vm_state.lock();
        match img_type {
            0 /* IMAGE_BITMAP */ => vm.resources.created_bitmaps.contains(&(handle as HBITMAP)),
            1 /* IMAGE_ICON */ => vm.resources.created_icons.contains(&(handle as HICON)),
            2 /* IMAGE_CURSOR */ => vm.resources.created_cursors.contains(&(handle as HCURSOR)),
            _ => false,
        }
    }

    /// Safely deletes a GDI object ONLY if tracked in `ManagedResources` (prevents arbitrary handle
    /// deletion from `System::Call gdi32::DeleteObject`).
    pub fn delete_tracked_gdi_object(&self, handle: *mut c_void) -> bool {
        if handle.is_null() {
            return false;
        }
        let mut vm = self.vm_state.lock();
        if let Some(pos) = vm
            .resources
            .created_fonts
            .iter()
            .position(|&f| (f as *mut c_void) == handle)
        {
            vm.resources.created_fonts.swap_remove(pos);
            drop(vm);
            return unsafe { DeleteObject(handle) != 0 };
        }
        if let Some(pos) = vm
            .resources
            .created_bitmaps
            .iter()
            .position(|&b| (b as *mut c_void) == handle)
        {
            vm.resources.created_bitmaps.swap_remove(pos);
            drop(vm);
            return unsafe { DeleteObject(handle) != 0 };
        }
        false
    }

    /// Safely destroys an icon ONLY if tracked in `ManagedResources::created_icons`.
    pub fn destroy_tracked_icon(&self, handle: HICON) -> bool {
        if handle.is_null() {
            return false;
        }
        let mut vm = self.vm_state.lock();
        if let Some(pos) = vm
            .resources
            .created_icons
            .iter()
            .position(|&ico| ico == handle)
        {
            vm.resources.created_icons.swap_remove(pos);
            drop(vm);
            return unsafe { DestroyIcon(handle) != 0 };
        }
        false
    }

    pub fn cached_self_sig_state(&self) -> Option<BinarySignatureState> {
        self.upgrade_state.lock().cached_self_sig.clone()
    }

    pub fn set_cached_self_sig_state(&self, sig: BinarySignatureState) {
        self.upgrade_state.lock().cached_self_sig = Some(sig);
    }

    // ---- Install Receipt & Deferred In-Place Upgrade State ----

    pub fn with_pending_receipt<R>(&self, f: impl FnOnce(&mut RsisInstallReceipt) -> R) -> R {
        let mut upg = self.upgrade_state.lock();
        f(&mut upg.pending_receipt)
    }

    pub fn snapshot_pending_receipt(&self) -> RsisInstallReceipt {
        self.upgrade_state.lock().pending_receipt.clone()
    }

    pub fn set_deferred_inplace_receipt(&self, receipt: Option<RsisInstallReceipt>) {
        self.upgrade_state.lock().deferred_inplace_receipt = receipt;
    }

    pub fn take_deferred_inplace_receipt(&self) -> Option<RsisInstallReceipt> {
        self.upgrade_state.lock().deferred_inplace_receipt.take()
    }

    pub fn set_deferred_inplace_arp_key(&self, key: Option<(rsis_core::common::RegRoot, String)>) {
        self.upgrade_state.lock().deferred_inplace_arp_key = key;
    }

    pub fn take_deferred_inplace_arp_key(&self) -> Option<(rsis_core::common::RegRoot, String)> {
        self.upgrade_state.lock().deferred_inplace_arp_key.take()
    }

    pub fn set_upgrade_auth_failure(&self, info: Option<UpgradeAuthFailureInfo>) {
        self.upgrade_state.lock().upgrade_auth_failure = info;
    }

    pub fn upgrade_auth_failure(&self) -> Option<UpgradeAuthFailureInfo> {
        self.upgrade_state.lock().upgrade_auth_failure.clone()
    }

    // ---- Cleanup ----

    /// Signals & joins active worker threads, destroys helper windows, releases container handles,
    /// closes managed Win32 file/find/font/bitmap handles, and deletes `$PLUGINSDIR` if created.
    pub fn cleanup(&self) {
        self.request_shutdown();
        let all_stopped = self.wait_for_workers(5000);

        // Tear down any lingering built-in plugin dialogs, tooltip, and BGGradient window.
        let _ = crate::nsdialogs::teardown_nsdialogs(self);
        let tt = self.hwnd_tooltip.swap(null_mut(), Ordering::AcqRel) as HWND;
        self.hwnd_tooltip_owner.store(null_mut(), Ordering::Release);
        if !tt.is_null() {
            unsafe {
                DestroyWindow(tt);
            }
        }
        let sm_dlg = {
            let mut sm = self.startmenu.lock();
            let h = sm.hwnd_dlg;
            sm.hwnd_dlg = null_mut();
            h
        };
        if !sm_dlg.is_null() {
            unsafe {
                DestroyWindow(sm_dlg);
            }
        }
        let bg = self.hwnd_bg.swap(null_mut(), Ordering::AcqRel) as HWND;
        if !bg.is_null() {
            unsafe {
                DestroyWindow(bg);
            }
        }

        if all_stopped {
            crate::d2d::shutdown_d2d();
            let _ = self.container.lock().take();
            {
                let mut ui = self.ui_state.lock();
                ui.custom_controls.clear();
                ui.async_done_callbacks.clear();
                ui.pending_status_updates.clear();
            }
            {
                let mut vm = self.vm_state.lock();
                vm.resources.close_all();
                vm.nsis_stack.clear();
            }
            let pdir = self.plugins_dir();
            if !pdir.is_empty() {
                let _ = crate::win32_util::my_delete(self, &pdir, DEL_DIR | DEL_RECURSE | DEL_REBOOT);
            }
        } else {
            // Avoid tearing down D2D/resources/plugins dir while a worker may still reference them.
            let _ = self.container.lock().take();
        }
    }
}

impl Drop for StubState {
    fn drop(&mut self) {
        let _ = self.wait_for_workers(2000);
        self.vm_state.get_mut().resources.close_all();
    }
}
