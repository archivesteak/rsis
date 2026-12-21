//! Central runtime state container (`StubState`) for the modern `RSISPAK` v1 Win32 stub.
//!
//! All active runtime callbacks (Win32 `DialogProc` / `WndProc`, `install_thread_proc`,
//! `nsDialogs`, `StartMenu`, and `NativeCustom` handlers) receive a shared `&StubState` —
//! NEVER an aliasing `&mut StubState`.
//!
//! Synchronization model:
//! - Read-only manifest & metadata (`manifest`, `overlay_flags`, `is_uninstaller`, `hinstance`,
//!   `os_info`, `real_cmds`) are finalized before `ActiveStateGuard::install`.
//! - Cross-thread UI handles & flags (`hwnd_*`, `hicon`, `ui_dlg_visible`, `quit_flag`, `ole_hr`)
//!   use lock-free atomics.
//! - Mutable VM & UI state lives behind a lightweight non-reentrant `Win32Mutex<StubCore>`
//!   (`SRWLOCK`, zero `std::sync::Mutex` poisoning bloat) that is NEVER held across Win32
//!   UI/messaging calls, file extraction, or re-entrant VM callbacks.

use std::cell::UnsafeCell;
use std::ffi::c_void;
use std::ops::{Deref, DerefMut};
use std::ptr::{null_mut, NonNull};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, AtomicU32, Ordering};

use rsis_core::common::{
    CtlColorsSpec, CustomControlKind, ExecFlagId, OverwriteMode, RegView,
};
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
use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyWindow, HICON, WNDPROC};

use crate::container::{ContainerReader, LoadedContainer, SolidVerifyCtx};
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

    /// Converts `alter_reg_view` (`RegView` discriminant or raw `KEY_WOW64_*` bits) into Win32
    /// `KEY_WOW64_32KEY` (`0x200`) / `KEY_WOW64_64KEY` (`0x100`) / `0` SAM bits.
    pub fn reg_view_sam_bits(&self) -> i32 {
        match self.alter_reg_view {
            0 => 0,     // RegView::Default
            1 => 0x200, // RegView::View32 -> KEY_WOW64_32KEY
            2 => 0x100, // RegView::View64 -> KEY_WOW64_64KEY
            0x100 => 0x100,
            0x200 => 0x200,
            32 => 0x200,
            64 => 0x100,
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

/// Runtime control color record stored in `GWLP_USERDATA` for `WM_CTLCOLOR*`.
#[repr(C)]
pub struct RuntimeCtlColors {
    pub text: u32,
    pub bkc: u32,
    pub bkb: HBRUSH,
    pub lb_style: u32,
    pub bkmode: i32,
    pub flags: u32,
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

/// Managed Win32 file, search, heap, and font handles owned by the VM.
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

/// Mutable VM and UI state protected by `StubState::core` (`Win32Mutex`).
///
/// Lock guards MUST NEVER be held across Win32 UI/messaging calls, extraction, or VM callbacks.
pub struct StubCore {
    pub page_flags: Vec<u32>,
    pub sections: Vec<RuntimeSection>,
    pub inst_types: Vec<String>,
    pub globals: Vec<GlobalValue>,
    pub nsis_stack: Vec<String>,
    pub exec_flags: ExecFlags,
    pub exec_flags_last_used: ExecFlags,
    pub cur_lang_idx: usize,
    pub dlg_offset: i32,
    pub container: Option<ContainerReader>,
    pub caption: String,
    pub app_name_override: Option<String>,
    pub cur_page: i32,
    pub retcode: i32,
    pub delta: i32,
    pub progress_bar_pos: i32,
    pub progress_bar_len: i32,
    pub last_progress_scaled: usize,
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
    pub resources: ManagedResources,
    pub pending_receipt: RsisInstallReceipt,
    pub deferred_inplace_receipt: Option<RsisInstallReceipt>,
    pub deferred_inplace_arp_key: Option<(rsis_core::common::RegRoot, String)>,
    pub upgrade_auth_failure: Option<UpgradeAuthFailureInfo>,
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

/// RAII lease temporarily removing [`ContainerReader`] from [`StubCore`] so asset extraction,
/// progress callbacks, and `IDD_VERIFY` message pumping execute with ZERO locks held.
pub struct ContainerLease<'a> {
    state: &'a StubState,
    reader: Option<ContainerReader>,
}

impl Deref for ContainerLease<'_> {
    type Target = ContainerReader;
    #[inline]
    fn deref(&self) -> &ContainerReader {
        self.reader.as_ref().unwrap()
    }
}

impl DerefMut for ContainerLease<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut ContainerReader {
        self.reader.as_mut().unwrap()
    }
}

impl Drop for ContainerLease<'_> {
    fn drop(&mut self) {
        if let Some(r) = self.reader.take() {
            self.state.core.lock().container = Some(r);
        }
    }
}

/// Central runtime state of an executing RSIS installer or uninstaller stub.
pub struct StubState {
    // Immutable after startup / `apply_loaded_container` (before `ActiveStateGuard::install`).
    pub overlay_flags: u32,
    pub is_uninstaller: bool,
    pub manifest: RsisManifest,
    pub hinstance: HMODULE,
    pub os_info: OsInfo,
    pub real_cmds: String,

    // Pointer-stable `RuntimeCtlColors` entries referenced by `GWLP_USERDATA` on the GUI thread.
    // Boxing each entry guarantees stable heap addresses across `Vec` reallocations.
    ctl_colors: Box<[UnsafeCell<RuntimeCtlColors>]>,
    #[allow(clippy::vec_box)]
    dynamic_ctl_colors: Win32Mutex<Vec<Box<UnsafeCell<RuntimeCtlColors>>>>,
    hwnd_ctl_colors: Win32Mutex<SmallMap<usize, Box<UnsafeCell<RuntimeCtlColors>>>>,

    // Lock-free cross-thread UI handles & atomic flags.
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
    active_workers: Win32Mutex<Vec<usize>>,

    // Native built-in plugin UI states (short-lived locks, never held across Win32 calls).
    pub nsdialogs: Win32Mutex<NsDialogsState>,
    pub startmenu: Win32Mutex<StartMenuState>,

    // Short-lived non-reentrant lock around mutable VM & UI state.
    core: Win32Mutex<StubCore>,
}

// SAFETY:
// - Immutable fields (`overlay_flags`, `is_uninstaller`, `manifest`, `hinstance`, `os_info`,
//   `real_cmds`, `ctl_colors` slice length/pointers) are only mutated via `&mut StubState`
//   prior to `ActiveStateGuard::install(&state)`.
// - UI handles & flags use atomic operations.
// - `core`, `nsdialogs`, `startmenu`, and `dynamic_ctl_colors` are serialized by `Win32Mutex`.
// - `RuntimeCtlColors` elements are only mutated on the GUI thread in `handle_static_bk_color`
//   and dropped after all windows are destroyed.
unsafe impl Send for StubState {}
unsafe impl Sync for StubState {}

/// Shared bridge pointer allowing Win32 callbacks and `install_thread_proc` to reach `&StubState`
/// without ever aliasing `&mut StubState`.
#[cfg(not(test))]
static ACTIVE_STATE: AtomicPtr<StubState> = AtomicPtr::new(null_mut());

#[cfg(test)]
thread_local! {
    /// Per-thread active state in unit tests so parallel `cargo test` threads never race or
    /// restore dangling pointers across non-LIFO drop orders.
    static ACTIVE_STATE_TLS: std::cell::Cell<*mut StubState> = const { std::cell::Cell::new(null_mut()) };
}

/// Installs `state` as the active shared callback bridge target and restores the previous pointer
/// on drop.
pub struct ActiveStateGuard<'a> {
    prev: *mut StubState,
    _marker: std::marker::PhantomData<&'a StubState>,
}

impl<'a> ActiveStateGuard<'a> {
    pub fn install(state: &'a StubState) -> Self {
        let ptr = state as *const StubState as *mut StubState;
        #[cfg(not(test))]
        let prev = ACTIVE_STATE.swap(ptr, Ordering::SeqCst);
        #[cfg(test)]
        let prev = ACTIVE_STATE_TLS.with(|cell| cell.replace(ptr));
        Self {
            prev,
            _marker: std::marker::PhantomData,
        }
    }
}

impl Drop for ActiveStateGuard<'_> {
    fn drop(&mut self) {
        #[cfg(not(test))]
        ACTIVE_STATE.store(self.prev, Ordering::SeqCst);
        #[cfg(test)]
        ACTIVE_STATE_TLS.with(|cell| cell.set(self.prev));
    }
}

/// Invokes `f` with `&StubState` if an active stub state is installed.
#[inline]
pub fn with_active_state<R>(f: impl FnOnce(&StubState) -> R) -> Option<R> {
    #[cfg(not(test))]
    let raw = ACTIVE_STATE.load(Ordering::SeqCst);
    #[cfg(test)]
    let raw = ACTIVE_STATE_TLS.with(|cell| cell.get());
    let ptr = NonNull::new(raw)?;
    // SAFETY: `ActiveStateGuard` guarantees the pointee outlives all active callbacks and is only
    // ever accessed via shared `&StubState`.
    Some(f(unsafe { ptr.as_ref() }))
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
            ctl_colors: Vec::new().into_boxed_slice(),
            dynamic_ctl_colors: Win32Mutex::new(Vec::new()),
            hwnd_ctl_colors: Win32Mutex::new(SmallMap::new()),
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
            active_workers: Win32Mutex::new(Vec::new()),
            nsdialogs: Win32Mutex::new(NsDialogsState::default()),
            startmenu: Win32Mutex::new(StartMenuState::default()),
            core: Win32Mutex::new(StubCore {
                page_flags: Vec::new(),
                sections: Vec::new(),
                inst_types: Vec::new(),
                globals,
                nsis_stack: Vec::new(),
                exec_flags: ExecFlags::default(),
                exec_flags_last_used: ExecFlags::default(),
                cur_lang_idx: 0,
                dlg_offset: 0,
                container: None,
                caption: String::from(MSG_GENERIC_ERROR),
                app_name_override: None,
                cur_page: -1,
                retcode: 0,
                delta: 0,
                progress_bar_pos: 0,
                progress_bar_len: 0,
                last_progress_scaled: usize::MAX,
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
                resources: ManagedResources::default(),
                pending_receipt: RsisInstallReceipt::default(),
                deferred_inplace_receipt: None,
                deferred_inplace_arp_key: None,
                upgrade_auth_failure: None,
            }),
        }
    }

    /// Populates `StubState` from a loaded `RSISPAK` v1 container (called once before
    /// `ActiveStateGuard::install`).
    pub fn apply_loaded_container(&mut self, loaded: LoadedContainer) {
        self.overlay_flags = loaded.effective_flags;
        self.is_uninstaller = (loaded.overlay.header.flags & FLAG_UNINSTALLER) != 0;
        self.apply_manifest(loaded.manifest, Some(loaded.reader));
    }

    /// Populates `StubState` from an [`RsisManifest`] and optional [`ContainerReader`].
    pub fn apply_manifest(&mut self, manifest: RsisManifest, reader: Option<ContainerReader>) {
        let needed_globals = (manifest.num_globals as usize).max(INST_BASE_VARS_NUM);
        self.ctl_colors = manifest
            .ctl_colors
            .iter()
            .copied()
            .map(|spec| UnsafeCell::new(RuntimeCtlColors::from_spec(spec)))
            .collect::<Vec<_>>()
            .into_boxed_slice();

        let page_flags: Vec<u32> = manifest.pages.iter().map(|p| p.flags).collect();
        let sections = manifest
            .sections
            .iter()
            .cloned()
            .map(RuntimeSection::from_manifest)
            .collect();
        let inst_types_len = manifest.inst_types.len();

        self.manifest = manifest;

        let core = self.core.get_mut();
        if core.globals.len() < needed_globals {
            core.globals
                .resize(needed_globals, GlobalValue::Str(String::new()));
        }
        core.page_flags = page_flags;
        core.sections = sections;
        core.inst_types = vec![String::new(); inst_types_len];
        core.container = reader;
    }

    /// Acquires the short-lived non-reentrant core lock.
    ///
    /// Callers MUST drop the returned guard before any Win32 UI/messaging call or VM callback.
    #[inline]
    pub fn lock_core(&self) -> Win32MutexGuard<'_, StubCore> {
        self.core.lock()
    }

    /// Temporarily leases the [`ContainerReader`] out of `StubCore` so extraction runs unlocked.
    pub fn take_container(&self) -> Option<ContainerLease<'_>> {
        let reader = self.core.lock().container.take()?;
        Some(ContainerLease {
            state: self,
            reader: Some(reader),
        })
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
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms as u64);
        let mut remaining = Vec::new();
        for raw in handles {
            let h = raw as HANDLE;
            let wait_ms = deadline
                .saturating_duration_since(std::time::Instant::now())
                .as_millis()
                .min(u32::MAX as u128) as u32;
            let res = unsafe { WaitForSingleObject(h, wait_ms) };
            if res == WAIT_OBJECT_0 {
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
        self.core.lock().exec_flags
    }

    #[inline]
    pub fn with_exec_flags<R>(&self, f: impl FnOnce(&mut ExecFlags) -> R) -> R {
        let mut core = self.core.lock();
        f(&mut core.exec_flags)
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
        let core = self.core.lock();
        core.globals.get(slot).cloned().unwrap_or(GlobalValue::Null)
    }

    pub fn set_global(&self, slot: usize, value: GlobalValue) {
        let mut core = self.core.lock();
        if slot >= core.globals.len() {
            if slot > u16::MAX as usize {
                return;
            }
            core.globals.resize(slot + 1, GlobalValue::Null);
        }
        core.globals[slot] = value;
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
                if let Some(ref name) = self.core.lock().app_name_override {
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
            BuiltinId::CurrentPage => GlobalValue::Int(self.core.lock().cur_page as i64),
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
                let mut core = self.core.lock();
                core.caption = s.clone();
                core.app_name_override = Some(s);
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
                let mut core = self.core.lock();
                if v == RegView::LastUsed.to_u8() as i32 {
                    core.exec_flags.alter_reg_view = core.exec_flags_last_used.alter_reg_view;
                } else {
                    core.exec_flags_last_used.alter_reg_view = core.exec_flags.alter_reg_view;
                    core.exec_flags.alter_reg_view = v;
                }
            }
            BuiltinId::OverwriteMode => {
                let mode = OverwriteMode::from_u8(val.to_i64() as u8).unwrap_or(OverwriteMode::On);
                self.with_exec_flags(|ef| ef.overwrite_mode = mode);
            }
            BuiltinId::DetailsPrint => {
                let v = val.to_i64() as i32;
                let mut core = self.core.lock();
                if v < 0 {
                    core.exec_flags.status_update = core.exec_flags_last_used.status_update;
                } else {
                    core.exec_flags_last_used.status_update = core.exec_flags.status_update;
                    core.exec_flags.status_update = v;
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
                self.core.lock().cur_page = val.to_i64() as i32;
            }
        }
    }

    // ---- NSIS string stack (`NsisPush` / `NsisPop` / `NsisExch`) ----

    pub fn nsis_push(&self, text: String) {
        self.core.lock().nsis_stack.push(text);
    }

    pub fn nsis_pop(&self) -> Option<String> {
        self.core.lock().nsis_stack.pop()
    }

    pub fn nsis_exch(&self, depth: usize) -> Result<(), ()> {
        let mut core = self.core.lock();
        let len = core.nsis_stack.len();
        if len == 0 || depth >= len {
            return Err(());
        }
        if depth == 0 {
            return Ok(());
        }
        let top_idx = len - 1;
        let other_idx = top_idx - depth;
        core.nsis_stack.swap(top_idx, other_idx);
        Ok(())
    }

    // ---- Convenience accessors for well-known built-in variables ----

    pub fn caption(&self) -> String {
        self.core.lock().caption.clone()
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
        let cur_lang_idx = self.core.lock().cur_lang_idx;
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
        let cur_lang_idx = self.core.lock().cur_lang_idx;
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

    // ---- Pointer-stable `RuntimeCtlColors` table ----

    /// Looks up a pointer-stable `RuntimeCtlColors` entry by manifest index.
    pub fn ctl_colors_ptr(&self, idx: usize) -> *mut RuntimeCtlColors {
        self.ctl_colors
            .get(idx)
            .map(UnsafeCell::get)
            .unwrap_or(null_mut())
    }

    /// Allocates a pointer-stable dynamic `RuntimeCtlColors` entry for runtime `SetCtlColors`.
    pub fn alloc_dynamic_ctl_color(&self, spec: CtlColorsSpec) -> *mut RuntimeCtlColors {
        let boxed = Box::new(UnsafeCell::new(RuntimeCtlColors::from_spec(spec)));
        let ptr = boxed.get();
        self.dynamic_ctl_colors.lock().push(boxed);
        ptr
    }

    /// Sets or updates a pointer-stable per-HWND `RuntimeCtlColors` entry in-place, freeing any
    /// superseded `HBRUSH` without unbounded vector growth across Back/Next or theme switches.
    pub fn set_hwnd_ctl_color(&self, hwnd: HWND, spec: CtlColorsSpec) -> *mut RuntimeCtlColors {
        let mut map = self.hwnd_ctl_colors.lock();
        if let Some(existing) = map.get_mut(hwnd as usize) {
            // SAFETY: Mutated only on the GUI thread via `apply_ctl_color` / `handle_static_bk_color`.
            unsafe {
                let c = &mut *existing.get();
                if !c.bkb.is_null() {
                    DeleteObject(c.bkb as _);
                }
                *c = RuntimeCtlColors::from_spec(spec);
            }
            return existing.get();
        }
        let boxed = Box::new(UnsafeCell::new(RuntimeCtlColors::from_spec(spec)));
        let ptr = boxed.get();
        map.insert(hwnd as usize, boxed);
        ptr
    }

    /// Releases the per-HWND `RuntimeCtlColors` record (and its brush) for a destroyed control.
    pub fn free_hwnd_ctl_color(&self, hwnd: HWND) {
        let _ = self.hwnd_ctl_colors.lock().remove(hwnd as usize);
    }

    /// Validates that `ptr` is a live `RuntimeCtlColors` pointer owned by this `StubState`
    /// before dereferencing it from `GWLP_USERDATA`.
    pub fn is_valid_ctl_color_ptr(&self, ptr: *const RuntimeCtlColors) -> bool {
        if ptr.is_null() || (ptr as usize) % std::mem::align_of::<RuntimeCtlColors>() != 0 {
            return false;
        }
        let addr = ptr as usize;
        if self.ctl_colors.iter().any(|b| b.get() as usize == addr) {
            return true;
        }
        if self
            .dynamic_ctl_colors
            .lock()
            .iter()
            .any(|b| b.get() as usize == addr)
        {
            return true;
        }
        self.hwnd_ctl_colors
            .lock()
            .iter()
            .any(|(_, b)| b.get() as usize == addr)
    }

    // ---- Install Receipt & Deferred In-Place Upgrade State ----

    pub fn with_pending_receipt<R>(&self, f: impl FnOnce(&mut RsisInstallReceipt) -> R) -> R {
        let mut core = self.core.lock();
        f(&mut core.pending_receipt)
    }

    pub fn snapshot_pending_receipt(&self) -> RsisInstallReceipt {
        self.core.lock().pending_receipt.clone()
    }

    pub fn set_deferred_inplace_receipt(&self, receipt: Option<RsisInstallReceipt>) {
        self.core.lock().deferred_inplace_receipt = receipt;
    }

    pub fn take_deferred_inplace_receipt(&self) -> Option<RsisInstallReceipt> {
        self.core.lock().deferred_inplace_receipt.take()
    }

    pub fn set_deferred_inplace_arp_key(&self, key: Option<(rsis_core::common::RegRoot, String)>) {
        self.core.lock().deferred_inplace_arp_key = key;
    }

    pub fn take_deferred_inplace_arp_key(&self) -> Option<(rsis_core::common::RegRoot, String)> {
        self.core.lock().deferred_inplace_arp_key.take()
    }

    pub fn set_upgrade_auth_failure(&self, info: Option<UpgradeAuthFailureInfo>) {
        self.core.lock().upgrade_auth_failure = info;
    }

    pub fn upgrade_auth_failure(&self) -> Option<UpgradeAuthFailureInfo> {
        self.core.lock().upgrade_auth_failure.clone()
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
            {
                let mut core = self.core.lock();
                let _ = core.container.take();
                core.resources.close_all();
                core.nsis_stack.clear();
                core.custom_controls.clear();
                core.async_done_callbacks.clear();
                core.pending_status_updates.clear();
            }
            let pdir = self.plugins_dir();
            if !pdir.is_empty() {
                crate::win32_util::my_delete(self, &pdir, DEL_DIR | DEL_RECURSE | DEL_REBOOT);
            }
        } else {
            // Avoid tearing down D2D/resources/plugins dir while a worker may still reference them.
            let _ = self.core.lock().container.take();
        }
    }
}

impl Drop for StubState {
    fn drop(&mut self) {
        let _ = self.wait_for_workers(2000);
        self.core.get_mut().resources.close_all();
    }
}
