//! Runtime state container (`StubState`) for `stub`.
//!
//! All active runtime callbacks (Win32 `DialogProc` / `WndProc`, `install_thread_proc`, and
//! NSIS plug-in callbacks) receive a shared `&StubState` — NEVER an aliasing `&mut StubState`.
//!
//! Synchronization model:
//! - Read-only parsed tables (`first_header`, `entries`, `strings_raw`, `lang_tables`, `bg_font`,
//!   `is_uninstaller`, `hinstance`, `real_cmds`) are finalized before `ActiveStateGuard::install`.
//! - Cross-thread UI handles & flags (`hwnd_*`, `hicon`, `ui_dlg_visible`, `quit_flag`, `ole_hr`)
//!   use lock-free atomics.
//! - Mutable VM & UI state lives behind a lightweight non-reentrant `Win32Mutex<StubCore>`
//!   (`SRWLOCK`) that is **never** held across Win32 UI/messaging calls or plug-in callbacks.
//! - Plug-in ABI buffers (`exec_flags_and_osinfo`, `stack_top`, `extra_params`, `usrvars`) are
//!   heap-pinned behind `UnsafeCell` and accessed via raw pointers so active plug-ins' pointers
//!   remain valid even across re-entrant `ExecuteCodeSegment` callbacks.
//! - `plugins` uses its own `Win32Mutex<PluginRegistry>` and snapshots/drains before releasing
//!   the lock and invoking plug-in callbacks or `FreeLibrary`.

use std::cell::UnsafeCell;
use std::ffi::c_void;
use std::ops::{Deref, DerefMut};
use std::ptr::{null_mut, NonNull};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, Ordering};

use rsis::format::{
    lang_str_tab_index, BgFont, CommonHeader, CtlColors, Entry, ExecFlagId, ExecFlags, FirstHeader,
    LangTable, Opcode, OsInfo, Page, Section, CTLCOLORS_SIZE_32, CTLCOLORS_SIZE_64,
    INST_BASE_VARS_NUM, INST_CMDLINE, INST_EXEDIR, INST_EXEFILE, INST_EXEPATH, INST_INSTDIR,
    INST_LANG, INST_OUTDIR, INST_PLUGINSDIR, INST_TEMP, MAX_CODED, NSIS_MAX_STRLEN, NS_LANG_CODE,
    NS_SHELL_CODE, NS_SKIP_CODE, NS_VAR_CODE, PWP_DIR, PWP_UNINST,
};
use windows_sys::Win32::Foundation::{HMODULE, HWND};
use windows_sys::Win32::Graphics::Gdi::{DeleteObject, HBRUSH};
use windows_sys::Win32::UI::Controls::{HIMAGELIST, HTREEITEM};
use windows_sys::Win32::UI::WindowsAndMessaging::{HICON, WNDPROC};

use crate::fileform::{DataBlockReader, ParsedHeaderBlocks, SolidVerifyCtx};
use crate::plugin::{
    exch_stack_raw, free_all_stack_raw, pop_stack_raw, push_stack_raw, ExtraParameters,
    NsisPluginCallback, PluginRegistry, StackT, NSPIM_UNLOAD,
};
use crate::resource_ids::MSG_GENERIC_ERROR;
use crate::tchar::{
    read_tstr_ptr, validate_filename_in_place, write_tstr_raw, IS_UNICODE, TChar,
};
use crate::win32_util::{Win32Mutex, Win32MutexGuard};

/// Exact `#[repr(C)]` match to `execflags_and_osinfo` in `state.h`.
///
/// `OsInfo` MUST immediately follow `ExecFlags` at byte offset `ABI_OSINFOOFFSET` (56),
/// because `EW_GETOSINFO` (`GETOSINFO_READMEMORY`) reads relative to `&g_execflags_and_osinfo`.
#[repr(C)]
#[derive(Debug, Copy, Clone, Default)]
pub struct ExecFlagsAndOsInfo {
    pub exec_flags: ExecFlags,
    pub os_info: OsInfo,
}

/// Exact `#[repr(C)]` runtime `ctlcolors32` layout (`fileform.h`) stored in `GWLP_USERDATA`.
#[cfg(target_pointer_width = "32")]
#[repr(C)]
pub struct RuntimeCtlColors {
    pub text: u32,
    pub bkc: u32,
    pub lb_style: u32,
    pub bkb: HBRUSH,
    pub bkmode: i32,
    pub flags: u32,
}

/// Exact `#[repr(C)]` runtime `ctlcolors64` layout (`fileform.h`) stored in `GWLP_USERDATA`.
#[cfg(target_pointer_width = "64")]
#[repr(C)]
pub struct RuntimeCtlColors {
    pub text: u32,
    pub bkc: u32,
    pub bkb: HBRUSH,
    pub lb_style: u32,
    pub bkmode: i32,
    pub flags: u32,
}

impl RuntimeCtlColors {
    pub fn from_disk(c: CtlColors) -> Self {
        Self {
            text: c.text,
            bkc: c.bkc,
            lb_style: c.lb_style,
            bkb: null_mut(),
            bkmode: c.bkmode,
            flags: c.flags,
        }
    }

    /// Disk entry size in bytes for the current pointer width.
    pub const fn disk_size() -> usize {
        if cfg!(target_pointer_width = "64") {
            CTLCOLORS_SIZE_64
        } else {
            CTLCOLORS_SIZE_32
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

/// Runtime section combining disk metadata with mutable display name (`section::name`).
#[derive(Debug, Clone)]
pub struct RuntimeSection {
    pub meta: Section,
    pub name: String,
}

impl RuntimeSection {
    pub fn from_meta(meta: Section) -> Self {
        Self {
            meta,
            name: String::new(),
        }
    }
}

/// Component selection page transient UI state (`SelProc`).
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

/// Heap-pinned ABI cells whose addresses are exposed to external NSIS plug-in DLLs.
pub struct PluginAbiStorage {
    pub exec_flags_and_osinfo: UnsafeCell<ExecFlagsAndOsInfo>,
    pub stack_top: UnsafeCell<*mut StackT>,
    pub extra_params: UnsafeCell<ExtraParameters>,
}

/// Mutable VM and UI state protected by `StubState::core` (`Win32Mutex`).
///
/// Lock guards MUST NEVER be held across Win32 calls that pump messages, invoke window procs,
/// show modal dialogs, or call plug-in exports.
pub struct StubCore {
    pub header: CommonHeader,
    pub pages: Vec<Page>,
    pub sections: Vec<RuntimeSection>,
    pub cur_lang_idx: usize,
    pub dlg_offset: i32,
    pub exec_flags_last_used: ExecFlags,
    pub status_update_hack: i32,
    pub datablock: Option<DataBlockReader>,
    pub caption: String,
    pub cur_page: i32,
    pub retcode: i32,
    pub delta: i32,
    pub progress_bar_pos: i32,
    pub progress_bar_len: i32,
    pub last_progress_scaled: usize,
    pub status_tmp: String,
    pub selcom: SelComState,
    pub dir_dont_set_def_style: bool,
    pub lic_ignore_wm_command: bool,
    pub lic_stream_bytes: Vec<u8>,
    pub lic_stream_pos: usize,
}

/// RAII lease temporarily removing `DataBlockReader` from `StubCore` so extraction, progress
/// callbacks, and `IDD_VERIFY` message pumping execute with ZERO locks held.
pub struct DatablockLease<'a> {
    state: &'a StubState,
    reader: Option<DataBlockReader>,
}

impl Deref for DatablockLease<'_> {
    type Target = DataBlockReader;
    #[inline]
    fn deref(&self) -> &DataBlockReader {
        self.reader.as_ref().unwrap()
    }
}

impl DerefMut for DatablockLease<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut DataBlockReader {
        self.reader.as_mut().unwrap()
    }
}

impl Drop for DatablockLease<'_> {
    fn drop(&mut self) {
        if let Some(db) = self.reader.take() {
            self.state.core.lock().datablock = Some(db);
        }
    }
}

/// Central runtime state of an executing NSIS installer/uninstaller stub.
pub struct StubState {
    // Immutable after startup / `apply_parsed_headers` (before `ActiveStateGuard::install`)
    pub first_header: FirstHeader,
    pub entries: Vec<Entry>,
    pub strings_raw: Vec<u8>,
    pub lang_tables: Vec<LangTable>,
    pub bg_font: Option<BgFont>,
    pub is_uninstaller: bool,
    pub hinstance: HMODULE,
    pub real_cmds: String,

    // Pointer-stable `RuntimeCtlColors` table referenced by `GWLP_USERDATA` on the GUI thread.
    ctl_colors: Box<[UnsafeCell<RuntimeCtlColors>]>,

    // Heap-pinned plug-in ABI storage & contiguous `g_usrvars` (`num_vars * NSIS_MAX_STRLEN`).
    abi: Box<PluginAbiStorage>,
    usrvars: Box<[UnsafeCell<TChar>]>,
    num_vars: usize,

    // Lock-free cross-thread UI handles & flags.
    hwnd_parent: AtomicPtr<c_void>,
    hwnd_cur: AtomicPtr<c_void>,
    hwnd_bg: AtomicPtr<c_void>,
    hwnd_ok: AtomicPtr<c_void>,
    hwnd_cancel: AtomicPtr<c_void>,
    hwnd_inst_list: AtomicPtr<c_void>,
    hwnd_inst_text: AtomicPtr<c_void>,
    hwnd_inst_button: AtomicPtr<c_void>,
    hicon: AtomicPtr<c_void>,
    ui_dlg_visible: AtomicBool,
    quit_flag: AtomicI32,
    ole_hr: AtomicI32,

    // Dedicated plug-in callback registry lock (always unlocked before invoking callbacks).
    plugins: Win32Mutex<PluginRegistry>,

    // Short-lived non-reentrant lock around mutable VM/UI state and Rust ABI accesses.
    core: Win32Mutex<StubCore>,
}

// SAFETY:
// - Immutable fields (`first_header`, `entries`, `strings_raw`, `lang_tables`, `bg_font`,
//   `is_uninstaller`, `hinstance`, `real_cmds`, `num_vars`) are only mutated via `&mut StubState`
//   prior to `ActiveStateGuard::install(&state)`.
// - UI handles/flags use atomic operations.
// - `core` and `plugins` are serialized by Win32 `SRWLOCK`s.
// - `abi` and `usrvars` Rust accesses are serialized by `core` via raw pointers.
// - `ctl_colors` elements are mutated only on the GUI thread in `handle_static_bk_color` and
//   dropped only after all windows are destroyed.
unsafe impl Send for StubState {}
unsafe impl Sync for StubState {}

/// Shared bridge pointer allowing Win32 callbacks, `install_thread_proc`, and NSIS plug-in
/// callbacks to reach `&StubState` without ever aliasing `&mut StubState`.
static ACTIVE_STATE: AtomicPtr<StubState> = AtomicPtr::new(null_mut());

/// Installs `state` as the active shared callback bridge target and restores the previous pointer on drop.
///
/// Taking `&StubState` (shared reference) enforces at compile time that no `&mut StubState`
/// exists anywhere on the call stack while callbacks can re-enter.
pub struct ActiveStateGuard<'a> {
    prev: *mut StubState,
    _marker: std::marker::PhantomData<&'a StubState>,
}

impl<'a> ActiveStateGuard<'a> {
    pub fn install(state: &'a StubState) -> Self {
        let ptr = state as *const StubState as *mut StubState;
        let prev = ACTIVE_STATE.swap(ptr, Ordering::SeqCst);
        Self {
            prev,
            _marker: std::marker::PhantomData,
        }
    }
}

impl Drop for ActiveStateGuard<'_> {
    fn drop(&mut self) {
        ACTIVE_STATE.store(self.prev, Ordering::SeqCst);
    }
}

/// Invokes `f` with `&StubState` if an active stub state is installed.
#[inline]
pub fn with_active_state<R>(f: impl FnOnce(&StubState) -> R) -> Option<R> {
    let ptr = NonNull::new(ACTIVE_STATE.load(Ordering::SeqCst))?;
    // SAFETY: `ActiveStateGuard` guarantees the pointee outlives all active callbacks
    // and is only ever accessed via shared `&StubState`.
    Some(f(unsafe { ptr.as_ref() }))
}

// Plug-in ABI callback trampolines (`extern "system"` = `NSISCALL`).

unsafe extern "system" fn abi_execute_code_segment(pos: i32, hwnd_progress: HWND) -> i32 {
    with_active_state(|state| crate::exec::execute_code_segment(state, pos, hwnd_progress))
        .unwrap_or(0)
}

unsafe extern "system" fn abi_validate_filename(ptr: *mut TChar) {
    validate_filename_in_place(ptr);
}

unsafe extern "system" fn abi_register_plugin_callback(
    dll: HMODULE,
    proc: NsisPluginCallback,
) -> i32 {
    with_active_state(|state| state.register_plugin_callback(dll, proc)).unwrap_or(-1)
}

fn alloc_usrvars(num_vars: usize) -> Box<[UnsafeCell<TChar>]> {
    let total = num_vars * NSIS_MAX_STRLEN;
    let mut v = Vec::with_capacity(total);
    v.resize_with(total, || UnsafeCell::new(0 as TChar));
    v.into_boxed_slice()
}

impl StubState {
    /// Creates an initial `StubState` before headers are loaded.
    pub fn new(hinstance: HMODULE, os_info: OsInfo) -> Self {
        let initial_vars = INST_BASE_VARS_NUM as usize;
        let usrvars = alloc_usrvars(initial_vars);

        let abi = Box::new(PluginAbiStorage {
            exec_flags_and_osinfo: UnsafeCell::new(ExecFlagsAndOsInfo {
                exec_flags: ExecFlags::default(),
                os_info,
            }),
            stack_top: UnsafeCell::new(null_mut()),
            extra_params: UnsafeCell::new(ExtraParameters {
                exec_flags: null_mut(),
                execute_code_segment: abi_execute_code_segment,
                validate_filename: abi_validate_filename,
                register_plugin_callback: abi_register_plugin_callback,
            }),
        });
        unsafe {
            let ef_ptr = std::ptr::addr_of_mut!((*abi.exec_flags_and_osinfo.get()).exec_flags);
            (*abi.extra_params.get()).exec_flags = ef_ptr;
        }

        Self {
            first_header: FirstHeader::new(0, 0, 0),
            entries: Vec::new(),
            strings_raw: if IS_UNICODE { vec![0, 0] } else { vec![0] },
            lang_tables: Vec::new(),
            bg_font: None,
            is_uninstaller: false,
            hinstance,
            real_cmds: String::new(),
            ctl_colors: Vec::new().into_boxed_slice(),
            abi,
            usrvars,
            num_vars: initial_vars,
            hwnd_parent: AtomicPtr::new(null_mut()),
            hwnd_cur: AtomicPtr::new(null_mut()),
            hwnd_bg: AtomicPtr::new(null_mut()),
            hwnd_ok: AtomicPtr::new(null_mut()),
            hwnd_cancel: AtomicPtr::new(null_mut()),
            hwnd_inst_list: AtomicPtr::new(null_mut()),
            hwnd_inst_text: AtomicPtr::new(null_mut()),
            hwnd_inst_button: AtomicPtr::new(null_mut()),
            hicon: AtomicPtr::new(null_mut()),
            ui_dlg_visible: AtomicBool::new(false),
            quit_flag: AtomicI32::new(0),
            ole_hr: AtomicI32::new(0),
            plugins: Win32Mutex::new(PluginRegistry::new()),
            core: Win32Mutex::new(StubCore {
                header: CommonHeader::default(),
                pages: Vec::new(),
                sections: Vec::new(),
                cur_lang_idx: 0,
                dlg_offset: 0,
                exec_flags_last_used: ExecFlags::default(),
                status_update_hack: 0,
                datablock: None,
                caption: String::from(MSG_GENERIC_ERROR),
                cur_page: -1,
                retcode: 0,
                delta: 0,
                progress_bar_pos: 0,
                progress_bar_len: 0,
                last_progress_scaled: usize::MAX,
                status_tmp: String::new(),
                selcom: SelComState::default(),
                dir_dont_set_def_style: false,
                lic_ignore_wm_command: false,
                lic_stream_bytes: Vec::new(),
                lic_stream_pos: 0,
            }),
        }
    }

    /// Populates `StubState` from parsed header blocks (called once before `ActiveStateGuard::install`),
    /// resizing `usrvars` if needed while preserving all pre-populated startup variables.
    pub fn apply_parsed_headers(
        &mut self,
        first_header: FirstHeader,
        blocks: ParsedHeaderBlocks,
        datablock: DataBlockReader,
    ) {
        let needed_vars = compute_needed_vars(&blocks.pages, &blocks.entries, &blocks.strings_raw);
        if needed_vars > self.num_vars {
            let new_buf = alloc_usrvars(needed_vars);
            let old_len = self.usrvars.len();
            unsafe {
                std::ptr::copy_nonoverlapping(
                    self.usrvars.as_ptr() as *const TChar,
                    (&*new_buf as *const [UnsafeCell<TChar>]) as *mut TChar,
                    old_len,
                );
            }
            self.usrvars = new_buf;
            self.num_vars = needed_vars;
        }

        self.is_uninstaller = first_header.is_uninstall();
        self.first_header = first_header;
        self.entries = blocks.entries;
        self.strings_raw = blocks.strings_raw;
        self.lang_tables = blocks.lang_tables;
        self.ctl_colors = blocks
            .ctl_colors
            .into_iter()
            .map(|c| UnsafeCell::new(RuntimeCtlColors::from_disk(c)))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        self.bg_font = blocks.bg_font;

        let core = self.core.get_mut();
        core.header = blocks.header;
        core.pages = blocks.pages;
        core.sections = blocks
            .sections
            .into_iter()
            .map(RuntimeSection::from_meta)
            .collect();
        core.datablock = Some(datablock);
    }

    /// Acquires the short-lived non-reentrant core lock.
    ///
    /// Callers MUST drop the returned guard before any Win32 UI/messaging call or plug-in call.
    #[inline]
    pub fn lock_core(&self) -> Win32MutexGuard<'_, StubCore> {
        self.core.lock()
    }

    /// Temporarily leases the `DataBlockReader` out of `StubCore` so extraction runs unlocked.
    pub fn take_datablock(&self) -> Option<DatablockLease<'_>> {
        let reader = self.core.lock().datablock.take()?;
        Some(DatablockLease {
            state: self,
            reader: Some(reader),
        })
    }

    // ---- Lock-free UI handles & atomic flags ----

    #[inline]
    pub fn hwnd_parent(&self) -> HWND {
        self.hwnd_parent.load(Ordering::Acquire)
    }
    #[inline]
    pub fn set_hwnd_parent(&self, h: HWND) {
        self.hwnd_parent.store(h, Ordering::Release);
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
    #[inline]
    pub fn ole_hr(&self) -> i32 {
        self.ole_hr.load(Ordering::Acquire)
    }
    #[inline]
    pub fn set_ole_hr(&self, hr: i32) {
        self.ole_hr.store(hr, Ordering::Release);
    }
    #[inline]
    pub fn or_ole_hr(&self, hr: i32) {
        self.ole_hr.fetch_or(hr, Ordering::AcqRel);
    }

    // ---- Solid verify context (H7) ----

    pub fn solid_verify_ctx(&self) -> SolidVerifyCtx {
        let silent = self.exec_flags_snapshot().silent != 0;
        let parent_visible = !self.hwnd_parent().is_null() && self.ui_dlg_visible();
        SolidVerifyCtx {
            hinstance: self.hinstance,
            show_verify_dlg: !silent && !parent_visible,
        }
    }

    // ---- Synchronized `ExecFlags` & `OsInfo` accessors (via raw pointer, no `&mut` alias) ----

    #[inline]
    pub fn exec_flags_snapshot(&self) -> ExecFlags {
        let _guard = self.core.lock();
        unsafe { std::ptr::read(std::ptr::addr_of!((*self.abi.exec_flags_and_osinfo.get()).exec_flags)) }
    }

    #[inline]
    pub fn with_exec_flags<R>(&self, f: impl FnOnce(&mut ExecFlags) -> R) -> R {
        let _guard = self.core.lock();
        unsafe {
            let ptr = std::ptr::addr_of_mut!((*self.abi.exec_flags_and_osinfo.get()).exec_flags);
            let mut copy = std::ptr::read(ptr);
            let r = f(&mut copy);
            std::ptr::write(ptr, copy);
            r
        }
    }

    #[inline]
    pub fn os_info(&self) -> OsInfo {
        let _guard = self.core.lock();
        unsafe { std::ptr::read(std::ptr::addr_of!((*self.abi.exec_flags_and_osinfo.get()).os_info)) }
    }

    #[cfg(test)]
    #[inline]
    pub fn os_info_mut(&mut self) -> &mut OsInfo {
        &mut self.abi.exec_flags_and_osinfo.get_mut().os_info
    }

    #[inline]
    pub fn exec_flags_and_osinfo_addr(&self) -> usize {
        self.abi.exec_flags_and_osinfo.get() as usize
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
    pub fn get_flag_by_id(&self, id: i32) -> i32 {
        ExecFlagId::from_u32(id as u32)
            .map(|fid| self.exec_flags_snapshot().get_field(fid))
            .unwrap_or(0)
    }

    #[inline]
    pub fn set_flag_by_id(&self, id: i32, val: i32) {
        if let Some(fid) = ExecFlagId::from_u32(id as u32) {
            self.with_exec_flags(|ef| ef.set_field(fid, val));
        }
    }

    // ---- Synchronized `usrvars` accessors (raw pointer writes/reads preserve plugin provenance) ----

    #[inline]
    fn usrvars_base_ptr(&self) -> *mut TChar {
        (&*self.usrvars as *const [UnsafeCell<TChar>]) as *mut TChar
    }

    /// Reads variable slot `var_idx` from the contiguous `usrvars` buffer.
    pub fn get_var(&self, var_idx: usize) -> String {
        if var_idx >= self.num_vars {
            return String::new();
        }
        let _guard = self.core.lock();
        unsafe { read_tstr_ptr(self.usrvars_base_ptr().add(var_idx * NSIS_MAX_STRLEN)) }
    }

    /// Writes `value` into variable slot `var_idx` (NUL-terminated, truncated to `NSIS_MAX_STRLEN - 1`).
    pub fn set_var(&self, var_idx: usize, value: &str) {
        if var_idx >= self.num_vars {
            return;
        }
        let _guard = self.core.lock();
        unsafe {
            write_tstr_raw(
                self.usrvars_base_ptr().add(var_idx * NSIS_MAX_STRLEN),
                NSIS_MAX_STRLEN,
                value,
            );
        }
    }

    /// Returns a raw `*mut TChar` pointer to slot `var_idx` (or base pointer when `var_idx == 0`).
    #[cfg(test)]
    pub fn var_ptr_mut(&self, var_idx: usize) -> *mut TChar {
        if var_idx >= self.num_vars {
            return self.usrvars_base_ptr();
        }
        unsafe { self.usrvars_base_ptr().add(var_idx * NSIS_MAX_STRLEN) }
    }

    /// Returns raw ABI pointers needed to invoke an external NSIS plug-in DLL export
    /// without holding any Rust lock or `&mut` reference.
    pub fn plugin_call_args(
        &self,
    ) -> (HWND, *mut TChar, *mut *mut StackT, *mut ExtraParameters) {
        (
            self.hwnd_parent(),
            self.usrvars_base_ptr(),
            self.abi.stack_top.get(),
            self.abi.extra_params.get(),
        )
    }

    #[cfg(test)]
    pub fn extra_params_ptr(&self) -> *const ExtraParameters {
        self.abi.extra_params.get() as *const ExtraParameters
    }

    // ---- Synchronized NSIS GlobalAlloc stack operations ----

    pub fn push_stack(&self, text: &str) {
        let _guard = self.core.lock();
        unsafe { push_stack_raw(self.abi.stack_top.get(), text) }
    }

    pub fn pop_stack(&self) -> Option<String> {
        let _guard = self.core.lock();
        unsafe { pop_stack_raw(self.abi.stack_top.get()) }
    }

    pub fn exch_stack(&self, count: usize) -> Result<(), ()> {
        let _guard = self.core.lock();
        unsafe { exch_stack_raw(self.abi.stack_top.get(), count) }
    }

    // ---- Convenience accessors for well-known built-in variables & core fields ----

    pub fn header_flags(&self) -> u32 {
        self.core.lock().header.flags
    }
    pub fn caption(&self) -> String {
        self.core.lock().caption.clone()
    }
    pub fn cmdline(&self) -> String {
        self.get_var(INST_CMDLINE as usize)
    }
    pub fn set_cmdline(&self, s: &str) {
        self.set_var(INST_CMDLINE as usize, s);
    }
    pub fn instdir(&self) -> String {
        self.get_var(INST_INSTDIR as usize)
    }
    pub fn set_instdir(&self, s: &str) {
        self.set_var(INST_INSTDIR as usize, s);
    }
    pub fn outdir(&self) -> String {
        self.get_var(INST_OUTDIR as usize)
    }
    pub fn set_outdir(&self, s: &str) {
        self.set_var(INST_OUTDIR as usize, s);
    }
    pub fn exedir(&self) -> String {
        self.get_var(INST_EXEDIR as usize)
    }
    pub fn set_exedir(&self, s: &str) {
        self.set_var(INST_EXEDIR as usize, s);
    }
    pub fn language(&self) -> String {
        self.get_var(INST_LANG as usize)
    }
    pub fn set_language_var(&self, s: &str) {
        self.set_var(INST_LANG as usize, s);
    }
    pub fn temp_dir_var(&self) -> String {
        self.get_var(INST_TEMP as usize)
    }
    pub fn set_temp_dir_var(&self, s: &str) {
        self.set_var(INST_TEMP as usize, s);
    }
    pub fn plugins_dir(&self) -> String {
        self.get_var(INST_PLUGINSDIR as usize)
    }
    #[cfg(test)]
    pub fn set_plugins_dir(&self, s: &str) {
        self.set_var(INST_PLUGINSDIR as usize, s);
    }
    pub fn exe_path(&self) -> String {
        self.get_var(INST_EXEPATH as usize)
    }
    pub fn set_exe_path(&self, s: &str) {
        self.set_var(INST_EXEPATH as usize, s);
    }
    #[cfg(test)]
    pub fn exe_file(&self) -> String {
        self.get_var(INST_EXEFILE as usize)
    }
    pub fn set_exe_file(&self, s: &str) {
        self.set_var(INST_EXEFILE as usize, s);
    }

    // ---- Plug-in callback registry (lock ALWAYS released before callbacks / FreeLibrary) ----

    pub fn register_plugin_callback(&self, dll: HMODULE, proc: NsisPluginCallback) -> i32 {
        self.plugins.lock().register(dll, proc)
    }

    pub fn can_unload_plugin(&self, dll: HMODULE) -> bool {
        self.plugins.lock().can_unload(dll)
    }

    pub fn send_plugin_msg(&self, msg: i32) {
        let procs = self.plugins.lock().snapshot_callbacks();
        for proc in procs {
            unsafe {
                proc(msg);
            }
        }
    }

    pub fn unload_all_plugins(&self) {
        self.send_plugin_msg(NSPIM_UNLOAD);
        let dlls = self.plugins.lock().take_all_dlls();
        PluginRegistry::free_dlls(dlls);
    }

    // ---- String & language table lookups ----

    /// Resolves a possibly-negative `strtab` index into a raw string table offset
    /// (`GetNSISTab` in `util.h`).
    pub fn resolve_strtab(&self, strtab: i32) -> usize {
        if let Some(lang_idx) = lang_str_tab_index(strtab) {
            let cur_lang_idx = self.core.lock().cur_lang_idx;
            if let Some(lt) = self.lang_tables.get(cur_lang_idx) {
                if let Some(&mapped) = lt.strings.get(lang_idx) {
                    return mapped.max(0) as usize;
                }
            }
            0
        } else {
            strtab.max(0) as usize
        }
    }

    /// Looks up a language string table entry directly (`LANG_STR_TAB(neg_id)`).
    pub fn lang_str_tab(&self, neg_id: i32) -> i32 {
        if let Some(lang_idx) = lang_str_tab_index(neg_id) {
            let cur_lang_idx = self.core.lock().cur_lang_idx;
            if let Some(lt) = self.lang_tables.get(cur_lang_idx) {
                return lt.strings.get(lang_idx).copied().unwrap_or(0);
            }
        }
        0
    }

    /// Reads a raw unprocessed string from `NB_STRINGS` (`GetNSISStringNP`), decoded to Rust `String`.
    pub fn get_nsis_string_np(&self, offset: usize) -> String {
        if IS_UNICODE {
            let byte_off = offset.saturating_mul(2);
            if byte_off >= self.strings_raw.len() {
                return String::new();
            }
            let slice = &self.strings_raw[byte_off..];
            let mut units = Vec::new();
            let mut i = 0usize;
            while i + 1 < slice.len() {
                let cu = u16::from_le_bytes([slice[i], slice[i + 1]]);
                if cu == 0 {
                    break;
                }
                units.push(cu);
                i += 2;
            }
            String::from_utf16_lossy(&units)
        } else {
            if offset >= self.strings_raw.len() {
                return String::new();
            }
            crate::tchar::acp_bytes_to_str(&self.strings_raw[offset..])
        }
    }

    /// Looks up a pointer-stable `RuntimeCtlColors` entry by byte offset into `NB_CTLCOLORS`.
    pub fn ctl_colors_ptr(&self, byte_offset: i32) -> *mut RuntimeCtlColors {
        if byte_offset < 0 {
            return null_mut();
        }
        let disk_sz = RuntimeCtlColors::disk_size();
        let idx = (byte_offset as usize) / disk_sz;
        self.ctl_colors
            .get(idx)
            .map(UnsafeCell::get)
            .unwrap_or(null_mut())
    }

    /// Releases datablock handles, unloads plugins, deletes `$PLUGINSDIR`, and frees remaining stack nodes.
    pub fn cleanup(&self) {
        let _ = self.core.lock().datablock.take();
        self.unload_all_plugins();
        let pdir = self.plugins_dir();
        if !pdir.is_empty() {
            crate::win32_util::my_delete(
                self,
                &pdir,
                rsis::format::DEL_DIR | rsis::format::DEL_RECURSE | rsis::format::DEL_REBOOT,
            );
        }
        let _guard = self.core.lock();
        unsafe {
            free_all_stack_raw(self.abi.stack_top.get());
        }
    }
}

impl Drop for StubState {
    fn drop(&mut self) {
        unsafe {
            free_all_stack_raw(self.abi.stack_top.get());
        }
    }
}

/// Scans `pages`, `entries`, and `strings_raw` to determine the required `usrvars` slot count,
/// returning at least `256` (and at least `INST_BASE_VARS_NUM`).
pub fn compute_needed_vars(pages: &[Page], entries: &[Entry], strings_raw: &[u8]) -> usize {
    let mut max_var: usize = (INST_BASE_VARS_NUM as usize).saturating_sub(1);

    let mut observe = |idx: i32| {
        if idx >= 0 && (idx as usize) <= MAX_CODED as usize {
            max_var = max_var.max(idx as usize);
        }
    };

    for page in pages {
        if page.wndproc_id == PWP_DIR || page.wndproc_id == PWP_UNINST {
            observe(page.parms[4]);
        }
    }

    for entry in entries {
        let p = entry.offsets;
        match entry.which {
            Opcode::GetFlag
            | Opcode::SearchPath
            | Opcode::GetTempFileName
            | Opcode::StrLen
            | Opcode::AssignVar
            | Opcode::ReadEnvStr
            | Opcode::IntOp
            | Opcode::IntFmt
            | Opcode::GetDlgItem
            | Opcode::CreateFont
            | Opcode::ReadIniStr
            | Opcode::ReadRegStr
            | Opcode::RegEnum
            | Opcode::FClose
            | Opcode::FOpen
            | Opcode::FPuts
            | Opcode::FPutWs
            | Opcode::FindClose => {
                observe(p[0]);
            }
            Opcode::PushPop => {
                if p[1] != 0 && p[2] == 0 {
                    observe(p[0]);
                }
            }
            Opcode::FindWindow | Opcode::SendMessage | Opcode::LoadAndSetImage => {
                if p[0] >= 0 {
                    observe(p[0]);
                }
            }
            Opcode::GetFullPathName | Opcode::GetOsInfo => {
                observe(p[1]);
            }
            Opcode::SectionSet => {
                // `p[1]` is an output variable ONLY for GET (`p[2] >= 0`); for SET (`p[2] < 0`)
                // `p[1]` is a string-table offset or 0.
                if p[2] >= 0 {
                    observe(p[1]);
                }
            }
            Opcode::InstTypeSet => {
                // `p[1]` is an output variable ONLY for GET (`p[2] == 0`); for SET (`p[2] != 0`)
                // `p[1]` is a string-table offset.
                if p[2] == 0 {
                    observe(p[1]);
                }
            }
            Opcode::Execute => {
                if p[1] >= 0 {
                    observe(p[1]);
                }
            }
            Opcode::GetFileTime
            | Opcode::GetDllVersion
            | Opcode::FGets
            | Opcode::FGetWs
            | Opcode::FindNext
            | Opcode::FindFirst => {
                observe(p[0]);
                observe(p[1]);
            }
            Opcode::FSeek => {
                observe(p[0]);
                if p[1] >= 0 {
                    observe(p[1]);
                }
            }
            Opcode::Nop | Opcode::Call => {
                if p[0] < 0 {
                    observe(-(p[0] + 1));
                }
            }
            Opcode::IfFileExists | Opcode::IsWindow => {
                if p[1] < 0 {
                    observe(-(p[1] + 1));
                }
                if p[2] < 0 {
                    observe(-(p[2] + 1));
                }
            }
            Opcode::IfFlag => {
                if p[0] < 0 {
                    observe(-(p[0] + 1));
                }
                if p[1] < 0 {
                    observe(-(p[1] + 1));
                }
            }
            Opcode::StrCmp => {
                if p[2] < 0 {
                    observe(-(p[2] + 1));
                }
                if p[3] < 0 {
                    observe(-(p[3] + 1));
                }
            }
            Opcode::IntCmp => {
                for &slot in &p[2..=4] {
                    if slot < 0 {
                        observe(-(slot + 1));
                    }
                }
            }
            Opcode::MessageBox => {
                if p[3] < 0 {
                    observe(-(p[3] + 1));
                }
                if p[5] < 0 {
                    observe(-(p[5] + 1));
                }
            }
            _ => {}
        }
    }

    // Scan NB_STRINGS for NS_VAR_CODE escapes
    if IS_UNICODE {
        let mut i = 0usize;
        while i + 1 < strings_raw.len() {
            let cu = u16::from_le_bytes([strings_raw[i], strings_raw[i + 1]]);
            i += 2;
            if cu == NS_VAR_CODE as u16 {
                if i + 1 < strings_raw.len() {
                    let word = u16::from_le_bytes([strings_raw[i], strings_raw[i + 1]]);
                    i += 2;
                    let idx = rsis::format::decode_short_u16(word) as usize;
                    max_var = max_var.max(idx);
                }
            } else if cu == NS_LANG_CODE as u16
                || cu == NS_SHELL_CODE as u16
                || cu == NS_SKIP_CODE as u16
            {
                i = (i + 2).min(strings_raw.len());
            }
        }
    } else {
        let mut i = 0usize;
        while i < strings_raw.len() {
            let b = strings_raw[i];
            i += 1;
            if b == NS_VAR_CODE {
                if i + 1 < strings_raw.len() {
                    let idx =
                        rsis::format::decode_short(strings_raw[i], strings_raw[i + 1]) as usize;
                    i += 2;
                    max_var = max_var.max(idx);
                }
            } else if b == NS_LANG_CODE || b == NS_SHELL_CODE {
                i = (i + 2).min(strings_raw.len());
            } else if b == NS_SKIP_CODE {
                i = (i + 1).min(strings_raw.len());
            }
        }
    }

    (max_var + 1).max(256)
}
