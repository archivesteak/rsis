//! Runtime state container (`StubState`) for `stub`.
//!
//! Replaces NSIS's scattered C globals with a single cleanly owned struct passed explicitly
//! as `&mut StubState`, bridged to Win32 `DialogProc` / `WndProc` / plug-in callbacks via
//! a single lightweight `AtomicPtr<StubState>`.

use std::sync::atomic::{AtomicPtr, Ordering};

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

use crate::fileform::{DataBlockReader, ParsedHeaderBlocks};
use crate::plugin::{
    free_all_stack, ExtraParameters, NsisPluginCallback, PluginRegistry, StackT,
};
use crate::resource_ids::MSG_GENERIC_ERROR;
use crate::tchar::{read_tstr, validate_filename_in_place, write_tstr, IS_UNICODE, TChar};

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
            bkb: std::ptr::null_mut(),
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
            self.bkb = std::ptr::null_mut();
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
    pub section_hack_hwnd: HWND,
}

impl Default for SelComState {
    fn default() -> Self {
        Self {
            tree_items: Vec::new(),
            image_list: 0,
            old_tree_wndproc: None,
            last_selected_tree_item: -1,
            section_hack_hwnd: std::ptr::null_mut(),
        }
    }
}

/// Central runtime state of an executing NSIS installer/uninstaller stub.
pub struct StubState {
    // Parsed headers and blocks
    pub first_header: FirstHeader,
    pub header: CommonHeader,
    pub pages: Vec<Page>,
    pub sections: Vec<RuntimeSection>,
    pub entries: Vec<Entry>,
    pub strings_raw: Vec<u8>,
    pub lang_tables: Vec<LangTable>,
    pub cur_lang_idx: usize,
    pub dlg_offset: i32,
    pub ctl_colors: Box<[RuntimeCtlColors]>,
    pub bg_font: Option<BgFont>,

    // Execution flags & OS version info (heap-pinned for stable ABI pointer)
    pub exec_flags_and_osinfo: Box<ExecFlagsAndOsInfo>,
    pub exec_flags_last_used: ExecFlags,
    pub status_update_hack: i32,

    // Contiguous heap-allocated `g_usrvars` buffer: `num_vars * NSIS_MAX_STRLEN` `TChar`s
    pub usrvars: Box<[TChar]>,
    pub num_vars: usize,

    // NSIS GlobalAlloc(GPTR) stack & Plugin ABI bridge
    pub stack_top: *mut StackT,
    pub extra_params: Box<ExtraParameters>,
    pub plugins: PluginRegistry,

    // Datablock reader (self exe / solid stream)
    pub datablock: Option<DataBlockReader>,

    // Runtime flags & UI handles
    pub is_uninstaller: bool,
    pub ole_hr: i32,
    pub quit_flag: i32,
    pub caption: String,
    pub hinstance: HMODULE,
    pub hwnd_parent: HWND,
    pub hwnd_cur: HWND,
    pub hwnd_bg: HWND,
    pub hwnd_ok: HWND,
    pub hwnd_cancel: HWND,
    pub hwnd_inst_list: HWND,
    pub hwnd_inst_text: HWND,
    pub hwnd_inst_button: HWND,
    pub hicon: HICON,
    pub ui_dlg_visible: bool,
    pub cur_page: i32,
    pub retcode: i32,
    pub delta: i32,
    pub progress_bar_pos: i32,
    pub progress_bar_len: i32,
    pub status_tmp: String,
    pub selcom: SelComState,
    pub dir_dont_set_def_style: bool,
    pub lic_ignore_wm_command: bool,
    pub lic_stream_bytes: Vec<u8>,
    pub lic_stream_pos: usize,
    pub real_cmds: String,
    pub temp_dir: String,
}

/// Bridge pointer allowing Win32 callbacks and NSIS plug-in callbacks to reach `StubState`.
static ACTIVE_STATE: AtomicPtr<StubState> = AtomicPtr::new(std::ptr::null_mut());

/// Installs `state` as the active callback bridge target and restores the previous pointer on drop.
pub struct ActiveStateGuard {
    prev: *mut StubState,
}

impl ActiveStateGuard {
    pub fn install(state: &mut StubState) -> Self {
        let prev = ACTIVE_STATE.swap(state as *mut StubState, Ordering::SeqCst);
        Self { prev }
    }
}

impl Drop for ActiveStateGuard {
    fn drop(&mut self) {
        ACTIVE_STATE.store(self.prev, Ordering::SeqCst);
    }
}

/// Returns the active `*mut StubState` for Win32/plug-in FFI callbacks.
#[inline]
pub fn active_state_ptr() -> *mut StubState {
    ACTIVE_STATE.load(Ordering::SeqCst)
}

/// Invokes `f` with `&mut StubState` if an active stub state is installed.
///
/// # Safety
/// Must only be called from Win32 callbacks or plug-in callbacks while `ActiveStateGuard` is live.
pub unsafe fn with_active_state<R>(f: impl FnOnce(&mut StubState) -> R) -> Option<R> {
    let ptr = active_state_ptr();
    if ptr.is_null() {
        None
    } else {
        Some(f(&mut *ptr))
    }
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
    with_active_state(|state| state.plugins.register(dll, proc)).unwrap_or(-1)
}

impl StubState {
    /// Creates an initial `StubState` before headers are loaded (enough for startup,
    /// command-line parsing, temp directory validation, and `load_headers`).
    pub fn new(hinstance: HMODULE, os_info: OsInfo) -> Self {
        let initial_vars = 256usize;
        let usrvars = vec![0 as TChar; initial_vars * NSIS_MAX_STRLEN].into_boxed_slice();
        let mut exec_flags_and_osinfo = Box::new(ExecFlagsAndOsInfo {
            exec_flags: ExecFlags::default(),
            os_info,
        });
        let exec_flags_ptr: *mut ExecFlags = &mut exec_flags_and_osinfo.exec_flags;
        let extra_params = Box::new(ExtraParameters {
            exec_flags: exec_flags_ptr,
            execute_code_segment: abi_execute_code_segment,
            validate_filename: abi_validate_filename,
            register_plugin_callback: abi_register_plugin_callback,
        });

        Self {
            first_header: FirstHeader::new(0, 0, 0),
            header: CommonHeader::default(),
            pages: Vec::new(),
            sections: Vec::new(),
            entries: Vec::new(),
            strings_raw: if IS_UNICODE { vec![0, 0] } else { vec![0] },
            lang_tables: Vec::new(),
            cur_lang_idx: 0,
            dlg_offset: 0,
            ctl_colors: Vec::new().into_boxed_slice(),
            bg_font: None,
            exec_flags_and_osinfo,
            exec_flags_last_used: ExecFlags::default(),
            status_update_hack: 0,
            usrvars,
            num_vars: initial_vars,
            stack_top: std::ptr::null_mut(),
            extra_params,
            plugins: PluginRegistry::new(),
            datablock: None,
            is_uninstaller: false,
            ole_hr: 0,
            quit_flag: 0,
            caption: MSG_GENERIC_ERROR.to_string(),
            hinstance,
            hwnd_parent: std::ptr::null_mut(),
            hwnd_cur: std::ptr::null_mut(),
            hwnd_bg: std::ptr::null_mut(),
            hwnd_ok: std::ptr::null_mut(),
            hwnd_cancel: std::ptr::null_mut(),
            hwnd_inst_list: std::ptr::null_mut(),
            hwnd_inst_text: std::ptr::null_mut(),
            hwnd_inst_button: std::ptr::null_mut(),
            hicon: std::ptr::null_mut(),
            ui_dlg_visible: false,
            cur_page: -1,
            retcode: 0,
            delta: 0,
            progress_bar_pos: 0,
            progress_bar_len: 0,
            status_tmp: String::new(),
            selcom: SelComState::default(),
            dir_dont_set_def_style: false,
            lic_ignore_wm_command: false,
            lic_stream_bytes: Vec::new(),
            lic_stream_pos: 0,
            real_cmds: String::new(),
            temp_dir: String::new(),
        }
    }

    /// Populates `StubState` from parsed header blocks, resizing `usrvars` if needed
    /// while preserving all pre-populated startup variables (`$CMDLINE`, `$INSTDIR`,
    /// `$TEMP`, `$EXEPATH`, `$EXEDIR`, `$EXEFILE`, etc.).
    pub fn apply_parsed_headers(
        &mut self,
        first_header: FirstHeader,
        blocks: ParsedHeaderBlocks,
        datablock: DataBlockReader,
    ) {
        let needed_vars = compute_needed_vars(&blocks.pages, &blocks.entries, &blocks.strings_raw);
        if needed_vars > self.num_vars {
            let mut new_buf = vec![0 as TChar; needed_vars * NSIS_MAX_STRLEN].into_boxed_slice();
            new_buf[..self.usrvars.len()].copy_from_slice(&self.usrvars);
            self.usrvars = new_buf;
            self.num_vars = needed_vars;
        }

        self.is_uninstaller = first_header.is_uninstall();
        self.first_header = first_header;
        self.header = blocks.header;
        self.pages = blocks.pages;
        self.sections = blocks
            .sections
            .into_iter()
            .map(RuntimeSection::from_meta)
            .collect();
        self.entries = blocks.entries;
        self.strings_raw = blocks.strings_raw;
        self.lang_tables = blocks.lang_tables;
        self.ctl_colors = blocks
            .ctl_colors
            .into_iter()
            .map(RuntimeCtlColors::from_disk)
            .collect::<Vec<_>>()
            .into_boxed_slice();
        self.bg_font = blocks.bg_font;
        self.datablock = Some(datablock);
    }

    #[inline]
    pub fn exec_flags(&self) -> &ExecFlags {
        &self.exec_flags_and_osinfo.exec_flags
    }

    #[inline]
    pub fn exec_flags_mut(&mut self) -> &mut ExecFlags {
        &mut self.exec_flags_and_osinfo.exec_flags
    }

    #[inline]
    pub fn os_info(&self) -> &OsInfo {
        &self.exec_flags_and_osinfo.os_info
    }

    #[cfg(test)]
    #[inline]
    pub fn os_info_mut(&mut self) -> &mut OsInfo {
        &mut self.exec_flags_and_osinfo.os_info
    }

    #[inline]
    pub fn get_flag_by_id(&self, id: i32) -> i32 {
        ExecFlagId::from_u32(id as u32)
            .map(|fid| self.exec_flags().get_field(fid))
            .unwrap_or(0)
    }

    #[inline]
    pub fn set_flag_by_id(&mut self, id: i32, val: i32) {
        if let Some(fid) = ExecFlagId::from_u32(id as u32) {
            self.exec_flags_mut().set_field(fid, val);
        }
    }

    /// Reads variable slot `var_idx` from the contiguous `usrvars` buffer.
    pub fn get_var(&self, var_idx: usize) -> String {
        if var_idx >= self.num_vars {
            return String::new();
        }
        let start = var_idx * NSIS_MAX_STRLEN;
        read_tstr(&self.usrvars[start..start + NSIS_MAX_STRLEN])
    }

    /// Writes `value` into variable slot `var_idx` (NUL-terminated, truncated to `NSIS_MAX_STRLEN - 1`).
    pub fn set_var(&mut self, var_idx: usize, value: &str) {
        if var_idx >= self.num_vars {
            return;
        }
        let start = var_idx * NSIS_MAX_STRLEN;
        write_tstr(&mut self.usrvars[start..start + NSIS_MAX_STRLEN], value);
    }

    /// Returns a raw `*mut TChar` pointer to slot `var_idx` (or base pointer when `var_idx == 0`).
    #[cfg(test)]
    pub fn var_ptr_mut(&mut self, var_idx: usize) -> *mut TChar {
        if var_idx >= self.num_vars {
            return self.usrvars.as_mut_ptr();
        }
        unsafe { self.usrvars.as_mut_ptr().add(var_idx * NSIS_MAX_STRLEN) }
    }

    /// Convenience accessors for well-known built-in variables.
    pub fn cmdline(&self) -> String {
        self.get_var(INST_CMDLINE as usize)
    }
    pub fn set_cmdline(&mut self, s: &str) {
        self.set_var(INST_CMDLINE as usize, s);
    }
    pub fn instdir(&self) -> String {
        self.get_var(INST_INSTDIR as usize)
    }
    pub fn set_instdir(&mut self, s: &str) {
        self.set_var(INST_INSTDIR as usize, s);
    }
    pub fn outdir(&self) -> String {
        self.get_var(INST_OUTDIR as usize)
    }
    pub fn set_outdir(&mut self, s: &str) {
        self.set_var(INST_OUTDIR as usize, s);
    }
    pub fn exedir(&self) -> String {
        self.get_var(INST_EXEDIR as usize)
    }
    pub fn set_exedir(&mut self, s: &str) {
        self.set_var(INST_EXEDIR as usize, s);
    }
    pub fn language(&self) -> String {
        self.get_var(INST_LANG as usize)
    }
    pub fn set_language_var(&mut self, s: &str) {
        self.set_var(INST_LANG as usize, s);
    }
    pub fn temp_dir_var(&self) -> String {
        self.get_var(INST_TEMP as usize)
    }
    pub fn set_temp_dir_var(&mut self, s: &str) {
        self.temp_dir = s.to_string();
        self.set_var(INST_TEMP as usize, s);
    }
    pub fn plugins_dir(&self) -> String {
        self.get_var(INST_PLUGINSDIR as usize)
    }
    #[cfg(test)]
    pub fn set_plugins_dir(&mut self, s: &str) {
        self.set_var(INST_PLUGINSDIR as usize, s);
    }
    pub fn exe_path(&self) -> String {
        self.get_var(INST_EXEPATH as usize)
    }
    pub fn set_exe_path(&mut self, s: &str) {
        self.set_var(INST_EXEPATH as usize, s);
    }
    #[cfg(test)]
    pub fn exe_file(&self) -> String {
        self.get_var(INST_EXEFILE as usize)
    }
    pub fn set_exe_file(&mut self, s: &str) {
        self.set_var(INST_EXEFILE as usize, s);
    }

    /// Resolves a possibly-negative `strtab` index into a raw string table offset
    /// (`GetNSISTab` in `util.h`).
    pub fn resolve_strtab(&self, strtab: i32) -> usize {
        if let Some(lang_idx) = lang_str_tab_index(strtab) {
            if let Some(lt) = self.lang_tables.get(self.cur_lang_idx) {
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
            if let Some(lt) = self.lang_tables.get(self.cur_lang_idx) {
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

    /// Looks up a `RuntimeCtlColors` pointer by byte offset into `NB_CTLCOLORS`.
    pub fn ctl_colors_ptr(&mut self, byte_offset: i32) -> *mut RuntimeCtlColors {
        if byte_offset < 0 {
            return std::ptr::null_mut();
        }
        let disk_sz = RuntimeCtlColors::disk_size();
        let idx = (byte_offset as usize) / disk_sz;
        self.ctl_colors
            .get_mut(idx)
            .map(|c| c as *mut RuntimeCtlColors)
            .unwrap_or(std::ptr::null_mut())
    }

    /// Releases datablock handles, unloads plugins, and frees remaining NSIS stack nodes.
    pub fn cleanup(&mut self) {
        self.datablock = None;
        self.plugins.unload_all();
        let pdir = self.plugins_dir();
        if !pdir.is_empty() {
            crate::win32_util::my_delete(
                self,
                &pdir,
                rsis::format::DEL_DIR | rsis::format::DEL_RECURSE | rsis::format::DEL_REBOOT,
            );
        }
        free_all_stack(&mut self.stack_top);
    }
}

impl Drop for StubState {
    fn drop(&mut self) {
        free_all_stack(&mut self.stack_top);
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
            Opcode::GetFullPathName | Opcode::SectionSet | Opcode::InstTypeSet | Opcode::GetOsInfo => {
                observe(p[1]);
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
                    let idx = rsis::format::decode_short(strings_raw[i], strings_raw[i + 1]) as usize;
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
