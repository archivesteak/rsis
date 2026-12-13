//! Exact NSIS v3.12 Plug-In ABI (`api.h`, `pluginapi.h`, `plugin.c`).
//!
//! Key ABI guarantees:
//! - `StackT` nodes are allocated and freed EXCLUSIVELY via Win32 `GlobalAlloc(GPTR, ...)`
//!   and `GlobalFree`, because external NSIS plug-in DLLs call `GlobalFree` directly on
//!   popped `stack_t` nodes and `GlobalAlloc(GPTR, ...)` on pushed nodes.
//! - `ExtraParameters` callbacks use `extern "system"` (`NSISCALL` = `__stdcall` on x86,
//!   standard C on x64).
//! - Plug-in exported entry functions and `NsisPluginCallback` use `extern "C"` (`__cdecl`).

use std::ptr::null_mut;

use rsis::format::{ExecFlags, NSIS_MAX_STRLEN};
use windows_sys::Win32::Foundation::{
    FreeLibrary, GetLastError, GlobalFree, ERROR_INVALID_PARAMETER, HGLOBAL, HMODULE, HWND,
};
use windows_sys::Win32::System::LibraryLoader::{
    LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
    LOAD_LIBRARY_SEARCH_USER_DIRS, LOAD_WITH_ALTERED_SEARCH_PATH,
};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GPTR};

use crate::tchar::{read_tstr_ptr, skip_root_index, to_wide, write_tstr_raw, TChar};

/// Safely loads a plug-in or registration DLL with search-order hardening.
///
/// For absolute paths (`X:\...`, `\\host\share\...`, or `\\?\...`), prefers
/// `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_USER_DIRS`,
/// falling back to `LOAD_WITH_ALTERED_SEARCH_PATH` only on `ERROR_INVALID_PARAMETER`
/// (pre-KB2533623 Windows) or relative paths.
pub fn load_dll_safe(dll_path: &str) -> HMODULE {
    let dll_w = to_wide(dll_path);
    let is_abs = skip_root_index(dll_path).is_some() || dll_path.starts_with(r"\\?\");
    unsafe {
        if is_abs {
            let h = LoadLibraryExW(
                dll_w.as_ptr(),
                null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
                    | LOAD_LIBRARY_SEARCH_SYSTEM32
                    | LOAD_LIBRARY_SEARCH_USER_DIRS,
            );
            if !h.is_null() {
                return h;
            }
            if GetLastError() != ERROR_INVALID_PARAMETER {
                return null_mut();
            }
        }
        LoadLibraryExW(dll_w.as_ptr(), null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH)
    }
}

/// Plug-in callback notification messages (`enum NSPIM` in `api.h`).
pub const NSPIM_UNLOAD: i32 = 0;
pub const NSPIM_GUIUNLOAD: i32 = 1;

/// Exact `#[repr(C)]` match to `struct _stack_t` (`exec.c` / `pluginapi.h`).
#[repr(C)]
pub struct StackT {
    pub next: *mut StackT,
    pub text: [TChar; NSIS_MAX_STRLEN],
}

/// Callback registered by plug-ins via `ExtraParameters::register_plugin_callback`.
/// Always `__cdecl` (`extern "C"`), matching `typedef UINT_PTR (*NSISPLUGINCALLBACK)(enum NSPIM);`.
pub type NsisPluginCallback = unsafe extern "C" fn(i32) -> usize;

/// `int (NSISCALL *ExecuteCodeSegment)(int, HWND)`
pub type ExecuteCodeSegmentFn = unsafe extern "system" fn(i32, HWND) -> i32;

/// `void (NSISCALL *validate_filename)(LPTSTR)`
pub type ValidateFilenameFn = unsafe extern "system" fn(*mut TChar);

/// `int (NSISCALL *RegisterPluginCallback)(HMODULE, NSISPLUGINCALLBACK)`
pub type RegisterPluginCallbackFn =
    unsafe extern "system" fn(HMODULE, NsisPluginCallback) -> i32;

/// Exact `#[repr(C)]` match to `extra_parameters` in `ref/nsis/Source/exehead/api.h`.
#[repr(C)]
pub struct ExtraParameters {
    pub exec_flags: *mut ExecFlags,
    pub execute_code_segment: ExecuteCodeSegmentFn,
    pub validate_filename: ValidateFilenameFn,
    pub register_plugin_callback: RegisterPluginCallbackFn,
}

/// Exact signature of an NSIS plug-in DLL export (`__cdecl` = `extern "C"`):
/// `void fn(HWND hwndParent, int string_size, LPTSTR variables, stack_t **stacktop, extra_parameters *extra)`
pub type PluginEntryFn = unsafe extern "C" fn(
    HWND,
    i32,
    *mut TChar,
    *mut *mut StackT,
    *mut ExtraParameters,
);

/// Push a string onto the NSIS `GlobalAlloc(GPTR)` stack via raw pointer.
///
/// # Safety
/// `stack_top` must point to a valid writable `*mut StackT` slot.
pub unsafe fn push_stack_raw(stack_top: *mut *mut StackT, text: &str) {
    let node = GlobalAlloc(GPTR, std::mem::size_of::<StackT>()) as *mut StackT;
    if node.is_null() {
        return;
    }
    write_tstr_raw(
        std::ptr::addr_of_mut!((*node).text) as *mut TChar,
        NSIS_MAX_STRLEN,
        text,
    );
    (*node).next = *stack_top;
    *stack_top = node;
}

/// Push a string onto the NSIS `GlobalAlloc(GPTR)` stack.
#[cfg(test)]
pub fn push_stack(stack_top: &mut *mut StackT, text: &str) {
    unsafe { push_stack_raw(stack_top as *mut *mut StackT, text) }
}

/// Pop a string from the NSIS stack via raw pointer, freeing the node via `GlobalFree`.
///
/// # Safety
/// `stack_top` must point to a valid writable `*mut StackT` slot.
pub unsafe fn pop_stack_raw(stack_top: *mut *mut StackT) -> Option<String> {
    let node = *stack_top;
    if node.is_null() {
        return None;
    }
    let text = read_tstr_ptr(std::ptr::addr_of!((*node).text) as *const TChar);
    *stack_top = (*node).next;
    GlobalFree(node as HGLOBAL);
    Some(text)
}

/// Pop a string from the NSIS stack, freeing the node via `GlobalFree`.
#[cfg(test)]
pub fn pop_stack(stack_top: &mut *mut StackT) -> Option<String> {
    unsafe { pop_stack_raw(stack_top as *mut *mut StackT) }
}

/// Exchange top of stack with the element `count` deep (`Exch count`) via raw pointer.
/// Returns `Err(())` if the stack has fewer than `count + 1` elements.
///
/// # Safety
/// `stack_top` must point to a valid `*mut StackT` slot.
pub unsafe fn exch_stack_raw(stack_top: *mut *mut StackT, count: usize) -> Result<(), ()> {
    let top = *stack_top;
    if top.is_null() {
        return Err(());
    }
    if count == 0 {
        return Ok(());
    }
    let mut target = top;
    for _ in 0..count {
        target = (*target).next;
        if target.is_null() {
            return Err(());
        }
    }
    std::ptr::swap(
        std::ptr::addr_of_mut!((*top).text),
        std::ptr::addr_of_mut!((*target).text),
    );
    Ok(())
}

/// Exchange top of stack with the element `count` deep (`Exch count`).
/// Returns `Err(())` if the stack has fewer than `count + 1` elements.
#[cfg(test)]
pub fn exch_stack(stack_top: &mut *mut StackT, count: usize) -> Result<(), ()> {
    unsafe { exch_stack_raw(stack_top as *mut *mut StackT, count) }
}

/// Frees all remaining stack nodes on cleanup via `GlobalFree`.
///
/// # Safety
/// `stack_top` must point to a valid writable `*mut StackT` slot.
pub unsafe fn free_all_stack_raw(stack_top: *mut *mut StackT) {
    let mut cur = *stack_top;
    while !cur.is_null() {
        let next = (*cur).next;
        GlobalFree(cur as HGLOBAL);
        cur = next;
    }
    *stack_top = std::ptr::null_mut();
}

/// Frees all remaining stack nodes on cleanup via `GlobalFree`.
#[cfg(test)]
pub fn free_all_stack(stack_top: &mut *mut StackT) {
    unsafe { free_all_stack_raw(stack_top as *mut *mut StackT) }
}

/// Registered plug-in callback entry matching `loaded_plugin` in `plugin.c`.
struct LoadedPlugin {
    dll: HMODULE,
    proc: NsisPluginCallback,
}

/// Registry of plug-ins that called `RegisterPluginCallback`, matching `plugin.c`.
#[derive(Default)]
pub struct PluginRegistry {
    /// Stored in LIFO order (matching `plugin.c` prepending to `g_plugins`).
    plugins: Vec<LoadedPlugin>,
}

impl PluginRegistry {
    pub fn new() -> Self {
        Self {
            plugins: Vec::new(),
        }
    }

    /// Returns `true` if `dll` has NOT registered a plugin callback (and thus may be unloaded).
    pub fn can_unload(&self, dll: HMODULE) -> bool {
        !self.plugins.iter().any(|p| p.dll == dll)
    }

    /// Registers a plug-in callback (`0` on success, `1` if already registered, `< 0` on error).
    pub fn register(&mut self, dll: HMODULE, proc: NsisPluginCallback) -> i32 {
        if dll.is_null() {
            return -1;
        }
        if !self.can_unload(dll) {
            return 1;
        }
        // Match plugin.c LIFO list order (most recently registered called first).
        self.plugins.insert(0, LoadedPlugin { dll, proc });
        0
    }

    /// Snapshots registered callbacks in LIFO order so callers can release locks
    /// before invoking plug-in code (re-entrant `register()` cannot invalidate iteration).
    pub fn snapshot_callbacks(&self) -> Vec<NsisPluginCallback> {
        self.plugins.iter().map(|p| p.proc).collect()
    }

    /// Drains and returns all registered DLL handles so callers can release locks
    /// before calling `FreeLibrary`.
    pub fn take_all_dlls(&mut self) -> Vec<HMODULE> {
        self.plugins.drain(..).map(|p| p.dll).collect()
    }

    /// Unloads a previously drained list of plug-in DLL handles (call with no locks held).
    pub fn free_dlls(dlls: Vec<HMODULE>) {
        for dll in dlls {
            unsafe {
                FreeLibrary(dll);
            }
        }
    }

    /// Sends an `NSPIM_*` notification message to a snapshot of all registered plug-ins.
    #[cfg(test)]
    pub fn send_msg_to_all(&self, msg: i32) {
        let procs = self.snapshot_callbacks();
        for proc in procs {
            unsafe {
                proc(msg);
            }
        }
    }
}
