//! Exact NSIS v3.12 Plug-In ABI (`api.h`, `pluginapi.h`, `plugin.c`).
//!
//! Key ABI guarantees:
//! - `StackT` nodes are allocated and freed EXCLUSIVELY via Win32 `GlobalAlloc(GPTR, ...)`
//!   and `GlobalFree`, because external NSIS plug-in DLLs call `GlobalFree` directly on
//!   popped `stack_t` nodes and `GlobalAlloc(GPTR, ...)` on pushed nodes.
//! - `ExtraParameters` callbacks use `extern "system"` (`NSISCALL` = `__stdcall` on x86,
//!   standard C on x64).
//! - Plug-in exported entry functions and `NsisPluginCallback` use `extern "C"` (`__cdecl`).

use rsis::format::{ExecFlags, NSIS_MAX_STRLEN};
use windows_sys::Win32::Foundation::{FreeLibrary, GlobalFree, HGLOBAL, HMODULE, HWND};
use windows_sys::Win32::System::Memory::{GlobalAlloc, GPTR};

use crate::tchar::{read_tstr, write_tstr, TChar};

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

/// Push a string onto the NSIS `GlobalAlloc(GPTR)` stack.
pub fn push_stack(stack_top: &mut *mut StackT, text: &str) {
    unsafe {
        let node = GlobalAlloc(GPTR, std::mem::size_of::<StackT>()) as *mut StackT;
        if node.is_null() {
            return;
        }
        write_tstr(&mut (*node).text, text);
        (*node).next = *stack_top;
        *stack_top = node;
    }
}

/// Pop a string from the NSIS stack, freeing the node via `GlobalFree`.
pub fn pop_stack(stack_top: &mut *mut StackT) -> Option<String> {
    unsafe {
        let node = *stack_top;
        if node.is_null() {
            return None;
        }
        let text = read_tstr(&(*node).text);
        *stack_top = (*node).next;
        GlobalFree(node as HGLOBAL);
        Some(text)
    }
}

/// Exchange top of stack with the element `count` deep (`Exch count`).
/// Returns `Err(())` if the stack has fewer than `count + 1` elements.
pub fn exch_stack(stack_top: &mut *mut StackT, count: usize) -> Result<(), ()> {
    unsafe {
        let top = *stack_top;
        if top.is_null() {
            return Err(());
        }
        let mut target = top;
        for _ in 0..count {
            target = (*target).next;
            if target.is_null() {
                return Err(());
            }
        }
        std::ptr::swap(&mut (*top).text, &mut (*target).text);
        Ok(())
    }
}

/// Frees all remaining stack nodes on cleanup via `GlobalFree`.
pub fn free_all_stack(stack_top: &mut *mut StackT) {
    unsafe {
        let mut cur = *stack_top;
        while !cur.is_null() {
            let next = (*cur).next;
            GlobalFree(cur as HGLOBAL);
            cur = next;
        }
        *stack_top = std::ptr::null_mut();
    }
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

    /// Sends an `NSPIM_*` notification message to all registered plug-ins.
    pub fn send_msg_to_all(&self, msg: i32) {
        for p in &self.plugins {
            unsafe {
                (p.proc)(msg);
            }
        }
    }

    /// Sends `NSPIM_UNLOAD` to all registered plug-ins and unloads their DLL handles.
    pub fn unload_all(&mut self) {
        self.send_msg_to_all(NSPIM_UNLOAD);
        for p in self.plugins.drain(..) {
            unsafe {
                FreeLibrary(p.dll);
            }
        }
    }
}
