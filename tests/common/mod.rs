//! Shared test harness for the RSIS end-to-end, differential, execution, plugin,
//! non-NSI/non-NLF, and GUI verification suite.

#![allow(dead_code)]

use std::ffi::c_void;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rsis::compiler::{compile_ir, CompileOptions, CompileReport};
use rsis::compress::{decompress_nsis_payload, CompressionMethod, NsisPayload};
use rsis::format::{
    parse_installer_overlay, BgFont, CommonHeader, CtlColors, Entry, LangTable, Page,
    ParsedHeaderBlocks, ParsedOverlay, Section,
};
use rsis::ir::{FrontendOptions, InstallerIr};
use rsis::nsi::NsiFrontend;
use rsis::pe::{
    ParsedVersionInfo, PeFile, ResourceEditor, ResourceId, ANY_LANG_ID,
    IMAGE_DIRECTORY_ENTRY_IMPORT, RT_DIALOG, RT_GROUP_ICON, RT_MANIFEST, RT_VERSION,
};
use sha2::{Digest, Sha256};
use windows_sys::core::{GUID, HRESULT};
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HWND, MAX_PATH};
use windows_sys::Win32::Storage::FileSystem::WIN32_FIND_DATAW;
use windows_sys::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED, STGM_READ,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegDeleteTreeW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
    KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
};

static REG_KEY_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Returns the directory containing compiled Rust `stub` release executables.
pub fn stub_dir() -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("stubs");
    assert!(
        dir.is_dir(),
        "Rust stub directory not found at '{}'",
        dir.display()
    );
    dir
}

/// Returns the reference NSIS v3.12 installation directory (`D:\NSIS`).
pub fn nsis_dir() -> PathBuf {
    let dir = PathBuf::from(r"D:\NSIS");
    assert!(
        dir.is_dir(),
        "NSIS reference installation not found at '{}'",
        dir.display()
    );
    dir
}

/// Returns the path to `D:\NSIS\makensis.exe`.
pub fn makensis_exe() -> PathBuf {
    let exe = nsis_dir().join("makensis.exe");
    assert!(
        exe.is_file(),
        "makensis.exe not found at '{}'",
        exe.display()
    );
    exe
}

/// Returns the path to an example script under `D:\NSIS\Examples\<rel>`.
pub fn nsis_example(rel: &str) -> PathBuf {
    let path = nsis_dir().join("Examples").join(rel);
    assert!(
        path.is_file(),
        "NSIS example script not found at '{}'",
        path.display()
    );
    path
}

/// Builds `CompileOptions` pinned to our genuine Rust `stub` directory and `D:\NSIS`.
pub fn rust_stub_compile_options(out_path: &Path) -> CompileOptions {
    CompileOptions::new()
        .with_stub_dir(stub_dir())
        .with_nsis_dir(nsis_dir())
        .with_out_path(out_path)
}

/// Asserts that `compile_ir` resolved one of our compiled Rust `stub` binaries
/// from `target/stubs` and did NOT fall back to NSIS's C stubs in `D:\NSIS\Stubs`.
pub fn assert_used_rust_stub(report: &CompileReport) {
    let stub_src = Path::new(&report.stub_source);
    let canon_stub_dir = fs::canonicalize(stub_dir()).expect("canonicalize stub_dir");
    let canon_src = fs::canonicalize(stub_src).unwrap_or_else(|e| {
        panic!(
            "failed to canonicalize report.stub_source '{}': {e}",
            report.stub_source
        )
    });
    assert!(
        canon_src.starts_with(&canon_stub_dir),
        "expected genuine Rust stub inside '{}', but compiler used '{}'",
        canon_stub_dir.display(),
        canon_src.display()
    );
}

/// Compiles an `.nsi` script on disk via `NsiFrontend` + `compile_ir` using our Rust `stub`.
pub fn compile_nsi_file_with_rsis(script: &Path, out_path: &Path) -> (InstallerIr, CompileReport) {
    let frontend = NsiFrontend::with_nsis_dir(nsis_dir());
    let res = frontend
        .compile_file_detailed(script, &FrontendOptions::default())
        .unwrap_or_else(|e| panic!("rsis::nsi failed to compile '{}': {e}", script.display()));
    let report = compile_ir_with_rsis(&res.ir, out_path);
    (res.ir, report)
}

/// Compiles an in-memory `.nsi` script via `NsiFrontend` + `compile_ir` using our Rust `stub`.
pub fn compile_nsi_str_with_rsis(
    script: &str,
    virtual_name: &str,
    base_dir: &Path,
    out_path: &Path,
) -> (InstallerIr, CompileReport) {
    let opts = FrontendOptions {
        base_dir: Some(base_dir.to_path_buf()),
        ..FrontendOptions::default()
    };
    compile_nsi_str_with_options(script, virtual_name, &opts, out_path)
}

/// Compiles an in-memory `.nsi` script with explicit [`FrontendOptions`] using our Rust `stub`.
pub fn compile_nsi_str_with_options(
    script: &str,
    virtual_name: &str,
    opts: &FrontendOptions,
    out_path: &Path,
) -> (InstallerIr, CompileReport) {
    let frontend = NsiFrontend::with_nsis_dir(nsis_dir());
    let res = frontend
        .compile_str_detailed(script, virtual_name, opts)
        .unwrap_or_else(|e| panic!("rsis::nsi failed to compile '{virtual_name}': {e}"));
    let report = compile_ir_with_rsis(&res.ir, out_path);
    (res.ir, report)
}

/// Compiles an [`InstallerIr`] via `compile_ir` using our Rust `stub` and verifies stub origin.
pub fn compile_ir_with_rsis(ir: &InstallerIr, out_path: &Path) -> CompileReport {
    let opts = rust_stub_compile_options(out_path);
    let report = compile_ir(ir, &opts).unwrap_or_else(|e| {
        panic!(
            "rsis::compiler failed to compile '{}' to '{}': {e}",
            ir.config.name,
            out_path.display()
        )
    });
    assert_used_rust_stub(&report);
    assert!(
        out_path.is_file(),
        "expected compiled executable at '{}'",
        out_path.display()
    );
    report
}

/// Compiles an `.nsi` script on disk with reference `D:\NSIS\makensis.exe`, redirecting `OutFile`
/// into an isolated path via `/XOutFile '...'`.
pub fn compile_nsi_file_with_makensis(script: &Path, out_path: &Path) -> Output {
    let out_cmd = format!("/XOutFile '{}'", out_path.display());
    let output = Command::new(makensis_exe())
        .arg("/V2")
        .arg(script)
        .arg(&out_cmd)
        .output()
        .unwrap_or_else(|e| panic!("failed to launch makensis.exe for '{}': {e}", script.display()));
    assert!(
        output.status.success(),
        "makensis failed on '{}' (exit {:?}):\nSTDOUT:\n{}\nSTDERR:\n{}",
        script.display(),
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert!(
        out_path.is_file(),
        "makensis succeeded on '{}' but output '{}' does not exist",
        script.display(),
        out_path.display()
    );
    output
}

/// Fully parsed binary inspection view of a compiled NSIS/RSIS installer executable.
pub struct ParsedInstaller {
    pub pe: PeFile,
    pub resources: ResourceEditor,
    pub overlay: ParsedOverlay,
    pub payload: NsisPayload,
    pub common_header: CommonHeader,
    pub pages: Vec<Page>,
    pub sections: Vec<Section>,
    pub entries: Vec<Entry>,
    pub strings_raw: Vec<u8>,
    pub lang_tables: Vec<LangTable>,
    pub ctl_colors: Vec<CtlColors>,
    pub bg_font: Option<BgFont>,
}

impl ParsedInstaller {
    /// Parses an installer executable on disk, validating PE headers, `.rsrc`, overlay signature,
    /// CRC32, header decompression, and all header blocks via `ParsedHeaderBlocks::parse`.
    pub fn from_file(
        path: &Path,
        method: CompressionMethod,
        solid: bool,
        unicode: bool,
        is_64bit: bool,
    ) -> Result<Self, String> {
        let bytes = fs::read(path)
            .map_err(|e| format!("reading '{}': {e}", path.display()))?;
        Self::from_bytes(&bytes, method, solid, unicode, is_64bit)
    }

    /// Parses an installer executable from raw bytes.
    pub fn from_bytes(
        bytes: &[u8],
        method: CompressionMethod,
        solid: bool,
        unicode: bool,
        is_64bit: bool,
    ) -> Result<Self, String> {
        let pe = PeFile::parse(bytes).map_err(|e| format!("PeFile::parse: {e}"))?;
        let resources =
            ResourceEditor::from_pe_bytes(bytes).map_err(|e| format!("ResourceEditor: {e}"))?;
        let overlay =
            parse_installer_overlay(bytes).map_err(|e| format!("parse_installer_overlay: {e}"))?;
        let payload = decompress_nsis_payload(overlay.payload(bytes), method, solid)
            .map_err(|e| format!("decompress_nsis_payload({method:?}, solid={solid}): {e}"))?;

        if payload.header.len() != overlay.first_header.length_of_header as usize {
            return Err(format!(
                "decompressed header length {} != FirstHeader::length_of_header {}",
                payload.header.len(),
                overlay.first_header.length_of_header
            ));
        }

        let parsed = ParsedHeaderBlocks::parse(&payload.header, is_64bit, unicode)
            .map_err(|e| format!("ParsedHeaderBlocks::parse: {e}"))?;

        Ok(Self {
            pe,
            resources,
            overlay,
            payload,
            common_header: parsed.header,
            pages: parsed.pages,
            sections: parsed.sections,
            entries: parsed.entries,
            strings_raw: parsed.strings_raw,
            lang_tables: parsed.lang_tables,
            ctl_colors: parsed.ctl_colors,
            bg_font: parsed.bg_font,
        })
    }

    /// Returns whether a specific numeric resource `(res_type, name_id)` exists for any language.
    pub fn has_resource(&self, res_type: u16, name_id: u16) -> bool {
        self.resources
            .resource_exists(res_type, name_id, ANY_LANG_ID)
            .is_some()
    }

    /// Returns whether at least one resource of `res_type` exists in `.rsrc`.
    pub fn has_resource_type(&self, res_type: u16) -> bool {
        self.resources.get_first_resource(res_type).is_some()
    }

    /// Lists all sorted numeric `RT_DIALOG` IDs present in `.rsrc` (deduplicated across languages).
    pub fn dialog_ids(&self) -> Vec<u16> {
        let mut ids: Vec<u16> = self
            .resources
            .list_resources()
            .into_iter()
            .filter(|r| r.res_type == ResourceId::Id(RT_DIALOG))
            .filter_map(|r| r.name.as_id())
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// Lists all Win32 LANGIDs in `NB_LANGTABLES` in table order.
    pub fn lang_ids(&self) -> Vec<u16> {
        self.lang_tables.iter().map(|lt| lt.lang_id).collect()
    }

    /// Returns whether `RT_VERSION` is present.
    pub fn has_version_info(&self) -> bool {
        self.has_resource_type(RT_VERSION)
    }

    /// Parses the first `RT_VERSION` resource if present.
    pub fn parsed_version_info(&self) -> Option<Result<ParsedVersionInfo, String>> {
        self.resources
            .get_first_resource(RT_VERSION)
            .map(|(_, _, data)| ParsedVersionInfo::parse(data).map_err(|e| e.to_string()))
    }

    /// Returns whether `RT_MANIFEST` is present.
    pub fn has_manifest(&self) -> bool {
        self.has_resource_type(RT_MANIFEST)
    }

    /// Returns UTF-8 text of the first `RT_MANIFEST` resource if present.
    pub fn manifest_xml(&self) -> Option<String> {
        self.resources
            .get_first_resource(RT_MANIFEST)
            .map(|(_, _, data)| String::from_utf8_lossy(data).into_owned())
    }

    /// Returns whether `RT_GROUP_ICON` is present.
    pub fn has_group_icon(&self) -> bool {
        self.has_resource_type(RT_GROUP_ICON)
    }
}

/// Parses the PE Import Directory (`IMAGE_DIRECTORY_ENTRY_IMPORT`) and returns all imported DLL names.
pub fn pe_imported_dlls(bytes: &[u8]) -> Result<Vec<String>, String> {
    let pe = PeFile::parse(bytes).map_err(|e| format!("PeFile::parse: {e}"))?;
    let headers = pe.headers();
    let Some(dd) = headers.data_directory(IMAGE_DIRECTORY_ENTRY_IMPORT) else {
        return Ok(Vec::new());
    };
    if dd.virtual_address == 0 {
        return Ok(Vec::new());
    }
    let mut off = headers
        .rva_to_file_offset(dd.virtual_address)
        .ok_or_else(|| {
            format!(
                "import directory RVA 0x{:X} is outside mapped PE sections",
                dd.virtual_address
            )
        })?;

    let mut dlls = Vec::new();
    while off + 20 <= bytes.len() {
        let orig_first_thunk = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        let time_date_stamp = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap());
        let forwarder_chain = u32::from_le_bytes(bytes[off + 8..off + 12].try_into().unwrap());
        let name_rva = u32::from_le_bytes(bytes[off + 12..off + 16].try_into().unwrap());
        let first_thunk = u32::from_le_bytes(bytes[off + 16..off + 20].try_into().unwrap());

        if orig_first_thunk == 0
            && time_date_stamp == 0
            && forwarder_chain == 0
            && name_rva == 0
            && first_thunk == 0
        {
            break;
        }
        if name_rva != 0 {
            let name_off = headers.rva_to_file_offset(name_rva).ok_or_else(|| {
                format!("import DLL name RVA 0x{name_rva:X} is outside mapped PE sections")
            })?;
            let tail = &bytes[name_off..];
            let nul = tail
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| format!("unterminated import DLL name at offset 0x{name_off:X}"))?;
            dlls.push(String::from_utf8_lossy(&tail[..nul]).into_owned());
        }
        off += 20;
    }

    Ok(dlls)
}

/// Asserts that the PE executable at `path` has ZERO dynamic CRT DLL imports
/// (`VCRUNTIME140.dll` / `vcruntime*.dll`, `api-ms-win-crt-*`, or `ucrtbase.dll`).
pub fn assert_no_crt_dll_imports(path: &Path) -> Vec<String> {
    let bytes = fs::read(path)
        .unwrap_or_else(|e| panic!("failed to read '{}' for PE import inspection: {e}", path.display()));
    let dlls = pe_imported_dlls(&bytes)
        .unwrap_or_else(|e| panic!("failed to parse PE import table of '{}': {e}", path.display()));
    assert!(
        dlls.iter().any(|d| d.eq_ignore_ascii_case("KERNEL32.dll")),
        "expected KERNEL32.dll in import table of '{}', got {:?}",
        path.display(),
        dlls
    );
    let forbidden: Vec<&String> = dlls
        .iter()
        .filter(|d| {
            let lower = d.to_ascii_lowercase();
            lower.starts_with("vcruntime")
                || lower.starts_with("api-ms-win-crt-")
                || lower == "ucrtbase.dll"
        })
        .collect();
    assert!(
        forbidden.is_empty(),
        "stub '{}' must have ZERO dynamic CRT DLL imports (+crt-static), but imported {:?} (all imports: {:?})",
        path.display(),
        forbidden,
        dlls
    );
    dlls
}

/// Computes the SHA-256 digest of a byte slice.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Computes the SHA-256 digest of a file on disk.
pub fn sha256_file(path: &Path) -> [u8; 32] {
    let data = fs::read(path)
        .unwrap_or_else(|e| panic!("failed to read '{}' for SHA-256: {e}", path.display()));
    sha256_bytes(&data)
}

/// RAII child process guard that guarantees `kill()` + `wait()` on drop so no orphan
/// installer or GUI window can ever outlive a test (even on assertion failure or panic).
pub struct ProcessGuard {
    child: Option<Child>,
    pid: u32,
}

impl ProcessGuard {
    /// Spawns a configured [`Command`] and wraps the resulting child in a `ProcessGuard`.
    pub fn spawn(cmd: &mut Command) -> Result<Self, std::io::Error> {
        let child = cmd.spawn()?;
        let pid = child.id();
        Ok(Self {
            child: Some(child),
            pid,
        })
    }

    /// Returns the Win32 process ID of the spawned child.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Polls whether the process has already exited without blocking.
    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>, std::io::Error> {
        match self.child.as_mut() {
            Some(c) => {
                let status = c.try_wait()?;
                if status.is_some() {
                    self.child = None;
                }
                Ok(status)
            }
            None => Ok(None),
        }
    }

    /// Waits up to `timeout` for the process to exit cleanly; returns `None` if still running.
    pub fn wait_timeout(&mut self, timeout: Duration) -> Result<Option<ExitStatus>, std::io::Error> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.try_wait()? {
                return Ok(Some(status));
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    /// Terminates the process (if still alive) and waits for it to be reaped.
    pub fn kill_and_wait(&mut self) -> Option<ExitStatus> {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            child.wait().ok()
        } else {
            None
        }
    }
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        let _ = self.kill_and_wait();
    }
}

/// Spawns a compiled installer/uninstaller executable with raw Windows command-line arguments,
/// waiting up to `timeout` and terminating cleanly on timeout.
pub fn run_installer_raw_args(exe: &Path, raw_args: &str, timeout: Duration) -> (u32, ExitStatus) {
    let mut cmd = Command::new(exe);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .raw_arg(raw_args);

    let mut guard = ProcessGuard::spawn(&mut cmd)
        .unwrap_or_else(|e| panic!("failed to spawn '{}': {e}", exe.display()));
    let pid = guard.pid();

    let status = guard
        .wait_timeout(timeout)
        .unwrap_or_else(|e| panic!("error waiting for '{}': {e}", exe.display()))
        .unwrap_or_else(|| {
            guard.kill_and_wait();
            panic!(
                "process '{}' timed out after {:?} (killed PID {pid})",
                exe.display(),
                timeout
            );
        });
    (pid, status)
}

/// Runs a compiled installer executable silently (`/S /D=<install_dir>`) using raw Windows
/// command-line formatting (matching NSIS's requirement that `/D=` is unquoted and last).
///
/// Returns `(child_pid, exit_status)` and terminates the child cleanly if `timeout` elapses.
pub fn run_installer_silent(exe: &Path, install_dir: &Path, timeout: Duration) -> (u32, ExitStatus) {
    run_installer_raw_args(exe, &format!("/S /D={}", install_dir.display()), timeout)
}

/// Runs a compiled uninstaller executable silently (`/S _?=<install_dir>`) in direct waitable
/// mode, returning `(child_pid, exit_status)`.
pub fn run_uninstaller_silent(
    uninst_exe: &Path,
    install_dir: &Path,
    timeout: Duration,
) -> (u32, ExitStatus) {
    run_installer_raw_args(
        uninst_exe,
        &format!("/S _?={}", install_dir.display()),
        timeout,
    )
}

/// Encodes a Rust string slice as a NUL-terminated UTF-16LE wide string for Win32 APIs.
pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Decodes a NUL-terminated UTF-16 slice into a Rust `String`.
pub fn from_wide_nul(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

/// RAII guard for an isolated `HKCU\Software\RSIS_Test_<pid>_<counter>` registry key.
///
/// Guarantees recursive deletion of the entire test key tree via `RegDeleteTreeW` on `Drop`
/// (including during unwind on test failure or panic).
pub struct HkcuTestKeyGuard {
    subkey: String,
}

impl HkcuTestKeyGuard {
    /// Reserves a fresh, process- and thread-unique `HKCU` test subkey path.
    pub fn new(tag: &str) -> Self {
        let pid = std::process::id();
        let seq = REG_KEY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let subkey = format!(r"Software\RSIS_Test_{pid}_{seq}_{tag}");
        // Ensure no stale state exists before the test starts.
        delete_hkcu_tree(&subkey);
        Self { subkey }
    }

    /// Relative path under `HKCU` (e.g., `Software\RSIS_Test_1234_1_vm`).
    pub fn subkey(&self) -> &str {
        &self.subkey
    }

    /// Checks whether `HKCU\<subkey>` (or a relative child path) currently exists.
    pub fn exists(&self, child: Option<&str>) -> bool {
        let full = match child {
            Some(c) if !c.is_empty() => format!(r"{}\{c}", self.subkey),
            _ => self.subkey.clone(),
        };
        hkcu_key_exists(&full)
    }

    /// Reads a `REG_SZ` or `REG_EXPAND_SZ` value under `HKCU\<subkey>` (or an optional child subkey).
    pub fn read_string(&self, child: Option<&str>, value_name: &str) -> Option<(u32, String)> {
        let full = match child {
            Some(c) if !c.is_empty() => format!(r"{}\{c}", self.subkey),
            _ => self.subkey.clone(),
        };
        hkcu_read_string(&full, value_name)
    }

    /// Reads a `REG_DWORD` value under `HKCU\<subkey>` (or an optional child subkey).
    pub fn read_dword(&self, child: Option<&str>, value_name: &str) -> Option<u32> {
        let full = match child {
            Some(c) if !c.is_empty() => format!(r"{}\{c}", self.subkey),
            _ => self.subkey.clone(),
        };
        hkcu_read_dword(&full, value_name)
    }
}

impl Drop for HkcuTestKeyGuard {
    fn drop(&mut self) {
        delete_hkcu_tree(&self.subkey);
    }
}

/// Recursively deletes `HKCU\<subkey>` if present.
pub fn delete_hkcu_tree(subkey: &str) {
    let w = to_wide(subkey);
    unsafe {
        let _ = RegDeleteTreeW(HKEY_CURRENT_USER, w.as_ptr());
    }
}

/// Returns `true` if `HKCU\<subkey>` can be opened for read access.
pub fn hkcu_key_exists(subkey: &str) -> bool {
    let w = to_wide(subkey);
    let mut hkey: HKEY = null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc == ERROR_SUCCESS {
        unsafe {
            RegCloseKey(hkey);
        }
        true
    } else {
        false
    }
}

/// Reads a `REG_SZ` / `REG_EXPAND_SZ` registry value from `HKCU\<subkey>`, returning `(reg_type, value)`.
pub fn hkcu_read_string(subkey: &str, value_name: &str) -> Option<(u32, String)> {
    let sub_w = to_wide(subkey);
    let val_w = to_wide(value_name);
    let mut hkey: HKEY = null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS {
        return None;
    }

    let mut reg_type = 0u32;
    let mut byte_len = 0u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &mut reg_type,
            null_mut(),
            &mut byte_len,
        )
    };
    if rc != ERROR_SUCCESS || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) {
        unsafe {
            RegCloseKey(hkey);
        }
        return None;
    }

    let u16_len = (byte_len as usize).div_ceil(2);
    let mut buf = vec![0u16; u16_len.max(1)];
    let mut actual_bytes = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &mut reg_type,
            buf.as_mut_ptr().cast::<u8>(),
            &mut actual_bytes,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if rc != ERROR_SUCCESS {
        return None;
    }
    Some((reg_type, from_wide_nul(&buf)))
}

/// Reads a `REG_DWORD` registry value from `HKCU\<subkey>`.
pub fn hkcu_read_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let sub_w = to_wide(subkey);
    let val_w = to_wide(value_name);
    let mut hkey: HKEY = null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS {
        return None;
    }

    let mut reg_type = 0u32;
    let mut val = 0u32;
    let mut byte_len = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            null_mut(),
            &mut reg_type,
            (&mut val as *mut u32).cast::<u8>(),
            &mut byte_len,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if rc != ERROR_SUCCESS || reg_type != REG_DWORD {
        return None;
    }
    Some(val)
}

// ---------------------------------------------------------------------------
// COM IShellLinkW + IPersistFile shortcut inspection (verifies .lnk resolves)
// ---------------------------------------------------------------------------

const CLSID_SHELL_LINK: GUID = GUID {
    data1: 0x0002_1401,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};

const IID_ISHELL_LINK_W: GUID = GUID {
    data1: 0x0002_14F9,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};

const IID_IPERSIST_FILE: GUID = GUID {
    data1: 0x0000_010B,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};

#[repr(C)]
struct IShellLinkW {
    vtbl: *const IShellLinkWVtbl,
}

#[repr(C)]
struct IShellLinkWVtbl {
    query_interface:
        unsafe extern "system" fn(*mut IShellLinkW, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut IShellLinkW) -> u32,
    release: unsafe extern "system" fn(*mut IShellLinkW) -> u32,
    get_path: unsafe extern "system" fn(
        *mut IShellLinkW,
        *mut u16,
        i32,
        *mut WIN32_FIND_DATAW,
        u32,
    ) -> HRESULT,
    get_id_list: unsafe extern "system" fn(*mut IShellLinkW, *mut *mut c_void) -> HRESULT,
    set_id_list: unsafe extern "system" fn(*mut IShellLinkW, *const c_void) -> HRESULT,
    get_description: unsafe extern "system" fn(*mut IShellLinkW, *mut u16, i32) -> HRESULT,
    set_description: unsafe extern "system" fn(*mut IShellLinkW, *const u16) -> HRESULT,
    get_working_directory: unsafe extern "system" fn(*mut IShellLinkW, *mut u16, i32) -> HRESULT,
    set_working_directory: unsafe extern "system" fn(*mut IShellLinkW, *const u16) -> HRESULT,
    get_arguments: unsafe extern "system" fn(*mut IShellLinkW, *mut u16, i32) -> HRESULT,
    set_arguments: unsafe extern "system" fn(*mut IShellLinkW, *const u16) -> HRESULT,
    get_hotkey: unsafe extern "system" fn(*mut IShellLinkW, *mut u16) -> HRESULT,
    set_hotkey: unsafe extern "system" fn(*mut IShellLinkW, u16) -> HRESULT,
    get_show_cmd: unsafe extern "system" fn(*mut IShellLinkW, *mut i32) -> HRESULT,
    set_show_cmd: unsafe extern "system" fn(*mut IShellLinkW, i32) -> HRESULT,
    get_icon_location:
        unsafe extern "system" fn(*mut IShellLinkW, *mut u16, i32, *mut i32) -> HRESULT,
    set_icon_location: unsafe extern "system" fn(*mut IShellLinkW, *const u16, i32) -> HRESULT,
    set_relative_path: unsafe extern "system" fn(*mut IShellLinkW, *const u16, u32) -> HRESULT,
    resolve: unsafe extern "system" fn(*mut IShellLinkW, HWND, u32) -> HRESULT,
    set_path: unsafe extern "system" fn(*mut IShellLinkW, *const u16) -> HRESULT,
}

#[repr(C)]
struct IPersistFile {
    vtbl: *const IPersistFileVtbl,
}

#[repr(C)]
struct IPersistFileVtbl {
    query_interface:
        unsafe extern "system" fn(*mut IPersistFile, *const GUID, *mut *mut c_void) -> HRESULT,
    add_ref: unsafe extern "system" fn(*mut IPersistFile) -> u32,
    release: unsafe extern "system" fn(*mut IPersistFile) -> u32,
    get_class_id: unsafe extern "system" fn(*mut IPersistFile, *mut GUID) -> HRESULT,
    is_dirty: unsafe extern "system" fn(*mut IPersistFile) -> HRESULT,
    load: unsafe extern "system" fn(*mut IPersistFile, *const u16, u32) -> HRESULT,
    save: unsafe extern "system" fn(*mut IPersistFile, *const u16, i32) -> HRESULT,
    save_completed: unsafe extern "system" fn(*mut IPersistFile, *const u16) -> HRESULT,
    get_cur_file: unsafe extern "system" fn(*mut IPersistFile, *mut *mut u16) -> HRESULT,
}

/// Resolved properties read from a Windows `.lnk` shell shortcut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedShortcut {
    pub target_path: String,
    pub arguments: String,
    pub description: String,
    pub working_dir: String,
}

/// Loads a `.lnk` file via Windows COM (`IShellLinkW` + `IPersistFile`) and reads its target,
/// arguments, description, and working directory.
pub fn resolve_shortcut(lnk_path: &Path) -> Result<ResolvedShortcut, String> {
    let lnk_w = to_wide(&lnk_path.to_string_lossy());
    unsafe {
        let co_hr = CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32);
        let should_uninit = co_hr >= 0;

        let result = (|| -> Result<ResolvedShortcut, String> {
            let mut psl_raw: *mut c_void = null_mut();
            let hr = CoCreateInstance(
                &CLSID_SHELL_LINK,
                null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_ISHELL_LINK_W,
                &mut psl_raw,
            );
            if hr < 0 || psl_raw.is_null() {
                return Err(format!("CoCreateInstance(CLSID_ShellLink) failed: 0x{hr:08X}"));
            }
            let psl = psl_raw.cast::<IShellLinkW>();

            let mut ppf_raw: *mut c_void = null_mut();
            let qi_hr = ((*(*psl).vtbl).query_interface)(psl, &IID_IPERSIST_FILE, &mut ppf_raw);
            if qi_hr < 0 || ppf_raw.is_null() {
                ((*(*psl).vtbl).release)(psl);
                return Err(format!(
                    "QueryInterface(IPersistFile) failed: 0x{qi_hr:08X}"
                ));
            }
            let ppf = ppf_raw.cast::<IPersistFile>();

            let load_hr = ((*(*ppf).vtbl).load)(ppf, lnk_w.as_ptr(), STGM_READ);
            if load_hr < 0 {
                ((*(*ppf).vtbl).release)(ppf);
                ((*(*psl).vtbl).release)(psl);
                return Err(format!("IPersistFile::Load failed: 0x{load_hr:08X}"));
            }

            let mut path_buf = [0u16; MAX_PATH as usize * 2];
            let mut find_data: WIN32_FIND_DATAW = std::mem::zeroed();
            let path_hr = ((*(*psl).vtbl).get_path)(
                psl,
                path_buf.as_mut_ptr(),
                path_buf.len() as i32,
                &mut find_data,
                0,
            );

            let mut args_buf = [0u16; 1024];
            let _ = ((*(*psl).vtbl).get_arguments)(psl, args_buf.as_mut_ptr(), args_buf.len() as i32);

            let mut desc_buf = [0u16; 1024];
            let _ =
                ((*(*psl).vtbl).get_description)(psl, desc_buf.as_mut_ptr(), desc_buf.len() as i32);

            let mut wd_buf = [0u16; MAX_PATH as usize * 2];
            let _ = ((*(*psl).vtbl).get_working_directory)(
                psl,
                wd_buf.as_mut_ptr(),
                wd_buf.len() as i32,
            );

            ((*(*ppf).vtbl).release)(ppf);
            ((*(*psl).vtbl).release)(psl);

            if path_hr < 0 {
                return Err(format!("IShellLinkW::GetPath failed: 0x{path_hr:08X}"));
            }

            Ok(ResolvedShortcut {
                target_path: from_wide_nul(&path_buf),
                arguments: from_wide_nul(&args_buf),
                description: from_wide_nul(&desc_buf),
                working_dir: from_wide_nul(&wd_buf),
            })
        })();

        if should_uninit {
            CoUninitialize();
        }
        result
    }
}
