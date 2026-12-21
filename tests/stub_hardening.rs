//! PE security hardening & runtime integrity verification suite (`tests/stub_hardening.rs`):
//! 1. Inspects ALL 6 compiled lean stubs in `target/stubs/{zstd,lzma,stub}-{x64,x86}.exe` for:
//!    - `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` (`0x0040`)
//!    - `IMAGE_DLLCHARACTERISTICS_NX_COMPAT` (`0x0100`)
//!    - `IMAGE_DLLCHARACTERISTICS_GUARD_CF` (`0x4000`)
//!    - `IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE` (`0x8000`)
//!    - `IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA` (`0x0020`) on x64
//!    - `CETCOMPAT` (`IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT = 0x0001` in Debug Directory
//!      entry type `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS = 20`)
//!    - `DEPENDENTLOADFLAG:0x800` (`LOAD_LIBRARY_SEARCH_SYSTEM32` in PE `IMAGE_LOAD_CONFIG_DIRECTORY`)
//!    - Subsystem `5.02` (x64) / `5.01` (x86) ensuring `SM_CXPADDEDBORDER == 0`
//!    - `/ENTRY:rsis_stub_entry`: ZERO dynamic CRT DLL imports (`ucrtbase`, `vcruntime`, `msvcrt`, `api-ms-win-crt-*`)
//!    - ZERO `NullsoftInst`, `Nullsoft.NSIS.exehead`, `NSIS Error` strings (ASCII or UTF-16LE)
//! 2. Verifies runtime tamper rejection (`FLAG_FORCE_INTEGRITY`, corrupted `body_sha256`,
//!    corrupted `header_sha256`, and corrupted overlay magic fail safely without extracting).

mod common;

use std::fs;
#[cfg(windows)]
use std::time::Duration;

#[cfg(not(windows))]
use common::{assert_no_crt_dll_imports, assert_no_legacy_branding_strings, stub_dir};
#[cfg(windows)]
use common::{
    assert_no_crt_dll_imports, assert_no_legacy_branding_strings, compile_spec_with_rsis,
    run_installer_raw_args, run_installer_silent, stub_dir, ParsedInstaller,
};
#[cfg(windows)]
use rsis::pak::{FLAG_FORCE_INTEGRITY, RSISPAK_HEADER_SIZE};
use rsis::pe::{
    Machine, PeFile, PeFormat, IMAGE_DIRECTORY_ENTRY_DEBUG, IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG,
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, IMAGE_DLLCHARACTERISTICS_GUARD_CF,
    IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA, IMAGE_DLLCHARACTERISTICS_NX_COMPAT,
    IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE,
};
#[cfg(windows)]
use rsis::spec::{CrcCheckSpec, ExecutionLevelSpec, Installer, TargetArchSpec};
#[cfg(windows)]
use tempfile::TempDir;

#[cfg(windows)]
const EXEC_TIMEOUT: Duration = Duration::from_secs(30);

const IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS: u32 = 20;
const IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT: u32 = 0x0001;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u16 = 0x0800;

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn rva_to_file_offset(pe: &PeFile, rva: u32) -> Option<usize> {
    for sec in &pe.headers().sections {
        let start = sec.virtual_address;
        let span = sec.virtual_size.max(sec.size_of_raw_data);
        if rva >= start && rva < start.saturating_add(span) {
            let delta = (rva - start) as usize;
            let raw = (sec.pointer_to_raw_data as usize).checked_add(delta)?;
            return Some(raw);
        }
    }
    None
}

fn read_dependent_load_flags(pe: &PeFile, bytes: &[u8]) -> Option<u16> {
    let dir = pe
        .headers()
        .optional_header
        .data_directories
        .get(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)?;
    if dir.virtual_address == 0 || dir.size == 0 {
        return None;
    }
    let off = rva_to_file_offset(pe, dir.virtual_address)?;
    let struct_size = read_u32_le(bytes, off) as usize;
    // `DependentLoadFlags` is at offset 0x4E in IMAGE_LOAD_CONFIG_DIRECTORY64 and 0x36 in IMAGE_LOAD_CONFIG_DIRECTORY32.
    let field_off = match pe.format() {
        PeFormat::Pe32Plus => 0x4E,
        PeFormat::Pe32 => 0x36,
    };
    if struct_size < field_off + 2 || off + field_off + 2 > bytes.len() {
        return None;
    }
    Some(read_u16_le(bytes, off + field_off))
}

fn read_ex_dll_characteristics(pe: &PeFile, bytes: &[u8]) -> Option<u32> {
    let dir = pe
        .headers()
        .optional_header
        .data_directories
        .get(IMAGE_DIRECTORY_ENTRY_DEBUG)?;
    if dir.virtual_address == 0 || dir.size < 28 {
        return None;
    }
    let table_off = rva_to_file_offset(pe, dir.virtual_address)?;
    let count = (dir.size as usize) / 28;
    for i in 0..count {
        let entry = table_off + i * 28;
        if entry + 28 > bytes.len() {
            break;
        }
        let dbg_type = read_u32_le(bytes, entry + 12);
        let size_of_data = read_u32_le(bytes, entry + 16) as usize;
        let ptr_raw = read_u32_le(bytes, entry + 24) as usize;
        if dbg_type == IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS
            && size_of_data >= 4
            && ptr_raw.checked_add(4).is_some_and(|end| end <= bytes.len())
        {
            return Some(read_u32_le(bytes, ptr_raw));
        }
    }
    None
}

#[test]
fn all_six_compiled_stubs_satisfy_full_pe_hardening_invariants() {
    let dir = stub_dir();
    let stubs = [
        ("zstd-x64.exe", PeFormat::Pe32Plus, Machine::Amd64, (5u16, 2u16), true),
        ("lzma-x64.exe", PeFormat::Pe32Plus, Machine::Amd64, (5u16, 2u16), true),
        ("stub-x64.exe", PeFormat::Pe32Plus, Machine::Amd64, (5u16, 2u16), true),
        ("zstd-x86.exe", PeFormat::Pe32, Machine::I386, (5u16, 1u16), false),
        ("lzma-x86.exe", PeFormat::Pe32, Machine::I386, (5u16, 1u16), false),
        ("stub-x86.exe", PeFormat::Pe32, Machine::I386, (5u16, 1u16), false),
    ];

    for (name, exp_fmt, exp_mach, exp_subsys, is_64) in stubs {
        let path = dir.join(name);
        assert!(path.is_file(), "missing compiled stub {}", path.display());

        let bytes = fs::read(&path).expect("read stub bytes");
        let pe = PeFile::parse(&bytes).unwrap_or_else(|e| panic!("[{name}] PeFile::parse: {e}"));
        let opt = &pe.headers().optional_header;

        assert_eq!(pe.format(), exp_fmt, "[{name}] PE format");
        assert_eq!(pe.machine(), exp_mach, "[{name}] COFF machine");

        // 1. Subsystem GUI (2) + exact 5.02 (x64) / 5.01 (x86) for SM_CXPADDEDBORDER == 0
        assert_eq!(opt.subsystem, 2, "[{name}] expected IMAGE_SUBSYSTEM_WINDOWS_GUI");
        assert_eq!(
            (opt.major_subsystem_version, opt.minor_subsystem_version),
            exp_subsys,
            "[{name}] expected subsystem version {exp_subsys:?}"
        );

        // 2. DllCharacteristics: DYNAMIC_BASE | NX_COMPAT | GUARD_CF | TSAWARE (+ HIGH_ENTROPY_VA on x64)
        let dc = opt.dll_characteristics;
        assert_ne!(
            dc & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE,
            0,
            "[{name}] missing DYNAMIC_BASE (0x0040); dc=0x{dc:04X}"
        );
        assert_ne!(
            dc & IMAGE_DLLCHARACTERISTICS_NX_COMPAT,
            0,
            "[{name}] missing NX_COMPAT (0x0100); dc=0x{dc:04X}"
        );
        assert_ne!(
            dc & IMAGE_DLLCHARACTERISTICS_GUARD_CF,
            0,
            "[{name}] missing GUARD_CF (0x4000); dc=0x{dc:04X}"
        );
        assert_ne!(
            dc & IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE,
            0,
            "[{name}] missing TERMINAL_SERVER_AWARE (0x8000); dc=0x{dc:04X}"
        );
        if is_64 {
            assert_ne!(
                dc & IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA,
                0,
                "[{name}] missing HIGH_ENTROPY_VA (0x0020) on x64; dc=0x{dc:04X}"
            );
        }

        // 3. CET shadow stack compatibility (/CETCOMPAT in IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS)
        let ex_dc = read_ex_dll_characteristics(&pe, &bytes).unwrap_or_else(|| {
            panic!("[{name}] missing IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS debug directory entry")
        });
        assert_ne!(
            ex_dc & IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT,
            0,
            "[{name}] missing CETCOMPAT (0x0001) in ExDllCharacteristics=0x{ex_dc:08X}"
        );

        // 4. DLL search-order hijacking mitigation (/DEPENDENTLOADFLAG:0x800 in Load Config)
        let dep_flags = read_dependent_load_flags(&pe, &bytes)
            .unwrap_or_else(|| panic!("[{name}] missing IMAGE_LOAD_CONFIG_DIRECTORY"));
        assert_ne!(
            dep_flags & LOAD_LIBRARY_SEARCH_SYSTEM32,
            0,
            "[{name}] missing DEPENDENTLOADFLAG 0x0800 (LOAD_LIBRARY_SEARCH_SYSTEM32); got 0x{dep_flags:04X}"
        );

        // 5. Minimal entry point (`/ENTRY:rsis_stub_entry`): zero dynamic CRT DLL imports
        assert_no_crt_dll_imports(&path);

        // 6. Zero legacy Nullsoft / NSIS Error strings
        assert_no_legacy_branding_strings(&bytes, name);
    }
}

#[cfg(windows)]
#[test]
fn runtime_tamper_rejection_body_header_and_magic_never_extracts() {
    let work = TempDir::new().unwrap();
    let orig_exe = work.path().join("force_integrity.exe");

    let spec = Installer::new("HardenedIntegrityApp")
        .arch(TargetArchSpec::X64)
        .out_file(&orig_exe)
        .execution_level(ExecutionLevelSpec::User)
        .crc_check(CrcCheckSpec::Force)
        .auto_uninstall(false)
        .file_bytes(b"SENSITIVE_PAYLOAD_DO_NOT_EXTRACT".to_vec(), "payload.bin")
        .build()
        .unwrap();

    compile_spec_with_rsis(&spec, &orig_exe);
    let parsed = ParsedInstaller::from_file(&orig_exe).unwrap();
    assert_ne!(parsed.overlay.header.flags & FLAG_FORCE_INTEGRITY, 0);

    let orig_bytes = fs::read(&orig_exe).unwrap();
    let ov_off = parsed.overlay.offset as usize;

    // 1. Corrupt body byte -> body_sha256 mismatch (even with /NCRC!)
    let mut bad_body = orig_bytes.clone();
    bad_body[ov_off + RSISPAK_HEADER_SIZE + 4] ^= 0xFF;
    let bad_body_exe = work.path().join("tampered_body.exe");
    fs::write(&bad_body_exe, &bad_body).unwrap();

    let dir1 = work.path().join("out1");
    let (_pid, st1) = run_installer_raw_args(
        &bad_body_exe,
        &format!("/S /NCRC /D={}", dir1.display()),
        EXEC_TIMEOUT,
    );
    assert!(!st1.success(), "corrupted body_sha256 must exit non-zero");
    assert!(!dir1.join("payload.bin").exists());

    // 2. Corrupt header_sha256 field (0x60..0x80) -> header_sha256 mismatch
    let mut bad_hdr = orig_bytes.clone();
    bad_hdr[ov_off + 0x64] ^= 0x01;
    let bad_hdr_exe = work.path().join("tampered_hdr.exe");
    fs::write(&bad_hdr_exe, &bad_hdr).unwrap();

    let dir2 = work.path().join("out2");
    let (_pid, st2) = run_installer_silent(&bad_hdr_exe, &dir2, EXEC_TIMEOUT);
    assert!(!st2.success(), "corrupted header_sha256 must exit non-zero");
    assert!(!dir2.join("payload.bin").exists());

    // 3. Corrupt overlay magic (0x00..0x08) -> overlay rejected safely
    let mut bad_magic = orig_bytes;
    bad_magic[ov_off] ^= 0xFF;
    let bad_magic_exe = work.path().join("tampered_magic.exe");
    fs::write(&bad_magic_exe, &bad_magic).unwrap();

    let dir3 = work.path().join("out3");
    let (_pid, st3) = run_installer_silent(&bad_magic_exe, &dir3, EXEC_TIMEOUT);
    assert!(!st3.success(), "corrupted overlay magic must exit non-zero");
    assert!(!dir3.join("payload.bin").exists());
}
