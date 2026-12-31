//! Binary version extraction for `!getdllversion` and `!gettlbversion`.
//!
//! Faithfully mirrors `ref/nsis/Source/BinInterop.cpp` (PE `VS_VERSION_INFO`,
//! `file.dll\resid` syntax, first `TYPELIB` resource, and both `MSFT` and `SLTG` TLB formats).

use std::path::Path;

use crate::error::{NsiError, Result, SourceSpan};
use crate::lexer::LineParser;
use crate::preproc::{CheckedReadError, DefineMap, PreprocState};
use pe_rs::{ParsedVersionInfo, ResourceEditor, ANY_LANG_ID, RT_VERSION, VS_VERSION_INFO_ID};

impl PreprocState {
    /// Handle `!getdllversion` (`scriptpp.cpp:667`) using pure-Rust `pe_rs` parsing.
    pub fn handle_getdllversion(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut ti = 1usize;
        let mut no_errors = false;
        let mut packed = false;
        let mut product_ver = false;

        while ti < line.num_tokens() {
            let tok = line.get_str(ti);
            if tok.eq_ignore_ascii_case("/noerrors") {
                no_errors = true;
                ti += 1;
            } else if tok.eq_ignore_ascii_case("/packed") {
                packed = true;
                ti += 1;
            } else if tok.eq_ignore_ascii_case("/productversion") {
                product_ver = true;
                ti += 1;
            } else {
                break;
            }
        }

        if ti + 2 != line.num_tokens() {
            return Err(NsiError::preproc(
                span.clone(),
                "!getdllversion expects filename and define_basename",
            ));
        }

        let file_arg = line.get_str(ti);
        let base_sym = line.get_str(ti + 1);
        let path = crate::preproc::resolve_path_ci_fallback(&self.resolve_path(file_arg));

        let bytes = match self.read_file_checked(&path, span, "!getdllversion") {
            Ok(b) => b,
            Err(CheckedReadError::Policy(err)) => return Err(err),
            Err(_) => {
                if no_errors {
                    return Ok(());
                }
                return Err(NsiError::preproc(
                    span.clone(),
                    format!("!getdllversion: error reading version info from \"{file_arg}\""),
                ));
            }
        };

        let ver = read_pe_version_info(&bytes, product_ver);
        if ver.is_none() && !no_errors {
            return Err(NsiError::preproc(
                span.clone(),
                format!("!getdllversion: error reading version info from \"{file_arg}\""),
            ));
        }
        set_version_defines(&mut self.defines, base_sym, ver, packed, false);
        Ok(())
    }

    /// Handle `!gettlbversion` (`scriptpp.cpp:667`, `BinInterop.cpp:59-304`):
    /// supports standalone `.tlb`, PE-embedded first `TYPELIB`, `file.dll\resid` syntax,
    /// and both `MSFT` and `SLTG` typelib formats.
    pub fn handle_gettlbversion(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mut ti = 1usize;
        let mut no_errors = false;
        let mut packed = false;

        while ti < line.num_tokens() {
            let tok = line.get_str(ti);
            if tok.eq_ignore_ascii_case("/noerrors") {
                no_errors = true;
                ti += 1;
            } else if tok.eq_ignore_ascii_case("/packed") {
                packed = true;
                ti += 1;
            } else {
                break;
            }
        }

        if ti + 2 != line.num_tokens() {
            return Err(NsiError::preproc(
                span.clone(),
                "!gettlbversion expects filename and define_basename",
            ));
        }

        let file_arg = line.get_str(ti);
        let base_sym = line.get_str(ti + 1);
        let path = crate::preproc::resolve_path_ci_fallback(&self.resolve_path(file_arg));

        let Some((bytes, res_id)) = self.open_tlb_source(&path, span)? else {
            if no_errors {
                return Ok(());
            }
            return Err(NsiError::preproc(
                span.clone(),
                format!("!gettlbversion: error reading version info from \"{file_arg}\""),
            ));
        };

        let ver = read_tlb_version(&bytes, res_id);
        if ver.is_none() && !no_errors {
            return Err(NsiError::preproc(
                span.clone(),
                format!("!gettlbversion: error reading version info from \"{file_arg}\""),
            ));
        }
        set_version_defines(&mut self.defines, base_sym, ver, packed, true);
        Ok(())
    }

    /// Port of `MSTLB_fopen` (`BinInterop.cpp:59-79`):
    /// tries opening `path` directly; if that fails and `path` has a trailing numeric `\resid`
    /// whose parent is a PE executable (`MZ`/`ZM`), opens the parent with `Some(resid)`.
    fn open_tlb_source(&self, path: &Path, span: &SourceSpan) -> Result<Option<(Vec<u8>, Option<u16>)>> {
        match self.read_file_checked(path, span, "!gettlbversion") {
            Ok(bytes) => return Ok(Some((bytes, None))),
            Err(CheckedReadError::Policy(err)) => return Err(err),
            Err(CheckedReadError::NotFound | CheckedReadError::Io(_)) => {}
        }
        let Some(resid_str) = path.file_name().and_then(|s| s.to_str()) else {
            return Ok(None);
        };
        let Ok(resid) = resid_str.parse::<u16>() else {
            return Ok(None);
        };
        let Some(raw_parent) = path.parent() else {
            return Ok(None);
        };
        let parent = crate::preproc::resolve_path_ci_fallback(raw_parent);
        let bytes = match self.read_file_checked(&parent, span, "!gettlbversion") {
            Ok(b) => b,
            Err(CheckedReadError::Policy(err)) => return Err(err),
            Err(_) => return Ok(None),
        };
        if bytes.len() >= 2 && (bytes[0..2] == *b"MZ" || bytes[0..2] == *b"ZM") {
            Ok(Some((bytes, Some(resid))))
        } else {
            Ok(None)
        }
    }
}

/// Extract `(high, low)` version DWORDs from a PE binary using `pe_rs`.
pub fn read_pe_version_info(pe_bytes: &[u8], product_version: bool) -> Option<(u32, u32)> {
    let editor = ResourceEditor::from_pe_bytes(pe_bytes).ok()?;
    let raw = editor.get_resource(RT_VERSION, VS_VERSION_INFO_ID, ANY_LANG_ID)?;
    let parsed = ParsedVersionInfo::parse(raw).ok()?;
    let ffi = parsed.fixed_info?;
    if product_version {
        Some((ffi.product_version_ms, ffi.product_version_ls))
    } else {
        Some((ffi.file_version_ms, ffi.file_version_ls))
    }
}

/// Extract `(major, minor)` version from a raw `.tlb` or PE-embedded `TYPELIB` resource
/// (`MSFT` or `SLTG` header).
fn read_tlb_version(bytes: &[u8], res_id: Option<u16>) -> Option<(u32, u32)> {
    if res_id.is_none() {
        if let Some(ver) = parse_tlb_bytes(bytes) {
            return Some(ver);
        }
    }

    if let Ok(editor) = ResourceEditor::from_pe_bytes(bytes) {
        let raw = if let Some(id) = res_id {
            editor.get_resource("TYPELIB", id, ANY_LANG_ID)
        } else {
            editor.get_first_resource("TYPELIB").map(|(_, _, data)| data)
        };
        if let Some(raw) = raw {
            return parse_tlb_bytes(raw);
        }
    }
    None
}

fn parse_tlb_bytes(data: &[u8]) -> Option<(u32, u32)> {
    parse_msft_tlb_header(data).or_else(|| parse_sltg_tlb_header(data))
}

fn parse_msft_tlb_header(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() >= 28 && &data[0..4] == b"MSFT" {
        let major = u16::from_le_bytes([data[24], data[25]]) as u32;
        let minor = u16::from_le_bytes([data[26], data[27]]) as u32;
        return Some((major, minor));
    }
    None
}

/// Safe Rust port of `MSTLB_GetVersion_SLTG` (`BinInterop.cpp:209-250`).
fn parse_sltg_tlb_header(data: &[u8]) -> Option<(u32, u32)> {
    // `MSTLB_SLTG_HEADER`: 4 (sig) + 2 (count) + 2 (footer) + 2 (header) + 2 (first) + 16 (guid) = 28 bytes.
    if data.len() < 28 || &data[0..4] != b"SLTG" {
        return None;
    }

    // Verify OLE GUID `0x000204xx-0000-0000-C000-000000000046`.
    let g0 = read_u32_le(data, 12)?;
    let g1 = read_u32_le(data, 16)?;
    let g2 = read_u32_le(data, 20)?;
    let g3 = read_u32_le(data, 24)?;
    if (g0 & 0xFFFF_FF00) != 0x0002_0400 || g1 != 0 || g2 != 0x0000_00C0 || g3 != 0x4600_0000 {
        return None;
    }

    let stream_count = read_u16_le(data, 4)? as usize;
    let comp_obj_footer = read_u16_le(data, 6)? as usize;
    let comp_obj_header = read_u16_le(data, 8)? as usize;
    let mut cur_idx = read_u16_le(data, 10)? as usize;

    // Each stream descriptor (`MSTLB_SLTG_SD`) is 8 bytes: `size: u32, unknown: u16, next: u16`.
    let sd_base = 28usize;
    let first_stream_off = sd_base
        .checked_add(stream_count.checked_mul(8)?)?
        .checked_add(comp_obj_header)?
        .checked_add(comp_obj_footer)?;

    let mut stream_off = 0usize;
    for _ in 0..stream_count {
        if cur_idx >= stream_count {
            break;
        }
        let blk = first_stream_off.checked_add(stream_off)?;
        let sig = read_u16_le(data, blk)?;
        // `MSTLB_SLTG_BLOCK_LIBATTR_HEADER`: sig (0x51cc) + unknown[2] (4B) + 3 counted strings.
        if sig == 0x51CC && blk.checked_add(12)? < data.len() {
            let mut o2 = blk + 6;
            let mut ok = true;
            for _ in 0..3 {
                let Some(slen) = read_u16_le(data, o2) else {
                    ok = false;
                    break;
                };
                let adv = if slen == 0xFFFF { 0 } else { slen as usize };
                match o2.checked_add(2).and_then(|v| v.checked_add(adv)) {
                    Some(next) => o2 = next,
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            // `MSTLB_SLTG_BLOCK_LIBATTR_FOOTER` is 34 bytes; `ver_maj` @ +14, `ver_min` @ +16.
            if ok && o2.checked_add(34).is_some_and(|end| end <= data.len()) {
                let major = read_u16_le(data, o2 + 14)? as u32;
                let minor = read_u16_le(data, o2 + 16)? as u32;
                return Some((major, minor));
            }
        }

        let sd_off = sd_base + cur_idx * 8;
        let size = read_u32_le(data, sd_off)? as usize;
        let next_idx = read_u16_le(data, sd_off + 6)? as usize;
        stream_off = stream_off.checked_add(size)?;
        cur_idx = next_idx;
    }

    None
}

#[inline]
fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let slice = data.get(off..end)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let slice = data.get(off..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn set_version_defines(
    defines: &mut DefineMap,
    base_sym: &str,
    ver: Option<(u32, u32)>,
    packed: bool,
    is_tlb: bool,
) {
    if packed {
        if let Some((high, low)) = ver {
            defines.set(format!("{base_sym}HIGH"), high.to_string());
            defines.set(format!("{base_sym}LOW"), low.to_string());
        } else {
            defines.set(format!("{base_sym}HIGH"), "");
            defines.set(format!("{base_sym}LOW"), "");
        }
    } else if is_tlb {
        if let Some((major, minor)) = ver {
            defines.set(format!("{base_sym}1"), major.to_string());
            defines.set(format!("{base_sym}2"), minor.to_string());
        } else {
            defines.set(format!("{base_sym}1"), "");
            defines.set(format!("{base_sym}2"), "");
        }
    } else if let Some((high, low)) = ver {
        let parts = [
            (high >> 16) & 0xFFFF,
            high & 0xFFFF,
            (low >> 16) & 0xFFFF,
            low & 0xFFFF,
        ];
        for (i, part) in parts.iter().enumerate() {
            defines.set(format!("{base_sym}{}", i + 1), part.to_string());
        }
    } else {
        for i in 1..=4 {
            defines.set(format!("{base_sym}{i}"), "");
        }
    }
}
