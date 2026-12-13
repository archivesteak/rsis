use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::pe::binary::{read_cstr_at, BinaryReader};
use crate::pe::error::{PeError, Result};
use crate::pe::pe::{Machine, PeFormat, PeHeaders, IMAGE_DIRECTORY_ENTRY_EXPORT};

/// Single named exported symbol from a PE32 / PE32+ Export Directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedSymbol {
    pub name: String,
    pub ordinal: u32,
    pub rva: u32,
    /// Present if this symbol forwards to another DLL (e.g. `"NTDLL.RtlAllocateHeap"`).
    pub forwarder: Option<String>,
}

/// Parsed export table metadata and symbol list for a PE32 / PE32+ DLL or EXE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DllExportInfo {
    pub machine: Machine,
    pub format: PeFormat,
    pub is_dll: bool,
    pub dll_name: Option<String>,
    pub ordinal_base: u32,
    pub number_of_functions: u32,
    pub exports: Vec<ExportedSymbol>,
}

impl DllExportInfo {
    /// Returns all exported function names in export table order.
    pub fn export_names(&self) -> Vec<&str> {
        self.exports.iter().map(|e| e.name.as_str()).collect()
    }

    /// Exact (case-sensitive) export name lookup.
    pub fn has_export(&self, name: &str) -> bool {
        self.exports.iter().any(|e| e.name == name)
    }

    /// ASCII case-insensitive export name lookup (matching NSIS plugin command resolution).
    pub fn has_export_ignore_case(&self, name: &str) -> bool {
        self.exports
            .iter()
            .any(|e| e.name.eq_ignore_ascii_case(name))
    }
}

/// PE32 / PE32+ DLL Export Directory reader (port of `Plugins.cpp::GetExports`).
pub struct DllExportReader;

impl DllExportReader {
    /// Parses `IMAGE_DIRECTORY_ENTRY_EXPORT` from raw PE32 or PE32+ bytes.
    pub fn read(pe_bytes: &[u8]) -> Result<DllExportInfo> {
        let headers = PeHeaders::parse(pe_bytes)?;
        let machine = headers.machine();
        let format = headers.format();
        let is_dll = headers.is_dll();

        let Some(export_dd) = headers.data_directory(IMAGE_DIRECTORY_ENTRY_EXPORT) else {
            return Ok(DllExportInfo {
                machine,
                format,
                is_dll,
                dll_name: None,
                ordinal_base: 0,
                number_of_functions: 0,
                exports: Vec::new(),
            });
        };

        if export_dd.virtual_address == 0 || export_dd.size == 0 {
            return Ok(DllExportInfo {
                machine,
                format,
                is_dll,
                dll_name: None,
                ordinal_base: 0,
                number_of_functions: 0,
                exports: Vec::new(),
            });
        }

        let export_dir_rva = export_dd.virtual_address;
        let export_dir_end_rva = export_dir_rva.saturating_add(export_dd.size);
        let export_dir_off = headers
            .rva_to_file_offset(export_dir_rva)
            .ok_or_else(|| {
                PeError::InvalidExportDirectory(format!(
                    "export directory RVA 0x{export_dir_rva:08X} does not map to any section"
                ))
            })?;

        let mut reader = BinaryReader::with_offset(pe_bytes, export_dir_off)?;
        let _characteristics = reader.read_u32("IMAGE_EXPORT_DIRECTORY.Characteristics")?;
        let _time_date_stamp = reader.read_u32("IMAGE_EXPORT_DIRECTORY.TimeDateStamp")?;
        let _major_version = reader.read_u16("IMAGE_EXPORT_DIRECTORY.MajorVersion")?;
        let _minor_version = reader.read_u16("IMAGE_EXPORT_DIRECTORY.MinorVersion")?;
        let name_rva = reader.read_u32("IMAGE_EXPORT_DIRECTORY.Name")?;
        let ordinal_base = reader.read_u32("IMAGE_EXPORT_DIRECTORY.Base")?;
        let number_of_functions = reader.read_u32("IMAGE_EXPORT_DIRECTORY.NumberOfFunctions")?;
        let number_of_names = reader.read_u32("IMAGE_EXPORT_DIRECTORY.NumberOfNames")?;
        let address_of_functions = reader.read_u32("IMAGE_EXPORT_DIRECTORY.AddressOfFunctions")?;
        let address_of_names = reader.read_u32("IMAGE_EXPORT_DIRECTORY.AddressOfNames")?;
        let address_of_name_ordinals =
            reader.read_u32("IMAGE_EXPORT_DIRECTORY.AddressOfNameOrdinals")?;

        let dll_name = if name_rva != 0 {
            headers
                .rva_to_file_offset(name_rva)
                .and_then(|off| read_cstr_at(pe_bytes, off, "export DLL name").ok())
        } else {
            None
        };

        if number_of_names == 0 {
            return Ok(DllExportInfo {
                machine,
                format,
                is_dll,
                dll_name,
                ordinal_base,
                number_of_functions,
                exports: Vec::new(),
            });
        }

        let names_off = headers
            .rva_to_file_offset(address_of_names)
            .ok_or_else(|| {
                PeError::InvalidExportDirectory(format!(
                    "AddressOfNames RVA 0x{address_of_names:08X} is unmapped"
                ))
            })?;
        let ordinals_off = headers
            .rva_to_file_offset(address_of_name_ordinals)
            .ok_or_else(|| {
                PeError::InvalidExportDirectory(format!(
                    "AddressOfNameOrdinals RVA 0x{address_of_name_ordinals:08X} is unmapped"
                ))
            })?;
        let funcs_off = headers
            .rva_to_file_offset(address_of_functions)
            .ok_or_else(|| {
                PeError::InvalidExportDirectory(format!(
                    "AddressOfFunctions RVA 0x{address_of_functions:08X} is unmapped"
                ))
            })?;

        let mut names_reader = BinaryReader::with_offset(pe_bytes, names_off)?;
        let mut ord_reader = BinaryReader::with_offset(pe_bytes, ordinals_off)?;
        let max_possible_names = pe_bytes.len() / 4;
        if (number_of_names as usize) > names_reader.remaining() / 4 {
            return Err(PeError::InvalidExportDirectory(format!(
                "NumberOfNames ({number_of_names}) exceeds remaining AddressOfNames table bytes ({})",
                names_reader.remaining()
            )));
        }
        if (number_of_names as usize) > ord_reader.remaining() / 2 {
            return Err(PeError::InvalidExportDirectory(format!(
                "NumberOfNames ({number_of_names}) exceeds remaining AddressOfNameOrdinals table bytes ({})",
                ord_reader.remaining()
            )));
        }
        let mut exports = Vec::with_capacity((number_of_names as usize).min(max_possible_names));

        for _ in 0..number_of_names {
            let sym_name_rva = names_reader.read_u32("AddressOfNames[i]")?;
            let ord_index = ord_reader.read_u16("AddressOfNameOrdinals[i]")? as u32;

            let sym_name_off = headers
                .rva_to_file_offset(sym_name_rva)
                .ok_or_else(|| {
                    PeError::InvalidExportDirectory(format!(
                        "export symbol name RVA 0x{sym_name_rva:08X} is unmapped"
                    ))
                })?;
            let name = read_cstr_at(pe_bytes, sym_name_off, "export symbol name")?;

            let func_rva = if ord_index < number_of_functions {
                let func_byte_off = (ord_index as usize)
                    .checked_mul(4)
                    .ok_or_else(|| {
                        PeError::InvalidExportDirectory("AddressOfFunctions index overflow".into())
                    })?;
                let func_entry_off = funcs_off
                    .checked_add(func_byte_off)
                    .ok_or_else(|| {
                        PeError::InvalidExportDirectory("AddressOfFunctions index overflow".into())
                    })?;
                let mut fr = BinaryReader::with_offset(pe_bytes, func_entry_off)?;
                fr.read_u32("AddressOfFunctions[ord]")?
            } else {
                0
            };

            let forwarder = if func_rva >= export_dir_rva && func_rva < export_dir_end_rva {
                headers
                    .rva_to_file_offset(func_rva)
                    .and_then(|off| read_cstr_at(pe_bytes, off, "export forwarder").ok())
            } else {
                None
            };

            exports.push(ExportedSymbol {
                name,
                ordinal: ordinal_base.saturating_add(ord_index),
                rva: func_rva,
                forwarder,
            });
        }

        Ok(DllExportInfo {
            machine,
            format,
            is_dll,
            dll_name,
            ordinal_base,
            number_of_functions,
            exports,
        })
    }

    /// Convenience helper returning only the exported function names from PE bytes.
    pub fn read_names(pe_bytes: &[u8]) -> Result<Vec<String>> {
        let info = Self::read(pe_bytes)?;
        Ok(info.exports.into_iter().map(|e| e.name).collect())
    }

    /// Reads a DLL file from disk and parses its export directory and architecture.
    pub fn read_file(path: impl AsRef<Path>) -> Result<DllExportInfo> {
        let bytes = std::fs::read(path)?;
        Self::read(&bytes)
    }
}
