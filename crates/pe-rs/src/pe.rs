#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use crate::binary::{checked_align_up_u32, read_u32_at, BinaryReader, BinaryWriter};
use crate::error::{PeError, Result};

/// DOS header magic `"MZ"` (`0x5A4D`).
pub const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D;
/// NT header signature `"PE\0\0"` (`0x00004550`).
pub const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550;
/// PE32 optional header magic (`0x010B`).
pub const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x010B;
/// PE32+ (64-bit) optional header magic (`0x020B`).
pub const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020B;

/// COFF File Characteristics: image is a DLL.
pub const IMAGE_FILE_DLL: u16 = 0x2000;

/// Machine architecture constants.
pub const IMAGE_FILE_MACHINE_UNKNOWN: u16 = 0x0000;
pub const IMAGE_FILE_MACHINE_I386: u16 = 0x014C;
pub const IMAGE_FILE_MACHINE_ARMNT: u16 = 0x01C4;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_FILE_MACHINE_ARM64: u16 = 0xAA64;

/// Data directory indices.
pub const IMAGE_DIRECTORY_ENTRY_EXPORT: usize = 0;
pub const IMAGE_DIRECTORY_ENTRY_IMPORT: usize = 1;
pub const IMAGE_DIRECTORY_ENTRY_RESOURCE: usize = 2;
pub const IMAGE_DIRECTORY_ENTRY_EXCEPTION: usize = 3;
pub const IMAGE_DIRECTORY_ENTRY_SECURITY: usize = 4;
pub const IMAGE_DIRECTORY_ENTRY_BASERELOC: usize = 5;
pub const IMAGE_DIRECTORY_ENTRY_DEBUG: usize = 6;
pub const IMAGE_DIRECTORY_ENTRY_TLS: usize = 9;
pub const IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG: usize = 10;
pub const IMAGE_DIRECTORY_ENTRY_IAT: usize = 12;
pub const IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR: usize = 14;

/// Section characteristic flags.
pub const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
pub const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const IMAGE_SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
pub const IMAGE_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Optional header DLL characteristic flags.
pub const IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA: u16 = 0x0020;
pub const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
pub const IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY: u16 = 0x0080;
pub const IMAGE_DLLCHARACTERISTICS_NX_COMPAT: u16 = 0x0100;
pub const IMAGE_DLLCHARACTERISTICS_NO_SEH: u16 = 0x0400;
pub const IMAGE_DLLCHARACTERISTICS_APPCONTAINER: u16 = 0x1000;
pub const IMAGE_DLLCHARACTERISTICS_GUARD_CF: u16 = 0x4000;
pub const IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE: u16 = 0x8000;

/// Extended DLL characteristics debug directory type (`IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS`).
pub const IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS: u32 = 20;
/// Extended DLL characteristic flag: image is compatible with Control-flow Enforcement Technology (CET) Shadow Stack.
pub const IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT: u32 = 0x0001;

/// Byte offset of `CheckSum` relative to the start of `IMAGE_OPTIONAL_HEADER{32,64}`.
pub const OPTIONAL_HEADER_CHECKSUM_OFFSET: usize = 64;
/// Size of `IMAGE_FILE_HEADER` in bytes.
pub const SIZEOF_FILE_HEADER: usize = 20;
/// Size of `IMAGE_SECTION_HEADER` in bytes.
pub const SIZEOF_SECTION_HEADER: usize = 40;

/// PE binary format variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum PeFormat {
    /// PE32 (32-bit, magic `0x010B`).
    Pe32,
    /// PE32+ (64-bit, magic `0x020B`).
    Pe32Plus,
}

impl PeFormat {
    #[inline]
    pub fn magic(self) -> u16 {
        match self {
            PeFormat::Pe32 => IMAGE_NT_OPTIONAL_HDR32_MAGIC,
            PeFormat::Pe32Plus => IMAGE_NT_OPTIONAL_HDR64_MAGIC,
        }
    }

    #[inline]
    pub fn is_64bit(self) -> bool {
        matches!(self, PeFormat::Pe32Plus)
    }
}

/// Target CPU architecture decoded from `IMAGE_FILE_HEADER.Machine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum Machine {
    I386,
    Amd64,
    Arm64,
    ArmNt,
    Unknown(u16),
}

impl Machine {
    #[inline]
    pub fn from_u16(value: u16) -> Self {
        match value {
            IMAGE_FILE_MACHINE_I386 => Machine::I386,
            IMAGE_FILE_MACHINE_AMD64 => Machine::Amd64,
            IMAGE_FILE_MACHINE_ARM64 => Machine::Arm64,
            IMAGE_FILE_MACHINE_ARMNT => Machine::ArmNt,
            other => Machine::Unknown(other),
        }
    }

    #[inline]
    pub fn to_u16(self) -> u16 {
        match self {
            Machine::I386 => IMAGE_FILE_MACHINE_I386,
            Machine::Amd64 => IMAGE_FILE_MACHINE_AMD64,
            Machine::Arm64 => IMAGE_FILE_MACHINE_ARM64,
            Machine::ArmNt => IMAGE_FILE_MACHINE_ARMNT,
            Machine::Unknown(v) => v,
        }
    }

    #[inline]
    pub fn is_64bit(self) -> bool {
        matches!(self, Machine::Amd64 | Machine::Arm64)
    }
}

/// Parsed DOS header fields needed for PE parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct DosHeader {
    pub e_magic: u16,
    pub e_lfanew: u32,
}

/// Parsed COFF `IMAGE_FILE_HEADER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct FileHeader {
    pub machine: u16,
    pub number_of_sections: u16,
    pub time_date_stamp: u32,
    pub pointer_to_symbol_table: u32,
    pub number_of_symbols: u32,
    pub size_of_optional_header: u16,
    pub characteristics: u16,
}

/// Parsed `IMAGE_DATA_DIRECTORY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct DataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

/// Unified parsed representation of `IMAGE_OPTIONAL_HEADER32` and `IMAGE_OPTIONAL_HEADER64`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct OptionalHeader {
    pub format: PeFormat,
    pub major_linker_version: u8,
    pub minor_linker_version: u8,
    pub size_of_code: u32,
    pub size_of_initialized_data: u32,
    pub size_of_uninitialized_data: u32,
    pub address_of_entry_point: u32,
    pub base_of_code: u32,
    /// Only present in PE32 (`None` for PE32+).
    pub base_of_data: Option<u32>,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub major_os_version: u16,
    pub minor_os_version: u16,
    pub major_image_version: u16,
    pub minor_image_version: u16,
    pub major_subsystem_version: u16,
    pub minor_subsystem_version: u16,
    pub win32_version_value: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub size_of_stack_reserve: u64,
    pub size_of_stack_commit: u64,
    pub size_of_heap_reserve: u64,
    pub size_of_heap_commit: u64,
    pub loader_flags: u32,
    pub number_of_rva_and_sizes: u32,
    pub data_directories: Vec<DataDirectory>,
}

/// Parsed `IMAGE_SECTION_HEADER`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct SectionHeader {
    pub name_bytes: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub pointer_to_relocations: u32,
    pub pointer_to_linenumbers: u32,
    pub number_of_relocations: u16,
    pub number_of_linenumbers: u16,
    pub characteristics: u32,
}

impl SectionHeader {
    /// Returns the ASCII section name with trailing NUL bytes trimmed.
    pub fn name(&self) -> &str {
        let len = self
            .name_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.name_bytes.len());
        std::str::from_utf8(&self.name_bytes[..len]).unwrap_or("")
    }

    /// Sets the 8-byte ASCII section name (truncated to 8 bytes and NUL-padded).
    pub fn set_name(&mut self, name: &str) {
        self.name_bytes = [0u8; 8];
        let bytes = name.as_bytes();
        let n = bytes.len().min(8);
        self.name_bytes[..n].copy_from_slice(&bytes[..n]);
    }

    /// Returns the virtual span of this section (at least `max(virtual_size, size_of_raw_data)`).
    #[inline]
    pub fn virtual_span(&self) -> u32 {
        self.virtual_size.max(self.size_of_raw_data)
    }

    /// Returns true if `rva` lies inside this section's virtual address range.
    #[inline]
    pub fn contains_rva(&self, rva: u32) -> bool {
        let span = self.virtual_span();
        rva >= self.virtual_address && (rva - self.virtual_address) < span
    }
}

/// Zero-copy parsed PE32 / PE32+ headers and section table.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct PeHeaders {
    pub dos_header: DosHeader,
    pub file_header: FileHeader,
    pub optional_header: OptionalHeader,
    pub sections: Vec<SectionHeader>,
    /// File offset of `"PE\0\0"`.
    pub pe_offset: usize,
    /// File offset of `IMAGE_FILE_HEADER`.
    pub file_header_offset: usize,
    /// File offset of `IMAGE_OPTIONAL_HEADER{32,64}`.
    pub optional_header_offset: usize,
    /// File offset of `OptionalHeader.CheckSum`.
    pub checksum_offset: usize,
    /// File offset of the first `IMAGE_SECTION_HEADER`.
    pub section_table_offset: usize,
}

impl PeHeaders {
    /// Parses DOS header, NT headers (PE32 or PE32+), Data Directories, and Section Headers.
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 64 {
            return Err(PeError::TruncatedData {
                context: "DOS header",
                offset: 0,
                needed: 64,
                available: data.len(),
            });
        }

        let mut reader = BinaryReader::new(data);
        let e_magic = reader.read_u16("DOS e_magic")?;
        if e_magic != IMAGE_DOS_SIGNATURE {
            return Err(PeError::InvalidDosSignature);
        }

        reader.set_position(60, "DOS e_lfanew")?;
        let e_lfanew = reader.read_u32("DOS e_lfanew")?;
        let pe_offset = e_lfanew as usize;

        reader.set_position(pe_offset, "NT signature")?;
        let nt_sig = reader.read_u32("NT signature")?;
        if nt_sig != IMAGE_NT_SIGNATURE {
            return Err(PeError::InvalidNtSignature);
        }

        let file_header_offset = reader.position();
        let file_header = FileHeader {
            machine: reader.read_u16("FileHeader.Machine")?,
            number_of_sections: reader.read_u16("FileHeader.NumberOfSections")?,
            time_date_stamp: reader.read_u32("FileHeader.TimeDateStamp")?,
            pointer_to_symbol_table: reader.read_u32("FileHeader.PointerToSymbolTable")?,
            number_of_symbols: reader.read_u32("FileHeader.NumberOfSymbols")?,
            size_of_optional_header: reader.read_u16("FileHeader.SizeOfOptionalHeader")?,
            characteristics: reader.read_u16("FileHeader.Characteristics")?,
        };

        let optional_header_offset = reader.position();
        let magic = reader.read_u16("OptionalHeader.Magic")?;
        let format = match magic {
            IMAGE_NT_OPTIONAL_HDR32_MAGIC => PeFormat::Pe32,
            IMAGE_NT_OPTIONAL_HDR64_MAGIC => PeFormat::Pe32Plus,
            other => return Err(PeError::UnsupportedPeMagic(other)),
        };

        let min_opt_size = match format {
            PeFormat::Pe32 => 96usize,
            PeFormat::Pe32Plus => 112usize,
        };
        if (file_header.size_of_optional_header as usize) < min_opt_size {
            return Err(PeError::TruncatedData {
                context: "OptionalHeader",
                offset: optional_header_offset,
                needed: min_opt_size,
                available: file_header.size_of_optional_header as usize,
            });
        }

        let major_linker_version = reader.read_u8("OptionalHeader.MajorLinkerVersion")?;
        let minor_linker_version = reader.read_u8("OptionalHeader.MinorLinkerVersion")?;
        let size_of_code = reader.read_u32("OptionalHeader.SizeOfCode")?;
        let size_of_initialized_data = reader.read_u32("OptionalHeader.SizeOfInitializedData")?;
        let size_of_uninitialized_data =
            reader.read_u32("OptionalHeader.SizeOfUninitializedData")?;
        let address_of_entry_point = reader.read_u32("OptionalHeader.AddressOfEntryPoint")?;
        let base_of_code = reader.read_u32("OptionalHeader.BaseOfCode")?;

        let (base_of_data, image_base) = match format {
            PeFormat::Pe32 => {
                let bod = reader.read_u32("OptionalHeader.BaseOfData")?;
                let ib = reader.read_u32("OptionalHeader.ImageBase")? as u64;
                (Some(bod), ib)
            }
            PeFormat::Pe32Plus => {
                let ib = reader.read_u64("OptionalHeader.ImageBase")?;
                (None, ib)
            }
        };

        let section_alignment = reader.read_u32("OptionalHeader.SectionAlignment")?;
        let file_alignment = reader.read_u32("OptionalHeader.FileAlignment")?;
        if section_alignment == 0 || !section_alignment.is_power_of_two() {
            return Err(PeError::InvalidAlignment {
                field: "SectionAlignment",
                value: section_alignment,
            });
        }
        if file_alignment == 0 || !file_alignment.is_power_of_two() {
            return Err(PeError::InvalidAlignment {
                field: "FileAlignment",
                value: file_alignment,
            });
        }
        let major_os_version = reader.read_u16("OptionalHeader.MajorOperatingSystemVersion")?;
        let minor_os_version = reader.read_u16("OptionalHeader.MinorOperatingSystemVersion")?;
        let major_image_version = reader.read_u16("OptionalHeader.MajorImageVersion")?;
        let minor_image_version = reader.read_u16("OptionalHeader.MinorImageVersion")?;
        let major_subsystem_version = reader.read_u16("OptionalHeader.MajorSubsystemVersion")?;
        let minor_subsystem_version = reader.read_u16("OptionalHeader.MinorSubsystemVersion")?;
        let win32_version_value = reader.read_u32("OptionalHeader.Win32VersionValue")?;
        let size_of_image = reader.read_u32("OptionalHeader.SizeOfImage")?;
        let size_of_headers = reader.read_u32("OptionalHeader.SizeOfHeaders")?;
        let checksum_offset = reader.position();
        debug_assert_eq!(
            checksum_offset - optional_header_offset,
            OPTIONAL_HEADER_CHECKSUM_OFFSET
        );
        let checksum = reader.read_u32("OptionalHeader.CheckSum")?;
        let subsystem = reader.read_u16("OptionalHeader.Subsystem")?;
        let dll_characteristics = reader.read_u16("OptionalHeader.DllCharacteristics")?;

        let (
            size_of_stack_reserve,
            size_of_stack_commit,
            size_of_heap_reserve,
            size_of_heap_commit,
        ) = match format {
            PeFormat::Pe32 => (
                reader.read_u32("OptionalHeader.SizeOfStackReserve")? as u64,
                reader.read_u32("OptionalHeader.SizeOfStackCommit")? as u64,
                reader.read_u32("OptionalHeader.SizeOfHeapReserve")? as u64,
                reader.read_u32("OptionalHeader.SizeOfHeapCommit")? as u64,
            ),
            PeFormat::Pe32Plus => (
                reader.read_u64("OptionalHeader.SizeOfStackReserve")?,
                reader.read_u64("OptionalHeader.SizeOfStackCommit")?,
                reader.read_u64("OptionalHeader.SizeOfHeapReserve")?,
                reader.read_u64("OptionalHeader.SizeOfHeapCommit")?,
            ),
        };

        let loader_flags = reader.read_u32("OptionalHeader.LoaderFlags")?;
        let number_of_rva_and_sizes = reader.read_u32("OptionalHeader.NumberOfRvaAndSizes")?;

        let section_table_offset = optional_header_offset
            .checked_add(file_header.size_of_optional_header as usize)
            .ok_or(PeError::InvalidOffset {
                context: "section table offset",
                offset: usize::MAX,
            })?;

        let avail_dd_bytes = section_table_offset.saturating_sub(reader.position());
        let max_dd_count = avail_dd_bytes / 8;
        let dd_count = (number_of_rva_and_sizes as usize).min(max_dd_count);
        let mut data_directories = Vec::with_capacity(dd_count);
        for _ in 0..dd_count {
            data_directories.push(DataDirectory {
                virtual_address: reader.read_u32("DataDirectory.VirtualAddress")?,
                size: reader.read_u32("DataDirectory.Size")?,
            });
        }

        reader.set_position(section_table_offset, "section table")?;
        let num_sections = file_header.number_of_sections as usize;
        let max_sections_in_buf = reader.remaining() / SIZEOF_SECTION_HEADER;
        let mut sections = Vec::with_capacity(num_sections.min(max_sections_in_buf));
        for _ in 0..num_sections {
            let name_slice = reader.read_bytes(8, "SectionHeader.Name")?;
            let mut name_bytes = [0u8; 8];
            name_bytes.copy_from_slice(name_slice);
            sections.push(SectionHeader {
                name_bytes,
                virtual_size: reader.read_u32("SectionHeader.VirtualSize")?,
                virtual_address: reader.read_u32("SectionHeader.VirtualAddress")?,
                size_of_raw_data: reader.read_u32("SectionHeader.SizeOfRawData")?,
                pointer_to_raw_data: reader.read_u32("SectionHeader.PointerToRawData")?,
                pointer_to_relocations: reader.read_u32("SectionHeader.PointerToRelocations")?,
                pointer_to_linenumbers: reader.read_u32("SectionHeader.PointerToLinenumbers")?,
                number_of_relocations: reader.read_u16("SectionHeader.NumberOfRelocations")?,
                number_of_linenumbers: reader.read_u16("SectionHeader.NumberOfLinenumbers")?,
                characteristics: reader.read_u32("SectionHeader.Characteristics")?,
            });
        }

        Ok(Self {
            dos_header: DosHeader { e_magic, e_lfanew },
            file_header,
            optional_header: OptionalHeader {
                format,
                major_linker_version,
                minor_linker_version,
                size_of_code,
                size_of_initialized_data,
                size_of_uninitialized_data,
                address_of_entry_point,
                base_of_code,
                base_of_data,
                image_base,
                section_alignment,
                file_alignment,
                major_os_version,
                minor_os_version,
                major_image_version,
                minor_image_version,
                major_subsystem_version,
                minor_subsystem_version,
                win32_version_value,
                size_of_image,
                size_of_headers,
                checksum,
                subsystem,
                dll_characteristics,
                size_of_stack_reserve,
                size_of_stack_commit,
                size_of_heap_reserve,
                size_of_heap_commit,
                loader_flags,
                number_of_rva_and_sizes,
                data_directories,
            },
            sections,
            pe_offset,
            file_header_offset,
            optional_header_offset,
            checksum_offset,
            section_table_offset,
        })
    }

    #[inline]
    pub fn format(&self) -> PeFormat {
        self.optional_header.format
    }

    #[inline]
    pub fn is_pe32(&self) -> bool {
        self.optional_header.format == PeFormat::Pe32
    }

    #[inline]
    pub fn is_pe32_plus(&self) -> bool {
        self.optional_header.format == PeFormat::Pe32Plus
    }

    #[inline]
    pub fn is_dll(&self) -> bool {
        (self.file_header.characteristics & IMAGE_FILE_DLL) != 0
    }

    #[inline]
    pub fn machine(&self) -> Machine {
        Machine::from_u16(self.file_header.machine)
    }

    #[inline]
    pub fn data_directory(&self, index: usize) -> Option<DataDirectory> {
        self.optional_header.data_directories.get(index).copied()
    }

    /// Returns `true` if the image declares a non-empty Base Relocation Table
    /// (`DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC]`).
    #[inline]
    pub fn has_base_relocations(&self) -> bool {
        self.data_directory(IMAGE_DIRECTORY_ENTRY_BASERELOC)
            .is_some_and(|dd| dd.virtual_address != 0 && dd.size > 0)
    }

    /// Finds a section by its exact ASCII name (e.g. `".rsrc"`, `".ndata"`).
    pub fn section_by_name(&self, name: &str) -> Option<(usize, &SectionHeader)> {
        self.sections
            .iter()
            .enumerate()
            .find(|(_, sec)| sec.name() == name)
    }

    /// Returns the section index containing the PE resource directory (`DataDirectory[2]`).
    /// Prefers an exact `VirtualAddress` match (like NSIS `CResourceEditor::GetResourceDirectory`),
    /// falling back to any section whose virtual range contains the resource directory RVA.
    pub fn resource_section_index(&self) -> Option<usize> {
        let dd = self.data_directory(IMAGE_DIRECTORY_ENTRY_RESOURCE)?;
        if dd.virtual_address == 0 {
            return None;
        }
        if let Some((idx, _)) = self
            .sections
            .iter()
            .enumerate()
            .find(|(_, s)| s.virtual_address == dd.virtual_address)
        {
            return Some(idx);
        }
        self.sections
            .iter()
            .enumerate()
            .find(|(_, s)| s.contains_rva(dd.virtual_address))
            .map(|(idx, _)| idx)
    }

    /// Converts an RVA to a raw file offset using the section table.
    pub fn rva_to_file_offset(&self, rva: u32) -> Option<usize> {
        for sec in &self.sections {
            if sec.pointer_to_raw_data == 0 || sec.size_of_raw_data == 0 {
                continue;
            }
            let span = sec.virtual_span();
            if rva >= sec.virtual_address && (rva - sec.virtual_address) < span {
                let delta = rva - sec.virtual_address;
                if delta >= sec.size_of_raw_data {
                    return None;
                }
                return sec.pointer_to_raw_data.checked_add(delta).map(|v| v as usize);
            }
        }
        if rva < self.optional_header.size_of_headers {
            Some(rva as usize)
        } else {
            None
        }
    }

    /// Shifts all sections after `section_index` by `va_delta` (virtual addresses) and shifts
    /// raw file offsets `>= old_raw_end` by `raw_delta`.
    ///
    /// Selects trailing sections by `virtual_address > sections[section_index].virtual_address`
    /// so non-canonically ordered section tables are handled safely without VA overlap.
    ///
    /// Snapshots all original trailing section `(old_va, old_end_va)` ranges BEFORE mutating
    /// `optional_header.data_directories` or `optional_header` RVAs so that each `DataDirectory`
    /// entry is shifted **at most once** (preventing cascading double-shifts across adjacent
    /// trailing sections).
    ///
    /// Also adjusts `DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY]` (which stores a raw file
    /// offset) and `FileHeader.PointerToSymbolTable` when `raw_delta != 0`.
    pub fn shift_sections_after(
        &mut self,
        section_index: usize,
        va_delta: i64,
        raw_delta: i64,
        old_raw_end: usize,
    ) -> Result<()> {
        let sec_align = self.optional_header.section_alignment;
        if sec_align == 0 || !sec_align.is_power_of_two() {
            return Err(PeError::InvalidAlignment {
                field: "SectionAlignment",
                value: sec_align,
            });
        }
        let Some(anchor_sec) = self.sections.get(section_index) else {
            return Err(PeError::InvalidOffset {
                context: "shift_sections_after section_index",
                offset: section_index,
            });
        };
        let anchor_va = anchor_sec.virtual_address;

        // Select trailing sections by virtual address rather than array index so unsorted
        // section tables cannot skip a higher-VA section or shift a lower-VA one.
        let trailing_indices: Vec<usize> = self
            .sections
            .iter()
            .enumerate()
            .filter(|(idx, sec)| *idx != section_index && sec.virtual_address > anchor_va)
            .map(|(idx, _)| idx)
            .collect();

        // Snapshot original virtual ranges of all trailing sections BEFORE mutating anything.
        let mut shifted_ranges: Vec<(u32, u32)> = Vec::with_capacity(trailing_indices.len());
        for &idx in &trailing_indices {
            let sec = &self.sections[idx];
            let old_va = sec.virtual_address;
            let old_span = checked_align_up_u32(sec.virtual_span().max(1), sec_align).ok_or(
                PeError::InvalidOffset {
                    context: "SectionHeader aligned virtual span",
                    offset: sec.virtual_span() as usize,
                },
            )?;
            let old_end = old_va.checked_add(old_span).ok_or(PeError::InvalidOffset {
                context: "SectionHeader virtual end",
                offset: old_va as usize,
            })?;
            shifted_ranges.push((old_va, old_end));
        }

        // Update trailing section headers (virtual addresses and raw pointers).
        if va_delta != 0 {
            for &idx in &trailing_indices {
                self.sections[idx].virtual_address = shift_u32(
                    self.sections[idx].virtual_address,
                    va_delta,
                    "SectionHeader.VirtualAddress",
                )?;
            }
        }
        if raw_delta != 0 {
            for (idx, sec) in self.sections.iter_mut().enumerate() {
                if idx == section_index {
                    continue;
                }
                if sec.pointer_to_raw_data != 0 && (sec.pointer_to_raw_data as usize) >= old_raw_end
                {
                    sec.pointer_to_raw_data = shift_u32(
                        sec.pointer_to_raw_data,
                        raw_delta,
                        "SectionHeader.PointerToRawData",
                    )?;
                }
            }
        }

        // Shift DataDirectories and OptionalHeader RVAs at most once against the original snapshot.
        if va_delta != 0 && !shifted_ranges.is_empty() {
            let in_shifted = |rva: u32| -> bool {
                rva != 0
                    && shifted_ranges
                        .iter()
                        .any(|&(old_va, old_end_va)| rva >= old_va && rva < old_end_va)
            };

            for (dd_idx, dd) in self
                .optional_header
                .data_directories
                .iter_mut()
                .enumerate()
            {
                if dd_idx == IMAGE_DIRECTORY_ENTRY_SECURITY || dd.virtual_address == 0 {
                    continue;
                }
                if in_shifted(dd.virtual_address) {
                    dd.virtual_address = shift_u32(
                        dd.virtual_address,
                        va_delta,
                        "DataDirectory.VirtualAddress",
                    )?;
                }
            }

            if in_shifted(self.optional_header.address_of_entry_point) {
                self.optional_header.address_of_entry_point = shift_u32(
                    self.optional_header.address_of_entry_point,
                    va_delta,
                    "OptionalHeader.AddressOfEntryPoint",
                )?;
            }
            if in_shifted(self.optional_header.base_of_code) {
                self.optional_header.base_of_code = shift_u32(
                    self.optional_header.base_of_code,
                    va_delta,
                    "OptionalHeader.BaseOfCode",
                )?;
            }
            if let Some(bod) = self.optional_header.base_of_data.as_mut() {
                if in_shifted(*bod) {
                    *bod = shift_u32(*bod, va_delta, "OptionalHeader.BaseOfData")?;
                }
            }
        }

        // Adjust file-offset-based header fields when raw bytes shifted.
        if raw_delta != 0 {
            if let Some(sec_dd) = self
                .optional_header
                .data_directories
                .get_mut(IMAGE_DIRECTORY_ENTRY_SECURITY)
            {
                if sec_dd.virtual_address != 0 && (sec_dd.virtual_address as usize) >= old_raw_end {
                    let shifted_off = shift_u32(
                        sec_dd.virtual_address,
                        raw_delta,
                        "Security DataDirectory file offset",
                    )?;
                    if shifted_off % 8 != 0 {
                        return Err(PeError::InvalidAlignment {
                            field: "DataDirectory[SECURITY]",
                            value: shifted_off,
                        });
                    }
                    sec_dd.virtual_address = shifted_off;
                }
            }

            if self.file_header.pointer_to_symbol_table != 0
                && (self.file_header.pointer_to_symbol_table as usize) >= old_raw_end
            {
                self.file_header.pointer_to_symbol_table = shift_u32(
                    self.file_header.pointer_to_symbol_table,
                    raw_delta,
                    "FileHeader.PointerToSymbolTable",
                )?;
            }
        }

        Ok(())
    }

    /// Recalculates `SizeOfImage`, `SizeOfInitializedData`, and `SizeOfUninitializedData`
    /// from the current section headers and alignments.
    pub fn recalculate_sizes(&mut self) -> Result<()> {
        let sec_align = self.optional_header.section_alignment;
        let file_align = self.optional_header.file_alignment;
        if sec_align == 0 || !sec_align.is_power_of_two() {
            return Err(PeError::InvalidAlignment {
                field: "SectionAlignment",
                value: sec_align,
            });
        }
        if file_align == 0 || !file_align.is_power_of_two() {
            return Err(PeError::InvalidAlignment {
                field: "FileAlignment",
                value: file_align,
            });
        }

        let mut size_of_image =
            checked_align_up_u32(self.optional_header.size_of_headers, sec_align).ok_or(
                PeError::InvalidOffset {
                    context: "SizeOfHeaders aligned",
                    offset: self.optional_header.size_of_headers as usize,
                },
            )?;
        let mut size_of_init_data: u32 = 0;
        let mut size_of_uninit_data: u32 = 0;

        for sec in &self.sections {
            let raw_end = sec
                .virtual_address
                .checked_add(sec.virtual_span())
                .ok_or(PeError::InvalidOffset {
                    context: "Section virtual end",
                    offset: sec.virtual_address as usize,
                })?;
            let sec_end = checked_align_up_u32(raw_end, sec_align).ok_or(PeError::InvalidOffset {
                context: "SizeOfImage overflow",
                offset: raw_end as usize,
            })?;
            if sec_end > size_of_image {
                size_of_image = sec_end;
            }
            if (sec.characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA) != 0 {
                let sz = checked_align_up_u32(sec.virtual_span(), file_align).ok_or(
                    PeError::InvalidOffset {
                        context: "SizeOfInitializedData section overflow",
                        offset: sec.virtual_span() as usize,
                    },
                )?;
                size_of_init_data = size_of_init_data.saturating_add(sz);
            }
            if (sec.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) != 0 {
                let sz = checked_align_up_u32(sec.virtual_size, file_align).ok_or(
                    PeError::InvalidOffset {
                        context: "SizeOfUninitializedData section overflow",
                        offset: sec.virtual_size as usize,
                    },
                )?;
                size_of_uninit_data = size_of_uninit_data.saturating_add(sz);
            }
        }

        self.optional_header.size_of_image = size_of_image;
        self.optional_header.size_of_initialized_data = size_of_init_data;
        self.optional_header.size_of_uninitialized_data = size_of_uninit_data;
        Ok(())
    }

    /// Writes the FileHeader, OptionalHeader, DataDirectories, and SectionHeaders back into `buf`
    /// at their original offsets.
    pub fn write_to_buf(&self, buf: &mut [u8]) -> Result<()> {
        // Write FileHeader
        let mut fh = BinaryWriter::with_capacity(SIZEOF_FILE_HEADER);
        fh.write_u16(self.file_header.machine);
        fh.write_u16(self.sections.len() as u16);
        fh.write_u32(self.file_header.time_date_stamp);
        fh.write_u32(self.file_header.pointer_to_symbol_table);
        fh.write_u32(self.file_header.number_of_symbols);
        fh.write_u16(self.file_header.size_of_optional_header);
        fh.write_u16(self.file_header.characteristics);
        write_slice_at(buf, self.file_header_offset, fh.as_slice(), "FileHeader")?;

        // Write OptionalHeader + DataDirectories
        let opt = &self.optional_header;
        let mut oh = BinaryWriter::with_capacity(self.file_header.size_of_optional_header as usize);
        oh.write_u16(opt.format.magic());
        oh.write_u8(opt.major_linker_version);
        oh.write_u8(opt.minor_linker_version);
        oh.write_u32(opt.size_of_code);
        oh.write_u32(opt.size_of_initialized_data);
        oh.write_u32(opt.size_of_uninitialized_data);
        oh.write_u32(opt.address_of_entry_point);
        oh.write_u32(opt.base_of_code);
        match opt.format {
            PeFormat::Pe32 => {
                oh.write_u32(opt.base_of_data.unwrap_or(0));
                oh.write_u32(opt.image_base as u32);
            }
            PeFormat::Pe32Plus => {
                oh.write_u64(opt.image_base);
            }
        }
        oh.write_u32(opt.section_alignment);
        oh.write_u32(opt.file_alignment);
        oh.write_u16(opt.major_os_version);
        oh.write_u16(opt.minor_os_version);
        oh.write_u16(opt.major_image_version);
        oh.write_u16(opt.minor_image_version);
        oh.write_u16(opt.major_subsystem_version);
        oh.write_u16(opt.minor_subsystem_version);
        oh.write_u32(opt.win32_version_value);
        oh.write_u32(opt.size_of_image);
        oh.write_u32(opt.size_of_headers);
        oh.write_u32(opt.checksum);
        oh.write_u16(opt.subsystem);
        oh.write_u16(opt.dll_characteristics);
        match opt.format {
            PeFormat::Pe32 => {
                oh.write_u32(opt.size_of_stack_reserve as u32);
                oh.write_u32(opt.size_of_stack_commit as u32);
                oh.write_u32(opt.size_of_heap_reserve as u32);
                oh.write_u32(opt.size_of_heap_commit as u32);
            }
            PeFormat::Pe32Plus => {
                oh.write_u64(opt.size_of_stack_reserve);
                oh.write_u64(opt.size_of_stack_commit);
                oh.write_u64(opt.size_of_heap_reserve);
                oh.write_u64(opt.size_of_heap_commit);
            }
        }
        oh.write_u32(opt.loader_flags);
        oh.write_u32(opt.number_of_rva_and_sizes);
        for dd in &opt.data_directories {
            oh.write_u32(dd.virtual_address);
            oh.write_u32(dd.size);
        }
        write_slice_at(
            buf,
            self.optional_header_offset,
            oh.as_slice(),
            "OptionalHeader",
        )?;

        // Write SectionHeaders
        let mut sh = BinaryWriter::with_capacity(self.sections.len() * SIZEOF_SECTION_HEADER);
        for sec in &self.sections {
            sh.write_bytes(&sec.name_bytes);
            sh.write_u32(sec.virtual_size);
            sh.write_u32(sec.virtual_address);
            sh.write_u32(sec.size_of_raw_data);
            sh.write_u32(sec.pointer_to_raw_data);
            sh.write_u32(sec.pointer_to_relocations);
            sh.write_u32(sec.pointer_to_linenumbers);
            sh.write_u16(sec.number_of_relocations);
            sh.write_u16(sec.number_of_linenumbers);
            sh.write_u32(sec.characteristics);
        }
        write_slice_at(
            buf,
            self.section_table_offset,
            sh.as_slice(),
            "SectionHeaders",
        )?;

        Ok(())
    }

    /// Returns `true` if `data` (backing a PE32 image with these headers) contains a valid
    /// `IMAGE_LOAD_CONFIG_DIRECTORY32` with `Size >= 72`, `SEHandlerTable != 0`, and `SEHandlerCount > 0`.
    pub fn has_safe_seh_handlers_in(&self, data: &[u8]) -> bool {
        const MIN_SAFE_SEH_LOAD_CONFIG_SIZE: u32 = 72;
        const SE_HANDLER_TABLE_OFFSET: usize = 0x40;
        const SE_HANDLER_COUNT_OFFSET: usize = 0x44;

        if self.format() != PeFormat::Pe32 {
            return false;
        }
        let Some(dd) = self.data_directory(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) else {
            return false;
        };
        if dd.virtual_address == 0 || dd.size < 4 {
            return false;
        }
        let Some(offset) = self.rva_to_file_offset(dd.virtual_address) else {
            return false;
        };
        let Some(end_rva) = dd
            .virtual_address
            .checked_add(MIN_SAFE_SEH_LOAD_CONFIG_SIZE - 1)
        else {
            return false;
        };
        let Some(end_offset) = self.rva_to_file_offset(end_rva) else {
            return false;
        };
        if end_offset != offset.saturating_add((MIN_SAFE_SEH_LOAD_CONFIG_SIZE - 1) as usize) {
            return false;
        }
        let Some(end) = offset.checked_add(MIN_SAFE_SEH_LOAD_CONFIG_SIZE as usize) else {
            return false;
        };
        if end > data.len() {
            return false;
        }

        let Ok(size) = read_u32_at(data, offset, "IMAGE_LOAD_CONFIG_DIRECTORY32.Size") else {
            return false;
        };
        if size < MIN_SAFE_SEH_LOAD_CONFIG_SIZE {
            return false;
        }
        let Ok(se_handler_table) = read_u32_at(
            data,
            offset + SE_HANDLER_TABLE_OFFSET,
            "IMAGE_LOAD_CONFIG_DIRECTORY32.SEHandlerTable",
        ) else {
            return false;
        };
        let Ok(se_handler_count) = read_u32_at(
            data,
            offset + SE_HANDLER_COUNT_OFFSET,
            "IMAGE_LOAD_CONFIG_DIRECTORY32.SEHandlerCount",
        ) else {
            return false;
        };
        se_handler_table != 0 && se_handler_count > 0
    }
}

fn shift_u32(value: u32, delta: i64, context: &'static str) -> Result<u32> {
    let shifted = (value as i64) + delta;
    u32::try_from(shifted).map_err(|_| PeError::InvalidOffset {
        context,
        offset: shifted.max(0) as usize,
    })
}

fn write_slice_at(
    dst: &mut [u8],
    offset: usize,
    src: &[u8],
    context: &'static str,
) -> Result<()> {
    let end = offset.checked_add(src.len()).ok_or(PeError::InvalidOffset {
        context,
        offset,
    })?;
    if end > dst.len() {
        return Err(PeError::TruncatedData {
            context,
            offset,
            needed: src.len(),
            available: dst.len().saturating_sub(offset),
        });
    }
    dst[offset..end].copy_from_slice(src);
    Ok(())
}

/// Owned PE32 / PE32+ executable/DLL buffer with parsed headers.
#[derive(Debug, Clone)]
pub struct PeFile {
    headers: PeHeaders,
    data: Vec<u8>,
}

impl PeFile {
    /// Parses a PE32 or PE32+ image from a byte slice (cloning the underlying bytes).
    pub fn parse(data: &[u8]) -> Result<Self> {
        Self::from_vec(data.to_vec())
    }

    /// Parses a PE32 or PE32+ image taking ownership of `data`.
    pub fn from_vec(data: Vec<u8>) -> Result<Self> {
        let headers = PeHeaders::parse(&data)?;
        Ok(Self { headers, data })
    }

    #[inline]
    pub fn headers(&self) -> &PeHeaders {
        &self.headers
    }

    #[inline]
    pub fn headers_mut(&mut self) -> &mut PeHeaders {
        &mut self.headers
    }

    #[inline]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    #[inline]
    pub fn into_bytes(self) -> Vec<u8> {
        self.data
    }

    #[inline]
    pub fn format(&self) -> PeFormat {
        self.headers.format()
    }

    #[inline]
    pub fn machine(&self) -> Machine {
        self.headers.machine()
    }

    #[inline]
    pub fn is_dll(&self) -> bool {
        self.headers.is_dll()
    }

    /// Returns the raw byte slice of the named section, if present and backed by raw data.
    pub fn section_data(&self, name: &str) -> Option<&[u8]> {
        let (_, sec) = self.headers.section_by_name(name)?;
        let start = sec.pointer_to_raw_data as usize;
        let end = start.checked_add(sec.size_of_raw_data as usize)?;
        self.data.get(start..end)
    }

    /// Returns `true` if this PE32 image contains a valid `IMAGE_LOAD_CONFIG_DIRECTORY32`
    /// (`DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG]`) with `Size >= 72`,
    /// `SEHandlerTable != 0`, and `SEHandlerCount > 0`.
    ///
    /// Returns `false` for PE32+ images and whenever the load configuration directory is
    /// missing, unmapped, or truncated.
    pub fn has_safe_seh_handlers(&self) -> bool {
        self.headers.has_safe_seh_handlers_in(&self.data)
    }

    /// Sets `FileHeader.TimeDateStamp` in both parsed headers and raw PE bytes, returning any
    /// write or checksum-update error.
    pub fn try_set_time_date_stamp(&mut self, ts: u32) -> Result<()> {
        let ts_off = self
            .headers
            .file_header_offset
            .checked_add(4)
            .ok_or(PeError::InvalidOffset {
                context: "FileHeader.TimeDateStamp",
                offset: self.headers.file_header_offset,
            })?;
        write_slice_at(
            &mut self.data,
            ts_off,
            &ts.to_le_bytes(),
            "FileHeader.TimeDateStamp",
        )?;
        self.headers.file_header.time_date_stamp = ts;
        normalize_debug_directory_timestamps(&mut self.data, &self.headers, ts)?;
        if self.headers.optional_header.checksum != 0 {
            self.update_checksum()?;
        }
        Ok(())
    }

    /// Sets `FileHeader.TimeDateStamp` in both parsed headers and raw PE bytes, propagating any
    /// write or checksum-update error.
    ///
    /// If `OptionalHeader.CheckSum` is currently non-zero, the PE CheckSum is recomputed
    /// and updated in both `self.headers` and `self.data`. When `OptionalHeader.CheckSum`
    /// is `0`, it is left untouched (call [`PeFile::update_checksum`] if desired).
    pub fn set_time_date_stamp(&mut self, ts: u32) -> Result<()> {
        self.try_set_time_date_stamp(ts)
    }

    /// Computes the standard Windows PE CheckSum (`MapFileAndCheckSum` / `CheckSumMappedFile`).
    pub fn compute_checksum(&self) -> u32 {
        calculate_pe_checksum(&self.data, self.headers.checksum_offset)
    }

    /// Returns true if the stored `OptionalHeader.CheckSum` matches the computed PE checksum.
    pub fn verify_checksum(&self) -> bool {
        self.headers.optional_header.checksum == self.compute_checksum()
    }

    /// Recomputes and writes the PE CheckSum into both `self.headers` and `self.data`.
    pub fn update_checksum(&mut self) -> Result<u32> {
        let csum = self.compute_checksum();
        self.headers.optional_header.checksum = csum;
        let off = self.headers.checksum_offset;
        write_slice_at(&mut self.data, off, &csum.to_le_bytes(), "CheckSum")?;
        Ok(csum)
    }

    /// Updates common NSIS PE header fields (`Major/MinorImageVersion`, `Major/MinorSubsystemVersion`,
    /// `DllCharacteristics`) and flushes headers + checksum to the backing buffer.
    pub fn update_pe_header(
        &mut self,
        image_version: Option<(u16, u16)>,
        subsystem_version: Option<(u16, u16)>,
        dll_characteristics: Option<u16>,
    ) -> Result<()> {
        if let Some((maj, min)) = image_version {
            self.headers.optional_header.major_image_version = maj;
            self.headers.optional_header.minor_image_version = min;
        }
        if let Some((maj, min)) = subsystem_version {
            self.headers.optional_header.major_subsystem_version = maj;
            self.headers.optional_header.minor_subsystem_version = min;
        }
        if let Some(dc) = dll_characteristics {
            self.headers.optional_header.dll_characteristics = dc;
        }
        self.headers.write_to_buf(&mut self.data)?;
        self.update_checksum()?;
        Ok(())
    }
}

/// Computes the exact Windows PE CheckSum (identical to `imagehlp!CheckSumMappedFile` / `MapFileAndCheckSum`).
///
/// Sums all 16-bit little-endian words in `data` with 1's-complement end-around carry folding,
/// skipping the 4-byte `CheckSum` field at `checksum_offset`, then adds `data.len() as u32`.
pub fn calculate_pe_checksum(data: &[u8], checksum_offset: usize) -> u32 {
    let csum_end = checksum_offset.saturating_add(4);
    let mut sum: u32 = 0;
    let mut i = 0usize;
    let len = data.len();

    while i < len {
        let b0 = if i >= checksum_offset && i < csum_end {
            0
        } else {
            data[i]
        };
        let b1 = if i + 1 < len {
            if i + 1 >= checksum_offset && i + 1 < csum_end {
                0
            } else {
                data[i + 1]
            }
        } else {
            0
        };
        let word = u16::from_le_bytes([b0, b1]) as u32;
        sum += word;
        sum = (sum & 0xFFFF) + (sum >> 16);
        i += 2;
    }

    sum = (sum & 0xFFFF) + (sum >> 16);
    sum.wrapping_add(len as u32)
}

/// Parses the PE header to locate `OptionalHeader.CheckSum` and computes the PE CheckSum.
pub fn calculate_pe_checksum_auto(data: &[u8]) -> Result<u32> {
    let headers = PeHeaders::parse(data)?;
    Ok(calculate_pe_checksum(data, headers.checksum_offset))
}

/// Streaming Windows PE CheckSum accumulator matching [`calculate_pe_checksum`] byte-for-byte
/// over arbitrarily chunked writes (including multi-GiB overlays) with O(1) memory.
#[derive(Debug, Clone, Copy)]
pub struct StreamingPeChecksum {
    checksum_offset: u64,
    pos: u64,
    sum: u32,
    pending_low: Option<u8>,
}

impl StreamingPeChecksum {
    /// Create a new streaming PE checksum accumulator that skips the 4-byte `CheckSum` field at
    /// `checksum_offset`.
    #[inline]
    pub const fn new(checksum_offset: u64) -> Self {
        Self {
            checksum_offset,
            pos: 0,
            sum: 0,
            pending_low: None,
        }
    }

    /// Feed a slice of PE / overlay bytes into the checksum accumulator.
    pub fn update(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let csum_start = self.checksum_offset;
        let csum_end = csum_start.saturating_add(4);
        let chunk_start = self.pos;
        let chunk_end = chunk_start.saturating_add(bytes.len() as u64);

        // Fast path: chunk does not overlap the 4-byte checksum field.
        if chunk_end <= csum_start || chunk_start >= csum_end {
            let mut slice = bytes;
            let mut acc = self.sum as u64;
            if let Some(lo) = self.pending_low.take() {
                acc += u16::from_le_bytes([lo, slice[0]]) as u64;
                slice = &slice[1..];
            }
            let pairs = slice.chunks_exact(2);
            let rem = pairs.remainder();
            for pair in pairs {
                acc += u16::from_le_bytes([pair[0], pair[1]]) as u64;
            }
            if let Some(&b) = rem.first() {
                self.pending_low = Some(b);
            }
            while acc > 0xFFFF {
                acc = (acc & 0xFFFF) + (acc >> 16);
            }
            self.sum = acc as u32;
            self.pos = chunk_end;
            return;
        }

        // Slow path: chunk overlaps the 4-byte checksum field.
        let mut acc = self.sum as u64;
        for &raw_b in bytes {
            let b = if self.pos >= csum_start && self.pos < csum_end {
                0
            } else {
                raw_b
            };
            if let Some(lo) = self.pending_low.take() {
                acc += u16::from_le_bytes([lo, b]) as u64;
            } else {
                self.pending_low = Some(b);
            }
            self.pos = self.pos.saturating_add(1);
        }
        while acc > 0xFFFF {
            acc = (acc & 0xFFFF) + (acc >> 16);
        }
        self.sum = acc as u32;
    }

    /// Total bytes fed into the accumulator so far.
    #[inline]
    pub const fn bytes_hashed(&self) -> u64 {
        self.pos
    }

    /// Appends a second streaming checksum computed over a contiguous suffix starting at an
    /// even byte boundary (`self.bytes_hashed() % 2 == 0`).
    ///
    /// Allows combining `pe_bytes_padded || finalized_header` (even length) with an already
    /// streamed overlay body (even or odd length) in O(1) without re-reading the file.
    pub fn append_aligned(&mut self, other: Self) {
        debug_assert!(
            self.pending_low.is_none(),
            "StreamingPeChecksum::append_aligned requires even-aligned prefix"
        );
        let mut acc = (self.sum as u64) + (other.sum as u64);
        while acc > 0xFFFF {
            acc = (acc & 0xFFFF) + (acc >> 16);
        }
        self.sum = acc as u32;
        self.pos = self.pos.saturating_add(other.pos);
        self.pending_low = other.pending_low;
    }

    /// Finalize and return the Windows PE CheckSum (`sum + (total_len as u32)`).
    #[inline]
    pub fn finalize(mut self) -> u32 {
        let mut acc = self.sum as u64;
        if let Some(lo) = self.pending_low.take() {
            acc += u16::from_le_bytes([lo, 0]) as u64;
        }
        while acc > 0xFFFF {
            acc = (acc & 0xFFFF) + (acc >> 16);
        }
        (acc as u32).wrapping_add(self.pos as u32)
    }
}

/// Normalizes `IMAGE_DEBUG_DIRECTORY.TimeDateStamp` (offset +4 in every 28-byte debug entry)
/// to `ts` for reproducible builds under `SOURCE_DATE_EPOCH`.
pub fn normalize_debug_directory_timestamps(
    buf: &mut [u8],
    headers: &PeHeaders,
    ts: u32,
) -> Result<()> {
    const IMAGE_DEBUG_DIRECTORY_SIZE: usize = 28;
    let Some(debug_dd) = headers.data_directory(IMAGE_DIRECTORY_ENTRY_DEBUG) else {
        return Ok(());
    };
    if debug_dd.virtual_address == 0 || debug_dd.size < IMAGE_DEBUG_DIRECTORY_SIZE as u32 {
        return Ok(());
    }
    let Some(debug_off) = headers.rva_to_file_offset(debug_dd.virtual_address) else {
        return Ok(());
    };
    let section_raw_end = headers
        .sections
        .iter()
        .find(|s| s.pointer_to_raw_data != 0 && s.contains_rva(debug_dd.virtual_address))
        .and_then(|s| (s.pointer_to_raw_data as usize).checked_add(s.size_of_raw_data as usize))
        .unwrap_or(headers.optional_header.size_of_headers as usize)
        .min(buf.len());

    let count = (debug_dd.size as usize) / IMAGE_DEBUG_DIRECTORY_SIZE;
    for idx in 0..count {
        let Some(stride) = idx.checked_mul(IMAGE_DEBUG_DIRECTORY_SIZE) else {
            break;
        };
        let Some(rec_off) = debug_off.checked_add(stride) else {
            break;
        };
        let Some(rec_end) = rec_off.checked_add(IMAGE_DEBUG_DIRECTORY_SIZE) else {
            break;
        };
        if rec_end > section_raw_end {
            break;
        }
        write_slice_at(
            buf,
            rec_off + 4,
            &ts.to_le_bytes(),
            "IMAGE_DEBUG_DIRECTORY.TimeDateStamp",
        )?;
    }
    Ok(())
}
