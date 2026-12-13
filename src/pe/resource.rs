use std::cmp::Ordering;
use std::collections::VecDeque;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::pe::binary::{align_up_u32, read_u32_at, write_u32_at, BinaryReader, BinaryWriter};
use crate::pe::error::{PeError, Result};
use crate::pe::pe::{
    calculate_pe_checksum, DataDirectory, PeFile, PeHeaders, IMAGE_DIRECTORY_ENTRY_DEBUG,
    IMAGE_DIRECTORY_ENTRY_RESOURCE, IMAGE_SCN_MEM_DISCARDABLE,
};

// Standard Win32 resource types
pub const RT_CURSOR: u16 = 1;
pub const RT_BITMAP: u16 = 2;
pub const RT_ICON: u16 = 3;
pub const RT_MENU: u16 = 4;
pub const RT_DIALOG: u16 = 5;
pub const RT_STRING: u16 = 6;
pub const RT_FONTDIR: u16 = 7;
pub const RT_FONT: u16 = 8;
pub const RT_ACCELERATOR: u16 = 9;
pub const RT_RCDATA: u16 = 10;
pub const RT_MESSAGETABLE: u16 = 11;
pub const RT_GROUP_CURSOR: u16 = 12;
pub const RT_GROUP_ICON: u16 = 14;
pub const RT_VERSION: u16 = 16;
pub const RT_HTML: u16 = 23;
pub const RT_MANIFEST: u16 = 24;

// NSIS well-known resource IDs & constants (from exehead/resource.h & config.h)
pub const NSIS_DEFAULT_LANG: u16 = 1033;
pub const ANY_LANG_ID: u16 = 0xFFFF;
pub const INVALID_LANG_ID: u16 = 0xFFFE;
pub const ALL_LANG_ID: u16 = 0xFFFD;
pub const MAIN_ICON_LAST_IMAGE: u16 = 99;
pub const NSIS_VARS_SECTION: &str = ".ndata";

pub const IDI_ICON2: u16 = 103;
pub const IDB_BITMAP1: u16 = 110;

pub const IDD_LICENSE: u16 = 102;
pub const IDD_DIR: u16 = 103;
pub const IDD_SELCOM: u16 = 104;
pub const IDD_INST: u16 = 105;
pub const IDD_INSTFILES: u16 = 106;
pub const IDD_UNINST: u16 = 107;
pub const IDD_LICENSE_FSRB: u16 = 108;
pub const IDD_LICENSE_FSCB: u16 = 109;
pub const IDD_VERIFY: u16 = 111;

const MAX_RESOURCE_TREE_DEPTH: usize = 16;
/// Global visited-node budget across `.rsrc` directory scanning to block exponential DAG zip-bombs.
pub const MAX_RSRC_NODES: usize = 65_536;
const IMAGE_DEBUG_DIRECTORY_SIZE: usize = 28;

/// Identifies a resource directory entry by either a numeric 16-bit ID or a UTF-16 string name.
///
/// Ordering matches the PE/COFF `.rsrc` specification (and NSIS `ResourceEditor.cpp`):
/// named entries come before numeric ID entries, named entries are sorted by UTF-16 code unit
/// order (`WinWStrCmp`), and ID entries are sorted in ascending numeric order.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ResourceId {
    Name(String),
    Id(u16),
}

impl ResourceId {
    #[inline]
    pub fn is_name(&self) -> bool {
        matches!(self, ResourceId::Name(_))
    }

    #[inline]
    pub fn as_id(&self) -> Option<u16> {
        match self {
            ResourceId::Id(id) => Some(*id),
            ResourceId::Name(_) => None,
        }
    }

    #[inline]
    pub fn as_name(&self) -> Option<&str> {
        match self {
            ResourceId::Name(s) => Some(s.as_str()),
            ResourceId::Id(_) => None,
        }
    }
}

impl From<u16> for ResourceId {
    #[inline]
    fn from(id: u16) -> Self {
        ResourceId::Id(id)
    }
}

impl From<&str> for ResourceId {
    #[inline]
    fn from(name: &str) -> Self {
        ResourceId::Name(name.to_string())
    }
}

impl From<String> for ResourceId {
    #[inline]
    fn from(name: String) -> Self {
        ResourceId::Name(name)
    }
}

impl From<&ResourceId> for ResourceId {
    #[inline]
    fn from(id: &ResourceId) -> Self {
        id.clone()
    }
}

impl fmt::Display for ResourceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResourceId::Id(id) => write!(f, "#{id}"),
            ResourceId::Name(s) => write!(f, "{s}"),
        }
    }
}

impl Ord for ResourceId {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (ResourceId::Name(a), ResourceId::Name(b)) => a.encode_utf16().cmp(b.encode_utf16()),
            (ResourceId::Name(_), ResourceId::Id(_)) => Ordering::Less,
            (ResourceId::Id(_), ResourceId::Name(_)) => Ordering::Greater,
            (ResourceId::Id(a), ResourceId::Id(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for ResourceId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Summary information for a leaf resource returned by [`ResourceEditor::list_resources`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceEntryInfo {
    pub res_type: ResourceId,
    pub name: ResourceId,
    pub lang: u16,
    pub size: usize,
    pub code_page: u32,
    pub file_offset: Option<u32>,
}

/// Leaf resource payload (`IMAGE_RESOURCE_DATA_ENTRY` + raw bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceDataEntry {
    pub data: Vec<u8>,
    pub code_page: u32,
    pub reserved: u32,
    /// File offset in the backing PE image, if parsed from disk or after `save_in_place`.
    pub file_offset: Option<u32>,
}

impl ResourceDataEntry {
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            code_page: 0,
            reserved: 0,
            file_offset: None,
        }
    }

    pub fn with_metadata(data: Vec<u8>, code_page: u32, file_offset: Option<u32>) -> Self {
        Self {
            data,
            code_page,
            reserved: 0,
            file_offset,
        }
    }
}

/// Node inside a [`ResourceDirectoryEntry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceNode {
    Directory(ResourceDirectory),
    Data(ResourceDataEntry),
}

/// Single entry inside a [`ResourceDirectory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceDirectoryEntry {
    pub id: ResourceId,
    pub node: ResourceNode,
}

impl ResourceDirectoryEntry {
    pub fn as_directory(&self) -> Option<&ResourceDirectory> {
        match &self.node {
            ResourceNode::Directory(dir) => Some(dir),
            ResourceNode::Data(_) => None,
        }
    }

    pub fn as_directory_mut(&mut self) -> Option<&mut ResourceDirectory> {
        match &mut self.node {
            ResourceNode::Directory(dir) => Some(dir),
            ResourceNode::Data(_) => None,
        }
    }

    pub fn as_data(&self) -> Option<&ResourceDataEntry> {
        match &self.node {
            ResourceNode::Data(data) => Some(data),
            ResourceNode::Directory(_) => None,
        }
    }

    pub fn as_data_mut(&mut self) -> Option<&mut ResourceDataEntry> {
        match &mut self.node {
            ResourceNode::Data(data) => Some(data),
            ResourceNode::Directory(_) => None,
        }
    }
}

/// A parsed `IMAGE_RESOURCE_DIRECTORY` and its sorted child entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceDirectory {
    pub characteristics: u32,
    pub time_date_stamp: u32,
    pub major_version: u16,
    pub minor_version: u16,
    pub entries: Vec<ResourceDirectoryEntry>,
}

impl ResourceDirectory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn named_count(&self) -> u16 {
        self.entries.iter().filter(|e| e.id.is_name()).count() as u16
    }

    pub fn id_count(&self) -> u16 {
        self.entries.iter().filter(|e| !e.id.is_name()).count() as u16
    }

    pub fn find_index(&self, id: &ResourceId) -> Option<usize> {
        self.entries.iter().position(|e| &e.id == id)
    }

    pub fn get(&self, id: &ResourceId) -> Option<&ResourceDirectoryEntry> {
        self.find_index(id).map(|i| &self.entries[i])
    }

    pub fn get_mut(&mut self, id: &ResourceId) -> Option<&mut ResourceDirectoryEntry> {
        self.find_index(id).map(|i| &mut self.entries[i])
    }

    /// Inserts an entry maintaining PE `.rsrc` sort order. Returns `false` if duplicate ID exists.
    pub fn insert_entry(&mut self, entry: ResourceDirectoryEntry) -> bool {
        match self.entries.binary_search_by(|e| e.id.cmp(&entry.id)) {
            Ok(_) => false,
            Err(pos) => {
                self.entries.insert(pos, entry);
                true
            }
        }
    }

    /// Removes the entry with matching `id`, returning it if found.
    pub fn remove_by_id(&mut self, id: &ResourceId) -> Option<ResourceDirectoryEntry> {
        let idx = self.find_index(id)?;
        Some(self.entries.remove(idx))
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Safe Rust port of NSIS `CResourceEditor` (`ResourceEditor.cpp`).
///
/// Parses a PE32 or PE32+ executable's `.rsrc` section into an editable directory tree
/// (Type -> Name -> Language) and cleanly rebuilds the `.rsrc` section, PE headers,
/// section alignments, sizes, and PE CheckSum when saved.
#[derive(Debug, Clone)]
pub struct ResourceEditor {
    pe_data: Vec<u8>,
    headers: PeHeaders,
    resource_section_index: usize,
    resource_section_va: u32,
    root: ResourceDirectory,
}

impl ResourceEditor {
    /// Parses a PE32 or PE32+ byte slice and scans its `.rsrc` resource directory tree.
    pub fn from_pe_bytes(pe_bytes: &[u8]) -> Result<Self> {
        let pe = PeFile::parse(pe_bytes)?;
        Self::from_pe(pe)
    }

    /// Constructs a `ResourceEditor` from an owned [`PeFile`].
    pub fn from_pe(pe: PeFile) -> Result<Self> {
        let headers = pe.headers().clone();
        let pe_data = pe.into_bytes();

        let rsrc_dd = headers
            .data_directory(IMAGE_DIRECTORY_ENTRY_RESOURCE)
            .ok_or(PeError::NoResourceSection)?;
        if rsrc_dd.virtual_address == 0 {
            return Err(PeError::NoResourceSection);
        }

        let rsrc_idx = headers
            .resource_section_index()
            .ok_or(PeError::NoResourceSection)?;
        let rsrc_sec = &headers.sections[rsrc_idx];
        if rsrc_sec.pointer_to_raw_data == 0 {
            return Err(PeError::NoResourceSection);
        }

        // Validate section pointers don't point beyond the PE image (matches ResourceEditor.cpp)
        for sec in &headers.sections {
            if (sec.pointer_to_raw_data as usize) > pe_data.len() {
                return Err(PeError::InvalidOffset {
                    context: "section PointerToRawData",
                    offset: sec.pointer_to_raw_data as usize,
                });
            }
        }

        let rsrc_root_offset = headers
            .rva_to_file_offset(rsrc_dd.virtual_address)
            .ok_or(PeError::NoResourceSection)?;

        let mut visited_nodes = 0usize;
        let root = scan_directory(&pe_data, &headers, rsrc_root_offset, 0, 0, &mut visited_nodes)?;

        Ok(Self {
            pe_data,
            headers,
            resource_section_index: rsrc_idx,
            resource_section_va: rsrc_dd.virtual_address,
            root,
        })
    }

    #[inline]
    pub fn headers(&self) -> &PeHeaders {
        &self.headers
    }

    #[inline]
    pub fn raw_bytes(&self) -> &[u8] {
        &self.pe_data
    }

    #[inline]
    pub fn root(&self) -> &ResourceDirectory {
        &self.root
    }

    #[inline]
    pub fn resource_section_index(&self) -> usize {
        self.resource_section_index
    }

    #[inline]
    pub fn resource_section_va(&self) -> u32 {
        self.resource_section_va
    }

    /// Finds a resource data entry. Supports `lang == ANY_LANG_ID` (`0xFFFF`) to match the first language.
    pub fn get_resource_entry(
        &self,
        res_type: impl Into<ResourceId>,
        name: impl Into<ResourceId>,
        lang: u16,
    ) -> Option<&ResourceDataEntry> {
        let (_, entry) = self.find_lang_entry(&res_type.into(), &name.into(), lang)?;
        entry.as_data()
    }

    /// Returns the raw resource payload bytes, or `None` if not found.
    /// Supports `lang == ANY_LANG_ID` (`0xFFFF`) to match the first language.
    pub fn get_resource(
        &self,
        res_type: impl Into<ResourceId>,
        name: impl Into<ResourceId>,
        lang: u16,
    ) -> Option<&[u8]> {
        self.get_resource_entry(res_type, name, lang)
            .map(|e| e.data.as_slice())
    }

    /// Returns the byte length of the resource, or `None` if not found.
    pub fn get_resource_size(
        &self,
        res_type: impl Into<ResourceId>,
        name: impl Into<ResourceId>,
        lang: u16,
    ) -> Option<usize> {
        self.get_resource_entry(res_type, name, lang)
            .map(|e| e.data.len())
    }

    /// Returns the file offset of the resource payload in the backing PE image, if known.
    /// Matches NSIS `CResourceEditor::GetResourceOffset`.
    pub fn get_resource_offset(
        &self,
        res_type: impl Into<ResourceId>,
        name: impl Into<ResourceId>,
        lang: u16,
    ) -> Option<u32> {
        self.get_resource_entry(res_type, name, lang)
            .and_then(|e| e.file_offset)
    }

    /// Checks whether a resource exists and returns its actual `LANGID`.
    /// Supports `ANY_LANG_ID` and `ALL_LANG_ID` (both match the first available language).
    pub fn resource_exists(
        &self,
        res_type: impl Into<ResourceId>,
        name: impl Into<ResourceId>,
        lang: u16,
    ) -> Option<u16> {
        let query_lang = if lang == ALL_LANG_ID {
            ANY_LANG_ID
        } else {
            lang
        };
        self.find_lang_entry(&res_type.into(), &name.into(), query_lang)
            .map(|(found_lang, _)| found_lang)
    }

    /// Returns the first resource under `res_type` as `(name, lang, data)`.
    pub fn get_first_resource(
        &self,
        res_type: impl Into<ResourceId>,
    ) -> Option<(&ResourceId, u16, &[u8])> {
        let type_dir = self.root.get(&res_type.into())?.as_directory()?;
        let name_entry = type_dir.entries.first()?;
        let lang_dir = name_entry.as_directory()?;
        let lang_entry = lang_dir.entries.first()?;
        let lang_id = lang_entry.id.as_id()?;
        let data = lang_entry.as_data()?;
        Some((&name_entry.id, lang_id, data.data.as_slice()))
    }

    /// Adds or replaces a resource entry `(res_type, name, lang)` with `data`.
    pub fn update_resource(
        &mut self,
        res_type: impl Into<ResourceId>,
        name: impl Into<ResourceId>,
        lang: u16,
        data: Vec<u8>,
    ) {
        self.update_resource_with_codepage(res_type, name, lang, data, None);
    }

    /// Adds or replaces a resource entry, optionally setting a specific `code_page`.
    /// When `code_page` is `None` and the entry already exists, its previous `code_page` is preserved.
    pub fn update_resource_with_codepage(
        &mut self,
        res_type: impl Into<ResourceId>,
        name: impl Into<ResourceId>,
        lang: u16,
        data: Vec<u8>,
        code_page: Option<u32>,
    ) {
        let type_id = res_type.into();
        let name_id = name.into();
        let lang_id = ResourceId::Id(lang);

        let type_idx = match self.root.find_index(&type_id) {
            Some(idx) => idx,
            None => {
                self.root.insert_entry(ResourceDirectoryEntry {
                    id: type_id.clone(),
                    node: ResourceNode::Directory(ResourceDirectory::new()),
                });
                self.root.find_index(&type_id).unwrap()
            }
        };

        let name_dir = self.root.entries[type_idx]
            .as_directory_mut()
            .expect("type entry is a directory");

        let name_idx = match name_dir.find_index(&name_id) {
            Some(idx) => idx,
            None => {
                name_dir.insert_entry(ResourceDirectoryEntry {
                    id: name_id.clone(),
                    node: ResourceNode::Directory(ResourceDirectory::new()),
                });
                name_dir.find_index(&name_id).unwrap()
            }
        };

        let lang_dir = name_dir.entries[name_idx]
            .as_directory_mut()
            .expect("name entry is a directory");

        if let Some(existing) = lang_dir.get_mut(&lang_id).and_then(|e| e.as_data_mut()) {
            existing.data = data;
            if let Some(cp) = code_page {
                existing.code_page = cp;
            }
            existing.file_offset = None;
        } else {
            let entry = ResourceDataEntry::with_metadata(data, code_page.unwrap_or(0), None);
            lang_dir.insert_entry(ResourceDirectoryEntry {
                id: lang_id,
                node: ResourceNode::Data(entry),
            });
        }
    }

    /// Deletes a resource entry `(res_type, name, lang)`.
    ///
    /// Supports `lang == ALL_LANG_ID` (`0xFFFD`) to delete all language variants of `(res_type, name)`,
    /// and `lang == ANY_LANG_ID` (`0xFFFF`) to delete the first language variant.
    /// Automatically prunes empty parent directories, matching NSIS `CResourceEditor::UpdateResourceW`.
    /// Returns `true` if at least one entry was deleted.
    pub fn delete_resource(
        &mut self,
        res_type: impl Into<ResourceId>,
        name: impl Into<ResourceId>,
        lang: u16,
    ) -> bool {
        let type_id = res_type.into();
        let name_id = name.into();

        let type_idx = match self.root.find_index(&type_id) {
            Some(idx) => idx,
            None => return false,
        };
        let name_dir = match self.root.entries[type_idx].as_directory_mut() {
            Some(d) => d,
            None => return false,
        };
        let name_idx = match name_dir.find_index(&name_id) {
            Some(idx) => idx,
            None => return false,
        };
        let lang_dir = match name_dir.entries[name_idx].as_directory_mut() {
            Some(d) => d,
            None => return false,
        };

        let deleted = if lang == ALL_LANG_ID {
            let had_any = !lang_dir.entries.is_empty();
            lang_dir.entries.clear();
            had_any
        } else if lang == ANY_LANG_ID {
            if lang_dir.entries.is_empty() {
                false
            } else {
                lang_dir.entries.remove(0);
                true
            }
        } else {
            lang_dir.remove_by_id(&ResourceId::Id(lang)).is_some()
        };

        if !deleted {
            return false;
        }

        if lang_dir.is_empty() {
            name_dir.entries.remove(name_idx);
            if name_dir.is_empty() {
                self.root.entries.remove(type_idx);
            }
        }
        true
    }

    /// Lists all leaf resources in the `.rsrc` tree in directory order.
    pub fn list_resources(&self) -> Vec<ResourceEntryInfo> {
        let mut out = Vec::new();
        for type_entry in &self.root.entries {
            let Some(name_dir) = type_entry.as_directory() else {
                continue;
            };
            for name_entry in &name_dir.entries {
                let Some(lang_dir) = name_entry.as_directory() else {
                    continue;
                };
                for lang_entry in &lang_dir.entries {
                    let Some(data) = lang_entry.as_data() else {
                        continue;
                    };
                    let lang = lang_entry.id.as_id().unwrap_or(0);
                    out.push(ResourceEntryInfo {
                        res_type: type_entry.id.clone(),
                        name: name_entry.id.clone(),
                        lang,
                        size: data.data.len(),
                        code_page: data.code_page,
                        file_offset: data.file_offset,
                    });
                }
            }
        }
        out
    }

    /// Sets the virtual size of a named PE section (e.g. `".ndata"`), clears its
    /// `IMAGE_SCN_MEM_DISCARDABLE` flag, and shifts the virtual addresses of all subsequent
    /// sections and matching DataDirectory entries (including `.rsrc`).
    ///
    /// Exact port of NSIS `CResourceEditor::SetPESectionVirtualSize`.
    pub fn set_section_virtual_size(&mut self, section_name: &str, new_size: u32) -> Result<()> {
        let sec_align = self.headers.optional_header.section_alignment;
        if sec_align == 0 {
            return Err(PeError::InvalidAlignment {
                field: "SectionAlignment",
                value: 0,
            });
        }

        let sec_idx = self
            .headers
            .sections
            .iter()
            .position(|s| s.name() == section_name)
            .ok_or_else(|| PeError::SectionNotFound(section_name.to_string()))?;

        let old_va_aligned = align_up_u32(
            self.headers.sections[sec_idx].virtual_span().max(1),
            sec_align,
        );
        let aligned_new_size = align_up_u32(new_size, sec_align);
        self.headers.sections[sec_idx].virtual_size = aligned_new_size;
        self.headers.sections[sec_idx].characteristics &= !IMAGE_SCN_MEM_DISCARDABLE;

        let new_va_aligned = align_up_u32(
            self.headers.sections[sec_idx].virtual_span().max(1),
            sec_align,
        );
        let va_delta = new_va_aligned as i64 - old_va_aligned as i64;

        // Shift virtual addresses of all subsequent sections and matching data directories
        // at most once using a snapshot of original section ranges.
        self.headers
            .shift_sections_after(sec_idx, va_delta, 0, 0)?;

        if self.resource_section_index > sec_idx {
            if let Some(dd) = self.headers.data_directory(IMAGE_DIRECTORY_ENTRY_RESOURCE) {
                if dd.virtual_address != 0 {
                    self.resource_section_va = dd.virtual_address;
                }
            }
        }

        self.headers.recalculate_sizes()?;
        Ok(())
    }

    /// Sets `FileHeader.TimeDateStamp` in the editor's PE headers so subsequent
    /// [`ResourceEditor::save`] calls emit the specified COFF timestamp.
    #[inline]
    pub fn set_time_date_stamp(&mut self, ts: u32) {
        self.headers.file_header.time_date_stamp = ts;
    }

    /// Updates optional PE header metadata fields (matching NSIS `CEXEBuild::UpdatePEHeader`).
    pub fn set_pe_header_metadata(
        &mut self,
        image_version: Option<(u16, u16)>,
        subsystem_version: Option<(u16, u16)>,
        dll_characteristics: Option<u16>,
    ) {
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
    }

    /// Rebuilds the `.rsrc` section and serializes the entire modified PE image to bytes,
    /// updating section headers, `DataDirectory[2]`, `SizeOfInitializedData`, `SizeOfImage`,
    /// any trailing sections/overlays, and recomputing the PE CheckSum.
    pub fn save(&self) -> Result<Vec<u8>> {
        let mut new_headers = self.headers.clone();
        let file_align = new_headers.optional_header.file_alignment;
        let sec_align = new_headers.optional_header.section_alignment;
        if file_align == 0 {
            return Err(PeError::InvalidAlignment {
                field: "FileAlignment",
                value: 0,
            });
        }
        if sec_align == 0 {
            return Err(PeError::InvalidAlignment {
                field: "SectionAlignment",
                value: 0,
            });
        }

        let rsrc_idx = self.resource_section_index;
        let old_rsrc_sec = new_headers.sections[rsrc_idx].clone();
        let rsrc_va = old_rsrc_sec.virtual_address;

        // Serialize new `.rsrc` section targeting `rsrc_va`
        let rsrc_bytes = serialize_rsrc_section(&self.root, rsrc_va);
        let new_rsrc_vs = rsrc_bytes.len() as u32;
        let new_rsrc_raw_size = align_up_u32(new_rsrc_vs, file_align);

        let old_rsrc_raw_ptr = old_rsrc_sec.pointer_to_raw_data as usize;
        let old_rsrc_raw_size = old_rsrc_sec.size_of_raw_data as usize;
        let old_rsrc_end = old_rsrc_raw_ptr
            .saturating_add(old_rsrc_raw_size)
            .min(self.pe_data.len());

        if old_rsrc_raw_ptr > self.pe_data.len() {
            return Err(PeError::InvalidOffset {
                context: ".rsrc PointerToRawData",
                offset: old_rsrc_raw_ptr,
            });
        }

        let trailing_bytes = &self.pe_data[old_rsrc_end..];
        let total_size = old_rsrc_raw_ptr
            .saturating_add(new_rsrc_raw_size as usize)
            .saturating_add(trailing_bytes.len());

        let mut out = Vec::with_capacity(total_size);
        // 1. Copy everything before the resource section (headers + earlier sections)
        out.extend_from_slice(&self.pe_data[..old_rsrc_raw_ptr]);
        // 2. Write new resource section + FileAlignment padding
        out.extend_from_slice(&rsrc_bytes);
        let pad_len = (new_rsrc_raw_size as usize).saturating_sub(rsrc_bytes.len());
        out.resize(out.len() + pad_len, 0);
        // 3. Copy everything after the old resource section (later sections + trailing overlay data)
        out.extend_from_slice(trailing_bytes);

        // Compute VA and Raw offset deltas for sections following `.rsrc`.
        // Use `virtual_span().max(1)` and `new_rsrc_vs.max(1)` to handle sections whose
        // `VirtualSize == 0` or `VirtualSize < SizeOfRawData`.
        let old_rsrc_va_aligned = align_up_u32(old_rsrc_sec.virtual_span().max(1), sec_align);
        let new_rsrc_va_aligned = align_up_u32(new_rsrc_vs.max(1), sec_align);
        let old_rsrc_va_end = rsrc_va.saturating_add(old_rsrc_va_aligned);
        let va_delta: i64 = new_rsrc_va_aligned as i64 - old_rsrc_va_aligned as i64;
        let raw_delta: i64 = new_rsrc_raw_size as i64 - old_rsrc_raw_size as i64;

        // Update `.rsrc` section header & DataDirectory[2]
        new_headers.sections[rsrc_idx].virtual_size = new_rsrc_vs;
        new_headers.sections[rsrc_idx].size_of_raw_data = new_rsrc_raw_size;
        if let Some(dd) = new_headers
            .optional_header
            .data_directories
            .get_mut(IMAGE_DIRECTORY_ENTRY_RESOURCE)
        {
            *dd = DataDirectory {
                virtual_address: rsrc_va,
                size: new_rsrc_vs,
            };
        }

        // Shift trailing sections, DataDirectories (at most once via snapshot), OptionalHeader RVAs,
        // Security DataDirectory file offset, and COFF PointerToSymbolTable.
        new_headers.shift_sections_after(rsrc_idx, va_delta, raw_delta, old_rsrc_end)?;

        // If `IMAGE_DIRECTORY_ENTRY_DEBUG` is non-empty, iterate its 28-byte
        // `IMAGE_DEBUG_DIRECTORY` records and adjust `AddressOfRawData` & `PointerToRawData`
        // when located past `.rsrc`.
        if va_delta != 0 || raw_delta != 0 {
            if let Some(debug_dd) = new_headers.data_directory(IMAGE_DIRECTORY_ENTRY_DEBUG) {
                if debug_dd.virtual_address != 0
                    && debug_dd.size >= IMAGE_DEBUG_DIRECTORY_SIZE as u32
                {
                    if let Some(debug_off) = new_headers.rva_to_file_offset(debug_dd.virtual_address)
                    {
                        let count = (debug_dd.size as usize) / IMAGE_DEBUG_DIRECTORY_SIZE;
                        for idx in 0..count {
                            let rec_off = debug_off + idx * IMAGE_DEBUG_DIRECTORY_SIZE;
                            if rec_off + IMAGE_DEBUG_DIRECTORY_SIZE > out.len() {
                                break;
                            }
                            if va_delta != 0 {
                                let addr_rva = read_u32_at(
                                    &out,
                                    rec_off + 20,
                                    "IMAGE_DEBUG_DIRECTORY.AddressOfRawData",
                                )?;
                                if addr_rva != 0 && addr_rva >= old_rsrc_va_end {
                                    let shifted = (addr_rva as i64) + va_delta;
                                    let new_rva =
                                        u32::try_from(shifted).map_err(|_| PeError::InvalidOffset {
                                            context: "IMAGE_DEBUG_DIRECTORY.AddressOfRawData",
                                            offset: shifted.max(0) as usize,
                                        })?;
                                    write_u32_at(
                                        &mut out,
                                        rec_off + 20,
                                        new_rva,
                                        "IMAGE_DEBUG_DIRECTORY.AddressOfRawData",
                                    )?;
                                }
                            }
                            if raw_delta != 0 {
                                let ptr_raw = read_u32_at(
                                    &out,
                                    rec_off + 24,
                                    "IMAGE_DEBUG_DIRECTORY.PointerToRawData",
                                )?;
                                if ptr_raw != 0 && (ptr_raw as usize) >= old_rsrc_end {
                                    let shifted = (ptr_raw as i64) + raw_delta;
                                    let new_ptr =
                                        u32::try_from(shifted).map_err(|_| PeError::InvalidOffset {
                                            context: "IMAGE_DEBUG_DIRECTORY.PointerToRawData",
                                            offset: shifted.max(0) as usize,
                                        })?;
                                    write_u32_at(
                                        &mut out,
                                        rec_off + 24,
                                        new_ptr,
                                        "IMAGE_DEBUG_DIRECTORY.PointerToRawData",
                                    )?;
                                }
                            }
                        }
                    }
                }
            }
        }

        // Recalculate SizeOfImage, SizeOfInitializedData, SizeOfUninitializedData
        new_headers.recalculate_sizes()?;

        // Zero checksum before flushing headers and computing fresh CheckSum
        new_headers.optional_header.checksum = 0;
        new_headers.write_to_buf(&mut out)?;

        // Recompute and write PE CheckSum
        let checksum = calculate_pe_checksum(&out, new_headers.checksum_offset);
        let csum_off = new_headers.checksum_offset;
        out[csum_off..csum_off + 4].copy_from_slice(&checksum.to_le_bytes());

        Ok(out)
    }

    /// Saves the modified PE and reloads internal state (updating all resource file offsets).
    pub fn save_and_reload(&mut self) -> Result<Vec<u8>> {
        let bytes = self.save()?;
        *self = Self::from_pe_bytes(&bytes)?;
        Ok(bytes)
    }

    fn find_lang_entry(
        &self,
        res_type: &ResourceId,
        name: &ResourceId,
        lang: u16,
    ) -> Option<(u16, &ResourceDirectoryEntry)> {
        let name_dir = self.root.get(res_type)?.as_directory()?;
        let lang_dir = name_dir.get(name)?.as_directory()?;
        let entry = if lang == ANY_LANG_ID {
            lang_dir.entries.first()?
        } else {
            lang_dir.get(&ResourceId::Id(lang))?
        };
        let found_lang = entry.id.as_id()?;
        Some((found_lang, entry))
    }
}

/// Recursively parses an `IMAGE_RESOURCE_DIRECTORY` at `rsrc_root_offset + dir_rel_offset`.
fn scan_directory(
    pe_data: &[u8],
    headers: &PeHeaders,
    rsrc_root_offset: usize,
    dir_rel_offset: usize,
    depth: usize,
    visited_nodes: &mut usize,
) -> Result<ResourceDirectory> {
    if depth > MAX_RESOURCE_TREE_DEPTH {
        return Err(PeError::InvalidResourceSection(
            "resource directory nesting exceeds maximum depth".into(),
        ));
    }
    *visited_nodes = visited_nodes.saturating_add(1);
    if *visited_nodes > MAX_RSRC_NODES {
        return Err(PeError::InvalidResourceSection(format!(
            "resource directory tree exceeds maximum node budget ({MAX_RSRC_NODES})"
        )));
    }

    let dir_abs = rsrc_root_offset
        .checked_add(dir_rel_offset)
        .ok_or(PeError::InvalidOffset {
            context: "IMAGE_RESOURCE_DIRECTORY",
            offset: dir_rel_offset,
        })?;
    let mut reader = BinaryReader::with_offset(pe_data, dir_abs)?;

    let characteristics = reader.read_u32("IMAGE_RESOURCE_DIRECTORY.Characteristics")?;
    let time_date_stamp = reader.read_u32("IMAGE_RESOURCE_DIRECTORY.TimeDateStamp")?;
    let major_version = reader.read_u16("IMAGE_RESOURCE_DIRECTORY.MajorVersion")?;
    let minor_version = reader.read_u16("IMAGE_RESOURCE_DIRECTORY.MinorVersion")?;
    let num_named = reader.read_u16("IMAGE_RESOURCE_DIRECTORY.NumberOfNamedEntries")? as usize;
    let num_id = reader.read_u16("IMAGE_RESOURCE_DIRECTORY.NumberOfIdEntries")? as usize;
    let total_entries = num_named + num_id;

    let max_entries_in_buf = reader.remaining() / 8;
    let mut dir = ResourceDirectory {
        characteristics,
        time_date_stamp,
        major_version,
        minor_version,
        entries: Vec::with_capacity(total_entries.min(max_entries_in_buf).min(MAX_RSRC_NODES)),
    };

    for _ in 0..total_entries {
        let raw_name = reader.read_u32("IMAGE_RESOURCE_DIRECTORY_ENTRY.Name")?;
        let raw_offset = reader.read_u32("IMAGE_RESOURCE_DIRECTORY_ENTRY.OffsetToData")?;

        let id = if (raw_name & 0x8000_0000) != 0 {
            let str_rel = (raw_name & 0x7FFF_FFFF) as usize;
            let str_abs = rsrc_root_offset
                .checked_add(str_rel)
                .ok_or(PeError::InvalidOffset {
                    context: "IMAGE_RESOURCE_DIR_STRING_U",
                    offset: str_rel,
                })?;
            let mut str_reader = BinaryReader::with_offset(pe_data, str_abs)?;
            let char_len = str_reader.read_u16("IMAGE_RESOURCE_DIR_STRING_U.Length")? as usize;
            let name = str_reader.read_utf16le_len(char_len, "IMAGE_RESOURCE_DIR_STRING_U.Name")?;
            ResourceId::Name(name)
        } else {
            ResourceId::Id((raw_name & 0xFFFF) as u16)
        };

        let node = if (raw_offset & 0x8000_0000) != 0 {
            let sub_rel = (raw_offset & 0x7FFF_FFFF) as usize;
            let sub_dir = scan_directory(
                pe_data,
                headers,
                rsrc_root_offset,
                sub_rel,
                depth + 1,
                visited_nodes,
            )?;
            ResourceNode::Directory(sub_dir)
        } else {
            *visited_nodes = visited_nodes.saturating_add(1);
            if *visited_nodes > MAX_RSRC_NODES {
                return Err(PeError::InvalidResourceSection(format!(
                    "resource directory tree exceeds maximum node budget ({MAX_RSRC_NODES})"
                )));
            }
            let data_entry_rel = raw_offset as usize;
            let data_entry_abs =
                rsrc_root_offset
                    .checked_add(data_entry_rel)
                    .ok_or(PeError::InvalidOffset {
                        context: "IMAGE_RESOURCE_DATA_ENTRY",
                        offset: data_entry_rel,
                    })?;
            let mut de_reader = BinaryReader::with_offset(pe_data, data_entry_abs)?;
            let data_rva = de_reader.read_u32("IMAGE_RESOURCE_DATA_ENTRY.OffsetToData")?;
            let data_size = de_reader.read_u32("IMAGE_RESOURCE_DATA_ENTRY.Size")? as usize;
            let code_page = de_reader.read_u32("IMAGE_RESOURCE_DATA_ENTRY.CodePage")?;
            let reserved = de_reader.read_u32("IMAGE_RESOURCE_DATA_ENTRY.Reserved")?;

            let file_offset = headers.rva_to_file_offset(data_rva).ok_or_else(|| {
                PeError::InvalidResourceSection(format!(
                    "resource data RVA 0x{data_rva:08X} does not map to any section"
                ))
            })?;
            let end = file_offset.checked_add(data_size).ok_or(PeError::InvalidOffset {
                context: "resource payload end",
                offset: file_offset,
            })?;
            if end > pe_data.len() {
                return Err(PeError::TruncatedData {
                    context: "resource payload",
                    offset: file_offset,
                    needed: data_size,
                    available: pe_data.len().saturating_sub(file_offset),
                });
            }

            ResourceNode::Data(ResourceDataEntry {
                data: pe_data[file_offset..end].to_vec(),
                code_page,
                reserved,
                file_offset: Some(file_offset as u32),
            })
        };

        dir.insert_entry(ResourceDirectoryEntry { id, node });
    }

    Ok(dir)
}

/// Serializes the [`ResourceDirectory`] tree into a `.rsrc` section byte buffer using
/// breadth-first layout (matching NSIS `CResourceEditor::WriteRsrcSec`):
/// 1. All `IMAGE_RESOURCE_DIRECTORY` + `IMAGE_RESOURCE_DIRECTORY_ENTRY` tables (BFS)
/// 2. All `IMAGE_RESOURCE_DATA_ENTRY` headers
/// 3. All `IMAGE_RESOURCE_DIR_STRING_U` UTF-16LE names (4-byte aligned)
/// 4. All raw resource data blobs (8-byte aligned)
pub fn serialize_rsrc_section(root: &ResourceDirectory, rsrc_va: u32) -> Vec<u8> {
    let mut writer = BinaryWriter::new();

    // Queue of directories to write: (directory ref, Option<entry_offset_field_pos_to_patch>)
    let mut dir_queue: VecDeque<(&ResourceDirectory, Option<usize>)> = VecDeque::new();
    // Data entries discovered during BFS: (data_entry ref, entry_offset_field_pos_to_patch)
    let mut data_entries: Vec<(&ResourceDataEntry, usize)> = Vec::new();
    // Named entries discovered during BFS: (name string, entry_name_field_pos_to_patch)
    let mut string_entries: Vec<(&str, usize)> = Vec::new();

    dir_queue.push_back((root, None));

    // 1. Write all directories & directory entries in BFS order
    while let Some((dir, patch_parent_offset)) = dir_queue.pop_front() {
        let dir_offset = writer.len() as u32;
        if let Some(parent_field_pos) = patch_parent_offset {
            writer.patch_u32(parent_field_pos, 0x8000_0000 | dir_offset);
        }

        // Write IMAGE_RESOURCE_DIRECTORY (16 bytes)
        writer.write_u32(dir.characteristics);
        writer.write_u32(dir.time_date_stamp);
        writer.write_u16(dir.major_version);
        writer.write_u16(dir.minor_version);
        writer.write_u16(dir.named_count());
        writer.write_u16(dir.id_count());

        // Write entries (8 bytes each)
        for entry in &dir.entries {
            let name_field_pos = writer.len();
            match &entry.id {
                ResourceId::Name(name) => {
                    writer.write_u32(0x8000_0000); // patched in phase 3
                    string_entries.push((name.as_str(), name_field_pos));
                }
                ResourceId::Id(id) => {
                    writer.write_u32(*id as u32);
                }
            }

            let offset_field_pos = writer.len();
            writer.write_u32(0); // patched when child dir or data entry is written
            match &entry.node {
                ResourceNode::Directory(sub_dir) => {
                    dir_queue.push_back((sub_dir, Some(offset_field_pos)));
                }
                ResourceNode::Data(data_entry) => {
                    data_entries.push((data_entry, offset_field_pos));
                }
            }
        }
    }

    // 2. Write IMAGE_RESOURCE_DATA_ENTRY records (16 bytes each)
    let mut data_entry_rva_positions: Vec<(&ResourceDataEntry, usize)> =
        Vec::with_capacity(data_entries.len());
    for (data_entry, parent_offset_pos) in data_entries {
        let de_offset = writer.len() as u32;
        writer.patch_u32(parent_offset_pos, de_offset);

        let rva_field_pos = writer.len();
        writer.write_u32(0); // OffsetToData RVA patched in phase 4
        writer.write_u32(data_entry.data.len() as u32);
        writer.write_u32(data_entry.code_page);
        writer.write_u32(data_entry.reserved);
        data_entry_rva_positions.push((data_entry, rva_field_pos));
    }

    // 3. Write IMAGE_RESOURCE_DIR_STRING_U strings (4-byte aligned, length in UTF-16 code units, no NUL)
    for (name, name_field_pos) in string_entries {
        writer.align_to(4);
        let str_offset = writer.len() as u32;
        writer.patch_u32(name_field_pos, 0x8000_0000 | str_offset);

        let utf16_units: Vec<u16> = name.encode_utf16().collect();
        writer.write_u16(utf16_units.len() as u16);
        for unit in utf16_units {
            writer.write_u16(unit);
        }
        writer.align_to(4);
    }

    // 4. Write raw resource data blobs (8-byte aligned, matching ResourceEditor.cpp)
    writer.align_to(8);
    for (data_entry, rva_field_pos) in data_entry_rva_positions {
        let raw_rel_offset = writer.len() as u32;
        let data_rva = rsrc_va.saturating_add(raw_rel_offset);
        writer.patch_u32(rva_field_pos, data_rva);
        writer.write_bytes(&data_entry.data);
        writer.align_to(8);
    }

    writer.into_vec()
}
