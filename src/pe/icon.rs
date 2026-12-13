use serde::{Deserialize, Serialize};

use crate::pe::binary::{read_u32_at, write_u32_at, BinaryReader, BinaryWriter};
use crate::pe::error::{PeError, Result};
use crate::pe::resource::{
    ResourceEditor, ANY_LANG_ID, MAIN_ICON_LAST_IMAGE, NSIS_DEFAULT_LANG, RT_GROUP_ICON, RT_ICON,
};

pub const ICO_TYPE_ICON: u16 = 1;
pub const ICO_TYPE_CURSOR: u16 = 2;
pub const SIZEOF_ICON_GROUP_HEADER: usize = 6;
pub const SIZEOF_FILE_ICON_GROUP_ENTRY: usize = 16;
pub const SIZEOF_RSRC_ICON_GROUP_ENTRY: usize = 14;

/// 12-byte icon image metadata shared by `.ico` `ICONDIRENTRY` and Win32 `GRPICONDIRENTRY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IconMeta {
    pub width: u8,
    pub height: u8,
    pub palette_entries: u8,
    pub reserved: u8,
    pub planes: u16,
    pub bits_per_pixel: u16,
    pub raw_size: u32,
}

impl IconMeta {
    fn read(reader: &mut BinaryReader<'_>) -> Result<Self> {
        Ok(Self {
            width: reader.read_u8("IconGroupEntry.bWidth")?,
            height: reader.read_u8("IconGroupEntry.bHeight")?,
            palette_entries: reader.read_u8("IconGroupEntry.bPaletteEntries")?,
            reserved: reader.read_u8("IconGroupEntry.bReserved")?,
            planes: reader.read_u16("IconGroupEntry.wPlanes")?,
            bits_per_pixel: reader.read_u16("IconGroupEntry.wBitsPerPixel")?,
            raw_size: reader.read_u32("IconGroupEntry.dwRawSize")?,
        })
    }

    fn write(&self, writer: &mut BinaryWriter) {
        writer.write_u8(self.width);
        writer.write_u8(self.height);
        writer.write_u8(self.palette_entries);
        writer.write_u8(self.reserved);
        writer.write_u16(self.planes);
        writer.write_u16(self.bits_per_pixel);
        writer.write_u32(self.raw_size);
    }
}

/// Single icon image inside an [`IconGroup`] (supports both BMP/DIB and PNG payloads).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IconEntry {
    pub index: usize,
    pub meta: IconMeta,
    pub data: Vec<u8>,
}

impl IconEntry {
    /// Returns `true` if the icon image payload starts with the 8-byte PNG signature.
    pub fn is_png(&self) -> bool {
        self.data.starts_with(b"\x89PNG\r\n\x1a\n")
    }
}

/// Parsed collection of icon images from an `.ico` file or `RT_GROUP_ICON` + `RT_ICON` resources.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IconGroup {
    pub icon_type: u16,
    pub icons: Vec<IconEntry>,
}

impl IconGroup {
    pub fn new() -> Self {
        Self {
            icon_type: ICO_TYPE_ICON,
            icons: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.icons.is_empty()
    }

    pub fn len(&self) -> usize {
        self.icons.len()
    }

    /// Parses a `.ico` file (`ICONDIR` + `ICONDIRENTRY[]` + PNG/BMP image blobs).
    pub fn from_ico_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < SIZEOF_ICON_GROUP_HEADER {
            return Err(PeError::InvalidIcon(
                "icon data shorter than 6-byte ICONDIR header".into(),
            ));
        }

        let mut reader = BinaryReader::new(data);
        let reserved = reader.read_u16("ICONDIR.idReserved")?;
        let icon_type = reader.read_u16("ICONDIR.idType")?;
        let count = reader.read_u16("ICONDIR.idCount")?;

        if reserved != 0 || (icon_type != ICO_TYPE_ICON && icon_type != ICO_TYPE_CURSOR) || count == 0
        {
            return Err(PeError::InvalidIcon(format!(
                "invalid ICONDIR header (reserved={reserved}, type={icon_type}, count={count})"
            )));
        }

        let mut icons = Vec::with_capacity(count as usize);
        for i in 0..(count as usize) {
            let meta = IconMeta::read(&mut reader)?;
            let image_offset = reader.read_u32("ICONDIRENTRY.dwImageOffset")? as usize;
            let raw_size = meta.raw_size as usize;

            let end = image_offset.checked_add(raw_size).ok_or_else(|| {
                PeError::InvalidIcon(format!("icon image #{i} offset overflow"))
            })?;
            if end > data.len() {
                return Err(PeError::InvalidIcon(format!(
                    "icon image #{i} extends past EOF (offset=0x{image_offset:X}, size={raw_size}, file={})",
                    data.len()
                )));
            }

            icons.push(IconEntry {
                index: i,
                meta,
                data: data[image_offset..end].to_vec(),
            });
        }

        Ok(Self { icon_type, icons })
    }

    /// Loads an `IconGroup` from `RT_GROUP_ICON` and its referenced `RT_ICON` resources inside `editor`.
    pub fn from_pe_resource(
        editor: &ResourceEditor,
        group_id: u16,
        lang_id: u16,
    ) -> Result<Self> {
        let found_lang = editor
            .resource_exists(RT_GROUP_ICON, group_id, lang_id)
            .or_else(|| editor.resource_exists(RT_GROUP_ICON, group_id, ANY_LANG_ID))
            .ok_or_else(|| PeError::ResourceNotFound {
                res_type: format!("#{RT_GROUP_ICON}"),
                name: format!("#{group_id}"),
                lang: lang_id,
            })?;
        let group_bytes = editor
            .get_resource(RT_GROUP_ICON, group_id, found_lang)
            .ok_or_else(|| PeError::ResourceNotFound {
                res_type: format!("#{RT_GROUP_ICON}"),
                name: format!("#{group_id}"),
                lang: found_lang,
            })?;

        if group_bytes.len() < SIZEOF_ICON_GROUP_HEADER {
            return Err(PeError::InvalidIcon(
                "RT_GROUP_ICON resource shorter than 6 bytes".into(),
            ));
        }

        let mut reader = BinaryReader::new(group_bytes);
        let reserved = reader.read_u16("GRPICONDIR.idReserved")?;
        let icon_type = reader.read_u16("GRPICONDIR.idType")?;
        let count = reader.read_u16("GRPICONDIR.idCount")?;

        if reserved != 0 || icon_type != ICO_TYPE_ICON || count == 0 {
            return Err(PeError::InvalidIcon(format!(
                "invalid RT_GROUP_ICON header (reserved={reserved}, type={icon_type}, count={count})"
            )));
        }

        let mut icons = Vec::with_capacity(count as usize);
        for i in 0..(count as usize) {
            let meta = IconMeta::read(&mut reader)?;
            let rsrc_id = reader.read_u16("GRPICONDIRENTRY.nID")?;

            let raw = editor
                .get_resource(RT_ICON, rsrc_id, found_lang)
                .or_else(|| editor.get_resource(RT_ICON, rsrc_id, ANY_LANG_ID))
                .ok_or_else(|| PeError::ResourceNotFound {
                    res_type: format!("#{RT_ICON}"),
                    name: format!("#{rsrc_id}"),
                    lang: found_lang,
                })?;

            let expected_size = meta.raw_size as usize;
            if raw.len() < expected_size {
                return Err(PeError::InvalidIcon(format!(
                    "RT_ICON #{rsrc_id} smaller than GRPICONDIRENTRY size ({} < {expected_size})",
                    raw.len()
                )));
            }

            icons.push(IconEntry {
                index: i,
                meta,
                data: raw[..expected_size].to_vec(),
            });
        }

        Ok(Self { icon_type, icons })
    }

    /// Serializes this `IconGroup` back to a standalone `.ico` file byte vector.
    pub fn to_ico_bytes(&self) -> Vec<u8> {
        let count = self.icons.len();
        let header_and_dir_size =
            SIZEOF_ICON_GROUP_HEADER + count * SIZEOF_FILE_ICON_GROUP_ENTRY;
        let total_img_size: usize = self.icons.iter().map(|i| i.data.len()).sum();

        let mut writer = BinaryWriter::with_capacity(header_and_dir_size + total_img_size);
        writer.write_u16(0);
        writer.write_u16(self.icon_type);
        writer.write_u16(count as u16);

        let mut next_offset = header_and_dir_size as u32;
        for icon in &self.icons {
            let mut meta = icon.meta;
            meta.raw_size = icon.data.len() as u32;
            meta.write(&mut writer);
            writer.write_u32(next_offset);
            next_offset = next_offset.saturating_add(meta.raw_size);
        }

        for icon in &self.icons {
            writer.write_bytes(&icon.data);
        }

        writer.into_vec()
    }
}

/// Returns `true` if `data` begins with a valid `.ico` or `.cur` file header.
pub fn is_ico_file(data: &[u8]) -> bool {
    if data.len() < SIZEOF_ICON_GROUP_HEADER {
        return false;
    }
    let reserved = u16::from_le_bytes([data[0], data[1]]);
    let icon_type = u16::from_le_bytes([data[2], data[3]]);
    let count = u16::from_le_bytes([data[4], data[5]]);
    reserved == 0 && (icon_type == ICO_TYPE_ICON || icon_type == ICO_TYPE_CURSOR) && count > 0
}

#[derive(Debug, Clone, Copy)]
struct IconPair {
    index1: usize,
    index2: usize,
    size: u32,
    size_index: usize,
}

const UNPAIRED_INDEX: usize = 0xFFFF;

/// Matches NSIS `get_icon_order` (`icon.cpp` lines 248-298).
/// Sorts both icon groups by raw image size descending and pairs them by rank so installer
/// and uninstaller share the same `RT_ICON` slots.
fn get_icon_order(icon1: &IconGroup, icon2: &IconGroup) -> Vec<IconPair> {
    let mut sorted1: Vec<&IconEntry> = icon1.icons.iter().collect();
    sorted1.sort_by_key(|a| std::cmp::Reverse(a.meta.raw_size));

    let mut sorted2: Vec<&IconEntry> = icon2.icons.iter().collect();
    sorted2.sort_by_key(|a| std::cmp::Reverse(a.meta.raw_size));

    let shared_count = sorted1.len().min(sorted2.len());
    let total_count = sorted1.len().max(sorted2.len());
    let mut result = Vec::with_capacity(total_count);

    for i in 0..shared_count {
        result.push(IconPair {
            index1: sorted1[i].index,
            index2: sorted2[i].index,
            size: sorted1[i].meta.raw_size.max(sorted2[i].meta.raw_size),
            size_index: i,
        });
    }

    for i in shared_count..total_count {
        if i < sorted1.len() {
            result.push(IconPair {
                index1: sorted1[i].index,
                index2: UNPAIRED_INDEX,
                size: sorted1[i].meta.raw_size,
                size_index: i,
            });
        } else {
            result.push(IconPair {
                index1: UNPAIRED_INDEX,
                index2: sorted2[i].index,
                size: sorted2[i].meta.raw_size,
                size_index: i,
            });
        }
    }

    result
}

/// Matches NSIS `generate_icon_group` (`icon.cpp` lines 301-328).
/// Allocates `6 + order.len() * 14` zero-padded bytes so installer & uninstaller group
/// resources occupy the exact same byte length in `.rsrc`.
fn generate_icon_group(icon: &IconGroup, order: &[IconPair], first: bool) -> Vec<u8> {
    let group_size = SIZEOF_ICON_GROUP_HEADER + order.len() * SIZEOF_RSRC_ICON_GROUP_ENTRY;
    let mut sorted_order = order.to_vec();
    if first {
        sorted_order.sort_by_key(|p| p.index1);
    } else {
        sorted_order.sort_by_key(|p| p.index2);
    }

    let mut writer = BinaryWriter::with_capacity(group_size);
    writer.write_u16(0);
    writer.write_u16(ICO_TYPE_ICON);
    writer.write_u16(icon.icons.len() as u16);

    for pair in sorted_order.iter().take(icon.icons.len()) {
        let index = if first { pair.index1 } else { pair.index2 };
        icon.icons[index].meta.write(&mut writer);
        writer.write_u16((pair.size_index + 1) as u16);
    }

    // Zero-pad remaining slots (NSIS bug #1230 reproducible builds & in-place uninstaller patching)
    if writer.len() < group_size {
        writer.write_zeros(group_size - writer.len());
    }
    writer.into_vec()
}

/// Safe Rust port of NSIS `icon.cpp` icon replacement and uninstaller icon offset generation.
pub struct IconEditor;

impl IconEditor {
    /// Parses a `.ico` file from raw bytes.
    pub fn parse_ico(data: &[u8]) -> Result<IconGroup> {
        IconGroup::from_ico_bytes(data)
    }

    /// Loads an existing icon group from a PE's `RT_GROUP_ICON` + `RT_ICON` resources.
    pub fn load_from_pe(
        editor: &ResourceEditor,
        group_id: u16,
        lang_id: u16,
    ) -> Result<IconGroup> {
        IconGroup::from_pe_resource(editor, group_id, lang_id)
    }

    /// Replaces the installer main icon (`RT_GROUP_ICON` ID `main_icon_id`, typically `103` = `IDI_ICON2`)
    /// and its `RT_ICON` resources (`1..=N`) under `NSIS_DEFAULT_LANG`, reserving slot sizes for
    /// `uninst_icon` when provided (exact port of `icon.cpp::set_main_icon`).
    pub fn set_main_icon(
        editor: &mut ResourceEditor,
        main_icon_id: u16,
        inst_icon: &IconGroup,
        uninst_icon: Option<&IconGroup>,
    ) -> Result<()> {
        Self::set_main_icon_with_lang(
            editor,
            main_icon_id,
            NSIS_DEFAULT_LANG,
            inst_icon,
            uninst_icon,
        )
    }

    /// Language-configurable variant of [`IconEditor::set_main_icon`].
    pub fn set_main_icon_with_lang(
        editor: &mut ResourceEditor,
        main_icon_id: u16,
        lang_id: u16,
        inst_icon: &IconGroup,
        uninst_icon: Option<&IconGroup>,
    ) -> Result<()> {
        if inst_icon.is_empty() {
            return Err(PeError::InvalidIcon(
                "installer icon group contains no images".into(),
            ));
        }

        let empty_uninst = IconGroup::new();
        let icon2 = uninst_icon.unwrap_or(&empty_uninst);

        let order = get_icon_order(inst_icon, icon2);
        if order.len() > MAIN_ICON_LAST_IMAGE as usize {
            return Err(PeError::InvalidIcon(format!(
                "icon group exceeds maximum of {MAIN_ICON_LAST_IMAGE} images (got {})",
                order.len()
            )));
        }

        let group1 = generate_icon_group(inst_icon, &order, true);
        editor.update_resource(RT_GROUP_ICON, main_icon_id, lang_id, group1);

        // Delete old main icon images 1..=MAIN_ICON_LAST_IMAGE (matches icon.cpp line 347)
        for id in 1..=MAIN_ICON_LAST_IMAGE {
            editor.delete_resource(RT_ICON, id, lang_id);
        }

        // Write new RT_ICON resources sized to max(inst_size, uninst_size)
        for pair in &order {
            let mut buf = vec![0u8; pair.size as usize];
            if pair.index1 != UNPAIRED_INDEX {
                let src = &inst_icon.icons[pair.index1].data;
                let copy_len = src.len().min(buf.len());
                buf[..copy_len].copy_from_slice(&src[..copy_len]);
            }
            editor.update_resource(RT_ICON, (pair.size_index + 1) as u16, lang_id, buf);
        }

        Ok(())
    }

    /// Convenience helper: replaces the main icon directly from raw `.ico` bytes.
    pub fn replace_main_icon_from_ico(
        editor: &mut ResourceEditor,
        main_icon_id: u16,
        inst_ico_bytes: &[u8],
        uninst_ico_bytes: Option<&[u8]>,
    ) -> Result<()> {
        let inst = IconGroup::from_ico_bytes(inst_ico_bytes)?;
        let uninst = match uninst_ico_bytes {
            Some(bytes) => Some(IconGroup::from_ico_bytes(bytes)?),
            None => None,
        };
        Self::set_main_icon(editor, main_icon_id, &inst, uninst.as_ref())
    }

    /// Generates the NSIS uninstaller icon patch stream (with zero offset placeholders),
    /// exact port of `icon.cpp::generate_uninstall_icon_data`.
    ///
    /// Wire format:
    /// - `[group_size: u32][group_offset: u32 = 0][group_bytes: group_size]`
    /// - For each image `i` in `0..uninst_icon.len()` (in `order` / `RT_ICON` ID `1..=N` order):
    ///   `[img_size: u32][img_offset: u32 = 0][img_bytes: img_size]`
    /// - `[0u32]` terminator
    pub fn generate_uninstall_icon_data(
        inst_icon: &IconGroup,
        uninst_icon: &IconGroup,
    ) -> Vec<u8> {
        let order = get_icon_order(inst_icon, uninst_icon);
        let group = generate_icon_group(uninst_icon, &order, false);

        let total_img_bytes: usize = uninst_icon.icons.iter().map(|i| i.data.len()).sum();
        let total_size =
            8 + group.len() + 8 * uninst_icon.icons.len() + total_img_bytes + 4;
        let mut writer = BinaryWriter::with_capacity(total_size);

        // Group header entry
        writer.write_u32(group.len() as u32);
        writer.write_u32(0); // offset filled by patch_unicons_offsets
        writer.write_bytes(&group);

        // Individual RT_ICON entries in RT_ICON ID order (1, 2, ..., uninst_icon.len())
        for pair in order.iter().take(uninst_icon.icons.len()) {
            let icon = &uninst_icon.icons[pair.index2];
            writer.write_u32(icon.data.len() as u32);
            writer.write_u32(0); // offset filled by patch_unicons_offsets
            writer.write_bytes(&icon.data);
        }

        // Terminator
        writer.write_u32(0);
        writer.into_vec()
    }

    /// Fills in all PE file offsets inside an uninstaller icon patch stream in place,
    /// exact port of `icon.cpp::generate_unicons_offsets`.
    pub fn patch_unicons_offsets(
        inst_pe: &[u8],
        uninst_icon_data: &mut [u8],
        main_icon_id: u16,
    ) -> Result<()> {
        Self::patch_unicons_offsets_with_lang(
            inst_pe,
            uninst_icon_data,
            main_icon_id,
            NSIS_DEFAULT_LANG,
        )
    }

    /// Language-configurable variant of [`IconEditor::patch_unicons_offsets`].
    pub fn patch_unicons_offsets_with_lang(
        inst_pe: &[u8],
        uninst_icon_data: &mut [u8],
        main_icon_id: u16,
        lang_id: u16,
    ) -> Result<()> {
        let re = ResourceEditor::from_pe_bytes(inst_pe)?;
        let mut seeker = 0usize;

        // 1. Resolve actual LANGID of RT_GROUP_ICON (supporting ANY_LANG_ID / LANGID=0 fallback)
        let found_lang = re
            .resource_exists(RT_GROUP_ICON, main_icon_id, lang_id)
            .or_else(|| re.resource_exists(RT_GROUP_ICON, main_icon_id, ANY_LANG_ID))
            .ok_or_else(|| PeError::ResourceNotFound {
                res_type: format!("#{RT_GROUP_ICON}"),
                name: format!("#{main_icon_id}"),
                lang: lang_id,
            })?;
        let group_entry = re
            .get_resource_entry(RT_GROUP_ICON, main_icon_id, found_lang)
            .ok_or_else(|| PeError::ResourceNotFound {
                res_type: format!("#{RT_GROUP_ICON}"),
                name: format!("#{main_icon_id}"),
                lang: found_lang,
            })?;
        let group_offset = group_entry.file_offset.ok_or_else(|| {
            PeError::InvalidIcon("missing file offset for RT_GROUP_ICON resource".into())
        })?;
        let group_real_size = group_entry.data.len();

        let group_size = read_u32_at(uninst_icon_data, seeker, "uninst icon group size")? as usize;
        if group_real_size < group_size {
            return Err(PeError::InvalidIcon(format!(
                "installer RT_GROUP_ICON #{main_icon_id} too small for uninstaller group ({group_real_size} < {group_size})"
            )));
        }
        if (group_offset as usize).saturating_add(group_size) > inst_pe.len() {
            return Err(PeError::InvalidIcon(
                "invalid icon group offset (possibly compressed resource)".into(),
            ));
        }

        write_u32_at(
            uninst_icon_data,
            seeker + 4,
            group_offset,
            "uninst icon group offset",
        )?;
        seeker = seeker
            .checked_add(8 + group_size)
            .ok_or_else(|| PeError::InvalidIcon("uninstaller icon data overflow".into()))?;

        // 2. Patch each RT_ICON entry (IDs 1, 2, ...) until 0-size terminator
        let mut icon_index: u16 = 1;
        loop {
            let size = read_u32_at(uninst_icon_data, seeker, "uninst icon entry size")? as usize;
            if size == 0 {
                break;
            }

            let icon_entry = re
                .get_resource_entry(RT_ICON, icon_index, found_lang)
                .or_else(|| re.get_resource_entry(RT_ICON, icon_index, ANY_LANG_ID))
                .ok_or_else(|| PeError::ResourceNotFound {
                    res_type: format!("#{RT_ICON}"),
                    name: format!("#{icon_index}"),
                    lang: found_lang,
                })?;
            let offset = icon_entry.file_offset.ok_or_else(|| {
                PeError::InvalidIcon(format!(
                    "missing file offset for RT_ICON #{icon_index} resource"
                ))
            })?;

            if (offset as usize).saturating_add(size) > inst_pe.len() {
                return Err(PeError::InvalidIcon(format!(
                    "invalid icon #{icon_index} offset 0x{offset:X} (possibly compressed icon)"
                )));
            }

            let real_size = icon_entry.data.len();
            if real_size < size {
                return Err(PeError::InvalidIcon(format!(
                    "invalid icon #{icon_index} size: installer has {real_size} bytes, uninstaller needs {size}"
                )));
            }

            write_u32_at(
                uninst_icon_data,
                seeker + 4,
                offset,
                "uninst icon entry offset",
            )?;

            seeker = seeker
                .checked_add(8 + size)
                .ok_or_else(|| PeError::InvalidIcon("uninstaller icon data overflow".into()))?;
            icon_index = icon_index
                .checked_add(1)
                .ok_or_else(|| PeError::InvalidIcon("too many uninstaller icons".into()))?;
        }

        Ok(())
    }

    /// Generates the ready-to-embed NSIS uninstaller icon patch block with all PE offsets filled in,
    /// matching `ref/nsis/Source/icon.cpp` (`generate_uninstall_icon_data` + `generate_unicons_offsets`).
    ///
    /// Accepts EITHER:
    /// - Raw `.ico` file bytes as `uninst_ico_data` (automatically loads the installer icon from
    ///   `inst_pe`, builds the uninstaller icon stream, and populates every file offset), OR
    /// - An unpatched stream previously produced by [`IconEditor::generate_uninstall_icon_data`]
    ///   (clones it and populates every file offset).
    pub fn generate_unicons_offsets(
        inst_pe: &[u8],
        uninst_ico_data: &[u8],
        main_icon_id: u16,
    ) -> Result<Vec<u8>> {
        let mut patch_stream = if is_ico_file(uninst_ico_data) {
            let re = ResourceEditor::from_pe_bytes(inst_pe)?;
            let inst_icon = IconGroup::from_pe_resource(&re, main_icon_id, NSIS_DEFAULT_LANG)?;
            let uninst_icon = IconGroup::from_ico_bytes(uninst_ico_data)?;
            Self::generate_uninstall_icon_data(&inst_icon, &uninst_icon)
        } else {
            uninst_ico_data.to_vec()
        };

        Self::patch_unicons_offsets(inst_pe, &mut patch_stream, main_icon_id)?;
        Ok(patch_stream)
    }

    /// Applies an offset-patched uninstaller icon block to an installer PE buffer copy
    /// (exact port of NSIS `WriteUninstaller` icon patching in `build.cpp` lines 3144-3151).
    pub fn apply_uninstaller_icon_patch(pe_bytes: &mut [u8], unicon_patch: &[u8]) -> Result<()> {
        let mut seeker = 0usize;
        loop {
            let size = read_u32_at(unicon_patch, seeker, "unicon patch size")? as usize;
            if size == 0 {
                break;
            }
            let offset = read_u32_at(unicon_patch, seeker + 4, "unicon patch offset")? as usize;
            let src_start = seeker + 8;
            let src_end = src_start
                .checked_add(size)
                .ok_or_else(|| PeError::InvalidIcon("unicon patch slice overflow".into()))?;
            if src_end > unicon_patch.len() {
                return Err(PeError::InvalidIcon("truncated unicon patch stream".into()));
            }
            let dst_end = offset
                .checked_add(size)
                .ok_or_else(|| PeError::InvalidIcon("unicon destination overflow".into()))?;
            if dst_end > pe_bytes.len() {
                return Err(PeError::InvalidIcon(format!(
                    "unicon patch target 0x{offset:X}..0x{dst_end:X} exceeds PE size {}",
                    pe_bytes.len()
                )));
            }

            pe_bytes[offset..dst_end].copy_from_slice(&unicon_patch[src_start..src_end]);
            seeker = src_end;
        }
        Ok(())
    }

    /// Adds or replaces a secondary (non-main) icon group from `.ico` bytes using free `RT_ICON`
    /// IDs above `MAIN_ICON_LAST_IMAGE` (`100..=65535`), porting `AddExtraIconFromFile`.
    pub fn set_extra_icon(
        editor: &mut ResourceEditor,
        group_id: u16,
        lang_id: u16,
        ico_bytes: &[u8],
    ) -> Result<()> {
        // Delete any old RT_ICON images belonging to the replaced group
        if let Some(old_group) = editor.get_resource(RT_GROUP_ICON, group_id, lang_id).map(|b| b.to_vec()) {
            if old_group.len() >= SIZEOF_ICON_GROUP_HEADER {
                let count = u16::from_le_bytes([old_group[4], old_group[5]]) as usize;
                for i in 0..count {
                    let entry_off = SIZEOF_ICON_GROUP_HEADER + i * SIZEOF_RSRC_ICON_GROUP_ENTRY;
                    if entry_off + SIZEOF_RSRC_ICON_GROUP_ENTRY <= old_group.len() {
                        let old_img_id =
                            u16::from_le_bytes([old_group[entry_off + 12], old_group[entry_off + 13]]);
                        editor.delete_resource(RT_ICON, old_img_id, lang_id);
                    }
                }
            }
        }

        let icon = IconGroup::from_ico_bytes(ico_bytes)?;
        let mut grp = BinaryWriter::with_capacity(
            SIZEOF_ICON_GROUP_HEADER + icon.icons.len() * SIZEOF_RSRC_ICON_GROUP_ENTRY,
        );
        grp.write_u16(0);
        grp.write_u16(ICO_TYPE_ICON);
        grp.write_u16(icon.icons.len() as u16);

        let mut next_search_id = MAIN_ICON_LAST_IMAGE + 1;
        for entry in &icon.icons {
            let free_id = (next_search_id..=u16::MAX)
                .find(|&cand| editor.resource_exists(RT_ICON, cand, ANY_LANG_ID).is_none())
                .ok_or_else(|| PeError::InvalidIcon("no free RT_ICON resource ID available".into()))?;
            next_search_id = free_id.saturating_add(1);

            entry.meta.write(&mut grp);
            grp.write_u16(free_id);
            editor.update_resource(RT_ICON, free_id, lang_id, entry.data.clone());
        }

        editor.update_resource(RT_GROUP_ICON, group_id, lang_id, grp.into_vec());
        Ok(())
    }
}

/// Top-level convenience wrapper matching NSIS `generate_unicons_offsets(inst_pe, uninst_ico_data, main_icon_id)`.
pub fn generate_unicons_offsets(
    inst_pe: &[u8],
    uninst_ico_data: &[u8],
    main_icon_id: u16,
) -> Result<Vec<u8>> {
    IconEditor::generate_unicons_offsets(inst_pe, uninst_ico_data, main_icon_id)
}
