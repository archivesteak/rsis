//! Checked parser for an uncompressed NSIS header buffer (`CommonHeader` + all blocks).

use std::ops::Range;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use super::error::FormatError;
use super::header::{
    BlockKind, CommonHeader, COMMON_HEADER_SIZE, COMMON_HEADER_SIZE_64,
};
use super::lang::{LangTable, LANG_TABLE_HEADER_SIZE};
use super::opcode::{Entry, ENTRY_SIZE};
use super::page::{Page, PAGE_SIZE};
use super::section::Section;
use super::ui::{BgFont, CtlColors, CTLCOLORS_SIZE_32, CTLCOLORS_SIZE_64};

/// All parsed structures from an uncompressed NSIS header buffer (`CommonHeader` + blocks).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ParsedHeaderBlocks {
    pub header: CommonHeader,
    pub pages: Vec<Page>,
    pub sections: Vec<Section>,
    pub entries: Vec<Entry>,
    pub strings_raw: Vec<u8>,
    pub lang_tables: Vec<LangTable>,
    pub ctl_colors: Vec<CtlColors>,
    pub bg_font: Option<BgFont>,
}

impl ParsedHeaderBlocks {
    /// Parses and bounds-checks an uncompressed NSIS header buffer (`CommonHeader` + all blocks)
    /// for the given target pointer width (`is_64bit`) and character mode (`unicode`).
    ///
    /// Every block offset, item count, and byte span is validated with checked arithmetic so
    /// corrupt or truncated headers always return `Err(FormatError)` and never panic or OOM.
    pub fn parse(bytes: &[u8], is_64bit: bool, unicode: bool) -> Result<Self, FormatError> {
        let min_hdr_size = if is_64bit {
            COMMON_HEADER_SIZE_64
        } else {
            COMMON_HEADER_SIZE
        };
        let header = if is_64bit {
            CommonHeader::from_le_bytes_64(bytes)?
        } else {
            CommonHeader::from_le_bytes(bytes)?
        };
        let total = bytes.len();

        // Validate all header-resident block offsets up front (`NB_DATA` is runtime-only).
        for kind in BlockKind::ALL {
            if kind == BlockKind::Data {
                continue;
            }
            let blk = header.block(kind);
            let off = blk.offset as usize;
            if off > total || (off != 0 && off < min_hdr_size) {
                return Err(FormatError::InvalidBlockBounds {
                    block: kind,
                    offset: off,
                    count: blk.num,
                    header_len: total,
                });
            }
        }

        // 1. NB_PAGES
        let pages_blk = header.block(BlockKind::Pages);
        let pages_count = pages_blk.num as usize;
        let pages_range = checked_block_range(
            BlockKind::Pages,
            pages_blk.offset as usize,
            pages_count,
            PAGE_SIZE,
            min_hdr_size,
            total,
        )?;
        let mut pages = Vec::with_capacity(pages_count);
        for chunk in bytes[pages_range].as_chunks::<PAGE_SIZE>().0 {
            pages.push(Page::from_le_bytes(chunk)?);
        }

        // 2. NB_SECTIONS
        let sec_blk = header.block(BlockKind::Sections);
        let sec_count = sec_blk.num as usize;
        let sec_sz = Section::serialized_size(unicode);
        let sec_range = checked_block_range(
            BlockKind::Sections,
            sec_blk.offset as usize,
            sec_count,
            sec_sz,
            min_hdr_size,
            total,
        )?;
        let mut sections = Vec::with_capacity(sec_count);
        for chunk in bytes[sec_range].chunks_exact(sec_sz) {
            sections.push(Section::from_le_bytes(chunk, unicode)?);
        }

        // 3. NB_ENTRIES
        let ent_blk = header.block(BlockKind::Entries);
        let ent_count = ent_blk.num as usize;
        let ent_range = checked_block_range(
            BlockKind::Entries,
            ent_blk.offset as usize,
            ent_count,
            ENTRY_SIZE,
            min_hdr_size,
            total,
        )?;
        let mut entries = Vec::with_capacity(ent_count);
        for chunk in bytes[ent_range].as_chunks::<ENTRY_SIZE>().0 {
            entries.push(Entry::from_le_bytes(chunk)?);
        }

        // 4. NB_STRINGS (runs to the next block in block-table order or end of header)
        let str_off = header.block(BlockKind::Strings).offset as usize;
        let strings_raw = if str_off >= min_hdr_size {
            let str_end =
                next_block_end_in_order(&header, BlockKind::Strings, str_off, min_hdr_size, total);
            bytes[str_off..str_end].to_vec()
        } else {
            Vec::new()
        };

        // 5. NB_LANGTABLES
        let lt_blk = header.block(BlockKind::LangTables);
        let lt_count = lt_blk.num as usize;
        let lt_off = lt_blk.offset as usize;
        let lt_sz = header.langtable_size as usize;
        let mut lang_tables = Vec::new();
        if lt_count > 0 {
            if lt_sz < LANG_TABLE_HEADER_SIZE
                || !(lt_sz - LANG_TABLE_HEADER_SIZE).is_multiple_of(4)
            {
                return Err(FormatError::InvalidLangTableSize(lt_sz));
            }
            let lt_range = checked_block_range(
                BlockKind::LangTables,
                lt_off,
                lt_count,
                lt_sz,
                min_hdr_size,
                total,
            )?;
            lang_tables.reserve_exact(lt_count);
            for chunk in bytes[lt_range].chunks_exact(lt_sz) {
                lang_tables.push(LangTable::from_le_bytes(chunk, lt_sz)?);
            }
        }

        // 6. NB_CTLCOLORS
        // Upstream `makensis.exe` leaves `blocks[NB_CTLCOLORS].num == 0` and writes `NB_BGFONT`
        // immediately after `NB_CTLCOLORS` when `BGGradient` is active. Using block-table order
        // ensures that `cc_off == bg_off` yields 0 `CtlColors` records rather than misreading
        // `LOGFONTW` bytes as `CtlColors`.
        let cc_blk = header.block(BlockKind::CtlColors);
        let cc_off = cc_blk.offset as usize;
        let cc_sz = if is_64bit {
            CTLCOLORS_SIZE_64
        } else {
            CTLCOLORS_SIZE_32
        };
        let cc_range = if cc_blk.num > 0 {
            checked_block_range(
                BlockKind::CtlColors,
                cc_off,
                cc_blk.num as usize,
                cc_sz,
                min_hdr_size,
                total,
            )?
        } else if cc_off >= min_hdr_size {
            let bg_off = header.block(BlockKind::BgFont).offset as usize;
            if header.has_bg_gradient() && bg_off >= min_hdr_size && bg_off < cc_off {
                return Err(FormatError::InvalidBlockBounds {
                    block: BlockKind::BgFont,
                    offset: bg_off,
                    count: header.block(BlockKind::BgFont).num,
                    header_len: total,
                });
            }
            let cc_end = next_block_end_in_order(
                &header,
                BlockKind::CtlColors,
                cc_off,
                min_hdr_size,
                total,
            );
            let cc_span = cc_end - cc_off;
            if !cc_span.is_multiple_of(cc_sz) {
                return Err(FormatError::InvalidBlockBounds {
                    block: BlockKind::CtlColors,
                    offset: cc_off,
                    count: 0,
                    header_len: total,
                });
            }
            cc_off..cc_end
        } else {
            0..0
        };
        let cc_count = cc_range.len() / cc_sz;
        let mut ctl_colors = Vec::with_capacity(cc_count);
        for chunk in bytes[cc_range].chunks_exact(cc_sz) {
            let cc = if is_64bit {
                CtlColors::from_le_bytes_64(chunk)?
            } else {
                CtlColors::from_le_bytes(chunk)?
            };
            ctl_colors.push(cc);
        }

        // 7. NB_BGFONT (only present when BGGradient is active; guard against offset < min_hdr_size)
        let bg_blk = header.block(BlockKind::BgFont);
        let bg_off = bg_blk.offset as usize;
        let bg_sz = BgFont::serialized_size(unicode);
        let bg_font = if header.has_bg_gradient() && bg_off >= min_hdr_size {
            let bg_end = bg_off
                .checked_add(bg_sz)
                .ok_or(FormatError::InvalidBlockBounds {
                    block: BlockKind::BgFont,
                    offset: bg_off,
                    count: bg_blk.num,
                    header_len: total,
                })?;
            if bg_end > total {
                return Err(FormatError::InvalidBlockBounds {
                    block: BlockKind::BgFont,
                    offset: bg_off,
                    count: bg_blk.num,
                    header_len: total,
                });
            }
            Some(BgFont::from_le_bytes(&bytes[bg_off..bg_end], unicode)?)
        } else {
            None
        };

        Ok(Self {
            header,
            pages,
            sections,
            entries,
            strings_raw,
            lang_tables,
            ctl_colors,
            bg_font,
        })
    }
}

fn checked_block_range(
    block: BlockKind,
    offset: usize,
    count: usize,
    elem_size: usize,
    min_hdr_size: usize,
    total: usize,
) -> Result<Range<usize>, FormatError> {
    let err = || FormatError::InvalidBlockBounds {
        block,
        offset,
        count: u32::try_from(count).unwrap_or(u32::MAX),
        header_len: total,
    };
    if offset > total {
        return Err(err());
    }
    if count == 0 {
        return Ok(offset..offset);
    }
    if offset < min_hdr_size {
        return Err(err());
    }
    let byte_len = count.checked_mul(elem_size).ok_or_else(err)?;
    let end = offset.checked_add(byte_len).ok_or_else(err)?;
    if end > total {
        return Err(err());
    }
    Ok(offset..end)
}

/// Computes the exclusive end offset of `after_kind` by examining subsequent header blocks
/// in `BlockKind` table order (`after_kind + 1 .. NB_DATA`).
///
/// Using `off >= cur_off` (rather than strictly `>`) ensures empty blocks sharing an offset
/// with the immediately following block (such as `NB_CTLCOLORS` followed by `NB_BGFONT`)
/// resolve to a zero-length span (`cur_off..cur_off`).
fn next_block_end_in_order(
    header: &CommonHeader,
    after_kind: BlockKind,
    cur_off: usize,
    min_hdr_size: usize,
    total: usize,
) -> usize {
    let mut end = total;
    for &kind in &BlockKind::ALL[after_kind.as_index() + 1..] {
        if kind == BlockKind::Data {
            continue;
        }
        let off = header.block(kind).offset as usize;
        if off >= min_hdr_size && off >= cur_off && off < end {
            end = off;
        }
    }
    end
}
