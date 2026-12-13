//! Datablock packing, `ReserveFile` ordering, SHA-256 deduplication (`SetDatablockOptimize`),
//! and solid / non-solid payload assembly via `rsis::compress`.

use std::collections::HashMap;
use std::io::Write;

use crate::compress::{
    compress_chunk_with_policy, ChunkCompressPolicy, CompressOptions, CompressionMethod,
    SolidStreamWriter,
};
use crate::ir::{CompressMode, DatablockAsset, DatablockRef, DatablockSource, InstallerConfig};
use sha2::{Digest, Sha256};

use crate::compiler::checked_u31;
use crate::compiler::error::CompileError;

/// Packed datablock stream and lookup table for every [`DatablockRef`].
#[derive(Debug)]
pub(crate) struct DatablockPacker {
    compress_opts: CompressOptions,
    solid: bool,
    default_policy: ChunkCompressPolicy,
    optimize: bool,
    /// Encoded datablock stream:
    /// - Non-solid: concatenated `[u32_le chunk_hdr][payload]` chunks
    /// - Solid: concatenated `[u32_le uncompressed_len][raw_bytes]` entries
    buffer: Vec<u8>,
    /// Deduplication map `(sha256(raw), chunk_policy_discriminant) -> datablock byte offset`.
    dedup_map: HashMap<([u8; 32], u8), u32>,
    /// Per-asset datablock offsets indexed by `DatablockRef::0`.
    asset_offsets: Vec<Option<u32>>,
    /// Per-asset uncompressed byte lengths indexed by `DatablockRef::0`.
    asset_sizes: Vec<u64>,
    /// Number of unique chunks written to `buffer`.
    unique_chunks: usize,
    /// Number of assets/chunks that reused an existing offset via deduplication.
    deduplicated_count: usize,
}

impl DatablockPacker {
    /// Create a new packer configured from `config` and pre-pack all `assets`
    /// (`reserve: true` assets placed first, followed by regular assets).
    pub(crate) fn pack_assets(
        config: &InstallerConfig,
        assets: &[DatablockAsset],
    ) -> Result<Self, CompileError> {
        let mut packer = Self::new(config, assets.len());

        // 1. Reserved assets first (`ReserveFile` priority for solid archives)
        for (idx, asset) in assets.iter().enumerate() {
            if asset.reserve {
                packer.pack_indexed_asset(idx, asset)?;
            }
        }
        // 2. Remaining assets in original order
        for (idx, asset) in assets.iter().enumerate() {
            if !asset.reserve {
                packer.pack_indexed_asset(idx, asset)?;
            }
        }

        Ok(packer)
    }

    /// Create a packer for a subset of assets (e.g., only assets referenced by an uninstaller),
    /// still placing `reserve: true` assets first.
    pub(crate) fn pack_selected_assets(
        config: &InstallerConfig,
        assets: &[DatablockAsset],
        selected: &[bool],
    ) -> Result<Self, CompileError> {
        let mut packer = Self::new(config, assets.len());

        for (idx, asset) in assets.iter().enumerate() {
            if selected.get(idx).copied().unwrap_or(false) && asset.reserve {
                packer.pack_indexed_asset(idx, asset)?;
            }
        }
        for (idx, asset) in assets.iter().enumerate() {
            if selected.get(idx).copied().unwrap_or(false) && !asset.reserve {
                packer.pack_indexed_asset(idx, asset)?;
            }
        }

        Ok(packer)
    }

    /// Create an empty packer (e.g., for an uninstaller datablock).
    pub(crate) fn new(config: &InstallerConfig, asset_capacity: usize) -> Self {
        let compress_opts = config.compress_options();
        let default_policy = match config.compress_mode {
            CompressMode::Auto => ChunkCompressPolicy::Auto,
            CompressMode::Force => ChunkCompressPolicy::Force,
            CompressMode::Off => ChunkCompressPolicy::Off,
        };
        Self {
            compress_opts,
            solid: config.solid,
            default_policy,
            optimize: config.datablock_optimize,
            buffer: Vec::new(),
            dedup_map: HashMap::new(),
            asset_offsets: vec![None; asset_capacity],
            asset_sizes: vec![0; asset_capacity],
            unique_chunks: 0,
            deduplicated_count: 0,
        }
    }

    fn pack_indexed_asset(
        &mut self,
        idx: usize,
        asset: &DatablockAsset,
    ) -> Result<(), CompileError> {
        let raw = load_asset_bytes(asset)?;
        let raw_len = raw.len() as u64;
        let policy = if asset.no_compress {
            ChunkCompressPolicy::Off
        } else {
            self.default_policy
        };
        let offset = self.append_entry_with_policy(&raw, policy, self.optimize)?;
        self.asset_offsets[idx] = Some(offset);
        self.asset_sizes[idx] = raw_len;
        Ok(())
    }

    /// Append an inline binary chunk (e.g., `WriteRegBin` / `WriteRegMultiStr` / `WriteRegNone`
    /// with `RegBinaryData::Inline`), participating in `datablock_optimize` deduplication.
    pub(crate) fn append_inline_bytes(&mut self, data: &[u8]) -> Result<u32, CompileError> {
        self.append_entry_with_policy(data, self.default_policy, self.optimize)
    }

    /// Append a chunk WITHOUT deduplication (required for sequential uninstaller chunks
    /// `unicon_data` immediately followed by `udata`, because exehead reads `udata` via
    /// `GetCompressedDataFromDataBlock(-1, ...)` right after `unicon_data`).
    pub(crate) fn append_uninstaller_chunk(&mut self, data: &[u8]) -> Result<u32, CompileError> {
        self.append_entry_with_policy(data, self.default_policy, false)
    }

    fn append_entry_with_policy(
        &mut self,
        data: &[u8],
        policy: ChunkCompressPolicy,
        allow_dedup: bool,
    ) -> Result<u32, CompileError> {
        let policy_key = if self.solid {
            0u8
        } else {
            match policy {
                ChunkCompressPolicy::Off => 0,
                ChunkCompressPolicy::Auto => 1,
                ChunkCompressPolicy::Force => 2,
            }
        };

        let hash_opt = if allow_dedup {
            let digest: [u8; 32] = Sha256::digest(data).into();
            if let Some(&existing_offset) = self.dedup_map.get(&(digest, policy_key)) {
                self.deduplicated_count += 1;
                return Ok(existing_offset);
            }
            Some(digest)
        } else {
            None
        };

        let offset = checked_u31(self.buffer.len(), "datablock offset")?;

        if self.solid {
            let len_u32 = checked_u31(data.len(), "solid datablock entry size")?;
            let new_len = self
                .buffer
                .len()
                .checked_add(4)
                .and_then(|n| n.checked_add(data.len()))
                .ok_or_else(|| CompileError::Overflow("solid datablock length overflow".into()))?;
            checked_u31(new_len, "solid datablock length")?;
            self.buffer.extend_from_slice(&len_u32.to_le_bytes());
            self.buffer.extend_from_slice(data);
        } else {
            let chunk = compress_chunk_with_policy(data, &self.compress_opts, policy)?;
            let new_len = self
                .buffer
                .len()
                .checked_add(chunk.len())
                .ok_or_else(|| {
                    CompileError::Overflow("non-solid datablock length overflow".into())
                })?;
            checked_u31(new_len, "non-solid datablock length")?;
            self.buffer.extend_from_slice(&chunk);
        }

        self.unique_chunks += 1;
        if let Some(digest) = hash_opt {
            self.dedup_map.insert((digest, policy_key), offset);
        }

        Ok(offset)
    }

    /// Look up the packed datablock byte offset for `asset_ref`.
    pub(crate) fn asset_offset(&self, asset_ref: DatablockRef) -> Result<u32, CompileError> {
        self.asset_offsets
            .get(asset_ref.0)
            .and_then(|o| *o)
            .ok_or_else(|| CompileError::UnresolvedSymbol {
                kind: "datablock asset",
                name: format!("#{}", asset_ref.0),
                context: "datablock lookup".to_string(),
            })
    }

    /// Look up the uncompressed byte size for `asset_ref`.
    pub(crate) fn asset_size(&self, asset_ref: DatablockRef) -> u64 {
        self.asset_sizes.get(asset_ref.0).copied().unwrap_or(0)
    }

    /// Number of unique chunks written into this datablock.
    pub(crate) fn unique_chunks(&self) -> usize {
        self.unique_chunks
    }

    /// Number of duplicate assets eliminated via SHA-256 deduplication.
    pub(crate) fn deduplicated_count(&self) -> usize {
        self.deduplicated_count
    }

    /// Assemble the complete post-`FirstHeader` compressed payload (`header + datablock`),
    /// excluding `FirstHeader` and trailing CRC32.
    pub(crate) fn build_payload(&self, uncompressed_header: &[u8]) -> Result<Vec<u8>, CompileError> {
        if self.solid {
            let total_uncompressed = 4usize
                .checked_add(uncompressed_header.len())
                .and_then(|n| n.checked_add(self.buffer.len()))
                .ok_or_else(|| {
                    CompileError::Overflow("solid stream uncompressed length overflow".into())
                })?;
            checked_u31(total_uncompressed, "solid stream uncompressed length")?;
            let mut writer = SolidStreamWriter::new(Vec::new(), self.compress_opts)?;
            writer.write_header(uncompressed_header)?;
            writer
                .write_all(&self.buffer)
                .map_err(|e| CompileError::io("writing solid datablock stream", e))?;
            let compressed = writer.finish()?;
            checked_u31(compressed.len(), "solid compressed payload length")?;
            Ok(compressed)
        } else {
            let header_policy = if self.compress_opts.method == CompressionMethod::None {
                ChunkCompressPolicy::Off
            } else {
                self.default_policy
            };
            let compressed_header =
                compress_chunk_with_policy(uncompressed_header, &self.compress_opts, header_policy)?;
            let total_len = compressed_header
                .len()
                .checked_add(self.buffer.len())
                .ok_or_else(|| CompileError::Overflow("non-solid payload length overflow".into()))?;
            checked_u31(total_len, "non-solid payload length")?;
            let mut out = Vec::with_capacity(total_len);
            out.extend_from_slice(&compressed_header);
            out.extend_from_slice(&self.buffer);
            Ok(out)
        }
    }
}

/// Load raw bytes for a [`DatablockAsset`] (either inline memory or filesystem path).
pub(crate) fn load_asset_bytes(asset: &DatablockAsset) -> Result<Vec<u8>, CompileError> {
    match &asset.source {
        DatablockSource::Bytes(bytes) => Ok(bytes.clone()),
        DatablockSource::FilePath(path) => CompileError::read_file_bytes("datablock asset", path),
    }
}
