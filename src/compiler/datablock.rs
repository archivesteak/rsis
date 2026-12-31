//! Single-pass streaming `RSISPAK` v1 datablock packer & authenticated container writer.
//!
//! Features:
//! - Size-prefiltered parallel SHA-256 deduplication in deterministic canonical order
//!   (`reserve: true` assets first, then regular assets in ascending index order)
//! - Full 64-bit offsets and lengths (`AssetLocation`, 16-byte `ChunkHeader`, 64-bit solid entries)
//! - Streaming `Zstd`, `Lzma` (dictionary size capped `<= 256 MiB`), and `None` codecs in both
//!   solid (`SolidStreamWriter`) and per-file non-solid modes
//! - Single-pass `Sha256Sink` (`RustSha256`) hashing of the entire overlay body including the
//!   trailing `AssetLocation` table, then seeking back once to write the authenticated 128-byte
//!   `RsisPakHeader` with `body_sha256` and `header_sha256`.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};

use rsis_core::compress::{
    compress_chunk_with_policy, compress_raw, ChunkCompressPolicy, ChunkHeader, CompressOptions,
    CompressionMethod, SolidStreamWriter, StreamEncoder, CHUNK_HEADER_SIZE,
};
use rsis_core::identity::RsisAppIdentity;
use rsis_core::pak::{
    encode_asset_table, encode_pak_metadata_identity, AssetLocation, RsisPakHeader, RustSha256,
    Sha256Sink, StreamingPeChecksum, FLAG_HAS_METADATA_TLV, FLAG_MANIFEST_COMPRESSED,
    MAX_ASSET_COUNT, MAX_MANIFEST_LEN, MAX_METADATA_LEN, RSISPAK_HEADER_HASHED_LEN,
    RSISPAK_HEADER_SIZE, RSISPAK_VERSION,
};

use crate::compiler::build_unit::{BuildConfig, CompressMode, DatablockAsset, DatablockSource};
use crate::compiler::error::CompileError;
use crate::compiler::hooks::{create_unique_temp_file, TempFileGuard};

/// Hard upper bound on LZMA dictionary size in MiB (`256 MiB`).
pub const MAX_LZMA_DICT_SIZE_MB: u32 = 256;

/// Memory budget per parallel non-solid compression batch (`64 MiB`).
const PARALLEL_BATCH_BYTE_BUDGET: u64 = 64 * 1024 * 1024;

/// Maximum single-asset byte size eligible for parallel in-memory batching (`32 MiB`).
/// Larger files are processed sequentially/streamed to keep peak RAM bounded.
const MAX_BATCHED_ASSET_BYTES: u64 = 32 * 1024 * 1024;

/// Streaming buffer size (`64 KiB`) used when hashing or copying host files.
const IO_BUF_LEN: usize = 64 * 1024;

/// Metrics and cryptographic digests produced by writing one `RSISPAK` v1 overlay.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OverlayWriteReport {
    pub overlay_size: u64,
    pub payload_size: u64,
    pub uncompressed_total_size: u64,
    pub body_sha256: [u8; 32],
    pub header_sha256: [u8; 32],
    pub overlay_pe_checksum: StreamingPeChecksum,
    pub unique_assets: usize,
    pub deduplicated_assets: usize,
}

/// Planned unique asset entry in canonical emission order.
struct UniqueAssetPlan {
    /// Original index into `assets` slice providing the payload bytes.
    source_asset_idx: usize,
    /// Exact uncompressed payload length in bytes.
    uncompressed_len: u64,
    /// Effective compression policy for non-solid mode.
    policy: ChunkCompressPolicy,
    /// Effective compression options for non-solid mode.
    compress_opts: CompressOptions,
}

/// Deduplicated asset plan ready for single-pass streaming into an `RSISPAK` v1 overlay.
pub(crate) struct DatablockPacker {
    unique_entries: Vec<UniqueAssetPlan>,
    /// Maps each logical `asset_id` (`0..assets.len()`) -> index into `unique_entries`.
    asset_to_unique: Vec<usize>,
    deduplicated_count: usize,
}

impl DatablockPacker {
    /// Plan deterministic canonical ordering and SHA-256 deduplication for `assets`.
    pub(crate) fn plan(
        config: &BuildConfig,
        assets: &[DatablockAsset],
        max_threads: Option<usize>,
    ) -> Result<Self, CompileError> {
        if assets.len() > MAX_ASSET_COUNT as usize {
            return Err(CompileError::Overflow(format!(
                "datablock asset count ({}) exceeds MAX_ASSET_COUNT ({MAX_ASSET_COUNT})",
                assets.len()
            )));
        }

        let base_opts = effective_base_compress_options(config)?;

        // 1. Resolve exact uncompressed length of every asset (no file reads yet).
        let mut sizes: Vec<u64> = Vec::with_capacity(assets.len());
        for asset in assets {
            let len = match &asset.source {
                DatablockSource::Bytes(b) => b.len() as u64,
                DatablockSource::FilePath(p) => {
                    let meta = std::fs::metadata(p).map_err(|err| {
                        if err.kind() == io::ErrorKind::NotFound {
                            CompileError::MissingResourceFile {
                                kind: "datablock asset",
                                path: p.clone(),
                            }
                        } else {
                            CompileError::io(
                                format!("reading metadata for asset '{}'", p.display()),
                                err,
                            )
                        }
                    })?;
                    meta.len()
                }
            };
            sizes.push(len);
        }

        // 2. Canonical emission order: `reserve: true` first, then regular assets.
        let mut canonical_order: Vec<usize> = Vec::with_capacity(assets.len());
        for (i, a) in assets.iter().enumerate() {
            if a.reserve {
                canonical_order.push(i);
            }
        }
        for (i, a) in assets.iter().enumerate() {
            if !a.reserve {
                canonical_order.push(i);
            }
        }

        // 3. Size-prefiltered parallel SHA-256 hashing for deduplication candidates.
        let mut size_counts: HashMap<u64, usize> = HashMap::new();
        for &idx in &canonical_order {
            if assets[idx].effective_datablock_optimize(config.datablock_optimize) {
                *size_counts.entry(sizes[idx]).or_insert(0) += 1;
            }
        }

        let hash_targets: Vec<usize> = canonical_order
            .iter()
            .copied()
            .filter(|&idx| {
                assets[idx].effective_datablock_optimize(config.datablock_optimize)
                    && size_counts.get(&sizes[idx]).copied().unwrap_or(0) >= 2
            })
            .collect();

        let hashes = hash_assets_parallel(assets, &hash_targets, max_threads)?;

        // 4. Assign unique slots deterministically in canonical order.
        let mut unique_entries: Vec<UniqueAssetPlan> = Vec::with_capacity(assets.len());
        let mut asset_to_unique: Vec<usize> = vec![0usize; assets.len()];
        let mut dedup_map: HashMap<(u64, [u8; 32]), usize> = HashMap::new();
        let mut deduplicated_count = 0usize;

        for idx in canonical_order {
            let asset = &assets[idx];
            let len = sizes[idx];
            let opt_enabled = asset.effective_datablock_optimize(config.datablock_optimize);

            if opt_enabled {
                if let Some(&digest) = hashes.get(&idx) {
                    if let Some(&existing_u) = dedup_map.get(&(len, digest)) {
                        asset_to_unique[idx] = existing_u;
                        deduplicated_count += 1;
                        continue;
                    }
                    let u_idx = unique_entries.len();
                    dedup_map.insert((len, digest), u_idx);
                    unique_entries.push(build_unique_plan(idx, len, asset, config, base_opts));
                    asset_to_unique[idx] = u_idx;
                    continue;
                }
            }

            let u_idx = unique_entries.len();
            unique_entries.push(build_unique_plan(idx, len, asset, config, base_opts));
            asset_to_unique[idx] = u_idx;
        }

        Ok(Self {
            unique_entries,
            asset_to_unique,
            deduplicated_count,
        })
    }

    /// Stream an entire `RSISPAK` v1 overlay (header + optional uncompressed TLV metadata + body +
    /// trailing `AssetLocation` table) into `out` in a single pass, then seek back once to write
    /// the authenticated 128-byte header.
    pub(crate) fn write_overlay<W: Write + Seek>(
        config: &BuildConfig,
        manifest_bytes: &[u8],
        identity: Option<&RsisAppIdentity>,
        assets: &[DatablockAsset],
        is_uninstall: bool,
        max_threads: Option<usize>,
        out: &mut W,
    ) -> Result<OverlayWriteReport, CompileError> {
        let manifest_uncompressed_len = u32::try_from(manifest_bytes.len()).map_err(|_| {
            CompileError::Overflow(format!(
                "RsisManifest size ({}) exceeds u32::MAX",
                manifest_bytes.len()
            ))
        })?;
        if manifest_uncompressed_len == 0 || manifest_uncompressed_len > MAX_MANIFEST_LEN {
            return Err(CompileError::Overflow(format!(
                "RsisManifest size ({manifest_uncompressed_len}) out of valid 1..={MAX_MANIFEST_LEN} range"
            )));
        }

        let meta_tlv = match identity {
            Some(id) if !id.is_empty() => encode_pak_metadata_identity(id)?,
            _ => Vec::new(),
        };
        let metadata_len = u32::try_from(meta_tlv.len()).map_err(|_| {
            CompileError::Overflow(format!(
                "RSISPAK metadata TLV size ({}) exceeds u32::MAX",
                meta_tlv.len()
            ))
        })?;
        if metadata_len > MAX_METADATA_LEN {
            return Err(CompileError::Overflow(format!(
                "RSISPAK metadata TLV size ({metadata_len}) exceeds MAX_METADATA_LEN ({MAX_METADATA_LEN})"
            )));
        }

        let packer = Self::plan(config, assets, max_threads)?;
        let base_opts = effective_base_compress_options(config)?;

        let header_pos = out
            .stream_position()
            .map_err(|err| CompileError::io("recording RSISPAK header stream offset", err))?;

        // Write 128-byte header placeholder.
        out.write_all(&[0u8; RSISPAK_HEADER_SIZE])
            .map_err(|err| CompileError::io("writing RSISPAK header placeholder", err))?;

        let mut flags = config.pak_flags(is_uninstall);
        let mut sha_writer = Sha256CountingWriter::new(&mut *out);
        if !meta_tlv.is_empty() {
            flags |= FLAG_HAS_METADATA_TLV;
            sha_writer
                .write_all(&meta_tlv)
                .map_err(|err| CompileError::io("writing RSISPAK metadata TLV block", err))?;
        }
        let mut unique_locations: Vec<AssetLocation> =
            Vec::with_capacity(packer.unique_entries.len());

        let mut uncompressed_total_size: u64 = manifest_bytes.len() as u64;
        for u in &packer.unique_entries {
            uncompressed_total_size = uncompressed_total_size
                .checked_add(u.uncompressed_len)
                .ok_or_else(|| {
                    CompileError::Overflow("uncompressed_total_size overflow".into())
                })?;
        }

        let manifest_stored_len: u64;

        if config.solid {
            // Solid stream: entry 0 = manifest, followed by unique assets in canonical order.
            let mut expected_solid_uncompressed = 8u64
                .checked_add(manifest_bytes.len() as u64)
                .ok_or_else(|| {
                    CompileError::Overflow("solid stream expected length overflow".into())
                })?;
            for u in &packer.unique_entries {
                expected_solid_uncompressed = expected_solid_uncompressed
                    .checked_add(8)
                    .and_then(|v| v.checked_add(u.uncompressed_len))
                    .ok_or_else(|| {
                        CompileError::Overflow("solid stream expected length overflow".into())
                    })?;
            }

            let mut solid = SolidStreamWriter::with_size_hint(
                sha_writer,
                base_opts,
                Some(expected_solid_uncompressed),
            )?;
            let manifest_off = solid.write_entry(manifest_bytes)?;
            debug_assert_eq!(manifest_off, 0);

            for u in &packer.unique_entries {
                let asset = &assets[u.source_asset_idx];
                let off = match &asset.source {
                    DatablockSource::Bytes(b) => solid.write_entry(b)?,
                    DatablockSource::FilePath(p) => {
                        let f = File::open(p).map_err(|err| {
                            if err.kind() == io::ErrorKind::NotFound {
                                CompileError::MissingResourceFile {
                                    kind: "datablock asset",
                                    path: p.clone(),
                                }
                            } else {
                                CompileError::io(
                                    format!("opening asset '{}' for solid stream", p.display()),
                                    err,
                                )
                            }
                        })?;
                        let mut reader = BufReader::with_capacity(IO_BUF_LEN, f);
                        let off = solid.write_entry_from_reader(&mut reader, u.uncompressed_len)?;
                        let mut extra = [0u8; 1];
                        let extra_n = reader.read(&mut extra).map_err(|err| {
                            CompileError::io(
                                format!("checking EOF on asset '{}' after solid stream", p.display()),
                                err,
                            )
                        })?;
                        if extra_n > 0 {
                            return Err(CompileError::InvalidConfig(format!(
                                "asset '{}' grew during streaming (expected {} bytes)",
                                p.display(),
                                u.uncompressed_len
                            )));
                        }
                        off
                    }
                };
                unique_locations.push(AssetLocation {
                    offset: off,
                    uncompressed_len: u.uncompressed_len,
                });
            }

            sha_writer = solid.finish()?;
            manifest_stored_len = 0;
        } else {
            // Non-solid mode: raw/compressed manifest immediately after header, then 16-byte framed chunks.
            let try_compress_manifest = base_opts.method != CompressionMethod::None
                && config.compress_mode != CompressMode::Off;
            if try_compress_manifest {
                let compressed_man = compress_raw(manifest_bytes, &base_opts)?;
                let use_compressed = config.compress_mode == CompressMode::Force
                    || compressed_man.len() < manifest_bytes.len();
                if use_compressed {
                    flags |= FLAG_MANIFEST_COMPRESSED;
                    sha_writer
                        .write_all(&compressed_man)
                        .map_err(|err| CompileError::io("writing compressed RsisManifest", err))?;
                    manifest_stored_len = compressed_man.len() as u64;
                } else {
                    sha_writer
                        .write_all(manifest_bytes)
                        .map_err(|err| CompileError::io("writing raw RsisManifest", err))?;
                    manifest_stored_len = manifest_bytes.len() as u64;
                }
            } else {
                sha_writer
                    .write_all(manifest_bytes)
                    .map_err(|err| CompileError::io("writing raw RsisManifest", err))?;
                manifest_stored_len = manifest_bytes.len() as u64;
            }

            let mut datablock_offset: u64 = 0;
            stream_non_solid_chunks(
                assets,
                &packer.unique_entries,
                max_threads,
                &mut sha_writer,
                &mut datablock_offset,
                &mut unique_locations,
            )?;
        }

        // Map logical asset IDs -> canonical AssetLocation entries.
        let mut asset_locations: Vec<AssetLocation> = Vec::with_capacity(assets.len());
        for &u_idx in &packer.asset_to_unique {
            asset_locations.push(unique_locations[u_idx]);
        }

        // Append trailing AssetLocation table (authenticated by body_sha256).
        let asset_table_offset = (RSISPAK_HEADER_SIZE as u64)
            .checked_add(sha_writer.bytes_written())
            .ok_or_else(|| CompileError::Overflow("asset_table_offset overflow".into()))?;

        let table_bytes = encode_asset_table(&asset_locations);
        sha_writer
            .write_all(&table_bytes)
            .map_err(|err| CompileError::io("writing RSISPAK asset location table", err))?;

        let (body_len, body_sha256, body_pe_checksum) = sha_writer.finish()?;
        let overlay_size = (RSISPAK_HEADER_SIZE as u64)
            .checked_add(body_len)
            .ok_or_else(|| CompileError::Overflow("RSISPAK overlay_size overflow".into()))?;

        let header = RsisPakHeader {
            version: RSISPAK_VERSION,
            header_size: RSISPAK_HEADER_SIZE as u16,
            flags,
            codec: base_opts.method,
            manifest_uncompressed_len,
            overlay_size,
            manifest_stored_len,
            asset_table_offset,
            asset_count: asset_locations.len() as u32,
            metadata_len,
            uncompressed_total_size,
            body_sha256,
            header_sha256: [0u8; 32],
        };
        let header_bytes = header.to_le_bytes()?;
        let mut header_sha256 = [0u8; 32];
        header_sha256.copy_from_slice(&header_bytes[RSISPAK_HEADER_HASHED_LEN..RSISPAK_HEADER_SIZE]);

        // Combine finalized 128-byte (even) header with streamed body PE checksum.
        let mut overlay_pe_checksum = StreamingPeChecksum::new(u64::MAX);
        overlay_pe_checksum.update(&header_bytes);
        overlay_pe_checksum.append_aligned(body_pe_checksum);

        let end_pos = out
            .stream_position()
            .map_err(|err| CompileError::io("recording RSISPAK overlay end offset", err))?;

        // Seek back once and write authenticated 128-byte RsisPakHeader.
        out.seek(SeekFrom::Start(header_pos))
            .map_err(|err| CompileError::io("seeking to RSISPAK header for backpatch", err))?;
        out.write_all(&header_bytes)
            .map_err(|err| CompileError::io("writing authenticated RSISPAK header", err))?;
        out.seek(SeekFrom::Start(end_pos))
            .map_err(|err| CompileError::io("seeking back to end of RSISPAK overlay", err))?;

        Ok(OverlayWriteReport {
            overlay_size,
            payload_size: body_len,
            uncompressed_total_size,
            body_sha256,
            header_sha256,
            overlay_pe_checksum,
            unique_assets: packer.unique_entries.len(),
            deduplicated_assets: packer.deduplicated_count,
        })
    }

    /// Pack an `RSISPAK` v1 overlay into an in-memory `Vec<u8>` (used for embedded uninstaller overlays).
    pub(crate) fn pack_overlay_to_vec(
        config: &BuildConfig,
        manifest_bytes: &[u8],
        identity: Option<&RsisAppIdentity>,
        assets: &[DatablockAsset],
        is_uninstall: bool,
        max_threads: Option<usize>,
    ) -> Result<(Vec<u8>, OverlayWriteReport), CompileError> {
        let mut cursor = Cursor::new(Vec::new());
        let report = Self::write_overlay(
            config,
            manifest_bytes,
            identity,
            assets,
            is_uninstall,
            max_threads,
            &mut cursor,
        )?;
        Ok((cursor.into_inner(), report))
    }
}

fn effective_base_compress_options(
    config: &BuildConfig,
) -> Result<CompressOptions, CompileError> {
    if config.compression == CompressionMethod::Lzma
        && (config.dict_size_mb == 0 || config.dict_size_mb > MAX_LZMA_DICT_SIZE_MB)
    {
        return Err(CompileError::InvalidConfig(format!(
            "LZMA dictionary size {} MiB out of valid 1..={MAX_LZMA_DICT_SIZE_MB} MiB range",
            config.dict_size_mb
        )));
    }
    let dict_size = config
        .dict_size_mb
        .min(MAX_LZMA_DICT_SIZE_MB)
        .saturating_mul(1024 * 1024);
    Ok(CompressOptions {
        method: config.compression,
        level: config.compress_level,
        dict_size,
    })
}

fn build_unique_plan(
    source_asset_idx: usize,
    uncompressed_len: u64,
    asset: &DatablockAsset,
    config: &BuildConfig,
    base_opts: CompressOptions,
) -> UniqueAssetPlan {
    let mode = asset.effective_compress_mode(config.compress_mode);
    let policy = match mode {
        CompressMode::Off => ChunkCompressPolicy::Off,
        CompressMode::Auto => ChunkCompressPolicy::Auto,
        CompressMode::Force => ChunkCompressPolicy::Force,
    };
    let level = asset.effective_compress_level(base_opts.level);
    let compress_opts = base_opts.with_level(level);
    UniqueAssetPlan {
        source_asset_idx,
        uncompressed_len,
        policy,
        compress_opts,
    }
}

fn effective_worker_count(max_threads: Option<usize>, work_items: usize) -> usize {
    if work_items <= 1 {
        return 1;
    }
    let hw = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let cap = max_threads.unwrap_or(hw).max(1);
    cap.min(work_items)
}

/// Hash selected assets in parallel using streaming SHA-256 (bounded RAM per thread).
fn hash_assets_parallel(
    assets: &[DatablockAsset],
    targets: &[usize],
    max_threads: Option<usize>,
) -> Result<HashMap<usize, [u8; 32]>, CompileError> {
    if targets.is_empty() {
        return Ok(HashMap::new());
    }
    let workers = effective_worker_count(max_threads, targets.len());
    if workers <= 1 {
        let mut out = HashMap::with_capacity(targets.len());
        for &idx in targets {
            let digest = hash_single_asset(&assets[idx])?;
            out.insert(idx, digest);
        }
        return Ok(out);
    }

    type HashBatch = Result<Vec<(usize, [u8; 32])>, CompileError>;
    let chunk_size = targets.len().div_ceil(workers);
    let mut results: Vec<HashBatch> = Vec::new();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for slice in targets.chunks(chunk_size) {
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(slice.len());
                for &idx in slice {
                    let digest = hash_single_asset(&assets[idx])?;
                    local.push((idx, digest));
                }
                Ok(local)
            }));
        }
        for handle in handles {
            let res = handle.join().unwrap_or_else(|_| {
                Err(CompileError::InvalidConfig(
                    "worker thread panicked during datablock SHA-256 hashing".into(),
                ))
            });
            results.push(res);
        }
    });

    let mut out = HashMap::with_capacity(targets.len());
    for batch in results {
        for (idx, digest) in batch? {
            out.insert(idx, digest);
        }
    }
    Ok(out)
}

fn hash_single_asset(asset: &DatablockAsset) -> Result<[u8; 32], CompileError> {
    let mut hasher = RustSha256::new();
    match &asset.source {
        DatablockSource::Bytes(b) => {
            hasher.update(b)?;
        }
        DatablockSource::FilePath(p) => {
            let mut file = File::open(p).map_err(|err| {
                if err.kind() == io::ErrorKind::NotFound {
                    CompileError::MissingResourceFile {
                        kind: "datablock asset",
                        path: p.clone(),
                    }
                } else {
                    CompileError::io(format!("opening asset '{}' for SHA-256 hashing", p.display()), err)
                }
            })?;
            let mut buf = [0u8; IO_BUF_LEN];
            loop {
                let n = file.read(&mut buf).map_err(|err| {
                    CompileError::io(format!("hashing asset '{}'", p.display()), err)
                })?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n])?;
            }
        }
    }
    Ok(hasher.finalize()?)
}

/// Stream non-solid chunks into `sha_writer`, batching small/medium compressible assets across
/// worker threads while streaming raw or oversized assets directly with bounded RAM.
fn stream_non_solid_chunks<W: Write>(
    assets: &[DatablockAsset],
    plans: &[UniqueAssetPlan],
    max_threads: Option<usize>,
    sha_writer: &mut Sha256CountingWriter<W>,
    datablock_offset: &mut u64,
    unique_locations: &mut Vec<AssetLocation>,
) -> Result<(), CompileError> {
    let mut i = 0usize;
    while i < plans.len() {
        let plan = &plans[i];
        let is_raw_passthrough = plan.policy == ChunkCompressPolicy::Off
            || plan.compress_opts.method == CompressionMethod::None;

        if is_raw_passthrough {
            // Stream raw chunk directly from disk/memory without full-file buffering.
            let offset = *datablock_offset;
            write_raw_chunk_streaming(&assets[plan.source_asset_idx], plan.uncompressed_len, sha_writer)?;
            let chunk_bytes = (CHUNK_HEADER_SIZE as u64)
                .checked_add(plan.uncompressed_len)
                .ok_or_else(|| CompileError::Overflow("chunk size overflow".into()))?;
            *datablock_offset = datablock_offset
                .checked_add(chunk_bytes)
                .ok_or_else(|| CompileError::Overflow("datablock offset overflow".into()))?;
            unique_locations.push(AssetLocation {
                offset,
                uncompressed_len: plan.uncompressed_len,
            });
            i += 1;
            continue;
        }

        if plan.uncompressed_len > MAX_BATCHED_ASSET_BYTES {
            // Stream oversized file through a disk-backed temporary file to keep RAM bounded
            // (O(64 KiB + codec window)) and support > 2 GiB single files in non-solid mode.
            let offset = *datablock_offset;
            let chunk_bytes = write_large_compressed_chunk_streaming(
                &assets[plan.source_asset_idx],
                plan,
                sha_writer,
            )?;
            *datablock_offset = datablock_offset
                .checked_add(chunk_bytes)
                .ok_or_else(|| CompileError::Overflow("datablock offset overflow".into()))?;
            unique_locations.push(AssetLocation {
                offset,
                uncompressed_len: plan.uncompressed_len,
            });
            i += 1;
            continue;
        }

        // Gather a memory-bounded batch of compressible assets and compress in parallel.
        let batch_start = i;
        let mut batch_bytes = 0u64;
        while i < plans.len() {
            let p = &plans[i];
            let raw = p.policy == ChunkCompressPolicy::Off
                || p.compress_opts.method == CompressionMethod::None;
            if raw || p.uncompressed_len > MAX_BATCHED_ASSET_BYTES {
                break;
            }
            if i > batch_start && batch_bytes.saturating_add(p.uncompressed_len) > PARALLEL_BATCH_BYTE_BUDGET {
                break;
            }
            batch_bytes = batch_bytes.saturating_add(p.uncompressed_len);
            i += 1;
        }

        let batch = &plans[batch_start..i];
        let encoded_chunks = compress_chunk_batch_parallel(assets, batch, max_threads)?;
        for (p, encoded) in batch.iter().zip(encoded_chunks) {
            let offset = *datablock_offset;
            sha_writer
                .write_all(&encoded)
                .map_err(|err| CompileError::io("writing non-solid compressed chunk", err))?;
            *datablock_offset = datablock_offset
                .checked_add(encoded.len() as u64)
                .ok_or_else(|| CompileError::Overflow("datablock offset overflow".into()))?;
            unique_locations.push(AssetLocation {
                offset,
                uncompressed_len: p.uncompressed_len,
            });
        }
    }
    Ok(())
}

fn write_raw_chunk_streaming<W: Write>(
    asset: &DatablockAsset,
    uncompressed_len: u64,
    writer: &mut W,
) -> Result<(), CompileError> {
    let hdr = ChunkHeader {
        uncompressed_len,
        stored_len: uncompressed_len,
        compressed: false,
    }
    .to_le_bytes()?;
    writer
        .write_all(&hdr)
        .map_err(|err| CompileError::io("writing uncompressed chunk header", err))?;

    match &asset.source {
        DatablockSource::Bytes(b) => {
            writer
                .write_all(b)
                .map_err(|err| CompileError::io("writing uncompressed inline chunk", err))?;
        }
        DatablockSource::FilePath(p) => {
            let mut f = File::open(p).map_err(|err| {
                if err.kind() == io::ErrorKind::NotFound {
                    CompileError::MissingResourceFile {
                        kind: "datablock asset",
                        path: p.clone(),
                    }
                } else {
                    CompileError::io(format!("opening asset '{}' for raw streaming", p.display()), err)
                }
            })?;
            let mut remaining = uncompressed_len;
            let mut buf = [0u8; IO_BUF_LEN];
            while remaining > 0 {
                let want = remaining.min(buf.len() as u64) as usize;
                let n = f.read(&mut buf[..want]).map_err(|err| {
                    CompileError::io(format!("reading asset '{}'", p.display()), err)
                })?;
                if n == 0 {
                    return Err(CompileError::InvalidConfig(format!(
                        "asset '{}' shrank during streaming (expected {uncompressed_len} bytes)",
                        p.display()
                    )));
                }
                writer
                    .write_all(&buf[..n])
                    .map_err(|err| CompileError::io("streaming raw asset chunk", err))?;
                remaining -= n as u64;
            }
            let mut extra = [0u8; 1];
            let extra_n = f.read(&mut extra).map_err(|err| {
                CompileError::io(format!("checking EOF on asset '{}'", p.display()), err)
            })?;
            if extra_n > 0 {
                return Err(CompileError::InvalidConfig(format!(
                    "asset '{}' grew during streaming (expected {uncompressed_len} bytes)",
                    p.display()
                )));
            }
        }
    }
    Ok(())
}

/// Streams a large (`> MAX_BATCHED_ASSET_BYTES`, including `> 2 GiB`) compressible asset through
/// `StreamEncoder` into a unique temporary file so peak RAM remains O(64 KiB + codec window),
/// honors `ChunkCompressPolicy::Auto` fallback to raw, and feeds the final framed chunk into
/// `writer` in a single pass.
fn write_large_compressed_chunk_streaming<W: Write>(
    asset: &DatablockAsset,
    plan: &UniqueAssetPlan,
    writer: &mut W,
) -> Result<u64, CompileError> {
    let (tmp_path, tmp_file) =
        create_unique_temp_file(&std::env::temp_dir(), "rsis_chunk", "tmp")
            .map_err(|err| CompileError::io("creating temporary file for large chunk compression", err))?;
    let tmp_guard = TempFileGuard::new(tmp_path);

    let mut enc = StreamEncoder::with_size_hint(
        BufWriter::with_capacity(IO_BUF_LEN, tmp_file),
        &plan.compress_opts,
        Some(plan.uncompressed_len),
    )?;

    match &asset.source {
        DatablockSource::Bytes(b) => {
            if b.len() as u64 != plan.uncompressed_len {
                return Err(CompileError::InvalidConfig(
                    "inline asset length mismatch during streaming".into(),
                ));
            }
            for slice in b.chunks(IO_BUF_LEN) {
                enc.write_all(slice)
                    .map_err(|err| CompileError::io("compressing large inline asset", err))?;
            }
        }
        DatablockSource::FilePath(p) => {
            let mut src = File::open(p).map_err(|err| {
                if err.kind() == io::ErrorKind::NotFound {
                    CompileError::MissingResourceFile {
                        kind: "datablock asset",
                        path: p.clone(),
                    }
                } else {
                    CompileError::io(format!("opening large asset '{}'", p.display()), err)
                }
            })?;
            let mut remaining = plan.uncompressed_len;
            let mut buf = [0u8; IO_BUF_LEN];
            while remaining > 0 {
                let want = remaining.min(buf.len() as u64) as usize;
                let n = src.read(&mut buf[..want]).map_err(|err| {
                    CompileError::io(format!("reading large asset '{}'", p.display()), err)
                })?;
                if n == 0 {
                    return Err(CompileError::InvalidConfig(format!(
                        "asset '{}' shrank during streaming (expected {} bytes)",
                        p.display(),
                        plan.uncompressed_len
                    )));
                }
                enc.write_all(&buf[..n])
                    .map_err(|err| CompileError::io("compressing large asset chunk", err))?;
                remaining -= n as u64;
            }
            let mut extra = [0u8; 1];
            let extra_n = src.read(&mut extra).map_err(|err| {
                CompileError::io(format!("checking EOF on large asset '{}'", p.display()), err)
            })?;
            if extra_n > 0 {
                return Err(CompileError::InvalidConfig(format!(
                    "asset '{}' grew during streaming (expected {} bytes)",
                    p.display(),
                    plan.uncompressed_len
                )));
            }
        }
    }

    let mut tmp_writer = enc.finish()?;
    tmp_writer
        .flush()
        .map_err(|err| CompileError::io("flushing temporary compressed chunk file", err))?;
    let tmp_file = tmp_writer
        .into_inner()
        .map_err(|err| CompileError::io("finalizing temporary compressed chunk file", err.into_error()))?;
    let compressed_len = tmp_file
        .metadata()
        .map_err(|err| CompileError::io("reading temporary compressed chunk metadata", err))?
        .len();
    drop(tmp_file);

    let use_compressed =
        plan.policy == ChunkCompressPolicy::Force || compressed_len < plan.uncompressed_len;
    if !use_compressed {
        drop(tmp_guard);
        write_raw_chunk_streaming(asset, plan.uncompressed_len, writer)?;
        return (CHUNK_HEADER_SIZE as u64)
            .checked_add(plan.uncompressed_len)
            .ok_or_else(|| CompileError::Overflow("chunk size overflow".into()));
    }

    let hdr = ChunkHeader {
        uncompressed_len: plan.uncompressed_len,
        stored_len: compressed_len,
        compressed: true,
    }
    .to_le_bytes()?;
    writer
        .write_all(&hdr)
        .map_err(|err| CompileError::io("writing large compressed chunk header", err))?;

    let mut reader = File::open(tmp_guard.path())
        .map_err(|err| CompileError::io("re-opening temporary compressed chunk file", err))?;
    let mut remaining = compressed_len;
    let mut buf = [0u8; IO_BUF_LEN];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = reader
            .read(&mut buf[..want])
            .map_err(|err| CompileError::io("reading temporary compressed chunk file", err))?;
        if n == 0 {
            return Err(CompileError::InvalidConfig(
                "temporary compressed chunk truncated unexpectedly".into(),
            ));
        }
        writer
            .write_all(&buf[..n])
            .map_err(|err| CompileError::io("streaming compressed chunk payload", err))?;
        remaining -= n as u64;
    }
    drop(reader);
    drop(tmp_guard);

    (CHUNK_HEADER_SIZE as u64)
        .checked_add(compressed_len)
        .ok_or_else(|| CompileError::Overflow("chunk size overflow".into()))
}

fn encode_single_chunk(
    assets: &[DatablockAsset],
    plan: &UniqueAssetPlan,
) -> Result<Vec<u8>, CompileError> {
    let asset = &assets[plan.source_asset_idx];
    let encoded = match &asset.source {
        DatablockSource::Bytes(b) => {
            compress_chunk_with_policy(b, &plan.compress_opts, plan.policy)?
        }
        DatablockSource::FilePath(p) => {
            let raw = CompileError::read_file_bytes("datablock asset", p)?;
            if raw.len() as u64 != plan.uncompressed_len {
                return Err(CompileError::InvalidConfig(format!(
                    "asset '{}' changed size during build (expected {}, got {})",
                    p.display(),
                    plan.uncompressed_len,
                    raw.len()
                )));
            }
            compress_chunk_with_policy(&raw, &plan.compress_opts, plan.policy)?
        }
    };
    Ok(encoded)
}

fn compress_chunk_batch_parallel(
    assets: &[DatablockAsset],
    batch: &[UniqueAssetPlan],
    max_threads: Option<usize>,
) -> Result<Vec<Vec<u8>>, CompileError> {
    let workers = effective_worker_count(max_threads, batch.len());
    if workers <= 1 {
        let mut out = Vec::with_capacity(batch.len());
        for plan in batch {
            out.push(encode_single_chunk(assets, plan)?);
        }
        return Ok(out);
    }

    let chunk_size = batch.len().div_ceil(workers);
    let mut results: Vec<Result<Vec<Vec<u8>>, CompileError>> = Vec::new();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for slice in batch.chunks(chunk_size) {
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(slice.len());
                for plan in slice {
                    local.push(encode_single_chunk(assets, plan)?);
                }
                Ok(local)
            }));
        }
        for handle in handles {
            let res = handle.join().unwrap_or_else(|_| {
                Err(CompileError::InvalidConfig(
                    "worker thread panicked during non-solid chunk compression".into(),
                ))
            });
            results.push(res);
        }
    });

    let mut out = Vec::with_capacity(batch.len());
    for group in results {
        out.extend(group?);
    }
    Ok(out)
}

/// Single-pass writer wrapper forwarding bytes to `inner` while computing `body_sha256`,
/// streaming PE checksum contribution, and counting exact emitted body length.
struct Sha256CountingWriter<W> {
    inner: W,
    hasher: RustSha256,
    pe_checksum: StreamingPeChecksum,
    bytes_written: u64,
}

impl<W> Sha256CountingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: RustSha256::new(),
            pe_checksum: StreamingPeChecksum::new(u64::MAX),
            bytes_written: 0,
        }
    }

    #[inline]
    fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    fn finish(self) -> Result<(u64, [u8; 32], StreamingPeChecksum), CompileError> {
        Ok((self.bytes_written, self.hasher.finalize()?, self.pe_checksum))
    }
}

impl<W: Write> Write for Sha256CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 {
            self.hasher
                .update(&buf[..n])
                .map_err(|e| io::Error::other(e.to_string()))?;
            self.pe_checksum.update(&buf[..n]);
            self.bytes_written += n as u64;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
