//! Datablock packing, `ReserveFile` ordering, per-asset compression/dedup overrides,
//! size-prefiltered parallel SHA-256 + non-solid chunk compression, cross-policy
//! deduplication (`SetDatablockOptimize`), and solid / non-solid payload assembly.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::compress::{
    compress_chunk_with_policy, parse_chunk_header, ChunkCompressPolicy, CompressOptions,
    CompressionMethod, SolidStreamWriter,
};
use crate::ir::{CompressMode, DatablockAsset, DatablockRef, DatablockSource, InstallerConfig};
use sha2::{Digest, Sha256};

use crate::compiler::checked_u31;
use crate::compiler::error::CompileError;

/// Entry stored in the datablock deduplication index (grouped by `(compressed, payload_len)`).
#[derive(Debug, Clone)]
struct StoredChunkEntry {
    /// Byte offset of `[u32_le prefix][payload]` inside `DatablockPacker::buffer`.
    offset: u32,
    /// Cached SHA-256 of the stored payload bytes (`buffer[offset + 4 .. offset + 4 + payload_len]`).
    /// Computed lazily on the first `(compressed, payload_len)` size collision if not already known.
    hash: Option<[u8; 32]>,
}

/// Per-asset resolved packing parameters during a batch pack operation.
#[derive(Debug, Clone, Copy)]
struct AssetPackSpec {
    raw_size: u64,
    policy: ChunkCompressPolicy,
    level: u32,
    optimize: bool,
}

/// Result of encoding a single non-solid asset chunk on a worker thread.
struct EncodedAsset {
    raw_len: u64,
    chunk: Vec<u8>,
}

type HashJobResult = (usize, Result<[u8; 32], CompileError>);
type EncodeJobResult = (usize, Result<EncodedAsset, CompileError>);

/// Packed datablock stream and lookup table for every [`DatablockRef`].
#[derive(Debug)]
pub(crate) struct DatablockPacker {
    /// Base compression options preserving `config.compression` (so per-asset `Auto`/`Force`
    /// overrides still compress with `config.compression` even when global `compress_mode == Off`).
    compress_opts: CompressOptions,
    solid: bool,
    default_compress_mode: CompressMode,
    default_policy: ChunkCompressPolicy,
    optimize: bool,
    /// Encoded datablock stream:
    /// - Non-solid: concatenated `[u32_le chunk_hdr][payload]` chunks
    /// - Solid: concatenated `[u32_le uncompressed_len][raw_bytes]` entries
    buffer: Vec<u8>,
    /// Stored-chunk deduplication map keyed by `(is_compressed, payload_len)`.
    ///
    /// Comparing actual stored chunk payloads matches NSIS `CEXEBuild::datablock_optimize`
    /// (`ref/nsis/Source/build.cpp:751-805`): chunks that store identical wire bytes (e.g., an
    /// `Off` chunk vs an incompressible `Auto` chunk that fell back to raw storage, or an `Auto`
    /// compressed chunk vs a `Force` compressed chunk with identical compressed bytes) deduplicate
    /// cleanly across policies, while size-prefiltering skips SHA-256 on unique lengths.
    dedup_by_size: HashMap<(bool, usize), Vec<StoredChunkEntry>>,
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
    /// Create a packer for a subset of assets (e.g., installer-referenced assets or
    /// uninstaller-referenced assets), placing `reserve: true` assets first in exact deterministic
    /// canonical order (`reserve` ascending `idx`, then non-`reserve` ascending `idx`).
    pub(crate) fn pack_selected_assets(
        config: &InstallerConfig,
        assets: &[DatablockAsset],
        selected: &[bool],
        max_threads: Option<usize>,
    ) -> Result<Self, CompileError> {
        let mut packer = Self::new(config, assets.len());

        // Canonical order: `reserve: true` assets first, then regular assets, preserving original index.
        let mut ordered_indices: Vec<usize> = Vec::with_capacity(assets.len());
        for (idx, asset) in assets.iter().enumerate() {
            if selected.get(idx).copied().unwrap_or(false) && asset.reserve {
                ordered_indices.push(idx);
            }
        }
        for (idx, asset) in assets.iter().enumerate() {
            if selected.get(idx).copied().unwrap_or(false) && !asset.reserve {
                ordered_indices.push(idx);
            }
        }

        if ordered_indices.is_empty() {
            return Ok(packer);
        }

        let worker_cap = resolve_worker_count(max_threads);
        let m = ordered_indices.len();

        // Phase 1: Resolve per-asset policies/levels/sizes and count raw-size frequencies
        // for size-prefiltering before SHA-256 hashing.
        let mut specs: Vec<AssetPackSpec> = Vec::with_capacity(m);
        let mut raw_size_counts: HashMap<u64, usize> = HashMap::with_capacity(m);
        let mut any_optimize = false;

        for &idx in &ordered_indices {
            let asset = &assets[idx];
            let raw_size = probe_asset_size(asset)?;
            let eff_mode = asset.effective_compress_mode(packer.default_compress_mode);
            let policy = compress_mode_to_policy(eff_mode);
            let level = asset.effective_compress_level(packer.compress_opts.level);
            let optimize = asset.effective_datablock_optimize(packer.optimize);
            any_optimize |= optimize;
            *raw_size_counts.entry(raw_size).or_insert(0) += 1;
            specs.push(AssetPackSpec {
                raw_size,
                policy,
                level,
                optimize,
            });
        }

        // Phase 2: Size-prefiltered parallel SHA-256 only for assets whose raw size appears >= 2 times.
        let mut raw_hashes: Vec<Option<[u8; 32]>> = vec![None; m];
        if any_optimize {
            let hash_jobs: Vec<usize> = (0..m)
                .filter(|&pos| raw_size_counts.get(&specs[pos].raw_size).copied().unwrap_or(0) >= 2)
                .collect();

            if hash_jobs.len() >= 2 && worker_cap > 1 {
                let n_workers = worker_cap.min(hash_jobs.len());
                let next_job = AtomicUsize::new(0);
                let worker_outputs: Vec<Vec<HashJobResult>> = std::thread::scope(|s| {
                        let handles: Vec<_> = (0..n_workers)
                            .map(|_| {
                                let next_job = &next_job;
                                let hash_jobs = &hash_jobs;
                                let ordered_indices = &ordered_indices;
                                s.spawn(move || {
                                    let mut local = Vec::new();
                                    loop {
                                        let j = next_job.fetch_add(1, Ordering::Relaxed);
                                        if j >= hash_jobs.len() {
                                            break;
                                        }
                                        let pos = hash_jobs[j];
                                        let asset = &assets[ordered_indices[pos]];
                                        local.push((pos, sha256_asset(asset)));
                                    }
                                    local
                                })
                            })
                            .collect();
                        handles
                            .into_iter()
                            .map(|h| h.join().expect("datablock hash worker panicked"))
                            .collect()
                    });

                let mut slot_results: Vec<Option<Result<[u8; 32], CompileError>>> =
                    (0..m).map(|_| None).collect();
                for batch in worker_outputs {
                    for (pos, res) in batch {
                        slot_results[pos] = Some(res);
                    }
                }
                for (pos, res_opt) in slot_results.into_iter().enumerate() {
                    if let Some(res) = res_opt {
                        raw_hashes[pos] = Some(res?);
                    }
                }
            } else {
                for pos in hash_jobs {
                    let asset = &assets[ordered_indices[pos]];
                    raw_hashes[pos] = Some(sha256_asset(asset)?);
                }
            }
        }

        // Phase 3: Early exact-duplicate detection in canonical order so identical assets with
        // identical effective `(policy, level)` avoid redundant compression completely.
        let mut first_exact: HashMap<([u8; 32], u8, u32), usize> = HashMap::new();
        let mut early_dup_of: Vec<Option<usize>> = vec![None; m];

        for pos in 0..m {
            let Some(digest) = raw_hashes[pos] else {
                continue;
            };
            let spec = specs[pos];
            let exact_key = if packer.solid
                || packer.compress_opts.method == CompressionMethod::None
                || spec.policy == ChunkCompressPolicy::Off
            {
                (digest, 0u8, 0u32)
            } else {
                (digest, policy_discriminant(spec.policy), spec.level)
            };

            if spec.optimize {
                if let Some(&first_pos) = first_exact.get(&exact_key) {
                    early_dup_of[pos] = Some(first_pos);
                    continue;
                }
            }
            first_exact.entry(exact_key).or_insert(pos);
        }

        // Phase 4: Pack entries (streaming raw entries in solid mode; windowed parallel chunk
        // compression + deterministic sequential canonical assembly in non-solid mode).
        if packer.solid {
            for pos in 0..m {
                let idx = ordered_indices[pos];
                if let Some(first_pos) = early_dup_of[pos] {
                    let first_idx = ordered_indices[first_pos];
                    packer.asset_offsets[idx] = packer.asset_offsets[first_idx];
                    packer.asset_sizes[idx] = packer.asset_sizes[first_idx];
                    packer.deduplicated_count += 1;
                    continue;
                }
                let raw = load_asset_bytes(&assets[idx])?;
                let raw_len = raw.len() as u64;
                let offset = packer.append_solid_entry(&raw, raw_hashes[pos], specs[pos].optimize, true)?;
                packer.asset_offsets[idx] = Some(offset);
                packer.asset_sizes[idx] = raw_len;
            }
            return Ok(packer);
        }

        // Non-solid mode: compress in bounded windows across `std::thread::scope`, then assemble
        // each window sequentially in exact canonical order into `packer.buffer`.
        let window_size = (worker_cap * 4).max(32);
        let base_opts = packer.compress_opts;

        let mut w_start = 0usize;
        while w_start < m {
            let w_end = (w_start + window_size).min(m);
            let w_len = w_end - w_start;

            let work: Vec<usize> = (w_start..w_end)
                .filter(|&pos| early_dup_of[pos].is_none())
                .collect();

            let mut encoded_window: Vec<Option<Result<EncodedAsset, CompileError>>> =
                (0..w_len).map(|_| None).collect();

            if work.len() >= 2 && worker_cap > 1 {
                let n_workers = worker_cap.min(work.len());
                let next_job = AtomicUsize::new(0);
                let worker_outputs: Vec<Vec<EncodeJobResult>> = std::thread::scope(|s| {
                        let handles: Vec<_> = (0..n_workers)
                            .map(|_| {
                                let next_job = &next_job;
                                let work = &work;
                                let ordered_indices = &ordered_indices;
                                let specs = &specs;
                                s.spawn(move || {
                                    let mut local = Vec::new();
                                    loop {
                                        let j = next_job.fetch_add(1, Ordering::Relaxed);
                                        if j >= work.len() {
                                            break;
                                        }
                                        let pos = work[j];
                                        let asset = &assets[ordered_indices[pos]];
                                        let spec = specs[pos];
                                        let res = encode_non_solid_asset(asset, base_opts, spec);
                                        local.push((pos, res));
                                    }
                                    local
                                })
                            })
                            .collect();
                        handles
                            .into_iter()
                            .map(|h| h.join().expect("datablock compress worker panicked"))
                            .collect()
                    });

                for batch in worker_outputs {
                    for (pos, res) in batch {
                        encoded_window[pos - w_start] = Some(res);
                    }
                }
            } else {
                for pos in work {
                    let asset = &assets[ordered_indices[pos]];
                    let spec = specs[pos];
                    encoded_window[pos - w_start] = Some(encode_non_solid_asset(asset, base_opts, spec));
                }
            }

            // Strictly sequential assembly in canonical order (`w_start..w_end`) guarantees
            // byte-for-byte determinism regardless of worker thread count or scheduling.
            for pos in w_start..w_end {
                let idx = ordered_indices[pos];
                if let Some(first_pos) = early_dup_of[pos] {
                    let first_idx = ordered_indices[first_pos];
                    packer.asset_offsets[idx] = packer.asset_offsets[first_idx];
                    packer.asset_sizes[idx] = packer.asset_sizes[first_idx];
                    packer.deduplicated_count += 1;
                    continue;
                }

                let EncodedAsset { raw_len, chunk } = encoded_window[pos - w_start]
                    .take()
                    .expect("non-duplicate asset must have encoded chunk")?;
                let hdr = parse_chunk_header(&chunk)?;
                let payload_len = hdr.len as usize;
                let known_hash = if hdr.compressed {
                    None
                } else {
                    raw_hashes[pos]
                };
                let offset = packer.append_framed_chunk(
                    &chunk,
                    hdr.compressed,
                    payload_len,
                    known_hash,
                    specs[pos].optimize,
                    true,
                )?;
                packer.asset_offsets[idx] = Some(offset);
                packer.asset_sizes[idx] = raw_len;
            }

            w_start = w_end;
        }

        Ok(packer)
    }

    /// Create an empty packer configured from `config`.
    pub(crate) fn new(config: &InstallerConfig, asset_capacity: usize) -> Self {
        let compress_opts = CompressOptions {
            method: config.compression,
            level: config.compress_level,
            dict_size: config.dict_size_mb.saturating_mul(1024 * 1024),
        };
        let default_policy = compress_mode_to_policy(config.compress_mode);
        Self {
            compress_opts,
            solid: config.solid,
            default_compress_mode: config.compress_mode,
            default_policy,
            optimize: config.datablock_optimize,
            buffer: Vec::new(),
            dedup_by_size: HashMap::new(),
            asset_offsets: vec![None; asset_capacity],
            asset_sizes: vec![0; asset_capacity],
            unique_chunks: 0,
            deduplicated_count: 0,
        }
    }

    /// Append an inline binary chunk (e.g., `WriteRegBin` / `WriteRegMultiStr` / `WriteRegNone`
    /// with `RegBinaryData::Inline`), participating in `datablock_optimize` deduplication.
    pub(crate) fn append_inline_bytes(&mut self, data: &[u8]) -> Result<u32, CompileError> {
        self.append_entry_with_policy(data, self.default_policy, self.optimize, true)
    }

    /// Append a chunk WITHOUT deduplication using the packer's default policy (required for
    /// sequential uninstaller chunks `unicon_data` immediately followed by `udata`, and for
    /// standalone finalized uninstaller `.exe` payloads).
    pub(crate) fn append_uninstaller_chunk(&mut self, data: &[u8]) -> Result<u32, CompileError> {
        self.append_uninstaller_chunk_with_policy(data, self.default_policy)
    }

    /// Append a chunk WITHOUT deduplication using an explicit [`ChunkCompressPolicy`].
    pub(crate) fn append_uninstaller_chunk_with_policy(
        &mut self,
        data: &[u8],
        policy: ChunkCompressPolicy,
    ) -> Result<u32, CompileError> {
        self.append_entry_with_policy(data, policy, false, false)
    }

    fn append_entry_with_policy(
        &mut self,
        data: &[u8],
        policy: ChunkCompressPolicy,
        allow_dedup: bool,
        record_in_dedup: bool,
    ) -> Result<u32, CompileError> {
        if self.solid {
            self.append_solid_entry(data, None, allow_dedup, record_in_dedup)
        } else {
            let chunk = compress_chunk_with_policy(data, &self.compress_opts, policy)?;
            let hdr = parse_chunk_header(&chunk)?;
            self.append_framed_chunk(
                &chunk,
                hdr.compressed,
                hdr.len as usize,
                None,
                allow_dedup,
                record_in_dedup,
            )
        }
    }

    fn append_solid_entry(
        &mut self,
        data: &[u8],
        known_hash: Option<[u8; 32]>,
        allow_dedup: bool,
        record_in_dedup: bool,
    ) -> Result<u32, CompileError> {
        let len_u32 = checked_u31(data.len(), "solid datablock entry size")?;
        let key = (false, data.len());
        let mut computed_hash = known_hash;

        if allow_dedup {
            if let Some(existing_offset) =
                self.find_matching_chunk(key, data, &mut computed_hash)
            {
                self.deduplicated_count += 1;
                return Ok(existing_offset);
            }
        }

        let offset = checked_u31(self.buffer.len(), "datablock offset")?;
        let new_len = self
            .buffer
            .len()
            .checked_add(4)
            .and_then(|n| n.checked_add(data.len()))
            .ok_or_else(|| CompileError::Overflow("solid datablock length overflow".into()))?;
        checked_u31(new_len, "solid datablock length")?;
        self.buffer.extend_from_slice(&len_u32.to_le_bytes());
        self.buffer.extend_from_slice(data);
        self.unique_chunks += 1;

        if record_in_dedup {
            self.dedup_by_size
                .entry(key)
                .or_default()
                .push(StoredChunkEntry {
                    offset,
                    hash: computed_hash,
                });
        }

        Ok(offset)
    }

    fn append_framed_chunk(
        &mut self,
        chunk: &[u8],
        compressed: bool,
        payload_len: usize,
        known_hash: Option<[u8; 32]>,
        allow_dedup: bool,
        record_in_dedup: bool,
    ) -> Result<u32, CompileError> {
        debug_assert_eq!(chunk.len(), 4 + payload_len);
        let payload = &chunk[4..];
        let key = (compressed, payload_len);
        let mut computed_hash = known_hash;

        if allow_dedup {
            if let Some(existing_offset) =
                self.find_matching_chunk(key, payload, &mut computed_hash)
            {
                self.deduplicated_count += 1;
                return Ok(existing_offset);
            }
        }

        let offset = checked_u31(self.buffer.len(), "datablock offset")?;
        let new_len = self
            .buffer
            .len()
            .checked_add(chunk.len())
            .ok_or_else(|| CompileError::Overflow("non-solid datablock length overflow".into()))?;
        checked_u31(new_len, "non-solid datablock length")?;
        self.buffer.extend_from_slice(chunk);
        self.unique_chunks += 1;

        if record_in_dedup {
            self.dedup_by_size
                .entry(key)
                .or_default()
                .push(StoredChunkEntry {
                    offset,
                    hash: computed_hash,
                });
        }

        Ok(offset)
    }

    fn find_matching_chunk(
        &mut self,
        key: (bool, usize),
        candidate_payload: &[u8],
        candidate_hash: &mut Option<[u8; 32]>,
    ) -> Option<u32> {
        let bucket = self.dedup_by_size.get_mut(&key)?;
        if bucket.is_empty() {
            return None;
        }
        let cand_digest = *candidate_hash.get_or_insert_with(|| Sha256::digest(candidate_payload).into());
        let payload_len = key.1;
        for entry in bucket.iter_mut() {
            let entry_digest = *entry.hash.get_or_insert_with(|| {
                let start = entry.offset as usize + 4;
                let end = start + payload_len;
                Sha256::digest(&self.buffer[start..end]).into()
            });
            if entry_digest == cand_digest {
                return Some(entry.offset);
            }
        }
        None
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

    /// Base compression options (`method`, default `level`, `dict_size`).
    #[inline]
    pub(crate) fn compress_opts(&self) -> CompressOptions {
        self.compress_opts
    }

    /// Global default non-solid chunk compression policy.
    #[inline]
    pub(crate) fn default_policy(&self) -> ChunkCompressPolicy {
        self.default_policy
    }

    /// Borrow the packed datablock bytes (`[chunk0][chunk1]...` in non-solid mode or
    /// `[len0][raw0]...` in solid mode).
    #[inline]
    pub(crate) fn datablock_bytes(&self) -> &[u8] {
        &self.buffer
    }

    /// Length of the packed datablock bytes.
    #[inline]
    pub(crate) fn datablock_len(&self) -> usize {
        self.buffer.len()
    }

    /// Compress the non-solid NSIS header block using the packer's effective header policy.
    pub(crate) fn compress_header(
        &self,
        uncompressed_header: &[u8],
    ) -> Result<Vec<u8>, CompileError> {
        let header_policy = if self.compress_opts.method == CompressionMethod::None {
            ChunkCompressPolicy::Off
        } else {
            self.default_policy
        };
        Ok(compress_chunk_with_policy(
            uncompressed_header,
            &self.compress_opts,
            header_policy,
        )?)
    }

    /// Assemble the complete post-`FirstHeader` compressed payload (`header + datablock`) in
    /// memory, excluding `FirstHeader` and trailing CRC32 (used for uninstaller payloads).
    pub(crate) fn build_payload(&self, uncompressed_header: &[u8]) -> Result<Vec<u8>, CompileError> {
        if self.solid {
            let total_uncompressed = 4usize
                .checked_add(uncompressed_header.len())
                .and_then(|n| n.checked_add(self.buffer.len()))
                .ok_or_else(|| {
                    CompileError::Overflow("solid stream uncompressed length overflow".into())
                })?;
            checked_u31(total_uncompressed, "solid stream uncompressed length")?;
            let mut writer = SolidStreamWriter::with_size_hint(
                Vec::new(),
                self.compress_opts,
                Some(total_uncompressed as u64),
            )?;
            writer.write_header(uncompressed_header)?;
            writer
                .write_all(&self.buffer)
                .map_err(|e| CompileError::io("writing solid datablock stream", e))?;
            let compressed = writer.finish()?;
            checked_u31(compressed.len(), "solid compressed payload length")?;
            Ok(compressed)
        } else {
            let compressed_header = self.compress_header(uncompressed_header)?;
            let total_len = compressed_header
                .len()
                .checked_add(self.buffer.len())
                .ok_or_else(|| {
                    CompileError::Overflow("non-solid payload length overflow".into())
                })?;
            checked_u31(total_len, "non-solid payload length")?;
            let mut out = Vec::with_capacity(total_len);
            out.extend_from_slice(&compressed_header);
            out.extend_from_slice(&self.buffer);
            Ok(out)
        }
    }
}

#[inline]
const fn compress_mode_to_policy(mode: CompressMode) -> ChunkCompressPolicy {
    match mode {
        CompressMode::Auto => ChunkCompressPolicy::Auto,
        CompressMode::Force => ChunkCompressPolicy::Force,
        CompressMode::Off => ChunkCompressPolicy::Off,
    }
}

#[inline]
const fn policy_discriminant(policy: ChunkCompressPolicy) -> u8 {
    match policy {
        ChunkCompressPolicy::Off => 0,
        ChunkCompressPolicy::Auto => 1,
        ChunkCompressPolicy::Force => 2,
    }
}

fn resolve_worker_count(max_threads: Option<usize>) -> usize {
    let hw = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(1);
    match max_threads {
        Some(n) => n.clamp(1, hw),
        None => hw,
    }
}

fn probe_asset_size(asset: &DatablockAsset) -> Result<u64, CompileError> {
    match &asset.source {
        DatablockSource::Bytes(bytes) => Ok(bytes.len() as u64),
        DatablockSource::FilePath(path) => match std::fs::metadata(path) {
            Ok(meta) => Ok(meta.len()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(CompileError::MissingResourceFile {
                    kind: "datablock asset",
                    path: path.clone(),
                })
            }
            Err(err) => Err(CompileError::io(
                format!("stat datablock asset '{}'", path.display()),
                err,
            )),
        },
    }
}

/// Stream-hash a [`DatablockAsset`] with SHA-256 without retaining file contents in memory.
fn sha256_asset(asset: &DatablockAsset) -> Result<[u8; 32], CompileError> {
    match &asset.source {
        DatablockSource::Bytes(bytes) => Ok(Sha256::digest(bytes).into()),
        DatablockSource::FilePath(path) => {
            let mut file = match File::open(path) {
                Ok(f) => f,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Err(CompileError::MissingResourceFile {
                        kind: "datablock asset",
                        path: path.clone(),
                    });
                }
                Err(err) => {
                    return Err(CompileError::io(
                        format!("opening datablock asset '{}' for hashing", path.display()),
                        err,
                    ));
                }
            };
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 16 * 1024];
            loop {
                let n = file.read(&mut buf).map_err(|err| {
                    CompileError::io(
                        format!("reading datablock asset '{}' for hashing", path.display()),
                        err,
                    )
                })?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            Ok(hasher.finalize().into())
        }
    }
}

fn encode_non_solid_asset(
    asset: &DatablockAsset,
    base_opts: CompressOptions,
    spec: AssetPackSpec,
) -> Result<EncodedAsset, CompileError> {
    let raw = load_asset_bytes(asset)?;
    let raw_len = raw.len() as u64;
    let opts = base_opts.with_level(spec.level);
    let chunk = compress_chunk_with_policy(&raw, &opts, spec.policy)?;
    Ok(EncodedAsset { raw_len, chunk })
}

/// Load raw bytes for a [`DatablockAsset`] (either inline memory or filesystem path).
pub(crate) fn load_asset_bytes(asset: &DatablockAsset) -> Result<Vec<u8>, CompileError> {
    match &asset.source {
        DatablockSource::Bytes(bytes) => Ok(bytes.clone()),
        DatablockSource::FilePath(path) => CompileError::read_file_bytes("datablock asset", path),
    }
}
