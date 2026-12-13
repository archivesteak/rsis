//! Comprehensive roundtrip, edge-case, wire-format, and error-handling tests for `rsis::compress`.

use std::io::{Cursor, Read, Write};

use rsis::compress::{
    bzip2, compress_chunk, compress_chunk_with_policy, compress_nsis_payload, compress_raw,
    decompress_chunk, decompress_nsis_payload, decompress_raw, lzma, parse_chunk_header,
    ChunkCompressPolicy, CompressError, CompressOptions, CompressionMethod, NonSolidReader,
    NonSolidWriter, NsisDecoder, NsisEncoder, SolidStreamReader, SolidStreamWriter,
    COMPRESSED_FLAG,
};

fn prng_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        // xorshift64*
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let val = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        out.push((val >> 56) as u8);
    }
    out
}

fn repetitive_bytes(len: usize) -> Vec<u8> {
    let pattern = b"NSIS-v3.12-compression-test-pattern-0123456789-ABCDEFGHIJKL\r\n";
    pattern.iter().copied().cycle().take(len).collect()
}

fn all_methods_fast_opts() -> Vec<CompressOptions> {
    vec![
        CompressOptions::none(),
        CompressOptions::zlib(6),
        CompressOptions::bzip2(9),
        // Use a modest 64 KiB dict in fast unit tests so many chunk roundtrips run briskly;
        // default 8 MiB dict is also explicitly tested below.
        CompressOptions::lzma(3, 64 * 1024),
    ]
}

#[test]
fn raw_roundtrip_all_methods_varied_inputs() {
    let mut rle_edge = Vec::new();
    rle_edge.extend(std::iter::repeat_n(b'A', 1));
    rle_edge.extend(std::iter::repeat_n(b'B', 2));
    rle_edge.extend(std::iter::repeat_n(b'C', 3));
    rle_edge.extend(std::iter::repeat_n(b'D', 4));
    rle_edge.extend(std::iter::repeat_n(b'E', 5));
    rle_edge.extend(std::iter::repeat_n(b'F', 255));
    rle_edge.extend(std::iter::repeat_n(b'G', 256));
    rle_edge.extend(std::iter::repeat_n(b'H', 600));
    rle_edge.extend(std::iter::repeat_n(b'Z', 4)); // trailing 4-byte run at exact end of block

    let inputs: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("single_zero", vec![0x00]),
        ("single_byte", vec![b'X']),
        ("two_same", vec![b'A', b'A']),
        ("three_same", vec![b'A', b'A', b'A']),
        ("four_same", vec![b'A', b'A', b'A', b'A']),
        ("small_text", b"Hello, NSIS v3.12 world!".to_vec()),
        ("rle_boundaries", rle_edge),
        ("all_byte_values", (0u8..=255).collect()),
        ("random_1k", prng_bytes(0xDEAD_BEEF, 1024)),
        ("random_20k", prng_bytes(0xCAFE_BABE, 20_000)),
        ("repetitive_25k", repetitive_bytes(25_000)),
        ("all_zeros_15k", vec![0u8; 15_000]),
    ];

    for opts in all_methods_fast_opts() {
        for (name, data) in &inputs {
            let compressed = compress_raw(data, &opts)
                .unwrap_or_else(|e| panic!("compress_raw failed for {:?}/{name}: {e}", opts.method));
            let decompressed = decompress_raw(&compressed, opts.method).unwrap_or_else(|e| {
                panic!("decompress_raw failed for {:?}/{name}: {e}", opts.method)
            });
            assert_eq!(
                &decompressed, data,
                "roundtrip mismatch for {:?}/{name}",
                opts.method
            );
        }
    }
}

#[test]
fn lzma_default_8mib_dict_roundtrip_and_wire_header() {
    let opts = CompressOptions::new(CompressionMethod::Lzma);
    assert_eq!(opts.level, 9);
    assert_eq!(opts.dict_size, 1 << 23);

    let data = repetitive_bytes(8192);

    // 1. Streaming `LzmaStreamWriter::new` (unknown length) keeps the full 8 MiB dict in wire header.
    let mut writer = lzma::LzmaStreamWriter::new(Vec::new(), opts.level, opts.dict_size)
        .expect("lzma stream writer");
    writer.write_all(&data).expect("lzma stream write");
    let streamed = writer.finish().expect("lzma stream finish");
    assert!(streamed.len() >= 10);
    // Exact NSIS 5-byte LZMA header: [0x5D (lc=3,lp=0,pb=2), 8MiB LE32]
    assert_eq!(streamed[0], 0x5D);
    assert_eq!(&streamed[1..5], &(1u32 << 23).to_le_bytes());
    // Byte 5 is the RangeCoder initial zero byte (NO 8-byte uncompressed size field!)
    assert_eq!(streamed[5], 0x00);

    let (props, dict_size) = lzma::parse_nsis_lzma_header(streamed[..5].try_into().unwrap())
        .expect("parse header");
    assert_eq!(props, 0x5D);
    assert_eq!(dict_size, 1 << 23);
    assert_eq!(
        decompress_raw(&streamed, CompressionMethod::Lzma).expect("lzma stream decompress"),
        data
    );

    // 2. One-shot `compress_raw` / `lzma::compress` clamps dict_size to next power of two (8192)
    //    so small chunks do not allocate full 8 MiB Bt4 tables while preserving power-of-two header.
    let compressed = compress_raw(&data, &opts).expect("lzma compress");
    assert!(compressed.len() >= 10);
    assert_eq!(compressed[0], 0x5D);
    assert_eq!(&compressed[1..5], &8192u32.to_le_bytes());
    assert_eq!(compressed[5], 0x00);
    let decompressed = decompress_raw(&compressed, CompressionMethod::Lzma).expect("lzma decompress");
    assert_eq!(decompressed, data);
}

#[test]
fn bzip2_nsis_wire_markers_and_multiblock_continuity() {
    // Empty NSIS BZip2 stream is strictly a single 0x17 byte (no "BZh" header, no CRCs).
    let empty_bz = bzip2::compress(&[], 9).expect("empty bzip2");
    assert_eq!(empty_bz, vec![bzip2::EOS_MARKER]);
    assert_eq!(bzip2::decompress(&empty_bz).expect("empty bzip2 decode"), Vec::<u8>::new());

    // Non-empty NSIS BZip2 stream begins immediately with 0x31 (not "BZh").
    let sample = b"NSIS custom BZip2 framing verification".repeat(20);
    let sample_bz = bzip2::compress(&sample, 9).expect("sample bzip2");
    assert_eq!(sample_bz[0], bzip2::BLOCK_MARKER);
    assert_ne!(&sample_bz[..3], b"BZh");
    assert_eq!(bzip2::decompress(&sample_bz).expect("decode sample"), sample);

    // Multi-block stream using level 1 (block_max = 99_981): 230 KiB random + repetitive spans 3 blocks
    // with non-byte-aligned block transitions!
    let mut multi = Vec::with_capacity(230_000);
    multi.extend_from_slice(&prng_bytes(0x1122_3344_5566_7788, 120_000));
    multi.extend_from_slice(&repetitive_bytes(60_000));
    multi.extend_from_slice(&prng_bytes(0x8877_6655_4433_2211, 50_000));

    let multi_bz = bzip2::compress(&multi, 1).expect("multiblock bzip2 compress");
    // Stream through Bzip2Reader with tiny 13-byte reads to exercise incremental output draining.
    let mut reader = bzip2::Bzip2Reader::new(Cursor::new(&multi_bz));
    let mut decoded = Vec::new();
    let mut chunk = [0u8; 13];
    loop {
        let n = reader.read(&mut chunk).expect("incremental bzip2 read");
        if n == 0 {
            break;
        }
        decoded.extend_from_slice(&chunk[..n]);
    }
    assert_eq!(decoded, multi);
}

#[test]
fn zlib_raw_deflate_has_no_zlib_header_or_adler32() {
    let data = repetitive_bytes(4096);
    let raw = compress_raw(&data, &CompressOptions::zlib(9)).expect("zlib raw compress");
    // Standard zlib-wrapped stream begins with 0x78 0xDA (level 9). Raw deflate must NOT.
    assert_ne!(&raw[..2], &[0x78, 0xDA]);
    assert_ne!(&raw[..2], &[0x78, 0x9C]);

    let decoded = decompress_raw(&raw, CompressionMethod::Zlib).expect("zlib raw decompress");
    assert_eq!(decoded, data);
}

#[test]
fn chunk_framing_auto_vs_force_vs_off() {
    let random = prng_bytes(0x9988_7766, 2048);
    let repetitive = repetitive_bytes(2048);

    for opts in all_methods_fast_opts() {
        // Repetitive data compresses cleanly in Auto mode (except None).
        let enc_rep = compress_chunk(&repetitive, &opts).expect("compress_chunk rep");
        let hdr_rep = parse_chunk_header(&enc_rep).expect("parse header");
        if opts.method == CompressionMethod::None {
            assert!(!hdr_rep.compressed);
            assert_eq!(hdr_rep.len as usize, repetitive.len());
        } else {
            assert!(hdr_rep.compressed, "{:?} should compress repetitive data", opts.method);
            assert!((hdr_rep.len as usize) < repetitive.len());
        }
        assert_eq!(
            decompress_chunk(&enc_rep, opts.method).expect("decompress rep"),
            repetitive
        );

        // Incompressible random data falls back to uncompressed (bit 31 = 0) in Auto mode!
        let enc_rnd_auto = compress_chunk(&random, &opts).expect("compress_chunk rnd auto");
        let hdr_rnd_auto = parse_chunk_header(&enc_rnd_auto).expect("parse rnd auto header");
        assert!(
            !hdr_rnd_auto.compressed,
            "Auto mode must store incompressible data raw for {:?}",
            opts.method
        );
        assert_eq!(hdr_rnd_auto.len as usize, random.len());
        assert_eq!(
            decompress_chunk(&enc_rnd_auto, opts.method).expect("decompress rnd auto"),
            random
        );

        // Force mode compresses even random data when method != None.
        let enc_rnd_force =
            compress_chunk_with_policy(&random, &opts, ChunkCompressPolicy::Force)
                .expect("compress_chunk rnd force");
        let hdr_rnd_force = parse_chunk_header(&enc_rnd_force).expect("parse rnd force header");
        assert_eq!(hdr_rnd_force.compressed, opts.method != CompressionMethod::None);
        assert_eq!(
            decompress_chunk(&enc_rnd_force, opts.method).expect("decompress rnd force"),
            random
        );

        // Off mode always stores uncompressed.
        let enc_off = compress_chunk_with_policy(&repetitive, &opts, ChunkCompressPolicy::Off)
            .expect("compress_chunk off");
        let hdr_off = parse_chunk_header(&enc_off).expect("parse off header");
        assert!(!hdr_off.compressed);
        assert_eq!(
            decompress_chunk(&enc_off, opts.method).expect("decompress off"),
            repetitive
        );
    }
}

#[test]
fn non_solid_writer_reader_sequential_and_random_access() {
    let header = repetitive_bytes(3500);
    let entries: Vec<Vec<u8>> = vec![
        vec![],
        b"tiny".to_vec(),
        prng_bytes(0xABCD_1234, 4096),
        repetitive_bytes(16_384),
    ];

    for opts in all_methods_fast_opts() {
        let mut writer = NonSolidWriter::new(Vec::new(), opts);
        let hdr_encoded_len = writer.write_header(&header).expect("write_header");
        assert_eq!(writer.datablock_offset(), hdr_encoded_len as u64);

        let mut offsets = Vec::new();
        for entry in &entries {
            offsets.push(writer.write_entry(entry).expect("write_entry"));
        }
        let buf = writer.finish().expect("finish");

        // Sequential read via NonSolidReader.
        let mut reader = NonSolidReader::new(Cursor::new(&buf), opts.method);
        assert_eq!(reader.read_chunk_required().expect("read header"), header);
        for entry in &entries {
            assert_eq!(reader.read_chunk().expect("read entry").as_deref(), Some(entry.as_slice()));
        }
        assert_eq!(reader.read_chunk().expect("eof"), None);

        // Random-access read via read_chunk_at using datablock-relative offsets.
        let db_start = hdr_encoded_len as u64;
        for (idx, (&rel_off, expected)) in offsets.iter().zip(entries.iter()).enumerate().rev() {
            let got = reader
                .read_chunk_at(db_start + rel_off)
                .unwrap_or_else(|e| panic!("read_chunk_at failed for {:?} entry {idx}: {e}", opts.method));
            assert_eq!(&got, expected);
        }

        // High-level decompress_nsis_payload.
        let payload = decompress_nsis_payload(&buf, opts.method, false).expect("decompress_nsis_payload");
        assert_eq!(payload.header, header);
        assert_eq!(payload.entries.len(), entries.len());
        for (&rel_off, expected) in offsets.iter().zip(entries.iter()) {
            assert_eq!(payload.entry_at(rel_off as u32), Some(expected.as_slice()));
        }
    }
}

#[test]
fn solid_stream_writer_reader_and_nsis_payload() {
    let header = repetitive_bytes(4096);
    let entries: Vec<Vec<u8>> = vec![
        vec![],
        b"first file content".to_vec(),
        prng_bytes(0x55AA_33CC, 4096),
        repetitive_bytes(18_000),
        b"last small file".to_vec(),
    ];

    for opts in all_methods_fast_opts() {
        let mut writer = SolidStreamWriter::new(Vec::new(), opts).expect("solid writer");
        writer.write_header(&header).expect("write_header");
        let mut offsets = Vec::new();
        for entry in &entries {
            offsets.push(writer.write_entry(entry).expect("write_entry"));
        }
        let encoded = writer.finish().expect("solid finish");

        // Read back via SolidStreamReader.
        let mut reader = SolidStreamReader::new(Cursor::new(&encoded), opts.method)
            .expect("solid reader");
        assert_eq!(reader.read_header().expect("read_header"), header);
        for entry in &entries {
            assert_eq!(reader.read_entry().expect("read_entry").as_deref(), Some(entry.as_slice()));
        }
        assert_eq!(reader.read_entry().expect("eof"), None);

        // High-level compress_nsis_payload + decompress_nsis_payload.
        let entry_slices: Vec<&[u8]> = entries.iter().map(|v| v.as_slice()).collect();
        let (encoded2, offsets2) =
            compress_nsis_payload(&header, &entry_slices, &opts, true).expect("compress_nsis_payload");
        assert_eq!(encoded2, encoded);
        assert_eq!(
            offsets2.iter().map(|&o| o as u64).collect::<Vec<_>>(),
            offsets
        );

        let decoded = decompress_nsis_payload(&encoded, opts.method, true)
            .expect("decompress_nsis_payload solid");
        assert_eq!(decoded.header, header);
        assert_eq!(decoded.entries.len(), entries.len());
        for (&off, expected) in offsets2.iter().zip(entries.iter()) {
            assert_eq!(decoded.entry_at(off), Some(expected.as_slice()));
        }
    }
}

#[test]
fn streaming_encoder_decoder_small_writes_and_reads() {
    let data = repetitive_bytes(12_345);
    for opts in all_methods_fast_opts() {
        let mut enc = NsisEncoder::new(Vec::new(), &opts).expect("encoder");
        for piece in data.chunks(137) {
            enc.write_all(piece).expect("write piece");
        }
        let encoded = enc.finish().expect("finish");

        let mut dec = NsisDecoder::new(Cursor::new(&encoded), opts.method).expect("decoder");
        let mut out = Vec::new();
        let mut buf = [0u8; 73];
        loop {
            let n = dec.read(&mut buf).expect("read piece");
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        assert_eq!(out, data);
    }
}

#[test]
fn error_handling_on_invalid_and_truncated_streams() {
    // Compressed chunk with CompressionMethod::None must fail.
    let mut fake_compressed = (4u32 | COMPRESSED_FLAG).to_le_bytes().to_vec();
    fake_compressed.extend_from_slice(b"1234");
    assert!(matches!(
        decompress_chunk(&fake_compressed, CompressionMethod::None),
        Err(CompressError::InvalidData(_))
    ));

    // Truncated chunk header / payload -> UnexpectedEof.
    assert!(matches!(
        decompress_chunk(&[1, 2], CompressionMethod::Zlib),
        Err(CompressError::UnexpectedEof)
    ));
    let mut trunc = 10u32.to_le_bytes().to_vec();
    trunc.extend_from_slice(b"short");
    assert!(matches!(
        decompress_chunk(&trunc, CompressionMethod::Zlib),
        Err(CompressError::UnexpectedEof)
    ));

    // Invalid BZip2 marker (e.g., standard "BZh9" stream rejected cleanly).
    assert!(matches!(
        bzip2::decompress(b"BZh91AY&SY"),
        Err(CompressError::InvalidData(_))
    ));
    // Truncated BZip2 stream.
    assert!(matches!(
        bzip2::decompress(&[]),
        Err(CompressError::UnexpectedEof)
    ));

    // Invalid LZMA header (props > 224 or dict_size == 0 or < 5 bytes).
    assert!(matches!(
        lzma::decompress(&[0x5D, 0, 0]),
        Err(CompressError::UnexpectedEof)
    ));
    assert!(matches!(
        lzma::decompress(&[225, 0, 0, 0x80, 0]),
        Err(CompressError::InvalidHeader(_))
    ));
    assert!(matches!(
        lzma::decompress(&[0x5D, 0, 0, 0, 0]),
        Err(CompressError::InvalidHeader(_))
    ));

    // Bit 31 set inside a solid stream entry length must error.
    let bad_solid_raw = (16u32 | COMPRESSED_FLAG).to_le_bytes();
    let mut sr = SolidStreamReader::new(&bad_solid_raw[..], CompressionMethod::None).unwrap();
    assert!(matches!(sr.read_entry(), Err(CompressError::InvalidData(_))));
}

#[test]
fn serde_roundtrip_types() {
    let opts = CompressOptions::lzma(7, 4 * 1024 * 1024);
    let repr = format!("{opts:?}");
    assert!(repr.contains("Lzma"));
    assert_eq!(CompressionMethod::Zlib.as_str(), "zlib");
    assert_eq!(CompressionMethod::Bzip2.as_str(), "bzip2");
    assert_eq!(CompressionMethod::Lzma.as_str(), "lzma");
    assert_eq!(CompressionMethod::None.as_str(), "none");
}

#[test]
fn rejects_31bit_signed_offset_and_payload_overflow() {
    // 1. NonSolidReader::read_chunk_at rejects offsets > i32::MAX (0x7FFF_FFFF).
    let mut reader = NonSolidReader::new(Cursor::new(&[][..]), CompressionMethod::None);
    assert!(matches!(
        reader.read_chunk_at(0x8000_0000),
        Err(CompressError::SizeOverflow(_))
    ));
    assert!(matches!(
        reader.read_chunk_at(u64::MAX),
        Err(CompressError::SizeOverflow(_))
    ));

    // 2. decompress_chunk rejects chunk whose framed length (4 + len) exceeds 0x7FFF_FFFF.
    let max_len_prefix = 0x7FFF_FFFFu32.to_le_bytes();
    assert!(matches!(
        decompress_chunk(&max_len_prefix, CompressionMethod::None),
        Err(CompressError::SizeOverflow(_))
    ));

    // 3. NonSolidReader::read_chunk rejects cumulative 31-bit payload overflow BEFORE allocating.
    let mut ns_overflow = Vec::new();
    ns_overflow.extend_from_slice(&4u32.to_le_bytes());
    ns_overflow.extend_from_slice(b"hdr!");
    ns_overflow.extend_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
    let mut ns_reader = NonSolidReader::new(Cursor::new(&ns_overflow), CompressionMethod::None);
    assert_eq!(ns_reader.read_chunk_required().unwrap(), b"hdr!");
    assert!(matches!(
        ns_reader.read_chunk(),
        Err(CompressError::SizeOverflow(_))
    ));

    // 4. SolidStreamReader::read_entry rejects cumulative 31-bit uncompressed overflow BEFORE allocating.
    let mut solid_overflow = Vec::new();
    solid_overflow.extend_from_slice(&4u32.to_le_bytes());
    solid_overflow.extend_from_slice(b"hdr!");
    solid_overflow.extend_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
    let mut sr = SolidStreamReader::new(Cursor::new(&solid_overflow), CompressionMethod::None)
        .expect("solid reader");
    assert_eq!(sr.read_header().unwrap(), b"hdr!");
    assert!(matches!(sr.read_entry(), Err(CompressError::SizeOverflow(_))));

    // 5. SolidStreamWriter rejects crossing 0x7FFF_FFFF on write_entry (fast with io::sink()).
    let one_mib = vec![0u8; 1 << 20];
    let mut sw = SolidStreamWriter::new(std::io::sink(), CompressOptions::none()).unwrap();
    sw.write_header(b"hdr").unwrap();
    let mut saw_overflow = false;
    for _ in 0..2050 {
        match sw.write_entry(&one_mib) {
            Ok(off) => assert!(off <= 0x7FFF_FFFF),
            Err(CompressError::SizeOverflow(_)) => {
                saw_overflow = true;
                break;
            }
            Err(other) => panic!("unexpected error: {other}"),
        }
    }
    assert!(
        saw_overflow,
        "SolidStreamWriter must reject crossing 31-bit NSIS limit"
    );
}

#[test]
fn lzma_max_encode_dict_size_cap_is_256_mib() {
    assert_eq!(lzma::MAX_ENCODE_DICT_SIZE, 256 * 1024 * 1024);
    assert!(matches!(
        lzma::compress(b"hello", 1, lzma::MAX_ENCODE_DICT_SIZE + 1),
        Err(CompressError::InvalidParameter(_))
    ));
    assert!(matches!(
        lzma::compress(b"hello", 1, 0),
        Err(CompressError::InvalidParameter(_))
    ));
}

#[test]
fn nsis_decoder_dynamic_dispatch_mut_dyn_read_all_methods() {
    let data = repetitive_bytes(10_000);
    for opts in all_methods_fast_opts() {
        let compressed = compress_raw(&data, &opts).expect("compress_raw");

        // Dynamic dispatch via `&mut dyn Read` avoids monomorphizing codecs in stub builds.
        let mut cursor = Cursor::new(compressed.as_slice());
        let dyn_reader: &mut dyn Read = &mut cursor;
        let mut decoder: NsisDecoder<&mut dyn Read> =
            NsisDecoder::new(dyn_reader, opts.method).expect("NsisDecoder<&mut dyn Read>");

        let mut decoded = Vec::new();
        let mut buf = [0u8; 257];
        loop {
            let n = decoder.read(&mut buf).expect("read from dyn decoder");
            if n == 0 {
                break;
            }
            decoded.extend_from_slice(&buf[..n]);
        }
        assert_eq!(decoded, data, "dyn Read mismatch for {:?}", opts.method);

        // Also verify SolidStreamReader<&mut dyn Read> with the same dynamic dispatch pattern.
        let mut sw = SolidStreamWriter::new(Vec::new(), opts).expect("solid writer");
        sw.write_header(b"header-bytes").unwrap();
        sw.write_entry(&data).unwrap();
        let solid_bytes = sw.finish().unwrap();

        let mut solid_cur = Cursor::new(solid_bytes.as_slice());
        let solid_dyn: &mut dyn Read = &mut solid_cur;
        let mut sr: SolidStreamReader<&mut dyn Read> =
            SolidStreamReader::new(solid_dyn, opts.method).expect("SolidStreamReader<&mut dyn Read>");
        assert_eq!(sr.read_header().unwrap(), b"header-bytes");
        assert_eq!(sr.read_entry().unwrap().as_deref(), Some(data.as_slice()));
        assert_eq!(sr.read_entry().unwrap(), None);
    }
}

#[test]
fn lzma_dict_clamping_size_hint_levels_and_decoder_cap() {
    let opts_8m = CompressOptions::lzma(9, 8 * 1024 * 1024);

    // 1. One-shot clamping across sizes: empty/small -> 4096, 4097 -> 8192, 20000 -> 32768.
    for (len, expected_dict) in [
        (0usize, 4096u32),
        (17, 4096),
        (4096, 4096),
        (4097, 8192),
        (20_000, 32_768),
    ] {
        let data = repetitive_bytes(len);
        let compressed = lzma::compress(&data, opts_8m.level, opts_8m.dict_size).unwrap();
        let (props, dict) = lzma::parse_nsis_lzma_header(compressed[..5].try_into().unwrap()).unwrap();
        assert_eq!(props, 0x5D);
        assert_eq!(dict, expected_dict, "unexpected clamped dict for len={len}");
        assert!(dict.is_power_of_two());
        assert_eq!(lzma::decompress(&compressed).unwrap(), data);
    }

    // Sub-4096 caller dict_size clamps safely to DICT_SIZE_MIN (4096) without panicking.
    let small_dict_comp = lzma::compress(b"hello world", 7, 1024).unwrap();
    let (_, small_dict) =
        lzma::parse_nsis_lzma_header(small_dict_comp[..5].try_into().unwrap()).unwrap();
    assert_eq!(small_dict, 4096);
    assert_eq!(lzma::decompress(&small_dict_comp).unwrap(), b"hello world");

    // 2. `LzmaStreamWriter::with_size_hint` clamps solid streams using expected_len hint.
    let payload = repetitive_bytes(12_000);
    let mut hinted =
        lzma::LzmaStreamWriter::with_size_hint(Vec::new(), &opts_8m, Some(payload.len() as u64))
            .expect("with_size_hint");
    hinted.write_all(&payload).unwrap();
    let hinted_bytes = hinted.finish().unwrap();
    let (_, hinted_dict) =
        lzma::parse_nsis_lzma_header(hinted_bytes[..5].try_into().unwrap()).unwrap();
    assert_eq!(hinted_dict, 16_384);
    assert_eq!(lzma::decompress(&hinted_bytes).unwrap(), payload);

    // SolidStreamWriter::with_size_hint end-to-end check.
    let mut solid_w = SolidStreamWriter::with_size_hint(Vec::new(), opts_8m, Some(20_000)).unwrap();
    solid_w.write_header(&payload[..2048]).unwrap();
    solid_w.write_entry(&payload).unwrap();
    let solid_bytes = solid_w.finish().unwrap();
    let (_, solid_dict) =
        lzma::parse_nsis_lzma_header(solid_bytes[..5].try_into().unwrap()).unwrap();
    assert_eq!(solid_dict, 32_768);
    let solid_dec = decompress_nsis_payload(&solid_bytes, CompressionMethod::Lzma, true).unwrap();
    assert_eq!(solid_dec.header, payload[..2048]);
    assert_eq!(solid_dec.entries[0].data, payload);

    // 3. Levels 7, 8 (nice_len=128), and 9 (nice_len=273) all roundtrip cleanly.
    let sample = repetitive_bytes(16_384);
    for level in [0, 4, 7, 8, 9] {
        let comp = lzma::compress(&sample, level, 64 * 1024).unwrap();
        assert_eq!(comp[0], 0x5D);
        assert_eq!(lzma::decompress(&comp).unwrap(), sample);
    }

    // 4. Decoder 256 MiB cap: accept exact 256 MiB in header parser, reject > 256 MiB immediately!
    let mut max_ok_hdr = [0u8; 5];
    max_ok_hdr[0] = 0x5D;
    max_ok_hdr[1..5].copy_from_slice(&lzma::MAX_ENCODE_DICT_SIZE.to_le_bytes());
    assert_eq!(
        lzma::parse_nsis_lzma_header(max_ok_hdr).unwrap(),
        (0x5D, lzma::MAX_ENCODE_DICT_SIZE)
    );

    for bad_dict in [lzma::MAX_ENCODE_DICT_SIZE + 1, 512 * 1024 * 1024, u32::MAX - 16, u32::MAX] {
        let mut bomb_hdr = [0u8; 5];
        bomb_hdr[0] = 0x5D;
        bomb_hdr[1..5].copy_from_slice(&bad_dict.to_le_bytes());
        assert!(matches!(
            lzma::parse_nsis_lzma_header(bomb_hdr),
            Err(CompressError::InvalidHeader(_))
        ));
        assert!(matches!(
            lzma::LzmaStreamReader::new(Cursor::new(bomb_hdr)),
            Err(CompressError::InvalidHeader(_))
        ));
        assert!(matches!(
            lzma::decompress(&bomb_hdr),
            Err(CompressError::InvalidHeader(_))
        ));
    }
}

#[test]
fn zlib_reader_reset_reuses_state_across_chunks() {
    use rsis::compress::zlib;

    let chunks: Vec<Vec<u8>> = vec![
        vec![],
        b"tiny chunk".to_vec(),
        // > 64 KiB repetitive data wraps the 32 KiB sliding dictionary multiple times!
        repetitive_bytes(100_000),
        prng_bytes(0x51A7_9921, 40_000),
        repetitive_bytes(32_768),
        repetitive_bytes(32_769),
    ];
    let compressed: Vec<Vec<u8>> = chunks
        .iter()
        .map(|c| zlib::compress(c, 9).expect("zlib compress"))
        .collect();

    let mut reader = zlib::ZlibReader::new(Cursor::new(compressed[0].as_slice()));
    for (idx, (comp, expected)) in compressed.iter().zip(chunks.iter()).enumerate() {
        if idx > 0 {
            reader.reset(Cursor::new(comp.as_slice()));
        }
        let mut out = Vec::new();
        if idx % 2 == 0 {
            // Exercise small-buffer draining across 32 KiB ring wrap boundaries.
            let mut small = [0u8; 257];
            loop {
                let n = reader.read(&mut small).expect("small zlib read");
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&small[..n]);
            }
        } else {
            reader.read_to_end(&mut out).expect("zlib read_to_end");
        }
        assert_eq!(&out, expected, "ZlibReader::reset mismatch on chunk {idx}");
    }

    // Verify recovery via `reset` after encountering corrupted & truncated streams.
    reader.reset(Cursor::new(&[0xFF, 0xFF, 0xFF, 0xFF][..]));
    let mut dummy = Vec::new();
    assert!(reader.read_to_end(&mut dummy).is_err());

    reader.reset(Cursor::new(&[][..]));
    dummy.clear();
    let eof_err = reader.read_to_end(&mut dummy).unwrap_err();
    assert_eq!(eof_err.kind(), std::io::ErrorKind::UnexpectedEof);

    reader.reset(Cursor::new(compressed[2].as_slice()));
    dummy.clear();
    reader.read_to_end(&mut dummy).expect("recover after error");
    assert_eq!(dummy, chunks[2]);

    let inner = reader.into_inner();
    assert_eq!(inner.into_inner(), compressed[2].as_slice());
}

#[test]
fn bzip2_reader_reset_and_multiblock_fast_huffman() {
    // Includes >250 KiB multi-block stream at level 1 (3 blocks) exercising reusable
    // encoder/decoder buffers and both <=8-bit fast Huffman table and >8-bit fallback!
    let mut multi = Vec::with_capacity(260_000);
    multi.extend_from_slice(&prng_bytes(0xAAAA_BBBB_CCCC_DDDD, 120_000));
    multi.extend_from_slice(&repetitive_bytes(80_000));
    multi.extend_from_slice(&prng_bytes(0x1111_2222_3333_4444, 60_000));

    let chunks: Vec<(u32, Vec<u8>)> = vec![
        (9, vec![]),
        (9, b"single block text".to_vec()),
        (1, multi),
        (9, (0u8..=255).cycle().take(25_000).collect()),
    ];
    let compressed: Vec<Vec<u8>> = chunks
        .iter()
        .map(|(lvl, data)| bzip2::compress(data, *lvl).expect("bzip2 compress"))
        .collect();

    let mut reader = bzip2::Bzip2Reader::new(Cursor::new(compressed[0].as_slice()));
    for (idx, (comp, (_, expected))) in compressed.iter().zip(chunks.iter()).enumerate() {
        if idx > 0 {
            reader.reset(Cursor::new(comp.as_slice()));
        }
        let mut out = Vec::new();
        let mut buf = [0u8; 311];
        loop {
            let n = reader.read(&mut buf).expect("bzip2 read");
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        assert_eq!(&out, expected, "Bzip2Reader::reset mismatch on chunk {idx}");
    }

    // Verify recovery via `reset` after invalid marker error.
    reader.reset(Cursor::new(&b"BZh91AY&SY"[..]));
    let mut out = Vec::new();
    assert!(reader.read_to_end(&mut out).is_err());

    reader.reset(Cursor::new(compressed[2].as_slice()));
    out.clear();
    reader.read_to_end(&mut out).expect("bzip2 recover after reset");
    assert_eq!(out, chunks[2].1);

    let inner = reader.into_inner();
    assert_eq!(inner.into_inner(), compressed[2].as_slice());
}
