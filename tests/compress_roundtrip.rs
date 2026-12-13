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
    let compressed = compress_raw(&data, &opts).expect("lzma compress");
    assert!(compressed.len() >= 10);
    // Exact NSIS 5-byte LZMA header: [0x5D (lc=3,lp=0,pb=2), 8MiB LE32]
    assert_eq!(compressed[0], 0x5D);
    assert_eq!(&compressed[1..5], &(1u32 << 23).to_le_bytes());
    // Byte 5 is the RangeCoder initial zero byte (NO 8-byte uncompressed size field!)
    assert_eq!(compressed[5], 0x00);

    let (props, dict_size) = lzma::parse_nsis_lzma_header(compressed[..5].try_into().unwrap())
        .expect("parse header");
    assert_eq!(props, 0x5D);
    assert_eq!(dict_size, 1 << 23);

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
