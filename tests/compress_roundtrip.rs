//! Comprehensive roundtrip, 64-bit framing, pure-Rust `mzstd` / `lzma-rust2`,
//! and zip-bomb/error-handling tests for `rsis::compress`.

use std::io::{Cursor, Read, Write};

use rsis::compress::{
    compress_chunk, compress_chunk_with_policy, compress_raw, decompress_chunk,
    decompress_chunk_to_writer, decompress_chunk_with_consumed, decompress_raw, lzma,
    parse_chunk_header, zstd, ChunkCompressPolicy, ChunkHeader, CompressError, CompressOptions,
    CompressionMethod, NonSolidReader, NonSolidWriter, SolidStreamReader, SolidStreamWriter,
    StreamDecoder, StreamEncoder, CHUNK_HEADER_SIZE, COMPRESSED_FLAG_64, MAX_CHUNK_LEN,
};

fn prng_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let val = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
        out.push((val >> 56) as u8);
    }
    out
}

fn repetitive_bytes(len: usize) -> Vec<u8> {
    let pattern = b"RSIS-pure-rust-compression-test-pattern-0123456789-ABCDEFGHIJKL\r\n";
    pattern.iter().copied().cycle().take(len).collect()
}

fn all_methods_fast_opts() -> Vec<CompressOptions> {
    vec![
        CompressOptions::none(),
        CompressOptions::zstd(3),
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
    rle_edge.extend(std::iter::repeat_n(b'Z', 4));

    let inputs: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("single_zero", vec![0x00]),
        ("single_byte", vec![b'X']),
        ("two_same", vec![b'A', b'A']),
        ("three_same", vec![b'A', b'A', b'A']),
        ("four_same", vec![b'A', b'A', b'A', b'A']),
        ("small_text", b"Hello, pure-Rust RSIS world!".to_vec()),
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
fn zstd_pure_rust_mzstd_levels_streaming_and_window_cap() {
    let data = repetitive_bytes(64 * 1024);

    // Verify RFC 8878 Zstd frame magic and multiple levels (1, 3, 9, 15).
    for level in [1u32, 3, 9, 15] {
        let compressed = zstd::compress(&data, level).expect("zstd compress");
        assert!(compressed.len() >= 5);
        assert_eq!(&compressed[..4], &[0x28, 0xB5, 0x2F, 0xFD]);
        let win = zstd::validate_zstd_frame_header(&compressed).expect("valid zstd frame header");
        assert!(win <= zstd::MAX_ZSTD_WINDOW_SIZE);
        assert!(compressed.len() < data.len() / 10);
        assert_eq!(zstd::decompress(&compressed).expect("zstd decompress"), data);
    }

    // Streaming ZstdWriter -> ZstdReader with odd chunk sizes.
    let mut mixed = Vec::with_capacity(180_000);
    mixed.extend_from_slice(&prng_bytes(0x1122_3344_5566_7788, 70_000));
    mixed.extend_from_slice(&repetitive_bytes(60_000));
    mixed.extend_from_slice(&prng_bytes(0x8877_6655_4433_2211, 50_000));

    let mut zw = zstd::ZstdWriter::new(Vec::new(), 5).expect("ZstdWriter");
    for piece in mixed.chunks(1031) {
        zw.write_all(piece).expect("write zstd chunk");
    }
    let encoded = zw.finish().expect("finish ZstdWriter");

    let mut zr = zstd::ZstdReader::new(Cursor::new(&encoded)).expect("ZstdReader");
    let mut decoded = Vec::new();
    let mut buf = [0u8; 317];
    loop {
        let n = zr.read(&mut buf).expect("read zstd chunk");
        if n == 0 {
            break;
        }
        decoded.extend_from_slice(&buf[..n]);
    }
    assert_eq!(decoded, mixed);

    // Zip-bomb defense: reject Zstd frame header declaring window_log > 28 (> 256 MiB)!
    // FHD = 0x00 (not single segment, no dict, no FCS), WD exponent = 19 -> window_log = 29 (512 MiB).
    let bomb_wd: u8 = 19 << 3;
    let bomb_frame = [0x28u8, 0xB5, 0x2F, 0xFD, 0x00, bomb_wd];
    assert!(matches!(
        zstd::validate_zstd_frame_header(&bomb_frame),
        Err(CompressError::SizeOverflow(_))
    ));
    assert!(matches!(
        zstd::decompress(&bomb_frame),
        Err(CompressError::SizeOverflow(_))
    ));
    assert!(matches!(
        zstd::ZstdReader::new(Cursor::new(&bomb_frame)),
        Err(CompressError::SizeOverflow(_))
    ));

    // Reject reserved bit set in Zstd frame header descriptor (bit 3 = 0x08).
    let bad_reserved = [0x28u8, 0xB5, 0x2F, 0xFD, 0x08, 0x00];
    assert!(matches!(
        zstd::validate_zstd_frame_header(&bad_reserved),
        Err(CompressError::InvalidHeader(_))
    ));

    // Reject bad magic.
    assert!(matches!(
        zstd::validate_zstd_frame_header(b"NOTZSTD!"),
        Err(CompressError::InvalidHeader(_))
    ));
}

#[test]
fn lzma_default_8mib_dict_roundtrip_and_wire_header() {
    let opts = CompressOptions::new(CompressionMethod::Lzma);
    assert_eq!(opts.level, 9);
    assert_eq!(opts.dict_size, 1 << 23);

    let data = repetitive_bytes(8192);

    // 1. Streaming LzmaStreamWriter::new (unknown length) keeps the full 8 MiB dict in wire header.
    let mut writer = lzma::LzmaStreamWriter::new(Vec::new(), opts.level, opts.dict_size)
        .expect("lzma stream writer");
    writer.write_all(&data).expect("lzma stream write");
    let streamed = writer.finish().expect("lzma stream finish");
    assert!(streamed.len() >= 10);
    assert_eq!(streamed[0], 0x5D);
    assert_eq!(&streamed[1..5], &(1u32 << 23).to_le_bytes());
    assert_eq!(streamed[5], 0x00);

    let (props, dict_size) =
        lzma::parse_lzma_header(streamed[..5].try_into().unwrap()).expect("parse header");
    assert_eq!(props, 0x5D);
    assert_eq!(dict_size, 1 << 23);
    assert_eq!(
        decompress_raw(&streamed, CompressionMethod::Lzma).expect("lzma stream decompress"),
        data
    );

    // 2. One-shot compress_raw clamps dict_size to next power of two (8192).
    let compressed = compress_raw(&data, &opts).expect("lzma compress");
    assert!(compressed.len() >= 10);
    assert_eq!(compressed[0], 0x5D);
    assert_eq!(&compressed[1..5], &8192u32.to_le_bytes());
    assert_eq!(compressed[5], 0x00);
    assert_eq!(
        decompress_raw(&compressed, CompressionMethod::Lzma).expect("lzma decompress"),
        data
    );
}

#[test]
fn chunk_framing_64bit_auto_vs_force_vs_off_and_consumed() {
    let random = prng_bytes(0x9988_7766, 2048);
    let repetitive = repetitive_bytes(2048);

    for opts in all_methods_fast_opts() {
        // Repetitive data compresses cleanly in Auto mode (except None).
        let enc_rep = compress_chunk(&repetitive, &opts).expect("compress_chunk rep");
        let hdr_rep = parse_chunk_header(&enc_rep).expect("parse header");
        assert_eq!(hdr_rep.uncompressed_len, repetitive.len() as u64);
        if opts.method == CompressionMethod::None {
            assert!(!hdr_rep.compressed);
            assert_eq!(hdr_rep.stored_len as usize, repetitive.len());
        } else {
            assert!(
                hdr_rep.compressed,
                "{:?} should compress repetitive data",
                opts.method
            );
            assert!((hdr_rep.stored_len as usize) < repetitive.len());
        }
        let (dec_rep, consumed) =
            decompress_chunk_with_consumed(&enc_rep, opts.method).expect("decompress rep");
        assert_eq!(dec_rep, repetitive);
        assert_eq!(consumed, enc_rep.len());

        // Stream decompression via decompress_chunk_to_writer.
        let mut streamed_out = Vec::new();
        let written = decompress_chunk_to_writer(
            &enc_rep[CHUNK_HEADER_SIZE..],
            hdr_rep,
            opts.method,
            &mut streamed_out,
        )
        .expect("decompress_chunk_to_writer");
        assert_eq!(written, repetitive.len() as u64);
        assert_eq!(streamed_out, repetitive);

        // Incompressible random data falls back to uncompressed (bit 63 = 0) in Auto mode!
        let enc_rnd_auto = compress_chunk(&random, &opts).expect("compress_chunk rnd auto");
        let hdr_rnd_auto = parse_chunk_header(&enc_rnd_auto).expect("parse rnd auto header");
        assert!(
            !hdr_rnd_auto.compressed,
            "Auto mode must store incompressible data raw for {:?}",
            opts.method
        );
        assert_eq!(hdr_rnd_auto.stored_len as usize, random.len());
        assert_eq!(
            decompress_chunk(&enc_rnd_auto, opts.method).expect("decompress rnd auto"),
            random
        );

        // Force mode compresses even random data when method != None.
        let enc_rnd_force = compress_chunk_with_policy(&random, &opts, ChunkCompressPolicy::Force)
            .expect("compress_chunk rnd force");
        let hdr_rnd_force = parse_chunk_header(&enc_rnd_force).expect("parse rnd force header");
        assert_eq!(
            hdr_rnd_force.compressed,
            opts.method != CompressionMethod::None
        );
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
fn non_solid_writer_reader_sequential_and_random_access_64bit() {
    let entries: Vec<Vec<u8>> = vec![
        vec![],
        b"tiny".to_vec(),
        prng_bytes(0xABCD_1234, 4096),
        repetitive_bytes(16_384),
    ];

    for opts in all_methods_fast_opts() {
        let mut writer = NonSolidWriter::new(Vec::new(), opts);
        let mut offsets = Vec::new();
        for entry in &entries {
            offsets.push(writer.write_chunk(entry).expect("write_chunk"));
        }
        let total_written = writer.bytes_written();
        let buf = writer.finish().expect("finish");
        assert_eq!(buf.len() as u64, total_written);

        // Sequential read via NonSolidReader.
        let mut reader = NonSolidReader::new(Cursor::new(&buf), opts.method);
        for entry in &entries {
            assert_eq!(
                reader.read_chunk().expect("read_chunk").as_deref(),
                Some(entry.as_slice())
            );
        }
        assert_eq!(reader.read_chunk().expect("eof"), None);
        assert_eq!(reader.bytes_read(), total_written);

        // Random-access read in reverse order via read_chunk_at & read_chunk_at_to_writer.
        for (idx, (&off, expected)) in offsets.iter().zip(entries.iter()).enumerate().rev() {
            let got = reader.read_chunk_at(off).unwrap_or_else(|e| {
                panic!(
                    "read_chunk_at failed for {:?} entry {idx}: {e}",
                    opts.method
                )
            });
            assert_eq!(&got, expected);

            let mut sink = Vec::new();
            let n = reader
                .read_chunk_at_to_writer(off, &mut sink)
                .expect("read_chunk_at_to_writer");
            assert_eq!(n, expected.len() as u64);
            assert_eq!(&sink, expected);
        }
    }
}

#[test]
fn solid_stream_writer_reader_sequential_skip_and_streaming() {
    let entries: Vec<Vec<u8>> = vec![
        vec![],
        b"first file content".to_vec(),
        prng_bytes(0x55AA_33CC, 4096),
        repetitive_bytes(18_000),
        b"last small file".to_vec(),
    ];

    for opts in all_methods_fast_opts() {
        let mut writer = SolidStreamWriter::new(Vec::new(), opts).expect("solid writer");
        let mut offsets = Vec::new();
        for (i, entry) in entries.iter().enumerate() {
            let off = if i % 2 == 0 {
                writer.write_entry(entry).expect("write_entry")
            } else {
                writer
                    .write_entry_from_reader(Cursor::new(entry.as_slice()), entry.len() as u64)
                    .expect("write_entry_from_reader")
            };
            offsets.push(off);
        }
        let encoded = writer.finish().expect("solid finish");

        // Full sequential read.
        let mut reader =
            SolidStreamReader::new(Cursor::new(&encoded), opts.method).expect("solid reader");
        for (entry, &expected_off) in entries.iter().zip(offsets.iter()) {
            assert_eq!(reader.uncompressed_bytes_read(), expected_off);
            assert_eq!(
                reader.read_entry().expect("read_entry").as_deref(),
                Some(entry.as_slice())
            );
        }
        assert_eq!(reader.read_entry().expect("eof"), None);

        // Skip directly to entry #3 and stream to writer.
        let mut reader2 =
            SolidStreamReader::new(Cursor::new(&encoded), opts.method).expect("solid reader 2");
        reader2.skip_bytes(offsets[3]).expect("skip to entry 3");
        let mut streamed = Vec::new();
        let n = reader2
            .read_entry_to_writer(&mut streamed)
            .expect("read_entry_to_writer")
            .expect("entry 3 present");
        assert_eq!(n, entries[3].len() as u64);
        assert_eq!(streamed, entries[3]);
    }
}

#[test]
fn streaming_encoder_decoder_and_dyn_read_all_methods() {
    let data = repetitive_bytes(12_345);
    for opts in all_methods_fast_opts() {
        let mut enc = StreamEncoder::new(Vec::new(), &opts).expect("encoder");
        for piece in data.chunks(137) {
            enc.write_all(piece).expect("write piece");
        }
        let encoded = enc.finish().expect("finish");

        // Dynamic dispatch via `&mut dyn Read` (single monomorphization pattern used by stubs).
        let mut cur = Cursor::new(encoded.as_slice());
        let dyn_reader: &mut dyn Read = &mut cur;
        let mut dec: StreamDecoder<&mut dyn Read> =
            StreamDecoder::new(dyn_reader, opts.method).expect("StreamDecoder<&mut dyn Read>");
        let mut out = Vec::new();
        let mut buf = [0u8; 73];
        loop {
            let n = dec.read(&mut buf).expect("read piece");
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        assert_eq!(out, data, "dyn Read mismatch for {:?}", opts.method);
    }
}

#[test]
fn error_handling_on_invalid_truncated_and_oversized_headers() {
    // 1. Compressed chunk with CompressionMethod::None must fail.
    let bad_hdr = ChunkHeader {
        uncompressed_len: 4,
        stored_len: 4,
        compressed: true,
    }
    .to_le_bytes()
    .expect("encode bad header");
    let mut fake_compressed = bad_hdr.to_vec();
    fake_compressed.extend_from_slice(b"1234");
    assert!(matches!(
        decompress_chunk(&fake_compressed, CompressionMethod::None),
        Err(CompressError::InvalidData(_))
    ));

    // 2. Truncated chunk header / payload -> UnexpectedEof.
    assert!(matches!(
        decompress_chunk(&[1, 2, 3], CompressionMethod::Zstd),
        Err(CompressError::UnexpectedEof)
    ));
    let mut trunc = ChunkHeader {
        uncompressed_len: 10,
        stored_len: 10,
        compressed: false,
    }
    .to_le_bytes()
    .unwrap()
    .to_vec();
    trunc.extend_from_slice(b"short");
    assert!(matches!(
        decompress_chunk(&trunc, CompressionMethod::Zstd),
        Err(CompressError::UnexpectedEof)
    ));

    // 3. ChunkHeader rejects uncompressed_len != stored_len when compressed == false.
    let mut mismatch_hdr = [0u8; CHUNK_HEADER_SIZE];
    mismatch_hdr[0..8].copy_from_slice(&100u64.to_le_bytes());
    mismatch_hdr[8..16].copy_from_slice(&50u64.to_le_bytes());
    assert!(matches!(
        ChunkHeader::from_le_bytes(mismatch_hdr),
        Err(CompressError::InvalidHeader(_))
    ));

    // 4. ChunkHeader allows > 2 GiB streaming lengths up to 63-bit cap while rejecting > 63-bit,
    //    and in-memory decompress_chunk / NonSolidReader still reject > MAX_CHUNK_LEN before allocation.
    let mut stream_64_chunk = [0u8; CHUNK_HEADER_SIZE];
    stream_64_chunk[0..8].copy_from_slice(&(MAX_CHUNK_LEN + 1).to_le_bytes());
    stream_64_chunk[8..16].copy_from_slice(&(16u64 | COMPRESSED_FLAG_64).to_le_bytes());
    assert!(ChunkHeader::from_le_bytes(stream_64_chunk).is_ok());
    assert!(matches!(
        decompress_chunk(&stream_64_chunk, CompressionMethod::Zstd),
        Err(CompressError::SizeOverflow(_))
    ));
    let mut bomb_chunk = [0u8; CHUNK_HEADER_SIZE];
    bomb_chunk[0..8].copy_from_slice(&u64::MAX.to_le_bytes());
    bomb_chunk[8..16].copy_from_slice(&(16u64 | COMPRESSED_FLAG_64).to_le_bytes());
    assert!(matches!(
        ChunkHeader::from_le_bytes(bomb_chunk),
        Err(CompressError::SizeOverflow(_))
    ));

    // 5. SolidStreamReader rejects entry length > MAX_CHUNK_LEN before allocation.
    let bomb_solid = (MAX_CHUNK_LEN + 1).to_le_bytes();
    let mut sr = SolidStreamReader::new(&bomb_solid[..], CompressionMethod::None).unwrap();
    assert!(matches!(sr.read_entry(), Err(CompressError::SizeOverflow(_))));

    // 6. Invalid LZMA headers (props > 224, dict_size == 0, dict_size > 256 MiB, < 5 bytes).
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
}

#[test]
fn lzma_dict_clamping_size_hint_levels_and_decoder_cap() {
    assert_eq!(lzma::MAX_ENCODE_DICT_SIZE, 256 * 1024 * 1024);
    assert!(matches!(
        lzma::compress(b"hello", 1, lzma::MAX_ENCODE_DICT_SIZE + 1),
        Err(CompressError::InvalidParameter(_))
    ));
    assert!(matches!(
        lzma::compress(b"hello", 1, 0),
        Err(CompressError::InvalidParameter(_))
    ));

    let opts_8m = CompressOptions::lzma(9, 8 * 1024 * 1024);

    for (len, expected_dict) in [
        (0usize, 4096u32),
        (17, 4096),
        (4096, 4096),
        (4097, 8192),
        (20_000, 32_768),
    ] {
        let data = repetitive_bytes(len);
        let compressed = lzma::compress(&data, opts_8m.level, opts_8m.dict_size).unwrap();
        let (props, dict) = lzma::parse_lzma_header(compressed[..5].try_into().unwrap()).unwrap();
        assert_eq!(props, 0x5D);
        assert_eq!(dict, expected_dict, "unexpected clamped dict for len={len}");
        assert!(dict.is_power_of_two());
        assert_eq!(lzma::decompress(&compressed).unwrap(), data);
    }

    // SolidStreamWriter::with_size_hint clamps LZMA dictionary using size hint.
    let payload = repetitive_bytes(12_000);
    let mut solid_w = SolidStreamWriter::with_size_hint(Vec::new(), opts_8m, Some(20_000)).unwrap();
    solid_w.write_entry(&payload[..2048]).unwrap();
    solid_w.write_entry(&payload).unwrap();
    let solid_bytes = solid_w.finish().unwrap();
    let (_, solid_dict) = lzma::parse_lzma_header(solid_bytes[..5].try_into().unwrap()).unwrap();
    assert_eq!(solid_dict, 32_768);
    let mut sr = SolidStreamReader::new(Cursor::new(&solid_bytes), CompressionMethod::Lzma).unwrap();
    assert_eq!(sr.read_entry_required().unwrap(), payload[..2048]);
    assert_eq!(sr.read_entry_required().unwrap(), payload);

    // Levels 0, 4, 7, 8, 9 roundtrip cleanly.
    let sample = repetitive_bytes(16_384);
    for level in [0, 4, 7, 8, 9] {
        let comp = lzma::compress(&sample, level, 64 * 1024).unwrap();
        assert_eq!(comp[0], 0x5D);
        assert_eq!(lzma::decompress(&comp).unwrap(), sample);
    }

    // Decoder 256 MiB cap: accept exact 256 MiB in header parser, reject > 256 MiB immediately!
    let mut max_ok_hdr = [0u8; 5];
    max_ok_hdr[0] = 0x5D;
    max_ok_hdr[1..5].copy_from_slice(&lzma::MAX_ENCODE_DICT_SIZE.to_le_bytes());
    assert_eq!(
        lzma::parse_lzma_header(max_ok_hdr).unwrap(),
        (0x5D, lzma::MAX_ENCODE_DICT_SIZE)
    );

    for bad_dict in [
        lzma::MAX_ENCODE_DICT_SIZE + 1,
        512 * 1024 * 1024,
        u32::MAX - 16,
        u32::MAX,
    ] {
        let mut bomb_hdr = [0u8; 5];
        bomb_hdr[0] = 0x5D;
        bomb_hdr[1..5].copy_from_slice(&bad_dict.to_le_bytes());
        assert!(matches!(
            lzma::parse_lzma_header(bomb_hdr),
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
fn compression_method_metadata_and_serde() {
    assert_eq!(CompressionMethod::default(), CompressionMethod::Zstd);
    assert_eq!(CompressionMethod::None.as_str(), "none");
    assert_eq!(CompressionMethod::Zstd.as_str(), "zstd");
    assert_eq!(CompressionMethod::Lzma.as_str(), "lzma");

    for (raw, expected) in [
        (0u8, Some(CompressionMethod::None)),
        (1, Some(CompressionMethod::Zstd)),
        (2, Some(CompressionMethod::Lzma)),
        (3, None),
        (255, None),
    ] {
        assert_eq!(CompressionMethod::from_u8(raw), expected);
        if let Some(m) = expected {
            assert_eq!(m.to_u8(), raw);
        }
    }

    let opts = CompressOptions::zstd(7);
    let json = serde_json::to_string(&opts).expect("serialize CompressOptions");
    let rt: CompressOptions = serde_json::from_str(&json).expect("deserialize CompressOptions");
    assert_eq!(rt, opts);
}

#[test]
fn repro_solid_entry_bounded_read_zstd_eof_interrupted_and_fcs_cap() {
    // 1. SolidStreamReader declaring a 2 GiB entry on a tiny truncated stream must NOT eagerly
    //    allocate 2 GiB — it should return UnexpectedEof promptly.
    let mut bomb_entry = Vec::new();
    bomb_entry.extend_from_slice(&MAX_CHUNK_LEN.to_le_bytes());
    bomb_entry.extend_from_slice(b"tiny");
    let mut sr = SolidStreamReader::new(Cursor::new(&bomb_entry), CompressionMethod::None).unwrap();
    assert!(matches!(sr.read_entry(), Err(CompressError::UnexpectedEof)));

    // 2. Single-segment Zstd frame with FCS > 256 MiB rejected by validate_zstd_frame_header.
    // FHD = 0x20 | (2 << 6) = 0xA0 (single_segment=1, fcs_size=4, no dict)
    let mut fcs_bomb = vec![0x28u8, 0xB5, 0x2F, 0xFD, 0xA0];
    fcs_bomb.extend_from_slice(&(zstd::MAX_ZSTD_WINDOW_SIZE as u32 + 1).to_le_bytes());
    assert!(matches!(
        zstd::validate_zstd_frame_header(&fcs_bomb),
        Err(CompressError::SizeOverflow(_))
    ));

    // 3. ZstdReader must NOT re-read underlying source after Ok(0) EOF.
    struct EofCountingReader {
        data: Vec<u8>,
        pos: usize,
        zero_reads: usize,
    }
    impl Read for EofCountingReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.data.len() {
                self.zero_reads += 1;
                if self.zero_reads > 1 {
                    return Err(std::io::Error::other("source read called again after EOF"));
                }
                return Ok(0);
            }
            let n = (self.data.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }
    let valid_zstd = zstd::compress(b"hello world repeated repeated repeated", 3).unwrap();
    let truncated_zstd = valid_zstd[..valid_zstd.len() - 3].to_vec();
    let mut zr = zstd::ZstdReader::new(EofCountingReader {
        data: truncated_zstd,
        pos: 0,
        zero_reads: 0,
    })
    .unwrap();
    let mut sink = Vec::new();
    let err = zr.read_to_end(&mut sink).unwrap_err();
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::UnexpectedEof,
        "expected UnexpectedEof, got: {err}"
    );

    // 4. ErrorKind::Interrupted must be retried in solid read_entry_to_writer & zstd peek.
    struct InterruptedReader<'a> {
        data: &'a [u8],
        pos: usize,
        interrupt_next: bool,
    }
    impl<'a> Read for InterruptedReader<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.interrupt_next {
                self.interrupt_next = false;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "EINTR",
                ));
            }
            let rem = &self.data[self.pos..];
            if rem.is_empty() {
                return Ok(0);
            }
            let n = rem.len().min(buf.len()).min(3);
            buf[..n].copy_from_slice(&rem[..n]);
            self.pos += n;
            self.interrupt_next = true;
            Ok(n)
        }
    }
    let mut z_interrupted = zstd::ZstdReader::new(InterruptedReader {
        data: &valid_zstd,
        pos: 0,
        interrupt_next: true,
    })
    .expect("ZstdReader must retry EINTR during header peek");
    let mut z_out = Vec::new();
    z_interrupted.read_to_end(&mut z_out).expect("retry EINTR during read");
    assert_eq!(z_out, b"hello world repeated repeated repeated");

    // 5. Partial trailing chunk / solid headers -> UnexpectedEof.
    let mut nr = NonSolidReader::new(Cursor::new(&[1u8, 2, 3, 4]), CompressionMethod::None);
    assert!(matches!(nr.read_chunk(), Err(CompressError::UnexpectedEof)));
    let mut sr_part = SolidStreamReader::new(Cursor::new(&[1u8, 2, 3]), CompressionMethod::None).unwrap();
    assert!(matches!(sr_part.read_entry(), Err(CompressError::UnexpectedEof)));

    // 6. Force policy on empty input round-trips cleanly.
    for opts in all_methods_fast_opts() {
        let enc = compress_chunk_with_policy(&[], &opts, ChunkCompressPolicy::Force).unwrap();
        let hdr = parse_chunk_header(&enc).unwrap();
        assert_eq!(hdr.compressed, opts.method != CompressionMethod::None);
        assert_eq!(decompress_chunk(&enc, opts.method).unwrap(), b"");
    }

    // 7. Decompressed-length mismatch vs ChunkHeader.uncompressed_len fails.
    let payload = zstd::compress(b"12345678", 3).unwrap();
    let short_hdr = ChunkHeader {
        uncompressed_len: 4,
        stored_len: payload.len() as u64,
        compressed: true,
    }
    .to_le_bytes()
    .unwrap();
    let mut bad_chunk = short_hdr.to_vec();
    bad_chunk.extend_from_slice(&payload);
    assert!(matches!(
        decompress_chunk(&bad_chunk, CompressionMethod::Zstd),
        Err(CompressError::InvalidData(_))
    ));
}

#[test]
fn audit_regressions_core_002_trailing_unconsumed_chunk_bytes_rejected() {
    // CORE-002: Trailing garbage bytes appended inside ChunkHeader.stored_len after a valid
    // Zstd or LZMA compressed frame MUST be rejected (no silent smuggling/desync).
    let raw = b"RSIS trailing-byte-rejection-payload-0123456789";
    for (method, opts) in [
        (CompressionMethod::Zstd, CompressOptions::zstd(3)),
        (CompressionMethod::Lzma, CompressOptions::lzma(3, 64 * 1024)),
    ] {
        let mut comp = compress_raw(raw, &opts).unwrap();
        comp.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let hdr = ChunkHeader {
            uncompressed_len: raw.len() as u64,
            stored_len: comp.len() as u64,
            compressed: true,
        };
        let hdr_bytes = hdr.to_le_bytes().unwrap();
        let mut smuggled = hdr_bytes.to_vec();
        smuggled.extend_from_slice(&comp);

        let mut sink = Vec::new();
        let err = decompress_chunk_to_writer(&mut Cursor::new(&comp), hdr, method, &mut sink);
        assert!(
            matches!(err, Err(CompressError::InvalidData(_))),
            "CORE-002 ({method:?}): trailing unconsumed bytes in chunk must fail, got {err:?}"
        );

        let mut nr = NonSolidReader::new(Cursor::new(&smuggled), method);
        assert!(
            matches!(nr.read_chunk(), Err(CompressError::InvalidData(_))),
            "CORE-002 ({method:?}): NonSolidReader must reject trailing unconsumed bytes"
        );
    }
}
