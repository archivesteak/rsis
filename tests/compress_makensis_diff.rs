//! Differential tests against real `D:\NSIS\makensis.exe` (NSIS v3.12) across ALL 6 modes:
//! `zlib`, `/SOLID zlib`, `bzip2`, `/SOLID bzip2`, `lzma`, `/SOLID lzma`.

use std::fs;
use std::path::Path;
use std::process::Command;

use rsis::compress::{
    bzip2, decompress_nsis_payload, parse_chunk_header, CompressOptions, CompressionMethod,
    SolidStreamWriter,
};

const MAKENSIS_PATH: &str = r"D:\NSIS\makensis.exe";

const FH_SIG: u32 = 0xDEAD_BEEF;
const FH_INT1: u32 = 0x6C6C_754E; // "Null"
const FH_INT2: u32 = 0x7466_6F73; // "soft"
const FH_INT3: u32 = 0x7473_6E49; // "Inst"
const FH_FLAGS_MASK: u32 = 0x0F;
const FH_FLAGS_NO_CRC: u32 = 0x04;
const FIRST_HEADER_LEN: usize = 28;

#[derive(Debug)]
struct FirstHeader {
    flags: u32,
    length_of_header: u32,
    length_of_all_following_data: u32,
}

fn find_first_header(exe: &[u8]) -> (usize, FirstHeader) {
    let mut pos = 0usize;
    while pos + FIRST_HEADER_LEN <= exe.len() {
        let flags = u32::from_le_bytes(exe[pos..pos + 4].try_into().unwrap());
        let sig = u32::from_le_bytes(exe[pos + 4..pos + 8].try_into().unwrap());
        let i1 = u32::from_le_bytes(exe[pos + 8..pos + 12].try_into().unwrap());
        let i2 = u32::from_le_bytes(exe[pos + 12..pos + 16].try_into().unwrap());
        let i3 = u32::from_le_bytes(exe[pos + 16..pos + 20].try_into().unwrap());

        if (flags & !FH_FLAGS_MASK) == 0
            && sig == FH_SIG
            && i1 == FH_INT1
            && i2 == FH_INT2
            && i3 == FH_INT3
        {
            let length_of_header = u32::from_le_bytes(exe[pos + 20..pos + 24].try_into().unwrap());
            let length_of_all_following_data =
                u32::from_le_bytes(exe[pos + 24..pos + 28].try_into().unwrap());
            return (
                pos,
                FirstHeader {
                    flags,
                    length_of_header,
                    length_of_all_following_data,
                },
            );
        }
        pos += 512;
    }
    panic!("NSIS FirstHeader not found on any 512-byte boundary");
}

fn extract_payload_slice<'a>(exe: &'a [u8], fh_pos: usize, fh: &FirstHeader) -> &'a [u8] {
    let crc_len = if (fh.flags & FH_FLAGS_NO_CRC) != 0 {
        0usize
    } else {
        4usize
    };
    let start = fh_pos + FIRST_HEADER_LEN;
    let total_following = fh.length_of_all_following_data as usize;
    assert!(
        total_following >= FIRST_HEADER_LEN + crc_len,
        "length_of_all_following_data too small"
    );
    let end = fh_pos + total_following - crc_len;
    assert!(end <= exe.len(), "payload extends past end of exe");
    &exe[start..end]
}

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

fn run_makensis(dir: &Path, compressor_directive: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
    assert!(
        Path::new(MAKENSIS_PATH).exists(),
        "real NSIS compiler not found at {MAKENSIS_PATH}"
    );

    let mut file_cmds = String::new();
    for (name, bytes) in files {
        let p = dir.join(name);
        fs::write(&p, bytes).expect("write fixture file");
        file_cmds.push_str(&format!("  File \"{}\"\r\n", p.display()));
    }

    let out_exe = dir.join("installer.exe");
    let script = format!(
        "{compressor_directive}\r\n\
         Name \"RSIS_DIFF_MARKER\"\r\n\
         OutFile \"{}\"\r\n\
         SilentInstall silent\r\n\
         Section\r\n\
         SetOutPath $TEMP\r\n\
         {file_cmds}\
         SectionEnd\r\n",
        out_exe.display()
    );
    let nsi_path = dir.join("test.nsi");
    fs::write(&nsi_path, script).expect("write .nsi script");

    let output = Command::new(MAKENSIS_PATH)
        .arg("/V2")
        .arg(&nsi_path)
        .output()
        .expect("invoke makensis.exe");
    assert!(
        output.status.success(),
        "makensis failed for `{compressor_directive}`:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    fs::read(&out_exe).expect("read compiled installer exe")
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn contains_ascii_or_utf16le(haystack: &[u8], ascii: &str) -> bool {
    let ascii_bytes = ascii.as_bytes();
    if contains_subslice(haystack, ascii_bytes) {
        return true;
    }
    let utf16: Vec<u8> = ascii
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    contains_subslice(haystack, &utf16)
}

#[test]
fn differential_decompress_all_six_makensis_modes() {
    let small_txt = b"Hello from RSIS differential test! ".repeat(20);
    let random_bin = prng_bytes(0x1357_9BDF_2468_ACE0, 4096);
    // >= 10_000 bytes exercises BZip2 mainSort path in addition to fallbackSort.
    let large_rep = b"The quick brown fox jumps over the lazy dog. 0123456789\r\n".repeat(450);
    let empty_bin: Vec<u8> = Vec::new();

    let fixtures: Vec<(&str, &[u8])> = vec![
        ("small.txt", &small_txt),
        ("random.bin", &random_bin),
        ("large_rep.bin", &large_rep),
        ("empty.bin", &empty_bin),
    ];

    let modes = [
        ("SetCompressor zlib", CompressionMethod::Zlib, false),
        ("SetCompressor /SOLID zlib", CompressionMethod::Zlib, true),
        ("SetCompressor bzip2", CompressionMethod::Bzip2, false),
        ("SetCompressor /SOLID bzip2", CompressionMethod::Bzip2, true),
        ("SetCompressor lzma", CompressionMethod::Lzma, false),
        ("SetCompressor /SOLID lzma", CompressionMethod::Lzma, true),
    ];

    for (directive, method, solid) in modes {
        let tmp = tempfile::tempdir().expect("tempdir");
        let exe = run_makensis(tmp.path(), directive, &fixtures);

        let (fh_pos, fh) = find_first_header(&exe);
        assert_eq!(fh_pos % 512, 0);
        let payload_bytes = extract_payload_slice(&exe, fh_pos, &fh);

        let decoded = decompress_nsis_payload(payload_bytes, method, solid).unwrap_or_else(|e| {
            panic!("failed to decompress real makensis output for `{directive}`: {e}")
        });

        assert_eq!(
            decoded.header.len(),
            fh.length_of_header as usize,
            "header length mismatch for `{directive}`"
        );
        assert!(
            contains_ascii_or_utf16le(&decoded.header, "RSIS_DIFF_MARKER"),
            "decompressed header missing installer Name marker for `{directive}`"
        );
        assert!(
            contains_ascii_or_utf16le(&decoded.header, "large_rep.bin"),
            "decompressed header missing filename string for `{directive}`"
        );

        // Verify all 4 fixture files appear verbatim in the decompressed datablock entries.
        for (name, expected) in &fixtures {
            assert!(
                decoded.entries.iter().any(|e| e.data.as_slice() == *expected),
                "missing or mismatched datablock entry `{name}` for `{directive}` (got {} entries)",
                decoded.entries.len()
            );
        }

        // For non-solid bzip2, verify our Rust NSIS BZip2 encoder produces BYTE-FOR-BYTE IDENTICAL
        // compressed streams to real makensis.exe for BOTH header (< 10k, fallbackSort) and large_rep (> 10k, mainSort)!
        if method == CompressionMethod::Bzip2 && !solid {
            let hdr_chunk = parse_chunk_header(payload_bytes).expect("hdr chunk header");
            assert!(hdr_chunk.compressed, "expected makensis bzip2 header to be compressed");
            let makensis_hdr_bz = &payload_bytes[4..hdr_chunk.total_len()];
            let our_hdr_bz = bzip2::compress(&decoded.header, 9).expect("our bzip2 header compress");
            assert_eq!(
                our_hdr_bz, makensis_hdr_bz,
                "Rust NSIS BZip2 encoder output diverged from makensis.exe on header block"
            );

            // Find the compressed chunk for `large_rep` in the datablock and compare byte-for-byte.
            let large_entry = decoded
                .entries
                .iter()
                .find(|e| e.data == large_rep)
                .expect("large_rep entry");
            let db_bytes = &payload_bytes[hdr_chunk.total_len()..];
            let entry_slice = &db_bytes[large_entry.offset as usize..];
            let entry_chunk = parse_chunk_header(entry_slice).expect("large_rep chunk header");
            assert!(entry_chunk.compressed);
            let makensis_large_bz = &entry_slice[4..entry_chunk.total_len()];
            let our_large_bz = bzip2::compress(&large_rep, 9).expect("our bzip2 large_rep compress");
            assert_eq!(
                our_large_bz, makensis_large_bz,
                "Rust NSIS BZip2 encoder output diverged from makensis.exe on >10KB mainSort block"
            );
        }

        // For solid bzip2, verify our SolidStreamWriter produces BYTE-FOR-BYTE IDENTICAL output to makensis.exe!
        if method == CompressionMethod::Bzip2 && solid {
            let mut sw = SolidStreamWriter::new(Vec::new(), CompressOptions::bzip2(9))
                .expect("solid bzip2 writer");
            sw.write_header(&decoded.header).expect("write_header");
            for entry in &decoded.entries {
                sw.write_entry(&entry.data).expect("write_entry");
            }
            let our_solid_bz = sw.finish().expect("solid bzip2 finish");
            assert_eq!(
                our_solid_bz, payload_bytes,
                "Rust NSIS BZip2 SolidStreamWriter diverged from makensis.exe /SOLID bzip2"
            );
        }
    }
}

#[test]
fn differential_multiblock_bzip2_against_makensis() {
    // > 900_000 bytes forces makensis.exe BZip2 into a 2-block stream with non-byte-aligned
    // block boundary, proving exact multi-block bit-level parity for both decoder and encoder!
    let mut big_payload = Vec::with_capacity(950_000);
    big_payload.extend_from_slice(&prng_bytes(0xFEED_FACE_CAFE_BEEF, 920_000));
    big_payload.extend_from_slice(&b"NSIS_MULTIBLOCK_TAIL_CHECK_".repeat(1200));

    let tmp = tempfile::tempdir().expect("tempdir");
    let exe = run_makensis(
        tmp.path(),
        "SetCompressor /SOLID bzip2",
        &[("big.bin", &big_payload)],
    );

    let (fh_pos, fh) = find_first_header(&exe);
    let payload_bytes = extract_payload_slice(&exe, fh_pos, &fh);

    let decoded = decompress_nsis_payload(payload_bytes, CompressionMethod::Bzip2, true)
        .expect("decompress multi-block solid bzip2 from makensis");
    assert_eq!(decoded.header.len(), fh.length_of_header as usize);
    assert!(
        decoded.entries.iter().any(|e| e.data == big_payload),
        "multi-block big.bin payload mismatch"
    );

    // Re-encode the exact solid stream with our Rust BZip2 encoder and assert byte-for-byte match!
    let mut sw = SolidStreamWriter::new(Vec::new(), CompressOptions::bzip2(9))
        .expect("solid bzip2 writer");
    sw.write_header(&decoded.header).expect("write_header");
    for entry in &decoded.entries {
        sw.write_entry(&entry.data).expect("write_entry");
    }
    let our_solid_bz = sw.finish().expect("solid bzip2 finish");
    assert_eq!(
        our_solid_bz, payload_bytes,
        "multi-block (>900KB) Rust NSIS BZip2 encoder diverged from makensis.exe"
    );
}

#[test]
fn differential_setcompress_off_force_and_custom_lzma_dict_size() {
    let random_bin = prng_bytes(0x0123_4567_89AB_CDEF, 2048);
    // Highly repetitive 20 KiB alternating pattern exercises BZip2 mainSort -> budget < 0 -> fallbackSort.
    let alternating_20k: Vec<u8> = [0xAAu8, 0x55].iter().copied().cycle().take(20_000).collect();

    // 1. SetCompress off: all chunks uncompressed (bit 31 = 0).
    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let exe = run_makensis(
            tmp.path(),
            "SetCompressor zlib\r\nSetCompress off",
            &[("rep.bin", &alternating_20k)],
        );
        let (fh_pos, fh) = find_first_header(&exe);
        let payload = extract_payload_slice(&exe, fh_pos, &fh);
        let hdr_chunk = parse_chunk_header(payload).expect("hdr chunk");
        assert!(!hdr_chunk.compressed, "SetCompress off header must be uncompressed");
        let decoded = decompress_nsis_payload(payload, CompressionMethod::None, false)
            .expect("decompress SetCompress off");
        assert_eq!(decoded.header.len(), fh.length_of_header as usize);
        assert!(decoded.entries.iter().any(|e| e.data == alternating_20k));
    }

    // 2. SetCompress force with bzip2: even incompressible random_bin is compressed, and
    //    alternating_20k hits BZip2 budget fallback — verify exact byte-for-byte match!
    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let exe = run_makensis(
            tmp.path(),
            "SetCompressor bzip2\r\nSetCompress force",
            &[("rand.bin", &random_bin), ("alt20k.bin", &alternating_20k)],
        );
        let (fh_pos, fh) = find_first_header(&exe);
        let payload = extract_payload_slice(&exe, fh_pos, &fh);
        let decoded = decompress_nsis_payload(payload, CompressionMethod::Bzip2, false)
            .expect("decompress forced bzip2");
        assert_eq!(decoded.header.len(), fh.length_of_header as usize);
        assert!(decoded.entries.iter().any(|e| e.data == random_bin));
        assert!(decoded.entries.iter().any(|e| e.data == alternating_20k));

        // Verify byte-for-byte BZip2 match on the budget-exhausted alternating_20k chunk.
        let hdr_chunk = parse_chunk_header(payload).unwrap();
        let db = &payload[hdr_chunk.total_len()..];
        let alt_entry = decoded
            .entries
            .iter()
            .find(|e| e.data == alternating_20k)
            .unwrap();
        let alt_chunk = parse_chunk_header(&db[alt_entry.offset as usize..]).unwrap();
        assert!(alt_chunk.compressed);
        let makensis_alt_bz = &db[alt_entry.offset as usize + 4..alt_entry.offset as usize + alt_chunk.total_len()];
        let our_alt_bz = bzip2::compress(&alternating_20k, 9).unwrap();
        assert_eq!(our_alt_bz, makensis_alt_bz);
    }

    // 3. LZMA with custom SetCompressorDictSize 1 (1 MiB) in solid mode.
    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let exe = run_makensis(
            tmp.path(),
            "SetCompressor /SOLID lzma\r\nSetCompressorDictSize 1",
            &[("alt20k.bin", &alternating_20k), ("rand.bin", &random_bin)],
        );
        let (fh_pos, fh) = find_first_header(&exe);
        let payload = extract_payload_slice(&exe, fh_pos, &fh);
        // Verify 5-byte NSIS LZMA header carries props=0x5D and dict_size=1 MiB.
        assert_eq!(payload[0], 0x5D);
        assert_eq!(&payload[1..5], &(1u32 << 20).to_le_bytes());

        let decoded = decompress_nsis_payload(payload, CompressionMethod::Lzma, true)
            .expect("decompress 1 MiB dict solid lzma");
        assert_eq!(decoded.header.len(), fh.length_of_header as usize);
        assert!(decoded.entries.iter().any(|e| e.data == alternating_20k));
        assert!(decoded.entries.iter().any(|e| e.data == random_bin));
    }
}
