//! Compression attribute handlers (`SetCompress`, `SetCompressor`, `SetCompressorDictSize`,
//! `SetCompressionLevel`, `SetDatablockOptimize`).

use rsis_core::compress::CompressionMethod;

use crate::compiler::parse_helpers::{parse_enum, parse_int_arg, parse_on_off};
use crate::compiler::NsiCompiler;
use crate::error::{NsiError, Result, SourceSpan};
use crate::ir::CompressMode;
use crate::lexer::LineParser;

impl NsiCompiler {
    pub(super) fn handle_set_compress(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let mode = parse_enum(
            line,
            1,
            &[
                ("off", CompressMode::Off),
                ("auto", CompressMode::Auto),
                ("force", CompressMode::Force),
            ],
            span,
            "SetCompress",
        )?;
        if mode == CompressMode::Off && self.ir.config.solid {
            self.pp.emit_warning(
                Some(8021),
                "'SetCompress off' encountered, and in whole compression mode. Effectively ignored.",
                Some(span.clone()),
            )?;
        }
        self.cur_compress_mode = mode;
        if !self.in_section_or_function() {
            self.ir.config.compress_mode = mode;
        }
        Ok(())
    }

    pub(super) fn handle_set_compressor(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        if self.compressor_set {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "SetCompressor",
                "can't change compressor after data already got compressed or header already changed",
            ));
        }
        if self.compressor_final {
            self.pp.emit_warning(
                Some(6025),
                "SetCompressor ignored due to previous call with the /FINAL switch",
                Some(span.clone()),
            )?;
            return Ok(());
        }

        let mut is_final = false;
        let mut is_solid = false;
        let mut idx = 1usize;

        while idx < line.num_tokens() && line.get_str(idx).starts_with('/') {
            let sw = line.get_str(idx);
            if sw.eq_ignore_ascii_case("/FINAL") {
                is_final = true;
            } else if sw.eq_ignore_ascii_case("/SOLID") {
                is_solid = true;
            } else {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "SetCompressor",
                    format!("unknown switch '{sw}'"),
                ));
            }
            idx += 1;
        }

        if idx + 1 != line.num_tokens() {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "SetCompressor",
                "expected compressor name (zstd|lzma|zlib|bzip2)",
            ));
        }

        let raw_codec = line.get_str(idx);
        let method = if raw_codec.eq_ignore_ascii_case("zstd") {
            CompressionMethod::Zstd
        } else if raw_codec.eq_ignore_ascii_case("lzma") {
            CompressionMethod::Lzma
        } else if raw_codec.eq_ignore_ascii_case("zlib") {
            self.pp.emit_warning(
                Some(6030),
                "SetCompressor zlib is deprecated in RSIS; upgrading to zstd",
                Some(span.clone()),
            )?;
            CompressionMethod::Zstd
        } else if raw_codec.eq_ignore_ascii_case("bzip2") {
            self.pp.emit_warning(
                Some(6030),
                "SetCompressor bzip2 is deprecated in RSIS; upgrading to lzma",
                Some(span.clone()),
            )?;
            CompressionMethod::Lzma
        } else {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "SetCompressor",
                format!("expected zstd|lzma|zlib|bzip2, got '{raw_codec}'"),
            ));
        };

        if method == CompressionMethod::Lzma {
            if self.ir.config.compress_level > 9 {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "SetCompressor",
                    format!(
                        "previously configured compression level {} exceeds LZMA maximum (9)",
                        self.ir.config.compress_level
                    ),
                ));
            }
            if self.cur_compress_level > 9 {
                return Err(NsiError::invalid_arg(
                    span.clone(),
                    "SetCompressor",
                    format!(
                        "previously configured compression level {} exceeds LZMA maximum (9)",
                        self.cur_compress_level
                    ),
                ));
            }
        }
        self.ir.config.compression = method;
        self.ir.config.solid = is_solid;
        if is_final {
            self.compressor_final = true;
        }
        Ok(())
    }

    pub(super) fn handle_set_compressor_dict_size(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let mb = parse_int_arg(line, 1, span, "SetCompressorDictSize")?;
        let max_dict_mb: i32 = if self.ir.config.target_arch.is_64bit() {
            256
        } else {
            128
        };
        if mb <= 0 || mb > max_dict_mb {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "SetCompressorDictSize",
                format!("dictionary size must be in 1..={max_dict_mb} MiB"),
            ));
        }
        if self.ir.config.compression != CompressionMethod::Lzma {
            self.pp.emit_warning(
                Some(8026),
                "SetCompressorDictSize: compressor is not set to LZMA. Effectively ignored.",
                Some(span.clone()),
            )?;
        }
        if self.compressor_set && self.ir.config.solid {
            self.pp.emit_warning(
                Some(8026),
                "SetCompressorDictSize: data already compressed in compress whole mode. Effectively ignored.",
                Some(span.clone()),
            )?;
        }
        self.ir.config.dict_size_mb = mb as u32;
        self.ir.spans.config_dict_size = Some(span.clone());
        Ok(())
    }

    pub(super) fn handle_set_compression_level(
        &mut self,
        line: &LineParser,
        span: &SourceSpan,
    ) -> Result<()> {
        let lvl = parse_int_arg(line, 1, span, "SetCompressionLevel")?;
        let max_level = match self.ir.config.compression {
            CompressionMethod::Zstd | CompressionMethod::None => 22,
            CompressionMethod::Lzma => 9,
        };
        if !(0..=max_level).contains(&lvl) {
            return Err(NsiError::invalid_arg(
                span.clone(),
                "SetCompressionLevel",
                format!("level {lvl} out of range 0..={max_level}"),
            ));
        }
        if self.compressor_set && self.ir.config.solid {
            self.pp.emit_warning(
                Some(8025),
                "SetCompressionLevel: data already compressed in compress whole mode. Effectively ignored.",
                Some(span.clone()),
            )?;
        }
        self.cur_compress_level = lvl as u32;
        if !self.in_section_or_function() {
            self.ir.config.compress_level = lvl as u32;
            self.ir.spans.config_compress_level = Some(span.clone());
        }
        Ok(())
    }

    pub(super) fn handle_db_optimize(&mut self, line: &LineParser, span: &SourceSpan) -> Result<()> {
        let opt = parse_on_off(line, 1, span, "SetDatablockOptimize")?;
        self.cur_datablock_optimize = opt;
        if !self.in_section_or_function() {
            self.ir.config.datablock_optimize = opt;
        }
        Ok(())
    }
}
