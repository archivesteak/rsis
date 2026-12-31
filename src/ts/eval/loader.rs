//! Parse, resolve, size-limit, confine, and cache source and JSON modules in a single evaluation.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use indexmap::IndexMap;
use oxc_ast::ast::Program;
use oxc_parser::Parser;
use oxc_semantic::{Scoping, SemanticBuilder};
use oxc_span::{SourceType, Span};

use super::{
    EvalEngine, EvalValue, LoadedModule, ModuleExports, ModuleId, MAX_SOURCE_NESTING_DEPTH,
};
use crate::ts::error::{TsError, TsSpan};

impl<'a> EvalEngine<'a, '_> {
    fn parse_and_check(
        &self,
        file_display: &str,
        source_alloc: &'a str,
        source_type: SourceType,
    ) -> Result<(&'a Program<'a>, Scoping), TsError> {
        check_source_nesting_depth(file_display, source_alloc, MAX_SOURCE_NESTING_DEPTH)?;
        let parsed = Parser::new(self.allocator, source_alloc, source_type).parse();
        if let Some(diag) = parsed.diagnostics.first() {
            let offset = diag.labels.first().map(|l| l.offset()).unwrap_or(0);
            return Err(TsError::parse(
                TsSpan::from_offset(file_display, source_alloc, offset),
                diag.to_string(),
            ));
        }
        if parsed.fatal_error {
            return Err(TsError::parse(
                TsSpan::file_start(file_display),
                "fatal syntax error while parsing module",
            ));
        }

        let program_ref: &'a Program<'a> = self.allocator.alloc(parsed.program);
        let semantic = SemanticBuilder::new()
            .with_check_syntax_error(true)
            .build(program_ref);
        if let Some(diag) = semantic.diagnostics.first() {
            let offset = diag.labels.first().map(|l| l.offset()).unwrap_or(0);
            return Err(TsError::semantic(
                TsSpan::from_offset(file_display, source_alloc, offset),
                diag.to_string(),
            ));
        }

        Ok((program_ref, semantic.semantic.into_scoping()))
    }

    pub(super) fn eval_source_module(
        &mut self,
        canonical_path: Option<&Path>,
        file_display: &str,
        raw_source: &str,
        source_type: SourceType,
        depth: usize,
    ) -> Result<ModuleExports<'a>, TsError> {
        if depth > self.opts.max_import_depth {
            return Err(TsError::eval(
                TsSpan::file_start(file_display),
                format!(
                    "module import depth exceeded maximum ({})",
                    self.opts.max_import_depth
                ),
            ));
        }

        if let Some(cp) = canonical_path {
            if let Some(cached) = self.module_cache.get(cp) {
                return Ok(cached.clone());
            }
            if let Some(pos) = self.visiting_stack.iter().position(|p| p == cp) {
                let mut cycle = self.visiting_stack[pos..].to_vec();
                cycle.push(cp.to_path_buf());
                return Err(TsError::CyclicImport { cycle });
            }
            self.visiting_stack.push(cp.to_path_buf());
        }

        let stripped = raw_source.strip_prefix('\u{FEFF}').unwrap_or(raw_source);
        let source_alloc: &'a str = self.allocator.alloc_str(stripped);
        let (program, scoping) = self.parse_and_check(file_display, source_alloc, source_type)?;

        let dir = canonical_path
            .and_then(|p| p.parent())
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .or_else(|| self.opts.base_dir.clone());

        let mid = ModuleId(self.modules.len());
        self.modules.push(LoadedModule {
            file_display: file_display.to_string(),
            source: source_alloc,
            dir,
            scoping,
        });

        let result = self.eval_program(mid, program, depth);

        if let Some(cp) = canonical_path {
            self.visiting_stack.pop();
            if let Ok(ref exports) = result {
                self.module_cache.insert(cp.to_path_buf(), exports.clone());
            }
        }

        result
    }

    pub(super) fn load_imported_module(
        &mut self,
        from_mid: ModuleId,
        specifier: &str,
        span: Span,
        depth: usize,
    ) -> Result<ModuleExports<'a>, TsError> {
        if !specifier.starts_with("./") && !specifier.starts_with("../") {
            return Err(TsError::import(
                self.span(from_mid, span),
                specifier,
                "only local relative imports (`./...` or `../...`) and `rsis` helpers are supported",
            ));
        }

        let base_dir = self.modules[from_mid.0].dir.clone().ok_or_else(|| {
            TsError::import(
                self.span(from_mid, span),
                specifier,
                "cannot resolve relative import without a base directory (pass --base-dir)",
            )
        })?;

        let resolved = resolve_local_import(&base_dir, specifier).ok_or_else(|| {
            TsError::import(
                self.span(from_mid, span),
                specifier,
                format!(
                    "imported file not found relative to '{}'",
                    base_dir.display()
                ),
            )
        })?;

        let canonical = fs::canonicalize(&resolved)
            .map_err(|err| TsError::io(&resolved, "canonicalizing imported module", err))?;

        if !self.opts.allow_parent_imports {
            if let Some(ref root) = self.import_root {
                if !canonical.starts_with(root) {
                    return Err(TsError::import(
                        self.span(from_mid, span),
                        specifier,
                        format!(
                            "resolved path '{}' escapes project root '{}' (enable allow_parent_imports to permit)",
                            canonical.display(),
                            root.display()
                        ),
                    ));
                }
            }
        }

        if resolved
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            if let Some(cached) = self.module_cache.get(&canonical) {
                return Ok(cached.clone());
            }
            let text = read_file_limited(&resolved, self.opts.max_module_bytes, "reading imported JSON")?;
            let stripped = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
            let json_val: serde_json::Value = serde_json::from_str(stripped).map_err(|source| {
                TsError::Json {
                    path: resolved.clone(),
                    source,
                }
            })?;
            let eval_val = EvalValue::from_json_checked(json_val, self.span(from_mid, span))?;
            let mut exports = ModuleExports {
                default: Some(eval_val.clone()),
                named: IndexMap::new(),
            };
            if let EvalValue::Object(ref obj) = eval_val {
                for (k, v) in &obj.borrow().entries {
                    exports.named.insert(k.clone(), v.clone());
                }
            }
            self.module_cache.insert(canonical, exports.clone());
            return Ok(exports);
        }

        let text = read_file_limited(
            &resolved,
            self.opts.max_module_bytes,
            "reading imported module",
        )?;
        let display = resolved.display().to_string();
        let st = source_type_for_path(&resolved);
        self.eval_source_module(Some(&canonical), &display, &text, st, depth + 1)
    }
}

/// Read a UTF-8 module file while enforcing `max_bytes` both before and during reading.
pub(super) fn read_file_limited(
    path: &Path,
    max_bytes: usize,
    context: &str,
) -> Result<String, TsError> {
    let file = fs::File::open(path).map_err(|err| TsError::io(path, context, err))?;
    let meta = file
        .metadata()
        .map_err(|err| TsError::io(path, context, err))?;
    if meta.len() > max_bytes as u64 {
        return Err(TsError::eval(
            TsSpan::file_start(path.display().to_string()),
            format!(
                "module '{}' is {} bytes, exceeding maximum allowed size of {} bytes",
                path.display(),
                meta.len(),
                max_bytes
            ),
        ));
    }

    let limit = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|err| TsError::io(path, context, err))?;
    if buf.len() > max_bytes {
        return Err(TsError::eval(
            TsSpan::file_start(path.display().to_string()),
            format!(
                "module '{}' exceeded maximum allowed size of {} bytes while reading",
                path.display(),
                max_bytes
            ),
        ));
    }
    String::from_utf8(buf).map_err(|err| {
        TsError::io(
            path,
            context,
            std::io::Error::new(std::io::ErrorKind::InvalidData, err),
        )
    })
}

/// Reject pathologically nested `(`, `[`, or `{` runs (including inside template-literal `${...}`
/// interpolations) before invoking `oxc_parser`, while tracking string, comment, and regex literals
/// accurately so untrusted input cannot bypass the guard or trigger a native parser stack overflow.
fn check_source_nesting_depth(
    file_display: &str,
    source: &str,
    max_depth: usize,
) -> Result<(), TsError> {
    let bytes = source.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut in_template = false;
    let mut template_brace_depths: Vec<usize> = Vec::new();
    let mut in_line_comment = false;
    let mut in_block_comment = false;
    let mut prev_allows_regex = true;

    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
                prev_allows_regex = false;
            }
            i += 1;
            continue;
        }
        if in_template {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'`' {
                in_template = false;
                prev_allows_regex = false;
                i += 1;
                continue;
            }
            if b == b'$' && bytes.get(i + 1) == Some(&b'{') {
                depth += 1;
                if depth > max_depth {
                    return Err(TsError::parse(
                        TsSpan::from_offset(file_display, source, i as u32),
                        format!("source nesting depth exceeded maximum ({max_depth})"),
                    ));
                }
                template_brace_depths.push(depth);
                in_template = false;
                prev_allows_regex = true;
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            in_block_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && prev_allows_regex {
            // Skip JS regex literal `/pattern/flags` (honoring escapes and `[...]` char classes).
            let mut j = i + 1;
            let mut in_class = false;
            let mut closed = false;
            while j < bytes.len() {
                let rb = bytes[j];
                if rb == b'\n' || rb == b'\r' {
                    break;
                }
                if rb == b'\\' {
                    j += 2;
                    continue;
                }
                if rb == b'[' {
                    in_class = true;
                } else if rb == b']' && in_class {
                    in_class = false;
                } else if rb == b'/' && !in_class {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                        j += 1;
                    }
                    closed = true;
                    break;
                }
                j += 1;
            }
            if closed {
                i = j;
                prev_allows_regex = false;
                continue;
            }
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' || b == b'$' {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                i += 1;
            }
            let ident = &source[start..i];
            prev_allows_regex = matches!(
                ident,
                "return"
                    | "throw"
                    | "case"
                    | "in"
                    | "of"
                    | "typeof"
                    | "void"
                    | "delete"
                    | "new"
                    | "else"
                    | "do"
                    | "yield"
                    | "await"
            );
            continue;
        }
        if b.is_ascii_digit() {
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'.')
            {
                i += 1;
            }
            prev_allows_regex = false;
            continue;
        }
        match b {
            b'\'' | b'"' => quote = Some(b),
            b'`' => in_template = true,
            b'(' | b'[' | b'{' => {
                depth += 1;
                if depth > max_depth {
                    return Err(TsError::parse(
                        TsSpan::from_offset(file_display, source, i as u32),
                        format!("source nesting depth exceeded maximum ({max_depth})"),
                    ));
                }
                prev_allows_regex = true;
            }
            b'}' => {
                if template_brace_depths.last() == Some(&depth) {
                    template_brace_depths.pop();
                    depth = depth.saturating_sub(1);
                    in_template = true;
                } else {
                    depth = depth.saturating_sub(1);
                    prev_allows_regex = true;
                }
            }
            b')' | b']' => {
                depth = depth.saturating_sub(1);
                prev_allows_regex = false;
            }
            b',' | b';' | b':' | b'?' | b'=' | b'!' | b'&' | b'|' | b'^' | b'~' | b'+'
            | b'-' | b'*' | b'%' | b'<' | b'>' | b'/' => {
                prev_allows_regex = true;
            }
            _ => {
                prev_allows_regex = false;
            }
        }
        i += 1;
    }
    Ok(())
}

pub(super) fn source_type_for_path(path: &Path) -> SourceType {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("js" | "mjs" | "cjs") => SourceType::mjs(),
        Some("jsx") => SourceType::jsx(),
        Some("tsx") => SourceType::tsx(),
        _ => SourceType::ts(),
    }
}

pub(super) fn resolve_local_import(base_dir: &Path, specifier: &str) -> Option<PathBuf> {
    let candidate = base_dir.join(specifier);
    if candidate.is_file() {
        return Some(candidate);
    }

    // Standard TS ESM convention: `import { x } from "./helper.js"` -> `./helper.ts`
    if let Some(ext) = candidate.extension().and_then(|e| e.to_str()) {
        if ext.eq_ignore_ascii_case("js") {
            let ts = candidate.with_extension("ts");
            if ts.is_file() {
                return Some(ts);
            }
        } else if ext.eq_ignore_ascii_case("mjs") {
            let mts = candidate.with_extension("mts");
            if mts.is_file() {
                return Some(mts);
            }
        }
    }

    for ext in ["ts", "mts", "js", "mjs", "json"] {
        let mut p = candidate.as_os_str().to_os_string();
        p.push(".");
        p.push(ext);
        let path = PathBuf::from(p);
        if path.is_file() {
            return Some(path);
        }
    }

    if candidate.is_dir() {
        for index in ["index.ts", "index.mts", "index.js", "index.mjs", "index.json"] {
            let path = candidate.join(index);
            if path.is_file() {
                return Some(path);
            }
        }
    }

    None
}
