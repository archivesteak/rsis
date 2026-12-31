//! Declarative RSIS Installer Specification (`InstallerSpec`), TOML/stdin parsing,
//! Draft 2020-12 JSON Schema generation (for Taplo/IDE TOML completion), fluent Pure-Rust
//! builder, deterministic glob resolution, validation, and direct lowering into [`BuildUnit`].

pub mod ast;
pub mod builder;
pub mod error;
pub mod lower;
pub mod model;
pub mod resolve;
pub mod script;
pub mod unknown_fields;
pub mod validate;

use std::io::Read;
use std::path::{Path, PathBuf};

pub use ast::{BinaryOp, BuiltinVarSpec, Expr, ListOpKind, Stmt, StrOpKind, UnaryOp, WinVerFieldSpec};
pub use crate::compiler::build_unit;
pub use crate::compiler::build_unit::{
    BuildUnit, Mui2PePreset, PlannedLanguageInfo, UninstallerPayloadMode, UsedDialogs,
};
pub use builder::{
    ArpBuilder, BuiltControl, BuiltSection, BuiltUninstall, CallbacksBuilder, ControlBuilder,
    FileGlobBuilder, FinishPageBuilder, Installer, LayoutBuilder, PeBuilder, ScreenBuilder,
    SectionBuilder, ShortcutBuilder, UiBuilder, UninstallBuilder, UpgradeBuilder,
};
pub use script::{expr, CanvasBuilder, CanvasNum, CanvasText, IntoPathExpr, Rect, ScriptBuilder};
pub use error::{SpecError, ValidationDiagnostic};
#[cfg(feature = "compiler")]
pub use crate::compiler::lower_spec;
pub use lower::lower_spec_with_base_dir;
pub use model::{
    ArpSpec, BrandingPositionSpec, BrandingTrimSpec, CallbackAction, CompressModeSpec,
    CompressionCodecSpec, CompressionSpec, CrcCheckSpec, CustomControlKindSpec, DpiAwareSpec,
    EnvScopeSpec, EnvVarSpec, ExecutionLevelSpec, FileEntrySpec, FileGlobSpec, FinishPageSpec,
    ImageFitSpec, IniEntrySpec, InstallerSpec, KnownFolderSpec, LayoutAlignSpec,
    LayoutJustifySpec, LayoutNodeKindSpec, LegacyMigrationPolicySpec, LicenseForceSelectionSpec,
    LicensePageSpec, LongPathAwareSpec, NsDialogOpSpec, OverwriteModeSpec, PageKindSpec, PeSpec,
    RegEntrySpec, RegRootSpec, RegValueKindSpec, ShortcutSpec, ShowDetailsSpec, ShowWindowCmdSpec,
    SilentInstallSpec, SilentUninstallSpec, SpecBgFont, SpecBgGradient, SpecBranding,
    SpecBrandingImage, SpecButtonTexts, SpecCallbacks, SpecCustomControl, SpecEdges, SpecExtraIcon,
    SpecFileErrorText, SpecFont, SpecFunction, SpecInstallColors, SpecInstallDirRegKey,
    SpecLanguage, SpecLayoutContainer, SpecLayoutNode, SpecLicenseBg, SpecManifestAppend, SpecPage,
    SpecSection, SpecSpaceTexts, SpecVersionInfo, StartMenuOpSpec, StartMenuSpec,
    SupportedOsListSpec, TargetArchSpec, UiBackdropSpec, UiColorSchemeSpec,
    UiCornerPreferenceSpec, UiSpec, UiTheme, UiWindowSizeSpec, UninstallSpec,
    UpgradeFailurePolicySpec, UpgradeModeSpec, UpgradeSpec, UserInfoOpSpec, WelcomePageSpec,
    IDD_NATIVE_CUSTOM, IDD_NATIVE_FINISH, IDD_NATIVE_WELCOME, MAX_DICT_SIZE_MB,
    SPEC_SCHEMA_VERSION,
};
pub use resolve::{
    expand_file_glob, expand_file_glob_checked, normalize_rel_path, resolve_host_path,
    resolve_host_path_checked, ResolvedFile,
};

/// Input serialization format for [`from_reader_with_base_dir`] (TOML only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SpecFormat {
    #[default]
    Toml,
}

const JSON_SPEC_REJECTED_MSG: &str =
    "JSON installer specs are not supported; RSIS declarative specs use TOML (`.toml`) only";

/// Parse an [`InstallerSpec`] from TOML text (stripping any leading UTF-8 BOM) with strict
/// unknown-field diagnostics and `"did you mean ...?"` suggestions.
pub fn from_toml(input: &str) -> Result<InstallerSpec, SpecError> {
    let stripped = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    if stripped.trim_start().starts_with('{') {
        return Err(SpecError::unsupported_format("json", JSON_SPEC_REJECTED_MSG));
    }
    let val: toml::Value = toml::from_str(stripped)?;
    let mut layout_unknowns = Vec::new();
    unknown_fields::check_toml_layout_unknown_fields(&val, &mut layout_unknowns);
    match unknown_fields::deserialize_tracked::<_, InstallerSpec>(val) {
        Ok(outcome) => {
            let mut unknowns = outcome.unknown_fields;
            unknowns.extend(layout_unknowns);
            if !unknowns.is_empty() {
                return Err(SpecError::Validation(unknowns));
            }
            Ok(outcome.value)
        }
        Err(err) => {
            if err.path.is_empty() {
                Err(SpecError::Toml(err.error))
            } else {
                Err(SpecError::validation(err.path, err.error.message()))
            }
        }
    }
}

/// Serialize an [`InstallerSpec`] to pretty-printed TOML text.
pub fn to_toml_pretty(spec: &InstallerSpec) -> Result<String, SpecError> {
    let val = toml::Value::try_from(spec)?;
    Ok(toml::to_string_pretty(&val)?)
}

/// Parse an [`InstallerSpec`] from any TOML reader (e.g. `stdin`) with an explicit `base_dir` for
/// resolving relative file/glob/resource paths (`--stdin --format toml --base-dir`).
pub fn from_reader_with_base_dir<R: Read>(
    mut reader: R,
    format: SpecFormat,
    base_dir: Option<PathBuf>,
) -> Result<InstallerSpec, SpecError> {
    let mut text = String::new();
    reader
        .read_to_string(&mut text)
        .map_err(|err| SpecError::io("reading installer spec stream", err))?;
    from_str_with_base_dir(&text, format, base_dir)
}

/// Parse an [`InstallerSpec`] from TOML text and attach `base_dir` if `spec.base_dir` is unset.
pub fn from_str_with_base_dir(
    text: &str,
    format: SpecFormat,
    base_dir: Option<PathBuf>,
) -> Result<InstallerSpec, SpecError> {
    let mut spec = match format {
        SpecFormat::Toml => from_toml(text)?,
    };
    if spec.base_dir.is_none() {
        spec.base_dir = base_dir;
    }
    Ok(spec)
}

/// Load an [`InstallerSpec`] from a `.toml` file on disk, setting `base_dir` to the
/// spec file's parent directory when unspecified inside the spec.
///
/// Rejects `.json` files cleanly with [`SpecError::UnsupportedFormat`].
pub fn from_file(path: &Path) -> Result<InstallerSpec, SpecError> {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if ext.eq_ignore_ascii_case("json") {
            return Err(SpecError::unsupported_format("json", JSON_SPEC_REJECTED_MSG));
        }
    }
    let text = std::fs::read_to_string(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            SpecError::MissingFile {
                kind: "installer spec",
                path: path.to_path_buf(),
            }
        } else {
            SpecError::io(format!("reading spec file '{}'", path.display()), err)
        }
    })?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf);
    from_str_with_base_dir(&text, SpecFormat::Toml, parent)
}

/// Generate the Draft 2020-12 JSON Schema for [`InstallerSpec`] (requires `feature = "schema"`).
#[cfg(feature = "schema")]
pub fn spec_json_schema() -> schemars::Schema {
    schemars::schema_for!(InstallerSpec)
}

/// Generate a pretty-printed Draft 2020-12 JSON Schema string for [`InstallerSpec`].
#[cfg(feature = "schema")]
pub fn spec_json_schema_pretty() -> Result<String, SpecError> {
    let schema = spec_json_schema();
    Ok(serde_json::to_string_pretty(&schema)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_toml_only_and_rejects_json_specs() {
        let toml_src = r#"
schemaVersion = 1
name = "MyApp"
version = "1.2.3"
publisher = "Acme"
autoUninstall = true

[compression]
codec = "zstd"
solid = true
level = 6

[[files]]
inlineBytes = [1, 2, 3, 4]
dest = "$INSTDIR\\app.bin"
"#;
        let from_t = from_toml(toml_src).expect("valid TOML");
        assert_eq!(from_t.name, "MyApp");
        assert_eq!(from_t.compression.codec, CompressionCodecSpec::Zstd);
        assert!(from_t.compression.solid);
        from_t.validate().expect("spec validates");

        let from_r = from_reader_with_base_dir(
            toml_src.as_bytes(),
            SpecFormat::Toml,
            Some(PathBuf::from("C:\\project")),
        )
        .expect("reader TOML");
        assert_eq!(from_r.base_dir, Some(PathBuf::from("C:\\project")));

        // Roundtrip serialization through `to_toml_pretty` -> `from_toml`.
        let serialized = to_toml_pretty(&from_t).expect("serialize TOML");
        let reparsed = from_toml(&serialized).expect("reparse TOML");
        assert_eq!(from_t, reparsed);

        // JSON content must be rejected cleanly with UnsupportedFormat.
        let json_src = r#"{ "schemaVersion": 1, "name": "MyApp" }"#;
        let err = from_toml(json_src).expect_err("JSON text must be rejected");
        assert!(
            matches!(err, SpecError::UnsupportedFormat { ref format, .. } if format == "json"),
            "unexpected error: {err}"
        );

        let err_reader = from_reader_with_base_dir(
            json_src.as_bytes(),
            SpecFormat::Toml,
            None,
        )
        .expect_err("JSON reader must be rejected");
        assert!(matches!(err_reader, SpecError::UnsupportedFormat { .. }));

        // `.json` file paths must be rejected cleanly.
        let err_file = from_file(Path::new("installer.json")).expect_err(".json file rejected");
        assert!(
            matches!(err_file, SpecError::UnsupportedFormat { ref format, .. } if format == "json"),
            "unexpected error: {err_file}"
        );
    }

    #[test]
    fn validation_reports_field_paths() {
        let mut spec = InstallerSpec::new("");
        spec.schema_version = 99;
        spec.compression.codec = CompressionCodecSpec::Lzma;
        spec.compression.dict_size_mb = 512;
        spec.steps.push(Stmt::Break);
        let diags = spec.validate_all();
        let paths: Vec<&str> = diags.iter().map(|d| d.path.as_str()).collect();
        assert!(paths.contains(&"schemaVersion"));
        assert!(paths.contains(&"name"));
        assert!(paths.contains(&"compression.dictSizeMb"));
        assert!(paths.contains(&"steps[0]"));
    }

    #[test]
    fn fluent_builder_lowers_with_auto_uninstall_and_arp() {
        let unit = Installer::new("DemoApp")
            .version("2.0.0")
            .publisher("DemoCo")
            .compression(CompressionCodecSpec::Zstd, Some(3))
            .file_bytes(b"hello world".to_vec(), "$INSTDIR\\demo.txt")
            .shortcut("$DESKTOP\\Demo.lnk", "$INSTDIR\\demo.txt")
            .auto_uninstall(true)
            .uninstaller_payload(UninstallerPayloadMode::Compact)
            .lower()
            .expect("lower fluent spec");

        assert!(unit.has_uninstaller());
        assert_eq!(unit.install_assets.len(), 1);
        assert!(!unit.install_manifest.sections.is_empty());
        assert!(!unit.install_manifest.pages.is_empty());
        let encoded = unit.install_manifest.encode().expect("encode manifest");
        let decoded = rsis_core::vm::RsisManifest::decode(&encoded).expect("manifest roundtrip");
        assert_eq!(decoded, unit.install_manifest);
    }

    #[cfg(feature = "schema")]
    #[test]
    fn generates_draft_2020_12_json_schema() {
        let json = spec_json_schema_pretty().expect("schema generation");
        let val: serde_json::Value = serde_json::from_str(&json).expect("valid schema JSON");
        assert!(
            val.get("$schema")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.contains("2020-12")),
            "expected Draft 2020-12 $schema, got: {:?}",
            val.get("$schema")
        );
        assert!(val.get("properties").is_some());
    }
}
