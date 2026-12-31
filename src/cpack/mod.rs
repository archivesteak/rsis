//! CPack External Generator (`1.0`) JSON integration for RSIS.
//!
//! Converts CPack's External Generator JSON metadata (`formatVersionMajor == 1`) plus a staged
//! install tree (`--staging-dir`) and optional user overlay (`--merge <spec.toml>`) into a
//! validated [`InstallerSpec`](crate::spec::InstallerSpec).

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::spec::{
    ArpSpec, FileGlobSpec, InstallerSpec, LicensePageSpec, SpecError, SpecSection,
    SpecVersionInfo, TargetArchSpec, UninstallSpec,
};

/// Errors produced while parsing or converting CPack External Generator metadata.
#[derive(Debug, Error)]
pub enum CPackError {
    #[error("CPack I/O error ({context}): {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse CPack External JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("failed to parse merge overlay TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("unsupported CPack External JSON format version {major}.{minor} (expected 1.x)")]
    UnsupportedFormatVersion { major: u32, minor: u32 },
    #[error("CPack staging directory not specified (pass --staging-dir or set stagingDirectory in JSON)")]
    MissingStagingDir,
    #[error("CPack staging directory does not exist or is not a directory: '{}'", .0.display())]
    StagingDirNotFound(PathBuf),
    #[error("invalid CPack component name '{name}': {reason}")]
    InvalidComponentName { name: String, reason: &'static str },
    #[error("cyclic CPack componentGroups hierarchy involving: {groups}")]
    CyclicComponentGroups { groups: String },
    #[error("CPack manifest defines {count} installationTypes, exceeding maximum (32)")]
    TooManyInstallationTypes { count: usize },
    #[error("failed to merge overlay spec '{}': {message}", path.display())]
    Merge { path: PathBuf, message: String },
    #[error(transparent)]
    Spec(#[from] SpecError),
}

impl CPackError {
    fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }
}

/// Options controlling CPack-to-[`InstallerSpec`] conversion.
#[derive(Debug, Clone, Default)]
pub struct CPackOptions {
    /// Root staging directory produced by CPack (`CPACK_TEMPORARY_DIRECTORY` / `--staging-dir`).
    pub staging_dir: Option<PathBuf>,
    /// Optional TOML spec overlay merged onto the CPack-generated spec (`--merge <spec.toml>`).
    pub merge_spec: Option<PathBuf>,
    /// Optional explicit output `.exe` path overriding CPack's `packageFileName`.
    pub out_file: Option<PathBuf>,
    /// Optional target CPU architecture override (`x86`, `x64`, `arm64`).
    pub arch: Option<TargetArchSpec>,
}

/// Top-level CPack External Generator `1.0` JSON document.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CPackExternalJson {
    #[serde(default = "default_major")]
    pub format_version_major: u32,
    #[serde(default)]
    pub format_version_minor: u32,
    #[serde(default)]
    pub package_name: Option<String>,
    #[serde(default)]
    pub package_version: Option<String>,
    #[serde(default)]
    pub package_vendor: Option<String>,
    #[serde(default)]
    pub package_description_summary: Option<String>,
    #[serde(default)]
    pub package_description_file: Option<String>,
    #[serde(default)]
    pub package_file_name: Option<String>,
    #[serde(default)]
    pub package_install_directory: Option<String>,
    #[serde(default)]
    pub package_contact: Option<String>,
    #[serde(default)]
    pub package_help_url: Option<String>,
    #[serde(default)]
    pub package_url_info_about: Option<String>,
    #[serde(default)]
    pub package_icon: Option<String>,
    #[serde(default, alias = "resourceFileLicense", alias = "packageLicenseFile")]
    pub license_file: Option<String>,
    #[serde(default)]
    pub staging_directory: Option<String>,
    #[serde(default)]
    pub projects: Vec<CPackProject>,
    #[serde(default)]
    pub components: IndexMap<String, CPackComponent>,
    #[serde(default)]
    pub component_groups: IndexMap<String, CPackComponentGroup>,
    #[serde(default)]
    pub installation_types: IndexMap<String, CPackInstallationType>,
    /// Preserves any additional CPack properties or custom variables.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

fn default_major() -> u32 {
    1
}

/// Project node in CPack External Generator JSON (`projects`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CPackProject {
    #[serde(default)]
    pub project_name: String,
    #[serde(default)]
    pub application_name: String,
    #[serde(default)]
    pub directory: String,
    #[serde(default)]
    pub components: Vec<String>,
    #[serde(default)]
    pub sub_projects: Vec<CPackProject>,
}

/// Installable component entry in CPack External Generator JSON (`components`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CPackComponent {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub is_required: bool,
    #[serde(default)]
    pub is_hidden: bool,
    #[serde(default)]
    pub is_disabled_by_default: bool,
    #[serde(default)]
    pub is_downloaded: bool,
    #[serde(default)]
    pub archive_file: Option<String>,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub installation_types: Vec<String>,
}

/// Component group hierarchy node in CPack External Generator JSON (`componentGroups`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CPackComponentGroup {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub parent_group: Option<String>,
    #[serde(default)]
    pub is_expanded_by_default: bool,
    #[serde(default)]
    pub is_bold: bool,
    #[serde(default)]
    pub components: Vec<String>,
    #[serde(default)]
    pub subgroups: Vec<String>,
}

/// Installation type entry in CPack External Generator JSON (`installationTypes`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CPackInstallationType {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub display_name: Option<String>,
}

/// Parse a CPack External Generator JSON string (stripping any UTF-8 BOM).
pub fn parse_cpack_json(input: &str) -> Result<CPackExternalJson, CPackError> {
    let stripped = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let doc: CPackExternalJson = serde_json::from_str(stripped)?;
    if doc.format_version_major != 1 {
        return Err(CPackError::UnsupportedFormatVersion {
            major: doc.format_version_major,
            minor: doc.format_version_minor,
        });
    }
    Ok(doc)
}

/// Read and parse a CPack External Generator JSON file from disk.
pub fn parse_cpack_file(path: &Path) -> Result<CPackExternalJson, CPackError> {
    let text = std::fs::read_to_string(path)
        .map_err(|err| CPackError::io(format!("reading CPack JSON '{}'", path.display()), err))?;
    parse_cpack_json(&text)
}

/// Load a CPack External Generator JSON file and convert it into an [`InstallerSpec`],
/// applying `--staging-dir` and optional `--merge` overlay.
pub fn from_cpack_file(json_path: &Path, opts: &CPackOptions) -> Result<InstallerSpec, CPackError> {
    let (spec, _warnings) = from_cpack_file_with_warnings(json_path, opts)?;
    Ok(spec)
}

/// Load a CPack External Generator JSON file and convert it into an [`InstallerSpec`] along with
/// non-fatal compatibility warnings (e.g., unsupported CPack fields).
pub fn from_cpack_file_with_warnings(
    json_path: &Path,
    opts: &CPackOptions,
) -> Result<(InstallerSpec, Vec<String>), CPackError> {
    let doc = parse_cpack_file(json_path)?;
    let json_dir = json_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty());
    cpack_to_spec_with_base_dir_and_warnings(&doc, opts, json_dir)
}

/// Convert a parsed [`CPackExternalJson`] document plus [`CPackOptions`] into an [`InstallerSpec`].
pub fn cpack_to_spec(
    cpack: &CPackExternalJson,
    opts: &CPackOptions,
) -> Result<InstallerSpec, CPackError> {
    let (spec, _warnings) = cpack_to_spec_with_base_dir_and_warnings(cpack, opts, None)?;
    Ok(spec)
}

/// Convert a parsed [`CPackExternalJson`] document plus [`CPackOptions`] and an optional CPack
/// metadata directory (for resolving relative `packageIcon` / `licenseFile` paths) into an
/// [`InstallerSpec`].
pub fn cpack_to_spec_with_base_dir(
    cpack: &CPackExternalJson,
    opts: &CPackOptions,
    json_dir: Option<&Path>,
) -> Result<InstallerSpec, CPackError> {
    let (spec, _warnings) = cpack_to_spec_with_base_dir_and_warnings(cpack, opts, json_dir)?;
    Ok(spec)
}

/// Convert a parsed [`CPackExternalJson`] document plus [`CPackOptions`] into an [`InstallerSpec`]
/// and any compatibility warnings.
pub fn cpack_to_spec_with_base_dir_and_warnings(
    cpack: &CPackExternalJson,
    opts: &CPackOptions,
    json_dir: Option<&Path>,
) -> Result<(InstallerSpec, Vec<String>), CPackError> {
    if cpack.format_version_major != 1 {
        return Err(CPackError::UnsupportedFormatVersion {
            major: cpack.format_version_major,
            minor: cpack.format_version_minor,
        });
    }

    let staging_dir = opts
        .staging_dir
        .clone()
        .or_else(|| {
            cpack
                .staging_directory
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
        })
        .ok_or(CPackError::MissingStagingDir)?;

    if !staging_dir.is_dir() {
        return Err(CPackError::StagingDirNotFound(staging_dir));
    }

    let pkg_name = cpack
        .package_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            cpack
                .projects
                .first()
                .map(|p| p.project_name.as_str())
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or("Application")
        .to_string();

    let mut spec = InstallerSpec::new(pkg_name.clone());
    if let Some(arch) = opts.arch {
        spec.arch = arch;
    }

    spec.version = cpack
        .package_version
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned);
    spec.publisher = cpack
        .package_vendor
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned);
    spec.description = cpack
        .package_description_summary
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned);

    // Output executable path (always ensure `.exe` suffix even when version contains dots).
    if let Some(ref explicit_out) = opts.out_file {
        spec.out_file = explicit_out.clone();
    } else if let Some(ref file_name) = cpack.package_file_name {
        let trimmed = file_name.trim();
        if !trimmed.is_empty() {
            let with_ext = if trimmed.to_ascii_lowercase().ends_with(".exe") {
                trimmed.to_string()
            } else {
                format!("{trimmed}.exe")
            };
            spec.out_file = PathBuf::from(with_ext);
        }
    } else {
        let default_exe = match &spec.version {
            Some(v) => format!("{pkg_name}-{v}-setup.exe"),
            None => format!("{pkg_name}-setup.exe"),
        };
        spec.out_file = PathBuf::from(default_exe);
    }

    let mut warnings: Vec<String> = Vec::new();
    for (comp_key, comp) in &cpack.components {
        if !comp.dependencies.is_empty() {
            warnings.push(format!(
                "CPack component '{comp_key}' declares dependencies ({:?}), which are not automatically enforced by RSIS section selection",
                comp.dependencies
            ));
        }
        if comp.is_downloaded {
            warnings.push(format!(
                "CPack component '{comp_key}' sets isDownloaded=true, which is not supported by RSIS offline packaging"
            ));
        }
    }

    // Populate PE version info and optional icon.
    let version_quad = spec.version.as_deref().and_then(normalize_version_quad);
    if version_quad.is_some()
        || spec.publisher.is_some()
        || spec.description.is_some()
        || !pkg_name.is_empty()
    {
        spec.pe.version_info = Some(SpecVersionInfo {
            product_version: version_quad.clone(),
            file_version: version_quad,
            file_description: spec.description.clone().or_else(|| Some(format!("{pkg_name} Installer"))),
            company_name: spec.publisher.clone(),
            product_name: Some(pkg_name.clone()),
            ..SpecVersionInfo::default()
        });
    }

    if let Some(icon_path) = cpack
        .package_icon
        .as_deref()
        .or_else(|| extra_string(&cpack.extra, "CPACK_PACKAGE_ICON"))
        .filter(|s| !s.trim().is_empty())
    {
        spec.pe.icon = Some(resolve_cpack_asset_path(icon_path, json_dir, &staging_dir));
    }

    // Optional license file.
    if let Some(lic_path) = cpack
        .license_file
        .as_deref()
        .or_else(|| extra_string(&cpack.extra, "CPACK_RESOURCE_FILE_LICENSE"))
        .filter(|s| !s.trim().is_empty())
    {
        spec.ui.license = Some(LicensePageSpec {
            file: Some(resolve_cpack_asset_path(lic_path, json_dir, &staging_dir)),
            ..LicensePageSpec::default()
        });
    }

    // Add/Remove Programs metadata + automatic uninstaller.
    spec.auto_uninstall = Some(true);
    spec.uninstall = Some(UninstallSpec::default());
    spec.arp = Some(ArpSpec {
        enabled: true,
        display_name: Some(pkg_name.clone()),
        display_version: spec.version.clone(),
        publisher: spec.publisher.clone(),
        help_link: cpack
            .package_help_url
            .clone()
            .or_else(|| extra_string(&cpack.extra, "CPACK_NSIS_HELP_LINK").map(ToOwned::to_owned)),
        url_info_about: cpack
            .package_url_info_about
            .clone()
            .or_else(|| extra_string(&cpack.extra, "CPACK_NSIS_URL_INFO_ABOUT").map(ToOwned::to_owned)),
        contact: cpack.package_contact.clone(),
        comments: spec.description.clone(),
        ..ArpSpec::default()
    });

    // Map CPack installationTypes -> 1-based RSIS install_types.
    if cpack.installation_types.len() > 32 {
        return Err(CPackError::TooManyInstallationTypes {
            count: cpack.installation_types.len(),
        });
    }
    let mut inst_type_index: IndexMap<String, usize> = IndexMap::new();
    for (key, inst_type) in &cpack.installation_types {
        let id = if inst_type.name.is_empty() {
            key.clone()
        } else {
            inst_type.name.clone()
        };
        let label = inst_type
            .display_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&id)
            .to_string();
        spec.install_types.push(label);
        inst_type_index.insert(id, spec.install_types.len());
        if key != &inst_type.name && !key.is_empty() {
            inst_type_index.entry(key.clone()).or_insert(spec.install_types.len());
        }
    }

    // Build sections from CPack componentGroups + components, or monolithic staging tree.
    spec.sections = build_cpack_sections(cpack, &staging_dir, &inst_type_index)?;

    // Apply optional `--merge <spec>` overlay first so post-merge `arch` governs default
    // `$PROGRAMFILES32` vs `$PROGRAMFILES64` when the overlay did not explicitly set `installDir`.
    let mut overlay_set_install_dir = false;
    if let Some(ref merge_path) = opts.merge_spec {
        let (merged, set_install_dir) = apply_merge_overlay(spec, merge_path)?;
        spec = merged;
        overlay_set_install_dir = set_install_dir;
    }

    if !overlay_set_install_dir {
        let pf = match spec.arch {
            TargetArchSpec::X86 => "$PROGRAMFILES32",
            TargetArchSpec::X64 | TargetArchSpec::Arm64 => "$PROGRAMFILES64",
        };
        if let Some(ref dir) = cpack.package_install_directory {
            let trimmed = dir.trim();
            if !trimmed.is_empty() {
                let normalized = trimmed.replace('/', "\\");
                let is_drive_abs = normalized.len() >= 2
                    && normalized.as_bytes()[0].is_ascii_alphabetic()
                    && normalized.as_bytes()[1] == b':';
                if normalized.starts_with('$') || normalized.starts_with("\\\\") || is_drive_abs {
                    spec.install_dir = Some(normalized);
                } else {
                    spec.install_dir = Some(format!("{pf}\\{normalized}"));
                }
            }
        } else if spec.arch == TargetArchSpec::X86 {
            spec.install_dir = Some(format!("$PROGRAMFILES32\\{pkg_name}"));
        }
    }

    spec.validate()?;
    Ok((spec, warnings))
}

fn resolve_cpack_asset_path(raw: &str, json_dir: Option<&Path>, staging_dir: &Path) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() {
        return p;
    }
    if let Some(jdir) = json_dir {
        let cand = jdir.join(&p);
        if cand.exists() {
            return cand;
        }
    }
    let staged = staging_dir.join(&p);
    if staged.exists() {
        return staged;
    }
    if let Some(jdir) = json_dir {
        jdir.join(p)
    } else {
        p
    }
}

fn validate_safe_component_name(name: &str) -> Result<(), CPackError> {
    if name.is_empty() {
        return Err(CPackError::InvalidComponentName {
            name: name.to_string(),
            reason: "component name must not be empty",
        });
    }
    if name == "." || name == ".." {
        return Err(CPackError::InvalidComponentName {
            name: name.to_string(),
            reason: "component name must not be '.' or '..'",
        });
    }
    if name.contains('/') || name.contains('\\') {
        return Err(CPackError::InvalidComponentName {
            name: name.to_string(),
            reason: "component name must not contain path separators",
        });
    }
    if name.contains(':') || name.contains('\0') {
        return Err(CPackError::InvalidComponentName {
            name: name.to_string(),
            reason: "component name must not contain ':' or NUL characters",
        });
    }
    Ok(())
}

fn extra_string<'a>(extra: &'a BTreeMap<String, serde_json::Value>, key: &str) -> Option<&'a str> {
    extra.get(key).and_then(|v| v.as_str())
}

fn normalize_version_quad(version: &str) -> Option<String> {
    let core = version.split(['-', '+']).next().unwrap_or(version).trim();
    let mut parts = Vec::with_capacity(4);
    for seg in core.split('.') {
        if seg.is_empty() {
            return None;
        }
        let n: u16 = seg.parse().ok()?;
        parts.push(n);
    }
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    while parts.len() < 4 {
        parts.push(0);
    }
    Some(format!("{}.{}.{}.{}", parts[0], parts[1], parts[2], parts[3]))
}

fn build_cpack_sections(
    cpack: &CPackExternalJson,
    staging_dir: &Path,
    inst_type_index: &IndexMap<String, usize>,
) -> Result<Vec<SpecSection>, CPackError> {
    if cpack.components.is_empty() {
        // Monolithic CPack install: stage root directly into a single default section.
        let mut sec = SpecSection::new(
            cpack
                .package_name
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("Main"),
        );
        sec.read_only = true;
        sec.files_glob.push(FileGlobSpec {
            base_dir: staging_dir.to_path_buf(),
            include: vec!["**/*".to_string()],
            exclude: Vec::new(),
            dest_dir: "$INSTDIR".to_string(),
            preserve_structure: true,
            fail_if_empty: false,
            overwrite: Default::default(),
            reserve: false,
            no_compress: false,
        });
        return Ok(vec![sec]);
    }

    let is_single_component = cpack.components.len() == 1;

    // Validate every component key and effective ID upfront before constructing staging paths.
    for (comp_key, comp) in &cpack.components {
        validate_safe_component_name(comp_key)?;
        if !comp.name.is_empty() {
            validate_safe_component_name(&comp.name)?;
        }
    }

    let mut sections = Vec::new();
    let mut visiting_groups: HashSet<String> = HashSet::new();
    let mut visited_groups: HashSet<String> = HashSet::new();
    let mut emitted_components: HashSet<String> = HashSet::new();

    // Top-level component groups (those with no parentGroup matching any key or group.name).
    for (group_key, group) in &cpack.component_groups {
        let has_parent = group
            .parent_group
            .as_deref()
            .is_some_and(|p| !p.is_empty() && find_group_key(&cpack.component_groups, p).is_some());
        if !has_parent {
            if let Some(sec) = build_group_section(
                group_key,
                cpack,
                staging_dir,
                inst_type_index,
                is_single_component,
                &mut visiting_groups,
                &mut visited_groups,
                &mut emitted_components,
            )? {
                sections.push(sec);
            }
        }
    }

    // Detect cyclic componentGroups hierarchies (groups never reachable from any root).
    let unvisited: Vec<String> = cpack
        .component_groups
        .keys()
        .filter(|k| !visited_groups.contains(*k))
        .cloned()
        .collect();
    if !unvisited.is_empty() {
        return Err(CPackError::CyclicComponentGroups {
            groups: unvisited.join(", "),
        });
    }

    // Any remaining ungrouped components.
    for (comp_key, comp) in &cpack.components {
        let id = effective_component_id(comp_key, comp);
        if !emitted_components.insert(id) {
            continue;
        }
        sections.push(build_component_section(
            comp_key,
            comp,
            staging_dir,
            inst_type_index,
            is_single_component,
        )?);
    }

    Ok(sections)
}

fn find_group_key<'a>(
    groups: &'a IndexMap<String, CPackComponentGroup>,
    name_or_key: &str,
) -> Option<&'a str> {
    if let Some((k, _)) = groups.get_key_value(name_or_key) {
        return Some(k.as_str());
    }
    groups
        .iter()
        .find(|(_, g)| !g.name.is_empty() && g.name == name_or_key)
        .map(|(k, _)| k.as_str())
}

fn effective_component_id(key: &str, comp: &CPackComponent) -> String {
    if !comp.name.is_empty() {
        comp.name.clone()
    } else {
        key.to_string()
    }
}

#[allow(clippy::too_many_arguments)]
fn build_group_section(
    group_key: &str,
    cpack: &CPackExternalJson,
    staging_dir: &Path,
    inst_type_index: &IndexMap<String, usize>,
    is_single_component: bool,
    visiting_groups: &mut HashSet<String>,
    visited_groups: &mut HashSet<String>,
    emitted_components: &mut HashSet<String>,
) -> Result<Option<SpecSection>, CPackError> {
    if visiting_groups.contains(group_key) {
        return Err(CPackError::CyclicComponentGroups {
            groups: group_key.to_string(),
        });
    }
    if visited_groups.contains(group_key) {
        return Ok(None);
    }
    let Some(group) = cpack.component_groups.get(group_key) else {
        return Ok(None);
    };
    visiting_groups.insert(group_key.to_string());

    let display = group
        .display_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| (!group.name.is_empty()).then_some(group.name.as_str()))
        .unwrap_or(group_key);

    let mut sec = SpecSection::new(display);
    sec.id = Some(if group.name.is_empty() {
        group_key.to_string()
    } else {
        group.name.clone()
    });
    sec.description = group.description.clone();
    sec.bold = group.is_bold;
    sec.expanded = group.is_expanded_by_default;
    sec.group = true;

    // Collect direct member components listed either in group.components or via comp.group,
    // deduplicating globally across all groups so duplicate section IDs are never emitted.
    for comp_name in &group.components {
        if let Some((ck, comp)) = find_component(&cpack.components, comp_name) {
            let cid = effective_component_id(ck, comp);
            if emitted_components.insert(cid) {
                sec.children.push(build_component_section(
                    ck,
                    comp,
                    staging_dir,
                    inst_type_index,
                    is_single_component,
                )?);
            }
        }
    }
    for (ck, comp) in &cpack.components {
        if comp.group.as_deref() == Some(group_key)
            || (!group.name.is_empty() && comp.group.as_deref() == Some(group.name.as_str()))
        {
            let cid = effective_component_id(ck, comp);
            if emitted_components.insert(cid) {
                sec.children.push(build_component_section(
                    ck,
                    comp,
                    staging_dir,
                    inst_type_index,
                    is_single_component,
                )?);
            }
        }
    }

    // Collect nested subgroups (resolving by key or `group.name` consistently).
    let mut sub_keys: Vec<String> = Vec::new();
    for raw_sub in &group.subgroups {
        if let Some(resolved) = find_group_key(&cpack.component_groups, raw_sub) {
            let owned = resolved.to_string();
            if !sub_keys.contains(&owned) {
                sub_keys.push(owned);
            }
        }
    }
    for (sk, sg) in &cpack.component_groups {
        if (sg.parent_group.as_deref() == Some(group_key)
            || (!group.name.is_empty() && sg.parent_group.as_deref() == Some(group.name.as_str())))
            && !sub_keys.contains(sk)
        {
            sub_keys.push(sk.clone());
        }
    }
    for sk in sub_keys {
        if let Some(child) = build_group_section(
            &sk,
            cpack,
            staging_dir,
            inst_type_index,
            is_single_component,
            visiting_groups,
            visited_groups,
            emitted_components,
        )? {
            sec.children.push(child);
        }
    }

    visiting_groups.remove(group_key);
    visited_groups.insert(group_key.to_string());
    Ok(Some(sec))
}

fn find_component<'a>(
    components: &'a IndexMap<String, CPackComponent>,
    name: &str,
) -> Option<(&'a str, &'a CPackComponent)> {
    if let Some((k, v)) = components.get_key_value(name) {
        return Some((k.as_str(), v));
    }
    components
        .iter()
        .find(|(_, c)| c.name == name)
        .map(|(k, v)| (k.as_str(), v))
}

fn build_component_section(
    comp_key: &str,
    comp: &CPackComponent,
    staging_dir: &Path,
    inst_type_index: &IndexMap<String, usize>,
    is_single_component: bool,
) -> Result<SpecSection, CPackError> {
    validate_safe_component_name(comp_key)?;
    let comp_id = effective_component_id(comp_key, comp);
    validate_safe_component_name(&comp_id)?;
    let display = comp
        .display_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&comp_id);

    let mut sec = SpecSection::new(display);
    sec.id = Some(comp_id.clone());
    sec.description = comp.description.clone();
    sec.read_only = comp.is_required;
    sec.hidden = comp.is_hidden;
    sec.selected = comp.is_required || !comp.is_disabled_by_default;

    for it_name in &comp.installation_types {
        if let Some(&idx) = inst_type_index.get(it_name) {
            if !sec.install_types.contains(&idx) {
                sec.install_types.push(idx);
            }
        }
    }
    sec.install_types.sort_unstable();

    // CPack External Generator stages component trees in `<staging_dir>/<component_name>`.
    // Fall back to `<staging_dir>` only when this is a single-component tree without a subdir.
    let candidate_dir = staging_dir.join(&comp_id);
    let fallback_key_dir = staging_dir.join(comp_key);
    let comp_base = if candidate_dir.is_dir() {
        Some(candidate_dir)
    } else if fallback_key_dir.is_dir() {
        Some(fallback_key_dir)
    } else if is_single_component {
        Some(staging_dir.to_path_buf())
    } else {
        None
    };

    if let Some(base_dir) = comp_base {
        sec.files_glob.push(FileGlobSpec {
            base_dir,
            include: vec!["**/*".to_string()],
            exclude: Vec::new(),
            dest_dir: "$INSTDIR".to_string(),
            preserve_structure: true,
            fail_if_empty: false,
            overwrite: Default::default(),
            reserve: false,
            no_compress: false,
        });
    }

    Ok(sec)
}

/// Merge an external TOML partial overlay onto a CPack-generated [`InstallerSpec`].
///
/// Rejects `.json` overlays cleanly: RSIS declarative specs and overlays use TOML only.
/// Returns `(merged_spec, overlay_explicitly_set_install_dir)`.
fn apply_merge_overlay(
    base: InstallerSpec,
    merge_path: &Path,
) -> Result<(InstallerSpec, bool), CPackError> {
    if merge_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        return Err(CPackError::Merge {
            path: merge_path.to_path_buf(),
            message: "JSON merge overlays are not supported; RSIS uses TOML (`.toml`) for installer specs and overlays".to_string(),
        });
    }

    let text = std::fs::read_to_string(merge_path).map_err(|err| {
        CPackError::io(
            format!("reading CPack merge spec '{}'", merge_path.display()),
            err,
        )
    })?;
    let stripped = text.strip_prefix('\u{FEFF}').unwrap_or(&text);

    if stripped.trim_start().starts_with('{') {
        return Err(CPackError::Merge {
            path: merge_path.to_path_buf(),
            message: "JSON merge overlays are not supported; RSIS uses TOML (`.toml`) for installer specs and overlays".to_string(),
        });
    }

    let toml_val: toml::Value = toml::from_str(stripped)?;
    let overlay_val: serde_json::Value = serde_json::to_value(toml_val).map_err(|err| CPackError::Merge {
        path: merge_path.to_path_buf(),
        message: err.to_string(),
    })?;

    let Some(overlay_obj) = overlay_val.as_object() else {
        return Err(CPackError::Merge {
            path: merge_path.to_path_buf(),
            message: "merge overlay root must be a table/object".to_string(),
        });
    };
    let overlay_set_install_dir =
        overlay_obj.contains_key("installDir") || overlay_obj.contains_key("install_dir");

    let mut base_val = serde_json::to_value(&base)?;
    deep_merge_json(&mut base_val, overlay_val, false);

    let mut merged: InstallerSpec =
        serde_json::from_value(base_val).map_err(|err| CPackError::Merge {
            path: merge_path.to_path_buf(),
            message: err.to_string(),
        })?;

    if merged.base_dir.is_none() {
        merged.base_dir = merge_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf);
    }

    Ok((merged, overlay_set_install_dir))
}

/// Keys whose immediate object children are user-defined string dictionaries rather than
/// schema struct fields (so their keys must NOT be snake_case -> camelCase normalized).
fn is_user_map_field(key: &str) -> bool {
    matches!(
        key,
        "variables"
            | "langStrings"
            | "lang_strings"
            | "licenseLangStrings"
            | "license_lang_strings"
            | "extraKeys"
            | "extra_keys"
            | "strings"
            | "entries"
            | "bindings"
    )
}

/// Deep-merge `overlay` into `target`.
///
/// Object tables are merged recursively (normalizing snake_case schema field names to match
/// camelCase fields in `target` so TOML snake_case overlays never trigger duplicate-field errors);
/// arrays and scalar values from `overlay` replace `target` except:
/// - `sections` / `children`: overlay sections matching an existing section's `id` (or `name`
///   when `id` is absent) merge recursively in-place, while new sections are appended cleanly so
///   overlay `[[sections]]` never wipes out CPack component sections;
/// - additive top-level/section arrays (`shortcuts`, `registry`, `ini`, `envVars`, `dirs`,
///   `steps`, `files`, `filesGlob`, `functions`, `uninstallFunctions`, `languages`) which append
///   cleanly.
fn deep_merge_json(target: &mut serde_json::Value, overlay: serde_json::Value, preserve_keys: bool) {
    match (target, overlay) {
        (serde_json::Value::Object(t_map), serde_json::Value::Object(o_map)) => {
            for (raw_k, o_v) in o_map {
                let k = if preserve_keys {
                    raw_k
                } else {
                    let camel = snake_to_camel(&raw_k);
                    if t_map.contains_key(&camel) {
                        camel
                    } else if t_map.contains_key(&raw_k) {
                        raw_k
                    } else {
                        camel
                    }
                };
                let child_preserve = is_user_map_field(&k);
                match t_map.get_mut(&k) {
                    Some(t_v) => {
                        if t_v.is_array() && o_v.is_array() && (k == "sections" || k == "children")
                        {
                            merge_sections_array(t_v, o_v);
                        } else if t_v.is_array() && o_v.is_array() && is_additive_array_field(&k) {
                            if let (Some(ta), serde_json::Value::Array(oa)) = (t_v.as_array_mut(), o_v)
                            {
                                ta.extend(
                                    oa.into_iter()
                                        .map(|item| normalize_json_keys(item, child_preserve)),
                                );
                            }
                        } else {
                            deep_merge_json(t_v, o_v, child_preserve);
                        }
                    }
                    None => {
                        t_map.insert(k, normalize_json_keys(o_v, child_preserve));
                    }
                }
            }
        }
        (t_slot, o_val) => {
            *t_slot = normalize_json_keys(o_val, preserve_keys);
        }
    }
}

fn find_section_by_id_mut<'a>(
    sections: &'a mut [serde_json::Value],
    id: &str,
) -> Option<&'a mut serde_json::Value> {
    for sec in sections.iter_mut() {
        let matched = sec
            .as_object()
            .and_then(|obj| obj.get("id"))
            .and_then(|v| v.as_str())
            == Some(id);
        if matched {
            return Some(sec);
        }
        if let Some(children) = sec.get_mut("children").and_then(|v| v.as_array_mut()) {
            if let Some(found) = find_section_by_id_mut(children, id) {
                return Some(found);
            }
        }
    }
    None
}

fn find_section_by_name_mut<'a>(
    sections: &'a mut [serde_json::Value],
    name: &str,
) -> Option<&'a mut serde_json::Value> {
    for sec in sections.iter_mut() {
        let matched = sec
            .as_object()
            .and_then(|obj| obj.get("name"))
            .and_then(|v| v.as_str())
            == Some(name);
        if matched {
            return Some(sec);
        }
        if let Some(children) = sec.get_mut("children").and_then(|v| v.as_array_mut()) {
            if let Some(found) = find_section_by_name_mut(children, name) {
                return Some(found);
            }
        }
    }
    None
}

fn merge_sections_array(target: &mut serde_json::Value, overlay: serde_json::Value) {
    let (Some(target_arr), serde_json::Value::Array(overlay_arr)) = (target.as_array_mut(), overlay)
    else {
        return;
    };
    for overlay_sec in overlay_arr {
        let overlay_id = overlay_sec
            .as_object()
            .and_then(|m| m.get("id"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let overlay_name = overlay_sec
            .as_object()
            .and_then(|m| m.get("name"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        if let Some(ref id) = overlay_id {
            if let Some(existing) = find_section_by_id_mut(target_arr, id) {
                deep_merge_json(existing, overlay_sec, false);
                continue;
            }
        } else if let Some(ref name) = overlay_name {
            if let Some(existing) = find_section_by_name_mut(target_arr, name) {
                deep_merge_json(existing, overlay_sec, false);
                continue;
            }
        }
        target_arr.push(normalize_json_keys(overlay_sec, false));
    }
}

fn normalize_json_keys(val: serde_json::Value, preserve_keys: bool) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (raw_k, v) in map {
                let k = if preserve_keys {
                    raw_k
                } else {
                    snake_to_camel(&raw_k)
                };
                let child_preserve = is_user_map_field(&k);
                out.insert(k, normalize_json_keys(v, child_preserve));
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .into_iter()
                .map(|item| normalize_json_keys(item, preserve_keys))
                .collect(),
        ),
        other => other,
    }
}

fn is_additive_array_field(key: &str) -> bool {
    matches!(
        key,
        "sections"
            | "files"
            | "filesGlob"
            | "dirs"
            | "registry"
            | "ini"
            | "shortcuts"
            | "envVars"
            | "steps"
            | "functions"
            | "uninstallFunctions"
            | "languages"
    )
}

fn snake_to_camel(s: &str) -> String {
    if !s.contains('_') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut upper_next = false;
    for ch in s.chars() {
        if ch == '_' {
            upper_next = true;
        } else if upper_next {
            out.push(ch.to_ascii_uppercase());
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cpack_external_1_0_json_and_maps_groups_components() {
        let tmp = std::env::temp_dir().join(format!(
            "rsis_cpack_test_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(tmp.join("runtime"));
        let _ = std::fs::create_dir_all(tmp.join("sdk"));

        let json = r#"{
            "formatVersionMajor": 1,
            "formatVersionMinor": 0,
            "packageName": "AcmeTool",
            "packageVersion": "2.4.1",
            "packageVendor": "Acme Corp",
            "packageDescriptionSummary": "Fast developer utility",
            "packageInstallDirectory": "AcmeTool",
            "installationTypes": {
                "full": { "name": "full", "displayName": "Full" },
                "minimal": { "name": "minimal", "displayName": "Minimal" }
            },
            "componentGroups": {
                "core": {
                    "name": "core",
                    "displayName": "Core",
                    "description": "Core application files",
                    "isExpandedByDefault": true,
                    "isBold": true,
                    "components": ["runtime"]
                }
            },
            "components": {
                "runtime": {
                    "name": "runtime",
                    "displayName": "Runtime",
                    "description": "Main executables",
                    "group": "core",
                    "isRequired": true,
                    "installationTypes": ["full", "minimal"]
                },
                "sdk": {
                    "name": "sdk",
                    "displayName": "Development SDK",
                    "description": "Headers and libs",
                    "isDisabledByDefault": true,
                    "installationTypes": ["full"]
                }
            }
        }"#;

        let doc = parse_cpack_json(json).expect("valid CPack JSON");
        let spec = cpack_to_spec(
            &doc,
            &CPackOptions {
                staging_dir: Some(tmp.clone()),
                ..CPackOptions::default()
            },
        )
        .expect("spec conversion");

        assert_eq!(spec.name, "AcmeTool");
        assert_eq!(spec.version.as_deref(), Some("2.4.1"));
        assert_eq!(spec.publisher.as_deref(), Some("Acme Corp"));
        assert_eq!(spec.install_types, vec!["Full", "Minimal"]);
        assert_eq!(spec.sections.len(), 2);
        assert!(spec.sections[0].group);
        assert_eq!(spec.sections[0].name, "Core");
        assert_eq!(spec.sections[0].children.len(), 1);
        assert!(spec.sections[0].children[0].read_only);
        assert_eq!(spec.sections[0].children[0].install_types, vec![1, 2]);
        assert_eq!(spec.sections[1].name, "Development SDK");
        assert!(!spec.sections[1].selected);
        assert_eq!(spec.sections[1].install_types, vec![1]);
        assert_eq!(spec.auto_uninstall, Some(true));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn merge_overlay_accepts_toml_and_rejects_json() {
        let tmp = std::env::temp_dir().join(format!(
            "rsis_cpack_merge_test_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&tmp);

        let toml_overlay = tmp.join("overlay.toml");
        std::fs::write(
            &toml_overlay,
            r#"
publisher = "Override Corp"

[compression]
codec = "lzma"
solid = true
"#,
        )
        .expect("write toml overlay");

        let json_overlay = tmp.join("overlay.json");
        std::fs::write(&json_overlay, r#"{ "publisher": "Bad JSON" }"#)
            .expect("write json overlay");

        let cpack_json = r#"{
            "formatVersionMajor": 1,
            "formatVersionMinor": 0,
            "packageName": "MergeApp",
            "packageVersion": "1.0.0",
            "packageVendor": "Base Vendor"
        }"#;
        let doc = parse_cpack_json(cpack_json).expect("valid CPack JSON");

        let merged = cpack_to_spec(
            &doc,
            &CPackOptions {
                staging_dir: Some(tmp.clone()),
                merge_spec: Some(toml_overlay),
                ..CPackOptions::default()
            },
        )
        .expect("TOML merge succeeds");
        assert_eq!(merged.publisher.as_deref(), Some("Override Corp"));
        assert_eq!(
            merged.compression.codec,
            crate::spec::CompressionCodecSpec::Lzma
        );
        assert!(merged.compression.solid);

        let err = cpack_to_spec(
            &doc,
            &CPackOptions {
                staging_dir: Some(tmp.clone()),
                merge_spec: Some(json_overlay),
                ..CPackOptions::default()
            },
        )
        .expect_err("JSON merge overlay must be rejected");
        assert!(
            matches!(err, CPackError::Merge { ref message, .. } if message.contains("TOML")),
            "expected TOML-only merge rejection, got: {err}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
