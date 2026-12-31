//! Pure-Rust path-tracking Serde deserializer & unknown-field diagnostic engine with
//! Levenshtein "did you mean ...?" hints (zero external crate dependencies).

use std::cell::RefCell;
use std::rc::Rc;

use serde::de::{
    self, Deserialize, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};

use crate::spec::error::ValidationDiagnostic;

/// Compute the Levenshtein edit distance between two strings (case-insensitive ASCII).
pub fn levenshtein_ci(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().map(|c| c.to_ascii_lowercase()).collect();
    let b: Vec<char> = b.chars().map(|c| c.to_ascii_lowercase()).collect();
    let m = a.len();
    let n = b.len();
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }
    let mut prev: Vec<usize> = (0..=n).collect();
    let mut curr = vec![0usize; n + 1];
    for i in 1..=m {
        curr[0] = i;
        for j in 1..=n {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            curr[j] = (prev[j] + 1)
                .min(curr[j - 1] + 1)
                .min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[n]
}

/// Suggest the closest matching field name from `candidates` using case-insensitive edit distance.
pub fn suggest_closest<'a>(unknown: &str, candidates: &[&'a str]) -> Option<&'a str> {
    if unknown.is_empty() || candidates.is_empty() {
        return None;
    }
    let max_dist = (unknown.len() / 2).clamp(1, 3);
    let mut best: Option<(usize, &'a str)> = None;
    for &cand in candidates {
        let d = levenshtein_ci(unknown, cand);
        if d <= max_dist && best.is_none_or(|(bd, _)| d < bd) {
            best = Some((d, cand));
        }
    }
    best.map(|(_, s)| s)
}

/// Format an unknown-field error message with an optional `"did you mean ...?"` suggestion.
pub fn format_unknown_field(parent_path: &str, key: &str) -> String {
    let candidates = known_fields_for_path(parent_path);
    format_unknown_field_with_candidates(key, candidates)
}

/// Format an unknown-field error message against an explicit list of candidate field names.
pub fn format_unknown_field_with_candidates(key: &str, candidates: &[&str]) -> String {
    if let Some(suggestion) = suggest_closest(key, candidates) {
        format!("unknown field '{key}' (did you mean '{suggestion}'?)")
    } else {
        format!("unknown field '{key}'")
    }
}

/// Normalize concrete array indices (`sections[0].files[2]` -> `sections[].files[]`) and collapse
/// nested section/layout `children[]` chains so lookup against static field tables is exact.
fn normalize_field_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut in_bracket = false;
    for ch in path.chars() {
        match ch {
            '[' => {
                in_bracket = true;
                out.push('[');
            }
            ']' => {
                in_bracket = false;
                out.push(']');
            }
            _ if !in_bracket => out.push(ch),
            _ => {}
        }
    }
    // Collapse recursive `children[].children[]` chains
    while out.contains(".children[].children[]") {
        out = out.replace(".children[].children[]", ".children[]");
    }
    out
}

pub const INSTALLER_SPEC_FIELDS: &[&str] = &[
    "schemaVersion",
    "id",
    "name",
    "nameDa",
    "version",
    "publisher",
    "description",
    "outFile",
    "arch",
    "installDir",
    "installDirAutoAppend",
    "installDirRegKey",
    "sourceDateEpoch",
    "baseDir",
    "silentInstall",
    "silentUninstall",
    "autoClose",
    "showInstDetails",
    "showUninstDetails",
    "allowRootDir",
    "fileBufSizeMb",
    "compression",
    "pe",
    "ui",
    "languages",
    "langStrings",
    "licenseLangStrings",
    "installTypes",
    "customInstallTypeText",
    "noCustomInstallType",
    "componentsOnlyOnCustom",
    "sections",
    "files",
    "filesGlob",
    "dirs",
    "registry",
    "ini",
    "shortcuts",
    "envVars",
    "steps",
    "arp",
    "upgrade",
    "uninstall",
    "autoUninstall",
    "variables",
    "functions",
    "uninstallFunctions",
    "callbacks",
    "uninstallCallbacks",
];

pub const COMPRESSION_SPEC_FIELDS: &[&str] = &[
    "codec",
    "solid",
    "mode",
    "level",
    "dictSizeMb",
    "datablockOptimize",
];

pub const PE_SPEC_FIELDS: &[&str] = &[
    "requestExecutionLevel",
    "xpStyle",
    "dpiAware",
    "dpiAwareness",
    "longPathAware",
    "supportedOs",
    "maxVersionTested",
    "gdiScaling",
    "disableWindowFiltering",
    "segmentHeap",
    "activeCodePage",
    "customManifestAppends",
    "versionInfo",
    "icon",
    "uninstallIcon",
    "extraIcons",
    "branding",
    "crcCheck",
    "allowSkipFiles",
    "dllCharacteristicsAdd",
    "dllCharacteristicsRemove",
    "subsystemVersion",
];

pub const VERSION_INFO_FIELDS: &[&str] = &[
    "productVersion",
    "fileVersion",
    "fileDescription",
    "companyName",
    "legalCopyright",
    "originalFilename",
    "productName",
    "comments",
    "extraKeys",
];

pub const BRANDING_FIELDS: &[&str] = &["text", "trim", "images"];
pub const BRANDING_IMAGE_FIELDS: &[&str] = &["position", "size", "padding", "dialogUnits"];
pub const EXTRA_ICON_FIELDS: &[&str] = &["resourceId", "path", "langId"];
pub const MANIFEST_APPEND_FIELDS: &[&str] = &["xpath", "xml"];

pub const UI_SPEC_FIELDS: &[&str] = &[
    "theme",
    "uiFile",
    "checkBitmap",
    "windowIcon",
    "headerBitmap",
    "headerBitmapRight",
    "welcomeBitmap",
    "unwelcomeBitmap",
    "bgColor",
    "textColor",
    "headerTransparentText",
    "windowSize",
    "resizable",
    "colorScheme",
    "backdrop",
    "cornerPreference",
    "accentColor",
    "font",
    "bgGradient",
    "bgFont",
    "installColors",
    "licenseBg",
    "progressSmooth",
    "progressColored",
    "caption",
    "uninstallCaption",
    "completedText",
    "buttonTexts",
    "spaceTexts",
    "fileErrorText",
    "welcome",
    "license",
    "startMenu",
    "finish",
    "pages",
    "enableLastPageCancel",
    "uninstEnableLastPageCancel",
];

pub const SPEC_PAGE_FIELDS: &[&str] = &[
    "kind",
    "dlgId",
    "preFunc",
    "showFunc",
    "leaveFunc",
    "onCreate",
    "onShow",
    "onLeave",
    "caption",
    "headerTitle",
    "headerSubtitle",
    "fullWindow",
    "finishRunChecked",
    "finishReadmeChecked",
    "finishLinkUrl",
    "backText",
    "nextText",
    "clickNextText",
    "cancelText",
    "dirVar",
    "license",
    "flags",
    "parms",
    "controls",
    "layout",
];

pub const SPEC_CUSTOM_CONTROL_FIELDS: &[&str] = &[
    "id",
    "kind",
    "x",
    "y",
    "width",
    "height",
    "text",
    "bindVar",
    "options",
    "checked",
    "flags",
    "onChange",
    "onClick",
    "fontName",
    "fontSize",
    "bold",
    "color",
    "bgColor",
    "bgTransparent",
    "placeholder",
    "tooltip",
    "borderRadius",
    "borderColor",
    "gradientTo",
    "gradientAngle",
    "src",
    "fit",
    "value",
    "min",
    "max",
    "marquee",
    "disabled",
    "hidden",
    "flex",
    "minWidth",
    "minHeight",
    "maxWidth",
    "maxHeight",
    "colSpan",
    "margin",
];

pub const SPEC_LAYOUT_CONTAINER_FIELDS: &[&str] = &[
    "type",
    "id",
    "gap",
    "padding",
    "margin",
    "align",
    "justify",
    "columns",
    "flex",
    "width",
    "height",
    "minWidth",
    "minHeight",
    "maxWidth",
    "maxHeight",
    "colSpan",
    "bgColor",
    "borderColor",
    "borderRadius",
    "gradientTo",
    "gradientAngle",
    "children",
];

pub const SPEC_SECTION_FIELDS: &[&str] = &[
    "id",
    "name",
    "description",
    "selected",
    "readOnly",
    "bold",
    "hidden",
    "expanded",
    "group",
    "children",
    "installTypes",
    "extraSizeKb",
    "files",
    "filesGlob",
    "dirs",
    "registry",
    "ini",
    "shortcuts",
    "envVars",
    "steps",
];

pub const FILE_ENTRY_FIELDS: &[&str] = &[
    "source",
    "inlineBytes",
    "inlineText",
    "dest",
    "overwrite",
    "reserve",
    "noCompress",
    "compressLevel",
    "attributes",
];

pub const FILE_GLOB_FIELDS: &[&str] = &[
    "baseDir",
    "include",
    "exclude",
    "destDir",
    "preserveStructure",
    "failIfEmpty",
    "overwrite",
    "reserve",
    "noCompress",
];

pub const REG_ENTRY_FIELDS: &[&str] = &[
    "root",
    "subkey",
    "name",
    "kind",
    "value",
    "removeOnUninstall",
];

pub const INI_ENTRY_FIELDS: &[&str] = &["file", "section", "key", "value", "removeOnUninstall"];

pub const SHORTCUT_FIELDS: &[&str] = &[
    "link",
    "target",
    "parameters",
    "iconFile",
    "iconIndex",
    "showCmd",
    "hotkey",
    "description",
    "noWorkingDir",
    "removeOnUninstall",
];

pub const ENV_VAR_FIELDS: &[&str] = &[
    "scope",
    "name",
    "value",
    "appendPath",
    "prependPath",
    "removeOnUninstall",
];

pub const INSTALL_DIR_REG_KEY_FIELDS: &[&str] = &["root", "subkey", "valueName", "autoWrite"];

pub const ARP_SPEC_FIELDS: &[&str] = &[
    "enabled",
    "registryRoot",
    "registryKey",
    "displayName",
    "displayVersion",
    "publisher",
    "displayIcon",
    "installLocation",
    "uninstallString",
    "quietUninstallString",
    "urlInfoAbout",
    "helpLink",
    "urlUpdateInfo",
    "contact",
    "comments",
    "estimatedSizeKb",
    "noModify",
    "noRepair",
];

pub const UPGRADE_SPEC_FIELDS: &[&str] = &[
    "mode",
    "onFailure",
    "verifyPublisher",
    "authorizedKeys",
    "allowDowngrade",
    "minUpgradeVersion",
    "legacyMigration",
    "verifyTarget",
    "closeProcesses",
    "registryRoot",
    "registryKey",
    "failurePrompt",
    "processCloseTimeoutMs",
];

pub const UNINSTALL_SPEC_FIELDS: &[&str] = &[
    "enabled",
    "autoUninstall",
    "autoCleanup",
    "filename",
    "payload",
    "deleteInstallDir",
    "steps",
    "sections",
    "pages",
];

pub const CALLBACKS_FIELDS: &[&str] = &[
    "onInit",
    "onInstSuccess",
    "onInstFailed",
    "onUserAbort",
    "onGuiInit",
    "onGuiEnd",
    "onMouseOverSection",
    "onVerifyInstDir",
    "onSelChange",
    "onRebootFailed",
];

pub const FUNCTION_FIELDS: &[&str] = &["name", "params", "body"];
pub const LANGUAGE_FIELDS: &[&str] = &["langId", "name", "fontName", "fontSize", "rtl", "file", "strings"];
pub const WELCOME_FIELDS: &[&str] = &["title", "text", "nextButtonText"];
pub const LICENSE_FIELDS: &[&str] = &[
    "file",
    "text",
    "rtf",
    "langString",
    "forceSelection",
    "headerText",
    "buttonText",
];
pub const START_MENU_FIELDS: &[&str] = &[
    "defaultFolder",
    "registryRoot",
    "registryKey",
    "registryValue",
    "disableCheckbox",
    "varName",
];
pub const FINISH_FIELDS: &[&str] = &[
    "title",
    "text",
    "run",
    "runParameters",
    "runText",
    "runChecked",
    "showReadme",
    "showReadmeText",
    "showReadmeChecked",
    "linkText",
    "linkLocation",
    "rebootSupport",
];
pub const FONT_FIELDS: &[&str] = &["faceName", "size"];
pub const BG_GRADIENT_FIELDS: &[&str] = &["topRgb", "bottomRgb", "textRgb"];
pub const BG_FONT_FIELDS: &[&str] = &["faceName", "height", "weight", "italic", "underline", "strikeOut"];
pub const WINDOW_SIZE_FIELDS: &[&str] = &["width", "height"];
pub const BUTTON_TEXTS_FIELDS: &[&str] = &["back", "next", "cancel", "close", "install", "uninstall", "details"];
pub const FILE_ERROR_TEXT_FIELDS: &[&str] = &["withIgnore", "withoutIgnore"];

/// Return canonical camelCase field names for a normalized spec path (for `"did you mean"` hints).
pub fn known_fields_for_path(parent_path: &str) -> &'static [&'static str] {
    let norm = normalize_field_path(parent_path);
    match norm.as_str() {
        "" => INSTALLER_SPEC_FIELDS,
        "compression" => COMPRESSION_SPEC_FIELDS,
        "pe" => PE_SPEC_FIELDS,
        "pe.versionInfo" => VERSION_INFO_FIELDS,
        "pe.branding" => BRANDING_FIELDS,
        "pe.branding.images[]" => BRANDING_IMAGE_FIELDS,
        "pe.extraIcons[]" => EXTRA_ICON_FIELDS,
        "pe.customManifestAppends[]" => MANIFEST_APPEND_FIELDS,
        "ui" => UI_SPEC_FIELDS,
        "ui.font" => FONT_FIELDS,
        "ui.bgGradient" => BG_GRADIENT_FIELDS,
        "ui.bgFont" => BG_FONT_FIELDS,
        "ui.windowSize" => WINDOW_SIZE_FIELDS,
        "ui.buttonTexts" => BUTTON_TEXTS_FIELDS,
        "ui.fileErrorText" => FILE_ERROR_TEXT_FIELDS,
        "ui.welcome" => WELCOME_FIELDS,
        "ui.license" | "ui.pages[].license" | "uninstall.pages[].license" => LICENSE_FIELDS,
        "ui.startMenu" => START_MENU_FIELDS,
        "ui.finish" => FINISH_FIELDS,
        "ui.pages[]" | "uninstall.pages[]" => SPEC_PAGE_FIELDS,
        "ui.pages[].controls[]" | "uninstall.pages[].controls[]" => SPEC_CUSTOM_CONTROL_FIELDS,
        "languages[]" => LANGUAGE_FIELDS,
        "sections[]"
        | "sections[].children[]"
        | "uninstall.sections[]"
        | "uninstall.sections[].children[]" => SPEC_SECTION_FIELDS,
        "files[]"
        | "sections[].files[]"
        | "sections[].children[].files[]"
        | "uninstall.sections[].files[]"
        | "uninstall.sections[].children[].files[]" => FILE_ENTRY_FIELDS,
        "filesGlob[]"
        | "sections[].filesGlob[]"
        | "sections[].children[].filesGlob[]"
        | "uninstall.sections[].filesGlob[]"
        | "uninstall.sections[].children[].filesGlob[]" => FILE_GLOB_FIELDS,
        "registry[]"
        | "sections[].registry[]"
        | "sections[].children[].registry[]"
        | "uninstall.sections[].registry[]"
        | "uninstall.sections[].children[].registry[]" => REG_ENTRY_FIELDS,
        "ini[]"
        | "sections[].ini[]"
        | "sections[].children[].ini[]"
        | "uninstall.sections[].ini[]"
        | "uninstall.sections[].children[].ini[]" => INI_ENTRY_FIELDS,
        "shortcuts[]"
        | "sections[].shortcuts[]"
        | "sections[].children[].shortcuts[]"
        | "uninstall.sections[].shortcuts[]"
        | "uninstall.sections[].children[].shortcuts[]" => SHORTCUT_FIELDS,
        "envVars[]"
        | "sections[].envVars[]"
        | "sections[].children[].envVars[]"
        | "uninstall.sections[].envVars[]"
        | "uninstall.sections[].children[].envVars[]" => ENV_VAR_FIELDS,
        "installDirRegKey" => INSTALL_DIR_REG_KEY_FIELDS,
        "arp" => ARP_SPEC_FIELDS,
        "upgrade" => UPGRADE_SPEC_FIELDS,
        "uninstall" => UNINSTALL_SPEC_FIELDS,
        "callbacks" | "uninstallCallbacks" => CALLBACKS_FIELDS,
        "functions[]" | "uninstallFunctions[]" => FUNCTION_FIELDS,
        _ => &[],
    }
}

/// Check unknown keys inside untagged `layout` trees in a parsed [`toml::Value`].
pub fn check_toml_layout_unknown_fields(root: &toml::Value, diags: &mut Vec<ValidationDiagnostic>) {
    if let Some(pages) = root
        .get("ui")
        .and_then(|u| u.get("pages"))
        .and_then(|p| p.as_array())
    {
        for (i, page) in pages.iter().enumerate() {
            if let Some(layout) = page.get("layout") {
                check_toml_layout_node(layout, &format!("ui.pages[{i}].layout"), diags);
            }
        }
    }
    if let Some(pages) = root
        .get("uninstall")
        .and_then(|u| u.get("pages"))
        .and_then(|p| p.as_array())
    {
        for (i, page) in pages.iter().enumerate() {
            if let Some(layout) = page.get("layout") {
                check_toml_layout_node(layout, &format!("uninstall.pages[{i}].layout"), diags);
            }
        }
    }
}

fn check_toml_layout_node(val: &toml::Value, path: &str, diags: &mut Vec<ValidationDiagnostic>) {
    let Some(tbl) = val.as_table() else {
        return;
    };
    let (allowed, aliases): (&[&str], &[&str]) = if tbl.contains_key("type") {
        (
            SPEC_LAYOUT_CONTAINER_FIELDS,
            &[
                "min_width",
                "min_height",
                "max_width",
                "max_height",
                "col_span",
                "bg_color",
                "border_color",
                "border_radius",
                "gradient_to",
                "gradient_angle",
            ],
        )
    } else if tbl.contains_key("kind") {
        (
            SPEC_CUSTOM_CONTROL_FIELDS,
            &[
                "bind_var",
                "on_change",
                "on_click",
                "font_name",
                "font_size",
                "bg_color",
                "bg_transparent",
                "border_radius",
                "border_color",
                "gradient_to",
                "gradient_angle",
                "min_width",
                "min_height",
                "max_width",
                "max_height",
                "col_span",
            ],
        )
    } else {
        return;
    };
    for key in tbl.keys() {
        if !allowed.contains(&key.as_str()) && !aliases.contains(&key.as_str()) {
            let full = format!("{path}.{key}");
            diags.push(ValidationDiagnostic::new(
                full,
                format_unknown_field_with_candidates(key, allowed),
            ));
        }
    }
    if let Some(children) = tbl.get("children").and_then(|v| v.as_array()) {
        for (i, ch) in children.iter().enumerate() {
            check_toml_layout_node(ch, &format!("{path}.children[{i}]"), diags);
        }
    }
}

// ============================================================================
// Path-Tracking + Unknown-Field-Capturing Serde Deserializer
// ============================================================================

#[derive(Debug, Clone)]
enum PathSeg {
    Field(String),
    Index(usize),
}

#[derive(Debug, Default)]
struct TrackState {
    stack: Vec<PathSeg>,
    unknowns: Vec<(String, String)>, // (parent_path, unknown_key)
    last_path: String,
}

impl TrackState {
    fn format_segments(segs: &[PathSeg]) -> String {
        let mut out = String::new();
        for seg in segs {
            match seg {
                PathSeg::Field(k) => {
                    if !out.is_empty() {
                        out.push('.');
                    }
                    out.push_str(k);
                }
                PathSeg::Index(i) => {
                    out.push('[');
                    out.push_str(&i.to_string());
                    out.push(']');
                }
            }
        }
        out
    }

    fn current_path(&self) -> String {
        Self::format_segments(&self.stack)
    }

    fn parent_path(&self) -> String {
        if self.stack.is_empty() {
            String::new()
        } else {
            Self::format_segments(&self.stack[..self.stack.len() - 1])
        }
    }

    fn update_last(&mut self) {
        self.last_path = self.current_path();
    }
}

/// Result of path-tracked deserialization, carrying both the deserialized value (or error + path)
/// and every unknown field encountered along the way.
pub struct TrackedDeserializeOutcome<T> {
    pub value: T,
    pub unknown_fields: Vec<ValidationDiagnostic>,
}

/// Error returned when path-tracked deserialization fails.
#[derive(Debug)]
pub struct TrackedDeserializeError<E> {
    pub path: String,
    pub error: E,
}

/// Deserialize `T` from any `serde::Deserializer`, capturing every unknown field path and the
/// exact field path of any deserialization error.
pub fn deserialize_tracked<'de, D, T>(
    deserializer: D,
) -> Result<TrackedDeserializeOutcome<T>, TrackedDeserializeError<D::Error>>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let state = Rc::new(RefCell::new(TrackState::default()));
    let tracked = PathTrackingDeserializer {
        inner: deserializer,
        state: Rc::clone(&state),
    };
    match T::deserialize(tracked) {
        Ok(value) => {
            let unknowns = state
                .borrow()
                .unknowns
                .iter()
                .map(|(parent, key)| {
                    let full_path = if parent.is_empty() {
                        key.clone()
                    } else {
                        format!("{parent}.{key}")
                    };
                    ValidationDiagnostic::new(full_path, format_unknown_field(parent, key))
                })
                .collect();
            Ok(TrackedDeserializeOutcome {
                value,
                unknown_fields: unknowns,
            })
        }
        Err(error) => {
            let path = state.borrow().last_path.clone();
            Err(TrackedDeserializeError { path, error })
        }
    }
}

struct PathTrackingDeserializer<D> {
    inner: D,
    state: Rc<RefCell<TrackState>>,
}

macro_rules! forward_tracked_de {
    ($($method:ident),* $(,)?) => {
        $(
            fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
                self.inner.$method(TrackVisitor {
                    inner: visitor,
                    state: self.state,
                })
            }
        )*
    };
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for PathTrackingDeserializer<D> {
    type Error = D::Error;

    forward_tracked_de!(
        deserialize_any,
        deserialize_bool,
        deserialize_i8,
        deserialize_i16,
        deserialize_i32,
        deserialize_i64,
        deserialize_i128,
        deserialize_u8,
        deserialize_u16,
        deserialize_u32,
        deserialize_u64,
        deserialize_u128,
        deserialize_f32,
        deserialize_f64,
        deserialize_char,
        deserialize_str,
        deserialize_string,
        deserialize_bytes,
        deserialize_byte_buf,
        deserialize_option,
        deserialize_unit,
        deserialize_seq,
        deserialize_map,
        deserialize_identifier,
        deserialize_ignored_any,
    );

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_unit_struct(
            name,
            TrackVisitor {
                inner: visitor,
                state: self.state,
            },
        )
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_newtype_struct(
            name,
            TrackVisitor {
                inner: visitor,
                state: self.state,
            },
        )
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_tuple(
            len,
            TrackVisitor {
                inner: visitor,
                state: self.state,
            },
        )
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_tuple_struct(
            name,
            len,
            TrackVisitor {
                inner: visitor,
                state: self.state,
            },
        )
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_struct(
            name,
            fields,
            TrackVisitor {
                inner: visitor,
                state: self.state,
            },
        )
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_enum(
            name,
            variants,
            TrackVisitor {
                inner: visitor,
                state: self.state,
            },
        )
    }

    fn is_human_readable(&self) -> bool {
        self.inner.is_human_readable()
    }
}

/// Wrapper for map values that intercepts `deserialize_ignored_any` to report unknown fields.
struct ValueTrackingDeserializer<D> {
    inner: D,
    state: Rc<RefCell<TrackState>>,
    key: Option<String>,
}

macro_rules! forward_value_de {
    ($($method:ident),* $(,)?) => {
        $(
            fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
                PathTrackingDeserializer {
                    inner: self.inner,
                    state: self.state,
                }
                .$method(visitor)
            }
        )*
    };
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for ValueTrackingDeserializer<D> {
    type Error = D::Error;

    forward_value_de!(
        deserialize_any,
        deserialize_bool,
        deserialize_i8,
        deserialize_i16,
        deserialize_i32,
        deserialize_i64,
        deserialize_i128,
        deserialize_u8,
        deserialize_u16,
        deserialize_u32,
        deserialize_u64,
        deserialize_u128,
        deserialize_f32,
        deserialize_f64,
        deserialize_char,
        deserialize_str,
        deserialize_string,
        deserialize_bytes,
        deserialize_byte_buf,
        deserialize_option,
        deserialize_unit,
        deserialize_seq,
        deserialize_map,
        deserialize_identifier,
    );

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if let Some(key) = self.key {
            let mut st = self.state.borrow_mut();
            let parent = st.parent_path();
            st.unknowns.push((parent, key));
        }
        self.inner.deserialize_ignored_any(visitor)
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        PathTrackingDeserializer {
            inner: self.inner,
            state: self.state,
        }
        .deserialize_unit_struct(name, visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        PathTrackingDeserializer {
            inner: self.inner,
            state: self.state,
        }
        .deserialize_newtype_struct(name, visitor)
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        PathTrackingDeserializer {
            inner: self.inner,
            state: self.state,
        }
        .deserialize_tuple(len, visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        PathTrackingDeserializer {
            inner: self.inner,
            state: self.state,
        }
        .deserialize_tuple_struct(name, len, visitor)
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        PathTrackingDeserializer {
            inner: self.inner,
            state: self.state,
        }
        .deserialize_struct(name, fields, visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        PathTrackingDeserializer {
            inner: self.inner,
            state: self.state,
        }
        .deserialize_enum(name, variants, visitor)
    }

    fn is_human_readable(&self) -> bool {
        self.inner.is_human_readable()
    }
}

struct TrackVisitor<V> {
    inner: V,
    state: Rc<RefCell<TrackState>>,
}

impl<'de, V: Visitor<'de>> Visitor<'de> for TrackVisitor<V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.expecting(f)
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        self.inner.visit_bool(v)
    }
    fn visit_i8<E: de::Error>(self, v: i8) -> Result<Self::Value, E> {
        self.inner.visit_i8(v)
    }
    fn visit_i16<E: de::Error>(self, v: i16) -> Result<Self::Value, E> {
        self.inner.visit_i16(v)
    }
    fn visit_i32<E: de::Error>(self, v: i32) -> Result<Self::Value, E> {
        self.inner.visit_i32(v)
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        self.inner.visit_i64(v)
    }
    fn visit_i128<E: de::Error>(self, v: i128) -> Result<Self::Value, E> {
        self.inner.visit_i128(v)
    }
    fn visit_u8<E: de::Error>(self, v: u8) -> Result<Self::Value, E> {
        self.inner.visit_u8(v)
    }
    fn visit_u16<E: de::Error>(self, v: u16) -> Result<Self::Value, E> {
        self.inner.visit_u16(v)
    }
    fn visit_u32<E: de::Error>(self, v: u32) -> Result<Self::Value, E> {
        self.inner.visit_u32(v)
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        self.inner.visit_u64(v)
    }
    fn visit_u128<E: de::Error>(self, v: u128) -> Result<Self::Value, E> {
        self.inner.visit_u128(v)
    }
    fn visit_f32<E: de::Error>(self, v: f32) -> Result<Self::Value, E> {
        self.inner.visit_f32(v)
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        self.inner.visit_f64(v)
    }
    fn visit_char<E: de::Error>(self, v: char) -> Result<Self::Value, E> {
        self.inner.visit_char(v)
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        self.inner.visit_str(v)
    }
    fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
        self.inner.visit_borrowed_str(v)
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        self.inner.visit_string(v)
    }
    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        self.inner.visit_bytes(v)
    }
    fn visit_borrowed_bytes<E: de::Error>(self, v: &'de [u8]) -> Result<Self::Value, E> {
        self.inner.visit_borrowed_bytes(v)
    }
    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
        self.inner.visit_byte_buf(v)
    }
    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.inner.visit_none()
    }
    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        self.inner.visit_some(PathTrackingDeserializer {
            inner: deserializer,
            state: self.state,
        })
    }
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.inner.visit_unit()
    }
    fn visit_newtype_struct<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        self.inner.visit_newtype_struct(PathTrackingDeserializer {
            inner: deserializer,
            state: self.state,
        })
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        self.inner.visit_seq(TrackSeqAccess {
            inner: seq,
            state: self.state,
            index: 0,
        })
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        self.inner.visit_map(TrackMapAccess {
            inner: map,
            state: self.state,
            current_key: None,
            pushed: false,
        })
    }
    fn visit_enum<A: EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
        self.inner.visit_enum(TrackEnumAccess {
            inner: data,
            state: self.state,
        })
    }
}

struct TrackSeqAccess<A> {
    inner: A,
    state: Rc<RefCell<TrackState>>,
    index: usize,
}

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for TrackSeqAccess<A> {
    type Error = A::Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        let idx = self.index;
        self.index += 1;
        {
            let mut st = self.state.borrow_mut();
            st.stack.push(PathSeg::Index(idx));
            st.update_last();
        }
        let res = self.inner.next_element_seed(TrackedSeed {
            inner: seed,
            state: Rc::clone(&self.state),
        });
        self.state.borrow_mut().stack.pop();
        res
    }

    fn size_hint(&self) -> Option<usize> {
        self.inner.size_hint()
    }
}

struct TrackedSeed<T> {
    inner: T,
    state: Rc<RefCell<TrackState>>,
}

impl<'de, T: DeserializeSeed<'de>> DeserializeSeed<'de> for TrackedSeed<T> {
    type Value = T::Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        self.inner.deserialize(PathTrackingDeserializer {
            inner: deserializer,
            state: self.state,
        })
    }
}

struct TrackMapAccess<A> {
    inner: A,
    state: Rc<RefCell<TrackState>>,
    current_key: Option<String>,
    pushed: bool,
}

impl<A> Drop for TrackMapAccess<A> {
    fn drop(&mut self) {
        if self.pushed {
            self.state.borrow_mut().stack.pop();
            self.pushed = false;
        }
    }
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for TrackMapAccess<A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        if self.pushed {
            self.state.borrow_mut().stack.pop();
            self.pushed = false;
        }
        self.current_key = None;
        let captured = Rc::new(RefCell::new(None::<String>));
        let res = self.inner.next_key_seed(KeyCaptureSeed {
            inner: seed,
            captured: Rc::clone(&captured),
        })?;
        if res.is_some() {
            let key = captured.borrow_mut().take().unwrap_or_default();
            self.current_key = Some(key.clone());
            {
                let mut st = self.state.borrow_mut();
                st.stack.push(PathSeg::Field(key));
                st.update_last();
            }
            self.pushed = true;
        }
        Ok(res)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let key = self.current_key.clone();
        let res = self.inner.next_value_seed(ValueCaptureSeed {
            inner: seed,
            state: Rc::clone(&self.state),
            key,
        });
        if self.pushed {
            self.state.borrow_mut().stack.pop();
            self.pushed = false;
        }
        res
    }

    fn size_hint(&self) -> Option<usize> {
        self.inner.size_hint()
    }
}

struct ValueCaptureSeed<V> {
    inner: V,
    state: Rc<RefCell<TrackState>>,
    key: Option<String>,
}

impl<'de, V: DeserializeSeed<'de>> DeserializeSeed<'de> for ValueCaptureSeed<V> {
    type Value = V::Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        self.inner.deserialize(ValueTrackingDeserializer {
            inner: deserializer,
            state: self.state,
            key: self.key,
        })
    }
}

struct KeyCaptureSeed<K> {
    inner: K,
    captured: Rc<RefCell<Option<String>>>,
}

impl<'de, K: DeserializeSeed<'de>> DeserializeSeed<'de> for KeyCaptureSeed<K> {
    type Value = K::Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        self.inner.deserialize(KeyCaptureDeserializer {
            inner: deserializer,
            captured: self.captured,
        })
    }
}

struct KeyCaptureDeserializer<D> {
    inner: D,
    captured: Rc<RefCell<Option<String>>>,
}

macro_rules! forward_key_de {
    ($($method:ident),* $(,)?) => {
        $(
            fn $method<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
                self.inner.$method(KeyCaptureVisitor {
                    inner: visitor,
                    captured: self.captured,
                })
            }
        )*
    };
}

impl<'de, D: Deserializer<'de>> Deserializer<'de> for KeyCaptureDeserializer<D> {
    type Error = D::Error;

    forward_key_de!(
        deserialize_any,
        deserialize_bool,
        deserialize_i8,
        deserialize_i16,
        deserialize_i32,
        deserialize_i64,
        deserialize_i128,
        deserialize_u8,
        deserialize_u16,
        deserialize_u32,
        deserialize_u64,
        deserialize_u128,
        deserialize_f32,
        deserialize_f64,
        deserialize_char,
        deserialize_str,
        deserialize_string,
        deserialize_bytes,
        deserialize_byte_buf,
        deserialize_option,
        deserialize_unit,
        deserialize_seq,
        deserialize_map,
        deserialize_identifier,
        deserialize_ignored_any,
    );

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_unit_struct(name, visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_newtype_struct(
            name,
            KeyCaptureVisitor {
                inner: visitor,
                captured: self.captured,
            },
        )
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_tuple(len, visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_tuple_struct(name, len, visitor)
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_struct(name, fields, visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_enum(name, variants, visitor)
    }

    fn is_human_readable(&self) -> bool {
        self.inner.is_human_readable()
    }
}

struct KeyCaptureVisitor<V> {
    inner: V,
    captured: Rc<RefCell<Option<String>>>,
}

impl<'de, V: Visitor<'de>> Visitor<'de> for KeyCaptureVisitor<V> {
    type Value = V::Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.expecting(f)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        *self.captured.borrow_mut() = Some(v.to_string());
        self.inner.visit_str(v)
    }

    fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
        *self.captured.borrow_mut() = Some(v.to_string());
        self.inner.visit_borrowed_str(v)
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        *self.captured.borrow_mut() = Some(v.clone());
        self.inner.visit_string(v)
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        *self.captured.borrow_mut() = Some(v.to_string());
        self.inner.visit_u64(v)
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        *self.captured.borrow_mut() = Some(v.to_string());
        self.inner.visit_i64(v)
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        if let Ok(s) = std::str::from_utf8(v) {
            *self.captured.borrow_mut() = Some(s.to_string());
        }
        self.inner.visit_bytes(v)
    }

    fn visit_borrowed_bytes<E: de::Error>(self, v: &'de [u8]) -> Result<Self::Value, E> {
        if let Ok(s) = std::str::from_utf8(v) {
            *self.captured.borrow_mut() = Some(s.to_string());
        }
        self.inner.visit_borrowed_bytes(v)
    }
}

struct TrackEnumAccess<A> {
    inner: A,
    state: Rc<RefCell<TrackState>>,
}

impl<'de, A: EnumAccess<'de>> EnumAccess<'de> for TrackEnumAccess<A> {
    type Error = A::Error;
    type Variant = TrackVariantAccess<A::Variant>;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let (val, variant) = self.inner.variant_seed(seed)?;
        Ok((
            val,
            TrackVariantAccess {
                inner: variant,
                state: self.state,
            },
        ))
    }
}

struct TrackVariantAccess<A> {
    inner: A,
    state: Rc<RefCell<TrackState>>,
}

impl<'de, A: VariantAccess<'de>> VariantAccess<'de> for TrackVariantAccess<A> {
    type Error = A::Error;

    fn unit_variant(self) -> Result<(), Self::Error> {
        self.inner.unit_variant()
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        self.inner.newtype_variant_seed(TrackedSeed {
            inner: seed,
            state: self.state,
        })
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.tuple_variant(
            len,
            TrackVisitor {
                inner: visitor,
                state: self.state,
            },
        )
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.struct_variant(
            fields,
            TrackVisitor {
                inner: visitor,
                state: self.state,
            },
        )
    }
}
