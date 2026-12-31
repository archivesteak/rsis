#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use crate::error::{PeError, Result};
use crate::resource::{ResourceEditor, DEFAULT_LANG_ID, RT_MANIFEST};

/// Standard Win32 `RT_MANIFEST` resource ID (`CREATEPROCESS_MANIFEST_RESOURCE_ID`).
pub const RT_MANIFEST_ID: u16 = 1;

/// Default RSIS version string embedded in `<description>`.
pub const DEFAULT_RSIS_VERSION: &str = "0.2.0";

// Well-known Windows `<supportedOS>` GUIDs (exact matches from manifest.cpp)
pub const GUID_WIN_VISTA: &str = "{e2011457-1546-43c5-a5fe-008deee3d3f0}";
pub const GUID_WIN_7: &str = "{35138b9a-5d96-4fbd-8e2d-a2440225f93a}";
pub const GUID_WIN_8: &str = "{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}";
pub const GUID_WIN_8_1: &str = "{1f676c76-80e1-4239-95bb-83d0f6d0da78}";
pub const GUID_WIN_10: &str = "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}";

/// Supported XPath insertion points for `ManifestAppendCustomString`.
pub const APPEND_PATHS: [&str; 6] = [
    "/",
    "/assembly",
    "/assembly/dependency",
    "/assembly/dependency/dependentAssembly",
    "/assembly/compatibility/application",
    "/assembly/application/windowsSettings",
];

/// UAC execution level (`RequestExecutionLevel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum ExecutionLevel {
    None,
    User,
    Highest,
    Admin,
}

impl ExecutionLevel {
    pub fn as_xml_attr(self) -> Option<&'static str> {
        match self {
            ExecutionLevel::None => None,
            ExecutionLevel::User => Some("asInvoker"),
            ExecutionLevel::Highest => Some("highestAvailable"),
            ExecutionLevel::Admin => Some("requireAdministrator"),
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "none" => Ok(ExecutionLevel::None),
            "user" => Ok(ExecutionLevel::User),
            "highest" => Ok(ExecutionLevel::Highest),
            "admin" => Ok(ExecutionLevel::Admin),
            _ => Err(PeError::InvalidManifestParameter(format!(
                "invalid RequestExecutionLevel: '{s}'"
            ))),
        }
    }
}

/// Legacy DPI awareness setting (`ManifestDPIAware`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum DpiAware {
    #[default]
    NotSet,
    False,
    True,
    PerMonitor,
    Explorer,
}

impl DpiAware {
    pub fn as_xml_text(self) -> Option<&'static str> {
        match self {
            DpiAware::NotSet => None,
            DpiAware::False => Some("false"),
            DpiAware::True => Some("true"),
            DpiAware::PerMonitor => Some("True/PM"),
            DpiAware::Explorer => Some("Explorer"),
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "none" | "notset" => Ok(DpiAware::NotSet),
            "false" => Ok(DpiAware::False),
            "true" | "system" => Ok(DpiAware::True),
            "permonitor" => Ok(DpiAware::PerMonitor),
            "explorer" => Ok(DpiAware::Explorer),
            _ => Err(PeError::InvalidManifestParameter(format!(
                "invalid ManifestDPIAware value: '{s}'"
            ))),
        }
    }
}

/// Long path awareness setting (`ManifestLongPathAware`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum LongPathAware {
    #[default]
    NotSet,
    False,
    True,
}

impl LongPathAware {
    pub fn as_xml_text(self) -> Option<&'static str> {
        match self {
            LongPathAware::NotSet => None,
            LongPathAware::False => Some("false"),
            LongPathAware::True => Some("true"),
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "none" | "notset" => Ok(LongPathAware::NotSet),
            "false" => Ok(LongPathAware::False),
            "true" => Ok(LongPathAware::True),
            _ => Err(PeError::InvalidManifestParameter(format!(
                "invalid ManifestLongPathAware value: '{s}'"
            ))),
        }
    }
}

/// Windows OS entry for `<compatibility><application><supportedOS Id="..."/>` (`ManifestSupportedOS`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum SupportedOs {
    WinVista,
    Win7,
    Win8,
    Win81,
    Win10,
    CustomGuid(String),
}

impl SupportedOs {
    pub fn guid(&self) -> &str {
        match self {
            SupportedOs::WinVista => GUID_WIN_VISTA,
            SupportedOs::Win7 => GUID_WIN_7,
            SupportedOs::Win8 => GUID_WIN_8,
            SupportedOs::Win81 => GUID_WIN_8_1,
            SupportedOs::Win10 => GUID_WIN_10,
            SupportedOs::CustomGuid(g) => g.as_str(),
        }
    }

    /// Parses a `ManifestSupportedOS` token (`WinVista`, `Win7`, `Win8`, `Win8.1`, `Win10`,
    /// or a `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}` GUID).
    pub fn parse(s: &str) -> Result<Self> {
        if s.starts_with('{') {
            if is_valid_braced_guid(s) {
                return Ok(SupportedOs::CustomGuid(s.to_string()));
            }
            return Err(PeError::InvalidManifestParameter(format!(
                "invalid SupportedOS GUID: '{s}'"
            )));
        }
        match s.to_ascii_lowercase().as_str() {
            "winvista" => Ok(SupportedOs::WinVista),
            "win7" => Ok(SupportedOs::Win7),
            "win8" => Ok(SupportedOs::Win8),
            "win8.1" => Ok(SupportedOs::Win81),
            "win10" => Ok(SupportedOs::Win10),
            _ => Err(PeError::InvalidManifestParameter(format!(
                "unknown SupportedOS name: '{s}'"
            ))),
        }
    }
}

fn is_valid_braced_guid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 38 || b[0] != b'{' || b[37] != b'}' {
        return false;
    }
    if b[9] != b'-' || b[14] != b'-' || b[19] != b'-' || b[24] != b'-' {
        return false;
    }
    let hex_ranges = [1..9, 10..14, 15..19, 20..24, 25..37];
    hex_ranges
        .into_iter()
        .all(|range| b[range].iter().all(|c| c.is_ascii_hexdigit()))
}

fn push_xml_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
}

/// Safe Rust port of NSIS `manifest.cpp` application manifest generator (`RT_MANIFEST`, ID `1`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ManifestBuilder {
    pub xp_style: bool,
    pub execution_level: ExecutionLevel,
    pub dpi_aware: DpiAware,
    pub dpi_awareness: Option<String>,
    pub long_path_aware: LongPathAware,
    pub supported_os: Vec<SupportedOs>,
    pub is_default_supported_os: bool,
    pub max_version_tested: Option<String>,
    pub gdi_scaling: bool,
    pub disable_window_filtering: bool,
    #[cfg_attr(feature = "serde", serde(default))]
    pub segment_heap: bool,
    #[cfg_attr(feature = "serde", serde(default))]
    pub active_code_page: Option<String>,
    pub rsis_version: String,
    custom_appends: [Vec<String>; 6],
}

impl Default for ManifestBuilder {
    fn default() -> Self {
        Self {
            xp_style: false,
            execution_level: ExecutionLevel::Admin,
            dpi_aware: DpiAware::NotSet,
            dpi_awareness: None,
            long_path_aware: LongPathAware::NotSet,
            supported_os: vec![
                SupportedOs::Win7,
                SupportedOs::Win8,
                SupportedOs::Win81,
                SupportedOs::Win10,
            ],
            is_default_supported_os: true,
            max_version_tested: None,
            gdi_scaling: false,
            disable_window_filtering: false,
            segment_heap: false,
            active_code_page: None,
            rsis_version: DEFAULT_RSIS_VERSION.to_string(),
            custom_appends: Default::default(),
        }
    }
}

impl ManifestBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn xp_style(&mut self, enabled: bool) -> &mut Self {
        self.xp_style = enabled;
        self
    }

    pub fn request_execution_level(&mut self, level: ExecutionLevel) -> &mut Self {
        self.execution_level = level;
        self
    }

    pub fn dpi_aware(&mut self, dpia: DpiAware) -> &mut Self {
        self.dpi_aware = dpia;
        self
    }

    pub fn dpi_awareness(&mut self, awareness: impl Into<String>) -> &mut Self {
        let s = awareness.into();
        self.dpi_awareness = if s.is_empty() { None } else { Some(s) };
        self
    }

    pub fn long_path_aware(&mut self, lpa: LongPathAware) -> &mut Self {
        self.long_path_aware = lpa;
        self
    }

    pub fn max_version_tested(&mut self, version: impl Into<String>) -> &mut Self {
        let s = version.into();
        if s.is_empty() || s.eq_ignore_ascii_case("none") || s.eq_ignore_ascii_case("notset") {
            self.max_version_tested = None;
        } else {
            self.max_version_tested = Some(s);
        }
        self
    }

    pub fn gdi_scaling(&mut self, enabled: bool) -> &mut Self {
        self.gdi_scaling = enabled;
        self
    }

    pub fn disable_window_filtering(&mut self, enabled: bool) -> &mut Self {
        self.disable_window_filtering = enabled;
        self
    }

    pub fn segment_heap(&mut self, enabled: bool) -> &mut Self {
        self.segment_heap = enabled;
        self
    }

    pub fn active_code_page(&mut self, cp: impl Into<String>) -> &mut Self {
        let s = cp.into();
        self.active_code_page = if s.is_empty() { None } else { Some(s) };
        self
    }

    pub fn rsis_version(&mut self, version: impl Into<String>) -> &mut Self {
        self.rsis_version = version.into();
        self
    }

    pub fn clear_supported_os(&mut self) -> &mut Self {
        self.supported_os.clear();
        self.is_default_supported_os = false;
        self
    }

    pub fn set_default_supported_os(&mut self) -> &mut Self {
        self.supported_os = vec![
            SupportedOs::Win7,
            SupportedOs::Win8,
            SupportedOs::Win81,
            SupportedOs::Win10,
        ];
        self.is_default_supported_os = true;
        self
    }

    pub fn add_all_supported_os(&mut self) -> &mut Self {
        self.supported_os = vec![
            SupportedOs::WinVista,
            SupportedOs::Win7,
            SupportedOs::Win8,
            SupportedOs::Win81,
            SupportedOs::Win10,
        ];
        self.is_default_supported_os = false;
        self
    }

    pub fn add_supported_os(&mut self, os: SupportedOs) -> &mut Self {
        if !self
            .supported_os
            .iter()
            .any(|existing| existing.guid().eq_ignore_ascii_case(os.guid()))
        {
            self.supported_os.push(os);
        }
        self.is_default_supported_os = false;
        self
    }

    /// Sets `ManifestSupportedOS` from a slice of NSIS tokens (e.g. `&["all"]`, `&["none"]`,
    /// or `&["Win7", "Win10", "{guid}"]`).
    pub fn set_supported_os_tokens(&mut self, tokens: &[&str]) -> Result<&mut Self> {
        self.clear_supported_os();
        if tokens.len() == 1 {
            if tokens[0].eq_ignore_ascii_case("none") {
                return Ok(self);
            }
            if tokens[0].eq_ignore_ascii_case("all") {
                self.add_all_supported_os();
                return Ok(self);
            }
        }
        for &tok in tokens {
            let os = SupportedOs::parse(tok)?;
            self.add_supported_os(os);
        }
        Ok(self)
    }

    /// Adds a raw XML fragment at one of the 6 NSIS `ManifestAppendCustomString` XPath locations.
    pub fn append_custom_string(
        &mut self,
        xpath: &str,
        xml_fragment: impl Into<String>,
    ) -> Result<&mut Self> {
        let idx = APPEND_PATHS
            .iter()
            .position(|p| p.eq_ignore_ascii_case(xpath))
            .ok_or_else(|| {
                PeError::InvalidManifestParameter(format!("unsupported manifest XPath '{xpath}'"))
            })?;
        self.custom_appends[idx].push(xml_fragment.into());
        Ok(self)
    }

    fn has_custom_appends(&self) -> bool {
        self.custom_appends.iter().any(|v| !v.is_empty())
    }

    /// Generates the UTF-8 Win32 application manifest XML string, faithfully matching `manifest.cpp`.
    /// Returns an empty string when no manifest elements are enabled (matching NSIS v2.46 behavior).
    pub fn generate(&self) -> String {
        let active_code_page = self.active_code_page.as_deref().filter(|s| !s.is_empty());
        let default_or_empty_sosl = self.is_default_supported_os || self.supported_os.is_empty();
        let has_extra_settings = self.dpi_awareness.is_some()
            || self.long_path_aware != LongPathAware::NotSet
            || self.max_version_tested.is_some()
            || self.gdi_scaling
            || self.disable_window_filtering
            || self.segment_heap
            || active_code_page.is_some()
            || self.has_custom_appends();

        if !self.xp_style
            && self.execution_level == ExecutionLevel::None
            && default_or_empty_sosl
            && self.dpi_aware == DpiAware::NotSet
            && !has_extra_settings
        {
            return String::new();
        }

        let mut xml = String::with_capacity(1024);
        xml.push_str(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\
             <assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\
             <assemblyIdentity version=\"1.0.0.0\" processorArchitecture=\"*\" name=\"RSIS.Installer.Stub\" type=\"win32\"/>\
             <description>RSIS Windows Installer ",
        );
        push_xml_escaped(&mut xml, &self.rsis_version);
        xml.push_str("</description>");

        // <dependency>
        let mut dep_inner = String::new();
        for s in &self.custom_appends[2] {
            dep_inner.push_str(s);
        }
        let has_dep_asm = self.xp_style || !self.custom_appends[3].is_empty();
        if has_dep_asm {
            dep_inner.push_str("<dependentAssembly>");
            for s in &self.custom_appends[3] {
                dep_inner.push_str(s);
            }
            if self.xp_style {
                dep_inner.push_str(
                    "<assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" \
                     version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\" />",
                );
            }
            dep_inner.push_str("</dependentAssembly>");
        }
        if !dep_inner.is_empty() {
            xml.push_str("<dependency>");
            xml.push_str(&dep_inner);
            xml.push_str("</dependency>");
        }

        // <trustInfo>
        let omit_default_sosl = if let Some(level) = self.execution_level.as_xml_attr() {
            xml.push_str(
                "<trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\"><security><requestedPrivileges><requestedExecutionLevel level=\"",
            );
            xml.push_str(level);
            xml.push_str("\" uiAccess=\"false\"/></requestedPrivileges></security></trustInfo>");
            false
        } else {
            // Match manifest.cpp lines 196-200: don't emit default supportedOS when exec_level_none
            self.is_default_supported_os
        };

        // <compatibility>
        let active_os: &[SupportedOs] = if omit_default_sosl {
            &[]
        } else {
            &self.supported_os
        };
        let has_compat = !active_os.is_empty()
            || self.max_version_tested.is_some()
            || !self.custom_appends[4].is_empty();
        if has_compat {
            xml.push_str(
                "<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\"><application>",
            );
            for os in active_os {
                xml.push_str("<supportedOS Id=\"");
                push_xml_escaped(&mut xml, os.guid());
                xml.push_str("\"/>");
            }
            if let Some(mvt) = &self.max_version_tested {
                xml.push_str("<maxVersionTested Id=\"");
                push_xml_escaped(&mut xml, mvt);
                xml.push_str("\"/>");
            }
            for s in &self.custom_appends[4] {
                xml.push_str(s);
            }
            xml.push_str("</application></compatibility>");
        }

        // <application><windowsSettings>
        let mut xml_aws = String::new();
        if self.disable_window_filtering {
            xml_aws.push_str(
                "<disableWindowFiltering xmlns=\"http://schemas.microsoft.com/SMI/2011/WindowsSettings\">true</disableWindowFiltering>",
            );
        }
        if self.gdi_scaling {
            xml_aws.push_str(
                "<gdiScaling xmlns=\"http://schemas.microsoft.com/SMI/2017/WindowsSettings\">true</gdiScaling>",
            );
        }
        if let Some(dpia_text) = self.dpi_aware.as_xml_text() {
            xml_aws.push_str(
                "<dpiAware xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">",
            );
            xml_aws.push_str(dpia_text);
            xml_aws.push_str("</dpiAware>");
        }
        if let Some(dpia2) = &self.dpi_awareness {
            xml_aws.push_str(
                "<dpiAwareness xmlns=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\">",
            );
            push_xml_escaped(&mut xml_aws, dpia2);
            xml_aws.push_str("</dpiAwareness>");
        }
        if let Some(lpa_text) = self.long_path_aware.as_xml_text() {
            xml_aws.push_str(
                "<longPathAware xmlns=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\">",
            );
            xml_aws.push_str(lpa_text);
            xml_aws.push_str("</longPathAware>");
        }
        if let Some(cp) = active_code_page {
            xml_aws.push_str(
                "<activeCodePage xmlns=\"http://schemas.microsoft.com/SMI/2019/WindowsSettings\">",
            );
            push_xml_escaped(&mut xml_aws, cp);
            xml_aws.push_str("</activeCodePage>");
        }
        if self.segment_heap {
            xml_aws.push_str(
                "<heapType xmlns=\"http://schemas.microsoft.com/SMI/2020/WindowsSettings\">SegmentHeap</heapType>",
            );
        }
        for s in &self.custom_appends[5] {
            xml_aws.push_str(s);
        }
        if !xml_aws.is_empty() {
            xml.push_str(
                "<application xmlns=\"urn:schemas-microsoft-com:asm.v3\"><windowsSettings>",
            );
            xml.push_str(&xml_aws);
            xml.push_str("</windowsSettings></application>");
        }

        for s in &self.custom_appends[1] {
            xml.push_str(s);
        }
        xml.push_str("</assembly>");
        for s in &self.custom_appends[0] {
            xml.push_str(s);
        }

        xml
    }

    /// Generates and embeds the UTF-8 manifest into `editor` as `(RT_MANIFEST, 1, lang_id)`.
    /// Returns `Ok(true)` if a non-empty manifest was written.
    pub fn apply_to_pe(&self, editor: &mut ResourceEditor, lang_id: u16) -> Result<bool> {
        let xml = self.generate();
        if xml.is_empty() {
            return Ok(false);
        }
        editor.update_resource(RT_MANIFEST, RT_MANIFEST_ID, lang_id, xml.into_bytes())?;
        Ok(true)
    }

    /// Convenience helper embedding the manifest under `DEFAULT_LANG_ID` (`1033`).
    pub fn apply_to_pe_default_lang(&self, editor: &mut ResourceEditor) -> Result<bool> {
        self.apply_to_pe(editor, DEFAULT_LANG_ID)
    }
}
