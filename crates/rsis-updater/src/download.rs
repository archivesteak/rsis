//! Authenticated streaming file download helper (HTTPS-only by default via WinHTTP on Windows;
//! local `file://` and local paths require explicit opt-in via [`DownloadOptions`]).
//!
//! Enforces strict URL validation, TLS 1.2+, timeouts, safe redirect validation (no HTTPS->HTTP
//! downgrade, no loopback/private/link-local redirects), exact expected byte length, streaming
//! SHA-256 verification, `sync_all()`, and atomic temp-file commit.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use rsis_core::identity::{constant_time_eq_ascii, hex_encode_32, normalize_sha256_hex};
use sha2::{Digest, Sha256};

use crate::fs_secure::{
    create_private_temp_file, is_symlink_or_reparse, is_unc_path, is_windows_device_path,
    open_pinned_read_file, rename_atomic,
};
use crate::UpdaterError;

/// Maximum redirect hops followed during an HTTPS download.
#[cfg(windows)]
const MAX_REDIRECTS: usize = 5;

/// Policy options for [`download_verified_file_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadOptions {
    /// Permit `file:///` URLs and schemeless local regular file paths (default `false`).
    pub allow_local_files: bool,
    /// Permit UNC paths (`\\server\share` / `file://host/...`) when `allow_local_files` is `true`
    /// (default `false` to prevent unintended SMB/NetNTLMv2 authentication).
    pub allow_unc_paths: bool,
    /// Request timeout in milliseconds for connect/send/receive (default `30_000`).
    pub timeout_ms: u32,
}

impl Default for DownloadOptions {
    fn default() -> Self {
        Self {
            allow_local_files: false,
            allow_unc_paths: false,
            timeout_ms: 30_000,
        }
    }
}

/// Strictly parsed HTTPS URL components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpsUrl {
    /// Hostname or unbracketed IPv6 literal.
    pub host: String,
    /// Explicit or default (`443`) non-zero TCP port.
    pub port: u16,
    /// Request target starting with `/` (includes optional `?query`, never `#fragment`).
    pub path_and_query: String,
}

/// Validate and parse an `https://` URL strictly:
/// - Rejects control chars, NUL, CR/LF, whitespace, backslashes `\`, fragments `#`, userinfo `@`.
/// - Normalizes scheme case-insensitively (`HTTPS://` accepted).
/// - Handles `?query` before `/` and bracketed IPv6 literals `[::1]:8443`.
/// - Rejects port `0` and malformed/empty hosts.
pub fn parse_https_url(url: &str) -> Result<ParsedHttpsUrl, UpdaterError> {
    if url.is_empty() {
        return Err(UpdaterError::Download("empty HTTPS URL".into()));
    }
    if url
        .bytes()
        .any(|b| b < 0x20 || b == 0x7F || b.is_ascii_whitespace() || b == b'\\')
    {
        return Err(UpdaterError::Download(format!(
            "HTTPS URL contains forbidden control, whitespace, or backslash characters: '{url}'"
        )));
    }
    if url.contains('#') {
        return Err(UpdaterError::Download(format!(
            "HTTPS URL must not contain a fragment '#': '{url}'"
        )));
    }
    let prefix = url
        .get(..8)
        .ok_or_else(|| UpdaterError::Download(format!("URL must start with https://: '{url}'")))?;
    if !prefix.eq_ignore_ascii_case("https://") {
        return Err(UpdaterError::Download(format!(
            "refusing non-HTTPS update URL '{url}' (only https:// is allowed)"
        )));
    }
    let rest = &url[8..];

    let split_idx = rest.find(['/', '?']);
    let (authority, path_and_query) = match split_idx {
        Some(idx) if rest.as_bytes()[idx] == b'?' => (&rest[..idx], format!("/{}", &rest[idx..])),
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };

    if authority.is_empty() {
        return Err(UpdaterError::Download("empty host in HTTPS URL".into()));
    }
    if authority.contains('@') {
        return Err(UpdaterError::Download(format!(
            "HTTPS URL must not contain userinfo '@': '{url}'"
        )));
    }

    let (host, port): (String, u16) = if authority.starts_with('[') {
        let Some(end_bracket) = authority.find(']') else {
            return Err(UpdaterError::Download(format!(
                "unclosed IPv6 bracket in URL '{url}'"
            )));
        };
        let ipv6_str = &authority[1..end_bracket];
        if ipv6_str.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(UpdaterError::Download(format!(
                "invalid IPv6 host in URL '{url}'"
            )));
        }
        let after = &authority[end_bracket + 1..];
        let port = if after.is_empty() {
            443
        } else if let Some(p_str) = after.strip_prefix(':') {
            parse_nonzero_port(p_str, url)?
        } else {
            return Err(UpdaterError::Download(format!(
                "invalid authority suffix in URL '{url}'"
            )));
        };
        (ipv6_str.to_string(), port)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(UpdaterError::Download(format!(
                "unexpected bracket in URL host '{url}'"
            )));
        }
        match authority.rsplit_once(':') {
            Some((h, p_str)) => {
                if h.is_empty() || h.contains(':') {
                    return Err(UpdaterError::Download(format!(
                        "invalid host/port in URL '{url}'"
                    )));
                }
                (h.to_string(), parse_nonzero_port(p_str, url)?)
            }
            None => (authority.to_string(), 443),
        }
    };

    if host.is_empty() || !host.is_ascii() {
        return Err(UpdaterError::Download(format!(
            "invalid host in HTTPS URL '{url}'"
        )));
    }
    if host.starts_with('.') || host.contains("..") {
        return Err(UpdaterError::Download(format!(
            "invalid host label in HTTPS URL '{url}'"
        )));
    }

    Ok(ParsedHttpsUrl {
        host,
        port,
        path_and_query,
    })
}

fn parse_nonzero_port(p_str: &str, url: &str) -> Result<u16, UpdaterError> {
    if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UpdaterError::Download(format!(
            "invalid port in URL '{url}'"
        )));
    }
    let port = p_str
        .parse::<u16>()
        .map_err(|_| UpdaterError::Download(format!("port out of range in URL '{url}'")))?;
    if port == 0 {
        return Err(UpdaterError::Download(format!(
            "port 0 is forbidden in URL '{url}'"
        )));
    }
    Ok(port)
}

/// Returns `true` if `host` is a loopback, private (RFC 1918 / ULA), link-local (metadata),
/// unspecified, multicast, or `localhost` target disallowed for HTTP redirects.
pub fn is_restricted_redirect_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return is_restricted_ip(ip);
    }
    false
}

fn is_restricted_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.octets()[0] == 0
                // Carrier-grade NAT 100.64.0.0/10
                || (v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1]))
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_restricted_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique local fc00::/7
                || (seg0 & 0xFE00) == 0xFC00
                // Link-local fe80::/10
                || (seg0 & 0xFFC0) == 0xFE80
        }
    }
}

/// Resolve and validate a `Location` redirect target relative to `current`.
pub fn resolve_redirect_url(
    current: &ParsedHttpsUrl,
    location: &str,
) -> Result<ParsedHttpsUrl, UpdaterError> {
    let loc = location.trim();
    if loc.is_empty() {
        return Err(UpdaterError::Download("empty redirect Location header".into()));
    }
    let next = if loc.starts_with('/') && !loc.starts_with("//") {
        let host_fmt = if current.host.contains(':') {
            format!("[{}]", current.host)
        } else {
            current.host.clone()
        };
        let full = if current.port == 443 {
            format!("https://{host_fmt}{loc}")
        } else {
            format!("https://{host_fmt}:{}{loc}", current.port)
        };
        parse_https_url(&full)?
    } else if loc.starts_with("//") {
        parse_https_url(&format!("https:{loc}"))?
    } else {
        parse_https_url(loc)?
    };
    if is_restricted_redirect_host(&next.host) {
        return Err(UpdaterError::Download(format!(
            "refusing redirect to restricted/private host '{}'",
            next.host
        )));
    }
    Ok(next)
}

/// Validate an artifact URL (used by both the updater and `rsis update sign-release`).
pub fn validate_artifact_url(url: &str, allow_local_files: bool) -> Result<(), UpdaterError> {
    if parse_https_url(url).is_ok() {
        return Ok(());
    }
    if allow_local_files
        && parse_file_url_or_local(
            url,
            &DownloadOptions {
                allow_local_files: true,
                allow_unc_paths: false,
                timeout_ms: 30_000,
            },
        )?
        .is_some()
    {
        return Ok(());
    }
    // Re-run parse_https_url to return its detailed rejection reason.
    parse_https_url(url).map(|_| ())
}

/// Download `url` into `dest_path` using HTTPS-only defaults (rejecting `file://`, schemeless
/// local paths, UNC paths, and device paths). Enforces exact byte length `expected_size` and
/// constant-time SHA-256 equality with `expected_sha256`.
pub fn download_verified_file(
    url: &str,
    dest_path: &Path,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<PathBuf, UpdaterError> {
    download_verified_file_with_options(
        url,
        dest_path,
        expected_size,
        expected_sha256,
        &DownloadOptions::default(),
    )
}

/// Download `url` into `dest_path` with explicit [`DownloadOptions`].
///
/// Writes to a unique `create_new(true)` temporary file with restrictive permissions, calls
/// `sync_all()`, verifies exact size and constant-time SHA-256, and atomically commits to
/// `dest_path`. On any failure, deletes only the temporary file and leaves any pre-existing
/// `dest_path` untouched.
pub fn download_verified_file_with_options(
    url: &str,
    dest_path: &Path,
    expected_size: u64,
    expected_sha256: &str,
    options: &DownloadOptions,
) -> Result<PathBuf, UpdaterError> {
    let want_hex = normalize_sha256_hex(expected_sha256).ok_or_else(|| {
        UpdaterError::InvalidConfig(format!("invalid expected sha256 '{expected_sha256}'"))
    })?;

    if is_symlink_or_reparse(dest_path) {
        return Err(UpdaterError::InvalidConfig(format!(
            "refusing to overwrite symlink/reparse point '{}'",
            dest_path.display()
        )));
    }

    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| UpdaterError::Io(format!("create_dir_all '{}': {e}", parent.display())))?;

    let (mut tmp_file, tmp_path) = create_private_temp_file(parent, ".rsis-dl")?;

    let res = (|| -> Result<(u64, String), UpdaterError> {
        let local_opt = parse_file_url_or_local(url, options)?;
        let (actual_size, actual_hex) = if let Some(local_src) = local_opt {
            copy_and_hash(&local_src, &mut tmp_file, expected_size, options.allow_unc_paths)?
        } else {
            let parsed = parse_https_url(url)?;
            download_https_winhttp(&parsed, &mut tmp_file, expected_size, options.timeout_ms)?
        };
        if actual_size != expected_size {
            return Err(UpdaterError::HashMismatch {
                expected: format!("{want_hex} ({expected_size} bytes)"),
                actual: format!("{actual_hex} ({actual_size} bytes)"),
            });
        }
        if !constant_time_eq_ascii(&want_hex, &actual_hex) {
            return Err(UpdaterError::HashMismatch {
                expected: want_hex.clone(),
                actual: actual_hex,
            });
        }
        tmp_file
            .sync_all()
            .map_err(|e| UpdaterError::Io(format!("sync '{}': {e}", tmp_path.display())))?;
        Ok((actual_size, actual_hex))
    })();

    drop(tmp_file);
    match res {
        Ok(_) => {
            if is_symlink_or_reparse(dest_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(UpdaterError::InvalidConfig(format!(
                    "destination became a symlink/reparse point '{}'",
                    dest_path.display()
                )));
            }
            if let Err(e) = rename_atomic(&tmp_path, dest_path, true) {
                let _ = fs::remove_file(&tmp_path);
                return Err(e);
            }
            Ok(dest_path.to_path_buf())
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            Err(e)
        }
    }
}

/// Compute SHA-256 and byte length from an already-opened pinned `File` handle.
pub fn hash_file_sha256_handle(file: &mut File) -> Result<(u64, String), UpdaterError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| UpdaterError::Io(format!("seek installer: {e}")))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| UpdaterError::Io(format!("read installer: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| UpdaterError::Io(format!("rewind installer: {e}")))?;
    let digest: [u8; 32] = hasher.finalize().into();
    Ok((total, hex_encode_32(&digest)))
}

/// Compute SHA-256 and byte length of an already-downloaded file on disk.
pub fn hash_file_sha256(path: &Path) -> Result<(u64, String), UpdaterError> {
    let (mut f, _canon) = open_pinned_read_file(path)?;
    hash_file_sha256_handle(&mut f)
}

fn parse_file_url_or_local(
    url: &str,
    options: &DownloadOptions,
) -> Result<Option<PathBuf>, UpdaterError> {
    let is_file_scheme = url.len() >= 7 && url[..7].eq_ignore_ascii_case("file://");
    let has_other_scheme = !is_file_scheme && url.contains("://");

    if has_other_scheme {
        return Ok(None);
    }

    if !options.allow_local_files {
        return Err(UpdaterError::Download(format!(
            "local/file URLs are disabled by default: '{url}' (only https:// is allowed)"
        )));
    }

    if is_file_scheme {
        if url.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(UpdaterError::Download(format!(
                "file:// URL contains control characters: '{url}'"
            )));
        }
        let after_scheme = &url[7..];
        if !after_scheme.starts_with('/') {
            // `file://attacker.example/share/x`
            if !options.allow_unc_paths {
                return Err(UpdaterError::Download(format!(
                    "refusing remote/UNC file:// URL '{url}'"
                )));
            }
            return Ok(Some(PathBuf::from(format!(r"\\{}", after_scheme.replace('/', r"\")))));
        }
        let rest = &after_scheme[1..];
        // `file://///attacker/share/x` or `file:////attacker/share/x`
        if rest.starts_with('/') || rest.starts_with('\\') {
            if !options.allow_unc_paths {
                return Err(UpdaterError::Download(format!(
                    "refusing UNC/device file:// URL '{url}'"
                )));
            }
            let trimmed = rest.trim_start_matches(['/', '\\']);
            let unc = format!(r"\\{}", trimmed.replace('/', r"\"));
            if is_windows_device_path(&unc) {
                return Err(UpdaterError::Download(format!(
                    "refusing device path in file:// URL '{url}'"
                )));
            }
            return Ok(Some(PathBuf::from(unc)));
        }
        #[cfg(windows)]
        let p = PathBuf::from(rest);
        #[cfg(not(windows))]
        let p = PathBuf::from(format!("/{rest}"));
        let p_str = p.to_string_lossy();
        if is_windows_device_path(&p_str) {
            return Err(UpdaterError::Download(format!(
                "refusing device path '{url}'"
            )));
        }
        return Ok(Some(p));
    }

    // Schemeless path
    if is_windows_device_path(url) {
        return Err(UpdaterError::Download(format!(
            "refusing Windows device path '{url}'"
        )));
    }
    if is_unc_path(url) && !options.allow_unc_paths {
        return Err(UpdaterError::Download(format!(
            "refusing UNC path '{url}' (allow_unc_paths is false)"
        )));
    }
    Ok(Some(PathBuf::from(url)))
}

fn copy_and_hash(
    src: &Path,
    out: &mut File,
    max_size: u64,
    allow_unc: bool,
) -> Result<(u64, String), UpdaterError> {
    let mut inp = if allow_unc && is_unc_path(&src.to_string_lossy()) {
        let sym = fs::symlink_metadata(src)
            .map_err(|e| UpdaterError::Io(format!("stat source '{}': {e}", src.display())))?;
        if sym.file_type().is_symlink() || !sym.file_type().is_file() {
            return Err(UpdaterError::InvalidConfig(format!(
                "refusing non-regular source '{}'",
                src.display()
            )));
        }
        File::open(src)
            .map_err(|e| UpdaterError::Io(format!("open source '{}': {e}", src.display())))?
    } else {
        open_pinned_read_file(src)?.0
    };

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = inp
            .read(&mut buf)
            .map_err(|e| UpdaterError::Io(format!("read '{}': {e}", src.display())))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_size {
            return Err(UpdaterError::Download(format!(
                "download exceeded declared artifact size ({max_size} bytes)"
            )));
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])
            .map_err(|e| UpdaterError::Io(format!("write temp download: {e}")))?;
    }
    out.flush()
        .map_err(|e| UpdaterError::Io(format!("flush temp download: {e}")))?;
    let digest: [u8; 32] = hasher.finalize().into();
    Ok((total, hex_encode_32(&digest)))
}

#[cfg(windows)]
fn download_https_winhttp(
    initial: &ParsedHttpsUrl,
    out: &mut File,
    max_size: u64,
    timeout_ms: u32,
) -> Result<(u64, String), UpdaterError> {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::OnceLock;

    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    type FarProc = unsafe extern "system" fn() -> isize;
    type HInternet = *mut c_void;
    type WinHttpOpenFn =
        unsafe extern "system" fn(*const u16, u32, *const u16, *const u16, u32) -> HInternet;
    type WinHttpConnectFn =
        unsafe extern "system" fn(HInternet, *const u16, u16, u32) -> HInternet;
    type WinHttpOpenRequestFn = unsafe extern "system" fn(
        HInternet,
        *const u16,
        *const u16,
        *const u16,
        *const u16,
        *const *const u16,
        u32,
    ) -> HInternet;
    type WinHttpSendRequestFn =
        unsafe extern "system" fn(HInternet, *const u16, u32, *const c_void, u32, u32, usize) -> i32;
    type WinHttpReceiveResponseFn = unsafe extern "system" fn(HInternet, *mut c_void) -> i32;
    type WinHttpQueryHeadersFn = unsafe extern "system" fn(
        HInternet,
        u32,
        *const u16,
        *mut c_void,
        *mut u32,
        *mut u32,
    ) -> i32;
    type WinHttpReadDataFn =
        unsafe extern "system" fn(HInternet, *mut c_void, u32, *mut u32) -> i32;
    type WinHttpCloseHandleFn = unsafe extern "system" fn(HInternet) -> i32;
    type WinHttpSetOptionFn =
        unsafe extern "system" fn(HInternet, u32, *const c_void, u32) -> i32;
    type WinHttpSetTimeoutsFn =
        unsafe extern "system" fn(HInternet, i32, i32, i32, i32) -> i32;

    const WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
    const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
    const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
    const WINHTTP_QUERY_LOCATION: u32 = 33;
    const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
    const WINHTTP_OPTION_SECURE_PROTOCOLS: u32 = 63;
    const WINHTTP_OPTION_REDIRECT_POLICY: u32 = 88;
    const WINHTTP_OPTION_REDIRECT_POLICY_NEVER: u32 = 0;
    const WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2: u32 = 0x0000_0800;
    const WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3: u32 = 0x0000_2000;

    struct WinHttpApi {
        open: WinHttpOpenFn,
        connect: WinHttpConnectFn,
        open_req: WinHttpOpenRequestFn,
        send: WinHttpSendRequestFn,
        recv: WinHttpReceiveResponseFn,
        query: WinHttpQueryHeadersFn,
        read: WinHttpReadDataFn,
        close: WinHttpCloseHandleFn,
        set_option: WinHttpSetOptionFn,
        set_timeouts: WinHttpSetTimeoutsFn,
    }

    static WINHTTP_CACHE: OnceLock<Option<WinHttpApi>> = OnceLock::new();

    let api = WINHTTP_CACHE
        .get_or_init(|| {
            let dll_w: Vec<u16> = "winhttp.dll\0".encode_utf16().collect();
            let hmod = unsafe {
                LoadLibraryExW(dll_w.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
            };
            if hmod.is_null() {
                return None;
            }
            let get = |name: &[u8]| unsafe { GetProcAddress(hmod, name.as_ptr()) };
            unsafe {
                Some(WinHttpApi {
                    open: std::mem::transmute::<FarProc, WinHttpOpenFn>(get(b"WinHttpOpen\0")?),
                    connect: std::mem::transmute::<FarProc, WinHttpConnectFn>(get(
                        b"WinHttpConnect\0",
                    )?),
                    open_req: std::mem::transmute::<FarProc, WinHttpOpenRequestFn>(get(
                        b"WinHttpOpenRequest\0",
                    )?),
                    send: std::mem::transmute::<FarProc, WinHttpSendRequestFn>(get(
                        b"WinHttpSendRequest\0",
                    )?),
                    recv: std::mem::transmute::<FarProc, WinHttpReceiveResponseFn>(get(
                        b"WinHttpReceiveResponse\0",
                    )?),
                    query: std::mem::transmute::<FarProc, WinHttpQueryHeadersFn>(get(
                        b"WinHttpQueryHeaders\0",
                    )?),
                    read: std::mem::transmute::<FarProc, WinHttpReadDataFn>(get(
                        b"WinHttpReadData\0",
                    )?),
                    close: std::mem::transmute::<FarProc, WinHttpCloseHandleFn>(get(
                        b"WinHttpCloseHandle\0",
                    )?),
                    set_option: std::mem::transmute::<FarProc, WinHttpSetOptionFn>(get(
                        b"WinHttpSetOption\0",
                    )?),
                    set_timeouts: std::mem::transmute::<FarProc, WinHttpSetTimeoutsFn>(get(
                        b"WinHttpSetTimeouts\0",
                    )?),
                })
            }
        })
        .as_ref()
        .ok_or_else(|| UpdaterError::Download("failed to load winhttp.dll APIs".into()))?;

    let to_w = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let ua_w = to_w("RSIS-Updater/1.0");
    let verb_w = to_w("GET");

    let session = unsafe {
        (api.open)(
            ua_w.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            null(),
            null(),
            0,
        )
    };
    if session.is_null() {
        return Err(UpdaterError::Download("WinHttpOpen failed".into()));
    }

    let result = (|| -> Result<(u64, String), UpdaterError> {
        let t_ms = timeout_ms.clamp(1_000, 300_000) as i32;
        let resolve_ms = t_ms.min(10_000);
        let connect_ms = t_ms.min(10_000);
        if unsafe { (api.set_timeouts)(session, resolve_ms, connect_ms, t_ms, t_ms) } == 0 {
            return Err(UpdaterError::Download("WinHttpSetTimeouts failed".into()));
        }

        let tls_12_13: u32 =
            WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
        let tls_12_only: u32 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        let tls_ok = unsafe {
            (api.set_option)(
                session,
                WINHTTP_OPTION_SECURE_PROTOCOLS,
                &tls_12_13 as *const u32 as *const c_void,
                std::mem::size_of::<u32>() as u32,
            ) != 0
                || (api.set_option)(
                    session,
                    WINHTTP_OPTION_SECURE_PROTOCOLS,
                    &tls_12_only as *const u32 as *const c_void,
                    std::mem::size_of::<u32>() as u32,
                ) != 0
        };
        if !tls_ok {
            return Err(UpdaterError::Download(
                "failed to enforce TLS 1.2+ on WinHTTP session".into(),
            ));
        }

        let no_redir: u32 = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        if unsafe {
            (api.set_option)(
                session,
                WINHTTP_OPTION_REDIRECT_POLICY,
                &no_redir as *const u32 as *const c_void,
                std::mem::size_of::<u32>() as u32,
            )
        } == 0
        {
            return Err(UpdaterError::Download(
                "failed to disable automatic WinHTTP redirects".into(),
            ));
        }

        let mut current = initial.clone();
        for hop in 0..=MAX_REDIRECTS {
            let host_w = to_w(&current.host);
            let path_w = to_w(&current.path_and_query);
            let conn = unsafe { (api.connect)(session, host_w.as_ptr(), current.port, 0) };
            if conn.is_null() {
                return Err(UpdaterError::Download(format!(
                    "WinHttpConnect to {}:{} failed",
                    current.host, current.port
                )));
            }

            let step = (|| -> Result<Option<(u64, String)>, UpdaterError> {
                let req = unsafe {
                    (api.open_req)(
                        conn,
                        verb_w.as_ptr(),
                        path_w.as_ptr(),
                        null(),
                        null(),
                        null(),
                        WINHTTP_FLAG_SECURE,
                    )
                };
                if req.is_null() {
                    return Err(UpdaterError::Download("WinHttpOpenRequest failed".into()));
                }

                let req_res = (|| -> Result<Option<(u64, String)>, UpdaterError> {
                    if unsafe { (api.send)(req, null(), 0, null(), 0, 0, 0) == 0 } {
                        return Err(UpdaterError::Download(format!(
                            "HTTPS request failed for 'https://{}:{}'",
                            current.host, current.port
                        )));
                    }
                    if unsafe { (api.recv)(req, null_mut()) == 0 } {
                        return Err(UpdaterError::Download(format!(
                            "HTTPS response failed for 'https://{}:{}'",
                            current.host, current.port
                        )));
                    }
                    let mut status_code: u32 = 0;
                    let mut status_len: u32 = std::mem::size_of::<u32>() as u32;
                    let ok_status = unsafe {
                        (api.query)(
                            req,
                            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            null(),
                            &mut status_code as *mut u32 as *mut c_void,
                            &mut status_len,
                            null_mut(),
                        ) != 0
                    };
                    if !ok_status {
                        return Err(UpdaterError::Download(
                            "failed to query HTTP status code".into(),
                        ));
                    }

                    if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
                        if hop == MAX_REDIRECTS {
                            return Err(UpdaterError::Download(format!(
                                "exceeded maximum HTTPS redirects ({MAX_REDIRECTS})"
                            )));
                        }
                        let mut loc_len: u32 = 0;
                        let _ = unsafe {
                            (api.query)(
                                req,
                                WINHTTP_QUERY_LOCATION,
                                null(),
                                null_mut(),
                                &mut loc_len,
                                null_mut(),
                            )
                        };
                        if loc_len == 0 || loc_len > 16 * 1024 {
                            return Err(UpdaterError::Download(
                                "redirect missing or oversized Location header".into(),
                            ));
                        }
                        let mut loc_buf = vec![0u16; (loc_len as usize).div_ceil(2)];
                        let mut actual_bytes = (loc_buf.len() * 2) as u32;
                        if unsafe {
                            (api.query)(
                                req,
                                WINHTTP_QUERY_LOCATION,
                                null(),
                                loc_buf.as_mut_ptr() as *mut c_void,
                                &mut actual_bytes,
                                null_mut(),
                            )
                        } == 0
                        {
                            return Err(UpdaterError::Download(
                                "failed to read redirect Location header".into(),
                            ));
                        }
                        let units = (actual_bytes as usize) / 2;
                        let slice = &loc_buf[..units.min(loc_buf.len())];
                        let loc_str = String::from_utf16_lossy(
                            slice.split(|&c| c == 0).next().unwrap_or(&[]),
                        );
                        current = resolve_redirect_url(&current, &loc_str)?;
                        return Ok(None);
                    }

                    if !(200..300).contains(&status_code) {
                        return Err(UpdaterError::Download(format!(
                            "HTTPS download returned HTTP status {status_code}"
                        )));
                    }

                    let mut hasher = Sha256::new();
                    let mut buf = [0u8; 64 * 1024];
                    let mut total: u64 = 0;

                    loop {
                        let mut read_n: u32 = 0;
                        if unsafe {
                            (api.read)(
                                req,
                                buf.as_mut_ptr() as *mut c_void,
                                buf.len() as u32,
                                &mut read_n,
                            ) == 0
                        } {
                            return Err(UpdaterError::Download("WinHttpReadData failed".into()));
                        }
                        if read_n == 0 {
                            break;
                        }
                        let chunk = &buf[..read_n as usize];
                        total = total.saturating_add(read_n as u64);
                        if total > max_size {
                            return Err(UpdaterError::Download(format!(
                                "download exceeded declared artifact size ({max_size} bytes)"
                            )));
                        }
                        hasher.update(chunk);
                        out.write_all(chunk)
                            .map_err(|e| UpdaterError::Io(format!("write temp download: {e}")))?;
                    }
                    out.flush()
                        .map_err(|e| UpdaterError::Io(format!("flush temp download: {e}")))?;
                    let digest: [u8; 32] = hasher.finalize().into();
                    Ok(Some((total, hex_encode_32(&digest))))
                })();

                unsafe {
                    let _ = (api.close)(req);
                }
                req_res
            })();

            unsafe {
                let _ = (api.close)(conn);
            }
            if let Some(done) = step? {
                return Ok(done);
            }
        }
        Err(UpdaterError::Download(format!(
            "exceeded maximum HTTPS redirects ({MAX_REDIRECTS})"
        )))
    })();

    unsafe {
        let _ = (api.close)(session);
    }
    result
}

#[cfg(not(windows))]
fn download_https_winhttp(
    parsed: &ParsedHttpsUrl,
    _out: &mut File,
    _max_size: u64,
    _timeout_ms: u32,
) -> Result<(u64, String), UpdaterError> {
    Err(UpdaterError::Download(format!(
        "built-in HTTPS transport is Windows-native (WinHTTP); download 'https://{}:{}{}' with your app's HTTP client and call verify_installer_file",
        parsed.host, parsed.port, parsed.path_and_query
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_https_url_parser_and_redirect_checks() {
        let u1 = parse_https_url("HTTPS://example.com?a=1&b=2").unwrap();
        assert_eq!(u1.host, "example.com");
        assert_eq!(u1.port, 443);
        assert_eq!(u1.path_and_query, "/?a=1&b=2");

        let u2 = parse_https_url("https://[::1]:8443/app.exe").unwrap();
        assert_eq!(u2.host, "::1");
        assert_eq!(u2.port, 8443);
        assert_eq!(u2.path_and_query, "/app.exe");

        let u3 = parse_https_url("https://[2001:db8::1]/x").unwrap();
        assert_eq!(u3.host, "2001:db8::1");
        assert_eq!(u3.port, 443);

        // Forbidden URL shapes
        assert!(parse_https_url("http://example.com/app.exe").is_err());
        assert!(parse_https_url("https://example.com/app.exe#frag").is_err());
        assert!(parse_https_url("https://example.com#frag").is_err());
        assert!(parse_https_url(r"https://good.com\@evil.com/x").is_err());
        assert!(parse_https_url("https://good.com@evil.com/x").is_err());
        assert!(parse_https_url("https://example.com:0/x").is_err());
        assert!(parse_https_url("https://example.com/x\0y").is_err());
        assert!(parse_https_url("https://example.com/x\r\nHeader: v").is_err());
        assert!(parse_https_url("https://[::1]:/x").is_err());
        assert!(parse_https_url("https://:443/x").is_err());

        // Redirect policy blocks scheme downgrade and private/loopback/metadata IPs
        let origin = parse_https_url("https://cdn.example.com/a").unwrap();
        assert!(resolve_redirect_url(&origin, "http://cdn.example.com/b").is_err());
        assert!(resolve_redirect_url(&origin, "https://127.0.0.1/b").is_err());
        assert!(resolve_redirect_url(&origin, "https://[::1]/b").is_err());
        assert!(resolve_redirect_url(&origin, "https://169.254.169.254/latest/meta-data").is_err());
        assert!(resolve_redirect_url(&origin, "https://10.0.0.1/b").is_err());
        assert!(resolve_redirect_url(&origin, "https://192.168.1.5/b").is_err());
        assert!(resolve_redirect_url(&origin, "https://172.16.0.1/b").is_err());
        assert!(resolve_redirect_url(&origin, "https://localhost/b").is_err());
        assert!(resolve_redirect_url(&origin, "https://[::ffff:127.0.0.1]/b").is_err());
        assert!(resolve_redirect_url(&origin, "https://[fe80::1]/b").is_err());
        assert!(resolve_redirect_url(&origin, "https://[fc00::1]/b").is_err());
        let ok_rel = resolve_redirect_url(&origin, "/releases/app.exe").unwrap();
        assert_eq!(ok_rel.host, "cdn.example.com");
        assert_eq!(ok_rel.path_and_query, "/releases/app.exe");
    }

    #[test]
    fn local_unc_and_device_url_restrictions() {
        let deny = DownloadOptions::default();
        assert!(parse_file_url_or_local("file:///C:/foo.exe", &deny).is_err());
        assert!(parse_file_url_or_local("C:\\foo.exe", &deny).is_err());
        assert!(parse_file_url_or_local(r"\\attacker\share\foo.exe", &deny).is_err());
        assert!(parse_file_url_or_local("file://///attacker/share/foo.exe", &deny).is_err());

        let allow_local = DownloadOptions {
            allow_local_files: true,
            allow_unc_paths: false,
            timeout_ms: 5_000,
        };
        assert!(parse_file_url_or_local("file:///C:/foo.exe", &allow_local).is_ok());
        assert!(parse_file_url_or_local("FILE:///C:/foo.exe", &allow_local).is_ok());
        assert!(parse_file_url_or_local(r"\\attacker\share\foo.exe", &allow_local).is_err());
        assert!(parse_file_url_or_local("file://attacker/share/foo.exe", &allow_local).is_err());
        assert!(parse_file_url_or_local("file://///attacker/share/foo.exe", &allow_local).is_err());
        assert!(parse_file_url_or_local(r"\\.\pipe\rsis", &allow_local).is_err());
        assert!(parse_file_url_or_local(r"\\?\C:\foo.exe", &allow_local).is_err());
    }
}
