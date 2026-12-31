//! `rsis build-stubs [--out-dir <dir>] [--arches x64,x86[,arm64]] [--codecs zstd,lzma] [--universal]`
//! implementation.
//!
//! Plans and invokes `cargo build -p rsis-stub --profile release-stub --target <triple> --no-default-features --features <zstd|lzma|all-codecs>`
//! for lean modern RSIS Win32 stubs (no legacy `_solid`, `bzip2`, `zlib`, or `ansi` stubs).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::cli::args::BuildStubsArgs;
use crate::cli::error::{CliError, Result};
use crate::cli::paths::{canonicalize_clean, clean_path, find_workspace_root, resolve_nsis_dir};

/// Supported Windows stub target architectures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StubArch {
    X86,
    X64,
    Arm64,
}

impl StubArch {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "x86" | "i686" | "win32" => Ok(Self::X86),
            "x64" | "amd64" | "x86_64" => Ok(Self::X64),
            "arm64" | "aarch64" => Ok(Self::Arm64),
            other => Err(CliError::Usage(format!(
                "unsupported stub architecture '{other}' (expected 'x64', 'x86', or 'arm64')"
            ))),
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X64 => "x64",
            Self::Arm64 => "arm64",
        }
    }
}

/// Supported lean RSIS stub codec feature sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StubCodec {
    Zstd,
    Lzma,
    AllCodecs,
}

impl StubCodec {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "zstd" => Ok(Self::Zstd),
            "lzma" => Ok(Self::Lzma),
            "all" | "all-codecs" | "universal" => Ok(Self::AllCodecs),
            other => Err(CliError::Usage(format!(
                "unsupported stub codec '{other}' (expected 'zstd', 'lzma', or 'all-codecs'; legacy zlib/bzip2/solid/ansi stubs are removed)"
            ))),
        }
    }

    pub const fn cargo_feature(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Lzma => "lzma",
            Self::AllCodecs => "all-codecs",
        }
    }

    pub fn output_filename(self, arch: StubArch) -> String {
        let a = arch.label();
        match self {
            Self::Zstd => format!("zstd-{a}.exe"),
            Self::Lzma => format!("lzma-{a}.exe"),
            Self::AllCodecs => format!("stub-{a}.exe"),
        }
    }
}

/// A single planned `cargo build -p rsis-stub` invocation and destination copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubBuildJob {
    pub arch: StubArch,
    pub codec: StubCodec,
    pub triple: String,
    pub profile: String,
    pub feature: &'static str,
    pub cargo_args: Vec<String>,
    pub built_exe: PathBuf,
    pub output_path: PathBuf,
}

/// Full execution plan produced by [`plan_stub_builds`] (unit-tested without spawning `cargo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StubBuildPlan {
    pub workspace_root: PathBuf,
    pub out_dir: PathBuf,
    pub jobs: Vec<StubBuildJob>,
}

/// Pure planning function for `rsis build-stubs` — validates architectures, codecs, profile, and
/// target triples and computes every `cargo build -p rsis-stub` invocation and output filename.
pub fn plan_stub_builds(
    args: &BuildStubsArgs,
    workspace_root: &Path,
    cargo_target_dir: &Path,
    preferred_env: &str,
    installed_targets: &[String],
) -> Result<StubBuildPlan> {
    let mut arches: Vec<StubArch> = Vec::new();
    for raw in &args.arches {
        if raw.trim().is_empty() {
            continue;
        }
        let parsed = StubArch::parse(raw)?;
        if !arches.contains(&parsed) {
            arches.push(parsed);
        }
    }
    if arches.is_empty() {
        return Err(CliError::Usage(
            "at least one architecture must be specified via --arches (e.g., x64,x86)".into(),
        ));
    }

    let mut codecs: Vec<StubCodec> = Vec::new();
    for raw in &args.codecs {
        if raw.trim().is_empty() {
            continue;
        }
        let parsed = StubCodec::parse(raw)?;
        if !codecs.contains(&parsed) {
            codecs.push(parsed);
        }
    }
    if args.universal && !codecs.contains(&StubCodec::AllCodecs) {
        codecs.push(StubCodec::AllCodecs);
    }
    if codecs.is_empty() {
        return Err(CliError::Usage(
            "at least one codec must be specified via --codecs (e.g., zstd,lzma) or --universal"
                .into(),
        ));
    }

    let profile = args.profile.trim();
    if profile.is_empty() || !matches!(profile, "release" | "release-stub") {
        return Err(CliError::Usage(format!(
            "unsupported stub build profile '{profile}' (expected 'release' or 'release-stub')"
        )));
    }

    let manifest_path = workspace_root.join("Cargo.toml");
    let out_dir = args
        .out_dir
        .clone()
        .unwrap_or_else(|| cargo_target_dir.join("stubs"));

    let mut jobs = Vec::with_capacity(arches.len() * codecs.len());

    for arch in arches {
        let triple = select_target_triple(arch, preferred_env, installed_targets);
        if !installed_targets.is_empty() && !installed_targets.iter().any(|t| t == &triple) {
            return Err(CliError::BuildStubs(format!(
                "Rust target '{triple}' is not installed. Install it with:\n  rustup target add {triple}"
            )));
        }

        for &codec in &codecs {
            let feature = codec.cargo_feature();
            let features_arg = if profile == "release-stub" {
                format!("{feature},minimal-entry")
            } else {
                feature.to_string()
            };
            let mut cargo_args = vec![
                "build".to_string(),
                "--manifest-path".to_string(),
                manifest_path.display().to_string(),
                "-p".to_string(),
                "rsis-stub".to_string(),
            ];
            if profile == "release" {
                cargo_args.push("--release".to_string());
            } else {
                cargo_args.push("--profile".to_string());
                cargo_args.push(profile.to_string());
            }
            cargo_args.extend([
                "--target".to_string(),
                triple.clone(),
                "--no-default-features".to_string(),
                "--features".to_string(),
                features_arg,
            ]);

            let built_exe = cargo_target_dir
                .join(&triple)
                .join(profile)
                .join("rsis-stub.exe");
            let output_path = out_dir.join(codec.output_filename(arch));

            jobs.push(StubBuildJob {
                arch,
                codec,
                triple: triple.clone(),
                profile: profile.to_string(),
                feature,
                cargo_args,
                built_exe,
                output_path,
            });
        }
    }

    Ok(StubBuildPlan {
        workspace_root: workspace_root.to_path_buf(),
        out_dir,
        jobs,
    })
}

/// Execute `rsis build-stubs`.
pub fn run_build_stubs(args: BuildStubsArgs) -> Result<()> {
    let workspace_root = find_workspace_root().ok_or_else(|| {
        CliError::BuildStubs(
            "unable to locate rsis Cargo workspace (containing crates/rsis-stub/Cargo.toml)"
                .into(),
        )
    })?;
    let manifest_path = workspace_root.join("Cargo.toml");
    let cargo_target_dir = resolve_cargo_target_dir(&workspace_root, &manifest_path);
    let preferred_env = detect_host_windows_env();
    let installed_targets = list_installed_rustup_targets();

    let plan = plan_stub_builds(
        &args,
        &workspace_root,
        &cargo_target_dir,
        preferred_env,
        &installed_targets,
    )?;

    fs::create_dir_all(&plan.out_dir).map_err(|err| {
        CliError::io(
            format!(
                "creating stub output directory '{}'",
                plan.out_dir.display()
            ),
            err,
        )
    })?;

    let mut copied_files: Vec<PathBuf> = Vec::new();
    for job in &plan.jobs {
        println!(
            "Building stub {} ({}, target {}, features {})...",
            job.output_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            job.arch.label(),
            job.triple,
            job.feature
        );

        let mut cmd = Command::new("cargo");
        cmd.args(&job.cargo_args);
        apply_stub_rustflags(&mut cmd, &job.triple, &plan.workspace_root);

        let status = cmd.status().map_err(|err| {
            CliError::BuildStubs(format!("failed to execute cargo build: {err}"))
        })?;
        if !status.success() {
            return Err(CliError::BuildStubs(format!(
                "cargo {} failed with {status}\n\
                 hint: ensure the Rust target is installed with `rustup target add {}`",
                job.cargo_args.join(" "),
                job.triple
            )));
        }

        if !job.built_exe.is_file() {
            return Err(CliError::BuildStubs(format!(
                "expected built stub binary not found at '{}'",
                job.built_exe.display()
            )));
        }

        fs::copy(&job.built_exe, &job.output_path).map_err(|err| {
            CliError::io(
                format!(
                    "copying '{}' to '{}'",
                    job.built_exe.display(),
                    job.output_path.display()
                ),
                err,
            )
        })?;
        copied_files.push(clean_path(&job.output_path));
    }

    // Copy default `uninst.ico` if present in workspace or explicit NSISDIR.
    let uninst_ico_dst = plan.out_dir.join("uninst.ico");
    if let Some(src_ico) = find_default_uninst_icon(&plan.workspace_root) {
        fs::copy(&src_ico, &uninst_ico_dst).map_err(|err| {
            CliError::io(
                format!(
                    "copying '{}' to '{}'",
                    src_ico.display(),
                    uninst_ico_dst.display()
                ),
                err,
            )
        })?;
        copied_files.push(clean_path(&uninst_ico_dst));
    }

    println!(
        "\nInstalled {} stub artifact(s) into {}:",
        copied_files.len(),
        clean_path(&plan.out_dir).display()
    );
    for path in &copied_files {
        let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        println!(
            "  {} ({} bytes)",
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string()),
            size
        );
    }

    Ok(())
}

fn resolve_cargo_target_dir(workspace_root: &Path, manifest_path: &Path) -> PathBuf {
    if let Ok(out) = Command::new("cargo")
        .args(["metadata", "--manifest-path"])
        .arg(manifest_path)
        .args(["--no-deps", "--format-version", "1"])
        .output()
    {
        if out.status.success() {
            if let Ok(meta) = serde_json::from_slice::<serde_json::Value>(&out.stdout) {
                if let Some(dir) = meta.get("target_directory").and_then(|v| v.as_str()) {
                    if !dir.is_empty() {
                        return PathBuf::from(dir);
                    }
                }
            }
        }
    }
    env::var_os("CARGO_TARGET_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root.join("target"))
}

fn resolve_home_dir() -> Option<PathBuf> {
    env::var_os("USERPROFILE")
        .filter(|v| !v.is_empty())
        .or_else(|| env::var_os("HOME").filter(|v| !v.is_empty()))
        .map(PathBuf::from)
}

fn resolve_cargo_home() -> Option<PathBuf> {
    env::var_os("CARGO_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| resolve_home_dir().map(|h| h.join(".cargo")))
        .map(|p| canonicalize_clean(&p))
}

fn resolve_rustup_home() -> Option<PathBuf> {
    env::var_os("RUSTUP_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| resolve_home_dir().map(|h| h.join(".rustup")))
        .map(|p| canonicalize_clean(&p))
}

fn has_flag_pair(flags: &[String], flag: &str, value_prefix: &str) -> bool {
    flags.windows(2).any(|w| {
        w[0] == flag && (w[1] == value_prefix || w[1].starts_with(value_prefix))
    }) || flags.iter().any(|f| {
        f.strip_prefix(flag)
            .is_some_and(|rest| rest == value_prefix || rest.starts_with(value_prefix))
    })
}

fn push_remap_flag(flags: &mut Vec<String>, host_path: &Path, virtual_prefix: &str) {
    let cleaned = clean_path(host_path);
    let raw = cleaned.to_string_lossy();
    if raw.is_empty() {
        return;
    }
    let arg = format!("--remap-path-prefix={raw}={virtual_prefix}");
    if !flags.iter().any(|f| f == &arg) {
        flags.push(arg);
    }
}

/// Build the hardened `RUSTFLAGS` token list for compiling a Win32 stub target:
/// - Static CRT (`-C target-feature=+crt-static`)
/// - Control Flow Guard (`-C control-flow-guard`) on MSVC targets
/// - Stripped debuginfo (`-C debuginfo=0`)
/// - `fearless_simd` SSE2-only dispatch pruning on `x86_64`/`i686` (avoids 3 redundant `mzstd` SIMD copies)
/// - Host path remapping (`--remap-path-prefix=...`) for `CARGO_HOME`, `RUSTUP_HOME`, and workspace root
pub(crate) fn build_stub_rustflags(
    existing_flags: Vec<String>,
    triple: &str,
    workspace_root: &Path,
    cargo_home: Option<&Path>,
    rustup_home: Option<&Path>,
) -> Vec<String> {
    let mut flags = existing_flags;

    if !flags.iter().any(|f| f.contains("+crt-static")) {
        flags.push("-C".to_string());
        flags.push("target-feature=+crt-static".to_string());
    }

    if triple.ends_with("-msvc") && !has_flag_pair(&flags, "-C", "control-flow-guard") {
        flags.push("-C".to_string());
        flags.push("control-flow-guard".to_string());
    }

    if !has_flag_pair(&flags, "-C", "debuginfo=") {
        flags.push("-C".to_string());
        flags.push("debuginfo=0".to_string());
    }

    if triple.starts_with("x86_64-") || triple.starts_with("i686-") {
        for cfg in [
            "disable_dispatch_sse4_2",
            "disable_dispatch_avx2",
            "disable_dispatch_avx512",
        ] {
            if !has_flag_pair(&flags, "--cfg", cfg) {
                flags.push("--cfg".to_string());
                flags.push(cfg.to_string());
            }
        }
    }

    if let Some(ch) = cargo_home {
        push_remap_flag(&mut flags, ch, "/cargo");
    }
    if let Some(rh) = rustup_home {
        push_remap_flag(&mut flags, rh, "/rustup");
    }
    let canon_ws = canonicalize_clean(workspace_root);
    push_remap_flag(&mut flags, &canon_ws, "/rsis");
    if canon_ws != workspace_root {
        push_remap_flag(&mut flags, workspace_root, "/rsis");
    }

    flags
}

fn apply_stub_rustflags(cmd: &mut Command, triple: &str, workspace_root: &Path) {
    let cargo_home = resolve_cargo_home();
    let rustup_home = resolve_rustup_home();

    let (use_encoded, existing): (bool, Vec<String>) =
        if let Ok(encoded) = env::var("CARGO_ENCODED_RUSTFLAGS") {
            if !encoded.is_empty() {
                (true, encoded.split('\x1f').map(str::to_string).collect())
            } else {
                let raw = env::var("RUSTFLAGS").unwrap_or_default();
                (false, raw.split_whitespace().map(str::to_string).collect())
            }
        } else {
            let raw = env::var("RUSTFLAGS").unwrap_or_default();
            (false, raw.split_whitespace().map(str::to_string).collect())
        };

    let flags = build_stub_rustflags(
        existing,
        triple,
        workspace_root,
        cargo_home.as_deref(),
        rustup_home.as_deref(),
    );

    if use_encoded || flags.iter().any(|f| f.chars().any(char::is_whitespace)) {
        cmd.env_remove("RUSTFLAGS");
        cmd.env("CARGO_ENCODED_RUSTFLAGS", flags.join("\x1f"));
    } else {
        cmd.env("RUSTFLAGS", flags.join(" "));
    }
}

pub(crate) fn host_windows_env_from_triple(host_triple: &str) -> Option<&'static str> {
    let host = host_triple.trim();
    if host.ends_with("-msvc") {
        Some("msvc")
    } else if host.ends_with("-gnu")
        || host.ends_with("-musl")
        || host.contains("-apple-darwin")
    {
        Some("gnu")
    } else {
        None
    }
}

fn detect_host_windows_env() -> &'static str {
    if let Ok(out) = Command::new("rustc").arg("-vV").output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some(host) = line.strip_prefix("host:") {
                    if let Some(env_kind) = host_windows_env_from_triple(host) {
                        return env_kind;
                    }
                }
            }
        }
    }
    if cfg!(any(target_env = "gnu", target_env = "musl", target_os = "macos")) {
        "gnu"
    } else {
        "msvc"
    }
}

fn list_installed_rustup_targets() -> Vec<String> {
    let Ok(out) = Command::new("rustup")
        .args(["target", "list", "--installed"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

pub(crate) fn select_target_triple(
    arch: StubArch,
    preferred_env: &str,
    installed: &[String],
) -> String {
    if arch == StubArch::Arm64 {
        let msvc = "aarch64-pc-windows-msvc".to_string();
        let gnullvm = "aarch64-pc-windows-gnullvm".to_string();
        let (primary, fallback) = if preferred_env == "gnu" {
            (gnullvm, msvc)
        } else {
            (msvc, gnullvm)
        };
        if installed.is_empty() || installed.iter().any(|t| t == &primary) {
            return primary;
        }
        if installed.iter().any(|t| t == &fallback) {
            return fallback;
        }
        return primary;
    }

    let cpu = match arch {
        StubArch::X86 => "i686",
        StubArch::X64 => "x86_64",
        StubArch::Arm64 => unreachable!(),
    };
    let msvc = format!("{cpu}-pc-windows-msvc");
    let gnu = format!("{cpu}-pc-windows-gnu");
    let primary = format!("{cpu}-pc-windows-{preferred_env}");
    let fallback = if preferred_env == "gnu" { msvc } else { gnu };

    if installed.is_empty() || installed.iter().any(|t| t == &primary) {
        return primary;
    }
    if installed.iter().any(|t| t == &fallback) {
        return fallback;
    }
    primary
}

fn find_default_uninst_icon(workspace_root: &Path) -> Option<PathBuf> {
    let mut candidates = vec![workspace_root
        .join("crates")
        .join("rsis-stub")
        .join("resources")
        .join("uninst.ico")];
    if let Some(nsis_dir) = resolve_nsis_dir(None, None) {
        candidates.push(nsis_dir.join("Stubs").join("uninst.ico"));
        candidates.push(
            nsis_dir
                .join("Contrib")
                .join("Graphics")
                .join("Icons")
                .join("classic-uninstall.ico"),
        );
    }
    candidates.into_iter().find(|p| p.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_lean_zstd_lzma_and_universal_stubs_without_legacy_variants() {
        let args = BuildStubsArgs {
            out_dir: Some(PathBuf::from("/out/stubs")),
            arches: vec!["x64".into(), "x86".into()],
            codecs: vec!["zstd".into(), "lzma".into()],
            universal: true,
            profile: "release".into(),
        };
        let plan = plan_stub_builds(
            &args,
            Path::new("/work/rsis"),
            Path::new("/work/rsis/target"),
            "msvc",
            &[],
        )
        .expect("plan succeeds");

        assert_eq!(plan.jobs.len(), 6);
        let names: Vec<String> = plan
            .jobs
            .iter()
            .map(|j| j.output_path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            vec![
                "zstd-x64.exe",
                "lzma-x64.exe",
                "stub-x64.exe",
                "zstd-x86.exe",
                "lzma-x86.exe",
                "stub-x86.exe",
            ]
        );
        assert!(plan.jobs[0].cargo_args.contains(&"rsis-stub".to_string()));
        assert_eq!(
            plan.jobs[0].built_exe.file_name().and_then(|n| n.to_str()),
            Some("rsis-stub.exe")
        );
        assert!(plan.jobs[0].cargo_args.contains(&"--release".to_string()));
        assert!(plan.jobs[0].cargo_args.contains(&"zstd".to_string()));
        assert!(plan.jobs[2].cargo_args.contains(&"all-codecs".to_string()));
        // Verify no legacy `_solid`, `zlib`, `bzip2`, or `ansi` stubs exist.
        assert!(names.iter().all(|n| !n.contains("solid")
            && !n.contains("zlib")
            && !n.contains("bzip2")
            && !n.contains("ansi")));
    }

    #[test]
    fn rejects_legacy_codecs_in_build_stubs_plan() {
        for legacy in ["zlib", "bzip2", "solid", "ansi"] {
            let args = BuildStubsArgs {
                out_dir: None,
                arches: vec!["x64".into()],
                codecs: vec![legacy.into()],
                universal: false,
                profile: "release".into(),
            };
            let err = plan_stub_builds(
                &args,
                Path::new("/work/rsis"),
                Path::new("/work/rsis/target"),
                "msvc",
                &[],
            )
            .expect_err("legacy codec must be rejected");
            assert!(err.to_string().contains("unsupported stub codec"), "got: {err}");
        }
    }

    #[test]
    fn host_env_detects_macos_and_musl_as_gnu() {
        assert_eq!(host_windows_env_from_triple("aarch64-apple-darwin"), Some("gnu"));
        assert_eq!(host_windows_env_from_triple("x86_64-unknown-linux-musl"), Some("gnu"));
        assert_eq!(host_windows_env_from_triple("x86_64-pc-windows-msvc"), Some("msvc"));
    }

    #[test]
    fn arm64_stub_arch_and_rustflags() {
        assert_eq!(StubArch::parse("arm64").unwrap(), StubArch::Arm64);
        assert_eq!(StubArch::parse("aarch64").unwrap(), StubArch::Arm64);
        assert_eq!(
            select_target_triple(StubArch::Arm64, "msvc", &[]),
            "aarch64-pc-windows-msvc"
        );

        let flags = build_stub_rustflags(
            Vec::new(),
            "x86_64-pc-windows-msvc",
            Path::new("/work/rsis"),
            Some(Path::new("/home/dev/.cargo")),
            Some(Path::new("/home/dev/.rustup")),
        );
        let joined = flags.join(" ");
        assert!(joined.contains("-C target-feature=+crt-static"));
        assert!(joined.contains("-C control-flow-guard"));
        assert!(joined.contains("-C debuginfo=0"));
        assert!(joined.contains("--cfg disable_dispatch_sse4_2"));
        assert!(joined.contains("--cfg disable_dispatch_avx2"));
        assert!(joined.contains("--cfg disable_dispatch_avx512"));
        assert!(joined.contains("--remap-path-prefix=/home/dev/.cargo=/cargo"));

        let arm_flags = build_stub_rustflags(
            Vec::new(),
            "aarch64-pc-windows-msvc",
            Path::new("/work/rsis"),
            None,
            None,
        )
        .join(" ");
        assert!(!arm_flags.contains("disable_dispatch_"));
    }

    #[test]
    fn select_target_triple_prefers_gnu_over_installed_msvc() {
        let both_x64 = vec![
            "x86_64-pc-windows-msvc".to_string(),
            "x86_64-pc-windows-gnu".to_string(),
        ];
        assert_eq!(
            select_target_triple(StubArch::X64, "gnu", &both_x64),
            "x86_64-pc-windows-gnu"
        );
        assert_eq!(
            select_target_triple(StubArch::X64, "msvc", &both_x64),
            "x86_64-pc-windows-msvc"
        );
        let both_arm64 = vec![
            "aarch64-pc-windows-msvc".to_string(),
            "aarch64-pc-windows-gnullvm".to_string(),
        ];
        assert_eq!(
            select_target_triple(StubArch::Arm64, "gnu", &both_arm64),
            "aarch64-pc-windows-gnullvm"
        );
    }
}
