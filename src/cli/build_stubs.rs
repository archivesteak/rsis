//! `rsis build-stubs [--out-dir <dir>] [--arches x86,x64[,arm64]]` implementation.
//!
//! Invokes `cargo build -p stub --profile release-stub` for all requested target architectures
//! and lean single-codec stub variants (Unicode/ANSI, zlib/bzip2/lzma, non-solid/solid) plus
//! universal `all-codecs` fallbacks, and copies them cleanly to `<out-dir>`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::cli::args::BuildStubsArgs;
use crate::cli::error::{CliError, Result};
use crate::cli::paths::{canonicalize_clean, clean_path, find_workspace_root, resolve_nsis_dir};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StubArch {
    X86,
    X64,
    Arm64,
}

impl StubArch {
    fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "x86" | "i686" | "win32" => Ok(Self::X86),
            "x64" | "amd64" | "x86_64" => Ok(Self::X64),
            "arm64" | "aarch64" | "arm64-unicode" => Ok(Self::Arm64),
            other => Err(CliError::Usage(format!(
                "unsupported stub architecture '{other}' (expected 'x86', 'x64', or 'arm64')"
            ))),
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X64 => "x64",
            Self::Arm64 => "arm64",
        }
    }
}

struct StubVariant {
    features: &'static str,
    outputs: &'static [&'static str],
}

const X86_VARIANTS: &[StubVariant] = &[
    StubVariant {
        features: "unicode,zlib",
        outputs: &["zlib-x86-unicode.exe"],
    },
    StubVariant {
        features: "unicode,bzip2",
        outputs: &["bzip2-x86-unicode.exe"],
    },
    StubVariant {
        features: "unicode,lzma",
        outputs: &["lzma-x86-unicode.exe"],
    },
    StubVariant {
        features: "unicode,zlib,solid",
        outputs: &["zlib_solid-x86-unicode.exe"],
    },
    StubVariant {
        features: "unicode,bzip2,solid",
        outputs: &["bzip2_solid-x86-unicode.exe"],
    },
    StubVariant {
        features: "unicode,lzma,solid",
        outputs: &["lzma_solid-x86-unicode.exe"],
    },
    StubVariant {
        features: "ansi,zlib",
        outputs: &["zlib-x86-ansi.exe"],
    },
    StubVariant {
        features: "ansi,bzip2",
        outputs: &["bzip2-x86-ansi.exe"],
    },
    StubVariant {
        features: "ansi,lzma",
        outputs: &["lzma-x86-ansi.exe"],
    },
    StubVariant {
        features: "ansi,zlib,solid",
        outputs: &["zlib_solid-x86-ansi.exe"],
    },
    StubVariant {
        features: "ansi,bzip2,solid",
        outputs: &["bzip2_solid-x86-ansi.exe"],
    },
    StubVariant {
        features: "ansi,lzma,solid",
        outputs: &["lzma_solid-x86-ansi.exe"],
    },
    StubVariant {
        features: "unicode,all-codecs",
        outputs: &["stub-x86-unicode.exe"],
    },
];

const X64_VARIANTS: &[StubVariant] = &[
    StubVariant {
        features: "unicode,zlib",
        outputs: &["zlib-amd64-unicode.exe"],
    },
    StubVariant {
        features: "unicode,bzip2",
        outputs: &["bzip2-amd64-unicode.exe"],
    },
    StubVariant {
        features: "unicode,lzma",
        outputs: &["lzma-amd64-unicode.exe"],
    },
    StubVariant {
        features: "unicode,zlib,solid",
        outputs: &["zlib_solid-amd64-unicode.exe"],
    },
    StubVariant {
        features: "unicode,bzip2,solid",
        outputs: &["bzip2_solid-amd64-unicode.exe"],
    },
    StubVariant {
        features: "unicode,lzma,solid",
        outputs: &["lzma_solid-amd64-unicode.exe"],
    },
    StubVariant {
        features: "unicode,all-codecs",
        outputs: &["stub-amd64-unicode.exe"],
    },
];

const ARM64_VARIANTS: &[StubVariant] = &[
    StubVariant {
        features: "unicode,zlib",
        outputs: &["zlib-arm64-unicode.exe"],
    },
    StubVariant {
        features: "unicode,bzip2",
        outputs: &["bzip2-arm64-unicode.exe"],
    },
    StubVariant {
        features: "unicode,lzma",
        outputs: &["lzma-arm64-unicode.exe"],
    },
    StubVariant {
        features: "unicode,zlib,solid",
        outputs: &["zlib_solid-arm64-unicode.exe"],
    },
    StubVariant {
        features: "unicode,bzip2,solid",
        outputs: &["bzip2_solid-arm64-unicode.exe"],
    },
    StubVariant {
        features: "unicode,lzma,solid",
        outputs: &["lzma_solid-arm64-unicode.exe"],
    },
    StubVariant {
        features: "unicode,all-codecs",
        outputs: &["stub-arm64-unicode.exe"],
    },
];

/// Execute `rsis build-stubs`.
pub fn run_build_stubs(args: BuildStubsArgs) -> Result<()> {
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
            "at least one architecture must be specified via --arches (e.g., x86,x64)".into(),
        ));
    }

    let workspace_root = find_workspace_root().ok_or_else(|| {
        CliError::BuildStubs(
            "unable to locate rsis Cargo workspace (containing stub/Cargo.toml)".into(),
        )
    })?;
    let manifest_path = workspace_root.join("Cargo.toml");
    let cargo_target_dir = resolve_cargo_target_dir(&workspace_root, &manifest_path);

    let out_dir = args
        .out_dir
        .unwrap_or_else(|| cargo_target_dir.join("stubs"));
    fs::create_dir_all(&out_dir).map_err(|err| {
        CliError::io(
            format!("creating stub output directory '{}'", out_dir.display()),
            err,
        )
    })?;

    let preferred_env = detect_host_windows_env();
    let installed_targets = list_installed_rustup_targets();
    let mut copied_files: Vec<PathBuf> = Vec::new();

    for arch in arches {
        let triple = select_target_triple(arch, preferred_env, &installed_targets);
        if !installed_targets.is_empty() && !installed_targets.iter().any(|t| t == &triple) {
            return Err(CliError::BuildStubs(format!(
                "Rust target '{triple}' is not installed. Install it with:\n  rustup target add {triple}"
            )));
        }

        let variants = match arch {
            StubArch::X86 => X86_VARIANTS,
            StubArch::X64 => X64_VARIANTS,
            StubArch::Arm64 => ARM64_VARIANTS,
        };

        println!("Building stub ({}, target {})...", arch.label(), triple);

        for variant in variants {
            println!(
                "  cargo build --profile release-stub --features {}",
                variant.features
            );
            let mut cmd = Command::new("cargo");
            cmd.arg("build")
                .arg("--manifest-path")
                .arg(&manifest_path)
                .arg("-p")
                .arg("stub")
                .arg("--profile")
                .arg("release-stub")
                .arg("--target")
                .arg(&triple)
                .arg("--no-default-features")
                .arg("--features")
                .arg(variant.features);
            apply_stub_rustflags(&mut cmd, &triple, &workspace_root);

            let status = cmd.status().map_err(|err| {
                CliError::BuildStubs(format!("failed to execute cargo build: {err}"))
            })?;

            if !status.success() {
                return Err(CliError::BuildStubs(format!(
                    "cargo build -p stub --profile release-stub --target {triple} --features {} failed with {status}\n\
                     hint: ensure the Rust target is installed with `rustup target add {triple}`",
                    variant.features
                )));
            }

            let built_exe = cargo_target_dir
                .join(&triple)
                .join("release-stub")
                .join("stub.exe");
            if !built_exe.is_file() {
                return Err(CliError::BuildStubs(format!(
                    "expected built stub binary not found at '{}'",
                    built_exe.display()
                )));
            }

            for out_name in variant.outputs {
                let dst = out_dir.join(out_name);
                fs::copy(&built_exe, &dst).map_err(|err| {
                    CliError::io(
                        format!(
                            "copying '{}' to '{}'",
                            built_exe.display(),
                            dst.display()
                        ),
                        err,
                    )
                })?;
                copied_files.push(clean_path(&dst));
            }
        }
    }

    // Ensure default `uninst.ico` is copied into `out_dir` if available
    let uninst_ico_dst = out_dir.join("uninst.ico");
    if let Some(src_ico) = find_default_uninst_icon(&workspace_root) {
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
        clean_path(&out_dir).display()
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
/// - Host path remapping (`--remap-path-prefix=...`) for `CARGO_HOME`, `RUSTUP_HOME`, and workspace root
fn build_stub_rustflags(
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

fn host_windows_env_from_triple(host_triple: &str) -> Option<&'static str> {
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

fn select_target_triple(arch: StubArch, preferred_env: &str, installed: &[String]) -> String {
    if arch == StubArch::Arm64 {
        let msvc = "aarch64-pc-windows-msvc".to_string();
        if installed.is_empty() || installed.iter().any(|t| t == &msvc) {
            return msvc;
        }
        let gnullvm = "aarch64-pc-windows-gnullvm".to_string();
        if preferred_env == "gnu" && installed.iter().any(|t| t == &gnullvm) {
            return gnullvm;
        }
        return msvc;
    }

    let cpu = match arch {
        StubArch::X86 => "i686",
        StubArch::X64 => "x86_64",
        StubArch::Arm64 => unreachable!(),
    };
    let msvc = format!("{cpu}-pc-windows-msvc");
    let gnu = format!("{cpu}-pc-windows-gnu");

    // Prefer MSVC targets when installed so `-C target-feature=+crt-static` produces
    // self-contained Win32 stubs with zero dynamic CRT or MinGW runtime dependencies.
    if installed.iter().any(|t| t == &msvc) {
        return msvc;
    }
    let primary = format!("{cpu}-pc-windows-{preferred_env}");
    if installed.is_empty() || installed.iter().any(|t| t == &primary) {
        return primary;
    }
    if installed.iter().any(|t| t == &gnu) {
        return gnu;
    }
    msvc
}

fn find_default_uninst_icon(workspace_root: &Path) -> Option<PathBuf> {
    let mut candidates = vec![workspace_root
        .join("stub")
        .join("resources")
        .join("uninst.ico")];
    if let Some(parent) = workspace_root.parent() {
        candidates.push(
            parent
                .join("ref")
                .join("nsis")
                .join("Contrib")
                .join("Graphics")
                .join("Icons")
                .join("classic-uninstall.ico"),
        );
    }
    if let Some(nsis_dir) = resolve_nsis_dir(None, None) {
        candidates.push(nsis_dir.join("Stubs").join("uninst.ico"));
        candidates.push(nsis_dir.join("Stubs").join("uninst"));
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
    fn host_env_detects_macos_and_musl_as_gnu() {
        assert_eq!(
            host_windows_env_from_triple("aarch64-apple-darwin"),
            Some("gnu")
        );
        assert_eq!(
            host_windows_env_from_triple("x86_64-apple-darwin"),
            Some("gnu")
        );
        assert_eq!(
            host_windows_env_from_triple("x86_64-unknown-linux-musl"),
            Some("gnu")
        );
        assert_eq!(
            host_windows_env_from_triple("x86_64-unknown-linux-gnu"),
            Some("gnu")
        );
        assert_eq!(
            host_windows_env_from_triple("x86_64-pc-windows-msvc"),
            Some("msvc")
        );
    }

    #[test]
    fn arm64_stub_arch_parses_and_selects_msvc_triple() {
        assert_eq!(StubArch::parse("arm64").unwrap(), StubArch::Arm64);
        assert_eq!(StubArch::parse("aarch64").unwrap(), StubArch::Arm64);
        assert_eq!(StubArch::Arm64.label(), "arm64");
        assert_eq!(
            select_target_triple(StubArch::Arm64, "msvc", &[]),
            "aarch64-pc-windows-msvc"
        );
        assert_eq!(ARM64_VARIANTS.len(), 7);
        assert!(ARM64_VARIANTS
            .iter()
            .all(|v| v.outputs.iter().all(|o| o.ends_with("-arm64-unicode.exe"))));
    }

    #[test]
    fn msvc_rustflags_include_cfg_debuginfo_and_path_remapping() {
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
        assert!(joined.contains("--remap-path-prefix=/home/dev/.cargo=/cargo"));
        assert!(joined.contains("--remap-path-prefix=/home/dev/.rustup=/rustup"));
        assert!(joined.contains("--remap-path-prefix=/work/rsis=/rsis"));

        // Non-MSVC targets must NOT receive `-C control-flow-guard`, while still stripping debuginfo & remapping paths.
        let gnu_flags = build_stub_rustflags(
            Vec::new(),
            "x86_64-pc-windows-gnu",
            Path::new("/work/rsis"),
            None,
            None,
        );
        let gnu_joined = gnu_flags.join(" ");
        assert!(!gnu_joined.contains("control-flow-guard"));
        assert!(gnu_joined.contains("-C debuginfo=0"));
        assert!(gnu_joined.contains("--remap-path-prefix=/work/rsis=/rsis"));
    }
}
