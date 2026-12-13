//! `rsis build-stubs [--out-dir <dir>] [--arches x86,x64]` implementation.
//!
//! Invokes `cargo build -p rsis-stub --release` for all requested target architectures and
//! stub variants (Unicode/ANSI, non-solid/solid) and copies them cleanly to `<out-dir>`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::cli::BuildStubsArgs;
use crate::error::{CliError, Result};
use crate::paths::{clean_path, find_workspace_root, resolve_nsis_dir};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StubArch {
    X86,
    X64,
}

impl StubArch {
    fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "x86" | "i686" | "win32" => Ok(Self::X86),
            "x64" | "amd64" | "x86_64" => Ok(Self::X64),
            other => Err(CliError::Usage(format!(
                "unsupported stub architecture '{other}' (expected 'x86' or 'x64')"
            ))),
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X64 => "x64",
        }
    }
}

struct StubVariant {
    features: &'static str,
    outputs: &'static [&'static str],
}

const X86_VARIANTS: &[StubVariant] = &[
    StubVariant {
        features: "unicode,all-codecs",
        outputs: &[
            "zlib-x86-unicode.exe",
            "bzip2-x86-unicode.exe",
            "lzma-x86-unicode.exe",
            "rsis-stub-x86-unicode.exe",
        ],
    },
    StubVariant {
        features: "unicode,all-codecs,solid",
        outputs: &[
            "zlib_solid-x86-unicode.exe",
            "bzip2_solid-x86-unicode.exe",
            "lzma_solid-x86-unicode.exe",
        ],
    },
    StubVariant {
        features: "ansi,all-codecs",
        outputs: &[
            "zlib-x86-ansi.exe",
            "bzip2-x86-ansi.exe",
            "lzma-x86-ansi.exe",
        ],
    },
    StubVariant {
        features: "ansi,all-codecs,solid",
        outputs: &[
            "zlib_solid-x86-ansi.exe",
            "bzip2_solid-x86-ansi.exe",
            "lzma_solid-x86-ansi.exe",
        ],
    },
];

const X64_VARIANTS: &[StubVariant] = &[
    StubVariant {
        features: "unicode,all-codecs",
        outputs: &[
            "zlib-amd64-unicode.exe",
            "bzip2-amd64-unicode.exe",
            "lzma-amd64-unicode.exe",
            "rsis-stub-amd64-unicode.exe",
        ],
    },
    StubVariant {
        features: "unicode,all-codecs,solid",
        outputs: &[
            "zlib_solid-amd64-unicode.exe",
            "bzip2_solid-amd64-unicode.exe",
            "lzma_solid-amd64-unicode.exe",
        ],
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
            "unable to locate rsis Cargo workspace (containing crates/rsis-stub)".into(),
        )
    })?;
    let manifest_path = workspace_root.join("Cargo.toml");
    let cargo_target_dir = env::var_os("CARGO_TARGET_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace_root.join("target"));

    let out_dir = args
        .out_dir
        .unwrap_or_else(|| workspace_root.join("target").join("stubs"));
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
        let variants = match arch {
            StubArch::X86 => X86_VARIANTS,
            StubArch::X64 => X64_VARIANTS,
        };

        println!(
            "Building rsis-stub ({}, target {})...",
            arch.label(),
            triple
        );

        for variant in variants {
            println!("  cargo build --features {}", variant.features);
            let status = Command::new("cargo")
                .arg("build")
                .arg("--manifest-path")
                .arg(&manifest_path)
                .arg("-p")
                .arg("rsis-stub")
                .arg("--release")
                .arg("--target")
                .arg(&triple)
                .arg("--no-default-features")
                .arg("--features")
                .arg(variant.features)
                .status()
                .map_err(|err| {
                    CliError::BuildStubs(format!("failed to execute cargo build: {err}"))
                })?;

            if !status.success() {
                return Err(CliError::BuildStubs(format!(
                    "cargo build -p rsis-stub --target {triple} --features {} failed with {status}",
                    variant.features
                )));
            }

            let built_exe = cargo_target_dir
                .join(&triple)
                .join("release")
                .join("rsis-stub.exe");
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

    // Ensure default `uninst.ico` is present in `out_dir` if available
    let uninst_ico_dst = out_dir.join("uninst.ico");
    if !uninst_ico_dst.is_file() {
        if let Some(src_ico) = find_default_uninst_icon(&workspace_root) {
            if fs::copy(&src_ico, &uninst_ico_dst).is_ok() {
                copied_files.push(clean_path(&uninst_ico_dst));
            }
        }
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

fn detect_host_windows_env() -> &'static str {
    if let Ok(out) = Command::new("rustc").arg("-vV").output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some(host) = line.strip_prefix("host:") {
                    if host.trim().ends_with("-gnu") {
                        return "gnu";
                    }
                    if host.trim().ends_with("-msvc") {
                        return "msvc";
                    }
                }
            }
        }
    }
    if cfg!(target_env = "gnu") {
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
    let cpu = match arch {
        StubArch::X86 => "i686",
        StubArch::X64 => "x86_64",
    };
    let primary = format!("{cpu}-pc-windows-{preferred_env}");
    if installed.is_empty() || installed.iter().any(|t| t == &primary) {
        return primary;
    }
    let alt_env = if preferred_env == "gnu" {
        "msvc"
    } else {
        "gnu"
    };
    let fallback = format!("{cpu}-pc-windows-{alt_env}");
    if installed.iter().any(|t| t == &fallback) {
        return fallback;
    }
    primary
}

fn find_default_uninst_icon(workspace_root: &Path) -> Option<PathBuf> {
    let mut candidates = Vec::new();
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
