//! `rsis build-stubs [--out-dir <dir>] [--arches x86,x64]` implementation.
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
use crate::cli::paths::{clean_path, find_workspace_root, resolve_nsis_dir};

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
            apply_static_crt_rustflags(&mut cmd);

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

fn apply_static_crt_rustflags(cmd: &mut Command) {
    if let Ok(encoded) = env::var("CARGO_ENCODED_RUSTFLAGS") {
        if !encoded.is_empty() {
            let next = if encoded.contains("+crt-static") {
                encoded
            } else {
                format!("{encoded}\x1f-C\x1ftarget-feature=+crt-static")
            };
            cmd.env("CARGO_ENCODED_RUSTFLAGS", next);
            return;
        }
    }

    let existing = env::var("RUSTFLAGS").unwrap_or_default();
    let next = if existing.contains("+crt-static") {
        existing
    } else if existing.trim().is_empty() {
        "-C target-feature=+crt-static".to_string()
    } else {
        format!("{existing} -C target-feature=+crt-static")
    };
    cmd.env("RUSTFLAGS", next);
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
