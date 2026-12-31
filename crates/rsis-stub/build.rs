use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rustc-check-cfg=cfg(rsis_minimal_entry)");
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));

    let resources_dir = manifest_dir.join("resources");
    let resource_rc = resources_dir.join("resource.rc");

    assert!(
        resource_rc.is_file(),
        "stub resource.rc not found at {}",
        resource_rc.display()
    );

    for rel in [
        "resource.rc",
        "resource.h",
        "afxres.h",
        "rsis.ico",
        "uninst.ico",
        "bitmap1.bmp",
    ] {
        println!(
            "cargo:rerun-if-changed={}",
            resources_dir.join(rel).display()
        );
    }
    println!("cargo:rerun-if-env-changed=INCLUDE");
    println!("cargo:rerun-if-env-changed=PATH");
    println!("cargo:rerun-if-env-changed=RSIS_STUB_MINIMAL_ENTRY");

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    let res_path = out_dir.join("rsis_stub.res");
    compile_resources(&resource_rc, &resources_dir, &res_path, &target_arch);

    let link_artifact = if target_env == "gnu" {
        // GNU ld requires a COFF object file rather than a raw .res file.
        let obj_path = out_dir.join("rsis_stub_res.o");
        convert_res_to_coff(&res_path, &obj_path, &target_arch);
        obj_path
    } else {
        res_path
    };

    println!(
        "cargo:rustc-link-arg-bin=rsis-stub={}",
        link_artifact.display()
    );

    if target_env == "msvc" {
        // Preserve exact subsystem versions so Windows 10/11 uses SM_CXPADDEDBORDER == 0
        // and classic/MUI2 dialog non-client frame heights match pixel-exact metrics.
        // Activate `rsis_minimal_entry` explicitly via the `minimal-entry` Cargo feature,
        // `RSIS_STUB_MINIMAL_ENTRY=1`, or `-C panic=abort` (`CARGO_CFG_PANIC == "abort"`),
        // never by fragile `OUT_DIR` substring matching.
        let minimal_entry_feature = env::var_os("CARGO_FEATURE_MINIMAL_ENTRY").is_some();
        let minimal_entry_env = env::var("RSIS_STUB_MINIMAL_ENTRY").as_deref() == Ok("1");
        let is_panic_abort = env::var("CARGO_CFG_PANIC").as_deref() == Ok("abort")
            || minimal_entry_feature
            || minimal_entry_env;
        match target_arch.as_str() {
            "x86" => println!("cargo:rustc-link-arg-bin=rsis-stub=/SUBSYSTEM:WINDOWS,5.01"),
            "x86_64" => println!("cargo:rustc-link-arg-bin=rsis-stub=/SUBSYSTEM:WINDOWS,5.02"),
            "aarch64" => println!("cargo:rustc-link-arg-bin=rsis-stub=/SUBSYSTEM:WINDOWS,10.00"),
            _ => {}
        }
        if is_panic_abort {
            println!("cargo:rustc-cfg=rsis_minimal_entry");
            println!("cargo:rustc-link-arg-bin=rsis-stub=/ENTRY:rsis_stub_entry");
            println!("cargo:rustc-link-arg-bin=rsis-stub=/DEFAULTLIB:libvcruntime");
            println!("cargo:rustc-link-arg-bin=rsis-stub=/MERGE:.CRT=.rdata");
            println!("cargo:rustc-link-arg-bin=rsis-stub=/IGNORE:4210");
        } else {
            println!("cargo:rustc-link-arg-bin=rsis-stub=/ENTRY:mainCRTStartup");
        }

        // PE security hardening, determinism, and binary size cuts for the stub executable.
        // Keep `.fptable` in its own dedicated section (never merged into `.data` or `.rdata`):
        // MSVC CRT writes dynamically resolved API pointers into `.fptable` at startup and
        // then calls `VirtualProtect(..., PAGE_READONLY)` at 4 KiB page granularity before `main`.
        for flag in [
            "/INCREMENTAL:NO",
            "/OPT:REF",
            "/OPT:ICF=9",
            "/DEBUG:NONE",
            "/NOCOFFGRPINFO",
            "/PDBALTPATH:%_PDB%",
            "/DYNAMICBASE",
            "/NXCOMPAT",
            "/TSAWARE",
            "/GUARD:CF",
            "/DEPENDENTLOADFLAG:0x800",
            "/BREPRO",
        ] {
            println!("cargo:rustc-link-arg-bin=rsis-stub={flag}");
        }
        if matches!(target_arch.as_str(), "x86" | "x86_64") {
            println!("cargo:rustc-link-arg-bin=rsis-stub=/CETCOMPAT");
        }
        if matches!(target_arch.as_str(), "x86_64" | "aarch64") {
            println!("cargo:rustc-link-arg-bin=rsis-stub=/HIGHENTROPYVA");
        }
        // `/GUARD:EHCONT` requires every object with C++ EH / unwind metadata to be
        // compiled with `/guard:ehcont` (LNK2047/LNK1386 on `x86_64-pc-windows-msvc` when rustc
        // emits EH tables without EHCONT metadata). Only emit `/GUARD:EHCONT` when the caller
        // explicitly compiles with `-C panic=abort` (and EHCONT-enabled objects).
        if target_arch == "x86_64" && env::var("CARGO_CFG_PANIC").as_deref() == Ok("abort") {
            println!("cargo:rustc-link-arg-bin=rsis-stub=/GUARD:EHCONT");
        }
    } else if target_env == "gnu" {
        match target_arch.as_str() {
            "x86" => println!("cargo:rustc-link-arg-bin=rsis-stub=-Wl,--subsystem,windows:5.01"),
            "x86_64" => println!("cargo:rustc-link-arg-bin=rsis-stub=-Wl,--subsystem,windows:5.02"),
            "aarch64" => println!("cargo:rustc-link-arg-bin=rsis-stub=-Wl,--subsystem,windows:10.0"),
            _ => {}
        }
        println!("cargo:rustc-link-arg-bin=rsis-stub=-Wl,--dynamicbase,--nxcompat,--tsaware");
        if matches!(target_arch.as_str(), "x86_64" | "aarch64") {
            println!("cargo:rustc-link-arg-bin=rsis-stub=-Wl,--high-entropy-va");
        }
    }
}

enum RcCompiler {
    WindowsRc(PathBuf, Option<String>),
    LlvmRc(PathBuf),
    Windres(PathBuf),
}

fn compile_resources(
    resource_rc: &Path,
    resources_dir: &Path,
    res_path: &Path,
    target_arch: &str,
) {
    let compiler = find_rc_compiler(target_arch)
        .expect("failed to locate Windows SDK rc.exe, llvm-rc, or windres");

    let (tool_name, output) = match compiler {
        RcCompiler::WindowsRc(rc_exe, sdk_ver) => {
            let sdk_includes = find_sdk_include_dirs(sdk_ver.as_deref());
            let msvc_includes = find_msvc_include_dirs();
            let mut cmd = Command::new(&rc_exe);
            cmd.arg("/nologo")
                .arg("/d")
                .arg("UNICODE")
                .arg("/d")
                .arg("_UNICODE")
                .arg("/d")
                .arg("_WIN32")
                .arg("/d")
                .arg("WIN32_LEAN_AND_MEAN")
                .arg("/d")
                .arg("_WIN32_IE=0x0500")
                .arg("/i")
                .arg(resources_dir);
            for inc in &msvc_includes {
                cmd.arg("/i").arg(inc);
            }
            for inc in &sdk_includes {
                cmd.arg("/i").arg(inc);
            }
            cmd.arg("/fo").arg(res_path).arg(resource_rc);
            let out = cmd
                .output()
                .unwrap_or_else(|e| panic!("failed to invoke {}: {e}", rc_exe.display()));
            (rc_exe, out)
        }
        RcCompiler::LlvmRc(llvm_rc) => {
            let sdk_includes = find_sdk_include_dirs(None);
            let msvc_includes = find_msvc_include_dirs();
            let mut cmd = Command::new(&llvm_rc);
            cmd.arg("/D")
                .arg("UNICODE")
                .arg("/D")
                .arg("_UNICODE")
                .arg("/D")
                .arg("_WIN32")
                .arg("/D")
                .arg("WIN32_LEAN_AND_MEAN")
                .arg("/D")
                .arg("_WIN32_IE=0x0500")
                .arg("/I")
                .arg(resources_dir);
            for inc in &msvc_includes {
                cmd.arg("/I").arg(inc);
            }
            for inc in &sdk_includes {
                cmd.arg("/I").arg(inc);
            }
            cmd.arg("/FO").arg(res_path).arg(resource_rc);
            let out = cmd
                .output()
                .unwrap_or_else(|e| panic!("failed to invoke {}: {e}", llvm_rc.display()));
            (llvm_rc, out)
        }
        RcCompiler::Windres(windres) => {
            let mut cmd = Command::new(&windres);
            cmd.args([
                "-DUNICODE",
                "-D_UNICODE",
                "-D_WIN32",
                "-DWIN32_LEAN_AND_MEAN",
                "-D_WIN32_IE=0x0500",
            ])
            .arg("-I")
            .arg(resources_dir)
            .args(["-O", "res", "-o"])
            .arg(res_path)
            .arg(resource_rc);
            let out = cmd
                .output()
                .unwrap_or_else(|e| panic!("failed to invoke {}: {e}", windres.display()));
            (windres, out)
        }
    };

    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        panic!(
            "{} failed with status {}:\nstdout:\n{}\nstderr:\n{}",
            tool_name.display(),
            output.status,
            stdout,
            stderr
        );
    }

    assert!(
        res_path.is_file(),
        "{} did not produce {}",
        tool_name.display(),
        res_path.display()
    );
}

fn find_rc_compiler(target_arch: &str) -> Option<RcCompiler> {
    if let Some((rc_exe, sdk_ver)) = find_rc_exe() {
        return Some(RcCompiler::WindowsRc(rc_exe, sdk_ver));
    }
    for name in ["llvm-rc.exe", "llvm-rc"] {
        if let Some(p) = find_tool_in_path(name) {
            return Some(RcCompiler::LlvmRc(p));
        }
    }
    let prefixed = match target_arch {
        "x86" => "i686-w64-mingw32-windres",
        "aarch64" => "aarch64-w64-mingw32-windres",
        _ => "x86_64-w64-mingw32-windres",
    };
    for name in [prefixed, "windres.exe", "windres"] {
        if let Some(p) = find_tool_in_path(name) {
            return Some(RcCompiler::Windres(p));
        }
    }
    None
}

fn convert_res_to_coff(res_path: &Path, obj_path: &Path, target_arch: &str) {
    let machine = match target_arch {
        "x86" => "X86",
        "aarch64" => "ARM64",
        _ => "X64",
    };

    if let Some(cvtres) = find_tool_in_path("cvtres.exe") {
        let out = Command::new(&cvtres)
            .arg("/NOLOGO")
            .arg(format!("/MACHINE:{machine}"))
            .arg(format!("/OUT:{}", obj_path.display()))
            .arg(res_path)
            .output()
            .unwrap_or_else(|e| panic!("failed to invoke {}: {e}", cvtres.display()));
        if out.status.success() && obj_path.is_file() {
            return;
        }
    }

    let bfd_target = match target_arch {
        "x86" => "pe-i386",
        "aarch64" => "pe-aarch64-little",
        _ => "pe-x86-64",
    };
    let out = Command::new("windres")
        .args(["-I", "res", "-O", "coff", "-F", bfd_target])
        .arg(res_path)
        .arg(obj_path)
        .output()
        .expect("failed to invoke windres to convert .res to COFF");
    if !out.status.success() {
        panic!(
            "windres failed with {}:\nstdout:\n{}\nstderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn find_tool_in_path(name: &str) -> Option<PathBuf> {
    let path_var = env::var("PATH").ok()?;
    for dir in env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn find_rc_exe() -> Option<(PathBuf, Option<String>)> {
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join("rc.exe");
            if candidate.is_file() {
                let ver = extract_sdk_version_from_path(&candidate);
                return Some((candidate, ver));
            }
        }
    }

    let kits_bin = Path::new(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = fs::read_dir(kits_bin) {
        let mut versions: Vec<String> = entries
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|name| name.starts_with("10."))
            .collect();
        versions.sort_by(|a, b| compare_dotted_versions(b, a));

        for ver in versions {
            for arch in ["x64", "x86", "arm64"] {
                let candidate = kits_bin.join(&ver).join(arch).join("rc.exe");
                if candidate.is_file() {
                    return Some((candidate, Some(ver)));
                }
            }
        }
    }

    None
}

fn find_sdk_include_dirs(preferred_ver: Option<&str>) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let kits_inc = Path::new(r"C:\Program Files (x86)\Windows Kits\10\Include");

    let mut chosen_ver = preferred_ver.map(str::to_string);
    if chosen_ver
        .as_deref()
        .map(|v| !kits_inc.join(v).is_dir())
        .unwrap_or(true)
    {
        if let Ok(entries) = fs::read_dir(kits_inc) {
            let mut versions: Vec<String> = entries
                .filter_map(|e| e.ok())
                .filter(|e| e.path().is_dir())
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|name| name.starts_with("10."))
                .collect();
            versions.sort_by(|a, b| compare_dotted_versions(b, a));
            chosen_ver = versions.into_iter().next();
        }
    }

    if let Some(ver) = chosen_ver {
        let base = kits_inc.join(ver);
        for sub in ["um", "shared", "ucrt"] {
            let p = base.join(sub);
            if p.is_dir() {
                dirs.push(p);
            }
        }
    }

    dirs
}

fn find_msvc_include_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();

    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            if dir.join("link.exe").is_file() || dir.join("cl.exe").is_file() {
                let mut cur = dir.as_path();
                for _ in 0..4 {
                    let cand = cur.join("include");
                    if cand.join("vcruntime.h").is_file() {
                        dirs.push(cand);
                        return dirs;
                    }
                    match cur.parent() {
                        Some(p) => cur = p,
                        None => break,
                    }
                }
            }
        }
    }

    let vswhere = Path::new(r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe");
    if vswhere.is_file() {
        if let Ok(out) = Command::new(vswhere)
            .args(["-latest", "-products", "*", "-property", "installationPath"])
            .output()
        {
            if out.status.success() {
                let install = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !install.is_empty() {
                    if let Some(inc) = newest_msvc_include(&Path::new(&install).join("VC\\Tools\\MSVC")) {
                        dirs.push(inc);
                        return dirs;
                    }
                }
            }
        }
    }

    for root in [
        r"C:\Program Files\Microsoft Visual Studio",
        r"C:\Program Files (x86)\Microsoft Visual Studio",
    ] {
        if let Ok(years) = fs::read_dir(root) {
            for year in years.filter_map(|e| e.ok()) {
                if let Ok(editions) = fs::read_dir(year.path()) {
                    for ed in editions.filter_map(|e| e.ok()) {
                        let msvc_root = ed.path().join("VC\\Tools\\MSVC");
                        if let Some(inc) = newest_msvc_include(&msvc_root) {
                            dirs.push(inc);
                            return dirs;
                        }
                    }
                }
            }
        }
    }

    dirs
}

fn newest_msvc_include(msvc_root: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(msvc_root).ok()?;
    let mut versions: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    versions.sort_by(|a, b| compare_dotted_versions(b, a));
    for ver in versions {
        let inc = msvc_root.join(ver).join("include");
        if inc.join("vcruntime.h").is_file() {
            return Some(inc);
        }
    }
    None
}

fn extract_sdk_version_from_path(p: &Path) -> Option<String> {
    for comp in p.components() {
        let s = comp.as_os_str().to_string_lossy();
        if s.starts_with("10.") && s.split('.').count() >= 3 {
            return Some(s.into_owned());
        }
    }
    None
}

fn compare_dotted_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let pa = a.split('.').map(|s| s.parse::<u32>().unwrap_or(0));
    let pb = b.split('.').map(|s| s.parse::<u32>().unwrap_or(0));
    pa.cmp(pb)
}
