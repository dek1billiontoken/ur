use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptLevel {
    O1,
    O2,
    Release,
    Hardened,
    Debug,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompilerKind {
    GccLike,
    Msvc,
    Tcc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompilerFlavor {
    Gcc,
    Clang,
    ZigCc,
    Tcc,
    Msvc,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompilerInfo {
    pub flavor: CompilerFlavor,
    pub major_version: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetOs {
    Linux,
    MacOs,
    Windows,
    Wasm,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetArch {
    X86_64,
    Aarch64,
    Wasm32,
    Wasm64,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetInfo {
    pub os: TargetOs,
    pub arch: TargetArch,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HardeningFlags {
    pub compile: Vec<String>,
    pub link: Vec<String>,
}

/// Ensure executable path has `.exe` extension on Windows.
pub fn exe_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        append_ext_if_missing(path, "exe")
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

fn append_ext_if_missing(path: &Path, ext: &str) -> PathBuf {
    let has_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case(ext))
        .unwrap_or(false);
    if has_ext {
        path.to_path_buf()
    } else {
        let mut s = path.as_os_str().to_os_string();
        s.push(".");
        s.push(ext);
        PathBuf::from(s)
    }
}

/// Resolve output path extension for an optional cross-compile target triple.
pub fn target_exe_path(path: &Path, target: Option<&str>) -> PathBuf {
    if let Some(t) = target {
        let lower = t.to_ascii_lowercase();
        if lower.contains("windows") {
            return append_ext_if_missing(path, "exe");
        }
        if lower.starts_with("wasm32") || lower.starts_with("wasm64") {
            return append_ext_if_missing(path, "wasm");
        }
        return path.to_path_buf();
    }
    exe_path(path)
}

/// Resolve OS and architecture for an optional cross-compile target triple,
/// falling back to the host target when `None`.
pub fn resolve_target_info(target: Option<&str>) -> TargetInfo {
    if let Some(t) = target {
        let lower = t.to_ascii_lowercase();
        let os = if lower.starts_with("wasm32") || lower.starts_with("wasm64") || lower.contains("wasi") {
            TargetOs::Wasm
        } else if lower.contains("windows") || lower.contains("mingw") || lower.contains("msvc") {
            TargetOs::Windows
        } else if lower.contains("darwin") || lower.contains("macos") || lower.contains("apple") {
            TargetOs::MacOs
        } else if lower.contains("linux") {
            TargetOs::Linux
        } else {
            TargetOs::Other
        };
        let arch = if lower.starts_with("x86_64") || lower.starts_with("amd64") {
            TargetArch::X86_64
        } else if lower.starts_with("aarch64") || lower.starts_with("arm64") {
            TargetArch::Aarch64
        } else if lower.starts_with("wasm32") {
            TargetArch::Wasm32
        } else if lower.starts_with("wasm64") {
            TargetArch::Wasm64
        } else {
            TargetArch::Other
        };
        return TargetInfo { os, arch };
    }

    let os = if cfg!(target_os = "linux") {
        TargetOs::Linux
    } else if cfg!(target_os = "macos") {
        TargetOs::MacOs
    } else if cfg!(target_os = "windows") {
        TargetOs::Windows
    } else if cfg!(target_arch = "wasm32") || cfg!(target_arch = "wasm64") {
        TargetOs::Wasm
    } else {
        TargetOs::Other
    };
    let arch = if cfg!(target_arch = "x86_64") {
        TargetArch::X86_64
    } else if cfg!(target_arch = "aarch64") {
        TargetArch::Aarch64
    } else if cfg!(target_arch = "wasm32") {
        TargetArch::Wasm32
    } else if cfg!(target_arch = "wasm64") {
        TargetArch::Wasm64
    } else {
        TargetArch::Other
    };
    TargetInfo { os, arch }
}

/// Validate a target triple string before passing it to a C compiler.
pub fn validate_target_triple(triple: &str) -> Result<(), String> {
    if triple.is_empty() {
        return Err("invalid --target value: target triple cannot be empty".to_string());
    }
    if triple.starts_with('-') {
        return Err(format!(
            "invalid --target value '{}': target triple cannot start with '-'",
            triple
        ));
    }
    if !triple
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(format!(
            "invalid --target value '{}': allowed characters are ASCII letters, digits, '-', '_', and '.'",
            triple
        ));
    }
    Ok(())
}

/// Map common Rust/LLVM target triples to Zig `cc -target` triples.
pub fn map_zig_target(triple: &str) -> &str {
    match triple {
        "x86_64-unknown-linux-gnu" => "x86_64-linux-gnu",
        "aarch64-unknown-linux-gnu" => "aarch64-linux-gnu",
        "x86_64-unknown-linux-musl" => "x86_64-linux-musl",
        "aarch64-unknown-linux-musl" => "aarch64-linux-musl",
        "x86_64-apple-darwin" => "x86_64-macos",
        "aarch64-apple-darwin" => "aarch64-macos",
        "x86_64-pc-windows-gnu" => "x86_64-windows-gnu",
        "x86_64-pc-windows-msvc" => "x86_64-windows-msvc",
        "aarch64-pc-windows-msvc" => "aarch64-windows-msvc",
        "wasm32-unknown-unknown" => "wasm32-freestanding",
        other => other,
    }
}

fn is_msvc_name(prog: &str) -> bool {
    let lower = Path::new(prog)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(prog)
        .to_ascii_lowercase();
    lower == "cl" || lower == "cl.exe"
}

fn is_tcc_name(prog: &str) -> bool {
    let lower = Path::new(prog)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(prog)
        .to_ascii_lowercase();
    lower == "tcc" || lower == "tcc.exe"
}

fn is_zig_name(prog: &str) -> bool {
    Path::new(prog)
        .file_stem()
        .is_some_and(|s| s.eq_ignore_ascii_case("zig"))
}

/// Classify a compiler binary name or path into its `CompilerKind`.
pub fn classify_compiler(prog: &str) -> CompilerKind {
    if is_msvc_name(prog) {
        CompilerKind::Msvc
    } else if is_tcc_name(prog) {
        CompilerKind::Tcc
    } else {
        CompilerKind::GccLike
    }
}

fn parse_major_after_marker(text: &str, marker: &str) -> Option<u32> {
    let lower = text.to_ascii_lowercase();
    let idx = lower.find(marker)?;
    let rest = text[idx + marker.len()..].trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u32>().ok()
    }
}

fn parse_trailing_semver_major(line: &str) -> Option<u32> {
    for tok in line.split_whitespace().rev() {
        let trimmed = tok.trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
        if trimmed.contains('.') {
            if let Some(first) = trimmed.split('.').next() {
                if let Ok(v) = first.parse::<u32>() {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// Parse compiler flavor and major version from binary name and `--version` output.
pub fn parse_compiler_version(program: &str, version_output: &str) -> CompilerInfo {
    if is_msvc_name(program) {
        return CompilerInfo {
            flavor: CompilerFlavor::Msvc,
            major_version: None,
        };
    }
    if is_tcc_name(program) {
        return CompilerInfo {
            flavor: CompilerFlavor::Tcc,
            major_version: None,
        };
    }
    let first_line = version_output.lines().next().unwrap_or(version_output);
    let lower = first_line.to_ascii_lowercase();
    let full_lower = version_output.to_ascii_lowercase();

    if is_zig_name(program) {
        let major_version = parse_major_after_marker(version_output, "clang version ");
        return CompilerInfo {
            flavor: CompilerFlavor::ZigCc,
            major_version,
        };
    }
    if full_lower.contains("clang version") || lower.contains("clang") {
        let major_version = parse_major_after_marker(version_output, "clang version ")
            .or_else(|| parse_trailing_semver_major(first_line));
        return CompilerInfo {
            flavor: CompilerFlavor::Clang,
            major_version,
        };
    }
    if lower.contains("gcc")
        || full_lower.contains("free software foundation")
        || lower.contains("cc (")
    {
        let major_version = parse_trailing_semver_major(first_line)
            .or_else(|| parse_major_after_marker(version_output, ") "));
        return CompilerInfo {
            flavor: CompilerFlavor::Gcc,
            major_version,
        };
    }

    let base = Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(program)
        .to_ascii_lowercase();
    if base.starts_with("clang") {
        CompilerInfo {
            flavor: CompilerFlavor::Clang,
            major_version: None,
        }
    } else if base.starts_with("gcc") {
        CompilerInfo {
            flavor: CompilerFlavor::Gcc,
            major_version: None,
        }
    } else {
        CompilerInfo {
            flavor: CompilerFlavor::Unknown,
            major_version: None,
        }
    }
}

const ERR_NATIVE_CC_UNSUPPORTED: &str = "E255_NATIVE_CC_UNSUPPORTED";

/// Verify that the active C compiler satisfies a wrapper's `native_min_cc` requirement.
/// Valid values are `"tcc"`, `"zig"`, and `"any"` (case-insensitive).
/// Returns an `E255_NATIVE_CC_UNSUPPORTED` error when incompatible.
#[allow(dead_code)]
pub fn check_native_min_cc(
    native_min_cc: &str,
    compiler: &str,
    kind: CompilerKind,
) -> Result<(), String> {
    match native_min_cc.trim().to_ascii_lowercase().as_str() {
        "any" | "tcc" => Ok(()),
        "zig" => {
            if kind == CompilerKind::Tcc {
                Err(format!(
                    "{ERR_NATIVE_CC_UNSUPPORTED}: active C compiler '{compiler}' (tcc) cannot satisfy native_min_cc = \"zig\"; use zig, clang, gcc, or msvc"
                ))
            } else {
                Ok(())
            }
        }
        other => Err(format!(
            "{ERR_NATIVE_CC_UNSUPPORTED}: invalid native_min_cc '{other}'; expected \"tcc\", \"zig\", or \"any\""
        )),
    }
}

fn probe_compiler_info(prog: &str) -> CompilerInfo {
    if is_msvc_name(prog) {
        return CompilerInfo {
            flavor: CompilerFlavor::Msvc,
            major_version: None,
        };
    }
    if is_tcc_name(prog) {
        return CompilerInfo {
            flavor: CompilerFlavor::Tcc,
            major_version: None,
        };
    }
    let output = if is_zig_name(prog) {
        Command::new(prog).args(["cc", "--version"]).output()
    } else {
        Command::new(prog).arg("--version").output()
    };
    match output {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            let combined = if !stdout.trim().is_empty() {
                stdout.into_owned()
            } else {
                stderr.into_owned()
            };
            parse_compiler_version(prog, &combined)
        }
        Err(_) => parse_compiler_version(prog, ""),
    }
}

/// Compute target-aware, compiler-aware hardening compile and link flags.
///
/// For `OptLevel::Hardened` on GCC/Clang/Zig:
/// - `-U_FORTIFY_SOURCE` + `-D_FORTIFY_SOURCE=3` (GCC >= 12 / Clang >= 14 / Zig) or `=2` fallback
/// - `-fstack-protector-strong`
/// - Linux ELF: `-fPIE` + `-pie`, `-Wl,-z,relro,-z,now`, `-Wl,-z,noexecstack`
/// - Arch CFI/PAC+BTI: `-fcf-protection=full` (x86_64 non-macOS) / `-mbranch-protection=standard` (aarch64 Linux/Other)
/// - Register zeroing: `-fzero-call-used-regs=used-gpr` (GCC >= 11 / Clang >= 15 / Zig Clang >= 15)
///
/// Skips unsupported flags for `tcc`, `wasm*`, and older compilers.
pub fn hardening_flags(compiler: CompilerInfo, target: TargetInfo, opt: OptLevel) -> HardeningFlags {
    let mut flags = HardeningFlags::default();
    if opt != OptLevel::Hardened {
        return flags;
    }

    match compiler.flavor {
        CompilerFlavor::Tcc | CompilerFlavor::Msvc => return flags,
        CompilerFlavor::Gcc | CompilerFlavor::Clang | CompilerFlavor::ZigCc | CompilerFlavor::Unknown => {}
    }

    if target.os == TargetOs::Wasm {
        return flags;
    }

    // Fortify source: prefer level 3 on modern GCC (>= 12), Clang (>= 14), and Zig cc;
    // otherwise fall back safely to level 2.
    if target.os != TargetOs::Windows {
        let supports_fortify_3 = match (compiler.flavor, compiler.major_version) {
            (CompilerFlavor::Gcc, Some(v)) => v >= 12,
            (CompilerFlavor::Clang, Some(v)) => v >= 14,
            (CompilerFlavor::ZigCc, Some(v)) => v >= 14,
            (CompilerFlavor::ZigCc, None) => true,
            _ => false,
        };
        flags.compile.push("-U_FORTIFY_SOURCE".to_string());
        if supports_fortify_3 {
            flags.compile.push("-D_FORTIFY_SOURCE=3".to_string());
        } else {
            flags.compile.push("-D_FORTIFY_SOURCE=2".to_string());
        }
    }

    // Stack canary protection.
    flags.compile.push("-fstack-protector-strong".to_string());

    // Linux ELF hardening: full PIE, full RELRO + BIND_NOW, non-executable stack.
    if target.os == TargetOs::Linux {
        flags.compile.push("-fPIE".to_string());
        flags.link.push("-pie".to_string());
        flags.link.push("-Wl,-z,relro,-z,now".to_string());
        flags.link.push("-Wl,-z,noexecstack".to_string());
    }

    // Hardware control-flow integrity / branch protection.
    match target.arch {
        TargetArch::X86_64 if target.os != TargetOs::MacOs => {
            let supports_cf = match (compiler.flavor, compiler.major_version) {
                (CompilerFlavor::Gcc, Some(v)) => v >= 8,
                (CompilerFlavor::Clang, Some(v)) => v >= 7,
                (CompilerFlavor::ZigCc, _) => true,
                _ => false,
            };
            if supports_cf {
                flags.compile.push("-fcf-protection=full".to_string());
            }
        }
        TargetArch::Aarch64 if matches!(target.os, TargetOs::Linux | TargetOs::Other) => {
            let supports_bti = match (compiler.flavor, compiler.major_version) {
                (CompilerFlavor::Gcc, Some(v)) => v >= 9,
                (CompilerFlavor::Clang, Some(v)) => v >= 10,
                (CompilerFlavor::ZigCc, _) => true,
                _ => false,
            };
            if supports_bti {
                flags.compile.push("-mbranch-protection=standard".to_string());
            }
        }
        _ => {}
    }

    // Clear caller-saved GPRs on function return to curb ROP gadgets and transient leaks.
    let supports_zero_regs = match (compiler.flavor, compiler.major_version) {
        (CompilerFlavor::Gcc, Some(v)) => v >= 11,
        (CompilerFlavor::Clang, Some(v)) => v >= 15,
        (CompilerFlavor::ZigCc, Some(v)) => v >= 15,
        _ => false,
    };
    if supports_zero_regs {
        flags
            .compile
            .push("-fzero-call-used-regs=used-gpr".to_string());
    }

    flags
}

/// Opt-in helper for Clang Control Flow Integrity (`-fsanitize=cfi`).
///
/// NOTE: Clang's `-fsanitize=cfi` **requires** link-time optimization (`-flto`) and
/// hidden symbol visibility (`-fvisibility=hidden`). Both are included automatically.
/// Only supported on Clang / Zig cc targeting non-Wasm platforms.
pub fn clang_cfi_flags(compiler: CompilerInfo, target: TargetInfo) -> Result<HardeningFlags, String> {
    if !matches!(compiler.flavor, CompilerFlavor::Clang | CompilerFlavor::ZigCc) {
        return Err(
            "Clang CFI (-fsanitize=cfi) requires clang or zig cc with LTO (-flto)".to_string(),
        );
    }
    if target.os == TargetOs::Wasm {
        return Err("Clang CFI (-fsanitize=cfi) is not supported for wasm targets".to_string());
    }
    Ok(HardeningFlags {
        compile: vec![
            "-flto".to_string(),
            "-fvisibility=hidden".to_string(),
            "-fsanitize=cfi".to_string(),
        ],
        link: vec!["-flto".to_string(), "-fsanitize=cfi".to_string()],
    })
}

fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

fn probe_compiler(prog: &str) -> bool {
    if is_msvc_name(prog) {
        Command::new(prog).output().is_ok()
    } else {
        Command::new(prog).arg("--version").output().is_ok()
    }
}

/// Auto-detect an available C99 compiler for the host OS.
/// Respects `CC` environment variable when set.
pub fn detect_compiler() -> (String, CompilerKind) {
    if let Ok(cc_env) = env::var("CC") {
        let trimmed = cc_env.trim();
        if !trimmed.is_empty() {
            return (trimmed.to_string(), classify_compiler(trimmed));
        }
    }

    #[cfg(windows)]
    let candidates = ["clang", "gcc", "cc", "cl", "zig", "tcc"];
    #[cfg(not(windows))]
    let candidates = ["clang", "cc", "gcc", "zig", "tcc"];

    for cand in candidates {
        if probe_compiler(cand) {
            return (cand.to_string(), classify_compiler(cand));
        }
    }

    #[cfg(windows)]
    return ("cl".to_string(), CompilerKind::Msvc);
    #[cfg(not(windows))]
    return ("cc".to_string(), CompilerKind::GccLike);
}

/// Returns true if `target` resolves to the current host OS and architecture.
pub fn is_host_target_triple(target: &str) -> bool {
    let want = resolve_target_info(Some(target));
    let host = resolve_target_info(None);
    want == host && want.os != TargetOs::Other && want.arch != TargetArch::Other
}

/// Detect the best C99 compiler for an optional cross-compile target.
/// For non-host targets, automatically prefers `ISURUS_ZIG_BIN`, managed Zig
/// (`~/.isr/toolchains/zig/0.13.0/zig[.exe]`), or system `zig` before host CC.
pub fn detect_compiler_for_target(target: Option<&str>) -> (String, CompilerKind) {
    if let Some(t) = target {
        if !is_host_target_triple(t) {
            if let Ok(zig_env) = env::var("ISURUS_ZIG_BIN") {
                let z = zig_env.trim();
                if !z.is_empty() && Path::new(z).is_file() {
                    return (z.to_string(), classify_compiler(z));
                }
            }
            let tc_root = env::var("ISURUS_TOOLCHAIN_DIR")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    let home = env::var("HOME")
                        .or_else(|_| env::var("USERPROFILE"))
                        .unwrap_or_else(|_| ".".to_string());
                    PathBuf::from(home).join(".isr").join("toolchains")
                });
            let zig_exe = if cfg!(windows) { "zig.exe" } else { "zig" };
            let managed = tc_root.join("zig").join("0.13.0").join(zig_exe);
            if managed.is_file() {
                let s = managed.display().to_string();
                return (s.clone(), classify_compiler(&s));
            }
            if probe_compiler("zig") {
                return ("zig".to_string(), CompilerKind::GccLike);
            }
        }
    }
    detect_compiler()
}

/// Appends `ISURUS_CC_LINK_FLAGS` (space-separated) to a compiler command.
///
/// Unlike `ISURUS_CC_FLAGS`, these are emitted after the source/object file so
/// they can reference its symbols: `-L/dir -lshim`, `-Wl,-rpath,/dir`, or a
/// Windows `.lib` path.
fn append_link_flags(cmd: &mut Command) {
    if let Ok(extra) = std::env::var("ISURUS_CC_LINK_FLAGS") {
        for flag in extra.split_whitespace() {
            cmd.arg(flag);
        }
    }
}

/// Compile a generated C99 file into a native executable for the current OS.
/// Returns the actual executable path (with `.exe` appended on Windows).
pub fn compile_c(src_c: &Path, out_path: &Path, opt: OptLevel) -> Result<PathBuf, String> {
    compile_c_target(src_c, out_path, opt, None)
}

/// Compile a generated C99 file into a native or cross-compiled executable.
/// When `target` is `Some(triple)`, passes target flags to Clang/Zig and selects
/// linker libraries and output extension based on the target OS.
pub fn compile_c_target(
    src_c: &Path,
    out_path: &Path,
    opt: OptLevel,
    target: Option<&str>,
) -> Result<PathBuf, String> {
    compile_c_target_with_rt(src_c, out_path, opt, target, None)
}

pub(crate) fn rt_cache_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(local) = env::var("LOCALAPPDATA") {
            if !local.trim().is_empty() {
                return PathBuf::from(local).join("isurus").join("rt_cache");
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = env::var("XDG_CACHE_HOME") {
            if !xdg.trim().is_empty() {
                return PathBuf::from(xdg).join("isurus").join("rt_cache");
            }
        }
        if let Ok(home) = env::var("HOME") {
            if !home.trim().is_empty() {
                return PathBuf::from(home).join(".cache").join("isurus").join("rt_cache");
            }
        }
    }
    env::temp_dir().join("isurus_rt_cache")
}

/// Compile and cache `isurus_rt.o` (or `.obj` on MSVC) for the active compiler,
/// optimization level, and target. Returns `None` for TCC, WASM, or Hardened builds
/// where single-TU compilation is preferred.
pub fn ensure_precompiled_rt(
    rt_header: &str,
    opt: OptLevel,
    target: Option<&str>,
) -> Option<PathBuf> {
    let target_info = resolve_target_info(target);
    if target_info.os == TargetOs::Wasm || opt == OptLevel::Hardened {
        return None;
    }
    if let Some(t) = target {
        if validate_target_triple(t).is_err() {
            return None;
        }
    }
    let (compiler, kind) = detect_compiler();
    if kind == CompilerKind::Tcc {
        return None;
    }

    let opt_str = match opt {
        OptLevel::O1 => "O1",
        OptLevel::O2 => "O2",
        OptLevel::Release => "Release",
        OptLevel::Hardened => "Hardened",
        OptLevel::Debug => "Debug",
    };
    let extra_flags = env::var("ISURUS_CC_FLAGS").unwrap_or_default();
    let mut h1: u64 = 0xcbf29ce484222325;
    let mut h2: u64 = 0xaf63bd4c8601b7df;
    for chunk in [
        rt_header.as_bytes(),
        compiler.as_bytes(),
        opt_str.as_bytes(),
        target.unwrap_or("host").as_bytes(),
        extra_flags.as_bytes(),
    ] {
        for &b in chunk {
            h1 ^= b as u64;
            h1 = h1.wrapping_mul(0x100000001b3);
            h2 = h2.wrapping_mul(0x100000001b3) ^ (b as u64);
        }
        h1 ^= 0xff;
        h1 = h1.wrapping_mul(0x100000001b3);
    }
    let key = format!("{:016x}{:016x}", h1, h2);

    let ext = if kind == CompilerKind::Msvc { "obj" } else { "o" };
    let cache_dir = rt_cache_dir();
    let obj_path = cache_dir.join(format!("isurus_rt_{}.{}", &key[..16], ext));
    if let Ok(meta) = fs::metadata(&obj_path) {
        if meta.len() > 0 {
            return Some(obj_path);
        }
    }

    if fs::create_dir_all(&cache_dir).is_err() {
        return None;
    }

    let pid = std::process::id();
    let tmp_c = cache_dir.join(format!("isurus_rt_build_{}_{}.c", &key[..16], pid));
    let tmp_obj = cache_dir.join(format!("isurus_rt_build_{}_{}.{}", &key[..16], pid, ext));
    let rt_src = format!(
        "#define ISURUS_RT_BUILD_OBJ 1\n{}\nint isurus_rt_obj_anchor(void) {{ return 0; }}\n",
        rt_header
    );
    if fs::write(&tmp_c, rt_src).is_err() {
        return None;
    }

    let mut cmd = Command::new(&compiler);
    match kind {
        CompilerKind::GccLike => {
            if is_zig_name(&compiler) {
                cmd.arg("cc");
                if let Some(t) = target {
                    cmd.arg("-target").arg(map_zig_target(t));
                }
            } else if let Some(t) = target {
                if !is_host_target_triple(t) {
                    cmd.arg(format!("--target={}", t));
                }
            }
            cmd.arg("-std=c99").arg("-c");
            match opt {
                OptLevel::O1 => { cmd.arg("-O1"); }
                OptLevel::O2 => { cmd.arg("-O2"); }
                OptLevel::Release => { cmd.arg("-O3").arg("-DNDEBUG"); }
                OptLevel::Debug => { cmd.arg("-O0").arg("-g"); }
                OptLevel::Hardened => { cmd.arg("-O2").arg("-DISURUS_HARDENED=1"); }
            }
            if target_info.os != TargetOs::Windows {
                cmd.arg("-pthread");
            }
            for flag in extra_flags.split_whitespace() {
                cmd.arg(flag);
            }
            cmd.arg(&tmp_c).arg("-o").arg(&tmp_obj);
        }
        CompilerKind::Msvc => {
            cmd.arg("/nologo").arg("/TC").arg("/c");
            match opt {
                OptLevel::O1 => { cmd.arg("/O1"); }
                OptLevel::O2 => { cmd.arg("/O2"); }
                OptLevel::Release => { cmd.arg("/O2").arg("/DNDEBUG"); }
                OptLevel::Debug => { cmd.arg("/Od").arg("/Zi"); }
                OptLevel::Hardened => { cmd.arg("/O2").arg("/DISURUS_HARDENED=1"); }
            }
            cmd.arg(format!("/Fo:{}", tmp_obj.display())).arg(&tmp_c);
        }
        CompilerKind::Tcc => unreachable!(),
    }

    let ok = cmd.output().map(|o| o.status.success()).unwrap_or(false);
    let _ = fs::remove_file(&tmp_c);
    if !ok {
        let _ = fs::remove_file(&tmp_obj);
        return None;
    }

    if fs::rename(&tmp_obj, &obj_path).is_err() {
        let _ = fs::remove_file(&tmp_obj);
        if obj_path.exists() {
            return Some(obj_path);
        }
        return None;
    }
    Some(obj_path)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativeLinkOptions {
    pub libs: Vec<String>,
    pub frameworks: Vec<String>,
    pub search_dirs: Vec<String>,
    pub include_dirs: Vec<String>,
    pub c_sources: Vec<String>,
}

impl NativeLinkOptions {
    pub fn is_empty(&self) -> bool {
        self.libs.is_empty()
            && self.frameworks.is_empty()
            && self.search_dirs.is_empty()
            && self.include_dirs.is_empty()
            && self.c_sources.is_empty()
    }

    pub fn push_lib(&mut self, lib: String) {
        if !self.libs.contains(&lib) {
            self.libs.push(lib);
        }
    }

    pub fn push_framework(&mut self, fw: String) {
        if !self.frameworks.contains(&fw) {
            self.frameworks.push(fw);
        }
    }
}

pub fn compile_c_target_with_rt(
    src_c: &Path,
    out_path: &Path,
    opt: OptLevel,
    target: Option<&str>,
    rt_obj: Option<&Path>,
) -> Result<PathBuf, String> {
    compile_c_target_with_rt_and_links(src_c, out_path, opt, target, rt_obj, &NativeLinkOptions::default())
}

pub fn compile_c_target_with_rt_and_links(
    src_c: &Path,
    out_path: &Path,
    opt: OptLevel,
    target: Option<&str>,
    rt_obj: Option<&Path>,
    link_opts: &NativeLinkOptions,
) -> Result<PathBuf, String> {
    if let Some(t) = target {
        validate_target_triple(t)?;
    }
    let (compiler, kind) = detect_compiler_for_target(target);
    let final_out = target_exe_path(out_path, target);
    let target_info = resolve_target_info(target);
    let target_is_windows = target_info.os == TargetOs::Windows;
    let target_is_wasm = target_info.os == TargetOs::Wasm;

    let mut cmd = Command::new(&compiler);
    let mut tmp_obj: Option<PathBuf> = None;

    match kind {
        CompilerKind::GccLike => {
            let is_zig = is_zig_name(&compiler);
            if is_zig {
                cmd.arg("cc");
                if let Some(t) = target {
                    cmd.arg("-target").arg(map_zig_target(t));
                }
            } else if let Some(t) = target {
                if !is_host_target_triple(t) {
                    cmd.arg(format!("--target={}", t));
                }
            }
            cmd.arg("-std=c99");
            let mut post_link_flags: Vec<String> = Vec::new();
            match opt {
                OptLevel::O1 => {
                    cmd.arg("-O1");
                }
                OptLevel::O2 => {
                    cmd.arg("-O2");
                }
                OptLevel::Release => {
                    cmd.arg("-O3").arg("-DNDEBUG");
                }
                OptLevel::Hardened => {
                    let compiler_info = probe_compiler_info(&compiler);
                    cmd.arg("-O2").arg("-DISURUS_HARDENED=1");
                    let hflags = hardening_flags(compiler_info, target_info, opt);
                    for f in hflags.compile {
                        cmd.arg(f);
                    }
                    post_link_flags.extend(hflags.link);
                    if env_flag_enabled("ISURUS_ENABLE_CFI") {
                        let cfi = clang_cfi_flags(compiler_info, target_info)?;
                        for f in cfi.compile {
                            cmd.arg(f);
                        }
                        post_link_flags.extend(cfi.link);
                    }
                }
                OptLevel::Debug => {
                    cmd.arg("-O0").arg("-g");
                }
            }
            if !target_is_windows && !target_is_wasm {
                cmd.arg("-pthread");
            }

            if let Ok(extra) = std::env::var("ISURUS_CC_FLAGS") {
                for flag in extra.split_whitespace() {
                    cmd.arg(flag);
                }
            }

            cmd.arg(src_c);
            if let Some(obj) = rt_obj {
                cmd.arg(obj);
            }
            for inc in &link_opts.include_dirs {
                cmd.arg("-I").arg(inc);
            }
            for csrc in &link_opts.c_sources {
                cmd.arg(csrc);
            }
            cmd.arg("-o").arg(&final_out);

            for f in post_link_flags {
                cmd.arg(f);
            }

            for dir in &link_opts.search_dirs {
                cmd.arg("-L").arg(dir);
            }
            for lib in &link_opts.libs {
                cmd.arg(format!("-l{}", lib));
            }
            if cfg!(target_os = "macos") && target.is_none() {
                for fw in &link_opts.frameworks {
                    cmd.arg("-framework").arg(fw);
                }
            }

            append_link_flags(&mut cmd);

            if target_is_windows {
                cmd.arg("-lws2_32").arg("-lbcrypt").arg("-lcrypt32");
            }
        }
        CompilerKind::Tcc => {
            if let Some(t) = target {
                return Err(format!(
                    "TCC '{}' cannot cross-compile to target '{}'; set CC=zig or CC=clang",
                    compiler, t
                ));
            }
            match opt {
                OptLevel::O1 => {
                    cmd.arg("-O1");
                }
                OptLevel::O2 => {
                    cmd.arg("-O2");
                }
                OptLevel::Release => {
                    cmd.arg("-O2").arg("-DNDEBUG");
                }
                OptLevel::Hardened => {
                    cmd.arg("-O2").arg("-DISURUS_HARDENED=1");
                }
                OptLevel::Debug => {
                    cmd.arg("-O0").arg("-g");
                }
            }
            if !target_is_windows && !target_is_wasm {
                cmd.arg("-pthread");
            }
            if let Ok(extra) = std::env::var("ISURUS_CC_FLAGS") {
                for flag in extra.split_whitespace() {
                    cmd.arg(flag);
                }
            }
            cmd.arg(src_c);
            if let Some(obj) = rt_obj {
                cmd.arg(obj);
            }
            cmd.arg("-o").arg(&final_out);
            append_link_flags(&mut cmd);
            if target_is_windows {
                cmd.arg("-lws2_32").arg("-lbcrypt").arg("-lcrypt32");
            }
        }
        CompilerKind::Msvc => {
            if let Some(t) = target {
                if !target_is_windows {
                    return Err(format!(
                        "MSVC '{}' cannot cross-compile to target '{}'; set CC=zig or CC=clang",
                        compiler, t
                    ));
                }
            }
            let obj = src_c.with_extension("obj");
            cmd.arg("/nologo").arg("/TC");
            match opt {
                OptLevel::O1 => {
                    cmd.arg("/O1");
                }
                OptLevel::O2 => {
                    cmd.arg("/O2");
                }
                OptLevel::Release => {
                    cmd.arg("/O2").arg("/DNDEBUG");
                }
                OptLevel::Hardened => {
                    cmd.arg("/O2").arg("/DISURUS_HARDENED=1").arg("/GS");
                }
                OptLevel::Debug => {
                    cmd.arg("/Od").arg("/Zi");
                }
            }
            cmd.arg(format!("/Fe:{}", final_out.display()))
                .arg(format!("/Fo:{}", obj.display()))
                .arg(src_c);
            if let Some(rt) = rt_obj {
                cmd.arg(rt);
            }
            for inc in &link_opts.include_dirs {
                cmd.arg(format!("/I{}", inc));
            }
            for csrc in &link_opts.c_sources {
                cmd.arg(csrc);
            }
            cmd.arg("/link")
                .arg("ws2_32.lib")
                .arg("bcrypt.lib")
                .arg("crypt32.lib");
            for dir in &link_opts.search_dirs {
                cmd.arg(format!("/LIBPATH:{}", dir));
            }
            for lib in &link_opts.libs {
                cmd.arg(format!("{}.lib", lib));
            }
            append_link_flags(&mut cmd);
            tmp_obj = Some(obj);
        }
    }

    let output = cmd
        .output()
        .map_err(|e| format!("failed to invoke C compiler '{}': {}", compiler, e))?;

    if let Some(obj) = tmp_obj {
        let _ = fs::remove_file(obj);
    }

    if !output.status.success() {
        let _ = fs::remove_file(&final_out);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.into_owned()
        } else {
            stdout.into_owned()
        };
        return Err(detail);
    }

    Ok(final_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_target_triple() {
        assert!(validate_target_triple("x86_64-unknown-linux-gnu").is_ok());
        assert!(validate_target_triple("aarch64-apple-darwin").is_ok());
        assert!(validate_target_triple("wasm32-wasi").is_ok());
        assert!(validate_target_triple("").is_err());
        assert!(validate_target_triple("-O3").is_err());
        assert!(validate_target_triple("bad target;rm").is_err());
    }

    #[test]
    fn test_map_zig_target() {
        assert_eq!(map_zig_target("x86_64-unknown-linux-gnu"), "x86_64-linux-gnu");
        assert_eq!(map_zig_target("aarch64-apple-darwin"), "aarch64-macos");
        assert_eq!(map_zig_target("wasm32-unknown-unknown"), "wasm32-freestanding");
        assert_eq!(map_zig_target("x86_64-pc-windows-gnu"), "x86_64-windows-gnu");
    }

    #[test]
    fn test_target_exe_path() {
        assert_eq!(
            target_exe_path(Path::new("app"), Some("x86_64-pc-windows-gnu")),
            PathBuf::from("app.exe")
        );
        assert_eq!(
            target_exe_path(Path::new("app"), Some("wasm32-wasi")),
            PathBuf::from("app.wasm")
        );
        assert_eq!(
            target_exe_path(Path::new("app"), Some("x86_64-unknown-linux-gnu")),
            PathBuf::from("app")
        );
    }

    #[test]
    fn test_classify_compiler() {
        assert_eq!(classify_compiler("gcc"), CompilerKind::GccLike);
        assert_eq!(classify_compiler("/usr/bin/clang-16"), CompilerKind::GccLike);
        assert_eq!(classify_compiler("zig"), CompilerKind::GccLike);
        assert_eq!(classify_compiler("tcc"), CompilerKind::Tcc);
        assert_eq!(classify_compiler("/usr/bin/tcc"), CompilerKind::Tcc);
        assert_eq!(classify_compiler("tcc.exe"), CompilerKind::Tcc);
        assert_eq!(classify_compiler("cl"), CompilerKind::Msvc);
        assert_eq!(classify_compiler("CL.EXE"), CompilerKind::Msvc);
    }

    #[test]
    fn test_parse_compiler_version() {
        assert_eq!(
            parse_compiler_version("gcc", "gcc (Debian 12.2.0-14+deb12u1) 12.2.0\nCopyright"),
            CompilerInfo {
                flavor: CompilerFlavor::Gcc,
                major_version: Some(12),
            }
        );
        assert_eq!(
            parse_compiler_version("cc", "cc (GCC) 10.2.1 20210130\nCopyright"),
            CompilerInfo {
                flavor: CompilerFlavor::Gcc,
                major_version: Some(10),
            }
        );
        assert_eq!(
            parse_compiler_version("clang", "Ubuntu clang version 15.0.7\nTarget: x86_64-pc-linux-gnu"),
            CompilerInfo {
                flavor: CompilerFlavor::Clang,
                major_version: Some(15),
            }
        );
        assert_eq!(
            parse_compiler_version("clang", "Apple clang version 15.0.0 (clang-1500.1.0.2.5)"),
            CompilerInfo {
                flavor: CompilerFlavor::Clang,
                major_version: Some(15),
            }
        );
        assert_eq!(
            parse_compiler_version("zig", "clang version 17.0.6 (https://github.com/ziglang/zig)"),
            CompilerInfo {
                flavor: CompilerFlavor::ZigCc,
                major_version: Some(17),
            }
        );
        assert_eq!(
            parse_compiler_version("tcc", "tcc version 0.9.27 (x86_64 Linux)"),
            CompilerInfo {
                flavor: CompilerFlavor::Tcc,
                major_version: None,
            }
        );
        assert_eq!(
            parse_compiler_version("cl.exe", ""),
            CompilerInfo {
                flavor: CompilerFlavor::Msvc,
                major_version: None,
            }
        );
    }

    #[test]
    fn test_resolve_target_info() {
        assert_eq!(
            resolve_target_info(Some("x86_64-unknown-linux-gnu")),
            TargetInfo {
                os: TargetOs::Linux,
                arch: TargetArch::X86_64,
            }
        );
        assert_eq!(
            resolve_target_info(Some("aarch64-unknown-linux-musl")),
            TargetInfo {
                os: TargetOs::Linux,
                arch: TargetArch::Aarch64,
            }
        );
        assert_eq!(
            resolve_target_info(Some("aarch64-apple-darwin")),
            TargetInfo {
                os: TargetOs::MacOs,
                arch: TargetArch::Aarch64,
            }
        );
        assert_eq!(
            resolve_target_info(Some("x86_64-pc-windows-gnu")),
            TargetInfo {
                os: TargetOs::Windows,
                arch: TargetArch::X86_64,
            }
        );
        assert_eq!(
            resolve_target_info(Some("wasm32-wasi")),
            TargetInfo {
                os: TargetOs::Wasm,
                arch: TargetArch::Wasm32,
            }
        );
    }

    #[test]
    fn test_hardening_flags_gcc12_linux_x86_64() {
        let info = CompilerInfo {
            flavor: CompilerFlavor::Gcc,
            major_version: Some(12),
        };
        let target = TargetInfo {
            os: TargetOs::Linux,
            arch: TargetArch::X86_64,
        };
        let flags = hardening_flags(info, target, OptLevel::Hardened);
        assert!(flags.compile.contains(&"-U_FORTIFY_SOURCE".to_string()));
        assert!(flags.compile.contains(&"-D_FORTIFY_SOURCE=3".to_string()));
        assert!(flags.compile.contains(&"-fstack-protector-strong".to_string()));
        assert!(flags.compile.contains(&"-fPIE".to_string()));
        assert!(flags.compile.contains(&"-fcf-protection=full".to_string()));
        assert!(flags.compile.contains(&"-fzero-call-used-regs=used-gpr".to_string()));
        assert!(!flags.compile.contains(&"-mbranch-protection=standard".to_string()));
        assert!(flags.link.contains(&"-pie".to_string()));
        assert!(flags.link.contains(&"-Wl,-z,relro,-z,now".to_string()));
        assert!(flags.link.contains(&"-Wl,-z,noexecstack".to_string()));
    }

    #[test]
    fn test_hardening_flags_gcc10_linux_x86_64_fallback() {
        let info = CompilerInfo {
            flavor: CompilerFlavor::Gcc,
            major_version: Some(10),
        };
        let target = TargetInfo {
            os: TargetOs::Linux,
            arch: TargetArch::X86_64,
        };
        let flags = hardening_flags(info, target, OptLevel::Hardened);
        assert!(flags.compile.contains(&"-D_FORTIFY_SOURCE=2".to_string()));
        assert!(!flags.compile.contains(&"-D_FORTIFY_SOURCE=3".to_string()));
        assert!(flags.compile.contains(&"-fcf-protection=full".to_string()));
        assert!(!flags.compile.contains(&"-fzero-call-used-regs=used-gpr".to_string()));
    }

    #[test]
    fn test_hardening_flags_gcc11_linux_aarch64() {
        let info = CompilerInfo {
            flavor: CompilerFlavor::Gcc,
            major_version: Some(11),
        };
        let target = TargetInfo {
            os: TargetOs::Linux,
            arch: TargetArch::Aarch64,
        };
        let flags = hardening_flags(info, target, OptLevel::Hardened);
        assert!(flags.compile.contains(&"-D_FORTIFY_SOURCE=2".to_string()));
        assert!(flags.compile.contains(&"-mbranch-protection=standard".to_string()));
        assert!(!flags.compile.contains(&"-fcf-protection=full".to_string()));
        assert!(flags.compile.contains(&"-fzero-call-used-regs=used-gpr".to_string()));
        assert!(flags.link.contains(&"-pie".to_string()));
    }

    #[test]
    fn test_hardening_flags_clang_versions() {
        let clang15 = CompilerInfo {
            flavor: CompilerFlavor::Clang,
            major_version: Some(15),
        };
        let linux_x64 = TargetInfo {
            os: TargetOs::Linux,
            arch: TargetArch::X86_64,
        };
        let f15 = hardening_flags(clang15, linux_x64, OptLevel::Hardened);
        assert!(f15.compile.contains(&"-D_FORTIFY_SOURCE=3".to_string()));
        assert!(f15.compile.contains(&"-fcf-protection=full".to_string()));
        assert!(f15.compile.contains(&"-fzero-call-used-regs=used-gpr".to_string()));
        assert!(f15.link.contains(&"-Wl,-z,relro,-z,now".to_string()));
        assert!(f15.link.contains(&"-Wl,-z,noexecstack".to_string()));

        let clang13 = CompilerInfo {
            flavor: CompilerFlavor::Clang,
            major_version: Some(13),
        };
        let linux_arm64 = TargetInfo {
            os: TargetOs::Linux,
            arch: TargetArch::Aarch64,
        };
        let f13 = hardening_flags(clang13, linux_arm64, OptLevel::Hardened);
        assert!(f13.compile.contains(&"-D_FORTIFY_SOURCE=2".to_string()));
        assert!(f13.compile.contains(&"-mbranch-protection=standard".to_string()));
        assert!(!f13.compile.contains(&"-fzero-call-used-regs=used-gpr".to_string()));
    }

    #[test]
    fn test_hardening_flags_zig_cc_os_matrix() {
        let zig = CompilerInfo {
            flavor: CompilerFlavor::ZigCc,
            major_version: Some(17),
        };

        let mac_arm = hardening_flags(
            zig,
            TargetInfo {
                os: TargetOs::MacOs,
                arch: TargetArch::Aarch64,
            },
            OptLevel::Hardened,
        );
        assert!(mac_arm.compile.contains(&"-D_FORTIFY_SOURCE=3".to_string()));
        assert!(mac_arm.compile.contains(&"-fstack-protector-strong".to_string()));
        assert!(!mac_arm.compile.contains(&"-fPIE".to_string()));
        assert!(mac_arm.link.is_empty());

        let win_x64 = hardening_flags(
            zig,
            TargetInfo {
                os: TargetOs::Windows,
                arch: TargetArch::X86_64,
            },
            OptLevel::Hardened,
        );
        assert!(!win_x64.compile.contains(&"-D_FORTIFY_SOURCE=3".to_string()));
        assert!(win_x64.compile.contains(&"-fstack-protector-strong".to_string()));
        assert!(win_x64.compile.contains(&"-fcf-protection=full".to_string()));
        assert!(win_x64.link.is_empty());

        let wasm = hardening_flags(
            zig,
            TargetInfo {
                os: TargetOs::Wasm,
                arch: TargetArch::Wasm32,
            },
            OptLevel::Hardened,
        );
        assert!(wasm.compile.is_empty());
        assert!(wasm.link.is_empty());
    }

    #[test]
    fn test_hardening_flags_tcc_msvc_and_non_hardened() {
        let linux_x64 = TargetInfo {
            os: TargetOs::Linux,
            arch: TargetArch::X86_64,
        };
        let tcc = CompilerInfo {
            flavor: CompilerFlavor::Tcc,
            major_version: None,
        };
        assert_eq!(
            hardening_flags(tcc, linux_x64, OptLevel::Hardened),
            HardeningFlags::default()
        );

        let msvc = CompilerInfo {
            flavor: CompilerFlavor::Msvc,
            major_version: None,
        };
        assert_eq!(
            hardening_flags(msvc, linux_x64, OptLevel::Hardened),
            HardeningFlags::default()
        );

        let gcc12 = CompilerInfo {
            flavor: CompilerFlavor::Gcc,
            major_version: Some(12),
        };
        for opt in [OptLevel::O1, OptLevel::O2, OptLevel::Release, OptLevel::Debug] {
            assert_eq!(hardening_flags(gcc12, linux_x64, opt), HardeningFlags::default());
        }
    }

    #[test]
    fn test_clang_cfi_flags_requires_clang_and_lto() {
        let linux_x64 = TargetInfo {
            os: TargetOs::Linux,
            arch: TargetArch::X86_64,
        };
        let clang = CompilerInfo {
            flavor: CompilerFlavor::Clang,
            major_version: Some(16),
        };
        let cfi = clang_cfi_flags(clang, linux_x64).expect("clang should support CFI flags");
        assert!(cfi.compile.contains(&"-flto".to_string()));
        assert!(cfi.compile.contains(&"-fvisibility=hidden".to_string()));
        assert!(cfi.compile.contains(&"-fsanitize=cfi".to_string()));
        assert!(cfi.link.contains(&"-flto".to_string()));
        assert!(cfi.link.contains(&"-fsanitize=cfi".to_string()));

        let gcc = CompilerInfo {
            flavor: CompilerFlavor::Gcc,
            major_version: Some(12),
        };
        assert!(clang_cfi_flags(gcc, linux_x64).is_err());

        let wasm = TargetInfo {
            os: TargetOs::Wasm,
            arch: TargetArch::Wasm32,
        };
        assert!(clang_cfi_flags(clang, wasm).is_err());
    }

    #[test]
    fn test_host_hardened_compile_smoke() {
        let dir = env::temp_dir().join(format!("isurus_hardened_smoke_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("smoke.c");
        let bin = dir.join("smoke_bin");
        fs::write(
            &src,
            "#include <stdio.h>\n#include <string.h>\nint main(void) { char buf[16]; strcpy(buf, \"ok\"); return strcmp(buf, \"ok\") == 0 ? 0 : 1; }\n",
        )
        .unwrap();

        let compiled = compile_c(&src, &bin, OptLevel::Hardened)
            .expect("host compiler should accept all generated hardening flags");
        let status = Command::new(&compiled).status().expect("run hardened smoke binary");
        let _ = fs::remove_dir_all(&dir);
        assert!(status.success(), "hardened smoke binary exited non-zero");
    }

    #[test]
    fn test_check_native_min_cc() {
        assert!(check_native_min_cc("any", "tcc", CompilerKind::Tcc).is_ok());
        assert!(check_native_min_cc("any", "zig", CompilerKind::GccLike).is_ok());
        assert!(check_native_min_cc("any", "cl", CompilerKind::Msvc).is_ok());

        assert!(check_native_min_cc("tcc", "tcc", CompilerKind::Tcc).is_ok());
        assert!(check_native_min_cc("tcc", "gcc", CompilerKind::GccLike).is_ok());
        assert!(check_native_min_cc("tcc", "cl", CompilerKind::Msvc).is_ok());

        let err = check_native_min_cc("zig", "tcc", CompilerKind::Tcc).unwrap_err();
        assert!(err.contains("E255_NATIVE_CC_UNSUPPORTED"));
        assert!(check_native_min_cc("zig", "zig", CompilerKind::GccLike).is_ok());
        assert!(check_native_min_cc("zig", "clang", CompilerKind::GccLike).is_ok());
        assert!(check_native_min_cc("zig", "cl", CompilerKind::Msvc).is_ok());

        let bad = check_native_min_cc("bogus", "gcc", CompilerKind::GccLike).unwrap_err();
        assert!(bad.contains("E255_NATIVE_CC_UNSUPPORTED"));
    }
}
