#![allow(dead_code)]
//! Single-command cross-compilation target registry and managed Zig toolchain.
//! Zero external dependencies; uses `crate::sha256` for release verification.

use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const ZIG_PINNED_VERSION: &str = "0.13.0";

/// First-class cross-compilation target definition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrossTarget {
    pub alias: &'static str,
    pub aliases: &'static [&'static str],
    pub triple: &'static str,
    pub zig_target: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
    pub exe_ext: &'static str,
    pub default_link_libs: &'static [&'static str],
    pub cross_gcc_prefix: Option<&'static str>,
}

/// Static table of first-class Isurus cross-compilation targets.
pub const CROSS_TARGETS: &[CrossTarget] = &[
    CrossTarget {
        alias: "linux-amd64",
        aliases: &["linux-amd64", "linux/amd64", "linux-x86_64", "linux/x86_64", "linux-x64"],
        triple: "x86_64-unknown-linux-gnu",
        zig_target: "x86_64-linux-gnu",
        os: "linux",
        arch: "x86_64",
        exe_ext: "",
        default_link_libs: &["-lpthread"],
        cross_gcc_prefix: Some("x86_64-linux-gnu-gcc"),
    },
    CrossTarget {
        alias: "linux-arm64",
        aliases: &["linux-arm64", "linux/arm64", "linux-aarch64", "linux/aarch64"],
        triple: "aarch64-unknown-linux-gnu",
        zig_target: "aarch64-linux-gnu",
        os: "linux",
        arch: "aarch64",
        exe_ext: "",
        default_link_libs: &["-lpthread"],
        cross_gcc_prefix: Some("aarch64-linux-gnu-gcc"),
    },
    CrossTarget {
        alias: "linux-musl-amd64",
        aliases: &[
            "linux-musl-amd64",
            "linux-musl/amd64",
            "linux-musl-x86_64",
            "musl-amd64",
            "musl-x64",
            "linux/amd64-musl",
        ],
        triple: "x86_64-unknown-linux-musl",
        zig_target: "x86_64-linux-musl",
        os: "linux",
        arch: "x86_64",
        exe_ext: "",
        default_link_libs: &["-lpthread"],
        cross_gcc_prefix: Some("x86_64-linux-musl-gcc"),
    },
    CrossTarget {
        alias: "linux-musl-arm64",
        aliases: &[
            "linux-musl-arm64",
            "linux-musl/arm64",
            "linux-musl-aarch64",
            "musl-arm64",
            "linux/arm64-musl",
        ],
        triple: "aarch64-unknown-linux-musl",
        zig_target: "aarch64-linux-musl",
        os: "linux",
        arch: "aarch64",
        exe_ext: "",
        default_link_libs: &["-lpthread"],
        cross_gcc_prefix: Some("aarch64-linux-musl-gcc"),
    },
    CrossTarget {
        alias: "macos-arm64",
        aliases: &[
            "macos-arm64",
            "macos/arm64",
            "darwin-arm64",
            "darwin/arm64",
            "macos-aarch64",
            "darwin-aarch64",
            "mac-arm64",
        ],
        triple: "aarch64-apple-darwin",
        zig_target: "aarch64-macos",
        os: "macos",
        arch: "aarch64",
        exe_ext: "",
        default_link_libs: &[],
        cross_gcc_prefix: None,
    },
    CrossTarget {
        alias: "macos-amd64",
        aliases: &[
            "macos-amd64",
            "macos/amd64",
            "darwin-amd64",
            "darwin/amd64",
            "macos-x86_64",
            "darwin-x86_64",
            "mac-amd64",
            "macos-x64",
        ],
        triple: "x86_64-apple-darwin",
        zig_target: "x86_64-macos",
        os: "macos",
        arch: "x86_64",
        exe_ext: "",
        default_link_libs: &[],
        cross_gcc_prefix: None,
    },
    CrossTarget {
        alias: "windows-amd64",
        aliases: &[
            "windows-amd64",
            "windows/amd64",
            "windows-x86_64",
            "windows/x86_64",
            "windows-x64",
            "win64",
            "win-amd64",
            "win-x64",
        ],
        triple: "x86_64-pc-windows-gnu",
        zig_target: "x86_64-windows-gnu",
        os: "windows",
        arch: "x86_64",
        exe_ext: ".exe",
        default_link_libs: &["-lws2_32", "-lbcrypt"],
        cross_gcc_prefix: Some("x86_64-w64-mingw32-gcc"),
    },
    CrossTarget {
        alias: "windows-arm64",
        aliases: &[
            "windows-arm64",
            "windows/arm64",
            "windows-aarch64",
            "windows/aarch64",
            "win-arm64",
            "winarm64",
        ],
        triple: "aarch64-pc-windows-gnu",
        zig_target: "aarch64-windows-gnu",
        os: "windows",
        arch: "aarch64",
        exe_ext: ".exe",
        default_link_libs: &["-lws2_32", "-lbcrypt"],
        cross_gcc_prefix: Some("aarch64-w64-mingw32-gcc"),
    },
    CrossTarget {
        alias: "wasm32",
        aliases: &["wasm32", "wasm", "wasm32-unknown"],
        triple: "wasm32-unknown-unknown",
        zig_target: "wasm32-freestanding",
        os: "wasm",
        arch: "wasm32",
        exe_ext: ".wasm",
        default_link_libs: &[],
        cross_gcc_prefix: None,
    },
];

/// Fully resolved target specification returned by `resolve_target_alias`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTarget {
    pub input: String,
    pub alias: Option<String>,
    pub triple: String,
    pub zig_target: String,
    pub os: String,
    pub arch: String,
    pub exe_ext: String,
    pub default_link_libs: Vec<String>,
    pub cross_gcc_prefix: Option<String>,
}

impl ResolvedTarget {
    pub fn is_host(&self) -> bool {
        self.os == host_os_name() && self.arch == host_arch_name()
    }

    pub fn from_cross_target(ct: &CrossTarget, input: &str) -> Self {
        Self {
            input: input.to_string(),
            alias: Some(ct.alias.to_string()),
            triple: ct.triple.to_string(),
            zig_target: ct.zig_target.to_string(),
            os: ct.os.to_string(),
            arch: ct.arch.to_string(),
            exe_ext: ct.exe_ext.to_string(),
            default_link_libs: ct.default_link_libs.iter().map(|s| (*s).to_string()).collect(),
            cross_gcc_prefix: ct.cross_gcc_prefix.map(|s| s.to_string()),
        }
    }
}

fn validate_triple_chars(s: &str) -> Result<(), String> {
    if s.is_empty() {
        return Err("invalid --target value: target cannot be empty".to_string());
    }
    if s.starts_with('-') {
        return Err(format!("invalid --target value '{}': cannot start with '-'", s));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(format!(
            "invalid --target value '{}': allowed characters are ASCII letters, digits, '-', '_', and '.'",
            s
        ));
    }
    Ok(())
}

fn infer_os_arch(triple_lower: &str) -> (&'static str, &'static str, &'static str, Vec<String>) {
    let os = if triple_lower.starts_with("wasm32")
        || triple_lower.starts_with("wasm64")
        || triple_lower.contains("wasi")
    {
        "wasm"
    } else if triple_lower.contains("windows")
        || triple_lower.contains("mingw")
        || triple_lower.contains("msvc")
    {
        "windows"
    } else if triple_lower.contains("darwin")
        || triple_lower.contains("macos")
        || triple_lower.contains("apple")
    {
        "macos"
    } else if triple_lower.contains("linux") {
        "linux"
    } else {
        "other"
    };

    let arch = if triple_lower.starts_with("x86_64") || triple_lower.starts_with("amd64") {
        "x86_64"
    } else if triple_lower.starts_with("aarch64") || triple_lower.starts_with("arm64") {
        "aarch64"
    } else if triple_lower.starts_with("wasm32") {
        "wasm32"
    } else if triple_lower.starts_with("wasm64") {
        "wasm64"
    } else {
        "other"
    };

    let exe_ext = match os {
        "windows" => ".exe",
        "wasm" => ".wasm",
        _ => "",
    };

    let libs = match os {
        "linux" => vec!["-lpthread".to_string()],
        "windows" => vec!["-lws2_32".to_string(), "-lbcrypt".to_string()],
        _ => Vec::new(),
    };

    (os, arch, exe_ext, libs)
}

fn infer_zig_target_fallback(triple: &str) -> String {
    match triple {
        "x86_64-unknown-linux-gnu" => "x86_64-linux-gnu".to_string(),
        "aarch64-unknown-linux-gnu" => "aarch64-linux-gnu".to_string(),
        "x86_64-unknown-linux-musl" => "x86_64-linux-musl".to_string(),
        "aarch64-unknown-linux-musl" => "aarch64-linux-musl".to_string(),
        "x86_64-apple-darwin" => "x86_64-macos".to_string(),
        "aarch64-apple-darwin" => "aarch64-macos".to_string(),
        "x86_64-pc-windows-gnu" => "x86_64-windows-gnu".to_string(),
        "aarch64-pc-windows-gnu" => "aarch64-windows-gnu".to_string(),
        "x86_64-pc-windows-msvc" => "x86_64-windows-msvc".to_string(),
        "aarch64-pc-windows-msvc" => "aarch64-windows-msvc".to_string(),
        "wasm32-unknown-unknown" => "wasm32-freestanding".to_string(),
        other => other.to_string(),
    }
}

/// Resolve a friendly target alias (e.g. `linux/arm64`, `darwin-arm64`, `win64`)
/// or a full target triple into a canonical `ResolvedTarget`.
pub fn resolve_target_alias(input: &str) -> Result<ResolvedTarget, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("invalid --target value: target cannot be empty".to_string());
    }
    if trimmed.starts_with('-') {
        return Err(format!("invalid --target value '{}': cannot start with '-'", trimmed));
    }

    let lower = trimmed.to_ascii_lowercase();
    let normalized = lower.replace('_', "-");

    for ct in CROSS_TARGETS {
        if ct.alias == lower
            || ct.alias == normalized
            || ct.aliases.iter().any(|a| *a == lower)
            || ct.triple == lower
            || ct.zig_target == lower
        {
            return Ok(ResolvedTarget::from_cross_target(ct, trimmed));
        }
    }

    // Also allow slash-form to match hyphenated triples/aliases (e.g. `linux/musl/arm64`).
    let slash_to_dash = lower.replace('/', "-");
    for ct in CROSS_TARGETS {
        if ct.alias == slash_to_dash || ct.aliases.iter().any(|a| *a == slash_to_dash) {
            return Ok(ResolvedTarget::from_cross_target(ct, trimmed));
        }
    }

    // Reject slash-containing inputs that aren't recognized aliases.
    if trimmed.contains('/') {
        let supported: Vec<&str> = CROSS_TARGETS.iter().map(|t| t.alias).collect();
        return Err(format!(
            "unknown target alias '{}'. Supported aliases: {}",
            trimmed,
            supported.join(", ")
        ));
    }

    validate_triple_chars(trimmed)?;

    // Must look like a triple (at least one hyphen) if not a known alias.
    if !lower.contains('-') {
        let supported: Vec<&str> = CROSS_TARGETS.iter().map(|t| t.alias).collect();
        return Err(format!(
            "unknown target '{}'. Supported aliases: {}",
            trimmed,
            supported.join(", ")
        ));
    }

    let (os, arch, exe_ext, libs) = infer_os_arch(&lower);
    let zig_target = infer_zig_target_fallback(&lower);
    let cross_gcc_prefix = match (os, arch) {
        ("linux", "aarch64") if lower.contains("musl") => Some("aarch64-linux-musl-gcc"),
        ("linux", "x86_64") if lower.contains("musl") => Some("x86_64-linux-musl-gcc"),
        ("linux", "aarch64") => Some("aarch64-linux-gnu-gcc"),
        ("linux", "x86_64") => Some("x86_64-linux-gnu-gcc"),
        ("windows", "x86_64") => Some("x86_64-w64-mingw32-gcc"),
        ("windows", "aarch64") => Some("aarch64-w64-mingw32-gcc"),
        _ => None,
    };

    Ok(ResolvedTarget {
        input: trimmed.to_string(),
        alias: None,
        triple: lower,
        zig_target,
        os: os.to_string(),
        arch: arch.to_string(),
        exe_ext: exe_ext.to_string(),
        default_link_libs: libs,
        cross_gcc_prefix: cross_gcc_prefix.map(|s| s.to_string()),
    })
}

/// Pinned official Zig 0.13.0 release metadata verified from
/// `https://ziglang.org/download/index.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZigReleaseSpec {
    pub version: &'static str,
    pub platform_key: &'static str,
    pub url: &'static str,
    pub sha256: &'static str,
    pub size_bytes: u64,
    pub archive_ext: &'static str,
    pub archive_dir: &'static str,
}

pub const ZIG_RELEASES: &[ZigReleaseSpec] = &[
    ZigReleaseSpec {
        version: ZIG_PINNED_VERSION,
        platform_key: "linux-x86_64",
        url: "https://ziglang.org/download/0.13.0/zig-linux-x86_64-0.13.0.tar.xz",
        sha256: "d45312e61ebcc48032b77bc4cf7fd6915c11fa16e4aad116b66c9468211230ea",
        size_bytes: 47_082_308,
        archive_ext: "tar.xz",
        archive_dir: "zig-linux-x86_64-0.13.0",
    },
    ZigReleaseSpec {
        version: ZIG_PINNED_VERSION,
        platform_key: "linux-aarch64",
        url: "https://ziglang.org/download/0.13.0/zig-linux-aarch64-0.13.0.tar.xz",
        sha256: "041ac42323837eb5624068acd8b00cd5777dac4cf91179e8dad7a7e90dd0c556",
        size_bytes: 43_090_688,
        archive_ext: "tar.xz",
        archive_dir: "zig-linux-aarch64-0.13.0",
    },
    ZigReleaseSpec {
        version: ZIG_PINNED_VERSION,
        platform_key: "macos-aarch64",
        url: "https://ziglang.org/download/0.13.0/zig-macos-aarch64-0.13.0.tar.xz",
        sha256: "46fae219656545dfaf4dce12fb4e8685cec5b51d721beee9389ab4194d43394c",
        size_bytes: 44_892_040,
        archive_ext: "tar.xz",
        archive_dir: "zig-macos-aarch64-0.13.0",
    },
    ZigReleaseSpec {
        version: ZIG_PINNED_VERSION,
        platform_key: "macos-x86_64",
        url: "https://ziglang.org/download/0.13.0/zig-macos-x86_64-0.13.0.tar.xz",
        sha256: "8b06ed1091b2269b700b3b07f8e3be3b833000841bae5aa6a09b1a8b4773effd",
        size_bytes: 48_857_012,
        archive_ext: "tar.xz",
        archive_dir: "zig-macos-x86_64-0.13.0",
    },
    ZigReleaseSpec {
        version: ZIG_PINNED_VERSION,
        platform_key: "windows-x86_64",
        url: "https://ziglang.org/download/0.13.0/zig-windows-x86_64-0.13.0.zip",
        sha256: "d859994725ef9402381e557c60bb57497215682e355204d754ee3df75ee3c158",
        size_bytes: 79_163_968,
        archive_ext: "zip",
        archive_dir: "zig-windows-x86_64-0.13.0",
    },
];

/// Lookup a pinned Zig release spec by platform key (e.g. `linux-x86_64`).
pub fn zig_release_for_platform(key: &str) -> Option<&'static ZigReleaseSpec> {
    ZIG_RELEASES.iter().find(|r| r.platform_key == key)
}

/// Current host OS normalized string.
pub fn host_os_name() -> &'static str {
    if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "other"
    }
}

/// Current host CPU architecture normalized string.
pub fn host_arch_name() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "other"
    }
}

/// Current host platform key matching `ZIG_RELEASES`.
pub fn host_platform_key() -> String {
    format!("{}-{}", host_os_name(), host_arch_name())
}

/// Lookup the pinned Zig release spec for the current host platform.
pub fn host_zig_release() -> Option<&'static ZigReleaseSpec> {
    zig_release_for_platform(&host_platform_key())
}

/// Root directory for managed Isurus toolchains:
/// `ISURUS_TOOLCHAIN_DIR` if set and non-empty, otherwise `~/.isr/toolchains`.
pub fn toolchain_root_dir() -> PathBuf {
    if let Ok(override_dir) = env::var("ISURUS_TOOLCHAIN_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".isr").join("toolchains")
}

/// Expected path to the managed Zig binary: `<root>/zig/<ZIG_PINNED_VERSION>/zig[.exe]`.
pub fn managed_zig_path() -> PathBuf {
    let bin = if cfg!(windows) { "zig.exe" } else { "zig" };
    toolchain_root_dir()
        .join("zig")
        .join(ZIG_PINNED_VERSION)
        .join(bin)
}

/// Metadata summary for the managed Zig toolchain on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedToolchain {
    pub root_dir: PathBuf,
    pub zig_version: String,
    pub zig_path: PathBuf,
    pub installed: bool,
    pub env_override: Option<PathBuf>,
}

impl ManagedToolchain {
    pub fn inspect() -> Self {
        let root_dir = toolchain_root_dir();
        let zig_path = managed_zig_path();
        let installed = zig_path.is_file();
        let env_override = env::var("ISURUS_ZIG_BIN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        Self {
            root_dir,
            zig_version: ZIG_PINNED_VERSION.to_string(),
            zig_path,
            installed,
            env_override,
        }
    }
}

/// Backend selected to compile/link for a target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolchainBackend {
    ManagedZig(PathBuf),
    SystemZig(String),
    SystemClang(String),
    SystemCrossGcc(String),
    HostNative(String),
    Missing(String),
}

impl ToolchainBackend {
    pub fn kind_name(&self) -> &'static str {
        match self {
            ToolchainBackend::ManagedZig(_) => "managed_zig",
            ToolchainBackend::SystemZig(_) => "system_zig",
            ToolchainBackend::SystemClang(_) => "system_clang",
            ToolchainBackend::SystemCrossGcc(_) => "system_cross_gcc",
            ToolchainBackend::HostNative(_) => "host_native",
            ToolchainBackend::Missing(_) => "missing",
        }
    }

    pub fn is_available(&self) -> bool {
        !matches!(self, ToolchainBackend::Missing(_))
    }
}

/// Complete toolchain selection plan for a resolved target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolchainPlan {
    pub target: ResolvedTarget,
    pub backend: ToolchainBackend,
    pub args_prefix: Vec<String>,
    pub reason: String,
}

fn probe_command(prog: &str, version_arg: &str) -> bool {
    Command::new(prog)
        .arg(version_arg)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok()
}

fn probe_zig(prog: &str) -> bool {
    probe_command(prog, "version")
}

fn probe_cc(prog: &str) -> bool {
    probe_command(prog, "--version")
}

/// Select the best available cross-compilation backend for `target`.
///
/// Priority order:
/// 1. `ISURUS_ZIG_BIN` env override
/// 2. Managed Zig under `~/.isr/toolchains/zig/<ver>/zig[.exe]`
/// 3. System `zig` on `PATH`
/// 4. Host native `cc`/`clang`/`gcc` (when `target` matches host OS & arch)
/// 5. Cross-prefix gcc (e.g. `aarch64-linux-gnu-gcc`, `x86_64-w64-mingw32-gcc`)
/// 6. Actionable `Missing` with `isurus toolchain install zig` hint
pub fn select_cross_backend(target: &ResolvedTarget) -> ToolchainPlan {
    let env_zig = env::var("ISURUS_ZIG_BIN").ok();
    let managed = managed_zig_path();
    select_cross_backend_with_probes(
        target,
        env_zig.as_deref(),
        &managed,
        probe_zig,
        probe_cc,
    )
}

/// Testable core for `select_cross_backend` with injected probes and paths.
pub fn select_cross_backend_with_probes<FZ, FC>(
    target: &ResolvedTarget,
    env_zig_bin: Option<&str>,
    managed_zig: &Path,
    zig_probe: FZ,
    cc_probe: FC,
) -> ToolchainPlan
where
    FZ: Fn(&str) -> bool,
    FC: Fn(&str) -> bool,
{
    // 1. ISURUS_ZIG_BIN
    if let Some(raw) = env_zig_bin {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() || zig_probe(trimmed) {
                return ToolchainPlan {
                    target: target.clone(),
                    backend: ToolchainBackend::ManagedZig(p),
                    args_prefix: vec![
                        "cc".to_string(),
                        "-target".to_string(),
                        target.zig_target.clone(),
                    ],
                    reason: format!("using ISURUS_ZIG_BIN override ({})", trimmed),
                };
            }
        }
    }

    // 2. Managed Zig
    if managed_zig.is_file() {
        return ToolchainPlan {
            target: target.clone(),
            backend: ToolchainBackend::ManagedZig(managed_zig.to_path_buf()),
            args_prefix: vec![
                "cc".to_string(),
                "-target".to_string(),
                target.zig_target.clone(),
            ],
            reason: format!("using managed Zig at {}", managed_zig.display()),
        };
    }

    // 3. System zig
    if zig_probe("zig") {
        return ToolchainPlan {
            target: target.clone(),
            backend: ToolchainBackend::SystemZig("zig".to_string()),
            args_prefix: vec![
                "cc".to_string(),
                "-target".to_string(),
                target.zig_target.clone(),
            ],
            reason: "using system zig from PATH".to_string(),
        };
    }

    // 4. Host native cc/clang/gcc when target == host
    if target.is_host() {
        for cand in ["cc", "clang", "gcc"] {
            if cc_probe(cand) {
                return ToolchainPlan {
                    target: target.clone(),
                    backend: ToolchainBackend::HostNative(cand.to_string()),
                    args_prefix: Vec::new(),
                    reason: format!("target matches host; using native compiler '{}'", cand),
                };
            }
        }
    }

    // 5. Cross-prefix gcc
    if let Some(ref prefix) = target.cross_gcc_prefix {
        if cc_probe(prefix) {
            return ToolchainPlan {
                target: target.clone(),
                backend: ToolchainBackend::SystemCrossGcc(prefix.clone()),
                args_prefix: Vec::new(),
                reason: format!("using cross-compiler '{}'", prefix),
            };
        }
    }

    // 6. Actionable Missing
    let hint = format!(
        "no cross-compiler found for target '{}' ({}). Run `isurus toolchain install zig` to install pinned Zig {} or set ISURUS_ZIG_BIN=/path/to/zig",
        target.alias.as_deref().unwrap_or(&target.triple),
        target.triple,
        ZIG_PINNED_VERSION
    );
    ToolchainPlan {
        target: target.clone(),
        backend: ToolchainBackend::Missing(hint.clone()),
        args_prefix: Vec::new(),
        reason: hint,
    }
}

/// Compute lowercase hex SHA-256 of a file using streaming reads via `crate::sha256`.
pub fn sha256_file_hex(path: &Path) -> Result<String, String> {
    let mut file = File::open(path)
        .map_err(|e| format!("failed to open '{}' for hashing: {}", path.display(), e))?;
    let mut hasher = crate::sha256::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("failed to read '{}' for hashing: {}", path.display(), e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize_hex())
}

/// Install the pinned Zig 0.13.0 toolchain into `<root>/zig/<ZIG_PINNED_VERSION>/`.
///
/// When `dry_run` is `true`, performs no network or filesystem writes and returns
/// a summary containing the exact URL, destination path, and pinned SHA-256.
pub fn install_managed_zig(dry_run: bool) -> Result<String, String> {
    let spec = host_zig_release().ok_or_else(|| {
        format!(
            "unsupported host platform '{}' for managed Zig {} install. Supported: {}",
            host_platform_key(),
            ZIG_PINNED_VERSION,
            ZIG_RELEASES
                .iter()
                .map(|r| r.platform_key)
                .collect::<Vec<_>>()
                .join(", ")
        )
    })?;

    let root = toolchain_root_dir();
    let zig_parent = root.join("zig");
    let final_dir = zig_parent.join(spec.version);
    let final_bin = managed_zig_path();

    if dry_run {
        return Ok(format!(
            "dry-run: would install Zig {} ({})\n  url: {}\n  sha256: {}\n  size: {} bytes\n  dest: {}",
            spec.version,
            spec.platform_key,
            spec.url,
            spec.sha256,
            spec.size_bytes,
            final_bin.display()
        ));
    }

    fs::create_dir_all(&zig_parent)
        .map_err(|e| format!("failed to create '{}': {}", zig_parent.display(), e))?;

    let pid = std::process::id();
    let tmp_dir = zig_parent.join(format!(".tmp-{}-{}", spec.version, pid));
    if tmp_dir.exists() {
        let _ = fs::remove_dir_all(&tmp_dir);
    }
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("failed to create temp dir '{}': {}", tmp_dir.display(), e))?;

    let archive_path = tmp_dir.join(format!("zig-{}.{}", spec.version, spec.archive_ext));

    // Download archive
    let dl_status = if cfg!(windows) {
        let script = format!(
            "Invoke-WebRequest -Uri '{}' -OutFile '{}'",
            spec.url.replace('\'', "''"),
            archive_path.display().to_string().replace('\'', "''")
        );
        Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .status()
    } else {
        Command::new("curl")
            .args(["-fsSL", "-o"])
            .arg(&archive_path)
            .arg(spec.url)
            .status()
    };

    match dl_status {
        Ok(s) if s.success() => {}
        Ok(s) => {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(format!("failed to download {} (exit {})", spec.url, s));
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(format!("failed to invoke downloader for {}: {}", spec.url, e));
        }
    }

    // Verify SHA-256 checksum
    let actual_sha = match sha256_file_hex(&archive_path) {
        Ok(h) => h,
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(e);
        }
    };
    if actual_sha != spec.sha256 {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(format!(
            "SHA-256 mismatch for {}: expected {}, got {}",
            spec.url, spec.sha256, actual_sha
        ));
    }

    // Extract archive
    let extract_dir = tmp_dir.join("extract");
    fs::create_dir_all(&extract_dir)
        .map_err(|e| format!("failed to create '{}': {}", extract_dir.display(), e))?;

    let ex_status = if cfg!(windows) {
        let script = format!(
            "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
            archive_path.display().to_string().replace('\'', "''"),
            extract_dir.display().to_string().replace('\'', "''")
        );
        Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .status()
    } else {
        Command::new("tar")
            .args(["-xf"])
            .arg(&archive_path)
            .arg("-C")
            .arg(&extract_dir)
            .status()
    };

    match ex_status {
        Ok(s) if s.success() => {}
        Ok(s) => {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(format!("failed to extract {} (exit {})", archive_path.display(), s));
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(format!("failed to invoke extractor: {}", e));
        }
    }

    let extracted_root = extract_dir.join(spec.archive_dir);
    if !extracted_root.is_dir() {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(format!(
            "unexpected archive layout: expected directory '{}'",
            extracted_root.display()
        ));
    }

    // Atomically move into final location (replacing any stale previous install).
    let backup_dir = zig_parent.join(format!(".bak-{}-{}", spec.version, pid));
    if final_dir.exists() {
        if let Err(e) = fs::rename(&final_dir, &backup_dir) {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(format!(
                "failed to move existing '{}' aside: {}",
                final_dir.display(),
                e
            ));
        }
    }
    if let Err(e) = fs::rename(&extracted_root, &final_dir) {
        if backup_dir.exists() {
            let _ = fs::rename(&backup_dir, &final_dir);
        }
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(format!(
            "failed to move extracted Zig into '{}': {}",
            final_dir.display(),
            e
        ));
    }

    if backup_dir.exists() {
        let _ = fs::remove_dir_all(&backup_dir);
    }
    let _ = fs::remove_dir_all(&tmp_dir);

    Ok(format!(
        "installed Zig {} ({}) to {} (sha256: {})",
        spec.version,
        spec.platform_key,
        final_bin.display(),
        actual_sha
    ))
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Format the table of supported cross-compilation targets as plain text or JSON.
pub fn format_targets_table(json: bool) -> String {
    if json {
        let mut out = String::from("{\n  \"targets\": [\n");
        for (i, t) in CROSS_TARGETS.iter().enumerate() {
            let resolved = ResolvedTarget::from_cross_target(t, t.alias);
            let plan = select_cross_backend(&resolved);
            let libs: Vec<String> = t
                .default_link_libs
                .iter()
                .map(|l| format!("\"{}\"", json_escape(l)))
                .collect();
            out.push_str(&format!(
                "    {{\"alias\":\"{}\",\"triple\":\"{}\",\"zig_target\":\"{}\",\"zig_triple\":\"{}\",\"os\":\"{}\",\"arch\":\"{}\",\"exe_ext\":\"{}\",\"is_host\":{},\"backend\":\"{}\",\"default_link_libs\":[{}]}}",
                json_escape(t.alias),
                json_escape(t.triple),
                json_escape(t.zig_target),
                json_escape(t.zig_target),
                json_escape(t.os),
                json_escape(t.arch),
                json_escape(t.exe_ext),
                resolved.is_host(),
                json_escape(plan.backend.kind_name()),
                libs.join(",")
            ));
            if i + 1 < CROSS_TARGETS.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("  ]\n}");
        return out;
    }

    let mut out = String::new();
    out.push_str(&format!(
        "{:<18} {:<28} {:<22} {:<6} {}\n",
        "ALIAS", "TRIPLE", "ZIG TARGET", "EXT", "DEFAULT LIBS"
    ));
    for t in CROSS_TARGETS {
        let libs = if t.default_link_libs.is_empty() {
            "(none)".to_string()
        } else {
            t.default_link_libs.join(" ")
        };
        let ext = if t.exe_ext.is_empty() { "(none)" } else { t.exe_ext };
        out.push_str(&format!(
            "{:<18} {:<28} {:<22} {:<6} {}\n",
            t.alias, t.triple, t.zig_target, ext, libs
        ));
    }
    out
}

/// Format the current managed/system toolchain status as plain text or JSON.
pub fn format_toolchain_status(json: bool) -> String {
    let tc = ManagedToolchain::inspect();
    let host_key = host_platform_key();
    let release = host_zig_release();
    let sys_zig = probe_zig("zig");
    let sys_cc = ["cc", "clang", "gcc"].into_iter().find(|c| probe_cc(c));
    let env_override_str = tc
        .env_override
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();

    if json {
        let rel_json = match release {
            Some(r) => format!(
                "{{\"version\":\"{}\",\"url\":\"{}\",\"sha256\":\"{}\",\"size_bytes\":{}}}",
                json_escape(r.version),
                json_escape(r.url),
                json_escape(r.sha256),
                r.size_bytes
            ),
            None => "null".to_string(),
        };
        let env_json = if tc.env_override.is_some() {
            format!("\"{}\"", json_escape(&env_override_str))
        } else {
            "null".to_string()
        };
        let sys_cc_json = match sys_cc {
            Some(c) => format!("\"{}\"", json_escape(c)),
            None => "null".to_string(),
        };
        return format!(
            "{{\"host\":\"{}\",\"toolchain_root\":\"{}\",\"cache_dir\":\"{}\",\"managed_zig_version\":\"{}\",\"managed_zig_path\":\"{}\",\"managed_zig_installed\":{},\"managed_zig\":{},\"env_zig_bin\":{},\"system_zig\":{},\"system_cc\":{},\"native_cc\":{},\"pinned_release\":{}}}",
            json_escape(&host_key),
            json_escape(&tc.root_dir.display().to_string()),
            json_escape(&tc.root_dir.display().to_string()),
            json_escape(&tc.zig_version),
            json_escape(&tc.zig_path.display().to_string()),
            tc.installed,
            tc.installed,
            env_json,
            sys_zig,
            sys_cc_json,
            sys_cc_json,
            rel_json
        );
    }

    let mut out = String::new();
    out.push_str(&format!("host:            {}\n", host_key));
    out.push_str(&format!("toolchain root:  {}\n", tc.root_dir.display()));
    out.push_str(&format!(
        "managed zig:     {} ({}) [{}]\n",
        tc.zig_version,
        tc.zig_path.display(),
        if tc.installed { "installed" } else { "not installed" }
    ));
    if !env_override_str.is_empty() {
        out.push_str(&format!("ISURUS_ZIG_BIN:  {}\n", env_override_str));
    }
    out.push_str(&format!(
        "system zig:      {}\n",
        if sys_zig { "available" } else { "not found" }
    ));
    out.push_str(&format!(
        "system cc:       {}\n",
        sys_cc.unwrap_or("not found")
    ));
    if let Some(r) = release {
        out.push_str(&format!("pinned url:      {}\n", r.url));
        out.push_str(&format!("pinned sha256:   {}\n", r.sha256));
    }
    out
}


/// Returns true if `triple_or_alias` resolves to the current host OS and arch.
pub fn is_host_target(triple_or_alias: &str) -> bool {
    resolve_target_alias(triple_or_alias)
        .map(|r| r.is_host())
        .unwrap_or(false)
}

/// Remove the managed Zig toolchain cache directory (`<root>/zig`).
pub fn clean_managed_toolchain() -> Result<String, String> {
    let zig_dir = toolchain_root_dir().join("zig");
    if !zig_dir.exists() {
        return Ok(format!("nothing to clean ({} does not exist)", zig_dir.display()));
    }
    fs::remove_dir_all(&zig_dir)
        .map_err(|e| format!("failed to remove {}: {}", zig_dir.display(), e))?;
    Ok(format!("removed managed toolchain directory {}", zig_dir.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_all_canonical_aliases() {
        let cases = [
            ("linux-amd64", "x86_64-unknown-linux-gnu", "x86_64-linux-gnu", "", &["-lpthread"][..]),
            ("linux-arm64", "aarch64-unknown-linux-gnu", "aarch64-linux-gnu", "", &["-lpthread"][..]),
            ("linux-musl-amd64", "x86_64-unknown-linux-musl", "x86_64-linux-musl", "", &["-lpthread"][..]),
            ("linux-musl-arm64", "aarch64-unknown-linux-musl", "aarch64-linux-musl", "", &["-lpthread"][..]),
            ("macos-arm64", "aarch64-apple-darwin", "aarch64-macos", "", &[][..]),
            ("macos-amd64", "x86_64-apple-darwin", "x86_64-macos", "", &[][..]),
            ("windows-amd64", "x86_64-pc-windows-gnu", "x86_64-windows-gnu", ".exe", &["-lws2_32", "-lbcrypt"][..]),
            ("windows-arm64", "aarch64-pc-windows-gnu", "aarch64-windows-gnu", ".exe", &["-lws2_32", "-lbcrypt"][..]),
            ("wasm32", "wasm32-unknown-unknown", "wasm32-freestanding", ".wasm", &[][..]),
        ];

        for (alias, triple, zig_target, ext, libs) in cases {
            let r = resolve_target_alias(alias).expect(alias);
            assert_eq!(r.alias.as_deref(), Some(alias));
            assert_eq!(r.triple, triple);
            assert_eq!(r.zig_target, zig_target);
            assert_eq!(r.exe_ext, ext);
            let expected_libs: Vec<String> = libs.iter().map(|s| (*s).to_string()).collect();
            assert_eq!(r.default_link_libs, expected_libs);
        }
    }

    #[test]
    fn resolve_case_insensitive_and_slash_aliases() {
        let r1 = resolve_target_alias("LINUX/ARM64").unwrap();
        assert_eq!(r1.triple, "aarch64-unknown-linux-gnu");
        assert_eq!(r1.zig_target, "aarch64-linux-gnu");

        let r2 = resolve_target_alias("Darwin-Arm64").unwrap();
        assert_eq!(r2.triple, "aarch64-apple-darwin");

        let r3 = resolve_target_alias("WIN64").unwrap();
        assert_eq!(r3.triple, "x86_64-pc-windows-gnu");
        assert_eq!(r3.exe_ext, ".exe");

        let r4 = resolve_target_alias("x86_64-unknown-linux-musl").unwrap();
        assert_eq!(r4.alias.as_deref(), Some("linux-musl-amd64"));
        assert_eq!(r4.zig_target, "x86_64-linux-musl");

        let r5 = resolve_target_alias("WASM").unwrap();
        assert_eq!(r5.triple, "wasm32-unknown-unknown");
        assert_eq!(r5.zig_target, "wasm32-freestanding");
        assert_eq!(r5.exe_ext, ".wasm");
    }

    #[test]
    fn resolve_custom_triple_and_reject_invalid() {
        let custom = resolve_target_alias("riscv64gc-unknown-linux-gnu").unwrap();
        assert_eq!(custom.alias, None);
        assert_eq!(custom.os, "linux");
        assert_eq!(custom.default_link_libs, vec!["-lpthread".to_string()]);

        assert!(resolve_target_alias("").is_err());
        assert!(resolve_target_alias("   ").is_err());
        assert!(resolve_target_alias("-march=native").is_err());
        assert!(resolve_target_alias("linux/bogus").is_err());
        assert!(resolve_target_alias("not_a_target").is_err());
        assert!(resolve_target_alias("x86_64-linux;rm -rf /").is_err());
    }

    #[test]
    fn zig_releases_have_valid_sha256_and_urls() {
        let expected_keys = [
            "linux-x86_64",
            "linux-aarch64",
            "macos-aarch64",
            "macos-x86_64",
            "windows-x86_64",
        ];
        for key in expected_keys {
            let spec = zig_release_for_platform(key).expect(key);
            assert_eq!(spec.version, ZIG_PINNED_VERSION);
            assert!(spec.url.starts_with("https://ziglang.org/download/0.13.0/"));
            assert_eq!(spec.sha256.len(), 64);
            assert!(spec.sha256.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
            assert!(spec.size_bytes > 10_000_000);
        }
    }

    #[test]
    fn toolchain_paths_respect_env_override() {
        let prev = env::var_os("ISURUS_TOOLCHAIN_DIR");
        env::set_var("ISURUS_TOOLCHAIN_DIR", "/tmp/isurus_tc_test");
        assert_eq!(toolchain_root_dir(), PathBuf::from("/tmp/isurus_tc_test"));
        let expected_bin = if cfg!(windows) { "zig.exe" } else { "zig" };
        assert_eq!(
            managed_zig_path(),
            PathBuf::from("/tmp/isurus_tc_test")
                .join("zig")
                .join(ZIG_PINNED_VERSION)
                .join(expected_bin)
        );
        match prev {
            Some(v) => env::set_var("ISURUS_TOOLCHAIN_DIR", v),
            None => env::remove_var("ISURUS_TOOLCHAIN_DIR"),
        }
    }

    #[test]
    fn select_backend_priority_order() {
        let win = resolve_target_alias("windows-amd64").unwrap();
        let nonexistent = Path::new("/tmp/does_not_exist_isurus_zig_bin");

        // 1. ISURUS_ZIG_BIN wins over everything
        let p_env = select_cross_backend_with_probes(
            &win,
            Some("/custom/zig"),
            nonexistent,
            |prog| prog == "/custom/zig" || prog == "zig",
            |_| true,
        );
        assert_eq!(p_env.backend, ToolchainBackend::ManagedZig(PathBuf::from("/custom/zig")));
        assert_eq!(p_env.args_prefix, vec!["cc", "-target", "x86_64-windows-gnu"]);

        // 2. Managed zig wins over system zig when present
        let tmp_zig = env::temp_dir().join(format!("isurus_fake_zig_{}", std::process::id()));
        fs::write(&tmp_zig, b"fake").unwrap();
        let p_managed = select_cross_backend_with_probes(
            &win,
            None,
            &tmp_zig,
            |_| true,
            |_| true,
        );
        let _ = fs::remove_file(&tmp_zig);
        assert_eq!(p_managed.backend, ToolchainBackend::ManagedZig(tmp_zig));

        // 3. System zig wins over cross gcc
        let p_sys_zig = select_cross_backend_with_probes(
            &win,
            None,
            nonexistent,
            |prog| prog == "zig",
            |_| true,
        );
        assert_eq!(p_sys_zig.backend, ToolchainBackend::SystemZig("zig".to_string()));

        // 4. Host native wins when target == host and no zig
        let host_triple = format!("{}-{}", host_os_name(), host_arch_name().replace("x86_64", "amd64").replace("aarch64", "arm64"));
        if let Ok(host_target) = resolve_target_alias(&host_triple) {
            let p_native = select_cross_backend_with_probes(
                &host_target,
                None,
                nonexistent,
                |_| false,
                |prog| prog == "clang",
            );
            assert_eq!(p_native.backend, ToolchainBackend::HostNative("clang".to_string()));
        }

        // 5. Cross-prefix gcc fallback when no zig and target != host
        let p_cross = select_cross_backend_with_probes(
            &win,
            None,
            nonexistent,
            |_| false,
            |prog| prog == "x86_64-w64-mingw32-gcc",
        );
        assert_eq!(
            p_cross.backend,
            ToolchainBackend::SystemCrossGcc("x86_64-w64-mingw32-gcc".to_string())
        );

        // 6. Actionable Missing hint
        let p_missing = select_cross_backend_with_probes(
            &win,
            None,
            nonexistent,
            |_| false,
            |_| false,
        );
        match p_missing.backend {
            ToolchainBackend::Missing(msg) => {
                assert!(msg.contains("isurus toolchain install zig"));
                assert!(msg.contains("0.13.0"));
            }
            other => panic!("expected Missing, got {:?}", other),
        }
    }

    #[test]
    fn install_managed_zig_dry_run_has_url_and_sha256() {
        let out = install_managed_zig(true).unwrap();
        assert!(out.contains("dry-run"));
        assert!(out.contains("https://ziglang.org/download/0.13.0/"));
        assert!(out.contains("sha256:"));
        assert!(out.contains("dest:"));
    }

    #[test]
    fn format_targets_and_status_text_and_json() {
        let table_txt = format_targets_table(false);
        assert!(table_txt.contains("linux-amd64"));
        assert!(table_txt.contains("wasm32-unknown-unknown"));
        assert!(table_txt.contains("-lws2_32 -lbcrypt"));

        let table_json = format_targets_table(true);
        assert!(table_json.starts_with('{'));
        assert!(table_json.ends_with('}'));
        assert!(table_json.contains("\"targets\":"));
        assert!(table_json.contains("\"zig_target\":\"aarch64-linux-gnu\""));

        let status_txt = format_toolchain_status(false);
        assert!(status_txt.contains("managed zig:"));
        assert!(status_txt.contains("0.13.0"));

        let status_json = format_toolchain_status(true);
        assert!(status_json.starts_with('{'));
        assert!(status_json.ends_with('}'));
        assert!(status_json.contains("\"managed_zig_version\":\"0.13.0\""));
    }

    #[test]
    fn sha256_file_hex_matches_known_vector() {
        let path = env::temp_dir().join(format!("isurus_sha_test_{}", std::process::id()));
        fs::write(&path, b"abc").unwrap();
        let digest = sha256_file_hex(&path).unwrap();
        let _ = fs::remove_file(&path);
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
