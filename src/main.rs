mod ast;
mod attest;
mod audit;
mod bench;
mod bindgen;
mod cache;
mod cap_diff;
mod cc;
mod cross;
mod pg;
mod pqc;
mod checker;
mod codegen_c;
mod codegen_wasm;
mod codegen_wgsl;
mod codegen_ydir;
mod dap;
mod diag;
mod doc;
mod fmt;
mod fuzz;
mod lexer;
mod line_map;
mod loader;
mod lower;
mod lockfile;
mod lsp;
mod lsp_v31_hints;
mod manifest;
mod mcp;
mod mldsa_host;
mod mono;
mod native_spec;
mod no_heap;
mod parser;
mod perceus_opt;
mod range_opt;
mod pkg;
mod policy;
mod prove;
mod publish;
mod registry;
mod resolver;
mod sbom_spdx;
mod semver;
mod sha256;
mod term;
#[allow(dead_code)]
mod simd;
mod tester;
mod typegraph;
mod workspace;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

fn print_usage() {
    eprintln!("Isurus v{} — AI-native (90/10) systems language", env!("CARGO_PKG_VERSION"));
    eprintln!("Usage:");
    eprintln!("  isurus init [dir]");
    eprintln!("  isurus fmt [--check] [--diff] [--stdout] [--stdin] [--config <file>] <file.isr|dir>...");
    eprintln!("  isurus doc <file.isr|dir> [--format html|md|json] [--out <path>|--out-dir <dir>] [--title <name>] [--include-private]");
    eprintln!("  isurus bench [--filter <pat>] [--warmup <N>] [--samples <N>] [--json] [--save-baseline <f>] [--compare <f>] <file.isr|dir>...");
    eprintln!("  isurus dap                              Start Debug Adapter Protocol (DAP 1.65) server over stdio");
    eprintln!("  isurus build <file.isr> --target wasm32-wasi|wasm32-browser [-o out.wasm] [--emit wat]");
    eprintln!("  isurus keygen [--out <file>] [--force]");
    eprintln!("  isurus publish [--manifest <isurus.toml>] [--registry <url-or-dir>] [--key <file>] [--dry-run] [--allow-dirty]");
    eprintln!("  isurus yank <name> <version> [--registry <url-or-dir>] [--key <file>] [--reason <text>] [--dry-run]");
    eprintln!("  isurus registry verify [--registry <url-or-dir>] [--require-signature] [--check-sources]");
    eprintln!("  isurus mcp");
    eprintln!("  isurus lsp");
    eprintln!("  isurus doctor [--ai | --json] [--manifest <isurus.toml>] [--no-manifest]");
    eprintln!("  isurus targets [--json]                                  List supported cross-compile targets");
    eprintln!("  isurus toolchain <status|list|install|clean> [--dry-run] [--json]");
    eprintln!("  isurus lock [--ai] [--manifest <isurus.toml>] [--no-manifest] [--check]");
    eprintln!("  isurus fetch [--ai] [--manifest <isurus.toml>] [--no-manifest]");
    eprintln!("  isurus add <name> (--path <path> | --git <url> [--tag <t> | --branch <b> | --rev <r>] | --version <ver> [--registry <url-or-dir>]) [--manifest <isurus.toml>] [--dry-run]");
    eprintln!("  isurus remove <name> [--manifest <isurus.toml>] [--dry-run]");
    eprintln!("  isurus update [--manifest <isurus.toml>] [--dry-run] [--fail-on-escalation] [--ai] [<name>...]");
    eprintln!("  isurus fmt [--check | --stdout] <file.isr>");
    eprintln!("  isurus doc <file.isr> [--out <path>]");
    eprintln!("  isurus bindgen <header.h> --cap <cap_name> [--out <file.isr>] [--mod <name>]");
    eprintln!("  isurus check [--ai] [--workspace] [--manifest <isurus.toml>] [--no-manifest] [--allow <caps>] [--deny <caps>] [<file.isr>]");
    eprintln!("  isurus audit [--manifest <isurus.toml>] [--no-manifest] [--sarif] [<file.isr>]");
    eprintln!("  isurus audit --diff [--ai | --autonomy-gate] <old.isr> <new.isr>");
    eprintln!("  isurus attest <file.isr> [--key <file>] [--out <file>] [--ai]");
    eprintln!("  isurus attest --verify <file.attest> [<file.isr>] [--allow-unsigned] [--ai]");
    eprintln!("  isurus cap-diff --old <caps> --new <caps> [--json] [--fail-on-escalation]");
    eprintln!("  isurus context <file.isr> [<fn_name>]");
    eprintln!("  isurus test [--ai] [--workspace] [--manifest <isurus.toml>] [--no-manifest] [--allow <caps>] [--deny <caps>] [--seeds N] [--seed <u64|0xhex|isr1_token>] [<file.isr>]");
    eprintln!("  isurus fuzz [--ai] [--manifest <isurus.toml>] [--no-manifest] [--iters N] [--seed <u64|0xhex|isr1_token>] [<file.isr>]");
    eprintln!("  isurus prove [--emit-smt2] [--ai] [--fn <name>] [--manifest <isurus.toml>] [--no-manifest] <file.isr>");
    eprintln!("  isurus emit-c [--debug | -g] [--hardened] <file.isr>");
    eprintln!("  isurus build [--release [--stack-trace] | --hardened | --debug | -g] [--manifest <isurus.toml>] [--no-manifest] [--allow <caps>] [--deny <caps>] [--target <triple> | --targets <a,b,c>] [--no-cache] [<file.isr>] [-o <out>]");
    eprintln!("  isurus run [--release [--stack-trace] | --hardened | --debug | -g] [--jit | --backend <auto|cranelift|c99>] [--record <trace.ytrace>] [--manifest <isurus.toml>] [--no-manifest] [--allow <caps>] [--deny <caps>] [<file.isr>]");
    eprintln!("  isurus repl [--script <file>] [--jit | --backend <auto|cranelift|c99>]");
    eprintln!("  isurus emit-c [--debug] [--hardened] <file.isr>");
    eprintln!("  isurus build [--manifest <isurus.toml>] [--no-manifest] [--allow <caps>] [--deny <caps>] [--target <triple|wgsl> | --targets <a,b,c>] [--no-cache] [<file.isr>] [-o <out>]");
    eprintln!("  isurus run [--jit | --backend <auto|cranelift|c99>] [--record <trace.ytrace>] [--manifest <isurus.toml>] [--no-manifest] [--allow <caps>] [--deny <caps>] [<file.isr>]");
    eprintln!("  isurus dev [--watch | --no-watch | --once] [--manifest <isurus.toml>] [--no-manifest] [--allow <caps>] [--deny <caps>] [--debounce-ms <N>] [--max-reloads <N>] [<file.isr>] [-- <args...>]");
    eprintln!("  isurus replay <trace.ytrace> [--manifest <isurus.toml>] [--no-manifest] [<file.isr>]");
    eprintln!("  isurus cache stats [--manifest <isurus.toml>] [--json]");
    eprintln!("  isurus cache gc [--manifest <isurus.toml>] [--max-mb <N>] [--max-age-days <N>] [--dry-run]");
    eprintln!("  isurus sbom [--format <cyclonedx|spdx>] [--manifest <isurus.toml>] [--out <file>]");
}

fn load_and_parse(path: &str) -> Result<(String, ast::Module), Vec<diag::Diagnostic>> {
    let src = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            return Err(vec![diag::Diagnostic::new(
                "E001_IO_ERROR",
                path,
                0,
                0,
                format!("failed to read file: {}", e),
            )]);
        }
    };
    let tokens = lexer::tokenize(path, &src)?;
    let module = parser::parse_module(path, &tokens)?;
    Ok((src, module))
}

fn load_and_check_with_policy_ctx(
    path: &str,
    pol: &policy::CapabilityPolicy,
    ctx: Option<&loader::LoadContext>,
) -> Result<(ast::Module, checker::TypeInfo), Vec<diag::Diagnostic>> {
    let mut module = loader::load_module_dag_with_context(path, ctx)?;
    mono::monomorphize_module(&mut module);
    let mut res = checker::check_module(path, &module);
    let mut pol_diags = policy::check_policy(path, &module, pol);
    res.diags.append(&mut pol_diags);
    if res.diags.is_empty() {
        Ok((module, res.type_info))
    } else {
        Err(res.diags)
    }
}

fn load_and_check_ctx(
    path: &str,
    ctx: Option<&loader::LoadContext>,
) -> Result<(ast::Module, checker::TypeInfo), Vec<diag::Diagnostic>> {
    load_and_check_with_policy_ctx(path, &policy::CapabilityPolicy::default(), ctx)
}

fn build_policy_header(pol: &policy::CapabilityPolicy) -> String {
    let mut pol_hdr = String::new();
    if !pol.allow_hosts.is_empty() {
        pol_hdr.push_str(&format!("#define ISURUS_POLICY_ALLOW_HOSTS \"{}\"\n", pol.allow_hosts.join(",")));
    }
    if !pol.allow_paths.is_empty() {
        pol_hdr.push_str(&format!("#define ISURUS_POLICY_ALLOW_PATHS \"{}\"\n", pol.allow_paths.join(",")));
    }
    if !pol.allow_cmds.is_empty() {
        pol_hdr.push_str(&format!("#define ISURUS_POLICY_ALLOW_CMDS \"{}\"\n", pol.allow_cmds.join(",")));
    }
    if !pol.allow_env.is_empty() {
        pol_hdr.push_str(&format!("#define ISURUS_POLICY_ALLOW_ENV \"{}\"\n", pol.allow_env.join(",")));
    }
    if !pol.ai_allow_models.is_empty() {
        pol_hdr.push_str(&format!("#define ISURUS_POLICY_AI_ALLOW_MODELS \"{}\"\n", pol.ai_allow_models.join(",")));
    }
    if pol.ai_local_only {
        pol_hdr.push_str("#define ISURUS_POLICY_AI_LOCAL_ONLY 1\n");
    }
    pol_hdr
}

#[allow(clippy::too_many_arguments)]
fn compile_to_bin(
    src_path: &str,
    out_path: &Path,
    pol: &policy::CapabilityPolicy,
    release: bool,
    hardened: bool,
    debug: bool,
    stack_trace: bool,
    target: Option<&str>,
    use_cache: bool,
    manifest_ctx: Option<(&Path, &manifest::Manifest)>,
    load_ctx: Option<&loader::LoadContext>,
) -> i32 {
    compile_to_bin_with_links(
        src_path,
        out_path,
        pol,
        release,
        hardened,
        debug,
        stack_trace,
        target,
        use_cache,
        manifest_ctx,
        load_ctx,
        &cc::NativeLinkOptions::default(),
    )
}

#[allow(clippy::too_many_arguments)]
fn compile_to_bin_with_links(
    src_path: &str,
    out_path: &Path,
    pol: &policy::CapabilityPolicy,
    release: bool,
    hardened: bool,
    debug: bool,
    stack_trace: bool,
    target: Option<&str>,
    use_cache: bool,
    manifest_ctx: Option<(&Path, &manifest::Manifest)>,
    load_ctx: Option<&loader::LoadContext>,
    cli_links: &cc::NativeLinkOptions,
) -> i32 {
    let pol_hdr = build_policy_header(pol);

    // Incremental build cache: fingerprint all inputs before loading, checking,
    // generating C, or invoking the host C compiler.
    let cache_enabled = use_cache
        && !matches!(std::env::var("ISURUS_NO_CACHE"), Ok(v) if !v.is_empty() && v != "0");
    let mut flags: Vec<String> = Vec::new();
    if release {
        flags.push("--release".to_string());
    }
    if hardened {
        flags.push("--hardened".to_string());
    }
    if debug {
        flags.push("--debug".to_string());
    }
    if stack_trace {
        flags.push("--stack-trace".to_string());
    }
    for l in &cli_links.libs {
        flags.push(format!("--link-lib={}", l));
    }
    for s in &cli_links.search_dirs {
        flags.push(format!("--link-search={}", s));
    }
    for inc in &cli_links.include_dirs {
        flags.push(format!("--include-dir={}", inc));
    }
    for cs in &cli_links.c_sources {
        flags.push(format!("--c-source={}", cs));
    }
    let fingerprint = if cache_enabled {
        cache::compute_fingerprint(
            env!("CARGO_PKG_VERSION"),
            src_path,
            out_path,
            manifest_ctx.map(|(p, _)| p),
            manifest_ctx.map(|(_, m)| m),
            &flags,
            &pol_hdr,
            target,
        )
    } else {
        None
    };
    let project_root = manifest_ctx
        .and_then(|(p, _)| p.parent().map(|d| d.to_path_buf()))
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| {
            Path::new(src_path)
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .map(|d| d.to_path_buf())
                .unwrap_or_else(|| PathBuf::from("."))
        });
    let cache_path = out_path.with_extension("isurus_hash");
    let final_out = cc::target_exe_path(out_path, target);
    if let Some(fp) = &fingerprint {
        if cache::try_hit(&project_root, fp, &final_out) {
            let _ = fs::write(&cache_path, &fp[..16]);
            eprintln!("isurus: cached build -> {}", out_path.display());
            return 0;
        }
    }

    let (module, type_info) = match load_and_check_with_policy_ctx(src_path, pol, load_ctx) {
        Ok(m) => m,
        Err(diags) => {
            for d in &diags {
                term::eprint_diag(&d);
            }
            return 1;
        }
    };

    if cache_enabled {
        cache::record_mod_cache_tree(&project_root, Path::new(src_path));
    }

    let mut c_code = codegen_c::emit_c_with_options(&module, &type_info, hardened, debug);
    if !pol_hdr.is_empty() {
        c_code = format!("{}{}", pol_hdr, c_code);
    }
    if stack_trace {
        c_code = format!("#define ISURUS_STACK_TRACE 1\n{c_code}");
    }
    let tmp_c = env::temp_dir().join(format!("isurus_build_{}.c", std::process::id()));
    if let Err(e) = fs::write(&tmp_c, &c_code) {
        eprintln!("failed to write temp C file: {}", e);
        return 1;
    }

    let opt = if debug { cc::OptLevel::Debug } else if hardened { cc::OptLevel::Hardened } else if release { cc::OptLevel::Release } else { cc::OptLevel::O1 };
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in c_code.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let opt_tag: u8 = if debug { 1 } else if hardened { 2 } else if release { 3 } else { 4 };
    hash ^= opt_tag as u64;
    hash = hash.wrapping_mul(0x100000001b3);
    if let Some(t) = target {
        for b in t.as_bytes() {
            hash ^= *b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
    }
    let hash_hex = format!("{:016x}", hash);
    let sidecar_hex = match &fingerprint {
        Some(fp) => fp[..16].to_string(),
        None => hash_hex,
    };
    if cache_enabled && out_path.exists() {
        if let Ok(prev) = fs::read_to_string(&cache_path) {
            if prev.trim() == sidecar_hex {
                let _ = fs::remove_file(&tmp_c);
                return 0;
            }
        }
    }

    let rt_obj = cc::ensure_precompiled_rt(include_str!("../runtime/isurus_rt.h"), opt, target);
    if rt_obj.is_some() {
        let user_code = c_code
            .split("#pragma clang diagnostic push")
            .nth(1)
            .unwrap_or(&c_code);
        let needs_os = user_code.contains("isurus_scope")
            || user_code.contains("isurus_tcp_")
            || user_code.contains("isurus_reactor_")
            || user_code.contains("isurus_raw_fs_")
            || user_code.contains("isurus_raw_proc_")
            || user_code.contains("isurus_signal_")
            || user_code.contains("isurus_chan_")
            || user_code.contains("isurus_cancel_")
            || user_code.contains("isurus_timer_")
            || user_code.contains("isurus_tarpit_");
        let mut hdr = String::from("#define ISURUS_RT_USE_OBJ 1\n");
        if needs_os {
            hdr.push_str("#define ISURUS_NEEDS_OS_HEADERS 1\n");
        }
        let _ = fs::write(&tmp_c, format!("{}{}", hdr, c_code));
    }

    let mut link_opts = cli_links.clone();
    // Collect #[link(...)] attributes from module and extern functions
    let mut raw_links: Vec<&ast::LinkSpec> = module.links.iter().collect();
    for f in &module.functions {
        if let Some(ref lk) = f.link {
            raw_links.push(lk);
        }
    }
    for lk in raw_links {
        if let Some(ref lib) = lk.lib {
            if let Err(d) = native_spec::validate_native_link_lib(src_path, lk.span.line, lib) {
                term::eprint_diag(&d);
                let _ = fs::remove_file(&tmp_c);
                return 1;
            }
            link_opts.push_lib(lib.clone());
        }
        if let Some(ref fw) = lk.framework {
            if let Err(d) = native_spec::validate_native_link_lib(src_path, lk.span.line, fw) {
                term::eprint_diag(&d);
                let _ = fs::remove_file(&tmp_c);
                return 1;
            }
            link_opts.push_framework(fw.clone());
        }
    }
    for lib in &cli_links.libs {
        if let Err(d) = native_spec::validate_native_link_lib(src_path, 0, lib) {
            term::eprint_diag(&d);
            let _ = fs::remove_file(&tmp_c);
            return 1;
        }
    }
    let res = if link_opts.is_empty() {
        cc::compile_c_target_with_rt(&tmp_c, out_path, opt, target, rt_obj.as_deref())
    } else {
        cc::compile_c_target_with_rt_and_links(&tmp_c, out_path, opt, target, rt_obj.as_deref(), &link_opts)
    };
    let _ = fs::remove_file(&tmp_c);

    match res {
        Ok(actual_out) => {
            let _ = fs::write(&cache_path, &sidecar_hex);
            if let Some(fp) = &fingerprint {
                cache::store_artifact(&project_root, fp, &actual_out);
            }
            0
        }
        Err(e) => {
            eprintln!("{}", e);
            1
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Backend {
    Auto,
    Cranelift,
    C99,
}

fn parse_backend(s: &str) -> Result<Backend, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(Backend::Auto),
        "cranelift" => Ok(Backend::Cranelift),
        "c99" => Ok(Backend::C99),
        other => Err(format!(
            "invalid backend '{}' (expected auto, cranelift, or c99)",
            other
        )),
    }
}

fn resolve_backend(parsed: &ParsedArgs) -> Result<Backend, String> {
    if let Some(b) = parsed.backend_opt {
        return Ok(b);
    }
    if let Ok(val) = env::var("ISURUS_BACKEND") {
        if !val.trim().is_empty() {
            return parse_backend(&val);
        }
    }
    Ok(Backend::C99)
}

fn find_isurus_cranelift() -> Option<PathBuf> {
    if let Ok(val) = env::var("ISURUS_CRANELIFT") {
        if !val.trim().is_empty() {
            let p = PathBuf::from(val.trim());
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let bin_name = if cfg!(windows) {
        "isurus-cranelift.exe"
    } else {
        "isurus-cranelift"
    };
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(bin_name);
            if sibling.is_file() {
                return Some(sibling);
            }
            // Dev checkout auto-discovery: <repo>/target/{release,debug}/isurus -> <repo>/tools/isurus-cranelift/target/{release,debug}/isurus-cranelift
            if let Some(repo_root) = dir.parent().and_then(|p| p.parent()) {
                for profile in ["release", "debug"] {
                    let dev_bin = repo_root
                        .join("tools")
                        .join("isurus-cranelift")
                        .join("target")
                        .join(profile)
                        .join(bin_name);
                    if dev_bin.is_file() {
                        return Some(dev_bin);
                    }
                }
            }
        }
    }
    if let Some(path_var) = env::var_os("PATH") {
        for dir in env::split_paths(&path_var) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

struct ParsedArgs {
    allow: Option<String>,
    deny: Option<String>,
    manifest_opt: Option<String>,
    backend_opt: Option<Backend>,
    no_manifest: bool,
    ai_mode: bool,
    release: bool,
    hardened: bool,
    debug: bool,
    out_opt: Option<String>,
    target_opt: Option<String>,
    targets_opt: Option<String>,
    auto_toolchain: bool,
    iters_opt: Option<usize>,
    seed_opt: Option<u64>,
    seeds_opt: Option<usize>,
    no_cache: bool,
    stack_trace: bool,
    locked: bool,
    workspace: bool,
    link_libs: Vec<String>,
    link_search: Vec<String>,
    include_dirs: Vec<String>,
    c_sources: Vec<String>,
    positional: Vec<String>,
    pass_args: Vec<String>,
}

fn cli_link_options(parsed: &ParsedArgs) -> cc::NativeLinkOptions {
    cc::NativeLinkOptions {
        libs: parsed.link_libs.clone(),
        frameworks: Vec::new(),
        search_dirs: parsed.link_search.clone(),
        include_dirs: parsed.include_dirs.clone(),
        c_sources: parsed.c_sources.clone(),
    }
}

fn is_unknown_flag(arg: &str) -> bool {
    arg.starts_with("--")
        || (arg.starts_with('-')
            && arg.len() >= 2
            && arg.chars().nth(1).map(|c| c.is_ascii_alphabetic()).unwrap_or(false))
}

fn parse_target_matrix(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("invalid --targets value: target list cannot be empty".to_string());
    }
    let mut targets: Vec<String> = Vec::new();
    for part in trimmed.split(',') {
        let t = part.trim();
        if t.is_empty() {
            return Err(format!(
                "invalid --targets value '{}': target list contains an empty element",
                raw
            ));
        }
        let resolved = cross::resolve_target_alias(t)?;
        cc::validate_target_triple(&resolved.triple)?;
        targets.push(resolved.triple);
    }
    targets.sort();
    targets.dedup();
    Ok(targets)
}

fn format_sha256sums(entries: &[(String, String)]) -> String {
    let mut sorted: Vec<(&str, &str)> = entries
        .iter()
        .map(|(rel_path, hex)| (rel_path.as_str(), hex.as_str()))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let mut out = String::new();
    for (rel_path, hex) in sorted {
        out.push_str(hex);
        out.push_str("  ");
        out.push_str(rel_path);
        out.push('\n');
    }
    out
}

fn write_sha256sums_atomic(out_dir: &Path, content: &str) -> Result<PathBuf, String> {
    let sums_path = out_dir.join("SHA256SUMS");
    let tmp_path = out_dir.join(format!(".SHA256SUMS.tmp.{}", std::process::id()));
    fs::write(&tmp_path, content.as_bytes()).map_err(|e| {
        format!(
            "failed to write temporary checksum file '{}': {}",
            tmp_path.display(),
            e
        )
    })?;
    if let Err(e) = fs::rename(&tmp_path, &sums_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to move checksum file to '{}': {}",
            sums_path.display(),
            e
        ));
    }
    Ok(sums_path)
}

fn parse_common_args(args: &[String]) -> ParsedArgs {
    let mut allow: Option<String> = None;
    let mut deny: Option<String> = None;
    let mut manifest_opt: Option<String> = None;
    let mut backend_opt: Option<Backend> = None;
    let mut no_manifest = false;
    let mut ai_mode = false;
    let mut release = false;
    let mut hardened = false;
    let mut debug = false;
    let mut out_opt: Option<String> = None;
    let mut target_opt: Option<String> = None;
    let mut targets_opt: Option<String> = None;
    let mut auto_toolchain = false;
    let mut iters_opt: Option<usize> = None;
    let mut seed_opt: Option<u64> = None;
    let mut seeds_opt: Option<usize> = None;
    let mut no_cache = false;
    let mut stack_trace = false;
    let mut locked = false;
    let mut workspace = false;
    let mut link_libs = Vec::new();
    let mut link_search = Vec::new();
    let mut include_dirs = Vec::new();
    let mut c_sources = Vec::new();
    let mut positional = Vec::new();
    let mut pass_args = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--" {
            pass_args.extend_from_slice(&args[i + 1..]);
            break;
        }
        match args[i].as_str() {
            "--ai" | "--json" => ai_mode = true,
            "--release" => release = true,
            "--hardened" => hardened = true,
            "--debug" | "-g" => debug = true,
            "--no-cache" => no_cache = true,
            "--stack-trace" => stack_trace = true,
            "--auto-toolchain" => auto_toolchain = true,
            "--locked" => locked = true,
            "--workspace" => workspace = true,
            "--no-manifest" => no_manifest = true,
            "--allow" if i + 1 < args.len() => {
                allow = Some(args[i + 1].clone());
                i += 1;
            }
            "--deny" if i + 1 < args.len() => {
                deny = Some(args[i + 1].clone());
                i += 1;
            }
            "--manifest" if i + 1 < args.len() => {
                manifest_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--jit" => {
                backend_opt = Some(Backend::Cranelift);
            }
            "--backend" if i + 1 < args.len() => {
                match parse_backend(&args[i + 1]) {
                    Ok(b) => backend_opt = Some(b),
                    Err(msg) => {
                        eprintln!(
                            "{}",
                            diag::Diagnostic::new("E001_IO_ERROR", "cli", 0, 0, msg).format_human()
                        );
                        exit(1);
                    }
                }
                i += 1;
            }
            s if s.starts_with("--backend=") => {
                match parse_backend(&s["--backend=".len()..]) {
                    Ok(b) => backend_opt = Some(b),
                    Err(msg) => {
                        eprintln!(
                            "{}",
                            diag::Diagnostic::new("E001_IO_ERROR", "cli", 0, 0, msg).format_human()
                        );
                        exit(1);
                    }
                }
            }
            "--target" if i + 1 < args.len() => {
                target_opt = Some(args[i + 1].clone());
                i += 1;
            }
            s if s.starts_with("--target=") => {
                target_opt = Some(s["--target=".len()..].to_string());
            }
            "--link-lib" | "-l" if i + 1 < args.len() => {
                link_libs.push(args[i + 1].clone());
                i += 1;
            }
            s if s.starts_with("--link-lib=") => {
                link_libs.push(s["--link-lib=".len()..].to_string());
            }
            "--link-search" | "-L" if i + 1 < args.len() => {
                link_search.push(args[i + 1].clone());
                i += 1;
            }
            s if s.starts_with("--link-search=") => {
                link_search.push(s["--link-search=".len()..].to_string());
            }
            "--include-dir" | "-I" if i + 1 < args.len() => {
                include_dirs.push(args[i + 1].clone());
                i += 1;
            }
            s if s.starts_with("--include-dir=") => {
                include_dirs.push(s["--include-dir=".len()..].to_string());
            }
            "--c-source" if i + 1 < args.len() => {
                c_sources.push(args[i + 1].clone());
                i += 1;
            }
            s if s.starts_with("--c-source=") => {
                c_sources.push(s["--c-source=".len()..].to_string());
            }
            "--targets" if i + 1 < args.len() => {
                targets_opt = Some(args[i + 1].clone());
                i += 1;
            }
            s if s.starts_with("--targets=") => {
                targets_opt = Some(s["--targets=".len()..].to_string());
            }
            "--iters" if i + 1 < args.len() => {
                iters_opt = args[i + 1].parse().ok();
                i += 1;
            }
            "--seed" if i + 1 < args.len() => {
                match fuzz::parse_seed_arg(&args[i + 1]) {
                    Ok(s) => seed_opt = Some(s),
                    Err(msg) => {
                        eprintln!(
                            "{}",
                            diag::Diagnostic::new("E001_IO_ERROR", "cli", 0, 0, msg)
                                .format_human()
                        );
                        exit(1);
                    }
                }
                i += 1;
            }
            s if s.starts_with("--seed=") => {
                match fuzz::parse_seed_arg(&s["--seed=".len()..]) {
                    Ok(v) => seed_opt = Some(v),
                    Err(msg) => {
                        eprintln!(
                            "{}",
                            diag::Diagnostic::new("E001_IO_ERROR", "cli", 0, 0, msg)
                                .format_human()
                        );
                        exit(1);
                    }
                }
            }
            "--seeds" if i + 1 < args.len() => {
                match args[i + 1].parse::<usize>() {
                    Ok(n) if n > 0 => seeds_opt = Some(n),
                    _ => {
                        eprintln!(
                            "{}",
                            diag::Diagnostic::new(
                                "E001_IO_ERROR",
                                "cli",
                                0,
                                0,
                                format!("invalid --seeds value '{}': expected a positive integer", args[i + 1]),
                            )
                            .format_human()
                        );
                        exit(1);
                    }
                }
                i += 1;
            }
            s if s.starts_with("--seeds=") => {
                match s["--seeds=".len()..].parse::<usize>() {
                    Ok(n) if n > 0 => seeds_opt = Some(n),
                    _ => {
                        eprintln!(
                            "{}",
                            diag::Diagnostic::new(
                                "E001_IO_ERROR",
                                "cli",
                                0,
                                0,
                                format!("invalid --seeds value '{}': expected a positive integer", &s["--seeds=".len()..]),
                            )
                            .format_human()
                        );
                        exit(1);
                    }
                }
            }
            "-o" if i + 1 < args.len() => {
                out_opt = Some(args[i + 1].clone());
                i += 1;
            }
            other if is_unknown_flag(other) => {
                eprintln!(
                    "{}",
                    diag::Diagnostic::new(
                        "E001_IO_ERROR",
                        "cli",
                        0,
                        0,
                        format!("unknown flag '{}' (use '--' before passing flags to the program)", other),
                    )
                    .format_human()
                );
                exit(1);
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }
    if target_opt.is_some() && targets_opt.is_some() {
        eprintln!(
            "{}",
            diag::Diagnostic::new(
                "E001_IO_ERROR",
                "cli",
                0,
                0,
                "cannot combine --target and --targets; pass one or the other",
            )
            .format_human()
        );
        exit(1);
    }
    ParsedArgs {
        allow,
        deny,
        manifest_opt,
        backend_opt,
        no_manifest,
        ai_mode,
        release,
        hardened,
        debug,
        out_opt,
        target_opt,
        targets_opt,
        auto_toolchain,
        iters_opt,
        seed_opt,
        seeds_opt,
        no_cache,
        stack_trace,
        locked,
        workspace,
        link_libs,
        link_search,
        include_dirs,
        c_sources,
        positional,
        pass_args,
    }
}

fn normalize_path_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Walks upward from `start_dir` looking for the nearest `isurus.toml`.
fn discover_manifest(start_dir: &Path) -> Option<PathBuf> {
    let abs = if start_dir.is_absolute() {
        start_dir.to_path_buf()
    } else if start_dir.as_os_str().is_empty() {
        env::current_dir().ok()?
    } else {
        env::current_dir().ok()?.join(start_dir)
    };
    let mut dir = normalize_path_lexical(&abs);
    loop {
        let candidate = dir.join("isurus.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
        if !dir.pop() {
            return None;
        }
    }
}

fn resolve_target_and_policy(
    parsed: &ParsedArgs,
) -> Result<(String, policy::CapabilityPolicy, Option<manifest::Manifest>), Vec<diag::Diagnostic>> {
    let manifest_path = resolve_manifest_path(parsed);

    if let Some(mp) = manifest_path {
        let m = manifest::Manifest::load(&mp).map_err(|d| vec![d])?;
        let target = if let Some(f) = parsed.positional.first() {
            f.clone()
        } else {
            m.entry_path(&mp).to_string_lossy().to_string()
        };
        let pol = m.merge_policy(parsed.allow.as_deref(), parsed.deny.as_deref());
        Ok((target, pol, Some(m)))
    } else if let Some(f) = parsed.positional.first() {
        let pol = policy::CapabilityPolicy::from_csv(parsed.allow.as_deref(), parsed.deny.as_deref());
        Ok((f.clone(), pol, None))
    } else {
        Err(vec![diag::Diagnostic::new(
            "E213_INVALID_MANIFEST",
            "isurus.toml",
            0,
            0,
            "no input file specified and no isurus.toml found in current or parent directories",
        )
        .with_patch("pass a <file.isr> argument or create a isurus.toml with 'isurus init'")])
    }
}

/// Mirrors `resolve_target_and_policy` manifest discovery so build-cache keys
/// and lockfile preflight checks can locate `isurus.toml`.
fn resolve_manifest_path(parsed: &ParsedArgs) -> Option<PathBuf> {
    if parsed.no_manifest {
        return None;
    }
    if let Some(mp) = &parsed.manifest_opt {
        return Some(PathBuf::from(mp));
    }
    if let Some(f) = parsed.positional.first() {
        let p = Path::new(f);
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            env::current_dir().ok()?.join(p)
        };
        let parent = abs.parent()?;
        discover_manifest(parent)
    } else {
        discover_manifest(&env::current_dir().ok()?)
    }
}

/// Verifies `isurus.lock` (when present, or unconditionally when `require_lock`
/// is true via `--locked`) before `isurus build` / `isurus check` and returns
/// the verified package import bindings for the module loader.
fn verify_lock_preflight(
    manifest_path: &Path,
    manifest: &manifest::Manifest,
) -> Result<loader::LoadContext, Vec<diag::Diagnostic>> {
    verify_lock_preflight_mode(manifest_path, manifest, false)
}

fn verify_lock_preflight_mode(
    manifest_path: &Path,
    manifest: &manifest::Manifest,
    require_lock: bool,
) -> Result<loader::LoadContext, Vec<diag::Diagnostic>> {
    let base = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let lock_path = base.join("isurus.lock");
    if !lock_path.exists() {
        if require_lock {
            return Err(vec![diag::Diagnostic::new(
                "E243_PKG_INVALID_LOCKFILE",
                lock_path.to_string_lossy().as_ref(),
                0,
                0,
                "isurus.lock is missing, but --locked requires a verified lockfile",
            )
            .with_patch("run `isurus lock` to generate isurus.lock")]);
        }
        return Ok(loader::LoadContext::default());
    }
    let locked = lockfile::verify_lockfile(manifest_path, manifest)?;
    Ok(loader::LoadContext::from_locked(base, manifest, &locked))
}

fn print_diags(diags: &[diag::Diagnostic], ai_mode: bool) {
    if ai_mode {
        println!("{}", diag::format_json_report(diags));
    } else {
        for d in diags {
            term::eprint_diag(&d);
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct DevFileStamp {
    modified: Option<std::time::SystemTime>,
    len: u64,
}

fn read_dev_file_stamp(path: &Path) -> Option<DevFileStamp> {
    let meta = fs::metadata(path).ok()?;
    Some(DevFileStamp {
        modified: meta.modified().ok(),
        len: meta.len(),
    })
}

struct DevContext {
    src_path: String,
    pol: policy::CapabilityPolicy,
    manifest_path: Option<PathBuf>,
    manifest_opt: Option<manifest::Manifest>,
    load_ctx: loader::LoadContext,
    project_root: PathBuf,
    bin_name: String,
}

fn resolve_dev_context(parsed: &ParsedArgs) -> Result<DevContext, i32> {
    let (src_path, pol, manifest_opt) = match resolve_target_and_policy(parsed) {
        Ok(v) => v,
        Err(diags) => {
            print_diags(&diags, parsed.ai_mode);
            return Err(1);
        }
    };
    let manifest_path = resolve_manifest_path(parsed);
    let mut load_ctx = loader::LoadContext::default();
    if let (Some(mp), Some(m)) = (manifest_path.as_deref(), manifest_opt.as_ref()) {
        match verify_lock_preflight(mp, m) {
            Ok(ctx) => load_ctx = ctx,
            Err(diags) => {
                print_diags(&diags, parsed.ai_mode);
                return Err(1);
            }
        }
    }
    let project_root = manifest_path
        .as_deref()
        .and_then(|p| p.parent())
        .filter(|d| !d.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| {
            Path::new(&src_path)
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."))
        });
    let bin_name = if let Some(ref m) = manifest_opt {
        m.name.clone()
    } else {
        Path::new(&src_path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("app")
            .to_string()
    };
    Ok(DevContext {
        src_path,
        pol,
        manifest_path,
        manifest_opt,
        load_ctx,
        project_root,
        bin_name,
    })
}

fn refresh_watched_files(
    ctx: &DevContext,
    watched: &mut std::collections::BTreeSet<PathBuf>,
) {
    for f in loader::collect_module_files(&ctx.src_path, Some(&ctx.load_ctx)) {
        watched.insert(f);
    }
    if let Some(ref mp) = ctx.manifest_path {
        watched.insert(mp.clone());
    }
    let lock_path = ctx.project_root.join("isurus.lock");
    if lock_path.is_file() {
        watched.insert(lock_path);
    }
}

fn cleanup_dev_binary(bin_path: &Path) {
    let _ = fs::remove_file(bin_path);
    let _ = fs::remove_file(bin_path.with_extension("isurus_hash"));
}

fn build_dev_generation(
    ctx: &DevContext,
    parsed: &ParsedArgs,
    dev_dir: &Path,
    gen: u64,
) -> Result<PathBuf, ()> {
    let out_base = dev_dir.join(format!("{}_gen{}", ctx.bin_name, gen));
    let bin_path = cc::exe_path(&out_base);
    let manifest_ctx = ctx
        .manifest_path
        .as_deref()
        .zip(ctx.manifest_opt.as_ref());
    let code = compile_to_bin(
        &ctx.src_path,
        &out_base,
        &ctx.pol,
        parsed.release,
        parsed.hardened,
        parsed.debug,
        parsed.stack_trace,
        None,
        !parsed.no_cache,
        manifest_ctx,
        Some(&ctx.load_ctx),
    );
    if code != 0 {
        cleanup_dev_binary(&bin_path);
        Err(())
    } else {
        Ok(bin_path)
    }
}

fn stop_dev_child(
    active_child: &mut Option<std::process::Child>,
    active_bin: &mut Option<PathBuf>,
) {
    if let Some(mut child) = active_child.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    if let Some(bin) = active_bin.take() {
        cleanup_dev_binary(&bin);
    }
}

fn cmd_dev(args: &[String]) -> i32 {
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::{Duration, Instant};

    let mut watch = true;
    let mut debounce_ms: u64 = 150;
    let mut max_reloads: Option<usize> = None;
    let mut filtered_args: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        if args[i] == "--" {
            filtered_args.extend_from_slice(&args[i..]);
            break;
        }
        match args[i].as_str() {
            "--watch" => watch = true,
            "--no-watch" | "--once" => watch = false,
            "--debounce-ms" if i + 1 < args.len() => {
                match args[i + 1].parse::<u64>() {
                    Ok(ms) => debounce_ms = ms,
                    Err(_) => {
                        eprintln!("isurus dev: invalid --debounce-ms value '{}'", args[i + 1]);
                        return 1;
                    }
                }
                i += 1;
            }
            s if s.starts_with("--debounce-ms=") => {
                let val = &s["--debounce-ms=".len()..];
                match val.parse::<u64>() {
                    Ok(ms) => debounce_ms = ms,
                    Err(_) => {
                        eprintln!("isurus dev: invalid --debounce-ms value '{}'", val);
                        return 1;
                    }
                }
            }
            "--max-reloads" if i + 1 < args.len() => {
                match args[i + 1].parse::<usize>() {
                    Ok(n) => max_reloads = Some(n),
                    Err(_) => {
                        eprintln!("isurus dev: invalid --max-reloads value '{}'", args[i + 1]);
                        return 1;
                    }
                }
                i += 1;
            }
            s if s.starts_with("--max-reloads=") => {
                let val = &s["--max-reloads=".len()..];
                match val.parse::<usize>() {
                    Ok(n) => max_reloads = Some(n),
                    Err(_) => {
                        eprintln!("isurus dev: invalid --max-reloads value '{}'", val);
                        return 1;
                    }
                }
            }
            _ => filtered_args.push(args[i].clone()),
        }
        i += 1;
    }

    let parsed = parse_common_args(&filtered_args);
    let mut ctx = match resolve_dev_context(&parsed) {
        Ok(c) => c,
        Err(code) => return code,
    };

    let dev_dir = ctx.project_root.join(".isr").join("dev");
    if let Err(e) = fs::create_dir_all(&dev_dir) {
        eprintln!(
            "isurus dev: failed to create dev build directory '{}': {}",
            dev_dir.display(),
            e
        );
        return 1;
    }

    let mut gen: u64 = 0;

    if !watch {
        let bin_path = match build_dev_generation(&ctx, &parsed, &dev_dir, gen) {
            Ok(p) => p,
            Err(()) => return 1,
        };
        let status = Command::new(&bin_path).args(&parsed.pass_args).status();
        cleanup_dev_binary(&bin_path);
        return match status {
            Ok(s) => s.code().unwrap_or(0),
            Err(e) => {
                eprintln!("isurus dev: failed to run binary: {}", e);
                1
            }
        };
    }

    let mut active_child: Option<std::process::Child> = None;
    let mut active_bin: Option<PathBuf> = None;

    match build_dev_generation(&ctx, &parsed, &dev_dir, gen) {
        Ok(bin_path) => match Command::new(&bin_path).args(&parsed.pass_args).spawn() {
            Ok(child) => {
                active_child = Some(child);
                active_bin = Some(bin_path);
            }
            Err(e) => {
                eprintln!("isurus dev: failed to start binary: {}", e);
                cleanup_dev_binary(&bin_path);
            }
        },
        Err(()) => {
            eprintln!("[isurus dev] initial build failed; watching for changes...");
        }
    }

    let mut watched: BTreeSet<PathBuf> = BTreeSet::new();
    refresh_watched_files(&ctx, &mut watched);
    let mut stamps: BTreeMap<PathBuf, Option<DevFileStamp>> = BTreeMap::new();
    for p in &watched {
        stamps.insert(p.clone(), read_dev_file_stamp(p));
    }

    let poll_ms = debounce_ms.clamp(25, 150);
    let mut pending_change: Option<(PathBuf, Instant)> = None;
    let mut reloads: usize = 0;

    loop {
        if let Some(child) = active_child.as_mut() {
            if let Ok(Some(_)) = child.try_wait() {
                active_child = None;
                if let Some(bin) = active_bin.take() {
                    cleanup_dev_binary(&bin);
                }
            }
        }

        std::thread::sleep(Duration::from_millis(poll_ms));

        for p in &watched {
            let cur = read_dev_file_stamp(p);
            let changed = stamps.get(p).map(|prev| prev != &cur).unwrap_or(true);
            if changed {
                stamps.insert(p.clone(), cur);
                pending_change = Some((p.clone(), Instant::now()));
            }
        }

        let ready = pending_change
            .as_ref()
            .map(|(_, since)| since.elapsed() >= Duration::from_millis(debounce_ms))
            .unwrap_or(false);
        if !ready {
            continue;
        }

        let (changed_path, _) = pending_change.take().unwrap();
        eprintln!(
            "[isurus dev] change detected in {}, rebuilding...",
            changed_path.display()
        );

        if let Ok(new_ctx) = resolve_dev_context(&parsed) {
            ctx = new_ctx;
        }
        refresh_watched_files(&ctx, &mut watched);
        for p in &watched {
            stamps.insert(p.clone(), read_dev_file_stamp(p));
        }

        gen += 1;
        match build_dev_generation(&ctx, &parsed, &dev_dir, gen) {
            Ok(new_bin) => {
                stop_dev_child(&mut active_child, &mut active_bin);
                match Command::new(&new_bin).args(&parsed.pass_args).spawn() {
                    Ok(child) => {
                        active_child = Some(child);
                        active_bin = Some(new_bin);
                    }
                    Err(e) => {
                        eprintln!("isurus dev: failed to restart binary: {}", e);
                        cleanup_dev_binary(&new_bin);
                    }
                }
                reloads += 1;
                if let Some(max) = max_reloads {
                    if reloads >= max {
                        if let Some(child) = active_child.as_mut() {
                            let deadline = Instant::now() + Duration::from_millis(1000);
                            while Instant::now() < deadline {
                                if let Ok(Some(_)) = child.try_wait() {
                                    active_child = None;
                                    break;
                                }
                                std::thread::sleep(Duration::from_millis(10));
                            }
                        }
                        stop_dev_child(&mut active_child, &mut active_bin);
                        return 0;
                    }
                }
            }
            Err(()) => {
                if active_child.is_some() {
                    eprintln!("[isurus dev] build failed; keeping previous process running");
                } else {
                    eprintln!("[isurus dev] build failed; watching for changes...");
                }
            }
        }
    }
}

fn cmd_init(args: &[String]) -> i32 {
    let dir = args
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let name = dir
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && *s != ".")
        .unwrap_or("isurus_app");

    let src_dir = dir.join("src");
    if let Err(e) = fs::create_dir_all(&src_dir) {
        eprintln!("failed to create directory {}: {}", src_dir.display(), e);
        return 1;
    }
    let manifest_path = dir.join("isurus.toml");
    let entry_path = src_dir.join("main.isr");
    if !manifest_path.exists() {
        if let Err(e) = fs::write(&manifest_path, manifest::Manifest::default_template(name)) {
            eprintln!("failed to write {}: {}", manifest_path.display(), e);
            return 1;
        }
    }
    if !entry_path.exists() {
        let starter = format!(
            "mod {}\n\npub fn main() uses [IO] {{\n  print(\"hello from {}\")\n}}\n",
            name.replace('-', "_"),
            name
        );
        if let Err(e) = fs::write(&entry_path, starter) {
            eprintln!("failed to write {}: {}", entry_path.display(), e);
            return 1;
        }
    }
    println!("initialized Isurus project at {}", manifest_path.display());
    0
}

fn cmd_keygen(args: &[String]) -> i32 {
    let mut out: Option<PathBuf> = None;
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" | "-o" if i + 1 < args.len() => {
                out = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--force" => force = true,
            other => {
                eprintln!("unknown argument '{}' for isurus keygen", other);
                return 2;
            }
        }
        i += 1;
    }
    let path = match out {
        Some(p) => p,
        None => match publish::default_key_path() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("{}", e);
                return 1;
            }
        },
    };
    if path.exists() && !force {
        eprintln!(
            "signing key '{}' already exists; pass --force to replace it",
            path.display()
        );
        return 1;
    }
    let (public_key, secret_key) = match mldsa_host::keygen() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("failed to generate ML-DSA-65 keypair: {}", e);
            return 1;
        }
    };
    if force {
        let _ = fs::remove_file(&path);
    }
    let key = publish::SigningKey {
        public_key,
        secret_key,
    };
    if let Err(e) = publish::write_key(&path, &key) {
        eprintln!("{}", e);
        return 1;
    }
    println!("generated ML-DSA-65 signing key: {}", path.display());
    println!("public key fingerprint: {}", publish::key_fingerprint(&key.public_key));
    0
}

fn cmd_publish(args: &[String]) -> i32 {
    let mut manifest_opt: Option<String> = None;
    let mut registry_opt: Option<String> = None;
    let mut key_opt: Option<String> = None;
    let mut git_opt: Option<String> = None;
    let mut entry_opt: Option<String> = None;
    let mut dry_run = false;
    let mut allow_dirty = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" if i + 1 < args.len() => {
                manifest_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--registry" if i + 1 < args.len() => {
                registry_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--key" if i + 1 < args.len() => {
                key_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--git" if i + 1 < args.len() => {
                git_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--entry" if i + 1 < args.len() => {
                entry_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--dry-run" => dry_run = true,
            "--allow-dirty" => allow_dirty = true,
            other => {
                eprintln!("unknown argument '{}' for isurus publish", other);
                return 2;
            }
        }
        i += 1;
    }

    let manifest_path = PathBuf::from(manifest_opt.unwrap_or_else(|| "isurus.toml".to_string()));
    let manifest = match manifest::Manifest::load(&manifest_path) {
        Ok(m) => m,
        Err(d) => {
            term::eprint_diag(&d);
            return 1;
        }
    };
    let package_dir = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    let (mut git, rev) = match publish::git_source(&package_dir, allow_dirty) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    if let Some(g) = git_opt {
        git = publish::normalize_git_url(&g);
    }
    let checksum = match publish::committed_checksum(&git, &rev) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed to checksum '{}' at {}: {}", git, rev, e);
            return 1;
        }
    };
    let dependencies = match publish::manifest_dependencies(&manifest) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{}", e);
            return 1;
        }
    };
    let entry = entry_opt.unwrap_or_else(|| manifest.entry.clone());
    let entry_path = package_dir.join(&entry);
    if entry.starts_with('/')
        || entry.contains('\\')
        || entry.contains(':')
        || entry
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        || !entry_path.is_file()
    {
        eprintln!(
            "entry '{}' must be an existing safe package-relative path",
            entry
        );
        return 1;
    }
    let mut provenance = std::collections::BTreeMap::new();
    provenance.insert("git".to_string(), git.clone());
    provenance.insert("rev".to_string(), rev.clone());
    if let Ok(wf) = env::var("GITHUB_WORKFLOW_REF") {
        if !wf.trim().is_empty() {
            provenance.insert("builder".to_string(), wf.trim().to_string());
        }
    }
    let input = publish::PublishInput {
        name: manifest.name.clone(),
        version: manifest.version.clone(),
        git,
        rev,
        entry,
        checksum,
        dependencies,
        capabilities: manifest.allow.clone(),
        provenance: Some(provenance),
    };

    let key_path = key_opt
        .map(PathBuf::from)
        .or_else(|| env::var_os("ISURUS_SIGNING_KEY").map(PathBuf::from))
        .or_else(|| publish::default_key_path().ok());
    let Some(key_path) = key_path else {
        eprintln!("could not determine a signing key path; pass --key <file>");
        return 1;
    };
    let key = match publish::load_key(&key_path) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("{}", e);
            eprintln!("run `isurus keygen` to create a signing key");
            return 1;
        }
    };
    let (record, _signature) = match publish::build_signed_record(&input, &key) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("failed to sign registry record: {}", e);
            return 1;
        }
    };

    if dry_run {
        print!("{}", record);
        return 0;
    }

    let registry_url = registry_opt.unwrap_or_else(|| registry::effective_registry_url(None));
    let registry_root = if Path::new(&registry_url).is_dir() {
        PathBuf::from(&registry_url)
    } else {
        let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        match registry::RegistryIndex::open(&cwd, &cwd, &registry_url) {
            Ok(index) => index.root,
            Err(e) => {
                eprintln!("failed to open registry '{}': {}", registry_url, e);
                return 1;
            }
        }
    };
    match publish::write_record(&registry_root, &input, &record) {
        Ok(path) => {
            println!(
                "published {} {} -> {}",
                input.name,
                input.version,
                path.display()
            );
            println!("checksum: {}", input.checksum);
            println!(
                "signature: ML-DSA-65 ({})",
                publish::key_fingerprint(&key.public_key)
            );
            println!("next: commit the record in the registry checkout and open a pull request");
            0
        }
        Err(e) => {
            eprintln!("{}", e);
            1
        }
    }
}

fn cmd_yank(args: &[String]) -> i32 {
    let mut positional: Vec<String> = Vec::new();
    let mut registry_opt: Option<String> = None;
    let mut key_opt: Option<String> = None;
    let mut reason_opt: Option<String> = None;
    let mut yanked_at_opt: Option<String> = None;
    let mut dry_run = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--registry" if i + 1 < args.len() => {
                registry_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--key" if i + 1 < args.len() => {
                key_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--reason" if i + 1 < args.len() => {
                reason_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--yanked-at" if i + 1 < args.len() => {
                yanked_at_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--dry-run" => dry_run = true,
            other if other.starts_with('-') => {
                eprintln!("unknown argument '{}' for isurus yank", other);
                return 2;
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }
    if positional.len() != 2 {
        eprintln!("usage: isurus yank <name> <version> [--registry <url-or-dir>] [--key <file>] [--reason <text>] [--dry-run]");
        return 2;
    }
    let name = positional[0].clone();
    let version = positional[1].clone();
    if !registry::is_valid_package_name(&name) {
        eprintln!("invalid package name '{}'", name);
        return 1;
    }
    if let Err(e) = version.parse::<semver::Version>() {
        eprintln!("invalid version '{}': {}", version, e);
        return 1;
    }

    let key_path = key_opt
        .map(PathBuf::from)
        .or_else(|| env::var_os("ISURUS_SIGNING_KEY").map(PathBuf::from))
        .or_else(|| publish::default_key_path().ok());
    let Some(key_path) = key_path else {
        eprintln!("could not determine a signing key path; pass --key <file>");
        return 1;
    };
    let key = match publish::load_key(&key_path) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("{}", e);
            eprintln!("run `isurus keygen` to create a signing key");
            return 1;
        }
    };

    let registry_url = registry_opt.unwrap_or_else(|| registry::effective_registry_url(None));
    let registry_root = if Path::new(&registry_url).is_dir() {
        PathBuf::from(&registry_url)
    } else {
        let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        match registry::RegistryIndex::open(&cwd, &cwd, &registry_url) {
            Ok(index) => index.root,
            Err(e) => {
                eprintln!("failed to open registry '{}': {}", registry_url, e);
                return 1;
            }
        }
    };

    let record_sha256 =
        match publish::verify_yank_target_and_hash(&registry_root, &name, &version, &key.public_key)
        {
            Ok(h) => h,
            Err(e) => {
                eprintln!("{}", e);
                return 1;
            }
        };
    let input = publish::YankInput {
        name,
        version,
        record_sha256,
        reason: reason_opt,
        yanked_at: yanked_at_opt,
    };
    let (yank_record, _sig) = match publish::build_signed_yank_record(&input, &key) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("failed to sign yank record: {}", e);
            return 1;
        }
    };
    if dry_run {
        print!("{}", yank_record);
        return 0;
    }
    match publish::write_yank_record(&registry_root, &input, &yank_record) {
        Ok(path) => {
            println!(
                "yanked {} {} -> {}",
                input.name,
                input.version,
                path.display()
            );
            println!("record_sha256: {}", input.record_sha256);
            println!(
                "signature: ML-DSA-65 ({})",
                publish::key_fingerprint(&key.public_key)
            );
            println!("next: commit the .yank file in the registry checkout and open a pull request");
            0
        }
        Err(e) => {
            eprintln!("{}", e);
            1
        }
    }
}

fn cmd_registry(args: &[String]) -> i32 {
    if args.first().map(|s| s.as_str()) == Some("sign-body") {
        let mut body_path: Option<String> = None;
        let mut key_path: Option<String> = None;
        let mut out_path: Option<String> = None;
        let mut i = 1;
        while i < args.len() {
            match args[i].as_str() {
                "--body" if i + 1 < args.len() => { body_path = Some(args[i + 1].clone()); i += 1; }
                "--key" if i + 1 < args.len() => { key_path = Some(args[i + 1].clone()); i += 1; }
                "--out" if i + 1 < args.len() => { out_path = Some(args[i + 1].clone()); i += 1; }
                other => { eprintln!("unknown argument '{}' for isurus registry sign-body", other); return 2; }
            }
            i += 1;
        }
        let Some(bp) = body_path else { eprintln!("missing --body <path>"); return 2; };
        let body = match fs::read_to_string(&bp) {
            Ok(s) => s.replace("\r\n", "\n"),
            Err(e) => { eprintln!("failed to read {}: {}", bp, e); return 1; }
        };
        let key_file = match key_path {
            Some(p) => PathBuf::from(p),
            None => match publish::default_key_path() {
                Ok(p) => p,
                Err(e) => { eprintln!("failed to resolve default key path: {}", e); return 1; }
            },
        };
        let key = match publish::load_key(&key_file) {
            Ok(k) => k,
            Err(e) => { eprintln!("failed to load signing key {}: {}", key_file.display(), e); return 1; }
        };
        let sig = match mldsa_host::sign(&key.secret_key, body.as_bytes()) {
            Ok(s) => s,
            Err(e) => { eprintln!("ML-DSA-65 sign failed: {}", e); return 1; }
        };
        match mldsa_host::verify(&key.public_key, body.as_bytes(), &sig) {
            Ok(true) => {}
            Ok(false) => { eprintln!("internal error: ML-DSA-65 self-verify failed"); return 1; }
            Err(e) => { eprintln!("ML-DSA-65 verify failed: {}", e); return 1; }
        }
        let signed = format!("{}{}", body, publish::render_signature(&key.public_key, &sig));
        if let Some(op) = out_path {
            if let Err(e) = fs::write(&op, signed.as_bytes()) {
                eprintln!("failed to write {}: {}", op, e);
                return 1;
            }
            println!("signed (ML-DSA-65): {}", op);
        } else {
            print!("{}", signed);
        }
        return 0;
    }
    if args.first().map(|s| s.as_str()) != Some("verify") {
        eprintln!("usage: isurus registry verify [--registry <url-or-dir>] [--require-signature] [--check-sources]");
        return 2;
    }
    let mut registry_opt: Option<String> = None;
    let mut require_signature = false;
    let mut check_sources = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--registry" if i + 1 < args.len() => {
                registry_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--require-signature" => require_signature = true,
            "--check-sources" => check_sources = true,
            other => {
                eprintln!("unknown argument '{}' for isurus registry verify", other);
                return 2;
            }
        }
        i += 1;
    }
    let registry_url = registry_opt.unwrap_or_else(|| registry::effective_registry_url(None));
    let registry_root = if Path::new(&registry_url).is_dir() {
        PathBuf::from(&registry_url)
    } else {
        let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        match registry::RegistryIndex::open(&cwd, &cwd, &registry_url) {
            Ok(index) => index.root,
            Err(e) => {
                eprintln!("failed to open registry '{}': {}", registry_url, e);
                return 1;
            }
        }
    };
    match publish::verify_registry(&registry_root, require_signature, check_sources) {
        Ok((checked, signed, failures)) => {
            for failure in &failures {
                eprintln!("FAIL {}", failure);
            }
            if !failures.is_empty() {
                eprintln!(
                    "registry verification failed: {} record(s) checked, {} signed, {} failure(s)",
                    checked,
                    signed,
                    failures.len()
                );
                return 1;
            }
            println!(
                "verified registry '{}': {} record(s) checked, {} signed",
                registry_root.display(),
                checked,
                signed
            );
            0
        }
        Err(e) => {
            eprintln!("{}", e);
            1
        }
    }
}

struct DoctorCheck {
    name: &'static str,
    status: &'static str,
    detail: String,
}


fn ensure_cross_target_ready(triple: &str, auto_toolchain: bool) -> Result<(cross::ResolvedTarget, cross::ToolchainPlan), String> {
    let resolved = cross::resolve_target_alias(triple)?;
    let mut plan = cross::select_cross_backend(&resolved);
    if !plan.backend.is_available() && auto_toolchain {
        let msg = cross::install_managed_zig(false)?;
        eprintln!("isurus: {}", msg);
        plan = cross::select_cross_backend(&resolved);
    }
    if let cross::ToolchainBackend::Missing(hint) = &plan.backend {
        return Err(format!(
            "cannot cross-compile for '{}' ({}): {} (or pass --auto-toolchain)",
            triple, resolved.triple, hint
        ));
    }
    Ok((resolved, plan))
}

fn cmd_targets(args: &[String]) -> i32 {
    let mut json = false;
    for a in args {
        match a.as_str() {
            "--json" => json = true,
            "list" => {}
            "--help" | "-h" => {
                println!("Usage: isurus targets [--json]");
                println!("       isurus target list [--json]");
                return 0;
            }
            other => {
                eprintln!("unknown argument '{}' for isurus targets", other);
                return 2;
            }
        }
    }
    println!("{}", cross::format_targets_table(json));
    0
}

fn cmd_toolchain(args: &[String]) -> i32 {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("status");
    let mut json = false;
    let mut dry_run = false;
    let mut target_tool: Option<&str> = None;
    for a in args.iter().skip(1) {
        match a.as_str() {
            "--json" => json = true,
            "--dry-run" => dry_run = true,
            other => target_tool = Some(other),
        }
    }
    match sub {
        "status" | "list" => {
            println!("{}", cross::format_toolchain_status(json));
            0
        }
        "install" => {
            let tool = target_tool.unwrap_or("zig");
            if !tool.eq_ignore_ascii_case("zig") {
                eprintln!("unsupported toolchain '{}'; supported managed toolchain: zig", tool);
                return 2;
            }
            match cross::install_managed_zig(dry_run) {
                Ok(msg) => {
                    println!("{}", msg);
                    0
                }
                Err(e) => {
                    eprintln!("error: {}", e);
                    1
                }
            }
        }
        "clean" => match cross::clean_managed_toolchain() {
            Ok(msg) => {
                println!("{}", msg);
                0
            }
            Err(e) => {
                eprintln!("error: {}", e);
                1
            }
        },
        "--help" | "-h" => {
            println!("Usage: isurus toolchain <status|list|install [zig]|clean> [--dry-run] [--json]");
            0
        }
        other => {
            eprintln!("unknown toolchain subcommand '{}'; expected status, list, install, or clean", other);
            2
        }
    }
}

fn cmd_doctor(args: &[String]) -> i32 {
    let mut ai_mode = false;
    let mut manifest_opt: Option<String> = None;
    let mut no_manifest = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ai" | "--json" => ai_mode = true,
            "--no-manifest" => no_manifest = true,
            "--manifest" if i + 1 < args.len() => {
                manifest_opt = Some(args[i + 1].clone());
                i += 1;
            }
            other => {
                eprintln!("unknown argument '{}' for isurus doctor", other);
                print_usage();
                return 2;
            }
        }
        i += 1;
    }

    let version = env!("CARGO_PKG_VERSION");
    let git_sha = env!("ISURUS_GIT_SHA");
    let build_date = env!("ISURUS_BUILD_DATE");
    let binary = env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    let mut checks: Vec<DoctorCheck> = Vec::new();
    checks.push(DoctorCheck {
        name: "isurus",
        status: "ok",
        detail: format!("v{} ({} {}) at {}", version, git_sha, build_date, binary),
    });

    // C99 toolchain probe routed strictly through src/cc.rs.
    let (compiler, kind) = cc::detect_compiler();
    let pid = std::process::id();
    let tmp_c = env::temp_dir().join(format!("isurus_doctor_{}.c", pid));
    let tmp_out = env::temp_dir().join(format!("isurus_doctor_{}", pid));
    let tmp_exe = cc::exe_path(&tmp_out);
    let cc_ok = match fs::write(&tmp_c, "int main(void){return 0;}\n") {
        Ok(()) => {
            let res = cc::compile_c(&tmp_c, &tmp_out, cc::OptLevel::O1);
            let _ = fs::remove_file(&tmp_c);
            match res {
                Ok(actual_out) => {
                    let _ = fs::remove_file(&actual_out);
                    let _ = fs::remove_file(&tmp_exe);
                    checks.push(DoctorCheck {
                        name: "cc",
                        status: "ok",
                        detail: format!("{} ({:?}) compiled C99 probe", compiler, kind),
                    });
                    true
                }
                Err(e) => {
                    let _ = fs::remove_file(&tmp_exe);
                    checks.push(DoctorCheck {
                        name: "cc",
                        status: "fail",
                        detail: format!("{} failed: {}", compiler, e.trim()),
                    });
                    false
                }
            }
        }
        Err(e) => {
            checks.push(DoctorCheck {
                name: "cc",
                status: "fail",
                detail: format!("failed to write C99 probe file: {}", e),
            });
            false
        }
    };

    // Manifest, lockfile, and package cache checks.
    let mut manifest_ok = true;
    let mut lock_ok = true;
    let manifest_path: Option<PathBuf> = if no_manifest {
        None
    } else if let Some(mp) = manifest_opt {
        Some(PathBuf::from(mp))
    } else {
        env::current_dir().ok().and_then(|d| discover_manifest(&d))
    };
    let manifest_json_val = match &manifest_path {
        Some(mp) => format!("\"{}\"", diag::json_escape(&mp.display().to_string())),
        None => "null".to_string(),
    };

    if no_manifest {
        checks.push(DoctorCheck {
            name: "manifest",
            status: "skip",
            detail: "skipped (--no-manifest)".to_string(),
        });
        checks.push(DoctorCheck {
            name: "lockfile",
            status: "skip",
            detail: "skipped (--no-manifest)".to_string(),
        });
        checks.push(DoctorCheck {
            name: "packages",
            status: "skip",
            detail: "skipped (--no-manifest)".to_string(),
        });
    } else if let Some(mp) = manifest_path {
        match manifest::Manifest::load(&mp) {
            Ok(m) => {
                checks.push(DoctorCheck {
                    name: "manifest",
                    status: "ok",
                    detail: format!("{} (package '{}' v{})", mp.display(), m.name, m.version),
                });
                let base = mp
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let lock_path = base.join("isurus.lock");
                if lock_path.is_file() {
                    match lockfile::verify_lockfile(&mp, &m) {
                        Ok(deps) => {
                            checks.push(DoctorCheck {
                                name: "lockfile",
                                status: "ok",
                                detail: format!(
                                    "{} verified ({} locked dep(s))",
                                    lock_path.display(),
                                    deps.len()
                                ),
                            });
                        }
                        Err(diags) => {
                            lock_ok = false;
                            let msg = diags
                                .iter()
                                .map(|d| d.message.as_str())
                                .collect::<Vec<_>>()
                                .join("; ");
                            checks.push(DoctorCheck {
                                name: "lockfile",
                                status: "fail",
                                detail: format!("{} invalid: {}", lock_path.display(), msg),
                            });
                        }
                    }
                } else if !m.dependencies.is_empty() {
                    checks.push(DoctorCheck {
                        name: "lockfile",
                        status: "warn",
                        detail: format!(
                            "{} missing ({} dependency(ies) declared; run `isurus lock`)",
                            lock_path.display(),
                            m.dependencies.len()
                        ),
                    });
                } else {
                    checks.push(DoctorCheck {
                        name: "lockfile",
                        status: "skip",
                        detail: "no isurus.lock (no dependencies declared)".to_string(),
                    });
                }

                let pkg_dir = base.join(".isr").join("packages");
                if pkg_dir.is_dir() {
                    let count = fs::read_dir(&pkg_dir)
                        .map(|rd| rd.filter_map(Result::ok).count())
                        .unwrap_or(0);
                    checks.push(DoctorCheck {
                        name: "packages",
                        status: "ok",
                        detail: format!("{} present ({} item(s))", pkg_dir.display(), count),
                    });
                } else {
                    checks.push(DoctorCheck {
                        name: "packages",
                        status: "skip",
                        detail: format!("{} not present", pkg_dir.display()),
                    });
                }
            }
            Err(d) => {
                manifest_ok = false;
                checks.push(DoctorCheck {
                    name: "manifest",
                    status: "fail",
                    detail: format!("{}: {}", mp.display(), d.message),
                });
                checks.push(DoctorCheck {
                    name: "lockfile",
                    status: "skip",
                    detail: "skipped (manifest failed to parse)".to_string(),
                });
                checks.push(DoctorCheck {
                    name: "packages",
                    status: "skip",
                    detail: "skipped (manifest failed to parse)".to_string(),
                });
            }
        }
    } else {
        checks.push(DoctorCheck {
            name: "manifest",
            status: "skip",
            detail: "no isurus.toml found in current or parent directories".to_string(),
        });
        checks.push(DoctorCheck {
            name: "lockfile",
            status: "skip",
            detail: "skipped (no manifest)".to_string(),
        });
        checks.push(DoctorCheck {
            name: "packages",
            status: "skip",
            detail: "skipped (no manifest)".to_string(),
        });
    }

    let tc = cross::ManagedToolchain::inspect();
    let cross_detail = if tc.installed {
        format!("managed zig {} ({})", tc.zig_version, tc.zig_path.display())
    } else if tc.env_override.is_some() {
        format!("ISURUS_ZIG_BIN ({})", tc.env_override.as_ref().unwrap().display())
    } else {
        "native-only (run `isurus toolchain install zig` for single-command cross-compilation)".to_string()
    };
    checks.push(DoctorCheck {
        name: "cross_toolchain",
        status: if tc.installed || tc.env_override.is_some() { "ok" } else { "warn" },
        detail: cross_detail,
    });
    let ok = cc_ok && manifest_ok && lock_ok;
    if ai_mode {
        let items: Vec<String> = checks
            .iter()
            .map(|c| {
                format!(
                    "{{\"name\":\"{}\",\"status\":\"{}\",\"detail\":\"{}\"}}",
                    diag::json_escape(c.name),
                    diag::json_escape(c.status),
                    diag::json_escape(&c.detail)
                )
            })
            .collect();
        println!(
            "{{\"ok\":{},\"version\":\"{}\",\"git_sha\":\"{}\",\"build_date\":\"{}\",\"binary\":\"{}\",\"cc_ok\":{},\"manifest\":{},\"checks\":[{}]}}",
            ok,
            diag::json_escape(version),
            diag::json_escape(git_sha),
            diag::json_escape(build_date),
            diag::json_escape(&binary),
            cc_ok,
            manifest_json_val,
            items.join(",")
        );
    } else {
        println!("isurus doctor");
        for c in &checks {
            let tag = format!("[{}]", c.status);
            println!("  {:<6} {}: {}", tag, c.name, c.detail);
        }
    }

    if ok { 0 } else { 1 }
}

fn load_caps_from_record(path_str: &str) -> Result<Vec<String>, String> {
    let path = Path::new(path_str);
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read registry record '{}': {}", path_str, e))?;
    let inferred_name = raw
        .lines()
        .find_map(|line| {
            let trimmed = line.trim();
            trimmed.strip_prefix("name = \"").and_then(|rest| rest.strip_suffix('\"'))
        })
        .map(|s| s.to_string())
        .or_else(|| {
            path.parent()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().to_string())
        })
        .unwrap_or_default();
    let rec = registry::load_record_unsigned_yank(path, &inferred_name)?;
    Ok(rec.capabilities.unwrap_or_default())
}

fn cmd_attest(args: &[String]) -> i32 {
    let mut key_opt: Option<String> = None;
    let mut out_opt: Option<String> = None;
    let mut verify_opt: Option<String> = None;
    let mut allow_unsigned = false;
    let mut ai_mode = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--key" if i + 1 < args.len() => {
                key_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--out" | "-o" if i + 1 < args.len() => {
                out_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--verify" if i + 1 < args.len() => {
                verify_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--allow-unsigned" => allow_unsigned = true,
            "--ai" => ai_mode = true,
            other if is_unknown_flag(other) => {
                eprintln!("unknown flag '{}' for isurus attest", other);
                return 2;
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    if let Some(att_path) = verify_opt {
        if positional.len() > 1 {
            eprintln!("usage: isurus attest --verify <file.attest> [<file.isr>] [--allow-unsigned] [--ai]");
            return 1;
        }
        let text = match fs::read_to_string(&att_path) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("failed to read attestation '{}': {}", att_path, e);
                return 1;
            }
        };
        let source_bytes = match positional.first() {
            Some(src_path) => match fs::read(src_path) {
                Ok(b) => Some(b),
                Err(e) => {
                    eprintln!("failed to read source '{}': {}", src_path, e);
                    return 1;
                }
            },
            None => None,
        };
        return match attest::verify_text(&text, source_bytes.as_deref(), allow_unsigned) {
            Ok(rep) => {
                if ai_mode {
                    println!("{}", rep.to_json());
                } else {
                    let sig = if rep.signed {
                        format!(
                            "ML-DSA-65 ({})",
                            rep.key_fingerprint.as_deref().unwrap_or("")
                        )
                    } else {
                        "unsigned (allowed)".to_string()
                    };
                    let src = if rep.source_checked {
                        "source digest verified"
                    } else {
                        "source digest not checked"
                    };
                    println!(
                        "attestation: ok (module {}, {}, {})",
                        rep.module, src, sig
                    );
                }
                0
            }
            Err(e) => {
                if ai_mode {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", diag::json_escape(&e));
                } else {
                    eprintln!("attestation verification failed: {}", e);
                }
                1
            }
        };
    }

    if positional.len() != 1 {
        eprintln!("usage: isurus attest <file.isr> [--key <file>] [--out <file>] [--ai]");
        eprintln!("       isurus attest --verify <file.attest> [<file.isr>] [--allow-unsigned] [--ai]");
        return 1;
    }
    let src_path = &positional[0];
    let bytes = match fs::read(src_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("failed to read source '{}': {}", src_path, e);
            return 1;
        }
    };
    let (module, _ti) = match load_and_check_with_policy_ctx(
        src_path,
        &policy::CapabilityPolicy::default(),
        None,
    ) {
        Ok(v) => v,
        Err(diags) => {
            for d in &diags {
                term::eprint_diag(&d);
            }
            return 1;
        }
    };
    let mut att = attest::build_attestation(&module, &bytes);
    let key_path = key_opt.or_else(|| env::var("ISURUS_SIGNING_KEY").ok());
    let rendered = match key_path {
        Some(kp) => {
            let key = match publish::load_key(Path::new(&kp)) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("{}", e);
                    return 1;
                }
            };
            match att.sign(&key) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("failed to sign attestation: {}", e);
                    return 1;
                }
            }
        }
        None => att.render(),
    };
    if let Some(out) = out_opt.as_ref() {
        if let Err(e) = fs::write(out, &rendered) {
            eprintln!("failed to write attestation '{}': {}", out, e);
            return 1;
        }
    }
    if ai_mode {
        println!("{}", att.to_json());
    } else if let Some(out) = out_opt.as_ref() {
        println!(
            "attested {} -> {} ({})",
            src_path,
            out,
            if att.signature.is_some() {
                "ML-DSA-65 signed"
            } else {
                "unsigned"
            }
        );
    } else {
        print!("{}", rendered);
    }
    0
}

fn cmd_cap_diff(args: &[String]) -> i32 {
    let mut old_opt: Option<String> = None;
    let mut new_opt: Option<String> = None;
    let mut old_rec_opt: Option<String> = None;
    let mut new_rec_opt: Option<String> = None;
    let mut json_mode = false;
    let mut fail_on_escalation = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--old" if i + 1 < args.len() => {
                old_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--new" if i + 1 < args.len() => {
                new_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--old-record" if i + 1 < args.len() => {
                old_rec_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--new-record" if i + 1 < args.len() => {
                new_rec_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--json" => json_mode = true,
            "--fail-on-escalation" => fail_on_escalation = true,
            other => {
                eprintln!("unknown argument '{}' for isurus cap-diff", other);
                eprintln!("usage: isurus cap-diff (--old <caps> --new <caps> | --old-record <toml> --new-record <toml>) [--json] [--fail-on-escalation]");
                return 1;
            }
        }
        i += 1;
    }

    let diff = match (old_rec_opt, new_rec_opt, old_opt, new_opt) {
        (Some(old_path), Some(new_path), None, None) => {
            let old_caps = match load_caps_from_record(&old_path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{}", e);
                    return 1;
                }
            };
            let new_caps = match load_caps_from_record(&new_path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{}", e);
                    return 1;
                }
            };
            cap_diff::diff_caps(&old_caps, &new_caps)
        }
        (None, None, Some(old_csv), Some(new_csv)) => cap_diff::diff_caps_csv(&old_csv, &new_csv),
        _ => {
            eprintln!("usage: isurus cap-diff (--old <caps> --new <caps> | --old-record <toml> --new-record <toml>) [--json] [--fail-on-escalation]");
            return 1;
        }
    };
    if json_mode {
        print!("{}", diff.render_json());
    } else {
        print!("{}", diff.render_human());
    }

    if fail_on_escalation && diff.has_escalation() {
        1
    } else {
        0
    }
}

fn resolve_pkg_manifest_path(manifest_opt: Option<&str>) -> PathBuf {
    manifest_opt
        .map(PathBuf::from)
        .or_else(|| env::current_dir().ok().and_then(|d| discover_manifest(&d)))
        .unwrap_or_else(|| PathBuf::from("isurus.toml"))
}

fn resolve_path_dep_entry(base_dir: &Path, dep_name: &str, raw_path: &str) -> String {
    let raw = Path::new(raw_path);
    let full = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base_dir.join(raw)
    };
    if !full.is_dir() {
        return raw_path.to_string();
    }
    let dep_manifest = full.join("isurus.toml");
    let chosen_rel = if dep_manifest.is_file() {
        manifest::Manifest::load(&dep_manifest)
            .ok()
            .and_then(|m| {
                let entry_p = full.join(&m.entry);
                if entry_p.is_file() {
                    Some(m.entry)
                } else {
                    None
                }
            })
    } else {
        None
    }
    .or_else(|| {
        let candidates = [
            "lib.isr".to_string(),
            format!("{}.isr", dep_name),
            "src/lib.isr".to_string(),
            "src/main.isr".to_string(),
            "main.isr".to_string(),
        ];
        candidates.into_iter().find(|c| full.join(c).is_file())
    });

    if let Some(rel) = chosen_rel {
        let base_trimmed = raw_path.trim_end_matches(['/', '\\']);
        let rel_norm = rel.replace('\\', "/");
        if base_trimmed.is_empty() || base_trimmed == "." {
            return rel_norm;
        }
        return format!("{}/{}", base_trimmed.replace('\\', "/"), rel_norm);
    }
    raw_path.to_string()
}

fn cmd_add(args: &[String]) -> i32 {
    let mut name: Option<String> = None;
    let mut path_opt: Option<String> = None;
    let mut git_opt: Option<String> = None;
    let mut tag_opt: Option<String> = None;
    let mut branch_opt: Option<String> = None;
    let mut rev_opt: Option<String> = None;
    let mut version_opt: Option<String> = None;
    let mut registry_opt: Option<String> = None;
    let mut manifest_opt: Option<String> = None;
    let mut dry_run = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--path" if i + 1 < args.len() => {
                path_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--git" if i + 1 < args.len() => {
                git_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--tag" if i + 1 < args.len() => {
                tag_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--branch" if i + 1 < args.len() => {
                branch_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--rev" if i + 1 < args.len() => {
                rev_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--version" if i + 1 < args.len() => {
                version_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--registry" if i + 1 < args.len() => {
                registry_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--manifest" if i + 1 < args.len() => {
                manifest_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--dry-run" => dry_run = true,
            other if is_unknown_flag(other) => {
                eprintln!("unknown flag '{}' for isurus add", other);
                return 2;
            }
            other if name.is_none() => name = Some(other.to_string()),
            other => {
                eprintln!("unexpected argument '{}' for isurus add", other);
                return 2;
            }
        }
        i += 1;
    }

    let Some(raw_name) = name else {
        eprintln!("usage: isurus add <name>[@<ver>] (--path <path> | --git <url> [--tag <t> | --branch <b> | --rev <r>] | --version <ver> [--registry <url-or-dir>]) [--manifest <isurus.toml>] [--dry-run]");
        return 2;
    };

    // Support `<name>@<ver>` shorthand for registry dependencies.
    let dep_name = if let Some((n, v)) = raw_name.split_once('@') {
        if n.is_empty() || v.is_empty() {
            eprintln!("invalid package specifier '{}': expected <name>@<version>", raw_name);
            return 2;
        }
        if path_opt.is_some() || git_opt.is_some() || version_opt.is_some() {
            eprintln!("cannot combine '<name>@<ver>' with --path, --git, or --version");
            return 2;
        }
        version_opt = Some(v.to_string());
        n.to_string()
    } else {
        raw_name
    };

    let mp = resolve_pkg_manifest_path(manifest_opt.as_deref());
    let base_dir = mp
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let has_path = path_opt.is_some();
    let has_git = git_opt.is_some();
    let has_git_ref = tag_opt.is_some() || branch_opt.is_some() || rev_opt.is_some();
    let has_version = version_opt.is_some();
    let has_registry = registry_opt.is_some();

    let spec = match (has_path, has_git, has_version) {
        (true, false, false) => {
            if has_git_ref || has_registry {
                eprintln!("cannot combine --path with git ref or --registry flags");
                return 2;
            }
            let resolved = resolve_path_dep_entry(base_dir, &dep_name, &path_opt.unwrap());
            manifest::DependencySpec::Path { path: resolved }
        }
        (false, true, false) => {
            if has_registry {
                eprintln!("cannot combine --git with --registry");
                return 2;
            }
            let ref_count = [&tag_opt, &branch_opt, &rev_opt]
                .iter()
                .filter(|x| x.is_some())
                .count();
            if ref_count > 1 {
                eprintln!("specify at most one of --tag, --branch, or --rev");
                return 2;
            }
            let reference = if let Some(t) = tag_opt {
                manifest::GitReference::Tag(t)
            } else if let Some(b) = branch_opt {
                manifest::GitReference::Branch(b)
            } else if let Some(r) = rev_opt {
                manifest::GitReference::Rev(r)
            } else {
                manifest::GitReference::Default
            };
            manifest::DependencySpec::Git {
                url: git_opt.unwrap(),
                reference,
            }
        }
        (false, false, true) => {
            if has_git_ref {
                eprintln!("cannot combine --version with --tag, --branch, or --rev");
                return 2;
            }
            let requirement = version_opt.unwrap();
            if let Err(e) = requirement.parse::<semver::VersionReq>() {
                eprintln!("invalid SemVer requirement '{}': {}", requirement, e);
                return 2;
            }
            manifest::DependencySpec::Registry {
                requirement,
                registry: registry_opt,
            }
        }
        _ => {
            eprintln!("specify exactly one source: --path <path>, --git <url>, or --version <ver>");
            return 2;
        }
    };

    let src = match fs::read_to_string(&mp) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to read manifest '{}': {}", mp.display(), e);
            return 1;
        }
    };
    let updated = manifest::upsert_dependency_in_toml(&src, &dep_name, &spec, None);
    let rendered = spec.to_toml_value();
    if dry_run {
        println!(
            "dry-run: would add dependency '{}' = {} to {}",
            dep_name,
            rendered,
            mp.display()
        );
        return 0;
    }
    if let Err(d) = manifest::write_manifest_atomic(&mp, &updated) {
        term::eprint_diag(&d);
        return 1;
    }
    println!(
        "added dependency '{}' = {} to {}",
        dep_name,
        rendered,
        mp.display()
    );

    if let Ok(m) = manifest::Manifest::load(&mp) {
        match lockfile::generate_lockfile(&mp, &m) {
            Ok(locked) => {
                println!(
                    "locked {} dependencies in {}",
                    locked.len(),
                    base_dir.join("isurus.lock").display()
                );
            }
            Err(diags) => {
                if matches!(spec, manifest::DependencySpec::Path { .. }) {
                    for d in &diags {
                        term::eprint_diag(&d);
                    }
                    return 1;
                }
                eprintln!(
                    "warning: updated {} but could not refresh isurus.lock ({})",
                    mp.display(),
                    diags.first().map(|d| d.message.as_str()).unwrap_or("lock failed")
                );
            }
        }
    }
    0
}

fn cmd_remove(args: &[String]) -> i32 {
    let mut name: Option<String> = None;
    let mut manifest_opt: Option<String> = None;
    let mut dry_run = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" if i + 1 < args.len() => {
                manifest_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--dry-run" => dry_run = true,
            other if is_unknown_flag(other) => {
                eprintln!("unknown flag '{}' for isurus remove", other);
                return 2;
            }
            other if name.is_none() => name = Some(other.to_string()),
            other => {
                eprintln!("unexpected argument '{}' for isurus remove", other);
                return 2;
            }
        }
        i += 1;
    }

    let Some(dep_name) = name else {
        eprintln!("usage: isurus remove <name> [--manifest <isurus.toml>] [--dry-run]");
        return 2;
    };

    let mp = resolve_pkg_manifest_path(manifest_opt.as_deref());
    let base_dir = mp
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let src = match fs::read_to_string(&mp) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to read manifest '{}': {}", mp.display(), e);
            return 1;
        }
    };
    let (updated, was_removed) = manifest::remove_dependency_from_toml(&src, &dep_name);
    if !was_removed {
        eprintln!("dependency '{}' not found in {}", dep_name, mp.display());
        return 1;
    }
    if dry_run {
        println!(
            "dry-run: would remove dependency '{}' from {}",
            dep_name,
            mp.display()
        );
        return 0;
    }
    if let Err(d) = manifest::write_manifest_atomic(&mp, &updated) {
        term::eprint_diag(&d);
        return 1;
    }
    println!("removed dependency '{}' from {}", dep_name, mp.display());

    let lock_path = base_dir.join("isurus.lock");
    if lock_path.exists() {
        if let Ok(m) = manifest::Manifest::load(&mp) {
            match lockfile::generate_lockfile(&mp, &m) {
                Ok(locked) => {
                    println!(
                        "locked {} dependencies in {}",
                        locked.len(),
                        lock_path.display()
                    );
                }
                Err(diags) => {
                    for d in &diags {
                        term::eprint_diag(&d);
                    }
                    return 1;
                }
            }
        }
    }
    0
}

fn short_rev(rev: &str) -> &str {
    if rev.len() > 7 {
        &rev[..7]
    } else {
        rev
    }
}

fn print_dep_cap_changes(changes: &[lockfile::DepCapChange]) -> bool {
    let mut has_escalation = false;
    for c in changes {
        let ver_part = match (&c.old_version, &c.new_version) {
            (Some(o), Some(n)) if o != n => format!(" {} -> {}", o, n),
            (None, Some(n)) => format!(" (new) {}", n),
            (Some(o), None) => format!(" {} -> (none)", o),
            _ => String::new(),
        };
        let rev_part = match (&c.old_rev, &c.new_rev) {
            (Some(o), Some(n)) if o != n => format!(" [{}..{}]", short_rev(o), short_rev(n)),
            (None, Some(n)) => format!(" [{}]", short_rev(n)),
            _ => String::new(),
        };
        let escalated = c.diff.has_escalation();
        if escalated {
            has_escalation = true;
        }
        println!(
            "  {}{}{}: {}",
            c.name,
            ver_part,
            rev_part,
            c.diff.render_human_compact()
        );
        if escalated {
            eprint!(
                "{}",
                c.diff.render_warning(
                    &c.name,
                    c.old_version.as_deref(),
                    c.new_version.as_deref(),
                )
            );
        }
    }
    has_escalation
}

fn cmd_update(args: &[String]) -> i32 {
    let mut manifest_opt: Option<String> = None;
    let mut no_manifest = false;
    let mut ai_mode = false;
    let mut dry_run = false;
    let mut fail_on_escalation = false;
    let mut targets: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" if i + 1 < args.len() => {
                manifest_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--no-manifest" => no_manifest = true,
            "--ai" => ai_mode = true,
            "--dry-run" => dry_run = true,
            "--fail-on-escalation" => fail_on_escalation = true,
            other if is_unknown_flag(other) => {
                eprintln!("unknown flag '{}' for isurus update", other);
                return 2;
            }
            other => {
                targets.insert(other.to_string());
            }
        }
        i += 1;
    }

    if no_manifest {
        print_diags(
            &[diag::Diagnostic::new(
                "E213_INVALID_MANIFEST",
                "isurus.toml",
                0,
                0,
                "isurus update requires a manifest, but --no-manifest was passed",
            )],
            ai_mode,
        );
        return 1;
    }

    let mp = resolve_pkg_manifest_path(manifest_opt.as_deref());
    let m = match manifest::Manifest::load(&mp) {
        Ok(m) => m,
        Err(d) => {
            print_diags(&[d], ai_mode);
            return 1;
        }
    };

    let opts = lockfile::UpdateOptions {
        update_all: targets.is_empty(),
        targets,
        dry_run: dry_run || fail_on_escalation,
    };

    let res: lockfile::LockUpdateResult =
        match lockfile::generate_lockfile_with_options(&mp, &m, &opts) {
            Ok(r) => r,
            Err(diags) => {
                print_diags(&diags, ai_mode);
                return 1;
            }
        };

    let removed_count = res
        .old_locked
        .iter()
        .filter(|old| !res.new_locked.iter().any(|n| n.name == old.name))
        .count();
    let has_escalation = if !res.cap_changes.is_empty() {
        println!("capability diff ({} changed):", res.cap_changes.len());
        print_dep_cap_changes(&res.cap_changes)
    } else {
        false
    };

    if fail_on_escalation && has_escalation {
        if dry_run {
            println!(
                "dry-run: {} -> {} dependencies ({} removed)",
                res.old_locked.len(),
                res.new_locked.len(),
                removed_count
            );
        }
        eprintln!("error: capability escalation detected (--fail-on-escalation)");
        return 1;
    }

    if fail_on_escalation && !dry_run {
        if let Some(content) = res.serialized.as_deref() {
            let lock_path = mp
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("isurus.lock");
            if let Err(d) = lockfile::write_lockfile(&lock_path, content) {
                print_diags(&[d], ai_mode);
                return 1;
            }
        }
    }

    if dry_run {
        println!(
            "dry-run: {} -> {} dependencies ({} removed)",
            res.old_locked.len(),
            res.new_locked.len(),
            removed_count
        );
    } else {
        println!(
            "updated {} -> {} dependencies in isurus.lock ({} removed)",
            res.old_locked.len(),
            res.new_locked.len(),
            removed_count
        );
    }

    0
}

fn current_iso_utc() -> String {
    let secs = env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        });
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;

    // Howard Hinnant's civil-from-days algorithm (Gregorian UTC).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", year, m, d, hour, min, sec)
}

fn render_cyclonedx_for_project(
    manifest_path: &Path,
    locked: &[lockfile::LockedDep],
) -> Result<String, String> {
    let m = manifest::Manifest::load(manifest_path).map_err(|d| d.message)?;
    let root_ref = format!("isurus-root:{}@{}", m.name, m.version);
    let mut deps_sorted: Vec<&lockfile::LockedDep> = locked.iter().collect();
    deps_sorted.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));

    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"bomFormat\": \"CycloneDX\",\n");
    out.push_str("  \"specVersion\": \"1.5\",\n");
    out.push_str("  \"version\": 1,\n");
    out.push_str("  \"metadata\": {\n");
    out.push_str("    \"component\": {\n");
    out.push_str(&format!(
        "      \"bom-ref\": \"{}\",\n      \"name\": \"{}\",\n      \"type\": \"application\",\n      \"version\": \"{}\"\n",
        diag::json_escape(&root_ref),
        diag::json_escape(&m.name),
        diag::json_escape(&m.version),
    ));
    out.push_str("    },\n");
    out.push_str(&format!(
        "    \"tools\": {{\"components\": [{{\"name\": \"isurus\", \"type\": \"application\", \"version\": \"{}\"}}]}}\n",
        diag::json_escape(env!("CARGO_PKG_VERSION")),
    ));
    out.push_str("  },\n");
    out.push_str("  \"components\": [");
    for (i, dep) in deps_sorted.iter().enumerate() {
        let ver = dep.version.as_deref().unwrap_or("0.0.0");
        let bom_ref = format!("isurus:{}@{}", dep.name, ver);
        if i > 0 {
            out.push(',');
        }
        out.push_str("\n    {\n");
        out.push_str(&format!(
            "      \"bom-ref\": \"{}\",\n      \"name\": \"{}\",\n      \"type\": \"library\",\n      \"version\": \"{}\"",
            diag::json_escape(&bom_ref),
            diag::json_escape(&dep.name),
            diag::json_escape(ver),
        ));
        if let Some(cs) = dep.checksum.as_deref().and_then(sbom_spdx::extract_sha256_hex) {
            out.push_str(&format!(
                ",\n      \"hashes\": [{{\"alg\": \"SHA-256\", \"content\": \"{}\"}}]",
                diag::json_escape(&cs)
            ));
        }
        out.push_str("\n    }");
    }
    if !deps_sorted.is_empty() {
        out.push_str("\n  ");
    }
    out.push_str("],\n");
    out.push_str("  \"dependencies\": [\n");
    out.push_str(&format!("    {{\"ref\": \"{}\"", diag::json_escape(&root_ref)));
    if !deps_sorted.is_empty() {
        let dep_refs: Vec<String> = deps_sorted
            .iter()
            .map(|d| {
                let ver = d.version.as_deref().unwrap_or("0.0.0");
                format!("\"{}\"", diag::json_escape(&format!("isurus:{}@{}", d.name, ver)))
            })
            .collect();
        out.push_str(&format!(", \"dependsOn\": [{}]", dep_refs.join(", ")));
    }
    out.push('}');
    for dep in &deps_sorted {
        let ver = dep.version.as_deref().unwrap_or("0.0.0");
        let bom_ref = format!("isurus:{}@{}", dep.name, ver);
        out.push_str(&format!(",\n    {{\"ref\": \"{}\"}}", diag::json_escape(&bom_ref)));
    }
    out.push_str("\n  ]\n}\n");
    Ok(out)
}

fn cmd_sbom(args: &[String]) -> i32 {
    let mut format = "cyclonedx".to_string();
    let mut manifest_opt: Option<String> = None;
    let mut out_opt: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" if i + 1 < args.len() => {
                format = args[i + 1].to_ascii_lowercase();
                i += 1;
            }
            s if s.starts_with("--format=") => {
                format = s["--format=".len()..].to_ascii_lowercase();
            }
            "--manifest" if i + 1 < args.len() => {
                manifest_opt = Some(args[i + 1].clone());
                i += 1;
            }
            "--out" | "-o" if i + 1 < args.len() => {
                out_opt = Some(args[i + 1].clone());
                i += 1;
            }
            other if is_unknown_flag(other) => {
                eprintln!("unknown flag '{}' for isurus sbom", other);
                return 2;
            }
            other => {
                eprintln!("unexpected argument '{}' for isurus sbom", other);
                return 2;
            }
        }
        i += 1;
    }

    let mp = resolve_pkg_manifest_path(manifest_opt.as_deref());
    let lock_path = mp
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("isurus.lock");
    let locked = if lock_path.is_file() {
        let content = match fs::read_to_string(&lock_path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("error: failed to read '{}': {}", lock_path.display(), e);
                return 1;
            }
        };
        match lockfile::parse_lockfile(&lock_path, &content) {
            Ok(deps) => deps,
            Err(diags) => {
                for d in &diags {
                    term::eprint_diag(&d);
                }
                return 1;
            }
        }
    } else {
        Vec::new()
    };

    let rendered = match format.as_str() {
        "spdx" | "spdx-json" | "spdx-2.3" => {
            let created = current_iso_utc();
            match sbom_spdx::build_spdx_for_project(&mp, &created, &locked) {
                Ok(doc) => doc.render_json(),
                Err(msg) => {
                    eprintln!("error: {}", msg);
                    return 1;
                }
            }
        }
        "cyclonedx" | "cdx" | "cyclonedx-json" => {
            match render_cyclonedx_for_project(&mp, &locked) {
                Ok(json) => json,
                Err(msg) => {
                    eprintln!("error: {}", msg);
                    return 1;
                }
            }
        }
        other => {
            eprintln!("error: unsupported SBOM format '{}' (expected 'cyclonedx' or 'spdx')", other);
            return 2;
        }
    };

    if let Some(out_path) = out_opt {
        if let Err(e) = fs::write(&out_path, &rendered) {
            eprintln!("error: failed to write '{}': {}", out_path, e);
            return 1;
        }
    } else {
        print!("{}", rendered);
    }
    0
}

fn collect_isr_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory {}: {}", dir.display(), e))?;
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read directory entry: {}", e))?;
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if name.starts_with('.') {
                continue;
            }
        }
        paths.push(path);
    }
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_isr_files_recursive(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("isr") {
            out.push(path);
        }
    }
    Ok(())
}

// Inside `match cmd.as_str()`:

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        exit(1);
    }

    match args[1].as_str() {
        "--version" | "-V" => {
            println!(
                "isurus {} ({} {})",
                env!("CARGO_PKG_VERSION"),
                env!("ISURUS_GIT_SHA"),
                env!("ISURUS_BUILD_DATE")
            );
        }
        "sbom" => {
            exit(cmd_sbom(&args[2..]));
        }
        "cap-diff" => {
            exit(cmd_cap_diff(&args[2..]));
        }
        "attest" => {
            exit(cmd_attest(&args[2..]));
        }
        "repl" => {
            exit(cmd_repl(&args[2..]));
        }
        "doctor" => {
            exit(cmd_doctor(&args[2..]));
        }
        "targets" | "target" => {
            exit(cmd_targets(&args[2..]));
        }
        "toolchain" => {
            exit(cmd_toolchain(&args[2..]));
        }
        "--help" | "-h" => {
            print_usage();
        }
        "mcp" => {
            mcp::run_mcp_server();
            return;
        }
        "context" => {
            if args.len() < 3 {
                print_usage();
                exit(1);
            }
            let path = &args[2];
            let target = args.get(3).map(|s| s.as_str());
            match load_and_parse(path) {
                Ok((_, m)) => print!("{}", audit::render_context_pack(&m, target)),
                Err(diags) => {
                    for d in &diags {
                        term::eprint_diag(&d);
                    }
                    exit(1);
                }
            }
        }
        "prove" => {
            let mut emit_smt2 = false;
            let mut ieee754 = false;
            let mut assume_finite = false;
            let mut ai_mode = false;
            let mut no_manifest = false;
            let mut fn_opt: Option<String> = None;
            let mut file_opt: Option<String> = None;
            let mut manifest_opt: Option<String> = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--emit-smt2" => emit_smt2 = true,
                    "--ieee754" | "--fp" => ieee754 = true,
                    "--assume-finite" => assume_finite = true,
                    "--ai" => ai_mode = true,
                    "--no-manifest" => no_manifest = true,
                    "--fn" => {
                        if i + 1 < args.len() {
                            fn_opt = Some(args[i + 1].clone());
                            i += 1;
                        }
                    }
                    "--manifest" => {
                        if i + 1 < args.len() {
                            manifest_opt = Some(args[i + 1].clone());
                            i += 1;
                        }
                    }
                    other => file_opt = Some(other.to_string()),
                }
                i += 1;
            }
            let Some(path) = file_opt else {
                print_usage();
                exit(1);
            };
            let resolved_manifest = if no_manifest {
                None
            } else if let Some(mp) = manifest_opt {
                Some(PathBuf::from(mp))
            } else {
                let p = Path::new(&path);
                let abs = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    env::current_dir()
                        .unwrap_or_else(|_| PathBuf::from("."))
                        .join(p)
                };
                abs.parent().and_then(discover_manifest)
            };
            let load_ctx = match resolved_manifest {
                Some(mp) => {
                    let m = match manifest::Manifest::load(&mp) {
                        Ok(m) => m,
                        Err(d) => {
                            term::eprint_diag(&d);
                            exit(1);
                        }
                    };
                    match verify_lock_preflight(&mp, &m) {
                        Ok(ctx) => Some(ctx),
                        Err(diags) => {
                            for d in &diags {
                                term::eprint_diag(&d);
                            }
                            exit(1);
                        }
                    }
                }
                None => None,
            };
            let (m, _) = match load_and_check_ctx(&path, load_ctx.as_ref()) {
                Ok(v) => v,
                Err(diags) => {
                    for d in &diags {
                        term::eprint_diag(&d);
                    }
                    exit(1);
                }
            };
            let opts = prove::ProveOptions {
                ieee754,
                assume_finite,
            };
            let results = prove::prove_module_with_options(&m, fn_opt.as_deref(), emit_smt2, opts);
            if emit_smt2 {
                for r in &results {
                    if !r.smt2.is_empty() {
                        print!("{}", r.smt2);
                    }
                }
            } else if ai_mode {
                println!("{}", prove::render_prove_json(&results));
            } else {
                for r in &results {
                    println!("[{}] {}: {}", r.status.to_uppercase(), r.fn_name, r.detail);
                }
            }
            if results.iter().any(|r| r.status == "counterexample") {
                exit(1);
            }
        }
        "lsp" => {
            lsp::run_lsp_server();
            return;
        }
        "lock" => {
            let check_only = args[2..].iter().any(|a| a == "--check" || a == "--verify");
            let filtered: Vec<String> = args[2..]
                .iter()
                .filter(|a| *a != "--check" && *a != "--verify")
                .cloned()
                .collect();
            let parsed = parse_common_args(&filtered);
            let mp = if parsed.no_manifest {
                print_diags(
                    &[diag::Diagnostic::new(
                        "E213_INVALID_MANIFEST",
                        "isurus.toml",
                        0,
                        0,
                        "isurus lock requires a manifest, but --no-manifest was passed",
                    )],
                    parsed.ai_mode,
                );
                exit(1);
            } else {
                parsed
                    .manifest_opt
                    .map(PathBuf::from)
                    .or_else(|| env::current_dir().ok().and_then(|d| discover_manifest(&d)))
                    .unwrap_or_else(|| PathBuf::from("isurus.toml"))
            };
            let m = match manifest::Manifest::load(&mp) {
                Ok(m) => m,
                Err(d) => {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&[d]));
                    } else {
                        term::eprint_diag(&d);
                    }
                    exit(1);
                }
            };
            let result = if check_only {
                lockfile::verify_lockfile(&mp, &m)
            } else {
                lockfile::generate_lockfile(&mp, &m)
            };
            match result {
                Ok(deps) => {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&[]));
                    } else if check_only {
                        println!("verified {} locked dependencies in isurus.lock", deps.len());
                    } else {
                        println!("locked {} dependencies in isurus.lock", deps.len());
                    }
                }
                Err(diags) => {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&diags));
                    } else {
                        for d in &diags {
                            term::eprint_diag(&d);
                        }
                    }
                    exit(1);
                }
            }
        }
        "fetch" => {
            let parsed = parse_common_args(&args[2..]);
            let mp = if parsed.no_manifest {
                print_diags(
                    &[diag::Diagnostic::new(
                        "E213_INVALID_MANIFEST",
                        "isurus.toml",
                        0,
                        0,
                        "isurus fetch requires a manifest, but --no-manifest was passed",
                    )],
                    parsed.ai_mode,
                );
                exit(1);
            } else {
                parsed
                    .manifest_opt
                    .map(PathBuf::from)
                    .or_else(|| env::current_dir().ok().and_then(|d| discover_manifest(&d)))
                    .unwrap_or_else(|| PathBuf::from("isurus.toml"))
            };
            let m = match manifest::Manifest::load(&mp) {
                Ok(m) => m,
                Err(d) => {
                    print_diags(&[d], parsed.ai_mode);
                    exit(1);
                }
            };
            match lockfile::fetch_locked(&mp, &m) {
                Ok(deps) => {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&[]));
                    } else {
                        println!("fetched and verified {} locked dependencies", deps.len());
                    }
                }
                Err(diags) => {
                    print_diags(&diags, parsed.ai_mode);
                    exit(1);
                }
            }
        }
        "add" => {
            exit(cmd_add(&args[2..]));
        }
        "remove" => {
            exit(cmd_remove(&args[2..]));
        }
        "update" => {
            exit(cmd_update(&args[2..]));
        }
        "init" => {
            exit(cmd_init(&args[2..]));
        }
        "keygen" => {
            exit(cmd_keygen(&args[2..]));
        }
        "publish" => {
            exit(cmd_publish(&args[2..]));
        }
        "yank" => {
            exit(cmd_yank(&args[2..]));
        }
        "registry" => {
            exit(cmd_registry(&args[2..]));
        }
        "fmt" => {
            use std::io::Read as _;

            let mut check_only = false;
            let mut show_diff = false;
            let mut to_stdout = false;
            let mut from_stdin = false;
            let mut config_path: Option<PathBuf> = None;
            let mut inputs: Vec<PathBuf> = Vec::new();

            let mut i = 2;
            while i < args.len() {
                let arg = args[i].as_str();
                match arg {
                    "--check" => {
                        check_only = true;
                        i += 1;
                    }
                    "--diff" => {
                        show_diff = true;
                        i += 1;
                    }
                    "--stdout" => {
                        to_stdout = true;
                        i += 1;
                    }
                    "--stdin" => {
                        from_stdin = true;
                        i += 1;
                    }
                    "--config" => {
                        if i + 1 >= args.len() {
                            eprintln!("missing path after --config");
                            exit(1);
                        }
                        config_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    _ if arg.starts_with("--config=") => {
                        config_path = Some(PathBuf::from(&arg["--config=".len()..]));
                        i += 1;
                    }
                    _ if arg.starts_with('-') => {
                        eprintln!("unknown flag for isurus fmt: {}", arg);
                        exit(1);
                    }
                    other => {
                        inputs.push(PathBuf::from(other));
                        i += 1;
                    }
                }
            }

            let explicit_cfg: Option<fmt::FmtConfig> = if let Some(ref cfg_file) = config_path {
                match fs::read_to_string(cfg_file) {
                    Ok(text) => Some(fmt::FmtConfig::from_toml(&text)),
                    Err(e) => {
                        eprintln!("failed to read config {}: {}", cfg_file.display(), e);
                        exit(1);
                    }
                }
            } else {
                None
            };

            if from_stdin {
                let mut src = String::new();
                if let Err(e) = std::io::stdin().read_to_string(&mut src) {
                    eprintln!("failed to read stdin: {}", e);
                    exit(1);
                }
                let cfg = match &explicit_cfg {
                    Some(c) => c.clone(),
                    None => {
                        let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                        fmt::FmtConfig::discover(&cwd)
                    }
                };
                let (tokens, _) = match lexer::tokenize_with_comments("<stdin>", &src) {
                    Ok(toks) => toks,
                    Err(e) => {
                        eprintln!("not formatted: <stdin>: {:?}", e);
                        exit(1);
                    }
                };
                let module = match parser::parse_module("<stdin>", &tokens) {
                    Ok(m) => m,
                    Err(e) => {
                        eprintln!("not formatted: <stdin>: {:?}", e);
                        exit(1);
                    }
                };
                let formatted = match fmt::format_source_with_config(&src, &module, &cfg) {
                    Ok(text) => text,
                    Err(reason) => {
                        eprintln!("not formatted: <stdin>: {}", reason);
                        exit(1);
                    }
                };
                let changed = src.replace("\r\n", "\n") != formatted;
                if show_diff && changed {
                    print!("{}", fmt::unified_diff("<stdin>", &src, &formatted));
                }
                if check_only {
                    if changed {
                        eprintln!("unformatted: <stdin>");
                        exit(1);
                    }
                } else if !show_diff || to_stdout {
                    print!("{}", formatted);
                }
                exit(0);
            }

            if inputs.is_empty() {
                print_usage();
                exit(1);
            }

            let files = match fmt::collect_isr_files(&inputs) {
                Ok(list) => list,
                Err(reason) => {
                    eprintln!("fmt error: {}", reason);
                    exit(1);
                }
            };

            let mut had_error = false;
            let mut had_unformatted = false;

            for file_path in &files {
                let path_str = file_path.to_string_lossy();
                let cfg = match &explicit_cfg {
                    Some(c) => c.clone(),
                    None => fmt::FmtConfig::discover(file_path),
                };
                match load_and_parse(&path_str) {
                    Ok((src, module)) => {
                        let formatted =
                            match fmt::format_source_with_config(&src, &module, &cfg) {
                                Ok(text) => text,
                                Err(reason) => {
                                    eprintln!("not formatted: {}: {}", path_str, reason);
                                    had_error = true;
                                    continue;
                                }
                            };
                        let changed = src.replace("\r\n", "\n") != formatted;
                        if show_diff && changed {
                            print!("{}", fmt::unified_diff(&path_str, &src, &formatted));
                        }
                        if check_only {
                            if changed {
                                eprintln!("unformatted: {}", path_str);
                                had_unformatted = true;
                            } else if !show_diff {
                                println!("formatted: {}", path_str);
                            }
                        } else if to_stdout {
                            print!("{}", formatted);
                        } else if show_diff {
                            if changed {
                                had_unformatted = true;
                            }
                        } else if changed {
                            if let Err(e) = fs::write(file_path, &formatted) {
                                eprintln!("failed to write {}: {}", path_str, e);
                                had_error = true;
                            } else {
                                println!("formatted: {}", path_str);
                            }
                        } else {
                            println!("formatted: {}", path_str);
                        }
                    }
                    Err(diags) => {
                        for d in &diags {
                            term::eprint_diag(&d);
                        }
                        had_error = true;
                    }
                }
            }

            if had_error || (check_only && had_unformatted) {
                exit(1);
            }
        }
        "doc" => {
            let mut target: Option<String> = None;
            let mut out_path: Option<String> = None;
            let mut out_dir: Option<String> = None;
            let mut format_opt: Option<doc::DocFormat> = None;
            let mut title_opt: Option<String> = None;
            let mut include_private = false;

            let mut i = 2;
            while i < args.len() {
                let arg = args[i].as_str();
                if arg == "--out" || arg == "-o" {
                    if i + 1 >= args.len() {
                        eprintln!("missing path after {}", arg);
                        exit(1);
                    }
                    out_path = Some(args[i + 1].clone());
                    i += 2;
                } else if let Some(val) = arg.strip_prefix("--out=") {
                    out_path = Some(val.to_string());
                    i += 1;
                } else if arg == "--out-dir" {
                    if i + 1 >= args.len() {
                        eprintln!("missing directory after --out-dir");
                        exit(1);
                    }
                    out_dir = Some(args[i + 1].clone());
                    i += 2;
                } else if let Some(val) = arg.strip_prefix("--out-dir=") {
                    out_dir = Some(val.to_string());
                    i += 1;
                } else if arg == "--format" || arg == "-f" {
                    if i + 1 >= args.len() {
                        eprintln!("missing format after {}", arg);
                        exit(1);
                    }
                    match doc::DocFormat::parse_str(&args[i + 1]) {
                        Some(fmt) => format_opt = Some(fmt),
                        None => {
                            eprintln!(
                                "invalid doc format '{}' (expected html, md, or json)",
                                args[i + 1]
                            );
                            exit(1);
                        }
                    }
                    i += 2;
                } else if let Some(val) = arg.strip_prefix("--format=") {
                    match doc::DocFormat::parse_str(val) {
                        Some(fmt) => format_opt = Some(fmt),
                        None => {
                            eprintln!(
                                "invalid doc format '{}' (expected html, md, or json)",
                                val
                            );
                            exit(1);
                        }
                    }
                    i += 1;
                } else if arg == "--title" {
                    if i + 1 >= args.len() {
                        eprintln!("missing title after --title");
                        exit(1);
                    }
                    title_opt = Some(args[i + 1].clone());
                    i += 2;
                } else if let Some(val) = arg.strip_prefix("--title=") {
                    title_opt = Some(val.to_string());
                    i += 1;
                } else if arg == "--include-private" {
                    include_private = true;
                    i += 1;
                } else if arg.starts_with('-') {
                    eprintln!("unknown flag for isurus doc: {}", arg);
                    exit(1);
                } else {
                    target = Some(arg.to_string());
                    i += 1;
                }
            }

            let Some(target_path_str) = target else {
                print_usage();
                exit(1);
            };
            let target_path = Path::new(&target_path_str);
            let is_dir = target_path.is_dir();

            let format = format_opt.unwrap_or_else(|| {
                if out_dir.is_some() || is_dir {
                    doc::DocFormat::Html
                } else {
                    doc::DocFormat::Markdown
                }
            });

            if is_dir {
                let mut isr_files = Vec::new();
                if let Err(e) = collect_isr_files_recursive(target_path, &mut isr_files) {
                    eprintln!("{}", e);
                    exit(1);
                }
                if isr_files.is_empty() {
                    eprintln!("no .isr files found in {}", target_path.display());
                    exit(1);
                }

                let mut loaded: Vec<(String, ast::Module)> = Vec::new();
                for file_path in &isr_files {
                    let p = file_path.to_string_lossy().to_string();
                    match load_and_parse(&p) {
                        Ok((src, module)) => loaded.push((src, module)),
                        Err(diags) => {
                            for d in &diags {
                                term::eprint_diag(&d);
                            }
                            exit(1);
                        }
                    }
                }

                let title = title_opt.unwrap_or_else(|| {
                    target_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("Isurus Docs")
                        .to_string()
                });

                match format {
                    doc::DocFormat::Html => {
                        let dest = out_dir.unwrap_or_else(|| "docs".to_string());
                        let refs: Vec<(&ast::Module, &str)> = loaded
                            .iter()
                            .map(|(src, m)| (m, src.as_str()))
                            .collect();
                        match doc::generate_html_site_with_options(
                            &refs,
                            Path::new(&dest),
                            &title,
                            include_private,
                        ) {
                            Ok(files) => {
                                println!(
                                    "wrote HTML doc site ({} files) to {}",
                                    files.len(),
                                    dest
                                );
                            }
                            Err(e) => {
                                eprintln!("{}", e);
                                exit(1);
                            }
                        }
                    }
                    doc::DocFormat::Json => {
                        let mut parts = Vec::new();
                        for (src, m) in &loaded {
                            parts.push(doc::generate_json_with_options(m, src, include_private));
                        }
                        let combined = format!("[{}]", parts.join(","));
                        if let Some(out) = out_path {
                            if let Err(e) = fs::write(&out, &combined) {
                                eprintln!("failed to write {}: {}", out, e);
                                exit(1);
                            }
                            println!("wrote docs: {}", out);
                        } else if let Some(dir) = out_dir {
                            if let Err(e) = fs::create_dir_all(&dir) {
                                eprintln!("failed to create {}: {}", dir, e);
                                exit(1);
                            }
                            let dest = Path::new(&dir).join("docs.json");
                            if let Err(e) = fs::write(&dest, &combined) {
                                eprintln!("failed to write {}: {}", dest.display(), e);
                                exit(1);
                            }
                            println!("wrote docs: {}", dest.display());
                        } else {
                            println!("{}", combined);
                        }
                    }
                    doc::DocFormat::Markdown => {
                        let mut combined = String::new();
                        for (idx, (src, m)) in loaded.iter().enumerate() {
                            if idx > 0 {
                                combined.push_str("\n---\n\n");
                            }
                            combined.push_str(&doc::generate_markdown_with_options(
                                m,
                                src,
                                include_private,
                            ));
                        }
                        if let Some(out) = out_path {
                            if let Err(e) = fs::write(&out, &combined) {
                                eprintln!("failed to write {}: {}", out, e);
                                exit(1);
                            }
                            println!("wrote docs: {}", out);
                        } else if let Some(dir) = out_dir {
                            if let Err(e) = fs::create_dir_all(&dir) {
                                eprintln!("failed to create {}: {}", dir, e);
                                exit(1);
                            }
                            let dest = Path::new(&dir).join("README.md");
                            if let Err(e) = fs::write(&dest, &combined) {
                                eprintln!("failed to write {}: {}", dest.display(), e);
                                exit(1);
                            }
                            println!("wrote docs: {}", dest.display());
                        } else {
                            print!("{}", combined);
                        }
                    }
                }
            } else {
                match load_and_parse(&target_path_str) {
                    Ok((src, module)) => match format {
                        doc::DocFormat::Markdown => {
                            let markdown = doc::generate_markdown_with_options(
                                &module,
                                &src,
                                include_private,
                            );
                            if let Some(out) = out_path {
                                if let Err(e) = fs::write(&out, &markdown) {
                                    eprintln!("failed to write {}: {}", out, e);
                                    exit(1);
                                }
                                println!("wrote docs: {}", out);
                            } else if let Some(dir) = out_dir {
                                if let Err(e) = fs::create_dir_all(&dir) {
                                    eprintln!("failed to create {}: {}", dir, e);
                                    exit(1);
                                }
                                let dest = Path::new(&dir).join(format!("{}.md", module.name));
                                if let Err(e) = fs::write(&dest, &markdown) {
                                    eprintln!("failed to write {}: {}", dest.display(), e);
                                    exit(1);
                                }
                                println!("wrote docs: {}", dest.display());
                            } else {
                                print!("{}", markdown);
                            }
                        }
                        doc::DocFormat::Json => {
                            let json =
                                doc::generate_json_with_options(&module, &src, include_private);
                            if let Some(out) = out_path {
                                if let Err(e) = fs::write(&out, &json) {
                                    eprintln!("failed to write {}: {}", out, e);
                                    exit(1);
                                }
                                println!("wrote docs: {}", out);
                            } else if let Some(dir) = out_dir {
                                if let Err(e) = fs::create_dir_all(&dir) {
                                    eprintln!("failed to create {}: {}", dir, e);
                                    exit(1);
                                }
                                let dest = Path::new(&dir).join(format!("{}.json", module.name));
                                if let Err(e) = fs::write(&dest, &json) {
                                    eprintln!("failed to write {}: {}", dest.display(), e);
                                    exit(1);
                                }
                                println!("wrote docs: {}", dest.display());
                            } else {
                                println!("{}", json);
                            }
                        }
                        doc::DocFormat::Html => {
                            if let Some(dir) = out_dir {
                                let title = title_opt.unwrap_or_else(|| module.name.clone());
                                match doc::generate_html_site_with_options(
                                    &[(&module, src.as_str())],
                                    Path::new(&dir),
                                    &title,
                                    include_private,
                                ) {
                                    Ok(files) => {
                                        println!(
                                            "wrote HTML doc site ({} files) to {}",
                                            files.len(),
                                            dir
                                        );
                                    }
                                    Err(e) => {
                                        eprintln!("{}", e);
                                        exit(1);
                                    }
                                }
                            } else {
                                let html = doc::generate_html_single_with_options(
                                    &module,
                                    &src,
                                    include_private,
                                );
                                if let Some(out) = out_path {
                                    if let Err(e) = fs::write(&out, &html) {
                                        eprintln!("failed to write {}: {}", out, e);
                                        exit(1);
                                    }
                                    println!("wrote docs: {}", out);
                                } else {
                                    print!("{}", html);
                                }
                            }
                        }
                    },
                    Err(diags) => {
                        for d in &diags {
                            term::eprint_diag(&d);
                        }
                        exit(1);
                    }
                }
            }
        }
        "bench" => {
            let mut cfg = bench::BenchConfig::default();
            let mut inputs: Vec<PathBuf> = Vec::new();

            let mut i = 2;
            while i < args.len() {
                let arg = args[i].as_str();
                match arg {
                    "--json" => {
                        cfg.json_output = true;
                        i += 1;
                    }
                    "--filter" => {
                        if i + 1 >= args.len() {
                            eprintln!("missing value after --filter");
                            exit(1);
                        }
                        cfg.filter = Some(args[i + 1].clone());
                        i += 2;
                    }
                    _ if arg.starts_with("--filter=") => {
                        cfg.filter = Some(arg["--filter=".len()..].to_string());
                        i += 1;
                    }
                    "--warmup" => {
                        if i + 1 >= args.len() {
                            eprintln!("missing value after --warmup");
                            exit(1);
                        }
                        cfg.warmup_iters = args[i + 1].parse::<u64>().unwrap_or_else(|_| {
                            eprintln!("invalid --warmup value: {}", args[i + 1]);
                            exit(1);
                        });
                        i += 2;
                    }
                    _ if arg.starts_with("--warmup=") => {
                        let v = &arg["--warmup=".len()..];
                        cfg.warmup_iters = v.parse::<u64>().unwrap_or_else(|_| {
                            eprintln!("invalid --warmup value: {}", v);
                            exit(1);
                        });
                        i += 1;
                    }
                    "--samples" => {
                        if i + 1 >= args.len() {
                            eprintln!("missing value after --samples");
                            exit(1);
                        }
                        cfg.samples = args[i + 1].parse::<usize>().unwrap_or_else(|_| {
                            eprintln!("invalid --samples value: {}", args[i + 1]);
                            exit(1);
                        });
                        i += 2;
                    }
                    _ if arg.starts_with("--samples=") => {
                        let v = &arg["--samples=".len()..];
                        cfg.samples = v.parse::<usize>().unwrap_or_else(|_| {
                            eprintln!("invalid --samples value: {}", v);
                            exit(1);
                        });
                        i += 1;
                    }
                    "--min-time-ms" => {
                        if i + 1 >= args.len() {
                            eprintln!("missing value after --min-time-ms");
                            exit(1);
                        }
                        cfg.min_time_ms = args[i + 1].parse::<u64>().unwrap_or_else(|_| {
                            eprintln!("invalid --min-time-ms value: {}", args[i + 1]);
                            exit(1);
                        });
                        i += 2;
                    }
                    _ if arg.starts_with("--min-time-ms=") => {
                        let v = &arg["--min-time-ms=".len()..];
                        cfg.min_time_ms = v.parse::<u64>().unwrap_or_else(|_| {
                            eprintln!("invalid --min-time-ms value: {}", v);
                            exit(1);
                        });
                        i += 1;
                    }
                    "--save-baseline" => {
                        if i + 1 >= args.len() {
                            eprintln!("missing path after --save-baseline");
                            exit(1);
                        }
                        cfg.save_baseline = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    _ if arg.starts_with("--save-baseline=") => {
                        cfg.save_baseline =
                            Some(PathBuf::from(&arg["--save-baseline=".len()..]));
                        i += 1;
                    }
                    "--compare" | "--compare-baseline" => {
                        if i + 1 >= args.len() {
                            eprintln!("missing path after {}", arg);
                            exit(1);
                        }
                        cfg.compare_baseline = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    _ if arg.starts_with("--compare=") => {
                        cfg.compare_baseline = Some(PathBuf::from(&arg["--compare=".len()..]));
                        i += 1;
                    }
                    _ if arg.starts_with("--compare-baseline=") => {
                        cfg.compare_baseline =
                            Some(PathBuf::from(&arg["--compare-baseline=".len()..]));
                        i += 1;
                    }
                    "--fail-on-regression-pct" => {
                        if i + 1 >= args.len() {
                            eprintln!("missing value after --fail-on-regression-pct");
                            exit(1);
                        }
                        cfg.fail_on_regression_pct =
                            Some(args[i + 1].parse::<f64>().unwrap_or_else(|_| {
                                eprintln!(
                                    "invalid --fail-on-regression-pct value: {}",
                                    args[i + 1]
                                );
                                exit(1);
                            }));
                        i += 2;
                    }
                    _ if arg.starts_with("--fail-on-regression-pct=") => {
                        let v = &arg["--fail-on-regression-pct=".len()..];
                        cfg.fail_on_regression_pct = Some(v.parse::<f64>().unwrap_or_else(|_| {
                            eprintln!("invalid --fail-on-regression-pct value: {}", v);
                            exit(1);
                        }));
                        i += 1;
                    }
                    _ if arg.starts_with('-') => {
                        eprintln!("unknown flag for isurus bench: {}", arg);
                        exit(1);
                    }
                    other => {
                        inputs.push(PathBuf::from(other));
                        i += 1;
                    }
                }
            }

            if inputs.is_empty() {
                inputs.push(PathBuf::from("."));
            }

            let files = match fmt::collect_isr_files(&inputs) {
                Ok(list) => list,
                Err(reason) => {
                    eprintln!("bench error: {}", reason);
                    exit(1);
                }
            };

            let mut agg = bench::BaselineReport {
                version: 1,
                benchmarks: Vec::new(),
            };
            let mut had_error = false;

            for file_path in &files {
                let path_str = file_path.to_string_lossy().to_string();
                match load_and_check_ctx(&path_str, None) {
                    Ok((module, ti)) => {
                        if bench::discover_benchmarks(&module).is_empty() {
                            continue;
                        }
                        match bench::run_benchmarks(&module, &ti, &cfg) {
                            Ok(report) => agg.benchmarks.extend(report.benchmarks),
                            Err(err) => {
                                eprintln!("bench failed for {}: {}", path_str, err);
                                had_error = true;
                            }
                        }
                    }
                    Err(diags) => {
                        for d in &diags {
                            term::eprint_diag(&d);
                        }
                        had_error = true;
                    }
                }
            }

            if cfg.json_output {
                println!("{}", agg.to_json());
            } else {
                print!("{}", agg.format_table());
            }

            if let Some(ref save_path) = cfg.save_baseline {
                if let Err(e) = fs::write(save_path, agg.to_json()) {
                    eprintln!(
                        "failed to save baseline {}: {}",
                        save_path.display(),
                        e
                    );
                    exit(1);
                }
                if !cfg.json_output {
                    println!("saved baseline: {}", save_path.display());
                }
            }

            let mut regressed = false;
            if let Some(ref cmp_path) = cfg.compare_baseline {
                match fs::read_to_string(cmp_path)
                    .map_err(|e| format!("failed to read baseline {}: {}", cmp_path.display(), e))
                    .and_then(|txt| bench::BaselineReport::from_json(&txt))
                {
                    Ok(baseline) => {
                        let threshold = cfg.fail_on_regression_pct.unwrap_or(0.0);
                        let deltas =
                            bench::compare_with_baseline_threshold(&agg, &baseline, threshold);
                        if !cfg.json_output {
                            print!("\n{}", bench::format_deltas(&deltas));
                        }
                        if cfg.fail_on_regression_pct.is_some()
                            && deltas.iter().any(|d| d.regressed)
                        {
                            regressed = true;
                        }
                    }
                    Err(err) => {
                        eprintln!("{}", err);
                        exit(1);
                    }
                }
            }

            if had_error || regressed {
                exit(1);
            }
        }
        "dap" => {
            exit(dap::run_dap_stdio());
        }
        "check" => {
            let parsed = parse_common_args(&args[2..]);
            if parsed.workspace {
                let root_manifest = if let Some(mp) = &parsed.manifest_opt {
                    PathBuf::from(mp)
                } else {
                    match env::current_dir().ok().and_then(|d| discover_manifest(&d)) {
                        Some(p) => p,
                        None => {
                            let d = diag::Diagnostic::new(
                                "E213_INVALID_MANIFEST",
                                "isurus.toml",
                                0,
                                0,
                                "no root isurus.toml found in current or parent directories for --workspace",
                            );
                            print_diags(&[d], parsed.ai_mode);
                            exit(1);
                        }
                    }
                };
                let root_str = root_manifest.to_string_lossy().to_string();
                let src = match fs::read_to_string(&root_manifest) {
                    Ok(s) => s,
                    Err(e) => {
                        let d = diag::Diagnostic::new(
                            "E001_IO_ERROR",
                            &root_str,
                            0,
                            0,
                            format!("failed to read workspace manifest: {}", e),
                        );
                        print_diags(&[d], parsed.ai_mode);
                        exit(1);
                    }
                };
                let ws_cfg = match workspace::parse_workspace_section(&root_str, &src) {
                    Ok(Some(cfg)) => cfg,
                    Ok(None) => {
                        let d = diag::Diagnostic::new(
                            "E213_INVALID_MANIFEST",
                            &root_str,
                            0,
                            0,
                            "no [workspace] section found in root manifest",
                        );
                        print_diags(&[d], parsed.ai_mode);
                        exit(1);
                    }
                    Err(d) => {
                        print_diags(&[d], parsed.ai_mode);
                        exit(1);
                    }
                };
                let ws_root = root_manifest
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let members = match workspace::resolve_workspace_members(ws_root, &ws_cfg) {
                    Ok(m) => m,
                    Err(d) => {
                        print_diags(&[d], parsed.ai_mode);
                        exit(1);
                    }
                };
                let mut passed = 0usize;
                let mut failed = 0usize;
                let mut all_diags: Vec<diag::Diagnostic> = Vec::new();
                for member_dir in &members {
                    let member_manifest = member_dir.join("isurus.toml");
                    let member_rel = member_dir
                        .strip_prefix(ws_root)
                        .unwrap_or(member_dir)
                        .to_string_lossy()
                        .replace('\\', "/");
                    let m = match manifest::Manifest::load(&member_manifest) {
                        Ok(m) => m,
                        Err(d) => {
                            failed += 1;
                            if parsed.ai_mode {
                                all_diags.push(d);
                            } else {
                                term::eprint_diag(&d);
                            }
                            continue;
                        }
                    };
                    let load_ctx = match verify_lock_preflight(&member_manifest, &m) {
                        Ok(ctx) => ctx,
                        Err(diags) => {
                            failed += 1;
                            if parsed.ai_mode {
                                all_diags.extend(diags);
                            } else {
                                for d in &diags {
                                    term::eprint_diag(&d);
                                }
                            }
                            continue;
                        }
                    };
                    let entry = m.entry_path(&member_manifest).to_string_lossy().to_string();
                    let pol = m.merge_policy(parsed.allow.as_deref(), parsed.deny.as_deref());
                    match load_and_check_with_policy_ctx(&entry, &pol, Some(&load_ctx)) {
                        Ok(_) => {
                            passed += 1;
                            if !parsed.ai_mode {
                                println!("ok: {} ({})", member_rel, entry);
                            }
                        }
                        Err(diags) => {
                            failed += 1;
                            if parsed.ai_mode {
                                all_diags.extend(diags);
                            } else {
                                eprintln!("fail: {} ({})", member_rel, entry);
                                for d in &diags {
                                    term::eprint_diag(&d);
                                }
                            }
                        }
                    }
                }
                if parsed.ai_mode {
                    println!("{}", diag::format_json_report(&all_diags));
                } else {
                    println!(
                        "workspace check: {} passed, {} failed ({} total)",
                        passed,
                        failed,
                        members.len()
                    );
                }
                if failed > 0 {
                    exit(1);
                }
                return;
            }
            let (path, pol, manifest_opt) = match resolve_target_and_policy(&parsed) {
                Ok(v) => v,
                Err(diags) => {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&diags));
                    } else {
                        for d in &diags {
                            term::eprint_diag(&d);
                        }
                    }
                    exit(1);
                }
            };
            let mut load_ctx = loader::LoadContext::default();
            if let (Some(mp), Some(m)) = (resolve_manifest_path(&parsed), manifest_opt.as_ref()) {
                match verify_lock_preflight_mode(&mp, m, parsed.locked) {
                    Ok(ctx) => load_ctx = ctx,
                    Err(diags) => {
                        print_diags(&diags, parsed.ai_mode);
                        exit(1);
                    }
                }
            }
            let project_root = manifest_opt
                .as_ref()
                .and_then(|_| resolve_manifest_path(&parsed))
                .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                .filter(|d| !d.as_os_str().is_empty())
                .unwrap_or_else(|| {
                    Path::new(&path)
                        .parent()
                        .filter(|d| !d.as_os_str().is_empty())
                        .map(|d| d.to_path_buf())
                        .unwrap_or_else(|| PathBuf::from("."))
                });
            let cache_enabled = !parsed.no_cache
                && !matches!(std::env::var("ISURUS_NO_CACHE"), Ok(v) if !v.is_empty() && v != "0");
            let check_cache_key = if cache_enabled {
                if let Ok(tree) = pkg::collect_module_tree(Path::new(&path)) {
                    let pol_hdr = build_policy_header(&pol);
                    let mut root_hash = String::new();
                    let mut dep_ifaces = Vec::new();
                    for (k, bytes) in &tree {
                        let s = String::from_utf8_lossy(bytes);
                        let sh = cache::compute_module_source_hash(k, &s);
                        let mod_hash = cache::compute_mod_cache_hash(&s);
                        let need_meta = !cache::mod_meta_path(&project_root, &mod_hash).is_file();
                        if root_hash.is_empty() {
                            root_hash = sh;
                            if need_meta {
                                if let Ok(toks) = lexer::tokenize(k, &s) {
                                    if let Ok(m) = parser::parse_module(k, &toks) {
                                        let _ = cache::store_mod_cache_meta(&project_root, &mod_hash, &m);
                                    }
                                }
                            }
                        } else if let Some((cached_m, ih)) = cache::get_cached_ast(&sh) {
                            if need_meta {
                                let _ = cache::store_mod_cache_meta(&project_root, &mod_hash, &cached_m);
                            }
                            dep_ifaces.push(ih);
                        } else if let Ok(toks) = lexer::tokenize(k, &s) {
                            if let Ok(m) = parser::parse_module(k, &toks) {
                                if need_meta {
                                    let _ = cache::store_mod_cache_meta(&project_root, &mod_hash, &m);
                                }
                                let ih = cache::put_cached_ast(Some(&project_root), &sh, &m);
                                dep_ifaces.push(ih);
                            } else {
                                dep_ifaces.push(sh);
                            }
                        } else {
                            dep_ifaces.push(sh);
                        }
                    }
                    Some(cache::compute_module_check_key(&root_hash, &dep_ifaces, &pol_hdr))
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(ref ck) = check_cache_key {
                if cache::try_hit_module_check(&project_root, ck) {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&[]));
                    } else {
                        println!("ok: {} (cached)", path);
                    }
                    return;
                }
            }
            match load_and_check_with_policy_ctx(&path, &pol, Some(&load_ctx)) {
                Ok(_) => {
                    if let Some(ref ck) = check_cache_key {
                        cache::store_module_check(&project_root, ck, true);
                    }
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&[]));
                    } else {
                        println!("ok: {}", path);
                    }
                }
                Err(diags) => {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&diags));
                    } else {
                        for d in &diags {
                            term::eprint_diag(&d);
                        }
                    }
                    exit(1);
                }
            }
        }
        "audit" => {
            let mut diff_mode = false;
            let mut sarif_mode = false;
            let mut autonomy_gate = false;
            let mut rest = Vec::new();
            for arg in &args[2..] {
                if arg == "--diff" {
                    diff_mode = true;
                } else if arg == "--sarif" {
                    sarif_mode = true;
                } else if arg == "--autonomy-gate" {
                    autonomy_gate = true;
                } else {
                    rest.push(arg.clone());
                }
            }
            let parsed = parse_common_args(&rest);
            if diff_mode {
                if parsed.positional.len() < 2 {
                    print_usage();
                    exit(1);
                }
                let (_, old_m) = match load_and_parse(&parsed.positional[0]) {
                    Ok(v) => v,
                    Err(diags) => {
                        for d in &diags {
                            term::eprint_diag(&d);
                        }
                        exit(1);
                    }
                };
                let (_, new_m) = match load_and_parse(&parsed.positional[1]) {
                    Ok(v) => v,
                    Err(diags) => {
                        for d in &diags {
                            term::eprint_diag(&d);
                        }
                        exit(1);
                    }
                };
                let diff = audit::diff_modules(&old_m, &new_m);
                if autonomy_gate {
                    println!("{}", audit::render_autonomy_gate_json(&diff));
                    if !audit::is_autonomy_safe(&diff) {
                        exit(2);
                    }
                } else if parsed.ai_mode {
                    println!("{}", audit::render_diff_json(&diff));
                } else {
                    print!("{}", audit::render_diff_human(&diff));
                }
            } else {
                let (path, pol, manifest_opt) = match resolve_target_and_policy(&parsed) {
                    Ok(v) => v,
                    Err(diags) => {
                        for d in &diags {
                            term::eprint_diag(&d);
                        }
                        exit(1);
                    }
                };
                let mut load_ctx = loader::LoadContext::default();
                if let (Some(mp), Some(m)) =
                    (resolve_manifest_path(&parsed), manifest_opt.as_ref())
                {
                    match verify_lock_preflight(&mp, m) {
                        Ok(ctx) => load_ctx = ctx,
                        Err(diags) => {
                            print_diags(&diags, parsed.ai_mode);
                            exit(1);
                        }
                    }
                }
                let yank_warns = match resolve_manifest_path(&parsed) {
                    Some(mp) => audit::yanked_lock_warnings(&mp),
                    None => Vec::new(),
                };
                if sarif_mode {
                    match load_and_check_with_policy_ctx(&path, &pol, Some(&load_ctx)) {
                        Ok((m, _)) => {
                            println!("{}", audit::render_sarif(&path, &m, &yank_warns));
                        }
                        Err(mut all_diags) => {
                            all_diags.extend(yank_warns);
                            let m = load_and_parse(&path)
                                .map(|(_, m)| m)
                                .unwrap_or_else(|_| ast::Module {
                                    consts: Vec::new(),
                                    const_exports: Default::default(),
                                    const_pins: Default::default(),
                                    name: String::new(),
                                    imports: Vec::new(),
                                    opaque_types: Vec::new(),
                                    links: Vec::new(),
                                    structs: Vec::new(),
                                    enums: Vec::new(),
                                    traits: Vec::new(),
                                    impls: Vec::new(),
                                    functions: Vec::new(),
                                });
                            println!("{}", audit::render_sarif(&path, &m, &all_diags));
                            exit(1);
                        }
                    }
                } else if parsed.ai_mode {
                    match load_and_check_with_policy_ctx(&path, &pol, Some(&load_ctx)) {
                        Ok((m, _)) => {
                            println!("{}", audit::render_audit_json(&m, &yank_warns));
                        }
                        Err(mut all_diags) => {
                            all_diags.extend(yank_warns);
                            let m = load_and_parse(&path)
                                .map(|(_, m)| m)
                                .unwrap_or_else(|_| ast::Module {
                                    consts: Vec::new(),
                                    const_exports: Default::default(),
                                    const_pins: Default::default(),
                                    name: String::new(),
                                    imports: Vec::new(),
                                    opaque_types: Vec::new(),
                                    links: Vec::new(),
                                    structs: Vec::new(),
                                    enums: Vec::new(),
                                    traits: Vec::new(),
                                    impls: Vec::new(),
                                    functions: Vec::new(),
                                });
                            println!("{}", audit::render_audit_json(&m, &all_diags));
                            exit(1);
                        }
                    }
                } else {
                    match load_and_check_with_policy_ctx(&path, &pol, Some(&load_ctx)) {
                        Ok((m, _)) => {
                            print!("{}", audit::render_audit(&m));
                            for w in &yank_warns {
                                term::eprint_diag(w);
                            }
                        }
                        Err(diags) => {
                            for d in &diags {
                                term::eprint_diag(&d);
                            }
                            for w in &yank_warns {
                                term::eprint_diag(w);
                            }
                            exit(1);
                        }
                    }
                }
            }
        }
        "test" => {
            let parsed = parse_common_args(&args[2..]);
            if parsed.workspace {
                let root_manifest = if let Some(mp) = &parsed.manifest_opt {
                    PathBuf::from(mp)
                } else {
                    match env::current_dir().ok().and_then(|d| discover_manifest(&d)) {
                        Some(p) => p,
                        None => {
                            let d = diag::Diagnostic::new(
                                "E213_INVALID_MANIFEST",
                                "isurus.toml",
                                0,
                                0,
                                "no root isurus.toml found in current or parent directories for --workspace",
                            );
                            print_diags(&[d], parsed.ai_mode);
                            exit(1);
                        }
                    }
                };
                let root_str = root_manifest.to_string_lossy().to_string();
                let src = match fs::read_to_string(&root_manifest) {
                    Ok(s) => s,
                    Err(e) => {
                        let d = diag::Diagnostic::new(
                            "E001_IO_ERROR",
                            &root_str,
                            0,
                            0,
                            format!("failed to read workspace manifest: {}", e),
                        );
                        print_diags(&[d], parsed.ai_mode);
                        exit(1);
                    }
                };
                let ws_cfg = match workspace::parse_workspace_section(&root_str, &src) {
                    Ok(Some(cfg)) => cfg,
                    Ok(None) => {
                        let d = diag::Diagnostic::new(
                            "E213_INVALID_MANIFEST",
                            &root_str,
                            0,
                            0,
                            "no [workspace] section found in root manifest",
                        );
                        print_diags(&[d], parsed.ai_mode);
                        exit(1);
                    }
                    Err(d) => {
                        print_diags(&[d], parsed.ai_mode);
                        exit(1);
                    }
                };
                let ws_root = root_manifest
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let members = match workspace::resolve_workspace_members(ws_root, &ws_cfg) {
                    Ok(m) => m,
                    Err(d) => {
                        print_diags(&[d], parsed.ai_mode);
                        exit(1);
                    }
                };
                let seeds = parsed.seeds_opt.unwrap_or(tester::DEFAULT_PROPERTY_SEEDS);
                let seed = parsed.seed_opt.unwrap_or(fuzz::DEFAULT_FUZZ_SEED);
                let mut passed = 0usize;
                let mut failed = 0usize;
                let mut all_diags: Vec<diag::Diagnostic> = Vec::new();
                let mut agg_all = tester::TestReport {
                    ok: true,
                    passed: 0,
                    failed: 0,
                    cases: Vec::new(),
                };
                for member_dir in &members {
                    let member_manifest = member_dir.join("isurus.toml");
                    let member_rel = member_dir
                        .strip_prefix(ws_root)
                        .unwrap_or(member_dir)
                        .to_string_lossy()
                        .replace('\\', "/");
                    let m = match manifest::Manifest::load(&member_manifest) {
                        Ok(m) => m,
                        Err(d) => {
                            failed += 1;
                            agg_all.ok = false;
                            if parsed.ai_mode {
                                all_diags.push(d);
                            } else {
                                eprintln!("fail: {}", member_rel);
                                term::eprint_diag(&d);
                            }
                            continue;
                        }
                    };
                    let load_ctx = match verify_lock_preflight(&member_manifest, &m) {
                        Ok(ctx) => ctx,
                        Err(diags) => {
                            failed += 1;
                            agg_all.ok = false;
                            if parsed.ai_mode {
                                all_diags.extend(diags);
                            } else {
                                eprintln!("fail: {}", member_rel);
                                for d in &diags {
                                    term::eprint_diag(&d);
                                }
                            }
                            continue;
                        }
                    };
                    let entry = m.entry_path(&member_manifest).to_string_lossy().to_string();
                    let pol = m.merge_policy(parsed.allow.as_deref(), parsed.deny.as_deref());
                    let entry_norm = normalize_path_lexical(Path::new(&entry));
                    let mut targets = vec![entry.clone()];
                    let mut extra: Vec<PathBuf> = Vec::new();
                    if let Ok(entries) = fs::read_dir(member_dir) {
                        for dir_entry in entries.flatten() {
                            let p = dir_entry.path();
                            if !p.is_file() {
                                continue;
                            }
                            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                                continue;
                            };
                            if name.starts_with("test_")
                                && name.ends_with(".isr")
                                && normalize_path_lexical(&p) != entry_norm
                            {
                                extra.push(p);
                            }
                        }
                    }
                    extra.sort();
                    targets.extend(extra.into_iter().map(|p| p.to_string_lossy().to_string()));

                    let mut member_ok = true;
                    let mut member_report = tester::TestReport {
                        ok: true,
                        passed: 0,
                        failed: 0,
                        cases: Vec::new(),
                    };
                    let mut member_diags: Vec<diag::Diagnostic> = Vec::new();
                    let mut runner_err: Option<String> = None;
                    for target in &targets {
                        match load_and_check_with_policy_ctx(target, &pol, Some(&load_ctx)) {
                            Ok((module, ti)) => {
                                match tester::run_tests_with_options(&module, &ti, seeds, seed) {
                                    Ok(report) => {
                                        member_ok &= report.ok;
                                        member_report.ok &= report.ok;
                                        member_report.passed += report.passed;
                                        member_report.failed += report.failed;
                                        member_report.cases.extend(report.cases);
                                    }
                                    Err(e) => {
                                        member_ok = false;
                                        runner_err = Some(e);
                                        break;
                                    }
                                }
                            }
                            Err(diags) => {
                                member_ok = false;
                                member_diags.extend(diags);
                                break;
                            }
                        }
                    }
                    agg_all.ok &= member_ok;
                    agg_all.passed += member_report.passed;
                    agg_all.failed += member_report.failed;
                    agg_all.cases.extend(member_report.cases.clone());
                    if member_ok {
                        passed += 1;
                        if !parsed.ai_mode {
                            println!(
                                "ok: {} ({} passed, {} failed)",
                                member_rel, member_report.passed, member_report.failed
                            );
                        }
                    } else {
                        failed += 1;
                        if parsed.ai_mode {
                            all_diags.extend(member_diags);
                        } else {
                            eprintln!(
                                "fail: {} ({} passed, {} failed)",
                                member_rel, member_report.passed, member_report.failed
                            );
                            if !member_report.cases.is_empty() {
                                eprint!("{}", member_report.format_human());
                            }
                            for d in &member_diags {
                                term::eprint_diag(&d);
                            }
                            if let Some(err) = runner_err {
                                eprintln!("{}", err);
                            }
                        }
                    }
                }
                if parsed.ai_mode {
                    if !all_diags.is_empty() {
                        println!("{}", diag::format_json_report(&all_diags));
                    } else {
                        println!("{}", agg_all.to_json());
                    }
                } else {
                    println!(
                        "workspace test: {} passed, {} failed ({} total)",
                        passed,
                        failed,
                        members.len()
                    );
                }
                if failed > 0 {
                    exit(1);
                }
                return;
            }
            let (path, pol, manifest_opt) = match resolve_target_and_policy(&parsed) {
                Ok(v) => v,
                Err(diags) => {
                    print_diags(&diags, parsed.ai_mode);
                    exit(1);
                }
            };
            let manifest_path = resolve_manifest_path(&parsed);
            let mut load_ctx = loader::LoadContext::default();
            if let (Some(mp), Some(m)) = (manifest_path.as_ref(), manifest_opt.as_ref()) {
                match verify_lock_preflight(mp, m) {
                    Ok(ctx) => load_ctx = ctx,
                    Err(diags) => {
                        print_diags(&diags, parsed.ai_mode);
                        exit(1);
                    }
                }
            }
            let mut targets = vec![path.clone()];
            if parsed.positional.is_empty() {
                if let Some(mp) = manifest_path.as_ref() {
                    let base = mp
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."));
                    let entry_norm = normalize_path_lexical(Path::new(&path));
                    let mut extra: Vec<PathBuf> = Vec::new();
                    if let Ok(entries) = fs::read_dir(base) {
                        for entry in entries.flatten() {
                            let p = entry.path();
                            if !p.is_file() {
                                continue;
                            }
                            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                                continue;
                            };
                            if name.starts_with("test_") && name.ends_with(".isr") {
                                if normalize_path_lexical(&p) != entry_norm {
                                    extra.push(p);
                                }
                            }
                        }
                    }
                    extra.sort();
                    targets.extend(extra.into_iter().map(|p| p.to_string_lossy().to_string()));
                }
            }
            let mut agg = tester::TestReport {
                ok: true,
                passed: 0,
                failed: 0,
                cases: Vec::new(),
            };
            for target in &targets {
                match load_and_check_with_policy_ctx(target, &pol, Some(&load_ctx)) {
                    Ok((m, ti)) => match tester::run_tests_with_options(
                        &m,
                        &ti,
                        parsed.seeds_opt.unwrap_or(tester::DEFAULT_PROPERTY_SEEDS),
                        parsed.seed_opt.unwrap_or(fuzz::DEFAULT_FUZZ_SEED),
                    ) {
                        Ok(report) => {
                            agg.ok &= report.ok;
                            agg.passed += report.passed;
                            agg.failed += report.failed;
                            agg.cases.extend(report.cases);
                        }
                        Err(e) => {
                            eprintln!("{}", e);
                            exit(1);
                        }
                    },
                    Err(diags) => {
                        if parsed.ai_mode {
                            println!("{}", diag::format_json_report(&diags));
                        } else {
                            for d in &diags {
                                term::eprint_diag(&d);
                            }
                        }
                        exit(1);
                    }
                }
            }
            if parsed.ai_mode {
                println!("{}", agg.to_json());
            } else {
                print!("{}", agg.format_human());
                term::print_test_bar(agg.passed, agg.cases.len());
            }
            if !agg.ok {
                exit(1);
            }
        }
        "fuzz" => {
            let parsed = parse_common_args(&args[2..]);
            let (path, pol, manifest_opt) = match resolve_target_and_policy(&parsed) {
                Ok(v) => v,
                Err(diags) => {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&diags));
                    } else {
                        for d in &diags {
                            term::eprint_diag(&d);
                        }
                    }
                    exit(1);
                }
            };
            let iters = parsed
                .iters_opt
                .or_else(|| manifest_opt.as_ref().and_then(|m| m.fuzz_iters))
                .unwrap_or(500);
            let mut load_ctx = loader::LoadContext::default();
            if let (Some(mp), Some(m)) = (resolve_manifest_path(&parsed), manifest_opt.as_ref()) {
                match verify_lock_preflight(&mp, m) {
                    Ok(ctx) => load_ctx = ctx,
                    Err(diags) => {
                        print_diags(&diags, parsed.ai_mode);
                        exit(1);
                    }
                }
            }
            match load_and_check_with_policy_ctx(&path, &pol, Some(&load_ctx)) {
                Ok((m, ti)) => match fuzz::run_fuzz_with_seed(
                    &m,
                    &ti,
                    iters,
                    parsed.seed_opt.unwrap_or(fuzz::DEFAULT_FUZZ_SEED),
                ) {
                    Ok(report) => {
                        if parsed.ai_mode {
                            println!("{}", report.to_json());
                        } else {
                            print!("{}", report.format_human());
                        }
                        if !report.ok {
                            exit(1);
                        }
                    }
                    Err(e) => {
                        eprintln!("{}", e);
                        exit(1);
                    }
                },
                Err(diags) => {
                    if parsed.ai_mode {
                        println!("{}", diag::format_json_report(&diags));
                    } else {
                        for d in &diags {
                            term::eprint_diag(&d);
                        }
                    }
                    exit(1);
                }
            }
        }
        "emit-c" => {
            if args.len() < 3 {
                print_usage();
                exit(1);
            }
            let mut hardened = false;
            let mut debug = false;
            let mut path_opt: Option<&str> = None;
            let mut after_double_dash = false;
            for a in &args[2..] {
                if !after_double_dash && a == "--" {
                    after_double_dash = true;
                    continue;
                }
                if !after_double_dash {
                    if a == "--hardened" {
                        hardened = true;
                        continue;
                    } else if a == "--debug" || a == "-g" {
                        debug = true;
                        continue;
                    } else if is_unknown_flag(a) {
                        eprintln!(
                            "{}",
                            diag::Diagnostic::new(
                                "E001_IO_ERROR",
                                "cli",
                                0,
                                0,
                                format!("unknown flag '{}'", a),
                            )
                            .format_human()
                        );
                        exit(1);
                    }
                }
                if path_opt.is_none() {
                    path_opt = Some(a.as_str());
                }
            }
            let path = match path_opt {
                Some(p) => p,
                None => {
                    print_usage();
                    exit(1);
                }
            };
            let mut load_ctx = loader::LoadContext::default();
            if Path::new("isurus.lock").exists() && Path::new("isurus.toml").exists() {
                let mp = PathBuf::from("isurus.toml");
                if let Ok(m) = manifest::Manifest::load(&mp) {
                    match verify_lock_preflight(&mp, &m) {
                        Ok(ctx) => load_ctx = ctx,
                        Err(diags) => {
                            print_diags(&diags, false);
                            exit(1);
                        }
                    }
                }
            }
            match load_and_check_ctx(path, Some(&load_ctx)) {
                Ok((m, ti)) => print!("{}", codegen_c::emit_c_with_options(&m, &ti, hardened, debug)),
                Err(diags) => {
                    for d in &diags {
                        term::eprint_diag(&d);
                    }
                    exit(1);
                }
            }
        }
        "build" => {
            let mut wasm_target_opt: Option<codegen_wasm::WasmTarget> = None;
            let mut wasm_emit_wat = false;
            let mut wasm_out_opt: Option<PathBuf> = None;
            let mut wasm_file_opt: Option<String> = None;
            {
                let mut wi = 2;
                while wi < args.len() {
                    let arg = args[wi].as_str();
                    match arg {
                        "--target" if wi + 1 < args.len() => {
                            match args[wi + 1].as_str() {
                                "wasm32-wasi" | "wasi" => {
                                    wasm_target_opt = Some(codegen_wasm::WasmTarget::WasiPreview1);
                                }
                                "wasm32-browser" | "wasm32-unknown-unknown" => {
                                    wasm_target_opt = Some(codegen_wasm::WasmTarget::Browser);
                                }
                                _ => {}
                            }
                            wi += 2;
                        }
                        _ if arg.starts_with("--target=") => {
                            match &arg["--target=".len()..] {
                                "wasm32-wasi" | "wasi" => {
                                    wasm_target_opt = Some(codegen_wasm::WasmTarget::WasiPreview1);
                                }
                                "wasm32-browser" | "wasm32-unknown-unknown" => {
                                    wasm_target_opt = Some(codegen_wasm::WasmTarget::Browser);
                                }
                                _ => {}
                            }
                            wi += 1;
                        }
                        "--emit" if wi + 1 < args.len() => {
                            if args[wi + 1].eq_ignore_ascii_case("wat") {
                                wasm_emit_wat = true;
                            }
                            wi += 2;
                        }
                        "--emit=wat" => {
                            wasm_emit_wat = true;
                            wi += 1;
                        }
                        "-o" | "--out" if wi + 1 < args.len() => {
                            wasm_out_opt = Some(PathBuf::from(&args[wi + 1]));
                            wi += 2;
                        }
                        _ if arg.starts_with("--out=") => {
                            wasm_out_opt = Some(PathBuf::from(&arg["--out=".len()..]));
                            wi += 1;
                        }
                        _ if arg.starts_with('-') => {
                            wi += 1;
                        }
                        other => {
                            wasm_file_opt = Some(other.to_string());
                            wi += 1;
                        }
                    }
                }
            }
            if let Some(wasm_target) = wasm_target_opt {
                let Some(src_path) = wasm_file_opt else {
                    eprintln!("missing input .isr file for --target wasm32-*");
                    exit(1);
                };
                let (module, _ti) = match load_and_check_ctx(&src_path, None) {
                    Ok(res) => res,
                    Err(diags) => {
                        for d in &diags {
                            term::eprint_diag(&d);
                        }
                        exit(1);
                    }
                };
                let stem = Path::new(&src_path)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("module");
                if wasm_emit_wat {
                    let wat = match codegen_wasm::emit_wat(&module, wasm_target) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("wasm codegen error: {}", e);
                            exit(1);
                        }
                    };
                    if let Some(out_path) = wasm_out_opt {
                        if let Err(e) = fs::write(&out_path, &wat) {
                            eprintln!("failed to write {}: {}", out_path.display(), e);
                            exit(1);
                        }
                        println!("wrote WAT: {}", out_path.display());
                    } else {
                        print!("{}", wat);
                    }
                } else {
                    let bytes = match codegen_wasm::compile_to_wasm(&module, wasm_target) {
                        Ok(b) => b,
                        Err(e) => {
                            eprintln!("wasm codegen error: {}", e);
                            exit(1);
                        }
                    };
                    let out_path = wasm_out_opt.unwrap_or_else(|| PathBuf::from(format!("{}.wasm", stem)));
                    if let Some(parent) = out_path.parent() {
                        if !parent.as_os_str().is_empty() {
                            let _ = fs::create_dir_all(parent);
                        }
                    }
                    if let Err(e) = fs::write(&out_path, &bytes) {
                        eprintln!("failed to write {}: {}", out_path.display(), e);
                        exit(1);
                    }
                    println!("built wasm: {} ({} bytes)", out_path.display(), bytes.len());
                }
                exit(0);
            }
            let parsed = parse_common_args(&args[2..]);
            if parsed.workspace {
                let root_manifest = if let Some(mp) = &parsed.manifest_opt {
                    PathBuf::from(mp)
                } else {
                    match env::current_dir().ok().and_then(|d| discover_manifest(&d)) {
                        Some(p) => p,
                        None => {
                            let d = diag::Diagnostic::new(
                                "E213_INVALID_MANIFEST",
                                "isurus.toml",
                                0,
                                0,
                                "no root isurus.toml found in current or parent directories for --workspace",
                            );
                            print_diags(&[d], parsed.ai_mode);
                            exit(1);
                        }
                    }
                };
                let root_str = root_manifest.to_string_lossy().to_string();
                let ws_src = match fs::read_to_string(&root_manifest) {
                    Ok(s) => s,
                    Err(e) => {
                        let d = diag::Diagnostic::new(
                            "E001_IO_ERROR",
                            &root_str,
                            0,
                            0,
                            format!("failed to read workspace manifest: {}", e),
                        );
                        print_diags(&[d], parsed.ai_mode);
                        exit(1);
                    }
                };
                let ws_cfg = match workspace::parse_workspace_section(&root_str, &ws_src) {
                    Ok(Some(cfg)) => cfg,
                    Ok(None) => {
                        let d = diag::Diagnostic::new(
                            "E213_INVALID_MANIFEST",
                            &root_str,
                            0,
                            0,
                            "no [workspace] section found in root manifest",
                        );
                        print_diags(&[d], parsed.ai_mode);
                        exit(1);
                    }
                    Err(d) => {
                        print_diags(&[d], parsed.ai_mode);
                        exit(1);
                    }
                };
                let ws_root = root_manifest
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                let members = match workspace::resolve_workspace_members(ws_root, &ws_cfg) {
                    Ok(m) => m,
                    Err(d) => {
                        print_diags(&[d], parsed.ai_mode);
                        exit(1);
                    }
                };
                let out_base = parsed
                    .out_opt
                    .as_ref()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| ws_root.join("target"));
                if let Err(e) = fs::create_dir_all(&out_base) {
                    eprintln!("failed to create workspace output dir '{}': {}", out_base.display(), e);
                    exit(1);
                }
                let mut passed = 0usize;
                let mut failed = 0usize;
                for member_dir in &members {
                    let member_manifest = member_dir.join("isurus.toml");
                    let member_rel = member_dir
                        .strip_prefix(ws_root)
                        .unwrap_or(member_dir)
                        .to_string_lossy()
                        .replace('\\', "/");
                    let m = match manifest::Manifest::load(&member_manifest) {
                        Ok(m) => m,
                        Err(d) => {
                            failed += 1;
                            term::eprint_diag(&d);
                            continue;
                        }
                    };
                    let load_ctx = match verify_lock_preflight_mode(&member_manifest, &m, parsed.locked) {
                        Ok(ctx) => ctx,
                        Err(diags) => {
                            failed += 1;
                            print_diags(&diags, parsed.ai_mode);
                            continue;
                        }
                    };
                    let entry = m.entry_path(&member_manifest).to_string_lossy().to_string();
                    let pol = m.merge_policy(parsed.allow.as_deref(), parsed.deny.as_deref());
                    let bin_out = out_base.join(&m.name);
                    let code = compile_to_bin(
                        &entry,
                        &bin_out,
                        &pol,
                        parsed.release,
                        parsed.hardened,
                        parsed.debug,
                        parsed.stack_trace,
                        parsed.target_opt.as_deref(),
                        !parsed.no_cache,
                        Some((member_manifest.as_path(), &m)),
                        Some(&load_ctx),
                    );
                    if code == 0 {
                        passed += 1;
                        println!("built: {} -> {}", member_rel, bin_out.display());
                    } else {
                        failed += 1;
                        eprintln!("fail: {} ({})", member_rel, entry);
                    }
                }
                println!(
                    "workspace build: {} passed, {} failed ({} total)",
                    passed,
                    failed,
                    members.len()
                );
                if failed > 0 {
                    exit(1);
                }
                exit(0);
            }
            let (path, pol, manifest_opt) = match resolve_target_and_policy(&parsed) {
                Ok(v) => v,
                Err(diags) => {
                    for d in &diags {
                        term::eprint_diag(&d);
                    }
                    exit(1);
                }
            };
            let manifest_path = resolve_manifest_path(&parsed);
            let mut load_ctx = loader::LoadContext::default();
            if let (Some(mp), Some(m)) = (manifest_path.as_deref(), manifest_opt.as_ref()) {
                match verify_lock_preflight_mode(mp, m, parsed.locked) {
                    Ok(ctx) => load_ctx = ctx,
                    Err(diags) => {
                        print_diags(&diags, false);
                        exit(1);
                    }
                }
            }
            let manifest_ctx = manifest_path
                .as_deref()
                .zip(manifest_opt.as_ref());
            let bin_name = if let Some(ref m) = manifest_opt {
                m.name.clone()
            } else {
                Path::new(&path)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("a.out")
                    .to_string()
            };
            if let Some(ref raw_targets) = parsed.targets_opt {
                let targets = match parse_target_matrix(raw_targets) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("{}", e);
                        exit(1);
                    }
                };
                let (compiler, kind) = cc::detect_compiler();
                if kind == cc::CompilerKind::Tcc {
                    eprintln!(
                        "error: --targets cross-compilation is not supported with tcc ('{}'); install clang, gcc, or zig",
                        compiler
                    );
                    exit(1);
                }
                let out_dir = parsed
                    .out_opt
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("dist"));
                let mut checksums: Vec<(String, String)> = Vec::with_capacity(targets.len());
                let mut summary_rows: Vec<(String, String, usize, String, String)> = Vec::with_capacity(targets.len());
                for triple in &targets {
                    let (_resolved, plan) = match ensure_cross_target_ready(triple, parsed.auto_toolchain) {
                        Ok(v) => v,
                        Err(e) => {
                            eprintln!("error: {}", e);
                            exit(1);
                        }
                    };
                    let triple_dir = out_dir.join(triple);
                    if let Err(e) = fs::create_dir_all(&triple_dir) {
                        eprintln!(
                            "failed to create output directory '{}': {}",
                            triple_dir.display(),
                            e
                        );
                        exit(1);
                    }
                    let base_out = triple_dir.join(&bin_name);
                    let code = compile_to_bin(
                        &path,
                        &base_out,
                        &pol,
                        parsed.release,
                        parsed.hardened,
                        parsed.debug,
                        parsed.stack_trace,
                        Some(triple.as_str()),
                        !parsed.no_cache,
                        manifest_ctx,
                        Some(&load_ctx),
                    );
                    if code != 0 {
                        exit(code);
                    }
                    let exe_name = cc::target_exe_path(Path::new(&bin_name), Some(triple.as_str()));
                    let final_out = triple_dir.join(&exe_name);
                    let bytes = match fs::read(&final_out) {
                        Ok(b) => b,
                        Err(e) => {
                            eprintln!(
                                "failed to read built artifact '{}' for checksumming: {}",
                                final_out.display(),
                                e
                            );
                            exit(1);
                        }
                    };
                    let rel_posix = format!(
                        "{}/{}",
                        triple,
                        exe_name.to_string_lossy().replace('\\', "/")
                    );
                    let digest = sha256::sha256_hex(&bytes);
                    summary_rows.push((
                        triple.clone(),
                        plan.backend.kind_name().to_string(),
                        bytes.len(),
                        digest.clone(),
                        final_out.display().to_string(),
                    ));
                    checksums.push((rel_posix, digest));
                }
                let sums_content = format_sha256sums(&checksums);
                if let Err(e) = write_sha256sums_atomic(&out_dir, &sums_content) {
                    eprintln!("{}", e);
                    exit(1);
                }
                println!("{:<28} {:<14} {:>10}  {:<16}  {}", "TARGET", "BACKEND", "BYTES", "SHA256", "OUTPUT");
                for (t, backend, size, digest, outp) in &summary_rows {
                    println!("{:<28} {:<14} {:>10}  {:<16}  {}", t, backend, size, &digest[..16], outp);
                }
                exit(0);
            }
            if matches!(parsed.target_opt.as_deref(), Some(t) if t.eq_ignore_ascii_case("wgsl")) {
                let (module, _type_info) = match load_and_check_with_policy_ctx(&path, &pol, Some(&load_ctx)) {
                    Ok(m) => m,
                    Err(diags) => {
                        print_diags(&diags, parsed.ai_mode);
                        exit(1);
                    }
                };
                let wgsl = match codegen_wgsl::emit_wgsl_module(&module) {
                    Ok(code) => code,
                    Err(errs) => {
                        let diags: Vec<diag::Diagnostic> = errs
                            .into_iter()
                            .map(|e| {
                                let mut d = diag::Diagnostic::new(e.code, &path, e.line, e.col, e.message);
                                if let Some(hint) = e.hint {
                                    d = d.with_patch(hint);
                                }
                                d
                            })
                            .collect();
                        print_diags(&diags, parsed.ai_mode);
                        exit(1);
                    }
                };
                let out = parsed
                    .out_opt
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(format!("{}.wgsl", bin_name)));
                if let Err(e) = fs::write(&out, wgsl.as_bytes()) {
                    eprintln!("failed to write WGSL shader '{}': {}", out.display(), e);
                    exit(1);
                }
                eprintln!("isurus: emitted WGSL compute shader -> {}", out.display());
                exit(0);
            }
            let resolved_target_opt: Option<String> = match parsed.target_opt.as_deref() {
                Some(raw_t) => match ensure_cross_target_ready(raw_t, parsed.auto_toolchain) {
                    Ok((resolved, _plan)) => Some(resolved.triple),
                    Err(e) => {
                        eprintln!("error: {}", e);
                        exit(1);
                    }
                },
                None => None,
            };
            let out = parsed.out_opt.as_ref().map(PathBuf::from).unwrap_or_else(|| PathBuf::from(&bin_name));
            let cli_links = cli_link_options(&parsed);
            let code = compile_to_bin_with_links(
                &path,
                &out,
                &pol,
                parsed.release,
                parsed.hardened,
                parsed.debug,
                parsed.stack_trace,
                resolved_target_opt.as_deref(),
                !parsed.no_cache,
                manifest_ctx,
                Some(&load_ctx),
                &cli_links,
            );
            exit(code);
        }
        "run" => {
            let mut record_trace: Option<String> = None;
            let mut filtered_args = Vec::new();
            let mut ai = 2;
            while ai < args.len() {
                if args[ai] == "--record" && ai + 1 < args.len() {
                    record_trace = Some(args[ai + 1].clone());
                    ai += 2;
                } else {
                    filtered_args.push(args[ai].clone());
                    ai += 1;
                }
            }
            let parsed = parse_common_args(&filtered_args);
            let backend = match resolve_backend(&parsed) {
                Ok(b) => b,
                Err(msg) => {
                    eprintln!(
                        "{}",
                        diag::Diagnostic::new("E001_IO_ERROR", "cli", 0, 0, msg).format_human()
                    );
                    exit(1);
                }
            };
            let (path, pol, manifest_opt) = match resolve_target_and_policy(&parsed) {
                Ok(v) => v,
                Err(diags) => {
                    print_diags(&diags, parsed.ai_mode);
                    exit(1);
                }
            };
            let mut load_ctx = loader::LoadContext::default();
            if let (Some(mp), Some(m)) = (resolve_manifest_path(&parsed), manifest_opt.as_ref()) {
                match verify_lock_preflight(&mp, m) {
                    Ok(ctx) => load_ctx = ctx,
                    Err(diags) => {
                        print_diags(&diags, parsed.ai_mode);
                        exit(1);
                    }
                }
            }

            if backend != Backend::C99 {
                let fallback_reason: Option<String> = if parsed.hardened {
                    Some("--hardened requires C99 backend".to_string())
                } else if parsed.target_opt.is_some() {
                    Some("--target requires C99 backend".to_string())
                } else if record_trace.is_some() {
                    Some("--record requires C99 backend".to_string())
                } else {
                    match load_and_check_with_policy_ctx(&path, &pol, Some(&load_ctx)) {
                        Ok((module, type_info)) => {
                            if let Some(reason) = codegen_ydir::needs_c99_fallback(&module) {
                                Some(reason)
                            } else {
                                match codegen_ydir::emit_ydir_json(&module, &type_info) {
                                    Ok(ydir_json) => match find_isurus_cranelift() {
                                        Some(helper) => {
                                            use std::io::Write;
                                            use std::process::Stdio;
                                            let capture = backend == Backend::Auto;
                                            match Command::new(&helper)
                                                .args(["--run", "--entry", "main", "-"])
                                                .stdin(Stdio::piped())
                                                .stdout(if capture { Stdio::piped() } else { Stdio::inherit() })
                                                .stderr(if capture { Stdio::piped() } else { Stdio::inherit() })
                                                .spawn()
                                            {
                                                Ok(mut child) => {
                                                    if let Some(mut stdin) = child.stdin.take() {
                                                        let _ = stdin.write_all(ydir_json.as_bytes());
                                                    }
                                                    match child.wait_with_output() {
                                                        Ok(out) => {
                                                            match out.status.code() {
                                                                Some(c)
                                                                    if c == codegen_ydir::UNSUPPORTED_EXIT_CODE =>
                                                                {
                                                                    Some(format!(
                                                                        "isurus-cranelift returned exit {} (unsupported construct)",
                                                                        codegen_ydir::UNSUPPORTED_EXIT_CODE
                                                                    ))
                                                                }
                                                                Some(code) => {
                                                                    if capture {
                                                                        let _ = std::io::stdout().write_all(&out.stdout);
                                                                        let _ = std::io::stderr().write_all(&out.stderr);
                                                                    }
                                                                    exit(code)
                                                                }
                                                                None => exit(1),
                                                            }
                                                        }
                                                        Err(e) => {
                                                            eprintln!("failed to wait on isurus-cranelift: {}", e);
                                                            exit(1);
                                                        }
                                                    }
                                                }
                                                Err(e) => Some(format!(
                                                    "failed to spawn {}: {}",
                                                    helper.display(),
                                                    e
                                                )),
                                            }
                                        }
                                        None => Some("isurus-cranelift binary not found".to_string()),
                                    },
                                    Err(err) => Some(err.to_string()),
                                }
                            }
                        }
                        Err(diags) => {
                            print_diags(&diags, parsed.ai_mode);
                            exit(1);
                        }
                    }
                };

                if let Some(reason) = fallback_reason {
                    match backend {
                        Backend::Auto => {
                            eprintln!("isurus: falling back to C99 ({})", reason);
                        }
                        Backend::Cranelift => {
                            eprintln!("isurus: error: cranelift backend unavailable: {}", reason);
                            exit(1);
                        }
                        Backend::C99 => unreachable!(),
                    }
                }
            }

            let out = cc::exe_path(&env::temp_dir().join(format!("isurus_run_{}", std::process::id())));
            let cli_links = cli_link_options(&parsed);
            let code = compile_to_bin_with_links(&path, &out, &pol, parsed.release, parsed.hardened, parsed.debug, parsed.stack_trace, None, false, None, Some(&load_ctx), &cli_links);
            if code != 0 {
                let _ = fs::remove_file(&out);
                exit(code);
            }
            let mut cmd = Command::new(&out);
            cmd.args(&parsed.pass_args);
            if let Some(ref tr) = record_trace {
                let _ = fs::write(tr, "");
                cmd.env("ISURUS_TRACE_RECORD", tr);
            }
            let run_status = cmd.status();
            let _ = fs::remove_file(&out);
            match run_status {
                Ok(s) => exit(s.code().unwrap_or(0)),
                Err(e) => {
                    eprintln!("failed to run binary: {}", e);
                    exit(1);
                }
            }
        }
        "replay" => {
            if args.len() < 3 {
                print_usage();
                exit(1);
            }
            let trace_path = args[2].clone();
            let parsed = parse_common_args(&args[3..]);
            let (path, pol, manifest_opt) = match resolve_target_and_policy(&parsed) {
                Ok(v) => v,
                Err(diags) => {
                    print_diags(&diags, parsed.ai_mode);
                    exit(1);
                }
            };
            let mut load_ctx = loader::LoadContext::default();
            if let (Some(mp), Some(m)) = (resolve_manifest_path(&parsed), manifest_opt.as_ref()) {
                match verify_lock_preflight(&mp, m) {
                    Ok(ctx) => load_ctx = ctx,
                    Err(diags) => {
                        print_diags(&diags, parsed.ai_mode);
                        exit(1);
                    }
                }
            }
            let out = cc::exe_path(&env::temp_dir().join(format!("isurus_replay_{}", std::process::id())));
            let code = compile_to_bin(&path, &out, &pol, parsed.release, parsed.hardened, parsed.debug, parsed.stack_trace, None, false, None, Some(&load_ctx));
            if code != 0 {
                let _ = fs::remove_file(&out);
                exit(code);
            }
            let run_status = Command::new(&out)
                .args(&parsed.pass_args)
                .env("ISURUS_TRACE_REPLAY", &trace_path)
                .status();
            let _ = fs::remove_file(&out);
            match run_status {
                Ok(s) => exit(s.code().unwrap_or(0)),
                Err(e) => {
                    eprintln!("failed to run replay binary: {}", e);
                    exit(1);
                }
            }
        }
        "cache" => {
            if args.get(2).map(String::as_str) == Some("stats") {
                let mut manifest_opt: Option<String> = None;
                let mut json_mode = false;
                let mut i = 3;
                while i < args.len() {
                    match args[i].as_str() {
                        "--manifest" => {
                            i += 1;
                            if i >= args.len() {
                                eprintln!("isurus cache stats: --manifest requires a path");
                                exit(1);
                            }
                            manifest_opt = Some(args[i].clone());
                        }
                        "--json" => json_mode = true,
                        other => {
                            eprintln!("isurus cache stats: unknown argument '{}'", other);
                            exit(1);
                        }
                    }
                    i += 1;
                }
                let project_root = if let Some(mp) = manifest_opt {
                    Path::new(&mp)
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| PathBuf::from("."))
                } else {
                    PathBuf::from(".")
                };
                let stats = cache::cache_stats(&project_root);
                if json_mode {
                    println!(
                        "{{\"total_entries\":{},\"total_bytes\":{},\"rt_cache\":{{\"entries\":{},\"bytes\":{}}},\"build_cache\":{{\"entries\":{},\"bytes\":{}}},\"mod_cache\":{{\"entries\":{},\"bytes\":{}}},\"ast_hits\":{},\"ast_misses\":{},\"check_hits\":{},\"disk_ifaces\":{},\"disk_checks\":{}}}",
                        stats.total_entries,
                        stats.total_bytes,
                        stats.rt_cache.entries,
                        stats.rt_cache.bytes,
                        stats.build_cache.entries,
                        stats.build_cache.bytes,
                        stats.mod_cache.entries,
                        stats.mod_cache.bytes,
                        stats.ast_hits,
                        stats.ast_misses,
                        stats.check_hits,
                        stats.disk_ifaces,
                        stats.disk_checks
                    );
                } else {
                    println!(
                        "isurus cache stats: total_entries={} total_bytes={} rt_cache={}/{}B build_cache={}/{}B mod_cache={}/{}B ast_hits={} ast_misses={} check_hits={} disk_ifaces={} disk_checks={}",
                        stats.total_entries,
                        stats.total_bytes,
                        stats.rt_cache.entries,
                        stats.rt_cache.bytes,
                        stats.build_cache.entries,
                        stats.build_cache.bytes,
                        stats.mod_cache.entries,
                        stats.mod_cache.bytes,
                        stats.ast_hits,
                        stats.ast_misses,
                        stats.check_hits,
                        stats.disk_ifaces,
                        stats.disk_checks
                    );
                }
                return;
            }
            if args.get(2).map(String::as_str) != Some("gc") {
                print_usage();
                exit(1);
            }
            let mut manifest_opt: Option<String> = None;
            let mut max_mb: Option<u64> = None;
            let mut max_age_days: Option<u64> = None;
            let mut dry_run = false;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--manifest" => {
                        i += 1;
                        if i >= args.len() {
                            eprintln!("isurus cache gc: --manifest requires a path");
                            exit(1);
                        }
                        manifest_opt = Some(args[i].clone());
                    }
                    "--max-mb" => {
                        i += 1;
                        if i >= args.len() {
                            eprintln!("isurus cache gc: --max-mb requires a number");
                            exit(1);
                        }
                        match args[i].parse::<u64>() {
                            Ok(n) => max_mb = Some(n),
                            Err(_) => {
                                eprintln!("isurus cache gc: invalid --max-mb value '{}'", args[i]);
                                exit(1);
                            }
                        }
                    }
                    "--max-age-days" => {
                        i += 1;
                        if i >= args.len() {
                            eprintln!("isurus cache gc: --max-age-days requires a number");
                            exit(1);
                        }
                        match args[i].parse::<u64>() {
                            Ok(d) => max_age_days = Some(d),
                            Err(_) => {
                                eprintln!(
                                    "isurus cache gc: invalid --max-age-days value '{}'",
                                    args[i]
                                );
                                exit(1);
                            }
                        }
                    }
                    "--dry-run" => dry_run = true,
                    other => {
                        eprintln!("isurus cache gc: unknown argument '{}'", other);
                        exit(1);
                    }
                }
                i += 1;
            }
            let project_root = if let Some(mp) = manifest_opt {
                Path::new(&mp)
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("."))
            } else {
                PathBuf::from(".")
            };
            match cache::gc(&project_root, max_mb, max_age_days, dry_run) {
                Ok(r) => {
                    let prefix = if r.dry_run { " (dry-run)" } else { "" };
                    println!(
                        "isurus cache gc{}: kept={} evicted_age={} evicted_size={} freed_bytes={} reaped_stale={} cleaned_atime={} skipped_protected={} skipped_leased={} remaining_bytes={}",
                        prefix,
                        r.kept,
                        r.evicted_age,
                        r.evicted_size,
                        r.freed_bytes,
                        r.reaped_stale,
                        r.cleaned_atime,
                        r.skipped_protected,
                        r.skipped_leased,
                        r.remaining_bytes,
                    );
                }
                Err(e) => {
                    eprintln!("isurus cache gc: {}", e);
                    exit(1);
                }
            }
        }
        "dev" => exit(cmd_dev(&args[2..])),
        "bindgen" => {
            match bindgen::run_cli(&args[2..]) {
                Ok(code) => exit(code),
                Err(msg) => {
                    eprintln!(
                        "{}",
                        diag::Diagnostic::new("E001_IO_ERROR", "cli", 0, 0, msg).format_human()
                    );
                    exit(1);
                }
            }
        }
        other if is_unknown_flag(other) => {
            eprintln!(
                "{}",
                diag::Diagnostic::new(
                    "E001_IO_ERROR",
                    "cli",
                    0,
                    0,
                    format!("unknown flag '{}'", other),
                )
                .format_human()
            );
            exit(1);
        }
        _ => {
            print_usage();
            exit(1);
        }
    }
}

struct ReplSession {
    top_items: Vec<String>,
    body_stmts: Vec<String>,
}

impl ReplSession {
    fn new() -> Self {
        Self {
            top_items: Vec::new(),
            body_stmts: Vec::new(),
        }
    }

    fn build_source(&self, extra_top: Option<&str>, extra_body: Option<&str>) -> String {
        let mut src = String::from("mod repl\n");
        for item in &self.top_items {
            src.push_str(item);
            src.push('\n');
        }
        if let Some(t) = extra_top {
            src.push_str(t);
            src.push('\n');
        }
        src.push_str("pub fn main() uses [IO] {\n");
        for stmt in &self.body_stmts {
            src.push_str("    ");
            src.push_str(stmt);
            src.push('\n');
        }
        if let Some(b) = extra_body {
            src.push_str("    ");
            src.push_str(b);
            src.push('\n');
        }
        src.push_str("}\n");
        src
    }
}

fn repl_check_source(src: &str) -> Result<(ast::Module, checker::TypeInfo), Vec<diag::Diagnostic>> {
    let tokens = lexer::tokenize("<repl>", src)?;
    let mut module = parser::parse_module("<repl>", &tokens)?;
    if !module.imports.is_empty() {
        let tmp_isr = env::temp_dir().join(format!("isurus_repl_imp_{}.isr", std::process::id()));
        if let Err(e) = fs::write(&tmp_isr, src) {
            return Err(vec![diag::Diagnostic::new(
                "E001_IO_ERROR",
                "<repl>",
                0,
                0,
                format!("failed to write temp repl file: {}", e),
            )]);
        }
        let res = load_and_check_ctx(&tmp_isr.to_string_lossy(), None);
        let _ = fs::remove_file(&tmp_isr);
        return res;
    }
    mono::monomorphize_module(&mut module);
    let res = checker::check_module("<repl>", &module);
    if res.diags.is_empty() {
        Ok((module, res.type_info))
    } else {
        Err(res.diags)
    }
}

fn repl_eval_module(
    module: &ast::Module,
    type_info: &checker::TypeInfo,
    backend: Backend,
) -> Result<String, String> {
    if backend != Backend::C99 && codegen_ydir::needs_c99_fallback(module).is_none() {
        if let Ok(ydir_json) = codegen_ydir::emit_ydir_json(module, type_info) {
            if let Some(helper) = find_isurus_cranelift() {
                use std::io::Write;
                use std::process::Stdio;
                if let Ok(mut child) = Command::new(&helper)
                    .args(["--run", "--entry", "main", "-"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = stdin.write_all(ydir_json.as_bytes());
                    }
                    if let Ok(out) = child.wait_with_output() {
                        if out.status.code() != Some(codegen_ydir::UNSUPPORTED_EXIT_CODE) {
                            if out.status.success() {
                                return Ok(String::from_utf8_lossy(&out.stdout).to_string());
                            } else {
                                return Err(String::from_utf8_lossy(&out.stderr).to_string());
                            }
                        }
                    }
                }
            }
        }
        if backend == Backend::Cranelift {
            return Err("cranelift backend unavailable for this expression".to_string());
        }
    }

    let c_code = codegen_c::emit_c_with_options(module, type_info, false, false);
    let pid = std::process::id();
    let tmp_c = env::temp_dir().join(format!("isurus_repl_{}.c", pid));
    let tmp_bin = cc::exe_path(&env::temp_dir().join(format!("isurus_repl_{}", pid)));
    let opt = cc::OptLevel::O1;
    let rt_obj = cc::ensure_precompiled_rt(include_str!("../runtime/isurus_rt.h"), opt, None);
    let final_c = if rt_obj.is_some() {
        let user_code = c_code
            .split("#pragma clang diagnostic push")
            .nth(1)
            .unwrap_or(&c_code);
        let needs_os = user_code.contains("isurus_scope")
            || user_code.contains("isurus_tcp_")
            || user_code.contains("isurus_reactor_")
            || user_code.contains("isurus_raw_fs_")
            || user_code.contains("isurus_raw_proc_")
            || user_code.contains("isurus_signal_")
            || user_code.contains("isurus_chan_")
            || user_code.contains("isurus_cancel_")
            || user_code.contains("isurus_timer_")
            || user_code.contains("isurus_tarpit_");
        let mut hdr = String::from("#define ISURUS_RT_USE_OBJ 1\n");
        if needs_os {
            hdr.push_str("#define ISURUS_NEEDS_OS_HEADERS 1\n");
        }
        format!("{}{}", hdr, c_code)
    } else {
        c_code
    };
    if let Err(e) = fs::write(&tmp_c, final_c) {
        return Err(format!("failed to write temp C file: {}", e));
    }
    let compiled = cc::compile_c_target_with_rt(&tmp_c, &tmp_bin, opt, None, rt_obj.as_deref());
    let _ = fs::remove_file(&tmp_c);
    let bin_path = match compiled {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_file(&tmp_bin);
            return Err(format!("C compile error: {}", e));
        }
    };
    let output = Command::new(&bin_path).output();
    let _ = fs::remove_file(&bin_path);
    match output {
        Ok(out) => {
            if out.status.success() {
                Ok(String::from_utf8_lossy(&out.stdout).to_string())
            } else {
                let err_msg = String::from_utf8_lossy(&out.stderr).to_string();
                if err_msg.is_empty() {
                    Err(format!("process exited with code {}", out.status.code().unwrap_or(1)))
                } else {
                    Err(err_msg)
                }
            }
        }
        Err(e) => Err(format!("failed to run binary: {}", e)),
    }
}

fn is_repl_top_level(line: &str) -> bool {
    let prefixes = [
        "fn ", "pub fn ", "struct ", "pub struct ", "enum ", "pub enum ",
        "trait ", "pub trait ", "impl ", "import ",
    ];
    prefixes.iter().any(|p| line.starts_with(p))
}

fn cmd_repl(args: &[String]) -> i32 {
    use std::io::{BufRead, IsTerminal, Write};

    let mut script_path: Option<String> = None;
    let mut backend = Backend::Auto;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--script" if i + 1 < args.len() => {
                script_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--jit" => {
                backend = Backend::Cranelift;
                i += 1;
            }
            "--backend" if i + 1 < args.len() => {
                match parse_backend(&args[i + 1]) {
                    Ok(b) => backend = b,
                    Err(msg) => {
                        eprintln!("{}", msg);
                        return 1;
                    }
                }
                i += 2;
            }
            other => {
                eprintln!("unknown repl option '{}'", other);
                return 1;
            }
        }
    }

    let lines: Vec<String> = if let Some(ref path) = script_path {
        match fs::read_to_string(path) {
            Ok(content) => content.lines().map(|l| l.to_string()).collect(),
            Err(e) => {
                eprintln!("failed to read script '{}': {}", path, e);
                return 1;
            }
        }
    } else {
        Vec::new()
    };

    let is_interactive = script_path.is_none() && std::io::stdin().is_terminal();
    if is_interactive {
        println!(
            "Isurus REPL v{} — type :help for commands, :quit to exit",
            env!("CARGO_PKG_VERSION")
        );
    }

    let mut session = ReplSession::new();
    let stdin = std::io::stdin();
    let mut stdin_lines = stdin.lock().lines();
    let mut script_idx = 0usize;

    loop {
        let raw_line = if script_path.is_some() {
            if script_idx >= lines.len() {
                break;
            }
            let l = lines[script_idx].clone();
            script_idx += 1;
            l
        } else {
            if is_interactive {
                print!(">>> ");
                let _ = std::io::stdout().flush();
            }
            match stdin_lines.next() {
                Some(Ok(l)) => l,
                Some(Err(e)) => {
                    eprintln!("repl read error: {}", e);
                    return 1;
                }
                None => break,
            }
        };

        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        if trimmed == ":quit" || trimmed == ":exit" {
            break;
        }
        if trimmed == ":help" {
            println!("Isurus REPL commands:");
            println!("  :help         Show this help");
            println!("  :type <expr>  Show inferred type of an expression");
            println!("  :clear        Reset session bindings and definitions");
            println!("  :quit, :exit  Exit the REPL");
            continue;
        }
        if trimmed == ":clear" {
            session.top_items.clear();
            session.body_stmts.clear();
            println!("Session cleared.");
            continue;
        }
        if trimmed == ":type" || trimmed.starts_with(":type ") || trimmed.starts_with(":t ") {
            let expr_str = if let Some(rest) = trimmed.strip_prefix(":type") {
                rest.trim()
            } else {
                trimmed.strip_prefix(":t").unwrap_or("").trim()
            };
            if expr_str.is_empty() {
                eprintln!("usage: :type <expr>");
                continue;
            }
            let probe_stmt = format!("let __repl_type_probe = {}", expr_str);
            let src = session.build_source(None, Some(&probe_stmt));
            match repl_check_source(&src) {
                Ok((module, type_info)) => {
                    let ty_opt = module
                        .functions
                        .iter()
                        .find(|f| f.name == "main")
                        .and_then(|f| f.body.last())
                        .and_then(|stmt| match stmt {
                            ast::Stmt::Let { value, span, .. } => type_info
                                .expr_types
                                .get(&value.span)
                                .or_else(|| type_info.let_types.get(span)),
                            _ => None,
                        });
                    match ty_opt {
                        Some(ty) => println!("{}", ty.display()),
                        None => eprintln!("could not infer type for '{}'", expr_str),
                    }
                }
                Err(diags) => {
                    for d in &diags {
                        term::eprint_diag(&d);
                    }
                }
            }
            continue;
        }

        if is_repl_top_level(trimmed) {
            let src = session.build_source(Some(trimmed), None);
            match repl_check_source(&src) {
                Ok(_) => session.top_items.push(trimmed.to_string()),
                Err(diags) => {
                    for d in &diags {
                        term::eprint_diag(&d);
                    }
                }
            }
            continue;
        }

        let src = session.build_source(None, Some(trimmed));
        match repl_check_source(&src) {
            Ok((module, type_info)) => {
                let last_expr_ty = module
                    .functions
                    .iter()
                    .find(|f| f.name == "main")
                    .and_then(|f| f.body.last())
                    .and_then(|stmt| match stmt {
                        ast::Stmt::Expr { expr, .. } => {
                            Some(type_info.expr_types.get(&expr.span).cloned())
                        }
                        _ => None,
                    });

                match last_expr_ty {
                    Some(ty_opt) => {
                        let wrapped = match ty_opt.as_ref() {
                            Some(ast::Type::I64) => format!("print_i64({})", trimmed),
                            Some(ast::Type::U8 | ast::Type::U32 | ast::Type::U64) => {
                                format!("print_i64(({}) as i64)", trimmed)
                            }
                            Some(ast::Type::F64) => format!("print_f64({})", trimmed),
                            Some(ast::Type::F32) => format!("print_f32({})", trimmed),
                            Some(ast::Type::Bool) => format!("print_bool({})", trimmed),
                            Some(ast::Type::Str) => format!("print({})", trimmed),
                            _ => trimmed.to_string(),
                        };
                        let eval_src = session.build_source(None, Some(&wrapped));
                        match repl_check_source(&eval_src) {
                            Ok((eval_mod, eval_ti)) => {
                                match repl_eval_module(&eval_mod, &eval_ti, backend) {
                                    Ok(out) => {
                                        if !out.is_empty() {
                                            print!("{}", out);
                                            let _ = std::io::stdout().flush();
                                        }
                                    }
                                    Err(err) => eprintln!("repl runtime error: {}", err),
                                }
                            }
                            Err(diags) => {
                                for d in &diags {
                                    term::eprint_diag(&d);
                                }
                            }
                        }
                    }
                    None => {
                        match repl_eval_module(&module, &type_info, backend) {
                            Ok(out) => {
                                if !out.is_empty() {
                                    print!("{}", out);
                                    let _ = std::io::stdout().flush();
                                }
                                session.body_stmts.push(trimmed.to_string());
                            }
                            Err(err) => eprintln!("repl runtime error: {}", err),
                        }
                    }
                }
            }
            Err(diags) => {
                for d in &diags {
                    term::eprint_diag(&d);
                }
            }
        }
    }

    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_target_matrix_valid_dedupe_and_sort() {
        let parsed = parse_target_matrix(
            " x86_64-unknown-linux-gnu , aarch64-apple-darwin, x86_64-unknown-linux-gnu , wasm32-unknown-unknown ",
        )
        .unwrap();
        assert_eq!(
            parsed,
            vec![
                "aarch64-apple-darwin".to_string(),
                "wasm32-unknown-unknown".to_string(),
                "x86_64-unknown-linux-gnu".to_string(),
            ]
        );
    }

    #[test]
    fn parse_target_matrix_rejects_empty_and_empty_element() {
        assert!(parse_target_matrix("").is_err());
        assert!(parse_target_matrix("   ").is_err());
        assert!(parse_target_matrix("x86_64-unknown-linux-gnu,,aarch64-unknown-linux-gnu").is_err());
        assert!(parse_target_matrix(",x86_64-unknown-linux-gnu").is_err());
        assert!(parse_target_matrix("x86_64-unknown-linux-gnu,").is_err());
        assert!(parse_target_matrix("x86_64-unknown-linux-gnu, ,aarch64-unknown-linux-gnu").is_err());
    }

    #[test]
    fn parse_target_matrix_rejects_invalid_triple() {
        assert!(parse_target_matrix("-x86_64-linux-gnu").is_err());
        assert!(parse_target_matrix("x86_64-linux-gnu,bad/triple").is_err());
        assert!(parse_target_matrix("x86_64-linux-gnu,bad triple").is_err());
    }

    #[test]
    fn format_sha256sums_gnu_sorted_lf() {
        let entries = vec![
            (
                "x86_64-unknown-linux-gnu/app".to_string(),
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            ),
            (
                "aarch64-apple-darwin/app".to_string(),
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            ),
            (
                "x86_64-pc-windows-gnu/app.exe".to_string(),
                "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".to_string(),
            ),
        ];
        let rendered = format_sha256sums(&entries);
        let expected = concat!(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  aarch64-apple-darwin/app\n",
            "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc  x86_64-pc-windows-gnu/app.exe\n",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb  x86_64-unknown-linux-gnu/app\n",
        );
        assert_eq!(rendered, expected);
    }

    #[test]
    fn write_sha256sums_atomic_creates_file_without_tmp() {
        let dir = env::temp_dir().join(format!("isurus_sums_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let content = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  target/app\n";
        let path = write_sha256sums_atomic(&dir, content).unwrap();
        assert_eq!(path, dir.join("SHA256SUMS"));
        assert_eq!(fs::read_to_string(&path).unwrap(), content);
        let tmp_exists = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().starts_with(".SHA256SUMS.tmp."));
        assert!(!tmp_exists);
        let _ = fs::remove_dir_all(&dir);
    }
}

