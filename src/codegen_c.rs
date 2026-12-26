use crate::perceus_opt::{self, PerceusPlan};
use crate::range_opt::{self, RangePlan};
use crate::ast::*;
use crate::typegraph::TypeGraph;
use crate::checker::TypeInfo;
use crate::line_map::{LineEmitter, SourceMap};
use crate::pg;
use crate::pqc;
use std::collections::{HashMap, HashSet};

pub fn emit_c(module: &Module, type_info: &TypeInfo) -> String {
    emit_c_hardened(module, type_info, false)
}

pub fn emit_c_hardened(module: &Module, type_info: &TypeInfo, hardened: bool) -> String {
    emit_with_hook_hardened(module, type_info, "", hardened)
}

pub fn emit_c_with_options(
    module: &Module,
    type_info: &TypeInfo,
    hardened: bool,
    debug: bool,
) -> String {
    emit_with_hook_options(module, type_info, "", hardened, debug)
}

// Keep the runtime and generated code on the same version, even after cargo install.
pub fn emit_with_hook(module: &Module, type_info: &TypeInfo, hook: &str) -> String {
    emit_with_hook_hardened(module, type_info, hook, false)
}

pub fn emit_with_hook_hardened(
    module: &Module,
    type_info: &TypeInfo,
    hook: &str,
    hardened: bool,
) -> String {
    emit_with_hook_options(module, type_info, hook, hardened, false)
}

pub fn emit_with_hook_options(
    module: &Module,
    type_info: &TypeInfo,
    hook: &str,
    hardened: bool,
    debug: bool,
) -> String {
    let with_pg = type_info.uses_pg.then(|| pg::with_types(module));
    let module: &Module = with_pg.as_ref().unwrap_or(module);
    let pqc_structs = pqc::structs();
    let perceus = perceus_opt::analyze_module(module);
    let range_plan = range_opt::analyze_module(module);
    let mtd_seed = if hardened {
        compute_mtd_seed(&module.name)
    } else {
        0
    };
    let mut gen = CGen {
        module,
        type_info,
        perceus,
        range_plan,
        structs: HashMap::new(),
        enums: HashMap::new(),
        type_graph: TypeGraph::new(module),
        depth_aware: false,
        json_containers: 0,
        out: String::new(),
        tmp_id: 0,
        rc_scopes: Vec::new(),
        zeroize_scopes: Vec::new(),
        loop_rc_depths: Vec::new(),
        hoisted_str_lens: Vec::new(),
        temp_drops: Vec::new(),
        returned_payloads: HashSet::new(),
        moved_locals: HashSet::new(),
        borrowed_bindings: Vec::new(),
        scope_stack: Vec::new(),
        mock_stack: Vec::new(),
        trampolines: String::new(),
        fn_locals: HashSet::new(),
        fn_wrappers: HashSet::new(),
        fn_has_frame: true,
        pqc_structs: &pqc_structs,
        emits_mlkem: false,
        emits_xwing: false,
        emits_mldsa: false,
        emits_hybrid_sig: false,
        emits_ed25519: false,
        emits_argon2: false,
        emits_live_net: false,
        emits_async_runtime: false,
        emits_pqc_bridge_mldsa: false,
        emits_pqc_bridge_mlkem: false,
        emits_pqc_bridge_xwing: false,
        emits_http_server_live: false,
        emits_httpd: false,
        emits_structured_async: false,
        emits_c10k_net: false,
        emits_ffi_runtime: false,
        pending_stdlib_wrappers: Vec::new(),
        pending_opt_res_rc_defs: Vec::new(),
        hardened,
        mtd_seed,
        debug,
        source_map: {
            let mut sm = SourceMap::new();
            sm.register_filename_only(0, format!("{}.isr", module.name));
            sm
        },
        line_emitter: LineEmitter::new(debug),
        mocked_ops: collect_module_mocked_ops(module),
        mock_restore_stack: Vec::new(),
    };
    for s in module.structs.iter().chain(&pqc_structs) {
        gen.structs.insert(s.name.clone(), s);
    }
    for e in &module.enums {
        gen.enums.insert(e.name.clone(), e);
    }
    gen.generate();
    let mut link_includes = String::new();
    let mut seen_headers: HashSet<String> = HashSet::new();
    for lk in module.links.iter().chain(module.functions.iter().filter_map(|f| f.link.as_ref())) {
        if let Some(ref hdr) = lk.header {
            if !hdr.is_empty() && !hdr.contains("..") && !hdr.starts_with('/') && !hdr.starts_with('\\')
                && hdr.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+'))
                && seen_headers.insert(hdr.clone())
            {
                link_includes.push_str(&format!("#include <{}>\n", hdr));
            }
        }
    }
    let ffi_rt = if gen.emits_ffi_runtime {
        include_str!("../runtime/isurus_ffi_runtime.h")
    } else {
        ""
    };
    let rt = filter_runtime_header(include_str!("../runtime/isurus_rt.h"), &gen.out, hook);
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}",
        rt, link_includes, ffi_rt, CLANG_WARNINGS_PUSH, hook, gen.out, CLANG_WARNINGS_POP
    )
}

/// Codegen emits a full set of `static inline` helpers per instantiated type
/// (`isurus_vec_*`, `isurus_opt_*`, `isurus_bytes_*`, ...), and most programs
/// call only some of them. Expressions are also emitted fully parenthesized.
/// Clang, unlike GCC, reports both, which breaks strict `-Wall -Wextra -Werror`
/// builds.
/// Converts between the server's C request/reply and the `Request`/`Response`
/// structs of `packages/http_server`. The checker has verified their shape.
const HTTPD_SERVE_GLUE: &str = r#"static inline isurus_untrusted_str isurus_httpd_take(char** p) {
    isurus_untrusted_str u;
    u.value = isurus_str_own(*p);
    *p = NULL;
    return u;
}

static void isurus_httpd_handle(void* user, isurus_hsv_request* in, isurus_hsv_reply* out) {
    @FN@* h = (@FN@*)user;
    isurus_vec_RequestHeader headers = isurus_vec_RequestHeader_new();
    for (int i = 0; i < in->header_count; i++) {
        isurus_struct_RequestHeader field;
        field.name = isurus_httpd_take(&in->headers[i].name);
        field.value = isurus_httpd_take(&in->headers[i].value);
        headers = isurus_vec_RequestHeader_push(headers, field);
        isurus_struct_RequestHeader_dec(field);
    }
    isurus_struct_Request req;
    req.method = isurus_httpd_take(&in->method);
    req.path = isurus_httpd_take(&in->path);
    req.query = isurus_httpd_take(&in->query);
    req.headers = headers;
    req.body = isurus_httpd_take(&in->body);
    isurus_struct_Response resp = h->fn(h->env, req);
    isurus_hsv_reply_status(out, resp.status);
    for (int64_t i = 0; i < isurus_vec_Header_len(resp.headers); i++) {
        isurus_struct_Header field = isurus_vec_Header_at(resp.headers, i);
        isurus_hsv_reply_header(out, field.name, field.value);
    }
    isurus_hsv_reply_body(out, resp.body);
    isurus_struct_Response_dec(resp);
    isurus_struct_Request_dec(req);
}

static void isurus_httpd_release(void* user) {
    @FN@_dec(*(@FN@*)user);
    free(user);
}

static inline isurus_res_i64_str isurus_stdlib_httpd_serve(int64_t srv, isurus_struct_ServerConfig c, @FN@ handler) {
    isurus_hsv_config cfg;
    const char* err = NULL;
    @FN@* user = (@FN@*)malloc(sizeof(*user));
    if (!user) isurus_oom();
    cfg.workers = c.workers;
    cfg.max_connections = c.max_connections;
    cfg.max_header_bytes = c.max_header_bytes;
    cfg.max_body_bytes = c.max_body_bytes;
    cfg.header_timeout_ms = c.header_timeout_ms;
    cfg.request_timeout_ms = c.request_timeout_ms;
    cfg.idle_timeout_ms = c.idle_timeout_ms;
    cfg.write_timeout_ms = c.write_timeout_ms;
    cfg.drain_timeout_ms = c.drain_timeout_ms;
    cfg.max_requests_per_connection = c.max_requests_per_connection;
    /* The handler is a function name (no environment) or a closure written in
     * the call, which codegen never drops: its reference passes to the server. */
    *user = handler;
    int64_t n = isurus_hsv_serve(srv, &cfg, isurus_httpd_handle, user, isurus_httpd_release, &err);
    return n >= 0 ? isurus_res_i64_str_ok(n) : isurus_res_i64_str_err(err);
}

"#;

const CLANG_WARNINGS_PUSH: &str = "\
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored \"-Wunused-function\"
#pragma clang diagnostic ignored \"-Wparentheses-equality\"
#endif";
const CLANG_WARNINGS_POP: &str = "\
#if defined(__clang__)
#pragma clang diagnostic pop
#endif
";

fn rt_section_used(name: &str, body: &str, hook: &str) -> bool {
    let any = |needles: &[&str]| {
        needles
            .iter()
            .any(|n| body.contains(n) || hook.contains(n))
    };
    match name {
        "DECEPTION" => any(&[
            "isurus_base64url_",
            "isurus_deception_",
            "isurus_fnv1a_mix",
            "isurus_hmac_sha256",
            "isurus_sha256",
            "isurus_tarpit_close",
            "isurus_tarpit_init",
            "isurus_tarpit_new",
            "isurus_tarpit_step",
            "isurus_tarpit_tick",
            "ISURUS_TARPIT_",
            "ISURUS_DECEPTION_",
        ]),
        "CRYPTO" => any(&[
            "isurus_base64url_",
            "isurus_blake2b_",
            "isurus_bytes_to_hex",
            "isurus_chacha20_",
            "isurus_crypto_",
            "isurus_hchacha20",
            "isurus_hex_",
            "isurus_hmac_sha256",
            "isurus_honey_",
            "isurus_sha256",
            "isurus_load32_le",
            "isurus_load64_le",
            "isurus_poly1305_",
            "isurus_rotl32_raw",
            "isurus_rotr64_raw",
            "isurus_store32_le",
            "isurus_store64_le",
            "isurus_xchacha_",
        ]),
        "PQC_ENV" => any(&["isurus_pqc_"]),
        "AI_ML" => any(&[
            "isurus_autonomy_budget_check",
            "isurus_f64_sqrt_portable",
            "isurus_human_approve",
            "isurus_policy_ai_model_allowed",
            "isurus_raw_ai_infer",
        ]),
        "SIGNALS_V21" => any(&[
            "isurus_console_ctrl_handler",
            "isurus_json_escape",
            "isurus_jx_escape_",
            "isurus_posix_sig_handler",
            "isurus_signal_",
            "isurus_str_ends_with",
        ]),
        "TCP_V22" => any(&[
            "isurus_http_set_sock_timeouts",
            "isurus_io_poll_sleep_ms",
            "isurus_raw_tcp_",
            "isurus_tcp_accept_timeout",
            "isurus_tcp_close",
            "isurus_tcp_connect_timeout",
            "isurus_tcp_listen",
        ]),
        "REGEX_TIME_V24" => any(&[
            "isurus_civil_from_days",
            "isurus_days_from_civil",
            "isurus_parse_nd",
            "isurus_raw_time_parse_iso8601",
            "isurus_re_",
            "isurus_regex_match",
            "isurus_time_format_iso8601",
            "isurus_utf8_",
            "isurus_write_2d",
            "isurus_write_4d",
        ]),
        "DATA_V24" => any(&[
            "isurus_json_skip_",
            "isurus_raw_csv_parse_field",
            "isurus_raw_json_obj_get",
            "isurus_raw_json_parse_i64",
            "isurus_raw_toml_get",
        ]),
        "ASYNC_REACTOR_V24" => any(&[
            "isurus_hwkey_",
            "isurus_raw_hwkey_",
            "isurus_reactor_add",
            "isurus_reactor_mod",
            "isurus_reactor_close",
            "isurus_reactor_del",
            "isurus_reactor_new",
            "isurus_reactor_poll",
            "isurus_reactor_poll_events",
            "isurus_reactor_last_events",
            "isurus_reactor_last_events_tls",
            "ISURUS_IO_",
            "ISURUS_REACTOR_",
        ]),
        "STDLIB_V26" => any(&[
            "isurus_cli_",
            "isurus_clock_now_ns",
            "isurus_clock_now_s",
            "isurus_cstr_ptr_cmp",
            "isurus_csv_",
            "isurus_floor_div_i64",
            "isurus_http_ascii_lower",
            "isurus_http_path_has_traversal",
            "isurus_http_route_match",
            "isurus_jx_",
            "isurus_raw_cli_",
            "isurus_raw_csv_",
            "isurus_raw_fs_list_dir",
            "isurus_raw_http_route_param",
            "isurus_raw_json_array_",
            "isurus_raw_json_encode_",
            "isurus_raw_json_get_",
            "isurus_raw_json_has_key",
            "isurus_raw_json_is_valid",
            "isurus_raw_json_field_",
            "isurus_raw_json_object_1",
            "isurus_raw_json_object_2",
            "isurus_raw_json_object_3",
            "isurus_raw_json_object_build",
            "isurus_raw_json_quote",
            "isurus_raw_time_format_utc",
            "isurus_raw_time_parse_utc",
            "isurus_raw_toml_encode_kv",
            "isurus_raw_ws_decode_frame",
            "isurus_sha1",
            "isurus_str_format_i64",
            "isurus_time_format_tz",
            "isurus_toml_",
            "isurus_ws_accept_key",
            "isurus_ws_encode_text_frame",
        ]),
        "HTTP_WS_T2" => any(&[
            "isurus_ascii_tolower",
            "isurus_dup_slice",
            "isurus_h2_",
            "isurus_http_decode_chunked",
            "isurus_http_format_response",
            "isurus_http_format_response_ka",
            "isurus_http_format_response_len",
            "isurus_http_has_crlf",
            "isurus_http_parse_",
            "isurus_http_status_reason",
            "isurus_raw_http_decode_chunked",
            "isurus_raw_http_parse_header",
            "isurus_raw_ws_upgrade_response",
            "isurus_reactor_accept_nb",
            "isurus_reactor_recv_bytes_n",
            "isurus_reactor_recv_last_status",
            "isurus_reactor_recv_nb",
            "isurus_reactor_recv_nb_status",
            "isurus_reactor_recv_status_tls",
            "isurus_reactor_send_bytes_n",
            "isurus_reactor_send_nb",
            "isurus_reactor_send_nb_off",
            "isurus_reactor_set_nonblock",
            "ISURUS_RECV_",
            "isurus_str_contains_ci",
            "isurus_tarpit_close",
            "isurus_tarpit_new",
            "isurus_tarpit_tick",
            "isurus_tcp_listen_port",
            "isurus_tls_",
            "isurus_ws_is_upgrade",
        ]),
        "STRBUF" => any(&[
            "isurus_strbuf_",
            "ISURUS_STRBUF_",
        ]),
        "CONCURRENCY_V1" => any(&[
            "isurus_mono_now_",
            "isurus_cancel_",
            "isurus_timer_",
            "ISURUS_DEFINE_CHAN",
            "isurus_chan_",
        ]),
        _ => true,
    }
}

fn filter_runtime_header(rt: &str, body: &str, hook: &str) -> String {
    const ALL_SECS: &[&str] = &[
        "DECEPTION",
        "CRYPTO",
        "PQC_ENV",
        "AI_ML",
        "SIGNALS_V21",
        "TCP_V22",
        "REGEX_TIME_V24",
        "DATA_V24",
        "ASYNC_REACTOR_V24",
        "STDLIB_V26",
        "HTTP_WS_T2",
        "STRBUF",
        "CONCURRENCY_V1",
    ];
    let mut needed: HashSet<&str> = HashSet::new();
    for &sec in ALL_SECS {
        if rt_section_used(sec, body, hook) {
            needed.insert(sec);
        }
    }
    // Transitive dependency closure between optional sections.
    let mut changed = true;
    while changed {
        changed = false;
        let deps: &[(&str, &[&str])] = &[
            ("HTTP_WS_T2", &["STDLIB_V26"]),
            ("STDLIB_V26", &["SIGNALS_V21"]),
            ("ASYNC_REACTOR_V24", &["CRYPTO", "TCP_V22"]),
            ("TCP_V22", &["SIGNALS_V21"]),
            ("PQC_ENV", &["CRYPTO"]),
        ];
        for &(src, targets) in deps {
            if needed.contains(src) {
                for &t in targets {
                    if needed.insert(t) {
                        changed = true;
                    }
                }
            }
        }
        // Fine-grained cross-section deps for guarded helpers inside STDLIB_V26.
        let any_used = |needles: &[&str]| {
            needles
                .iter()
                .any(|n| body.contains(n) || hook.contains(n))
        };
        if any_used(&["isurus_raw_ws_decode_frame"]) {
            if needed.insert("CRYPTO") {
                changed = true;
            }
            if needed.insert("REGEX_TIME_V24") {
                changed = true;
            }
        }
        if any_used(&[
            "isurus_raw_time_format_utc",
            "isurus_raw_time_parse_utc",
            "isurus_time_format_tz",
        ]) {
            if needed.insert("REGEX_TIME_V24") {
                changed = true;
            }
        }
    }

    let mut out = String::with_capacity(rt.len() / 2);
    // A program that reads its own call stack keeps it in release builds too.
    if body.contains("isurus_backtrace_") {
        out.push_str("#define ISURUS_STACK_TRACE 1\n");
    }
    out.push_str("#define ISURUS_RT_SLIM 1\n");
    if !body.contains("isurus_rc_reuses") && !hook.contains("isurus_rc_reuses") {
        out.push_str("#define ISURUS_NO_REUSE_COUNT 1\n");
    }
    if !body.contains("isurus_rc_live()") && !hook.contains("isurus_rc_live()") {
        out.push_str("#define ISURUS_NO_LIVE_COUNT 1\n");
    }
    for &sec in ALL_SECS {
        if needed.contains(sec) {
            out.push_str(&format!("#define ISURUS_RT_NEED_{sec} 1\n"));
        }
    }

    let mut skipping: Option<String> = None;
    for line in rt.lines() {
        if let Some(ref cur) = skipping {
            let end_marker = format!("/* === ISURUS_RT_SEC:{cur}_END === */");
            if line == end_marker {
                skipping = None;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("/* === ISURUS_RT_SEC:") {
            if let Some(name) = rest.strip_suffix("_BEGIN === */") {
                if !needed.contains(name) {
                    skipping = Some(name.to_string());
                    continue;
                }
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn compute_mtd_seed(module_name: &str) -> u64 {
    if let Ok(raw) = std::env::var("ISURUS_MTD_SEED") {
        let trimmed = raw.trim();
        if let Ok(v) = trimmed.parse::<u64>() {
            return if v == 0 { 0x9e3779b97f4a7c15 } else { v };
        }
        let mut h: u64 = 0xcbf29ce484222325;
        for b in trimmed.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        return if h == 0 { 0x9e3779b97f4a7c15 } else { h };
    }
    let mut h: u64 = 0xcbf29ce484222325 ^ (module_name.len() as u64);
    for b in module_name.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    if h == 0 { 0x9e3779b97f4a7c15 } else { h }
}

fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    if x == 0 {
        x = 0x9e3779b97f4a7c15;
    }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn mtd_shuffled_indices(len: usize, seed: u64, tag: &str) -> Vec<usize> {
    let mut indices: Vec<usize> = (0..len).collect();
    if len <= 1 {
        return indices;
    }
    let mut state = seed;
    for b in tag.as_bytes() {
        state ^= *b as u64;
        state = state.wrapping_mul(0x100000001b3);
    }
    if state == 0 {
        state = 0x9e3779b97f4a7c15;
    }
    for i in (1..len).rev() {
        let j = (xorshift64(&mut state) as usize) % (i + 1);
        indices.swap(i, j);
    }
    indices
}

#[derive(Clone)]
struct MockRestoreEntry {
    op_name: String,
    prev_fn_var: String,
    prev_env_var: String,
    rc_depth: usize,
}

struct CGen<'a> {
    module: &'a Module,
    type_info: &'a TypeInfo,
    perceus: PerceusPlan,
    range_plan: RangePlan,
    structs: HashMap<String, &'a StructDecl>,
    enums: HashMap<String, &'a EnumDecl>,
    type_graph: TypeGraph,
    /// Set while emitting an `==`, `debug` or `to_json` body that has a `depth`
    /// parameter, which calls into other recursive types pass on.
    depth_aware: bool,
    /// Containers the current `to_json` body has open at the value being written.
    json_containers: usize,
    out: String,
    tmp_id: usize,
    rc_scopes: Vec<Vec<(String, String)>>,
    zeroize_scopes: Vec<Vec<String>>,
    loop_rc_depths: Vec<usize>,
    /// Loop-hoisted immutable `str_len(var)` cache: stack of maps `var -> tmp_name`.
    hoisted_str_lens: Vec<HashMap<String, String>>,
    /// Owned temporaries, with their C type, to release after the statement.
    temp_drops: Vec<Vec<(String, String)>>,
    /// Payload expressions that leave the function inside a returned value. They
    /// take over the references of owned locals instead of adding one.
    returned_payloads: HashSet<Span>,
    /// Owned locals already moved into the value being returned. Each one has a
    /// single reference to give away.
    moved_locals: HashSet<String>,
    /// `match` and `for` bindings in scope, which never own their value, with
    /// the number of `rc_scopes` open when each was declared.
    borrowed_bindings: Vec<(String, usize)>,
    /// Open `scope` blocks, with the number of `rc_scopes` open outside each.
    scope_stack: Vec<(String, usize)>,
    mock_stack: Vec<Vec<MockRestoreEntry>>,
    trampolines: String,
    fn_locals: HashSet<String>,
    fn_wrappers: HashSet<String>,
    fn_has_frame: bool,
    pqc_structs: &'a [StructDecl],
    emits_mlkem: bool,
    emits_xwing: bool,
    emits_mldsa: bool,
    emits_hybrid_sig: bool,
    emits_ed25519: bool,
    emits_argon2: bool,
    emits_live_net: bool,
    emits_async_runtime: bool,
    emits_pqc_bridge_mldsa: bool,
    emits_pqc_bridge_mlkem: bool,
    emits_pqc_bridge_xwing: bool,
    emits_http_server_live: bool,
    emits_httpd: bool,
    emits_structured_async: bool,
    emits_c10k_net: bool,
    emits_ffi_runtime: bool,
    pending_stdlib_wrappers: Vec<(&'static str, &'static str)>,
    pending_opt_res_rc_defs: Vec<String>,
    hardened: bool,
    mtd_seed: u64,
    debug: bool,
    source_map: SourceMap,
    line_emitter: LineEmitter,
    mocked_ops: HashSet<String>,
    mock_restore_stack: Vec<Vec<(String, String, String)>>,
}

impl<'a> CGen<'a> {
    fn fn_needs_frame(&self, f: &FnDecl) -> bool {
        if f.name == "main" || !f.pre.is_empty() || !f.post.is_empty() {
            return true;
        }
        !f.body.iter().all(|s| self.stmt_is_pure_leaf(s))
    }

    fn stmt_is_pure_leaf(&self, stmt: &Stmt) -> bool {
        match stmt {
            Stmt::Let { value, .. }
            | Stmt::Assign { value, .. }
            | Stmt::FieldAssign { value, .. } => self.expr_is_pure_leaf(value),
            // The bounds check reports a stack trace, so the frame must stay.
            Stmt::IndexAssign { .. } => false,
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.expr_is_pure_leaf(cond)
                    && then_body.iter().all(|s| self.stmt_is_pure_leaf(s))
                    && else_body.iter().all(|s| self.stmt_is_pure_leaf(s))
            }
            Stmt::While {
                cond,
                invariants,
                body,
                ..
            } => {
                invariants.is_empty()
                    && self.expr_is_pure_leaf(cond)
                    && body.iter().all(|s| self.stmt_is_pure_leaf(s))
            }
            Stmt::For {
                iter,
                invariants,
                body,
                ..
            } => {
                invariants.is_empty()
                    && self.expr_is_pure_leaf(iter)
                    && body.iter().all(|s| self.stmt_is_pure_leaf(s))
            }
            Stmt::Match {
                scrutinee, arms, ..
            } => {
                self.expr_is_pure_leaf(scrutinee)
                    && arms
                        .iter()
                        .all(|a| a.body.iter().all(|s| self.stmt_is_pure_leaf(s)))
            }
            Stmt::Scope { body, .. } => body.iter().all(|s| self.stmt_is_pure_leaf(s)),
            Stmt::Mock { .. } => false,
            Stmt::Spawn { .. } => false,
            Stmt::Return { value, .. } => value.as_ref().map_or(true, |e| self.expr_is_pure_leaf(e)),
            Stmt::Continue { .. } | Stmt::Break { .. } => true,
            Stmt::Expr { expr, .. } => self.expr_is_pure_leaf(expr),
        }
    }

    fn expr_is_pure_leaf(&self, expr: &Expr) -> bool {
        match &expr.kind {
            ExprKind::Int(_)
            | ExprKind::UInt(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Str(_)
            | ExprKind::Ident(_)
            | ExprKind::OptNone => true,
            ExprKind::FStr(parts) => {
                parts.is_empty()
                    || (parts.len() == 1 && matches!(parts[0], FStrPart::Literal(_)))
            }
            ExprKind::Cast { expr: inner, .. } => self.expr_is_pure_leaf(inner),
            ExprKind::Unary { op, expr: inner } => {
                if *op == UnaryOp::Neg
                    && matches!(self.type_info.expr_types.get(&inner.span), Some(Type::I64))
                    && !self.range_plan.can_elide_overflow(expr.span)
                {
                    return false;
                }
                self.expr_is_pure_leaf(inner)
            }
            ExprKind::Binary { op, left, right } => {
                let int_tag = self
                    .type_info
                    .expr_types
                    .get(&left.span)
                    .and_then(|lty| match lty {
                        Type::I64 => Some("i64"),
                        Type::U8 => Some("u8"),
                        Type::U32 => Some("u32"),
                        Type::U64 => Some("u64"),
                        _ => None,
                    });
                if let Some(tag) = int_tag {
                    if matches!(
                        op,
                        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod
                    ) {
                        let elided = tag == "i64" && self.range_plan.can_elide_overflow(expr.span);
                        if !elided {
                            return false;
                        }
                    } else if matches!(op, BinOp::Shl | BinOp::Shr) {
                        return false;
                    }
                }
                self.expr_is_pure_leaf(left) && self.expr_is_pure_leaf(right)
            }
            ExprKind::Call { .. }
            | ExprKind::MethodCall { .. }
            | ExprKind::Index { .. }
            | ExprKind::VecLit { .. }
            | ExprKind::MapLit { .. }
            | ExprKind::Range { .. }
            | ExprKind::Try(_)
            | ExprKind::Spawn(_)
            | ExprKind::Await(_)
            | ExprKind::Closure { .. } => false,
            ExprKind::StructLit { fields, .. } => {
                fields.iter().all(|(_, e)| self.expr_is_pure_leaf(e))
            }
            ExprKind::EnumLit { payload, .. } => {
                payload.as_ref().map_or(true, |e| self.expr_is_pure_leaf(e))
            }
            ExprKind::FieldAccess { object, .. } => self.expr_is_pure_leaf(object),
            ExprKind::OptSome(inner) | ExprKind::ResOk(inner) | ExprKind::ResErr(inner) => {
                self.expr_is_pure_leaf(inner)
            }
            ExprKind::If {
                cond,
                then_expr,
                else_expr,
            } => {
                self.expr_is_pure_leaf(cond)
                    && self.expr_is_pure_leaf(then_expr)
                    && self.expr_is_pure_leaf(else_expr)
            }
            ExprKind::MatchExpr { scrutinee, arms } => {
                self.expr_is_pure_leaf(scrutinee)
                    && arms.iter().all(|a| self.expr_is_pure_leaf(&a.expr))
            }
        }
    }

    /// Conservatively lowers a pure, non-trapping, side-effect-free `i64`
    /// expression to C99 for speculative evaluation inside `isurus_i64_select`.
    /// Returns `None` for any expression that could trap, trigger C99 UB,
    /// allocate/drop RC values, emit prelude statements, or have side effects.
    fn emit_pure_i64_select_expr(&self, expr: &Expr) -> Option<String> {
        if !matches!(self.type_info.expr_types.get(&expr.span), Some(Type::I64)) {
            return None;
        }
        match &expr.kind {
            ExprKind::Int(n) => {
                if *n == i64::MIN {
                    Some("INT64_MIN".to_string())
                } else {
                    Some(format!("((int64_t){}LL)", n))
                }
            }
            ExprKind::Ident(s) => Some(s.clone()),
            ExprKind::Unary {
                op: UnaryOp::BitNot,
                expr: inner,
            } => {
                let inner_c = self.emit_pure_i64_select_expr(inner)?;
                Some(format!("(~({}))", inner_c))
            }
            ExprKind::Binary { op, left, right } => match op {
                BinOp::BitAnd | BinOp::BitOr | BinOp::BitXor => {
                    let lc = self.emit_pure_i64_select_expr(left)?;
                    let rc = self.emit_pure_i64_select_expr(right)?;
                    Some(format!("({} {} {})", lc, op.symbol(), rc))
                }
                BinOp::Add | BinOp::Sub | BinOp::Mul
                    if self.range_plan.can_elide_overflow(expr.span) =>
                {
                    // Use two's-complement wrapping helpers so speculative evaluation
                    // of an untaken branch cannot trigger C99 signed overflow UB.
                    let lc = self.emit_pure_i64_select_expr(left)?;
                    let rc = self.emit_pure_i64_select_expr(right)?;
                    let helper = match op {
                        BinOp::Add => "isurus_i64_wrapping_add",
                        BinOp::Sub => "isurus_i64_wrapping_sub",
                        BinOp::Mul => "isurus_i64_wrapping_mul",
                        _ => unreachable!(),
                    };
                    Some(format!("{}({}, {})", helper, lc, rc))
                }
                _ => None,
            },
            _ => None,
        }
    }

    fn try_match_i64_select<'b>(
        &self,
        then_body: &'b [Stmt],
        else_body: &'b [Stmt],
    ) -> Option<(&'b str, String, String)> {
        let ([Stmt::Assign {
            name: then_name,
            value: then_val,
            ..
        }], [Stmt::Assign {
            name: else_name,
            value: else_val,
            ..
        }]) = (then_body, else_body)
        else {
            return None;
        };
        if then_name != else_name {
            return None;
        }
        let is_rc_target = self
            .rc_scopes
            .iter()
            .rev()
            .flat_map(|s| s.iter())
            .any(|(vn, _)| vn == then_name);
        if is_rc_target {
            return None;
        }
        let then_c = self.emit_pure_i64_select_expr(then_val)?;
        let else_c = self.emit_pure_i64_select_expr(else_val)?;
        Some((then_name.as_str(), then_c, else_c))
    }

    fn lookup_hoisted_str_len(&self, name: &str) -> Option<&str> {
        for scope in self.hoisted_str_lens.iter().rev() {
            if let Some(tmp) = scope.get(name) {
                return Some(tmp.as_str());
            }
        }
        None
    }

    fn collect_str_len_idents_expr(&self, expr: &Expr, out: &mut Vec<String>) {
        match &expr.kind {
            ExprKind::Call { callee, args } => {
                if callee == "str_len" && args.len() == 1 {
                    if let ExprKind::Ident(var) = &args[0].kind {
                        if !out.contains(var) {
                            out.push(var.clone());
                        }
                    }
                }
                for a in args {
                    self.collect_str_len_idents_expr(a, out);
                }
            }
            ExprKind::MethodCall {
                receiver,
                method,
                args,
            } => {
                if method == "len"
                    && args.is_empty()
                    && matches!(self.type_info.expr_types.get(&receiver.span), Some(Type::Str))
                {
                    if let ExprKind::Ident(var) = &receiver.kind {
                        if !out.contains(var) {
                            out.push(var.clone());
                        }
                    }
                }
                self.collect_str_len_idents_expr(receiver, out);
                for a in args {
                    self.collect_str_len_idents_expr(a, out);
                }
            }
            ExprKind::Binary { left, right, .. } => {
                self.collect_str_len_idents_expr(left, out);
                self.collect_str_len_idents_expr(right, out);
            }
            ExprKind::Unary { expr: inner, .. } => self.collect_str_len_idents_expr(inner, out),
            ExprKind::FieldAccess { object, .. } => self.collect_str_len_idents_expr(object, out),
            ExprKind::Index { object, index } => {
                self.collect_str_len_idents_expr(object, out);
                self.collect_str_len_idents_expr(index, out);
            }
            ExprKind::Range { start, end, .. } => {
                self.collect_str_len_idents_expr(start, out);
                self.collect_str_len_idents_expr(end, out);
            }
            ExprKind::StructLit { fields, .. } => {
                for (_, fe) in fields {
                    self.collect_str_len_idents_expr(fe, out);
                }
            }
            ExprKind::EnumLit {
                payload: Some(p), ..
            } => self.collect_str_len_idents_expr(p, out),
            ExprKind::VecLit { elems, .. } => {
                for it in elems {
                    self.collect_str_len_idents_expr(it, out);
                }
            }
            _ => {}
        }
    }

    fn collect_str_len_idents_stmt(&self, stmt: &Stmt, out: &mut Vec<String>) {
        match stmt {
            Stmt::Let { value, .. }
            | Stmt::Assign { value, .. }
            | Stmt::FieldAssign { value, .. } => {
                self.collect_str_len_idents_expr(value, out);
            }
            Stmt::IndexAssign { target, value, .. } => {
                self.collect_str_len_idents_expr(target, out);
                self.collect_str_len_idents_expr(value, out);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.collect_str_len_idents_expr(cond, out);
                for s in then_body {
                    self.collect_str_len_idents_stmt(s, out);
                }
                for s in else_body {
                    self.collect_str_len_idents_stmt(s, out);
                }
            }
            Stmt::While { cond, body, .. } => {
                self.collect_str_len_idents_expr(cond, out);
                for s in body {
                    self.collect_str_len_idents_stmt(s, out);
                }
            }
            Stmt::For { iter, body, .. } => {
                self.collect_str_len_idents_expr(iter, out);
                for s in body {
                    self.collect_str_len_idents_stmt(s, out);
                }
            }
            Stmt::Scope { body, .. } => {
                for s in body {
                    self.collect_str_len_idents_stmt(s, out);
                }
            }
            Stmt::Match { scrutinee, arms, .. } => {
                self.collect_str_len_idents_expr(scrutinee, out);
                for arm in arms {
                    for s in &arm.body {
                        self.collect_str_len_idents_stmt(s, out);
                    }
                }
            }
            Stmt::Return { value: Some(v), .. } => self.collect_str_len_idents_expr(v, out),
            Stmt::Expr { expr, .. } => self.collect_str_len_idents_expr(expr, out),
            Stmt::Return { value: None, .. }
            | Stmt::Break { .. }
            | Stmt::Continue { .. }
            | Stmt::Spawn { .. } => {}
            Stmt::Mock { body, .. } => {
                for s in body {
                    self.collect_str_len_idents_stmt(s, out);
                }
            }
        }
    }

    fn collect_mutated_or_shadowed_idents(stmts: &[Stmt], out: &mut HashSet<String>) {
        for s in stmts {
            match s {
                Stmt::Let { name, .. } | Stmt::Assign { name, .. } => {
                    out.insert(name.clone());
                }
                Stmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    Self::collect_mutated_or_shadowed_idents(then_body, out);
                    Self::collect_mutated_or_shadowed_idents(else_body, out);
                }
                Stmt::While { body, .. } | Stmt::Scope { body, .. } => {
                    Self::collect_mutated_or_shadowed_idents(body, out);
                }
                Stmt::For {
                    var, val_var, body, ..
                } => {
                    out.insert(var.clone());
                    if let Some(vv) = val_var {
                        out.insert(vv.clone());
                    }
                    Self::collect_mutated_or_shadowed_idents(body, out);
                }
                Stmt::Match { arms, .. } => {
                    for arm in arms {
                        let mut pbinds = Vec::new();
                        arm.pattern.collect_bindings(&mut pbinds);
                        for b in pbinds {
                            out.insert(b);
                        }
                        Self::collect_mutated_or_shadowed_idents(&arm.body, out);
                    }
                }
                Stmt::Mock { body, .. } => {
                    Self::collect_mutated_or_shadowed_idents(body, out);
                }
                Stmt::FieldAssign { .. }
                | Stmt::IndexAssign { .. }
                | Stmt::Return { .. }
                | Stmt::Expr { .. }
                | Stmt::Break { .. }
                | Stmt::Continue { .. }
                | Stmt::Spawn { .. } => {}
            }
        }
    }

    fn match_while_gt_one(cond: &Expr) -> Option<&str> {
        match &cond.kind {
            ExprKind::Binary {
                op: BinOp::Gt,
                left,
                right,
            } => match (&left.kind, &right.kind) {
                (ExprKind::Ident(n), ExprKind::Int(k)) if *k >= 1 => Some(n.as_str()),
                _ => None,
            },
            ExprKind::Binary {
                op: BinOp::Ge,
                left,
                right,
            } => match (&left.kind, &right.kind) {
                (ExprKind::Ident(n), ExprKind::Int(k)) if *k >= 2 => Some(n.as_str()),
                _ => None,
            },
            _ => None,
        }
    }

    fn match_even_parity_cond(cond: &Expr, var: &str) -> bool {
        let ExprKind::Binary {
            op: BinOp::Eq,
            left,
            right,
        } = &cond.kind
        else {
            return false;
        };
        let is_zero = matches!(right.kind, ExprKind::Int(0));
        if !is_zero {
            return false;
        }
        match &left.kind {
            ExprKind::Binary {
                op: BinOp::Mod,
                left: l,
                right: r,
            } => {
                matches!(&l.kind, ExprKind::Ident(n) if n == var)
                    && matches!(r.kind, ExprKind::Int(2))
            }
            ExprKind::Binary {
                op: BinOp::BitAnd,
                left: l,
                right: r,
            } => {
                matches!(&l.kind, ExprKind::Ident(n) if n == var)
                    && matches!(r.kind, ExprKind::Int(1))
            }
            _ => false,
        }
    }

    fn is_div_by_two(expr: &Expr, var: &str) -> bool {
        matches!(
            &expr.kind,
            ExprKind::Binary {
                op: BinOp::Div,
                left,
                right,
            } if matches!(&left.kind, ExprKind::Ident(n) if n == var)
                && matches!(right.kind, ExprKind::Int(2))
        )
    }

    fn is_three_n_plus_one(expr: &Expr, var: &str) -> bool {
        let ExprKind::Binary {
            op: BinOp::Add,
            left,
            right,
        } = &expr.kind
        else {
            return false;
        };
        let (mul_part, one_part) = if matches!(right.kind, ExprKind::Int(1)) {
            (left.as_ref(), right.as_ref())
        } else if matches!(left.kind, ExprKind::Int(1)) {
            (right.as_ref(), left.as_ref())
        } else {
            return false;
        };
        let _ = one_part;
        match &mul_part.kind {
            ExprKind::Binary {
                op: BinOp::Mul,
                left: l,
                right: r,
            } => {
                (matches!(l.kind, ExprKind::Int(3))
                    && matches!(&r.kind, ExprKind::Ident(n) if n == var))
                    || (matches!(r.kind, ExprKind::Int(3))
                        && matches!(&l.kind, ExprKind::Ident(n) if n == var))
            }
            _ => false,
        }
    }

    /// Lowers `if n % 2 == 0 { n = n / 2 } else { n = 3 * n + 1 }` inside a
    /// `while n > K` (`K >= 1`) loop to a single branchless `isurus_i64_select`
    /// with an exact overflow trap (`exit(106)`) when `odd && n > (INT64_MAX - 1) / 3`.
    fn try_emit_collatz_step_if(
        &mut self,
        var: &str,
        cond: &Expr,
        then_body: &[Stmt],
        else_body: &[Stmt],
        indent: usize,
    ) -> bool {
        if !matches!(self.type_info.expr_types.get(&cond.span), Some(Type::Bool)) {
            return false;
        }
        if !Self::match_even_parity_cond(cond, var) {
            return false;
        }
        let (
            [Stmt::Assign {
                name: tn,
                value: tv,
                ..
            }],
            [Stmt::Assign {
                name: en,
                value: ev,
                ..
            }],
        ) = (then_body, else_body)
        else {
            return false;
        };
        if tn != var || en != var {
            return false;
        }
        if !matches!(self.type_info.expr_types.get(&tv.span), Some(Type::I64))
            || !matches!(self.type_info.expr_types.get(&ev.span), Some(Type::I64))
        {
            return false;
        }
        if !Self::is_div_by_two(tv, var) || !Self::is_three_n_plus_one(ev, var) {
            return false;
        }
        let pad = "    ".repeat(indent);
        let odd_tmp = self.fresh_tmp("odd");
        let even_tmp = self.fresh_tmp("even");
        let next_odd_tmp = self.fresh_tmp("nodd");
        self.out.push_str(&format!(
            "{}{{\n\
             {pad}    bool {odd_tmp} = ((({var}) & ((int64_t)1LL)) != ((int64_t)0LL));\n\
             {pad}    if (ISURUS_UNLIKELY({odd_tmp} && (({var}) > ((int64_t)3074457345618258602LL)))) isurus_arith_fail(\"+\");\n\
             {pad}    int64_t {even_tmp} = (int64_t)((uint64_t)({var}) >> 1);\n\
             {pad}    int64_t {next_odd_tmp} = (int64_t)(((uint64_t)({var}) * 3ULL) + 1ULL);\n\
             {pad}    {var} = isurus_i64_select({odd_tmp}, {next_odd_tmp}, {even_tmp});\n\
             {pad}}}\n",
            pad
        ));
        true
    }

    fn stmt_span(stmt: &Stmt) -> Span {
        match stmt {
            Stmt::Let { span, .. }
            | Stmt::Assign { span, .. }
            | Stmt::FieldAssign { span, .. }
            | Stmt::IndexAssign { span, .. }
            | Stmt::If { span, .. }
            | Stmt::While { span, .. }
            | Stmt::For { span, .. }
            | Stmt::Match { span, .. }
            | Stmt::Scope { span, .. }
            | Stmt::Mock { span, .. }
            | Stmt::Spawn { span, .. }
            | Stmt::Return { span, .. }
            | Stmt::Continue { span }
            | Stmt::Break { span }
            | Stmt::Expr { span, .. } => *span,
        }
    }

    fn emit_line_directive(&mut self, span: Span) {
        if !self.debug {
            return;
        }
        let fallback = format!("{}.isr", self.module.name);
        self.line_emitter.push_span(
            &mut self.out,
            &self.source_map,
            span.file_id,
            span.line,
            &fallback,
        );
    }

    fn is_pg_builtin(&self, name: &str, f: &FnDecl) -> bool {
        self.type_info.uses_pg
            && pg::BUILTINS.contains(&name)
            && !self.type_info.pg_shadowed.contains(name)
            && !f.params.iter().any(|param| param.name == name)
            && !self.fn_locals.contains(name)
    }

    /// `#[derive(Row)]`: one `<S>_from_row` per struct, erroring with the column name.
    fn emit_row_derives(&self) -> String {
        let mut out = String::new();
        for s in &self.module.structs {
            if !s.derives.iter().any(|d| d == pg::DERIVE) {
                continue;
            }
            let name = &s.name;
            let ct = format!("isurus_struct_{name}");
            let res = format!("isurus_res_{name}_str");
            out.push_str(&format!(
                "static inline {res} isurus_fn_{name}_from_row(isurus_struct_PgRow row) {{\n    {ct} out;\n    isurus_opt_str cell;\n    const char* why = \"\";\n    memset(&out, 0, sizeof(out));\n    cell = isurus_opt_str_none();\n    (void)row;\n    (void)cell;\n    (void)why;\n"
            ));
            for field in &s.fields {
                let col = &field.name;
                let (optional, ty) = match &field.ty {
                    Type::Opt(inner) => (true, inner.as_ref()),
                    other => (false, other),
                };
                let slot = format!("out.{col}");
                let target = if optional { "value".to_string() } else { slot.clone() };
                let set = match ty {
                    Type::Str => format!("{target} = isurus_str_inc(cell.value);"),
                    Type::Secret(_) | Type::Untrusted(_) => {
                        format!("{target}.value = isurus_str_inc(cell.value);")
                    }
                    Type::Bool => format!(
                        "if (!isurus_pg_parse_bool(cell.value, &{target})) {{ why = \"column '{col}': not a bool\"; goto fail; }}"
                    ),
                    Type::F32 | Type::F64 => format!(
                        "{{ double n; if (!isurus_pg_parse_f64(cell.value, &n)) {{ why = \"column '{col}': not a number\"; goto fail; }} {target} = ({})n; }}",
                        self.c_type(ty)
                    ),
                    Type::U64 => format!(
                        "if (!isurus_pg_parse_u64(cell.value, &{target})) {{ why = \"column '{col}': not a u64\"; goto fail; }}"
                    ),
                    _ => {
                        let (lo, hi) = match ty {
                            Type::U8 => ("0", "UINT8_MAX"),
                            Type::U32 => ("0", "UINT32_MAX"),
                            _ => ("INT64_MIN", "INT64_MAX"),
                        };
                        format!(
                            "{{ int64_t n; if (!isurus_pg_parse_i64(cell.value, {lo}, {hi}, &n)) {{ why = \"column '{col}': not a {}\"; goto fail; }} {target} = ({})n; }}",
                            ty.display(),
                            self.c_type(ty)
                        )
                    }
                };
                out.push_str(&format!(
                    "    switch (isurus_pg_row_cell(row, \"{col}\", &cell)) {{\n    case 1: why = \"column '{col}': not in the row\"; goto fail;\n    case 2: why = \"column '{col}': appears more than once\"; goto fail;\n    default: break;\n    }}\n"
                ));
                if optional {
                    let opt = self.c_type(&field.ty);
                    let inner = self.c_type(ty);
                    out.push_str(&format!(
                        "    if (cell.is_some) {{\n        {inner} value;\n        memset(&value, 0, sizeof(value));\n        {set}\n        {slot} = {opt}_some(value);\n    }} else {{\n        {slot} = {opt}_none();\n    }}\n"
                    ));
                } else {
                    out.push_str(&format!(
                        "    if (!cell.is_some) {{ why = \"column '{col}': NULL in a non-opt field\"; goto fail; }}\n    {set}\n"
                    ));
                }
            }
            out.push_str(&format!("    return {res}_ok(out);\n"));
            if !s.fields.is_empty() {
                out.push_str("fail:\n");
                for field in s.fields.iter().filter(|f| self.ty_needs_rc(&f.ty)) {
                    let fct = self.c_type(&field.ty);
                    out.push_str(&format!("    {fct}_dec(out.{});\n", field.name));
                }
                out.push_str(&format!("    return {res}_err(why);\n"));
            }
            out.push_str("}\n");
        }
        out
    }

    /// The C type of a managed value that a call statement drops on the floor.
    /// Only calls that are known to return an owned value: program functions and
    /// the PostgreSQL built-ins.
    fn discarded_call_owner(&self, expr: &Expr, f: &FnDecl) -> Option<String> {
        let call = match &expr.kind {
            ExprKind::Try(inner) => &inner.kind,
            kind => kind,
        };
        let ExprKind::Call { callee, .. } = call else {
            return None;
        };
        let owned = self.is_pg_builtin(callee, f)
            || (self.module.functions.iter().any(|fun| fun.name == *callee && !fun.is_extern)
                && !f.params.iter().any(|p| p.name == *callee)
                && !self.fn_locals.contains(callee.as_str()));
        let ty = self.type_info.expr_types.get(&expr.span)?;
        (owned && *ty != Type::Str && self.is_managed_ty(ty)).then(|| self.c_type(ty))
    }

    /// C glue for the `httpd_*` built-ins of the concurrent HTTP server. Each
    /// piece is emitted only when used, after the program's types.
    fn emit_httpd_glue(&mut self, callee: &str) {
        self.emits_http_server_live = true;
        self.emits_httpd = true;
        if !self.fn_wrappers.insert(format!("__{callee}")) {
            return;
        }
        let code = match callee {
            "httpd_listen" => "static inline isurus_res_i64_str isurus_stdlib_httpd_listen(isurus_str host, int64_t port) {\n    int64_t h = isurus_hsv_listen(host, port);\n    return h >= 0 ? isurus_res_i64_str_ok(h) : isurus_res_i64_str_err(\"httpd_listen failed\");\n}\n\n".to_string(),
            "httpd_port" => "static inline int64_t isurus_stdlib_httpd_port(int64_t srv) { return isurus_hsv_port(srv); }\n\n".to_string(),
            "httpd_stop" => "static inline bool isurus_stdlib_httpd_stop(int64_t srv) { return isurus_hsv_stop(srv); }\n\n".to_string(),
            _ => {
                let request = Type::Named("Request".to_string());
                let response = Type::Named("Response".to_string());
                let fn_ct = self.c_type(&Type::Fn(vec![request], Box::new(response), Vec::new()));
                HTTPD_SERVE_GLUE.replace("@FN@", &fn_ct)
            }
        };
        self.trampolines.push_str(&code);
    }

    fn pqc_builtin(&mut self, name: &str, f: &FnDecl) -> Option<pqc::Builtin> {
        if !self.module.functions.iter().any(|fun| fun.name == name)
            && !f.params.iter().any(|param| param.name == name)
            && !self.fn_locals.contains(name)
        {
            let builtin = pqc::builtin(name)?;
            self.emits_mlkem |= !builtin.xwing && !builtin.mldsa && !builtin.hybrid_sig;
            self.emits_xwing |= builtin.xwing;
            self.emits_mldsa |= builtin.mldsa;
            self.emits_hybrid_sig |= builtin.hybrid_sig;
            Some(builtin)
        } else {
            None
        }
    }

    fn fresh_tmp(&mut self, prefix: &str) -> String {
        self.tmp_id += 1;
        format!("__isurus_{}_{}", prefix, self.tmp_id)
    }

    fn c_type(&self, ty: &Type) -> String {
        match ty {
            Type::I64 => "int64_t".to_string(),
            Type::U8 => "uint8_t".to_string(),
            Type::U32 => "uint32_t".to_string(),
            Type::U64 => "uint64_t".to_string(),
            Type::F32 => "float".to_string(),
            Type::F64 => "double".to_string(),
            Type::Bool => "bool".to_string(),
            Type::Str => "isurus_str".to_string(),
            Type::Unit => "void".to_string(),
            Type::Ptr => "void*".to_string(),
            Type::PtrT(inner) => if matches!(inner.as_ref(), Type::CVoid) { "const void*".to_string() } else { format!("const {}*", self.c_type(inner)) },
            Type::MutPtrT(inner) => if matches!(inner.as_ref(), Type::CVoid) { "void*".to_string() } else { format!("{}*", self.c_type(inner)) },
            Type::CStr => "const char*".to_string(),
            Type::CInt => "int".to_string(),
            Type::CUInt => "unsigned int".to_string(),
            Type::CLong => "long".to_string(),
            Type::CULong => "unsigned long".to_string(),
            Type::CShort => "short".to_string(),
            Type::CUShort => "unsigned short".to_string(),
            Type::CChar => "char".to_string(),
            Type::CUChar => "unsigned char".to_string(),
            Type::CSize => "size_t".to_string(),
            Type::CSSize => "ptrdiff_t".to_string(),
            Type::CFloat => "float".to_string(),
            Type::CDouble => "double".to_string(),
            Type::CVoid => "void".to_string(),
            Type::Bytes(n) => format!("isurus_bytes_{}", n),
            Type::Tensor(_, _) => format!("isurus_{}", ty.c_mangled()),
            Type::Secret(inner) => format!("isurus_secret_{}", inner.c_mangled()),
            Type::Untrusted(inner) => format!("isurus_untrusted_{}", inner.c_mangled()),
            Type::Canary(inner) => format!("isurus_canary_{}", inner.c_mangled()),
            Type::Uncertain(inner) => format!("isurus_uncertain_{}", inner.c_mangled()),
            Type::Named(n) => {
                if self.module.opaque_types.iter().any(|o| o.name == *n) {
                    format!("isurus_opaque_{}", n)
                } else if self.structs.contains_key(n) {
                    format!("isurus_struct_{}", n)
                } else {
                    format!("isurus_enum_{}", n)
                }
            }
            Type::GenericInst(_, _) => {
                let m = ty.c_mangled();
                if self.structs.contains_key(&m) {
                    format!("isurus_struct_{}", m)
                } else {
                    format!("isurus_enum_{}", m)
                }
            }
            Type::Opt(inner) => format!("isurus_opt_{}", inner.c_mangled()),
            Type::Res(ok, err) => format!("isurus_res_{}_{}", ok.c_mangled(), err.c_mangled()),
            Type::Vec(inner) => format!("isurus_vec_{}", inner.c_mangled()),
            Type::Iter(inner) => format!("isurus_iter_{}", inner.c_mangled()),
            Type::Chan(inner) => format!("isurus_chan_{}", inner.c_mangled()),
            Type::Task(_) => "isurus_task_handle_t".to_string(),
            Type::Map(k, v) => format!("isurus_map_{}_{}", k.c_mangled(), v.c_mangled()),
            Type::Fn(_, _, _) => format!("isurus_{}", ty.c_mangled()),
            Type::DynTrait(name) => format!("IsurusDyn_{}", name),
        }
    }

    fn uses_user_type(ty: &Type) -> bool {
        match ty {
            Type::I64 | Type::U8 | Type::U32 | Type::U64 | Type::F32 | Type::F64 | Type::Bool | Type::Str | Type::Unit | Type::Ptr | Type::CStr | Type::CInt | Type::CUInt | Type::CLong | Type::CULong | Type::CShort | Type::CUShort | Type::CChar | Type::CUChar | Type::CSize | Type::CSSize | Type::CFloat | Type::CDouble | Type::CVoid | Type::Bytes(_) | Type::Tensor(_, _) => false,
            Type::PtrT(i) | Type::MutPtrT(i) => Self::uses_user_type(i),
            Type::Named(_) | Type::GenericInst(_, _) | Type::DynTrait(_) => true,
            Type::Opt(i) | Type::Vec(i) | Type::Iter(i) | Type::Chan(i) | Type::Task(i) | Type::Secret(i) | Type::Untrusted(i) | Type::Canary(i) | Type::Uncertain(i) => Self::uses_user_type(i),
            Type::Res(o, e) | Type::Map(o, e) => Self::uses_user_type(o) || Self::uses_user_type(e),
            Type::Fn(ps, r, _) => ps.iter().any(Self::uses_user_type) || Self::uses_user_type(r),
        }
    }

    fn named_has_rc_inner(&self, name: &str, visited: &mut HashSet<String>) -> bool {
        if self.type_graph.is_recursive(name) {
            return true;
        }
        if !visited.insert(name.to_string()) {
            return false;
        }
        if let Some(s) = self.structs.get(name) {
            return s
                .fields
                .iter()
                .any(|f| self.type_has_rc_inner(&f.ty, visited));
        }
        self.enums.get(name).is_some_and(|e| {
            e.variants
                .iter()
                .filter_map(|v| v.payload.as_ref())
                .any(|ty| self.type_has_rc_inner(ty, visited))
        })
    }

    /// True when a value of `ty` owns heap/RC payload that must be dropped.
    fn type_has_rc_inner(&self, ty: &Type, visited: &mut HashSet<String>) -> bool {
        match ty {
            Type::Str => true,
            Type::Opt(inner)
            | Type::Secret(inner)
            | Type::Untrusted(inner)
            | Type::Canary(inner)
            | Type::Uncertain(inner) => self.type_has_rc_inner(inner, visited),
            Type::Res(ok, err) => {
                self.type_has_rc_inner(ok, visited) || self.type_has_rc_inner(err, visited)
            }
            t if t.is_rc() => true,
            Type::Named(n) => self.named_has_rc_inner(n, visited),
            _ => false,
        }
    }

    fn ty_needs_rc(&self, ty: &Type) -> bool {
        let mut visited = HashSet::new();
        self.type_has_rc_inner(ty, &mut visited)
    }

    fn named_has_rc(&self, name: &str) -> bool {
        let mut visited = HashSet::new();
        self.named_has_rc_inner(name, &mut visited)
    }

    fn is_managed_ty(&self, ty: &Type) -> bool {
        match ty {
            Type::Str => true,
            t if t.is_rc() => true,
            Type::Named(n) => self.named_has_rc(n),
            Type::Opt(inner)
            | Type::Secret(inner)
            | Type::Untrusted(inner)
            | Type::Canary(inner)
            | Type::Uncertain(inner) => self.is_managed_ty(inner),
            Type::Res(ok, err) => self.is_managed_ty(ok) || self.is_managed_ty(err),
            _ => false,
        }
    }

    /// The box type of the field (`is_field`) or enum payload of type `ty` in
    /// `owner`, if that slot is stored behind one.
    fn slot_box(&self, owner: &str, is_field: bool, ty: &Type) -> Option<String> {
        self.type_graph
            .is_boxed(owner, is_field, ty)
            .then(|| format!("isurus_box_{}", ty.c_mangled()))
    }

    fn slot_ctype(&self, owner: &str, is_field: bool, ty: &Type) -> String {
        self.slot_box(owner, is_field, ty)
            .unwrap_or_else(|| self.c_type(ty))
    }

    /// Reads a slot. The result is borrowed from the value holding the slot.
    fn slot_get(&self, owner: &str, is_field: bool, ty: &Type, slot: &str) -> String {
        match self.slot_box(owner, is_field, ty) {
            Some(b) => format!("{b}_get({slot})"),
            None => slot.to_string(),
        }
    }

    /// The value to store in a slot, given an owned value of its declared type.
    fn slot_new(&self, owner: &str, is_field: bool, ty: &Type, value: String) -> String {
        match self.slot_box(owner, is_field, ty) {
            Some(b) => format!("{b}_new({value})"),
            None => value,
        }
    }

    /// The declared type of field `field` of struct `owner`.
    fn field_ty(&self, owner: &str, field: &str) -> Option<Type> {
        let s = self.structs.get(owner)?;
        Some(s.fields.iter().find(|f| f.name == field)?.ty.clone())
    }

    /// The struct a value of type `ty` has the fields of.
    fn struct_name_of(ty: &Type) -> Option<String> {
        match ty {
            Type::Named(n) => Some(n.clone()),
            Type::GenericInst(_, _) => Some(ty.c_mangled()),
            Type::Secret(i) | Type::Untrusted(i) | Type::Canary(i) | Type::Uncertain(i) => {
                Self::struct_name_of(i)
            }
            _ => None,
        }
    }

    /// Every boxed slot type in the module, once each, with the types that use
    /// it in declaration order.
    fn boxed_slot_types(&self) -> Vec<Type> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let fields = self.module.structs.iter().flat_map(|s| {
            s.fields
                .iter()
                .map(move |f| (s.name.as_str(), true, &f.ty))
        });
        let payloads = self.module.enums.iter().flat_map(|e| {
            e.variants
                .iter()
                .filter_map(move |v| v.payload.as_ref().map(|t| (e.name.as_str(), false, t)))
        });
        for (owner, is_field, ty) in fields.chain(payloads) {
            if self.type_graph.is_boxed(owner, is_field, ty) && seen.insert(ty.c_mangled()) {
                out.push(ty.clone());
            }
        }
        out
    }

    /// The statement that releases a slot of a deep type.
    fn release_slot(&self, owner: &str, is_field: bool, ty: &Type, slot: &str) -> Option<String> {
        match self.slot_box(owner, is_field, ty) {
            Some(b) => Some(format!("{b}_release({slot}, list);")),
            None => self.release_stmt(ty, slot),
        }
    }

    /// The statement that releases the field or payload `value` of a deep type.
    fn release_stmt(&self, ty: &Type, value: &str) -> Option<String> {
        if self.type_graph.is_deep(ty) {
            Some(format!("{}_release({value}, list);", self.c_type(ty)))
        } else if self.ty_needs_rc(ty) {
            Some(format!("{}_dec({value});", self.c_type(ty)))
        } else {
            None
        }
    }

    /// Declares `name_release`, which queues the buffers of a value instead of
    /// releasing them by recursion.
    fn emit_release_decl(&mut self, name: &str) {
        self.out.push_str(&format!(
            "static inline void {name}_release({name} v, isurus_drop_node** list);\n"
        ));
    }

    /// True when writing through `receiver` goes through a vector index, so every
    /// vector on the way has to be made unique first. Only done for variables that
    /// own their value; others keep writing to the element they read.
    fn writes_through_index(&self, receiver: &Expr) -> bool {
        let mut cur = receiver;
        let mut indexed = false;
        loop {
            match &cur.kind {
                ExprKind::FieldAccess { object, .. } => cur = object,
                ExprKind::Index { object, .. } => {
                    if !matches!(self.type_info.expr_types.get(&object.span), Some(Type::Vec(_))) {
                        return false;
                    }
                    indexed = true;
                    cur = object;
                }
                ExprKind::Ident(name) => return indexed && self.owns_local(name),
                _ => return false,
            }
        }
    }

    fn owns_local(&self, name: &str) -> bool {
        !self.is_borrowed_binding(name)
            && self
                .rc_scopes
                .iter()
                .rev()
                .flat_map(|sc| sc.iter().rev())
                .find(|(vn, _)| vn == name)
                .is_some_and(|(_, tag)| !Self::is_non_owning_rc_tag(tag))
    }

    /// True when `push`, `pop`, `set` or `remove` on `receiver` has to be written
    /// through the place itself.
    fn mutates_place(&self, f: &FnDecl, expr: &Expr, receiver: &Expr, method: &str) -> bool {
        let through_place = match self.type_info.expr_types.get(&receiver.span) {
            Some(ty @ Type::Vec(_)) if matches!(method, "push" | "pop") => {
                self.type_graph.is_deep(ty) || self.writes_through_index(receiver)
            }
            Some(ty @ Type::Map(_, _)) if matches!(method, "set" | "remove") => {
                self.type_graph.is_deep(ty) || self.writes_through_index(receiver)
            }
            _ => false,
        };
        through_place
            && !self
                .type_info
                .resolved_methods
                .contains_key(&(f.name.clone(), expr.span))
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_place_mutation(
        &mut self,
        receiver: &Expr,
        method: &str,
        args: &[Expr],
        f: &FnDecl,
        indent: usize,
        prelude: &mut String,
    ) -> String {
        let pad = "    ".repeat(indent);
        let recv_ty = self.type_info.expr_types[&receiver.span].clone();
        let ct = self.c_type(&recv_ty);
        let mut indices = Vec::new();
        self.emit_place_indices(receiver, f, indent, prelude, &mut indices);
        // Each argument gets its own reference before anything is made unique, so
        // that a value holding the receiver's vector forces a copy of it.
        let mut call_args = Vec::new();
        let mut owned = Vec::new();
        for (i, a) in args.iter().enumerate() {
            let want = match &recv_ty {
                Type::Vec(elem) if method == "push" => (**elem).clone(),
                Type::Map(k, v) => (if i == 0 { &**k } else { &**v }).clone(),
                _ => Type::Unit,
            };
            let value = self.emit_expr(a, f, indent, prelude);
            let have = self
                .type_info
                .expr_types
                .get(&a.span)
                .cloned()
                .unwrap_or_else(|| want.clone());
            let immortal = self.is_immortal_str_expr(&a.kind);
            let managed = self.is_managed_ty(&have) && !immortal;
            let have_c = self.c_type(&have);
            let mut value = if managed && self.borrows(&a.kind) {
                format!("{have_c}_inc({value})")
            } else {
                value
            };
            let mut held = have_c;
            if let Type::DynTrait(tr) = &want {
                if !matches!(have, Type::DynTrait(_)) {
                    value = format!("IsurusDyn_{tr}_from_{}({value})", have.c_mangled());
                    held = format!("IsurusDyn_{tr}");
                }
            }
            let tmp = self.fresh_tmp("marg");
            let ty_c = if managed { held.clone() } else { self.c_type(&want) };
            prelude.push_str(&format!("{pad}{ty_c} {tmp} = {value};\n"));
            if managed {
                owned.push((tmp.clone(), held));
            }
            call_args.push(tmp);
        }
        let place = self.emit_place(receiver, &mut indices.into_iter(), indent, prelude);
        let result = match method {
            "push" | "set" => {
                prelude.push_str(&format!(
                    "{pad}{place} = {ct}_{method}({place}, {});\n",
                    call_args.join(", ")
                ));
                "((void)0)".to_string()
            }
            _ => {
                let out_ty = match &recv_ty {
                    Type::Vec(elem) => Type::Opt(elem.clone()),
                    Type::Map(_, v) => Type::Opt(v.clone()),
                    other => other.clone(),
                };
                let out_c = self.c_type(&out_ty);
                let tmp = self.fresh_tmp("taken");
                call_args.insert(0, format!("&({place})"));
                prelude.push_str(&format!(
                    "{pad}{out_c} {tmp} = {ct}_{method}({});\n",
                    call_args.join(", ")
                ));
                tmp
            }
        };
        for (tmp, ty_c) in owned {
            prelude.push_str(&format!("{pad}{ty_c}_dec({tmp});\n"));
        }
        result
    }

    /// The extra argument a call into the `==`, `debug` or `to_json` function of
    /// `name` needs, if that type is recursive: one level deeper than here.
    fn depth_arg(&self, name: &str, containers: usize) -> Option<String> {
        if !self.type_graph.is_recursive(name) {
            None
        } else if self.depth_aware {
            Some(format!(", depth + {containers}"))
        } else {
            Some(", 0".to_string())
        }
    }

    /// Stops a `to_json` of a recursive type where `from_json` would refuse it.
    fn emit_json_depth_check(&mut self) {
        if self.depth_aware {
            self.out.push_str(&format!(
                "    if (depth + {} > ISURUS_MAX_JSON_DEPTH) isurus_depth_fail(\"to_json\", ISURUS_MAX_JSON_DEPTH);\n",
                self.json_containers
            ));
        }
    }

    fn is_json_derive_mvp_struct(&self, s: &StructDecl) -> bool {
        let mut visited = HashSet::new();
        self.is_json_derive_mvp_struct_inner(s, &mut visited)
    }

    fn is_json_derive_mvp_struct_inner(
        &self,
        s: &StructDecl,
        visited: &mut HashSet<String>,
    ) -> bool {
        if !visited.insert(format!("struct:{}", s.name)) {
            return true;
        }
        if s.is_linear || !s.type_params.is_empty() || !s.derives.iter().any(|d| d == "Json") {
            return false;
        }
        s.fields
            .iter()
            .all(|f| self.json_field_supported(&f.ty, visited))
    }

    fn is_json_derive_mvp_enum(&self, e: &EnumDecl) -> bool {
        let mut visited = HashSet::new();
        self.is_json_derive_mvp_enum_inner(e, &mut visited)
    }

    fn is_json_derive_mvp_enum_inner(
        &self,
        e: &EnumDecl,
        visited: &mut HashSet<String>,
    ) -> bool {
        if !visited.insert(format!("enum:{}", e.name)) {
            return true;
        }
        if !e.type_params.is_empty() || !e.derives.iter().any(|d| d == "Json") {
            return false;
        }
        e.variants.iter().all(|v| {
            v.payload
                .as_ref()
                .is_none_or(|ty| self.json_field_supported(ty, visited))
        })
    }

    fn json_field_supported(&self, ty: &Type, visited: &mut HashSet<String>) -> bool {
        match ty {
            Type::I64
            | Type::U8
            | Type::U32
            | Type::U64
            | Type::F32
            | Type::F64
            | Type::Bool
            | Type::Str => true,
            Type::Named(n) => {
                if let Some(sub) = self.structs.get(n) {
                    self.is_json_derive_mvp_struct_inner(sub, visited)
                } else if let Some(en) = self.enums.get(n) {
                    self.is_json_derive_mvp_enum_inner(en, visited)
                } else {
                    false
                }
            }
            Type::Opt(inner) => {
                !matches!(inner.as_ref(), Type::Opt(_)) && self.json_field_supported(inner, visited)
            }
            Type::Vec(inner) => self.json_field_supported(inner, visited),
            Type::Map(key, val) => {
                matches!(key.as_ref(), Type::Str) && self.json_field_supported(val, visited)
            }
            _ => false,
        }
    }

    fn emit_json_encode(&mut self, ty: &Type, expr: &str) {
        match ty {
            Type::I64 => self.out.push_str(&format!(
                "    if (isurus_strbuf_push_i64(sb, {expr}) != 0) return -1;\n"
            )),
            Type::U8 | Type::U32 | Type::U64 => self.out.push_str(&format!(
                "    if (isurus_strbuf_push_u64(sb, (uint64_t)({expr})) != 0) return -1;\n"
            )),
            Type::Str => self.out.push_str(&format!(
                "    if (isurus_strbuf_push_json_str(sb, {expr}) != 0) return -1;\n"
            )),
            Type::Bool => {
                self.out.push_str(&format!("    if ({expr}) {{\n"));
                self.out.push_str(
                    "        if (isurus_strbuf_push(sb, \"true\", 4u) != 0) return -1;\n    } else {\n",
                );
                self.out.push_str(
                    "        if (isurus_strbuf_push(sb, \"false\", 5u) != 0) return -1;\n    }\n",
                );
            }
            Type::F32 => {
                self.out.push_str(&format!(
                    "    if (isurus_json_isfinite((double)({expr}))) {{\n"
                ));
                self.out.push_str("        char fbuf[48];\n");
                self.out.push_str(&format!(
                    "        int fn = snprintf(fbuf, sizeof(fbuf), \"%.9g\", (double)({expr}));\n"
                ));
                self.out.push_str(
                    "        if (fn < 0 || (size_t)fn >= sizeof(fbuf)) return -1;\n",
                );
                self.out.push_str(
                    "        if (isurus_strbuf_push(sb, fbuf, (size_t)fn) != 0) return -1;\n    } else {\n",
                );
                self.out.push_str(
                    "        if (isurus_strbuf_push(sb, \"null\", 4u) != 0) return -1;\n    }\n",
                );
            }
            Type::F64 => {
                self.out.push_str(&format!(
                    "    if (isurus_json_isfinite({expr})) {{\n"
                ));
                self.out.push_str("        char fbuf[48];\n");
                self.out.push_str(&format!(
                    "        int fn = snprintf(fbuf, sizeof(fbuf), \"%.17g\", {expr});\n"
                ));
                self.out.push_str(
                    "        if (fn < 0 || (size_t)fn >= sizeof(fbuf)) return -1;\n",
                );
                self.out.push_str(
                    "        if (isurus_strbuf_push(sb, fbuf, (size_t)fn) != 0) return -1;\n    } else {\n",
                );
                self.out.push_str(
                    "        if (isurus_strbuf_push(sb, \"null\", 4u) != 0) return -1;\n    }\n",
                );
            }
            Type::Named(sub) => {
                let depth = self.depth_arg(sub, self.json_containers).unwrap_or_default();
                if self.enums.contains_key(sub) {
                    self.out.push_str(&format!(
                        "    if (isurus_enum_{sub}_write_json(sb, {expr}{depth}) != 0) return -1;\n"
                    ));
                } else {
                    self.out.push_str(&format!(
                        "    if (isurus_struct_{sub}_write_json(sb, {expr}{depth}) != 0) return -1;\n"
                    ));
                }
            }
            Type::Opt(inner) => {
                self.out.push_str(&format!("    if (({expr}).is_some) {{\n"));
                self.emit_json_encode(inner, &format!("({expr}).value"));
                self.out.push_str(
                    "    } else {\n        if (isurus_strbuf_push(sb, \"null\", 4u) != 0) return -1;\n    }\n",
                );
            }
            Type::Vec(inner) => {
                let idx = self.fresh_tmp("i");
                self.json_containers += 1;
                self.emit_json_depth_check();
                self.out.push_str(
                    "    if (isurus_strbuf_push(sb, \"[\", 1u) != 0) return -1;\n",
                );
                self.out.push_str(&format!(
                    "    for (int64_t {idx} = 0; {idx} < ({expr})->len; {idx}++) {{\n"
                ));
                self.out.push_str(&format!(
                    "        if ({idx} > 0) {{ if (isurus_strbuf_push(sb, \",\", 1u) != 0) return -1; }}\n"
                ));
                self.emit_json_encode(inner, &format!("({expr})->data[{idx}]"));
                self.out.push_str(
                    "    }\n    if (isurus_strbuf_push(sb, \"]\", 1u) != 0) return -1;\n",
                );
                self.json_containers -= 1;
            }
            Type::Map(key, val) if matches!(key.as_ref(), Type::Str) => {
                let idx = self.fresh_tmp("i");
                self.json_containers += 1;
                self.emit_json_depth_check();
                self.out.push_str(
                    "    if (isurus_strbuf_push(sb, \"{\", 1u) != 0) return -1;\n",
                );
                self.out.push_str(&format!(
                    "    for (int64_t {idx} = 0; {idx} < ({expr})->len; {idx}++) {{\n"
                ));
                self.out.push_str(&format!(
                    "        if ({idx} > 0) {{ if (isurus_strbuf_push(sb, \",\", 1u) != 0) return -1; }}\n"
                ));
                self.out.push_str(&format!(
                    "        if (isurus_strbuf_push_json_str(sb, ({expr})->entries[{idx}].key) != 0) return -1;\n"
                ));
                self.out.push_str(
                    "        if (isurus_strbuf_push(sb, \":\", 1u) != 0) return -1;\n",
                );
                self.emit_json_encode(val, &format!("({expr})->entries[{idx}].val"));
                self.out.push_str(
                    "    }\n    if (isurus_strbuf_push(sb, \"}\", 1u) != 0) return -1;\n",
                );
                self.json_containers -= 1;
            }
            _ => unreachable!("filtered by is_json_derive_mvp_struct/enum"),
        }
    }

    /// `emit_json_decode` for a field or payload, which may be boxed. A recursive
    /// value is decoded whole or not at all, so nothing is left half built.
    #[allow(clippy::too_many_arguments)]
    fn emit_json_decode_slot(
        &mut self,
        owner: &str,
        is_field: bool,
        ty: &Type,
        target: &str,
        label: &str,
        depth: &str,
        tmp: &str,
    ) {
        let Some(bx) = self.slot_box(owner, is_field, ty) else {
            self.emit_json_decode(ty, target, label, "vs", "ve", depth, tmp);
            return;
        };
        let ct = self.c_type(ty);
        self.out.push_str(&format!(
            "    {{\n    {ct} {tmp}_slot;\n    memset(&{tmp}_slot, 0, sizeof({tmp}_slot));\n"
        ));
        self.emit_json_decode(ty, &format!("{tmp}_slot"), label, "vs", "ve", depth, tmp);
        self.out
            .push_str(&format!("    {target} = {bx}_new({tmp}_slot);\n    }}\n"));
    }

    fn emit_json_decode(
        &mut self,
        ty: &Type,
        target: &str,
        label: &str,
        vs: &str,
        ve: &str,
        depth: &str,
        tmp: &str,
    ) {
        match ty {
            Type::I64 => self.out.push_str(&format!(
                "    if (!isurus_jx_range_i64({vs}, {ve}, &{target})) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
            )),
            Type::U8 => {
                self.out.push_str("    {\n");
                self.out.push_str(&format!("        uint64_t {tmp}_u = 0;\n"));
                self.out.push_str(&format!(
                    "        if (!isurus_jx_range_u64({vs}, {ve}, &{tmp}_u) || {tmp}_u > 255ULL) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str(&format!("        {target} = (uint8_t){tmp}_u;\n"));
                self.out.push_str("    }\n");
            }
            Type::U32 => {
                self.out.push_str("    {\n");
                self.out.push_str(&format!("        uint64_t {tmp}_u = 0;\n"));
                self.out.push_str(&format!(
                    "        if (!isurus_jx_range_u64({vs}, {ve}, &{tmp}_u) || {tmp}_u > 4294967295ULL) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str(&format!("        {target} = (uint32_t){tmp}_u;\n"));
                self.out.push_str("    }\n");
            }
            Type::U64 => self.out.push_str(&format!(
                "    if (!isurus_jx_range_u64({vs}, {ve}, &{target})) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
            )),
            Type::F32 => {
                self.out.push_str("    {\n");
                self.out.push_str(&format!("        double {tmp}_d = 0.0;\n"));
                self.out.push_str(&format!(
                    "        if (!isurus_jx_range_f64({vs}, {ve}, &{tmp}_d)) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str(&format!("        float {tmp}_f = (float){tmp}_d;\n"));
                self.out.push_str(&format!(
                    "        if (!isurus_json_isfinite((double){tmp}_f)) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str(&format!("        {target} = {tmp}_f;\n"));
                self.out.push_str("    }\n");
            }
            Type::F64 => self.out.push_str(&format!(
                "    if (!isurus_jx_range_f64({vs}, {ve}, &{target})) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
            )),
            Type::Bool => {
                self.out.push_str("    {\n");
                self.out.push_str(&format!(
                    "        size_t {tmp}_bn = (size_t)({ve} - {vs});\n"
                ));
                self.out.push_str(&format!(
                    "        if ({tmp}_bn == 4u && memcmp({vs}, \"true\", 4u) == 0) {target} = true;\n"
                ));
                self.out.push_str(&format!(
                    "        else if ({tmp}_bn == 5u && memcmp({vs}, \"false\", 5u) == 0) {target} = false;\n"
                ));
                self.out.push_str(&format!(
                    "        else {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str("    }\n");
            }
            Type::Str => {
                self.out.push_str(&format!(
                    "    if ({ve} < {vs} + 2 || *{vs} != '\"' || *({ve} - 1) != '\"' || isurus_jx_has_nul({vs}, {ve})) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str(&format!(
                    "    {target} = isurus_str_own(isurus_jx_decode_string({vs}, {ve}));\n"
                ));
            }
            Type::Named(sub) => {
                let is_enum = self.enums.contains_key(sub);
                if is_enum {
                    self.out.push_str(&format!(
                        "    if ({vs} >= {ve} || (*{vs} != '\"' && *{vs} != '{{')) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                    ));
                } else {
                    self.out.push_str(&format!(
                        "    if ({vs} >= {ve} || *{vs} != '{{') {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                    ));
                }
                self.out.push_str("    {\n");
                self.out.push_str(&format!(
                    "        size_t {tmp}_sub_len = (size_t)({ve} - {vs});\n"
                ));
                self.out.push_str(&format!(
                    "        char* {tmp}_sub_buf = (char*)malloc({tmp}_sub_len + 1u);\n"
                ));
                self.out.push_str(&format!("        if (!{tmp}_sub_buf) isurus_oom();\n"));
                self.out.push_str(&format!(
                    "        memcpy({tmp}_sub_buf, {vs}, {tmp}_sub_len);\n"
                ));
                self.out.push_str(&format!(
                    "        {tmp}_sub_buf[{tmp}_sub_len] = '\\0';\n"
                ));
                let fn_prefix = if is_enum { "isurus_enum" } else { "isurus_struct" };
                self.out.push_str(&format!(
                    "        isurus_res_{sub}_str {tmp}_sub_res = {fn_prefix}_{sub}_from_json_depth({tmp}_sub_buf, {depth});\n"
                ));
                self.out.push_str(&format!("        free({tmp}_sub_buf);\n"));
                self.out.push_str(&format!(
                    "        if (!{tmp}_sub_res.is_ok) {{ err_msg = {tmp}_sub_res.data.err; goto fail; }}\n"
                ));
                self.out.push_str(&format!(
                    "        {target} = {tmp}_sub_res.data.ok;\n"
                ));
                self.out.push_str("    }\n");
            }
            Type::Opt(inner) => {
                let oct = self.c_type(ty);
                let ict = self.c_type(inner);
                self.out.push_str(&format!(
                    "    if (({ve} - {vs}) == 4 && memcmp({vs}, \"null\", 4u) == 0) {{\n"
                ));
                self.out.push_str(&format!("        {target} = {oct}_none();\n"));
                self.out.push_str("    } else {\n");
                self.out.push_str(&format!(
                    "        {ict} {tmp}_v;\n        memset(&{tmp}_v, 0, sizeof({tmp}_v));\n"
                ));
                self.out.push_str(&format!(
                    "        {target} = {oct}_some({tmp}_v);\n"
                ));
                self.emit_json_decode(
                    inner,
                    &format!("{target}.value"),
                    label,
                    vs,
                    ve,
                    depth,
                    &format!("{tmp}_i"),
                );
                self.out.push_str("    }\n");
            }
            Type::Vec(inner) => {
                let vct = self.c_type(ty);
                let ict = self.c_type(inner);
                self.out.push_str("    {\n");
                self.out.push_str(&format!("        isurus_jx_arr_cur {tmp}_arr;\n"));
                self.out.push_str(&format!(
                    "        if (!isurus_jx_arr_begin({vs}, {ve}, &{tmp}_arr)) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str(&format!("        {target} = {vct}_new();\n"));
                self.out.push_str(&format!(
                    "        const char* {tmp}_evs = NULL;\n        const char* {tmp}_eve = NULL;\n        int {tmp}_rc = 0;\n"
                ));
                self.out.push_str(&format!(
                    "        while (({tmp}_rc = isurus_jx_arr_next(&{tmp}_arr, &{tmp}_evs, &{tmp}_eve)) == 1) {{\n"
                ));
                self.out.push_str(&format!(
                    "            {ict} {tmp}_elem;\n            memset(&{tmp}_elem, 0, sizeof({tmp}_elem));\n"
                ));
                self.out.push_str(&format!(
                    "            {target} = {vct}_push({target}, {tmp}_elem);\n"
                ));
                self.emit_json_decode(
                    inner,
                    &format!("{target}->data[{target}->len - 1]"),
                    label,
                    &format!("{tmp}_evs"),
                    &format!("{tmp}_eve"),
                    depth,
                    &format!("{tmp}_e"),
                );
                self.out.push_str("        }\n");
                self.out.push_str(&format!(
                    "        if ({tmp}_rc != 0) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str("    }\n");
            }
            Type::Map(key, val) if matches!(key.as_ref(), Type::Str) => {
                let mct = self.c_type(ty);
                let vct = self.c_type(val);
                self.out.push_str("    {\n");
                self.out.push_str(&format!("        isurus_jx_obj_cur {tmp}_obj;\n"));
                self.out.push_str(&format!(
                    "        if (!isurus_jx_obj_begin({vs}, {ve}, &{tmp}_obj)) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str(&format!("        {target} = {mct}_new();\n"));
                self.out.push_str(&format!(
                    "        const char* {tmp}_ks = NULL;\n        const char* {tmp}_ke = NULL;\n        const char* {tmp}_mvs = NULL;\n        const char* {tmp}_mve = NULL;\n        int {tmp}_rc = 0;\n"
                ));
                self.out.push_str(&format!(
                    "        while (({tmp}_rc = isurus_jx_obj_next(&{tmp}_obj, &{tmp}_ks, &{tmp}_ke, &{tmp}_mvs, &{tmp}_mve)) == 1) {{\n"
                ));
                self.out.push_str(&format!(
                    "            isurus_str {tmp}_key = isurus_str_own(isurus_jx_decode_string({tmp}_ks, {tmp}_ke));\n"
                ));
                self.out.push_str(&format!(
                    "            {vct} {tmp}_val;\n            memset(&{tmp}_val, 0, sizeof({tmp}_val));\n"
                ));
                self.out.push_str(&format!(
                    "            {target} = {mct}_set({target}, {tmp}_key, {tmp}_val);\n"
                ));
                self.out.push_str(&format!(
                    "            int64_t {tmp}_idx = ({target})->len - 1;\n"
                ));
                self.out.push_str(&format!(
                    "            for (int64_t {tmp}_j = 0; {tmp}_j < ({target})->len; {tmp}_j++) {{\n"
                ));
                self.out.push_str(&format!(
                    "                if (strcmp(({target})->entries[{tmp}_j].key, {tmp}_key) == 0) {{ {tmp}_idx = {tmp}_j; break; }}\n"
                ));
                self.out.push_str("            }\n");
                self.out.push_str(&format!(
                    "            isurus_str_dec({tmp}_key);\n"
                ));
                self.emit_json_decode(
                    val,
                    &format!("({target})->entries[{tmp}_idx].val"),
                    label,
                    &format!("{tmp}_mvs"),
                    &format!("{tmp}_mve"),
                    depth,
                    &format!("{tmp}_mv"),
                );
                self.out.push_str("        }\n");
                self.out.push_str(&format!(
                    "        if ({tmp}_rc != 0) {{ err_msg = \"invalid type for field: {label}\"; goto fail; }}\n"
                ));
                self.out.push_str("    }\n");
            }
            _ => unreachable!("filtered by is_json_derive_mvp_struct/enum"),
        }
    }

    fn is_trait_derive_supported_ty(
        &self,
        ty: &Type,
        trait_name: &str,
        visited: &mut HashSet<String>,
    ) -> bool {
        match ty {
            Type::I64
            | Type::U8
            | Type::U32
            | Type::U64
            | Type::F32
            | Type::F64
            | Type::Bool
            | Type::Str
            | Type::Unit
            | Type::Ptr => true,
            Type::Named(sub) => {
                if let Some(st) = self.structs.get(sub) {
                    self.is_trait_derive_struct_inner(st, trait_name, visited)
                } else if let Some(en) = self.enums.get(sub) {
                    self.is_trait_derive_enum_inner(en, trait_name, visited)
                } else {
                    false
                }
            }
            Type::Opt(inner) | Type::Vec(inner) => {
                self.is_trait_derive_supported_ty(inner, trait_name, visited)
            }
            Type::Res(ok, err) => {
                self.is_trait_derive_supported_ty(ok, trait_name, visited)
                    && self.is_trait_derive_supported_ty(err, trait_name, visited)
            }
            Type::Map(k, v) => {
                self.is_trait_derive_supported_ty(k, trait_name, visited)
                    && self.is_trait_derive_supported_ty(v, trait_name, visited)
            }
            _ => false,
        }
    }

    fn is_trait_derive_struct(&self, s: &StructDecl, trait_name: &str) -> bool {
        let mut visited = HashSet::new();
        self.is_trait_derive_struct_inner(s, trait_name, &mut visited)
    }

    fn is_trait_derive_struct_inner(
        &self,
        s: &StructDecl,
        trait_name: &str,
        visited: &mut HashSet<String>,
    ) -> bool {
        if !visited.insert(format!("struct:{}:{}", trait_name, s.name)) {
            return true;
        }
        if !s.type_params.is_empty() || !s.derives.iter().any(|d| d == trait_name) {
            return false;
        }
        if (trait_name == "Eq" || trait_name == "Clone") && s.is_linear {
            return false;
        }
        if trait_name == "Clone" {
            return true;
        }
        s.fields
            .iter()
            .all(|f| self.is_trait_derive_supported_ty(&f.ty, trait_name, visited))
    }

    fn is_trait_derive_enum(&self, e: &EnumDecl, trait_name: &str) -> bool {
        let mut visited = HashSet::new();
        self.is_trait_derive_enum_inner(e, trait_name, &mut visited)
    }

    fn is_trait_derive_enum_inner(
        &self,
        e: &EnumDecl,
        trait_name: &str,
        visited: &mut HashSet<String>,
    ) -> bool {
        if !visited.insert(format!("enum:{}:{}", trait_name, e.name)) {
            return true;
        }
        if !e.type_params.is_empty() || !e.derives.iter().any(|d| d == trait_name) {
            return false;
        }
        if trait_name == "Clone" {
            return true;
        }
        e.variants.iter().all(|v| {
            v.payload
                .as_ref()
                .is_none_or(|ty| self.is_trait_derive_supported_ty(ty, trait_name, visited))
        })
    }

    fn emit_eq_check_into(&mut self, ty: &Type, a: &str, b: &str, ok_var: &str, indent: &str) {
        match ty {
            Type::I64
            | Type::U8
            | Type::U32
            | Type::U64
            | Type::F32
            | Type::F64
            | Type::Bool
            | Type::Ptr => {
                self.out.push_str(&format!(
                    "{indent}if (({a}) != ({b})) {{ {ok_var} = false; }}\n"
                ));
            }
            Type::Unit => {}
            Type::Str => {
                self.out.push_str(&format!(
                    "{indent}if (!isurus_str_eq({a}, {b})) {{ {ok_var} = false; }}\n"
                ));
            }
            Type::Named(sub) => {
                let call = match self.depth_arg(sub, 1) {
                    Some(depth) => format!("isurus_eqd_{sub}({a}, {b}{depth})"),
                    None => format!("isurus_fn_{sub}_eq({a}, {b})"),
                };
                self.out.push_str(&format!(
                    "{indent}if (!{call}) {{ {ok_var} = false; }}\n"
                ));
            }
            Type::Opt(inner) => {
                self.out.push_str(&format!(
                    "{indent}if (({a}).is_some != ({b}).is_some) {{ {ok_var} = false; }} else if (({a}).is_some) {{\n"
                ));
                let inner_indent = format!("{indent}    ");
                self.emit_eq_check_into(
                    inner,
                    &format!("({a}).value"),
                    &format!("({b}).value"),
                    ok_var,
                    &inner_indent,
                );
                self.out.push_str(&format!("{indent}}}\n"));
            }
            Type::Res(ok_t, err_t) => {
                self.out.push_str(&format!(
                    "{indent}if (({a}).is_ok != ({b}).is_ok) {{ {ok_var} = false; }} else if (({a}).is_ok) {{\n"
                ));
                let inner_indent = format!("{indent}    ");
                self.emit_eq_check_into(
                    ok_t,
                    &format!("({a}).data.ok"),
                    &format!("({b}).data.ok"),
                    ok_var,
                    &inner_indent,
                );
                self.out.push_str(&format!("{indent}}} else {{\n"));
                self.emit_eq_check_into(
                    err_t,
                    &format!("({a}).data.err"),
                    &format!("({b}).data.err"),
                    ok_var,
                    &inner_indent,
                );
                self.out.push_str(&format!("{indent}}}\n"));
            }
            Type::Vec(inner) => {
                let idx = self.fresh_tmp("eq_i");
                self.out.push_str(&format!(
                    "{indent}if (({a})->len != ({b})->len) {{ {ok_var} = false; }} else {{\n"
                ));
                self.out.push_str(&format!(
                    "{indent}    for (int64_t {idx} = 0; {idx} < ({a})->len && {ok_var}; {idx}++) {{\n"
                ));
                let inner_indent = format!("{indent}        ");
                self.emit_eq_check_into(
                    inner,
                    &format!("({a})->data[{idx}]"),
                    &format!("({b})->data[{idx}]"),
                    ok_var,
                    &inner_indent,
                );
                self.out.push_str(&format!("{indent}    }}\n{indent}}}\n"));
            }
            Type::Map(k, v) => {
                let idx_i = self.fresh_tmp("eq_mi");
                let idx_j = self.fresh_tmp("eq_mj");
                let found = self.fresh_tmp("eq_found");
                let keq = self.fresh_tmp("eq_keq");
                self.out.push_str(&format!(
                    "{indent}if (({a})->len != ({b})->len) {{ {ok_var} = false; }} else {{\n"
                ));
                self.out.push_str(&format!(
                    "{indent}    for (int64_t {idx_i} = 0; {idx_i} < ({a})->len && {ok_var}; {idx_i}++) {{\n"
                ));
                self.out.push_str(&format!("{indent}        bool {found} = false;\n"));
                self.out.push_str(&format!(
                    "{indent}        for (int64_t {idx_j} = 0; {idx_j} < ({b})->len; {idx_j}++) {{\n"
                ));
                self.out.push_str(&format!("{indent}            bool {keq} = true;\n"));
                let key_indent = format!("{indent}            ");
                self.emit_eq_check_into(
                    k,
                    &format!("({a})->entries[{idx_i}].key"),
                    &format!("({b})->entries[{idx_j}].key"),
                    &keq,
                    &key_indent,
                );
                self.out
                    .push_str(&format!("{indent}            if ({keq}) {{\n"));
                self.out
                    .push_str(&format!("{indent}                {found} = true;\n"));
                let val_indent = format!("{indent}                ");
                self.emit_eq_check_into(
                    v,
                    &format!("({a})->entries[{idx_i}].val"),
                    &format!("({b})->entries[{idx_j}].val"),
                    ok_var,
                    &val_indent,
                );
                self.out
                    .push_str(&format!("{indent}                break;\n"));
                self.out.push_str(&format!("{indent}            }}\n"));
                self.out.push_str(&format!("{indent}        }}\n"));
                self.out.push_str(&format!(
                    "{indent}        if (!{found}) {{ {ok_var} = false; }}\n"
                ));
                self.out.push_str(&format!("{indent}    }}\n{indent}}}\n"));
            }
            _ => unreachable!("filtered by is_trait_derive_supported_ty"),
        }
    }

    /// Opens the `==` function of a type. A recursive one does its work in a
    /// second function that counts how deep it is.
    fn emit_eq_header(&mut self, name: &str, ct: &str) {
        self.depth_aware = self.type_graph.is_recursive(name);
        if self.depth_aware {
            self.out.push_str(&format!(
                "static inline bool isurus_fn_{name}_eq({ct} a, {ct} b) {{\n    return isurus_eqd_{name}(a, b, 0);\n}}\n\
                 static inline bool isurus_eqd_{name}({ct} a, {ct} b, int depth) {{\n    \
                 if (depth >= ISURUS_MAX_VALUE_DEPTH) isurus_depth_fail(\"==\", ISURUS_MAX_VALUE_DEPTH);\n"
            ));
        } else {
            self.out.push_str(&format!(
                "static inline bool isurus_fn_{name}_eq({ct} a, {ct} b) {{\n"
            ));
        }
    }

    fn emit_debug_write(&mut self, ty: &Type, expr: &str) {
        match ty {
            Type::I64 => self.out.push_str(&format!(
                "    if (isurus_strbuf_push_i64(sb, {expr}) != 0) return -1;\n"
            )),
            Type::U8 | Type::U32 | Type::U64 => self.out.push_str(&format!(
                "    if (isurus_strbuf_push_u64(sb, (uint64_t)({expr})) != 0) return -1;\n"
            )),
            Type::Str => self.out.push_str(&format!(
                "    if (isurus_strbuf_push_json_str(sb, {expr}) != 0) return -1;\n"
            )),
            Type::Bool => {
                self.out.push_str(&format!("    if ({expr}) {{\n"));
                self.out.push_str(
                    "        if (isurus_strbuf_push(sb, \"true\", 4u) != 0) return -1;\n    } else {\n",
                );
                self.out.push_str(
                    "        if (isurus_strbuf_push(sb, \"false\", 5u) != 0) return -1;\n    }\n",
                );
            }
            Type::Unit => self.out.push_str(
                "    if (isurus_strbuf_push(sb, \"()\", 2u) != 0) return -1;\n",
            ),
            Type::Ptr => {
                self.out.push_str("    {\n        char pbuf[32];\n");
                self.out.push_str(&format!(
                    "        int pn = snprintf(pbuf, sizeof(pbuf), \"%p\", (const void*)({expr}));\n"
                ));
                self.out.push_str("        if (pn < 0 || (size_t)pn >= sizeof(pbuf)) return -1;\n");
                self.out.push_str("        if (isurus_strbuf_push(sb, pbuf, (size_t)pn) != 0) return -1;\n    }\n");
            }
            Type::F32 => {
                self.out.push_str(&format!(
                    "    if (({expr}) == ({expr}) && (({expr}) - ({expr})) == 0.0f) {{\n"
                ));
                self.out.push_str("        char fbuf[48];\n");
                self.out.push_str(&format!(
                    "        int fn = snprintf(fbuf, sizeof(fbuf), \"%.9g\", (double)({expr}));\n"
                ));
                self.out.push_str("        if (fn < 0 || (size_t)fn >= sizeof(fbuf)) return -1;\n");
                self.out.push_str("        if (isurus_strbuf_push(sb, fbuf, (size_t)fn) != 0) return -1;\n    } else {\n");
                self.out.push_str("        if (isurus_strbuf_push(sb, \"NaN\", 3u) != 0) return -1;\n    }\n");
            }
            Type::F64 => {
                self.out.push_str(&format!(
                    "    if (({expr}) == ({expr}) && (({expr}) - ({expr})) == 0.0) {{\n"
                ));
                self.out.push_str("        char fbuf[48];\n");
                self.out.push_str(&format!(
                    "        int fn = snprintf(fbuf, sizeof(fbuf), \"%.17g\", {expr});\n"
                ));
                self.out.push_str("        if (fn < 0 || (size_t)fn >= sizeof(fbuf)) return -1;\n");
                self.out.push_str("        if (isurus_strbuf_push(sb, fbuf, (size_t)fn) != 0) return -1;\n    } else {\n");
                self.out.push_str("        if (isurus_strbuf_push(sb, \"NaN\", 3u) != 0) return -1;\n    }\n");
            }
            Type::Named(sub) => {
                let depth = self.depth_arg(sub, 1).unwrap_or_default();
                if self.enums.contains_key(sub) {
                    self.out.push_str(&format!(
                        "    if (isurus_enum_{sub}_write_debug(sb, {expr}{depth}) != 0) return -1;\n"
                    ));
                } else {
                    self.out.push_str(&format!(
                        "    if (isurus_struct_{sub}_write_debug(sb, {expr}{depth}) != 0) return -1;\n"
                    ));
                }
            }
            Type::Opt(inner) => {
                self.out.push_str(&format!("    if (({expr}).is_some) {{\n"));
                self.out.push_str(
                    "        if (isurus_strbuf_push(sb, \"Some(\", 5u) != 0) return -1;\n",
                );
                self.emit_debug_write(inner, &format!("({expr}).value"));
                self.out.push_str(
                    "        if (isurus_strbuf_push(sb, \")\", 1u) != 0) return -1;\n    } else {\n",
                );
                self.out.push_str(
                    "        if (isurus_strbuf_push(sb, \"None\", 4u) != 0) return -1;\n    }\n",
                );
            }
            Type::Res(ok_t, err_t) => {
                self.out.push_str(&format!("    if (({expr}).is_ok) {{\n"));
                self.out.push_str(
                    "        if (isurus_strbuf_push(sb, \"Ok(\", 3u) != 0) return -1;\n",
                );
                self.emit_debug_write(ok_t, &format!("({expr}).data.ok"));
                self.out.push_str(
                    "        if (isurus_strbuf_push(sb, \")\", 1u) != 0) return -1;\n    } else {\n",
                );
                self.out.push_str(
                    "        if (isurus_strbuf_push(sb, \"Err(\", 4u) != 0) return -1;\n",
                );
                self.emit_debug_write(err_t, &format!("({expr}).data.err"));
                self.out.push_str(
                    "        if (isurus_strbuf_push(sb, \")\", 1u) != 0) return -1;\n    }\n",
                );
            }
            Type::Vec(inner) => {
                let idx = self.fresh_tmp("dbg_i");
                self.out.push_str(
                    "    if (isurus_strbuf_push(sb, \"[\", 1u) != 0) return -1;\n",
                );
                self.out.push_str(&format!(
                    "    for (int64_t {idx} = 0; {idx} < ({expr})->len; {idx}++) {{\n"
                ));
                self.out.push_str(&format!(
                    "        if ({idx} > 0) {{ if (isurus_strbuf_push(sb, \", \", 2u) != 0) return -1; }}\n"
                ));
                self.emit_debug_write(inner, &format!("({expr})->data[{idx}]"));
                self.out.push_str(
                    "    }\n    if (isurus_strbuf_push(sb, \"]\", 1u) != 0) return -1;\n",
                );
            }
            Type::Map(k, v) => {
                let idx = self.fresh_tmp("dbg_mi");
                self.out.push_str(
                    "    if (isurus_strbuf_push(sb, \"{\", 1u) != 0) return -1;\n",
                );
                self.out.push_str(&format!(
                    "    for (int64_t {idx} = 0; {idx} < ({expr})->len; {idx}++) {{\n"
                ));
                self.out.push_str(&format!(
                    "        if ({idx} > 0) {{ if (isurus_strbuf_push(sb, \", \", 2u) != 0) return -1; }}\n"
                ));
                self.emit_debug_write(k, &format!("({expr})->entries[{idx}].key"));
                self.out.push_str(
                    "        if (isurus_strbuf_push(sb, \": \", 2u) != 0) return -1;\n",
                );
                self.emit_debug_write(v, &format!("({expr})->entries[{idx}].val"));
                self.out.push_str(
                    "    }\n    if (isurus_strbuf_push(sb, \"}\", 1u) != 0) return -1;\n",
                );
            }
            _ => unreachable!("filtered by is_trait_derive_supported_ty"),
        }
    }

    fn emit_eq_clone_debug_derives(&mut self) {
        let eq_structs: Vec<StructDecl> = self
            .module
            .structs
            .iter()
            .filter(|s| self.is_trait_derive_struct(s, "Eq"))
            .cloned()
            .collect();
        let eq_enums: Vec<EnumDecl> = self
            .module
            .enums
            .iter()
            .filter(|e| self.is_trait_derive_enum(e, "Eq"))
            .cloned()
            .collect();
        let clone_structs: Vec<StructDecl> = self
            .module
            .structs
            .iter()
            .filter(|s| self.is_trait_derive_struct(s, "Clone"))
            .cloned()
            .collect();
        let clone_enums: Vec<EnumDecl> = self
            .module
            .enums
            .iter()
            .filter(|e| self.is_trait_derive_enum(e, "Clone"))
            .cloned()
            .collect();
        let debug_structs: Vec<StructDecl> = self
            .module
            .structs
            .iter()
            .filter(|s| self.is_trait_derive_struct(s, "Debug"))
            .cloned()
            .collect();
        let debug_enums: Vec<EnumDecl> = self
            .module
            .enums
            .iter()
            .filter(|e| self.is_trait_derive_enum(e, "Debug"))
            .cloned()
            .collect();

        // Forward declarations for Eq and Debug so nested structs/enums work in any order.
        for s in &eq_structs {
            let ct = format!("isurus_struct_{}", s.name);
            self.out.push_str(&format!(
                "static inline bool isurus_fn_{name}_eq({ct} a, {ct} b);\n",
                name = s.name,
            ));
            if self.type_graph.is_recursive(&s.name) {
                self.out.push_str(&format!(
                    "static inline bool isurus_eqd_{name}({ct} a, {ct} b, int depth);\n",
                    name = s.name,
                ));
            }
        }
        for e in &eq_enums {
            let ct = format!("isurus_enum_{}", e.name);
            self.out.push_str(&format!(
                "static inline bool isurus_fn_{name}_eq({ct} a, {ct} b);\n",
                name = e.name,
            ));
            if self.type_graph.is_recursive(&e.name) {
                self.out.push_str(&format!(
                    "static inline bool isurus_eqd_{name}({ct} a, {ct} b, int depth);\n",
                    name = e.name,
                ));
            }
        }
        for s in &debug_structs {
            let ct = format!("isurus_struct_{}", s.name);
            let depth = if self.type_graph.is_recursive(&s.name) { ", int depth" } else { "" };
            self.out.push_str(&format!(
                "static inline int {ct}_write_debug(isurus_strbuf* sb, {ct} v{depth});\n",
            ));
            self.out.push_str(&format!(
                "static inline isurus_str isurus_fn_{name}_debug({ct} v);\n",
                name = s.name,
            ));
        }
        for e in &debug_enums {
            let ct = format!("isurus_enum_{}", e.name);
            let depth = if self.type_graph.is_recursive(&e.name) { ", int depth" } else { "" };
            self.out.push_str(&format!(
                "static inline int {ct}_write_debug(isurus_strbuf* sb, {ct} v{depth});\n",
            ));
            self.out.push_str(&format!(
                "static inline isurus_str isurus_fn_{name}_debug({ct} v);\n",
                name = e.name,
            ));
        }

        // Eq implementations
        for s in &eq_structs {
            let ct = format!("isurus_struct_{}", s.name);
            self.emit_eq_header(&s.name, &ct);
            if s.fields.is_empty() {
                self.out.push_str("    (void)a;\n    (void)b;\n    return true;\n}\n");
            } else {
                self.out.push_str("    bool eq = true;\n");
                for field in &s.fields {
                    self.out.push_str("    if (eq) {\n");
                    let a = format!("a.{}", field.name);
                    let b = format!("b.{}", field.name);
                    self.emit_eq_check_into(
                        &field.ty,
                        &self.slot_get(&s.name, true, &field.ty, &a),
                        &self.slot_get(&s.name, true, &field.ty, &b),
                        "eq",
                        "        ",
                    );
                    self.out.push_str("    }\n");
                }
                self.out.push_str("    return eq;\n}\n");
            }
        }
        for e in &eq_enums {
            let ct = format!("isurus_enum_{}", e.name);
            self.emit_eq_header(&e.name, &ct);
            self.out.push_str("    if (a.tag != b.tag) return false;\n");
            let has_payload = e.variants.iter().any(|v| v.payload.is_some());
            if !has_payload {
                self.out.push_str("    return true;\n}\n");
            } else {
                self.out.push_str("    switch (a.tag) {\n");
                for v in &e.variants {
                    if let Some(pty) = &v.payload {
                        self.out.push_str(&format!(
                            "    case ISURUS_TAG_{}_{}: {{\n        bool eq = true;\n",
                            e.name, v.name,
                        ));
                        let a = format!("a.data.{}", v.name);
                        let b = format!("b.data.{}", v.name);
                        self.emit_eq_check_into(
                            pty,
                            &self.slot_get(&e.name, false, pty, &a),
                            &self.slot_get(&e.name, false, pty, &b),
                            "eq",
                            "        ",
                        );
                        self.out.push_str("        return eq;\n    }\n");
                    }
                }
                self.out.push_str("    default: return true;\n    }\n}\n");
            }
        }

        self.depth_aware = false;

        // Clone implementations
        for s in &clone_structs {
            let ct = format!("isurus_struct_{}", s.name);
            self.out.push_str(&format!(
                "static inline {ct} isurus_fn_{name}_clone({ct} v) {{\n",
                name = s.name,
            ));
            if self.named_has_rc(&s.name) {
                self.out.push_str(&format!("    return {ct}_inc(v);\n}}\n"));
            } else {
                self.out.push_str("    return v;\n}\n");
            }
        }
        for e in &clone_enums {
            let ct = format!("isurus_enum_{}", e.name);
            self.out.push_str(&format!(
                "static inline {ct} isurus_fn_{name}_clone({ct} v) {{\n",
                name = e.name,
            ));
            if self.named_has_rc(&e.name) {
                self.out.push_str(&format!("    return {ct}_inc(v);\n}}\n"));
            } else {
                self.out.push_str("    return v;\n}\n");
            }
        }

        // Debug implementations
        for s in &debug_structs {
            let ct = format!("isurus_struct_{}", s.name);
            self.depth_aware = self.type_graph.is_recursive(&s.name);
            let depth = if self.depth_aware { ", int depth" } else { "" };
            let top = if self.depth_aware { ", 0" } else { "" };
            self.out.push_str(&format!(
                "static inline int {ct}_write_debug(isurus_strbuf* sb, {ct} v{depth}) {{\n"
            ));
            if self.depth_aware {
                self.out.push_str(
                    "    if (depth >= ISURUS_MAX_VALUE_DEPTH) isurus_depth_fail(\"debug\", ISURUS_MAX_VALUE_DEPTH);\n",
                );
            }
            if s.fields.is_empty() {
                let lit = format!("{} {{}}", s.name);
                self.out.push_str(&format!(
                    "    (void)v;\n    return isurus_strbuf_push(sb, \"{lit}\", {len}u);\n}}\n",
                    len = lit.len(),
                ));
            } else {
                let header = format!("{} {{ ", s.name);
                self.out.push_str(&format!(
                    "    if (isurus_strbuf_push(sb, \"{header}\", {len}u) != 0) return -1;\n",
                    len = header.len(),
                ));
                for (idx, field) in s.fields.iter().enumerate() {
                    let prefix = if idx == 0 {
                        format!("{}: ", field.name)
                    } else {
                        format!(", {}: ", field.name)
                    };
                    self.out.push_str(&format!(
                        "    if (isurus_strbuf_push(sb, \"{prefix}\", {len}u) != 0) return -1;\n",
                        len = prefix.len(),
                    ));
                    let slot = format!("v.{}", field.name);
                    let value = self.slot_get(&s.name, true, &field.ty, &slot);
                    self.emit_debug_write(&field.ty, &value);
                }
                self.out.push_str(
                    "    return isurus_strbuf_push(sb, \" }\", 2u);\n}\n",
                );
            }

            self.out.push_str(&format!(
                "static inline isurus_str isurus_fn_{name}_debug({ct} v) {{\n",
                name = s.name,
            ));
            self.out.push_str("    isurus_strbuf sb = isurus_strbuf_new();\n");
            self.out.push_str(&format!(
                "    if ({ct}_write_debug(&sb, v{top}) != 0) {{\n"
            ));
            self.out.push_str("        isurus_strbuf_free(&sb);\n");
            self.out.push_str("        isurus_oom();\n");
            self.out.push_str("    }\n");
            self.out.push_str("    isurus_str out = isurus_strbuf_finish_own(&sb);\n");
            self.out.push_str("    isurus_strbuf_free(&sb);\n");
            self.out.push_str("    return out;\n}\n");
        }
        for e in &debug_enums {
            let ct = format!("isurus_enum_{}", e.name);
            self.depth_aware = self.type_graph.is_recursive(&e.name);
            let depth = if self.depth_aware { ", int depth" } else { "" };
            let top = if self.depth_aware { ", 0" } else { "" };
            self.out.push_str(&format!(
                "static inline int {ct}_write_debug(isurus_strbuf* sb, {ct} v{depth}) {{\n"
            ));
            if self.depth_aware {
                self.out.push_str(
                    "    if (depth >= ISURUS_MAX_VALUE_DEPTH) isurus_depth_fail(\"debug\", ISURUS_MAX_VALUE_DEPTH);\n",
                );
            }
            self.out.push_str("    switch (v.tag) {\n");
            for v in &e.variants {
                self.out.push_str(&format!(
                    "    case ISURUS_TAG_{}_{}: {{\n",
                    e.name, v.name,
                ));
                if let Some(pty) = &v.payload {
                    let prefix = format!("{}(", v.name);
                    self.out.push_str(&format!(
                        "        if (isurus_strbuf_push(sb, \"{prefix}\", {len}u) != 0) return -1;\n",
                        len = prefix.len(),
                    ));
                    let slot = format!("v.data.{}", v.name);
                    let value = self.slot_get(&e.name, false, pty, &slot);
                    self.emit_debug_write(pty, &value);
                    self.out.push_str(
                        "        return isurus_strbuf_push(sb, \")\", 1u);\n    }\n",
                    );
                } else {
                    self.out.push_str(&format!(
                        "        return isurus_strbuf_push(sb, \"{vname}\", {len}u);\n    }}\n",
                        vname = v.name,
                        len = v.name.len(),
                    ));
                }
            }
            self.out.push_str(
                "    default: return isurus_strbuf_push(sb, \"<unknown>\", 9u);\n    }\n}\n",
            );

            self.out.push_str(&format!(
                "static inline isurus_str isurus_fn_{name}_debug({ct} v) {{\n",
                name = e.name,
            ));
            self.out.push_str("    isurus_strbuf sb = isurus_strbuf_new();\n");
            self.out.push_str(&format!(
                "    if ({ct}_write_debug(&sb, v{top}) != 0) {{\n"
            ));
            self.out.push_str("        isurus_strbuf_free(&sb);\n");
            self.out.push_str("        isurus_oom();\n");
            self.out.push_str("    }\n");
            self.out.push_str("    isurus_str out = isurus_strbuf_finish_own(&sb);\n");
            self.out.push_str("    isurus_strbuf_free(&sb);\n");
            self.out.push_str("    return out;\n}\n");
        }
        self.depth_aware = false;
        if !eq_structs.is_empty()
            || !eq_enums.is_empty()
            || !clone_structs.is_empty()
            || !clone_enums.is_empty()
            || !debug_structs.is_empty()
            || !debug_enums.is_empty()
        {
            self.out.push('\n');
        }
    }

    fn emit_json_derives(&mut self) {
        let json_structs: Vec<StructDecl> = self
            .module
            .structs
            .iter()
            .filter(|s| self.is_json_derive_mvp_struct(s))
            .cloned()
            .collect();
        let json_enums: Vec<EnumDecl> = self
            .module
            .enums
            .iter()
            .filter(|e| self.is_json_derive_mvp_enum(e))
            .cloned()
            .collect();
        if json_structs.is_empty() && json_enums.is_empty() {
            return;
        }

        // Portable C99 finiteness check (avoids requiring <math.h> / -lm) and
        // slice-based f64 decoder that rejects non-numbers and NaN/Inf overflow.
        self.out.push_str(concat!(
            "static inline int isurus_json_isfinite(double x) {\n",
            "    return x == x && (x - x) == 0.0;\n",
            "}\n",
            "static inline int isurus_jx_range_f64(const char* s, const char* e, double* out) {\n",
            "    if (!s || !e || !out || s >= e) return 0;\n",
            "    if (*s != '-' && (*s < '0' || *s > '9')) return 0;\n",
            "    size_t n = (size_t)(e - s);\n",
            "    char stack_buf[128];\n",
            "    char* buf = stack_buf;\n",
            "    if (n >= sizeof(stack_buf)) {\n",
            "        buf = (char*)malloc(n + 1u);\n",
            "        if (!buf) isurus_oom();\n",
            "    }\n",
            "    memcpy(buf, s, n);\n",
            "    buf[n] = '\\0';\n",
            "    char* endp = NULL;\n",
            "    double val = strtod(buf, &endp);\n",
            "    int ok = (endp == buf + n) && isurus_json_isfinite(val);\n",
            "    if (buf != stack_buf) free(buf);\n",
            "    if (!ok) return 0;\n",
            "    *out = val;\n",
            "    return 1;\n",
            "}\n\n",
        ));

        // Forward declarations so nested structs compile regardless of declaration order.
        for s in &json_structs {
            let ct = format!("isurus_struct_{}", s.name);
            let res_ct = format!("isurus_res_{}_str", s.name);
            let depth = if self.type_graph.is_recursive(&s.name) { ", int depth" } else { "" };
            self.out.push_str(&format!(
                "static inline int {ct}_write_json(isurus_strbuf* sb, {ct} v{depth});\n",
            ));
            self.out.push_str(&format!(
                "static inline isurus_str isurus_fn_{name}_to_json({ct} v);\n",
                name = s.name,
            ));
            self.out.push_str(&format!(
                "static inline {res_ct} {ct}_from_json_depth(const char* raw, int depth);\n",
            ));
            self.out.push_str(&format!(
                "static inline {res_ct} isurus_fn_{name}_from_json(isurus_str raw);\n",
                name = s.name,
            ));
        }
        for e in &json_enums {
            let ct = format!("isurus_enum_{}", e.name);
            let res_ct = format!("isurus_res_{}_str", e.name);
            let depth = if self.type_graph.is_recursive(&e.name) { ", int depth" } else { "" };
            self.out.push_str(&format!(
                "static inline int {ct}_write_json(isurus_strbuf* sb, {ct} v{depth});\n",
            ));
            self.out.push_str(&format!(
                "static inline isurus_str isurus_fn_{name}_to_json({ct} v);\n",
                name = e.name,
            ));
            self.out.push_str(&format!(
                "static inline {res_ct} {ct}_from_json_depth(const char* raw, int depth);\n",
            ));
            self.out.push_str(&format!(
                "static inline {res_ct} isurus_fn_{name}_from_json(isurus_str raw);\n",
                name = e.name,
            ));
        }
        self.out.push('\n');

        for s in &json_structs {
            let ct = format!("isurus_struct_{}", s.name);
            let res_ct = format!("isurus_res_{}_str", s.name);

            // Encoder: isurus_struct_<S>_write_json
            self.depth_aware = self.type_graph.is_recursive(&s.name);
            let depth = if self.depth_aware { ", int depth" } else { "" };
            let top = if self.depth_aware { ", 0" } else { "" };
            self.out.push_str(&format!(
                "static inline int {ct}_write_json(isurus_strbuf* sb, {ct} v{depth}) {{\n"
            ));
            self.json_containers = 1;
            self.emit_json_depth_check();
            self.out.push_str(
                "    if (isurus_strbuf_push(sb, \"{\", 1u) != 0) return -1;\n",
            );
            for (idx, field) in s.fields.iter().enumerate() {
                let prefix = if idx == 0 {
                    format!("\\\"{}\\\":", field.name)
                } else {
                    format!(",\\\"{}\\\":", field.name)
                };
                let prefix_len = if idx == 0 {
                    field.name.len() + 3
                } else {
                    field.name.len() + 4
                };
                self.out.push_str(&format!(
                    "    if (isurus_strbuf_push(sb, \"{prefix}\", {prefix_len}u) != 0) return -1;\n"
                ));
                let slot = format!("v.{}", field.name);
                let value = self.slot_get(&s.name, true, &field.ty, &slot);
                self.emit_json_encode(&field.ty, &value);
            }
            self.out.push_str(
                "    return isurus_strbuf_push(sb, \"}\", 1u);\n}\n",
            );
            self.depth_aware = false;

            // Top-level encoder: isurus_fn_<S>_to_json
            self.out.push_str(&format!(
                "static inline isurus_str isurus_fn_{name}_to_json({ct} v) {{\n",
                name = s.name,
            ));
            self.out.push_str("    isurus_strbuf sb = isurus_strbuf_new();\n");
            self.out.push_str(&format!(
                "    if ({ct}_write_json(&sb, v{top}) != 0) {{\n"
            ));
            self.out.push_str("        isurus_strbuf_free(&sb);\n");
            self.out.push_str("        isurus_oom();\n");
            self.out.push_str("    }\n");
            self.out.push_str("    isurus_str out = isurus_strbuf_finish_own(&sb);\n");
            self.out.push_str("    isurus_strbuf_free(&sb);\n");
            self.out.push_str("    return out;\n");
            self.out.push_str("}\n");

            // Depth-bounded decoder: isurus_struct_<S>_from_json_depth
            let has_rc_cleanup = s.fields.iter().any(|f| self.ty_needs_rc(&f.ty));
            self.out.push_str(&format!(
                "static inline {res_ct} {ct}_from_json_depth(const char* raw, int depth) {{\n"
            ));
            self.out.push_str(&format!(
                "    if (depth >= ISURUS_MAX_JSON_DEPTH) return {res_ct}_err(\"json nesting depth exceeded\");\n"
            ));
            self.out.push_str("    const char* p = raw;\n");
            self.out.push_str(
                "    while (*p == ' ' || *p == '\\t' || *p == '\\r' || *p == '\\n') p++;\n",
            );
            self.out.push_str(&format!(
                "    if (*p != '{{') return {res_ct}_err(\"expected json object\");\n"
            ));
            self.out.push_str(&format!("    {ct} out;\n"));
            self.out.push_str("    memset(&out, 0, sizeof(out));\n");
            if !s.fields.is_empty() {
                self.out.push_str("    const char* err_msg = \"invalid json\";\n");
                self.out.push_str("    const char* vs = NULL;\n");
                self.out.push_str("    const char* ve = NULL;\n");
            }
            for field in &s.fields {
                let fname = &field.name;
                self.out.push_str(&format!(
                    "    if (!isurus_jx_obj_find(raw, \"{fname}\", &vs, &ve)) {{ err_msg = \"missing field: {fname}\"; goto fail; }}\n"
                ));
                self.emit_json_decode_slot(
                    &s.name,
                    true,
                    &field.ty,
                    &format!("out.{fname}"),
                    fname,
                    "depth + 1",
                    &format!("f{fname}"),
                );
            }
            self.out.push_str(&format!("    return {res_ct}_ok(out);\n"));
            if !s.fields.is_empty() {
                self.out.push_str("fail:\n");
                if has_rc_cleanup {
                    for field in &s.fields {
                        if self.ty_needs_rc(&field.ty) {
                            let fct = self.slot_ctype(&s.name, true, &field.ty);
                            self.out.push_str(&format!(
                                "    {fct}_dec(out.{});\n",
                                field.name
                            ));
                        }
                    }
                }
                self.out.push_str(&format!("    return {res_ct}_err(err_msg);\n"));
            }
            self.out.push_str("}\n");

            // Top-level decoder: isurus_fn_<S>_from_json
            self.out.push_str(&format!(
                "static inline {res_ct} isurus_fn_{name}_from_json(isurus_str raw) {{\n",
                name = s.name,
            ));
            self.out.push_str("    if (!raw || !isurus_raw_json_is_valid(raw)) {\n");
            self.out.push_str(&format!(
                "        return {res_ct}_err(\"invalid json\");\n"
            ));
            self.out.push_str("    }\n");
            self.out.push_str(&format!(
                "    return {ct}_from_json_depth(raw, 0);\n"
            ));
            self.out.push_str("}\n\n");
        }

        for e in &json_enums {
            let ct = format!("isurus_enum_{}", e.name);
            let res_ct = format!("isurus_res_{}_str", e.name);
            let has_payload_variants = e.variants.iter().any(|v| v.payload.is_some());

            // Encoder: isurus_enum_<E>_write_json
            self.depth_aware = self.type_graph.is_recursive(&e.name);
            let depth = if self.depth_aware { ", int depth" } else { "" };
            let top = if self.depth_aware { ", 0" } else { "" };
            self.out.push_str(&format!(
                "static inline int {ct}_write_json(isurus_strbuf* sb, {ct} v{depth}) {{\n"
            ));
            if self.depth_aware {
                self.out.push_str("    (void)depth;\n");
            }
            self.out.push_str("    switch (v.tag) {\n");
            for v in &e.variants {
                let vname = &v.name;
                self.out.push_str(&format!(
                    "        case ISURUS_TAG_{}_{vname}: {{\n",
                    e.name
                ));
                if let Some(pty) = &v.payload {
                    self.json_containers = 1;
                    self.emit_json_depth_check();
                    self.out.push_str(
                        "            if (isurus_strbuf_push(sb, \"{\", 1u) != 0) return -1;\n",
                    );
                    self.out.push_str(&format!(
                        "            if (isurus_strbuf_push_json_str(sb, \"{vname}\") != 0) return -1;\n"
                    ));
                    self.out.push_str(
                        "            if (isurus_strbuf_push(sb, \":\", 1u) != 0) return -1;\n",
                    );
                    let slot = format!("v.data.{vname}");
                    let value = self.slot_get(&e.name, false, pty, &slot);
                    self.emit_json_encode(pty, &value);
                    self.out.push_str(
                        "            return isurus_strbuf_push(sb, \"}\", 1u);\n",
                    );
                } else {
                    self.out.push_str(&format!(
                        "            return isurus_strbuf_push_json_str(sb, \"{vname}\");\n"
                    ));
                }
                self.out.push_str("        }\n");
            }
            self.out.push_str("        default: return -1;\n");
            self.out.push_str("    }\n}\n");
            self.depth_aware = false;

            // Top-level encoder: isurus_fn_<E>_to_json
            self.out.push_str(&format!(
                "static inline isurus_str isurus_fn_{name}_to_json({ct} v) {{\n",
                name = e.name,
            ));
            self.out.push_str("    isurus_strbuf sb = isurus_strbuf_new();\n");
            self.out.push_str(&format!(
                "    if ({ct}_write_json(&sb, v{top}) != 0) {{\n"
            ));
            self.out.push_str("        isurus_strbuf_free(&sb);\n");
            self.out.push_str("        isurus_oom();\n");
            self.out.push_str("    }\n");
            self.out.push_str("    isurus_str out = isurus_strbuf_finish_own(&sb);\n");
            self.out.push_str("    isurus_strbuf_free(&sb);\n");
            self.out.push_str("    return out;\n");
            self.out.push_str("}\n");

            // Depth-bounded decoder: isurus_enum_<E>_from_json_depth
            self.out.push_str(&format!(
                "static inline {res_ct} {ct}_from_json_depth(const char* raw, int depth) {{\n"
            ));
            self.out.push_str(&format!(
                "    if (depth >= ISURUS_MAX_JSON_DEPTH) return {res_ct}_err(\"json nesting depth exceeded\");\n"
            ));
            self.out.push_str("    const char* p = raw;\n");
            self.out.push_str(
                "    while (*p == ' ' || *p == '\\t' || *p == '\\r' || *p == '\\n') p++;\n",
            );
            self.out.push_str(&format!("    {ct} out;\n"));
            self.out.push_str("    memset(&out, 0, sizeof(out));\n");
            if has_payload_variants {
                self.out.push_str("    const char* err_msg = \"invalid json\";\n");
            }
            self.out.push_str("    if (*p == '\"') {\n");
            self.out.push_str(
                "        isurus_jx_cur cur;\n        cur.p = p;\n        cur.depth = 0;\n        cur.err = 0;\n",
            );
            self.out.push_str(&format!(
                "        if (!isurus_jx_string(&cur)) return {res_ct}_err(\"invalid json\");\n"
            ));
            self.out.push_str("        char* vname = isurus_jx_decode_string(p, cur.p);\n");
            for v in e.variants.iter().filter(|v| v.payload.is_none()) {
                let vname = &v.name;
                self.out.push_str(&format!(
                    "        if (strcmp(vname, \"{vname}\") == 0) {{\n"
                ));
                self.out.push_str("            free(vname);\n");
                self.out.push_str(&format!(
                    "            out.tag = ISURUS_TAG_{}_{vname};\n",
                    e.name
                ));
                self.out.push_str(&format!("            return {res_ct}_ok(out);\n"));
                self.out.push_str("        }\n");
            }
            self.out.push_str("        free(vname);\n");
            self.out.push_str(&format!(
                "        return {res_ct}_err(\"unknown enum variant\");\n"
            ));
            self.out.push_str("    } else if (*p == '{') {\n");
            self.out.push_str("        isurus_jx_obj_cur obj;\n");
            self.out.push_str(&format!(
                "        if (!isurus_jx_obj_begin(p, p + strlen(p), &obj)) return {res_ct}_err(\"invalid json\");\n"
            ));
            self.out.push_str(
                "        const char* ks = NULL;\n        const char* ke = NULL;\n        const char* vs = NULL;\n        const char* ve = NULL;\n",
            );
            self.out.push_str(&format!(
                "        if (isurus_jx_obj_next(&obj, &ks, &ke, &vs, &ve) != 1) return {res_ct}_err(\"expected enum variant object\");\n"
            ));
            self.out.push_str(
                "        const char* ks2 = NULL;\n        const char* ke2 = NULL;\n        const char* vs2 = NULL;\n        const char* ve2 = NULL;\n",
            );
            self.out.push_str("        int rc2 = isurus_jx_obj_next(&obj, &ks2, &ke2, &vs2, &ve2);\n");
            self.out.push_str(&format!(
                "        if (rc2 != 0) return {res_ct}_err(\"expected single-key object for enum\");\n"
            ));
            self.out.push_str("        char* vname = isurus_jx_decode_string(ks, ke);\n");
            for v in e.variants.iter().filter(|v| v.payload.is_some()) {
                let vname = &v.name;
                let pty = v.payload.as_ref().expect("filtered payload");
                self.out.push_str(&format!(
                    "        if (strcmp(vname, \"{vname}\") == 0) {{\n"
                ));
                self.out.push_str("            free(vname);\n");
                self.out.push_str(&format!(
                    "            out.tag = ISURUS_TAG_{}_{vname};\n",
                    e.name
                ));
                self.emit_json_decode_slot(
                    &e.name,
                    false,
                    pty,
                    &format!("out.data.{vname}"),
                    vname,
                    "depth + 1",
                    &format!("v{vname}"),
                );
                self.out.push_str(&format!("            return {res_ct}_ok(out);\n"));
                self.out.push_str("        }\n");
            }
            self.out.push_str("        free(vname);\n");
            self.out.push_str(&format!(
                "        return {res_ct}_err(\"unknown enum variant\");\n"
            ));
            self.out.push_str("    } else {\n");
            self.out.push_str(&format!(
                "        return {res_ct}_err(\"expected enum json string or object\");\n"
            ));
            self.out.push_str("    }\n");
            if has_payload_variants {
                self.out.push_str("fail:\n");
                if self.named_has_rc(&e.name) {
                    self.out.push_str(&format!("    {ct}_dec(out);\n"));
                }
                self.out.push_str(&format!("    return {res_ct}_err(err_msg);\n"));
            }
            self.out.push_str("}\n");

            // Top-level decoder: isurus_fn_<E>_from_json
            self.out.push_str(&format!(
                "static inline {res_ct} isurus_fn_{name}_from_json(isurus_str raw) {{\n",
                name = e.name,
            ));
            self.out.push_str("    if (!raw || !isurus_raw_json_is_valid(raw)) {\n");
            self.out.push_str(&format!(
                "        return {res_ct}_err(\"invalid json\");\n"
            ));
            self.out.push_str("    }\n");
            self.out.push_str(&format!(
                "    return {ct}_from_json_depth(raw, 0);\n"
            ));
            self.out.push_str("}\n\n");
        }
    }

    fn collect_types(&self) -> (Vec<Type>, Vec<Type>) {
        let mut seen = HashSet::new();
        let mut ordered = Vec::new();

        fn visit(ty: &Type, seen: &mut HashSet<Type>, ordered: &mut Vec<Type>) {
            match ty {
                Type::I64 | Type::U8 | Type::U32 | Type::U64 | Type::F32 | Type::F64 | Type::Bool | Type::Str | Type::Unit | Type::Ptr | Type::CStr | Type::CInt | Type::CUInt | Type::CLong | Type::CULong | Type::CShort | Type::CUShort | Type::CChar | Type::CUChar | Type::CSize | Type::CSSize | Type::CFloat | Type::CDouble | Type::CVoid | Type::Named(_) | Type::GenericInst(_, _) => {}
                Type::PtrT(inner) | Type::MutPtrT(inner) => visit(inner, seen, ordered),
                Type::Tensor(elem, _) => {
                    visit(elem, seen, ordered);
                    let vec_ty = Type::Vec(elem.clone());
                    visit(&vec_ty, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Bytes(_) => {
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Secret(inner) => {
                    visit(inner, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Untrusted(inner) => {
                    visit(inner, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Canary(inner) => {
                    visit(inner, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Uncertain(inner) => {
                    visit(inner, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Fn(params, ret, _) => {
                    for p in params {
                        visit(p, seen, ordered);
                    }
                    visit(ret, seen, ordered);
                    let canon = Type::Fn(params.clone(), ret.clone(), Vec::new());
                    if seen.insert(canon.clone()) {
                        ordered.push(canon);
                    }
                }
                Type::Opt(inner) => {
                    visit(inner, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Res(ok, err) => {
                    visit(ok, seen, ordered);
                    visit(err, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Vec(inner) => {
                    visit(inner, seen, ordered);
                    let opt_ty = Type::Opt(inner.clone());
                    visit(&opt_ty, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Iter(inner) | Type::Task(inner) => {
                    visit(inner, seen, ordered);
                }
                Type::Chan(inner) => {
                    visit(inner, seen, ordered);
                    let opt_ty = Type::Opt(inner.clone());
                    visit(&opt_ty, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::Map(k, v) => {
                    visit(k, seen, ordered);
                    visit(v, seen, ordered);
                    let opt_v = Type::Opt(v.clone());
                    visit(&opt_v, seen, ordered);
                    if seen.insert(ty.clone()) {
                        ordered.push(ty.clone());
                    }
                }
                Type::DynTrait(_) => {}
            }
        }

        for s in self.pqc_structs.iter().chain(&self.module.structs) {
            for f in &s.fields {
                visit(&f.ty, &mut seen, &mut ordered);
            }
            if !s.is_linear && s.type_params.is_empty() && s.derives.iter().any(|d| d == "Json") {
                let res_ty = Type::Res(Box::new(Type::Named(s.name.clone())), Box::new(Type::Str));
                visit(&res_ty, &mut seen, &mut ordered);
            }
        }
        for e in &self.module.enums {
            for v in &e.variants {
                if let Some(t) = &v.payload {
                    visit(t, &mut seen, &mut ordered);
                }
            }
            if e.type_params.is_empty() && e.derives.iter().any(|d| d == "Json") {
                let res_ty = Type::Res(Box::new(Type::Named(e.name.clone())), Box::new(Type::Str));
                visit(&res_ty, &mut seen, &mut ordered);
            }
        }
        for f in &self.module.functions {
            for p in &f.params {
                visit(&p.ty, &mut seen, &mut ordered);
            }
            visit(&f.ret_ty, &mut seen, &mut ordered);
        }
        for t in self.type_info.expr_types.values() {
            visit(t, &mut seen, &mut ordered);
        }
        for t in self.type_info.let_types.values() {
            visit(t, &mut seen, &mut ordered);
        }
        if self.type_info.uses_pg {
            for name in pg::BUILTINS {
                let builtin = pg::builtin(name).expect("registered PostgreSQL builtin");
                for ty in builtin.params.iter().chain(std::iter::once(&builtin.ret)) {
                    visit(ty, &mut seen, &mut ordered);
                }
            }
            for s in &self.module.structs {
                if s.derives.iter().any(|d| d == pg::DERIVE) {
                    let res_ty = Type::Res(Box::new(Type::Named(s.name.clone())), Box::new(Type::Str));
                    visit(&res_ty, &mut seen, &mut ordered);
                }
            }
        }
        for name in pqc::BUILTINS {
            let builtin = pqc::builtin(name).expect("registered PQC builtin");
            for ty in builtin.params.iter().chain(std::iter::once(&builtin.ret)) {
                visit(ty, &mut seen, &mut ordered);
            }
        }
        for op in &self.mocked_ops {
            if let Some((_, params, ret)) = crate::checker::mock_op_spec(op) {
                let fn_ty = Type::Fn(params, Box::new(ret), Vec::new());
                visit(&fn_ty, &mut seen, &mut ordered);
            }
        }

        let mut prim = Vec::new();
        let mut compound = Vec::new();
        for t in ordered {
            if Self::uses_user_type(&t) {
                compound.push(t);
            } else {
                prim.push(t);
            }
        }
        (prim, compound)
    }

    /// Reference counting for `secret`, `untrusted`, `canary` and `uncertain`.
    fn emit_wrapper_rc(&mut self, name: &str, inner: &Type) {
        if !self.is_managed_ty(inner) {
            return;
        }
        let ic = self.c_type(inner);
        self.out.push_str(&format!(
            "static inline {name} {name}_inc({name} w);\nstatic inline void {name}_dec({name} w);\n"
        ));
        let release = if name == "isurus_secret_str" {
            "isurus_str_dec_wipe".to_string()
        } else {
            format!("{ic}_dec")
        };
        self.pending_opt_res_rc_defs.push(format!(
            "static inline {name} {name}_inc({name} w) {{ {ic}_inc(w.value); return w; }}\n\
             static inline void {name}_dec({name} w) {{ {release}(w.value); }}\n"
        ));
        if self.type_graph.is_deep(inner) {
            self.emit_release_decl(name);
            self.pending_opt_res_rc_defs.push(format!(
                "static inline void {name}_release({name} w, isurus_drop_node** list) {{ {ic}_release(w.value, list); }}\n"
            ));
        }
    }

    fn emit_generic_def(&mut self, ty: &Type) {
        match ty {
            Type::Opt(inner) => {
                let name = self.c_type(ty);
                let inner_c = self.c_type(inner);
                self.out
                    .push_str(&format!("ISURUS_DEFINE_OPT({}, {})\n", name, inner_c));
                if self.is_managed_ty(inner) {
                    self.out
                        .push_str(&format!("ISURUS_DEFINE_OPT_RC_DECL({})\n", name));
                    self.pending_opt_res_rc_defs.push(format!(
                        "ISURUS_DEFINE_OPT_RC({}, {}_inc, {}_dec)\n",
                        name, inner_c, inner_c
                    ));
                    if self.type_graph.is_deep(ty) {
                        self.emit_release_decl(&name);
                        self.pending_opt_res_rc_defs.push(format!(
                            "static inline void {name}_release({name} o, isurus_drop_node** list) {{\n    if (o.is_some) {{ {inner_c}_release(o.value, list); }}\n}}\n"
                        ));
                    }
                }
            
                if name == "isurus_opt_str" {
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_env_get", "static inline isurus_opt_str isurus_stdlib_env_get(isurus_str key) { if (isurus_mock_env_get_fn != NULL) { return ((isurus_opt_str (*)(void*, isurus_str))isurus_mock_env_get_fn)(isurus_mock_env_get_env, key); } isurus_str v = isurus_raw_env_get(key); return v ? isurus_opt_str_some(v) : isurus_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_args_get", "static inline isurus_opt_str isurus_stdlib_args_get(int64_t idx) { isurus_str v = isurus_raw_args_get(idx); return v ? isurus_opt_str_some(v) : isurus_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_json_get", "static inline isurus_opt_str isurus_stdlib_json_get(isurus_str json, isurus_str key) { isurus_str v = isurus_raw_json_get(json, key); return v ? isurus_opt_str_some(v) : isurus_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_json_obj_get", "static inline isurus_opt_str isurus_stdlib_json_obj_get(isurus_str json, isurus_str key) { isurus_str v = isurus_raw_json_obj_get(json, key); return v ? isurus_opt_str_some(v) : isurus_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_csv_parse_field", "static inline isurus_opt_str isurus_stdlib_csv_parse_field(isurus_str row, int64_t col) { isurus_str v = isurus_raw_csv_parse_field(row, col); return v ? isurus_opt_str_some(v) : isurus_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_csv_encode_field", "static inline isurus_opt_str isurus_stdlib_csv_encode_field(isurus_str s) { isurus_str v = isurus_raw_csv_encode_field(s); return v ? isurus_opt_str_some(v) : isurus_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_toml_get", "static inline isurus_opt_str isurus_stdlib_toml_get(isurus_str doc, isurus_str section, isurus_str key) { isurus_str v = isurus_raw_toml_get(doc, section, key); return v ? isurus_opt_str_some(v) : isurus_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_toml_encode_kv", "static inline isurus_opt_str isurus_stdlib_toml_encode_kv(isurus_str key, isurus_str val) { isurus_str v = isurus_raw_toml_encode_kv(key, val); return v ? isurus_opt_str_some(v) : isurus_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_stdin_read_line", "static inline isurus_opt_str isurus_stdlib_stdin_read_line(void) { char* v = isurus_raw_stdin_read_line(); return v ? isurus_opt_str_some(v) : isurus_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_cli_flag", "static inline isurus_opt_str isurus_stdlib_cli_flag(isurus_str name) { isurus_str v = isurus_raw_cli_flag(name); return v ? isurus_opt_str_some(v) : isurus_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_json_get_str", "static inline isurus_opt_str isurus_stdlib_json_get_str(isurus_str json, isurus_str key) { isurus_str v = isurus_raw_json_get_str(json, key); return v ? isurus_opt_str_some(v) : isurus_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_json_array_at", "static inline isurus_opt_str isurus_stdlib_json_array_at(isurus_str json, int64_t idx) { isurus_str v = isurus_raw_json_array_at(json, idx); return v ? isurus_opt_str_some(v) : isurus_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_ws_decode_frame", "static inline isurus_opt_str isurus_stdlib_ws_decode_frame(isurus_str frame_hex) { isurus_str v = isurus_raw_ws_decode_frame(frame_hex); return v ? isurus_opt_str_some(v) : isurus_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_http_route_param", "static inline isurus_opt_str isurus_stdlib_http_route_param(isurus_str pattern, isurus_str path, isurus_str name) { isurus_str v = isurus_raw_http_route_param(pattern, path, name); return v ? isurus_opt_str_some(v) : isurus_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_http_parse_header", "static inline isurus_opt_str isurus_stdlib_http_parse_header(isurus_str raw_req, isurus_str name) { isurus_str v = isurus_raw_http_parse_header(raw_req, name); return v ? isurus_opt_str_some(v) : isurus_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_ws_upgrade_response", "static inline isurus_opt_str isurus_stdlib_ws_upgrade_response(isurus_str raw_req) { isurus_str v = isurus_raw_ws_upgrade_response(raw_req); return v ? isurus_opt_str_some(v) : isurus_opt_str_none(); }\n"));
                }
                if name == "isurus_opt_i64" {
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_json_get_i64", "static inline isurus_opt_i64 isurus_stdlib_json_get_i64(isurus_str json, isurus_str key) { int64_t v = 0; return isurus_raw_json_get_i64(json, key, &v) ? isurus_opt_i64_some(v) : isurus_opt_i64_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_json_array_len", "static inline isurus_opt_i64 isurus_stdlib_json_array_len(isurus_str json) { int64_t v = 0; return isurus_raw_json_array_len(json, &v) ? isurus_opt_i64_some(v) : isurus_opt_i64_none(); }\n"));
                }
                if name == "isurus_opt_bool" {
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_json_get_bool", "static inline isurus_opt_bool isurus_stdlib_json_get_bool(isurus_str json, isurus_str key) { bool v = false; return isurus_raw_json_get_bool(json, key, &v) ? isurus_opt_bool_some(v) : isurus_opt_bool_none(); }\n"));
                }
            }
            Type::Res(ok, err) => {
                let name = self.c_type(ty);
                let ok_c = self.c_type(ok);
                let err_c = self.c_type(err);
                self.out
                    .push_str(&format!("ISURUS_DEFINE_RES({}, {}, {})\n", name, ok_c, err_c));
                let ok_m = self.is_managed_ty(ok);
                let err_m = self.is_managed_ty(err);
                if ok_m || err_m {
                    let (ok_inc, ok_dec) = if ok_m {
                        (format!("{}_inc", ok_c), format!("{}_dec", ok_c))
                    } else {
                        ("ISURUS_NOOP_RC".to_string(), "ISURUS_NOOP_RC".to_string())
                    };
                    let (err_inc, err_dec) = if err_m {
                        (format!("{}_inc", err_c), format!("{}_dec", err_c))
                    } else {
                        ("ISURUS_NOOP_RC".to_string(), "ISURUS_NOOP_RC".to_string())
                    };
                    self.out
                        .push_str(&format!("ISURUS_DEFINE_RES_RC_DECL({})\n", name));
                    self.pending_opt_res_rc_defs.push(format!(
                        "ISURUS_DEFINE_RES_RC({}, {}, {}, {}, {})\n",
                        name, ok_inc, ok_dec, err_inc, err_dec
                    ));
                    if self.type_graph.is_deep(ty) {
                        self.emit_release_decl(&name);
                        let ok_r = self.release_stmt(ok, "r.data.ok").unwrap_or_default();
                        let err_r = self.release_stmt(err, "r.data.err").unwrap_or_default();
                        self.pending_opt_res_rc_defs.push(format!(
                            "static inline void {name}_release({name} r, isurus_drop_node** list) {{\n    (void)list;\n    if (r.is_ok) {{ {ok_r} }} else {{ {err_r} }}\n}}\n"
                        ));
                    }
                }
            
                if name == "isurus_res_str_str" {
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_fs_read", "static inline isurus_res_str_str isurus_stdlib_fs_read(isurus_str path) { if (isurus_mock_fs_read_fn != NULL) { return ((isurus_res_str_str (*)(void*, isurus_str))isurus_mock_fs_read_fn)(isurus_mock_fs_read_env, path); } char* b = isurus_raw_fs_read(path); return b ? isurus_res_str_str_ok(b) : isurus_res_str_str_err(\"fs_read failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_fs_list_dir", "static inline isurus_res_str_str isurus_stdlib_fs_list_dir(isurus_str path) { char* b = isurus_raw_fs_list_dir(path); return b ? isurus_res_str_str_ok(b) : isurus_res_str_str_err(\"fs_list_dir failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_proc_run", "static inline isurus_res_str_str isurus_stdlib_proc_run(isurus_str cmd) { char* b = isurus_raw_proc_run(cmd); return b ? isurus_res_str_str_ok(b) : isurus_res_str_str_err(\"proc_run failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_http_get", "static inline isurus_res_str_str isurus_stdlib_http_get(isurus_str url) { if (isurus_mock_http_get_fn != NULL) { return ((isurus_res_str_str (*)(void*, isurus_str))isurus_mock_http_get_fn)(isurus_mock_http_get_env, url); } char* b = isurus_raw_http_get(url); return b ? isurus_res_str_str_ok(b) : isurus_res_str_str_err(\"http_get failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_http_post", "static inline isurus_res_str_str isurus_stdlib_http_post(isurus_str url, isurus_str body) { char* b = isurus_raw_http_post(url, body); return b ? isurus_res_str_str_ok(b) : isurus_res_str_str_err(\"http_post failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_http_serve_once", "static inline isurus_res_str_str isurus_stdlib_http_serve_once(int64_t port, isurus_str body) { char* p = isurus_raw_http_serve_once(port, body); return p ? isurus_res_str_str_ok(p) : isurus_res_str_str_err(\"http_serve_once failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_http_decode_chunked", "static inline isurus_res_str_str isurus_stdlib_http_decode_chunked(isurus_str raw) { char* b = isurus_raw_http_decode_chunked(raw); return b ? isurus_res_str_str_ok(b) : isurus_res_str_str_err(\"invalid chunked encoding\"); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_hwkey_seal", "static inline isurus_res_str_str isurus_stdlib_hwkey_seal(isurus_str data) { char* b = isurus_raw_hwkey_seal(data); return b ? isurus_res_str_str_ok(b) : isurus_res_str_str_err(isurus_hwkey_last_error()); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_hwkey_unseal", "static inline isurus_res_str_str isurus_stdlib_hwkey_unseal(isurus_str blob_hex) { char* b = isurus_raw_hwkey_unseal(blob_hex); return b ? isurus_res_str_str_ok(b) : isurus_res_str_str_err(isurus_hwkey_last_error()); }\n"));
                } else if name == "isurus_res_i64_str" {
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_fs_write", "static inline isurus_res_i64_str isurus_stdlib_fs_write(isurus_str path, isurus_str content) { int64_t n = isurus_raw_fs_write(path, content); return n >= 0 ? isurus_res_i64_str_ok(n) : isurus_res_i64_str_err(\"fs_write failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_fs_remove", "static inline isurus_res_i64_str isurus_stdlib_fs_remove(isurus_str path) { int64_t r = isurus_raw_fs_remove(path); return r == 0 ? isurus_res_i64_str_ok(0) : isurus_res_i64_str_err(\"fs_remove failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_fs_mkdir", "static inline isurus_res_i64_str isurus_stdlib_fs_mkdir(isurus_str path) { int64_t r = isurus_raw_fs_mkdir(path); return r == 0 ? isurus_res_i64_str_ok(0) : isurus_res_i64_str_err(\"fs_mkdir failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_fs_append", "static inline isurus_res_i64_str isurus_stdlib_fs_append(isurus_str path, isurus_str content) { int64_t n = isurus_raw_fs_append(path, content); return n >= 0 ? isurus_res_i64_str_ok(n) : isurus_res_i64_str_err(\"fs_append failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_fs_rename", "static inline isurus_res_i64_str isurus_stdlib_fs_rename(isurus_str from, isurus_str to) { int64_t r = isurus_raw_fs_rename(from, to); return r == 0 ? isurus_res_i64_str_ok(0) : isurus_res_i64_str_err(\"fs_rename failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_fs_sync", "static inline isurus_res_i64_str isurus_stdlib_fs_sync(isurus_str path) { int64_t r = isurus_raw_fs_sync(path); return r == 0 ? isurus_res_i64_str_ok(0) : isurus_res_i64_str_err(\"fs_sync failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_fs_write_atomic", "static inline isurus_res_i64_str isurus_stdlib_fs_write_atomic(isurus_str path, isurus_str content) { int64_t n = isurus_raw_fs_write_atomic(path, content); return n >= 0 ? isurus_res_i64_str_ok(n) : isurus_res_i64_str_err(\"fs_write_atomic failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_proc_status", "static inline isurus_res_i64_str isurus_stdlib_proc_status(isurus_str cmd) { int64_t st = isurus_raw_proc_status(cmd); return st >= 0 ? isurus_res_i64_str_ok(st) : isurus_res_i64_str_err(\"proc_status failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_http_serve_n", "static inline isurus_res_i64_str isurus_stdlib_http_serve_n(int64_t port, int64_t max_reqs, isurus_str body) { int64_t n = isurus_raw_http_serve_n(port, max_reqs, body); return n >= 0 ? isurus_res_i64_str_ok(n) : isurus_res_i64_str_err(\"http_serve_n failed\"); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_time_parse_utc", "static inline isurus_res_i64_str isurus_stdlib_time_parse_utc(isurus_str s) { int64_t v = 0; return isurus_raw_time_parse_utc(s, &v) ? isurus_res_i64_str_ok(v) : isurus_res_i64_str_err(\"invalid UTC timestamp\"); }\n"));
                }
            }
            Type::Vec(inner) => {
                let name = self.c_type(ty);
                let inner_c = self.c_type(inner);
                let opt_c = self.c_type(&Type::Opt(inner.clone()));
                let (e_inc, e_dec) = if self.is_managed_ty(inner) {
                    (format!("{}_inc", inner_c), format!("{}_dec", inner_c))
                } else {
                    ("ISURUS_NOOP_RC".to_string(), "ISURUS_NOOP_RC".to_string())
                };
                if self.type_graph.is_deep(ty) {
                    self.out.push_str(&format!(
                        "ISURUS_DEFINE_VEC_REC({name}, {inner_c}, {opt_c}, {e_inc}, {inner_c}_release)\n"
                    ));
                } else {
                    self.out.push_str(&format!(
                        "ISURUS_DEFINE_VEC({}, {}, {}, {}, {})\n",
                        name, inner_c, opt_c, e_inc, e_dec
                    ));
                }
                self.out
                    .push_str(&format!("ISURUS_DEFINE_VEC_SORT_BY({name}, {inner_c})\n"));
                if inner.is_sortable() {
                    let less = match inner.as_ref() {
                        Type::Str => "ISURUS_LESS_STR",
                        Type::F32 | Type::F64 => "ISURUS_LESS_FLOAT",
                        _ => "ISURUS_LESS_INT",
                    };
                    self.out
                        .push_str(&format!("ISURUS_DEFINE_VEC_SORT({name}, {inner_c}, {less})\n"));
                }
                if name == "isurus_vec_str" {
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_json_array_build", "static inline isurus_str isurus_stdlib_json_array_build(isurus_vec_str items) { return isurus_raw_json_array_build((const char* const*)(items ? items->data : NULL), items ? items->len : 0); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_csv_encode_row", "static inline isurus_opt_str isurus_stdlib_csv_encode_row(isurus_vec_str items) { isurus_str v = isurus_raw_csv_encode_row((const char* const*)(items ? items->data : NULL), items ? items->len : 0); return v ? isurus_opt_str_some(v) : isurus_opt_str_none(); }\n"));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_str_split",
r#"static inline isurus_vec_str isurus_stdlib_str_split(isurus_str s, isurus_str sep) {
    isurus_vec_str out = isurus_vec_str_new();
    const char* p = s ? s : "";
    const char* d = sep ? sep : "";
    size_t dlen = strlen(d);
    if (dlen == 0) {
        size_t plen = strlen(p);
        char* buf = (char*)malloc(plen + 1);
        if (!buf) isurus_oom();
        memcpy(buf, p, plen + 1);
        isurus_str item = isurus_str_own(buf);
        out = isurus_vec_str_push(out, item);
        isurus_str_dec(item);
        return out;
    }
    for (;;) {
        const char* hit = strstr(p, d);
        size_t slen = hit ? (size_t)(hit - p) : strlen(p);
        char* buf = (char*)malloc(slen + 1);
        if (!buf) isurus_oom();
        if (slen > 0) memcpy(buf, p, slen);
        buf[slen] = '\0';
        isurus_str item = isurus_str_own(buf);
        out = isurus_vec_str_push(out, item);
        isurus_str_dec(item);
        if (!hit) break;
        p = hit + dlen;
    }
    return out;
}
"#
                    ));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_str_join",
r#"static inline isurus_str isurus_stdlib_str_join(isurus_vec_str parts, isurus_str sep) {
    int64_t n = parts ? parts->len : 0;
    const char* d = sep ? sep : "";
    size_t dlen = strlen(d);
    size_t total = 0;
    for (int64_t i = 0; i < n; i++) {
        if (i > 0) total += dlen;
        const char* item = parts->data[i] ? parts->data[i] : "";
        total += strlen(item);
    }
    char* buf = (char*)malloc(total + 1);
    if (!buf) isurus_oom();
    size_t pos = 0;
    for (int64_t i = 0; i < n; i++) {
        if (i > 0 && dlen > 0) { memcpy(buf + pos, d, dlen); pos += dlen; }
        const char* item = parts->data[i] ? parts->data[i] : "";
        size_t ilen = strlen(item);
        if (ilen > 0) { memcpy(buf + pos, item, ilen); pos += ilen; }
    }
    buf[pos] = '\0';
    return isurus_str_own(buf);
}
"#
                    ));

                    self.pending_stdlib_wrappers.push(("isurus_stdlib_json_object_build", "static inline isurus_str isurus_stdlib_json_object_build(isurus_vec_str keys, isurus_vec_str vals) { int64_t n = keys ? keys->len : 0; if (vals && vals->len < n) n = vals->len; if (!keys || !vals) n = 0; return isurus_raw_json_object_build((const char* const*)(keys ? keys->data : NULL), (const char* const*)(vals ? vals->data : NULL), n); }\n"));
                }
                if name == "isurus_vec_f64" {
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_ai_embed",
                        "static inline isurus_vec_f64 isurus_stdlib_ai_embed(isurus_str model, isurus_str text) {\n\
                         \tisurus_vec_f64 v = isurus_vec_f64_new();\n\
                         \tif (!isurus_policy_ai_model_allowed(model)) return v;\n\
                         \tuint8_t dig[32];\n\
                         \tconst char* t = text ? text : \"\";\n\
                         \tconst char* m = model ? model : \"\";\n\
                         \tisurus_blake2b_256(dig, (const uint8_t*)t, strlen(t), (const uint8_t*)m, strlen(m));\n\
                         \tdouble raw[8];\n\
                         \tdouble norm2 = 0.0;\n\
                         \tfor (int i = 0; i < 8; i++) {\n\
                         \t\tuint32_t w = isurus_load32_le(dig + (size_t)i * 4U);\n\
                         \t\traw[i] = ((double)w / 4294967295.0) * 2.0 - 1.0;\n\
                         \t\tnorm2 += raw[i] * raw[i];\n\
                         \t}\n\
                         \tdouble norm = isurus_f64_sqrt_portable(norm2);\n\
                         \tif (norm == 0.0) norm = 1.0;\n\
                         \tfor (int i = 0; i < 8; i++) v = isurus_vec_f64_push(v, raw[i] / norm);\n\
                         \treturn v;\n\
                         }\n\
"
                    ));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_ml_dot",
                        "                         static inline double isurus_stdlib_ml_dot(isurus_vec_f64 a, isurus_vec_f64 b) {\n\
                         \tconst int64_t la = isurus_vec_f64_len(a);\n\
                         \tconst int64_t lb = isurus_vec_f64_len(b);\n\
                         \tif (la != lb) { fprintf(stderr, \"ISURUS BOUNDS FAILURE: ml_dot vector length mismatch\\n\"); exit(102); }\n\
                         \tconst double* da = la > 0 ? a->data : NULL;\n\
                         \tconst double* db = la > 0 ? b->data : NULL;\n\
                         \tdouble sum = 0.0;\n\
                         \tfor (int64_t i = 0; i < la; i++) sum += da[i] * db[i];\n\
                         \treturn sum;\n\
                         }\n\
"
                    ));
                    self.pending_stdlib_wrappers.push(("isurus_stdlib_ml_cosine_sim",
                        "                         static inline double isurus_stdlib_ml_cosine_sim(isurus_vec_f64 a, isurus_vec_f64 b) {\n\
                         \tconst int64_t la = isurus_vec_f64_len(a);\n\
                         \tconst int64_t lb = isurus_vec_f64_len(b);\n\
                         \tif (la != lb) { fprintf(stderr, \"ISURUS BOUNDS FAILURE: ml_cosine_sim vector length mismatch\\n\"); exit(102); }\n\
                         \tconst double* da = la > 0 ? a->data : NULL;\n\
                         \tconst double* db = la > 0 ? b->data : NULL;\n\
                         \tdouble d = 0.0, aa = 0.0, bb = 0.0;\n\
                         \tfor (int64_t i = 0; i < la; i++) {\n\
                         \t\tconst double ai = da[i];\n\
                         \t\tconst double bi = db[i];\n\
                         \t\td += ai * bi;\n\
                         \t\taa += ai * ai;\n\
                         \t\tbb += bi * bi;\n\
                         \t}\n\
                         \tconst double na = isurus_f64_sqrt_portable(aa);\n\
                         \tconst double nb = isurus_f64_sqrt_portable(bb);\n\
                         \tif (na == 0.0 || nb == 0.0) return 0.0;\n\
                         \treturn d / (na * nb);\n\
                         }\n"
                    ));
                }
            }
            Type::Untrusted(inner) => {
                let name = self.c_type(ty);
                let ic = self.c_type(inner);
                self.out.push_str(&format!(
                    "typedef struct {{ {ic} value; }} {name};\n"
                ));
                self.emit_wrapper_rc(&name, inner);
            }
            Type::Canary(inner) => {
                let name = self.c_type(ty);
                let ic = self.c_type(inner);
                self.out.push_str(&format!(
                    "typedef struct {{ {ic} value; }} {name};\n"
                ));
                self.emit_wrapper_rc(&name, inner);
            }
            Type::Uncertain(inner) => {
                let name = self.c_type(ty);
                let ic = self.c_type(inner);
                self.out.push_str(&format!(
                    "typedef struct {{ {ic} value; double confidence; }} {name};\n"
                ));
                self.emit_wrapper_rc(&name, inner);
            }
            Type::Fn(params, ret, _) => {
                let name = self.c_type(ty);
                let rc = self.c_type(ret);
                let mut ps: Vec<String> = vec!["void*".to_string()];
                ps.extend(params.iter().map(|p| self.c_type(p)));
                let pstr = ps.join(", ");
                self.out.push_str(&format!(
                    "typedef struct {{ {rc} (*fn)({pstr}); void* env; }} {name};\n                     static inline {name} {name}_inc({name} c) {{ isurus_closure_env_inc(c.env); return c; }}\n                     static inline void {name}_dec({name} c) {{ isurus_closure_env_dec(c.env); }}\n"
                ));
            }
            Type::DynTrait(_) => {}
            Type::Secret(inner) => {
                let name = self.c_type(ty);
                let ic = self.c_type(inner);
                let eq_body = match inner.as_ref() {
                    Type::Str => "return isurus_ct_eq_str(a.value, b.value);".to_string(),
                    _ => "return isurus_ct_eq_mem(&a.value, &b.value, sizeof(a.value));".to_string(),
                };
                self.out.push_str(&format!(
                    "typedef struct {{ {ic} value; }} {name};\n\
                     static inline bool {name}_eq({name} a, {name} b) {{\n\
                         {eq_body}\n\
                     }}\n"
                ));
                self.emit_wrapper_rc(&name, inner);
            }
            Type::Chan(inner) => {
                let name = self.c_type(ty);
                let inner_c = self.c_type(inner);
                let opt_c = self.c_type(&Type::Opt(inner.clone()));
                let (e_inc, e_dec) = if self.is_managed_ty(inner) {
                    (format!("{}_inc", inner_c), format!("{}_dec", inner_c))
                } else {
                    ("ISURUS_NOOP_RC".to_string(), "ISURUS_NOOP_RC".to_string())
                };
                self.out.push_str(&format!(
                    "ISURUS_DEFINE_CHAN_EX({}, {}, {}, {}, {})\n",
                    name, inner_c, opt_c, e_inc, e_dec
                ));
            }
            Type::Bytes(n) => {
                let name = self.c_type(ty);
                self.out.push_str(&format!(
                    "typedef struct {{ uint8_t data[{n}]; }} {name};\n\
                     static inline uint8_t {name}_at({name} value, int64_t index) {{\n\
                         return isurus_bytes_at(value.data, {n}, index);\n\
                     }}\n\
                     static inline bool {name}_eq({name} a, {name} b) {{\n\
                         return isurus_bytes_eq(a.data, b.data, {n});\n\
                     }}\n"
                ));
            }
            Type::Tensor(elem, dims) => {
                let name = self.c_type(ty);
                let ec = self.c_type(elem);
                let total: usize = dims.iter().product();
                self.out.push_str(&format!(
                    "typedef struct {{ {ec} data[{total}]; }} {name};\n"
                ));
            }
            Type::Map(k, v) => {
                let name = self.c_type(ty);
                let kc = self.c_type(k);
                let vc = self.c_type(v);
                let opt_c = self.c_type(&Type::Opt(v.clone()));
                let eq_fn = match k.as_ref() {
                    Type::I64 => "isurus_eq_i64",
                    Type::Bool => "isurus_eq_bool",
                    Type::Str => "isurus_eq_str",
                    _ => "isurus_eq_i64",
                };
                let (k_inc, k_dec) = if self.is_managed_ty(k) {
                    (format!("{}_inc", kc), format!("{}_dec", kc))
                } else {
                    ("ISURUS_NOOP_RC".to_string(), "ISURUS_NOOP_RC".to_string())
                };
                let (v_inc, v_dec) = if self.is_managed_ty(v) {
                    (format!("{}_inc", vc), format!("{}_dec", vc))
                } else {
                    ("ISURUS_NOOP_RC".to_string(), "ISURUS_NOOP_RC".to_string())
                };
                if self.type_graph.is_deep(ty) {
                    self.out.push_str(&format!(
                        "ISURUS_DEFINE_MAP_REC({name}, {kc}, {vc}, {opt_c}, {eq_fn}, {k_inc}, {k_dec}, {v_inc}, {v_dec}, {vc}_release)\n"
                    ));
                } else {
                    self.out.push_str(&format!(
                        "ISURUS_DEFINE_MAP({}, {}, {}, {}, {}, {}, {}, {}, {})\n",
                        name, kc, vc, opt_c, eq_fn, k_inc, k_dec, v_inc, v_dec
                    ));
                }
            }
            _ => {}
        }
    }

    fn emit_tensor_helpers(&mut self, ty: &Type) {
        let Type::Tensor(elem, dims) = ty else { return };
        let name = self.c_type(ty);
        let ec = self.c_type(elem);
        let total: usize = dims.iter().product();
        let rank = dims.len();
        let mut idx_params = String::new();
        let mut bounds = String::new();
        let mut arg_list = String::new();
        for i in 0..rank {
            idx_params.push_str(&format!(", int64_t i{i}"));
            bounds.push_str(&format!(
                "if (i{i} < 0 || i{i} >= {d}) isurus_tensor_bounds_fail(\"{name}\", i{i}, {d}); ",
                d = dims[i]
            ));
            arg_list.push_str(&format!(", i{i}"));
        }
        let mut offset = "i0".to_string();
        for j in 1..rank {
            offset = format!("({offset} * {d} + i{j})", d = dims[j]);
        }
        let shape_chk = if rank == 1 {
            format!("if (i0 < 0 || i0 >= {total}) isurus_tensor_bounds_fail(\"{name}\", i0, {total});")
        } else {
            bounds.clone()
        };
        self.out.push_str(&format!(
            "static inline {ec} {name}_at({name} t{idx_params}) {{ {shape_chk} return t.data[{offset}]; }}\n\
             static inline void {name}_set({name}* t{idx_params}, {ec} v) {{ {shape_chk} t->data[{offset}] = v; }}\n\
             static inline {name} {name}_zeros(void) {{ {name} r; memset(&r, 0, sizeof(r)); return r; }}\n\
             static inline {name} {name}_fill({ec} v) {{ {name} r; for (int64_t i = 0; i < {total}; i++) r.data[i] = v; return r; }}\n\
             static inline {name} {name}_add({name} a, {name} b) {{ {name} r; for (int64_t i = 0; i < {total}; i++) r.data[i] = a.data[i] + b.data[i]; return r; }}\n\
             static inline {name} {name}_sub({name} a, {name} b) {{ {name} r; for (int64_t i = 0; i < {total}; i++) r.data[i] = a.data[i] - b.data[i]; return r; }}\n\
             static inline {name} {name}_scale({name} a, {ec} s) {{ {name} r; for (int64_t i = 0; i < {total}; i++) r.data[i] = a.data[i] * s; return r; }}\n\
             static inline {name} {name}_relu({name} a) {{ {name} r; for (int64_t i = 0; i < {total}; i++) r.data[i] = a.data[i] > 0 ? a.data[i] : 0; return r; }}\n\
             static inline {ec} {name}_sum({name} a) {{ {ec} s = 0; for (int64_t i = 0; i < {total}; i++) s += a.data[i]; return s; }}\n\
             static inline {name} {name}_from_vec(isurus_vec_{el} v) {{ {name} r; if (!v || v->len != {total}) isurus_tensor_shape_fail(\"{name}\", {total}, v ? v->len : 0); for (int64_t i = 0; i < {total}; i++) r.data[i] = v->data[i]; return r; }}\n\
             static inline isurus_vec_{el} {name}_to_vec({name} a) {{ isurus_vec_{el} out = isurus_vec_{el}_new(); for (int64_t i = 0; i < {total}; i++) out = isurus_vec_{el}_push(out, a.data[i]); return out; }}\n",
            el = elem.c_mangled(),
        ));
    }

    fn generate(&mut self) {
        let (prim_generics, compound_generics) = self.collect_types();

        // 1. Primitive opt/res/vec templates
        for t in &prim_generics {
            self.emit_generic_def(t);
        }
        // Tensor helper ops are emitted after all typedefs (including vec[E]) exist.
        for t in &prim_generics {
            if matches!(t, Type::Tensor(_, _)) {
                self.emit_tensor_helpers(t);
            }
        }
        if !prim_generics.is_empty() {
            self.out.push('\n');
        }

        // 1b. Handles of vec/map over recursive types. A type that holds one needs
        // only the pointer, which is what lets a type refer to itself.
        for t in &compound_generics {
            let kind = match t {
                Type::Vec(_) => "VEC",
                Type::Map(_, _) => "MAP",
                _ => continue,
            };
            if self.type_graph.is_deep(t) {
                let name = self.c_type(t);
                self.out
                    .push_str(&format!("ISURUS_DECLARE_{kind}_HANDLE({name})\n"));
            }
        }

        // 1c. Boxes, which likewise only need their handle until the types are complete.
        for t in &self.boxed_slot_types() {
            self.out.push_str(&format!(
                "ISURUS_DECLARE_BOX(isurus_box_{})\n",
                t.c_mangled()
            ));
        }

        // 2. User structs (defer structs with Fn fields referencing user types until 3c)
        for s in self.pqc_structs {
            self.out.push_str("typedef struct {\n");
            for f in &s.fields {
                self.out
                    .push_str(&format!("    {} {};\n", self.c_type(&f.ty), f.name));
            }
            self.out
                .push_str(&format!("}} isurus_struct_{};\n", s.name));
            if self.named_has_rc(&s.name) {
                let ct = format!("isurus_struct_{}", s.name);
                self.out.push_str(&format!(
                    "static inline {} {}_inc({} s);\nstatic inline void {}_dec({} s);\n",
                    ct, ct, ct, ct, ct
                ));
            }
            self.out.push('\n');
        }
        // Collect user structs (deferring structs with Fn fields referencing user types until 3c)
        // and user tagged enums, then emit them in deterministic topological order so both
        // struct-with-enum-field and enum-with-struct-payload (and nested struct/enum deps)
        // compile cleanly in C99.
        #[derive(Clone, Copy)]
        enum TypeDeclItem {
            Struct(usize),
            Enum(usize),
            Compound(usize),
        }

        fn is_deferred_ty(cg: &CGen, ty: &Type, deferred_names: &HashSet<&str>) -> bool {
            // A type that only holds the handle of a recursive vec/map does not have
            // to wait for the element type, whose handle is declared early.
            let inner = |i: &Type| {
                !(matches!(i, Type::Vec(_) | Type::Map(_, _)) && cg.type_graph.is_deep(i))
                    && is_deferred_ty(cg, i, deferred_names)
            };
            match ty {
                Type::Named(n) => deferred_names.contains(n.as_str()),
                Type::GenericInst(_, _) => deferred_names.contains(ty.c_mangled().as_str()),
                Type::Fn(_, _, _) => CGen::uses_user_type(ty),
                Type::DynTrait(_) => true,
                Type::Opt(i)
                | Type::Vec(i)
                | Type::Iter(i)
                | Type::Chan(i)
                | Type::Task(i)
                | Type::Secret(i)
                | Type::Untrusted(i)
                | Type::Canary(i)
                | Type::Uncertain(i) => inner(i),
                Type::Res(a, b) | Type::Map(a, b) => inner(a) || inner(b),
                _ => false,
            }
        }

        fn collect_direct_c_deps(cg: &CGen, ty: &Type, out: &mut Vec<String>) {
            match ty {
                Type::Named(_) | Type::GenericInst(_, _) => out.push(cg.c_type(ty)),
                Type::Secret(inner)
                | Type::Untrusted(inner)
                | Type::Canary(inner)
                | Type::Uncertain(inner) => collect_direct_c_deps(cg, inner, out),
                Type::Vec(_) | Type::Map(_, _) if cg.type_graph.is_deep(ty) => {}
                Type::Vec(_) | Type::Chan(_) | Type::Opt(_) | Type::Res(_, _) | Type::Map(_, _)
                    if CGen::uses_user_type(ty) =>
                {
                    out.push(cg.c_type(ty));
                }
                _ => {}
            }
        }

        let mut deferred_structs = Vec::new();
        let mut deferred_names: HashSet<&str> = HashSet::new();
        let mut type_items: Vec<TypeDeclItem> = Vec::new();
        let mut type_name_to_idx: HashMap<String, usize> = HashMap::new();
        for (s_idx, s) in self.module.structs.iter().enumerate() {
            if s.fields
                .iter()
                .any(|f| matches!(f.ty, Type::Fn(_, _, _)) && Self::uses_user_type(&f.ty))
            {
                deferred_names.insert(s.name.as_str());
                deferred_structs.push(s);
                continue;
            }
            let idx = type_items.len();
            type_name_to_idx
                .entry(format!("isurus_struct_{}", s.name))
                .or_insert(idx);
            type_items.push(TypeDeclItem::Struct(s_idx));
        }
        for (e_idx, e) in self.module.enums.iter().enumerate() {
            let idx = type_items.len();
            type_name_to_idx
                .entry(format!("isurus_enum_{}", e.name))
                .or_insert(idx);
            type_items.push(TypeDeclItem::Enum(e_idx));
        }

        // Schedule non-Fn compound generics (e.g. vec[T], opt[T], res[O,E], map[K,V])
        // inside the topological sort unless they reference a compound Fn typedef or a
        // deferred struct, so structs with `vec[T]` fields always see `isurus_vec_T`
        // (and its element/opt prerequisites) declared before them.
        let mut deferred_compound_indices: Vec<usize> = Vec::new();
        for (c_idx, t) in compound_generics.iter().enumerate() {
            if matches!(t, Type::Fn(_, _, _)) {
                continue;
            }
            if is_deferred_ty(self, t, &deferred_names) {
                deferred_compound_indices.push(c_idx);
                continue;
            }
            let idx = type_items.len();
            type_name_to_idx.entry(self.c_type(t)).or_insert(idx);
            type_items.push(TypeDeclItem::Compound(c_idx));
        }

        let deps: Vec<Vec<usize>> = type_items
            .iter()
            .map(|&item| {
                let mut raw = Vec::new();
                match item {
                    TypeDeclItem::Struct(s_idx) => {
                        let s = &self.module.structs[s_idx];
                        for f in &s.fields {
                            if !self.type_graph.is_boxed(&s.name, true, &f.ty) {
                                collect_direct_c_deps(self, &f.ty, &mut raw);
                            }
                        }
                    }
                    TypeDeclItem::Enum(e_idx) => {
                        let e = &self.module.enums[e_idx];
                        for v in &e.variants {
                            if let Some(pty) = &v.payload {
                                if !self.type_graph.is_boxed(&e.name, false, pty) {
                                    collect_direct_c_deps(self, pty, &mut raw);
                                }
                            }
                        }
                    }
                    TypeDeclItem::Compound(c_idx) => match &compound_generics[c_idx] {
                        Type::Vec(inner) | Type::Chan(inner) => {
                            collect_direct_c_deps(self, inner, &mut raw);
                            let opt_ty = Type::Opt(inner.clone());
                            collect_direct_c_deps(self, &opt_ty, &mut raw);
                        }
                        Type::Opt(inner) => {
                            collect_direct_c_deps(self, inner, &mut raw);
                        }
                        Type::Res(ok, err) => {
                            collect_direct_c_deps(self, ok, &mut raw);
                            collect_direct_c_deps(self, err, &mut raw);
                        }
                        Type::Map(k, v) => {
                            collect_direct_c_deps(self, k, &mut raw);
                            collect_direct_c_deps(self, v, &mut raw);
                            let opt_v = Type::Opt(v.clone());
                            collect_direct_c_deps(self, &opt_v, &mut raw);
                        }
                        Type::Secret(inner)
                        | Type::Untrusted(inner)
                        | Type::Canary(inner)
                        | Type::Uncertain(inner) => {
                            collect_direct_c_deps(self, inner, &mut raw);
                        }
                        _ => {}
                    },
                }
                let mut indices = Vec::new();
                for name in raw {
                    if let Some(&dep_idx) = type_name_to_idx.get(&name) {
                        if !indices.contains(&dep_idx) {
                            indices.push(dep_idx);
                        }
                    }
                }
                indices
            })
            .collect();

        // Deterministic 3-color DFS post-order topological sort (preserves declaration order
        // when acyclic and breaks cycles gracefully with a diagnostic comment).
        fn toposort_visit(
            u: usize,
            deps: &[Vec<usize>],
            state: &mut [u8],
            order: &mut Vec<usize>,
            cycles: &mut Vec<(usize, usize)>,
        ) {
            state[u] = 1; // visiting
            for &v in &deps[u] {
                if state[v] == 0 {
                    toposort_visit(v, deps, state, order, cycles);
                } else if state[v] == 1 {
                    // Mutual recursion by value cannot be represented in C99 without indirection.
                    cycles.push((u, v));
                }
            }
            state[u] = 2; // visited
            order.push(u);
        }

        let mut state = vec![0u8; type_items.len()];
        let mut emit_order = Vec::with_capacity(type_items.len());
        let mut cycles = Vec::new();
        for i in 0..type_items.len() {
            if state[i] == 0 {
                toposort_visit(i, &deps, &mut state, &mut emit_order, &mut cycles);
            }
        }
        if !cycles.is_empty() {
            self.out.push_str(
                "/* warning: cyclic by-value type dependency detected; C99 requires indirection */\n",
            );
        }

        // 2b. Opaque C FFI handle forward declarations
        for ot in &self.module.opaque_types {
            self.out.push_str(&format!(
                "typedef struct isurus_opaque_{} isurus_opaque_{};\n",
                ot.name, ot.name
            ));
        }
        if !self.module.opaque_types.is_empty() {
            self.out.push('\n');
        }

        // 3. User structs, tagged enums, and non-deferred compound templates in topological order
        for idx in emit_order {
            match type_items[idx] {
                TypeDeclItem::Struct(s_idx) => {
                    let s = &self.module.structs[s_idx];
                    self.out.push_str("typedef struct {\n");
                    let order = if self.hardened && !s.is_repr_c {
                        mtd_shuffled_indices(s.fields.len(), self.mtd_seed, &s.name)
                    } else {
                        (0..s.fields.len()).collect()
                    };
                    for &fidx in &order {
                        let f = &s.fields[fidx];
                        let ct = self.slot_ctype(&s.name, true, &f.ty);
                        self.out.push_str(&format!("    {} {};\n", ct, f.name));
                    }
                    self.out
                        .push_str(&format!("}} isurus_struct_{};\n", s.name));
                    if self.named_has_rc(&s.name) {
                        let ct = format!("isurus_struct_{}", s.name);
                        self.out.push_str(&format!(
                            "static inline {} {}_inc({} s);\nstatic inline void {}_dec({} s);\n",
                            ct, ct, ct, ct, ct
                        ));
                        if self.type_graph.is_deep(&Type::Named(s.name.clone())) {
                            self.emit_release_decl(&ct);
                        }
                    }
                    self.out.push('\n');
                }
                TypeDeclItem::Enum(e_idx) => {
                    let e = &self.module.enums[e_idx];
                    let mut has_payload = false;
                    let tag_order = if self.hardened {
                        mtd_shuffled_indices(e.variants.len(), self.mtd_seed, &e.name)
                    } else {
                        (0..e.variants.len()).collect()
                    };
                    for (tag_num, &vidx) in tag_order.iter().enumerate() {
                        let v = &e.variants[vidx];
                        self.out.push_str(&format!(
                            "#define ISURUS_TAG_{}_{} {}\n",
                            e.name, v.name, tag_num
                        ));
                        if v.payload.is_some() {
                            has_payload = true;
                        }
                    }
                    self.out.push_str("typedef struct {\n    int tag;\n");
                    if has_payload {
                        self.out.push_str("    union {\n");
                        for &vidx in &tag_order {
                            let v = &e.variants[vidx];
                            if let Some(pty) = &v.payload {
                                let ct = self.slot_ctype(&e.name, false, pty);
                                self.out
                                    .push_str(&format!("        {} {};\n", ct, v.name));
                            }
                        }
                        self.out.push_str("    } data;\n");
                    }
                    self.out.push_str(&format!("}} isurus_enum_{};\n", e.name));
                    if self.named_has_rc(&e.name) {
                        let ct = format!("isurus_enum_{}", e.name);
                        self.out.push_str(&format!(
                            "static inline {ct} {ct}_inc({ct} e);\nstatic inline void {ct}_dec({ct} e);\n"
                        ));
                        if self.type_graph.is_deep(&Type::Named(e.name.clone())) {
                            self.emit_release_decl(&ct);
                        }
                    }
                    self.out.push('\n');
                }
                TypeDeclItem::Compound(c_idx) => {
                    self.emit_generic_def(&compound_generics[c_idx]);
                }
            }
        }

        // 3b. Compound Type::Fn typedefs (referencing user structs/enums)
        for t in &compound_generics {
            if matches!(t, Type::Fn(_, _, _)) {
                self.emit_generic_def(t);
            }
        }

        // 3c. Deferred user structs referencing compound Type::Fn typedefs
        for s in deferred_structs {
            self.out.push_str("typedef struct {\n");
            let order = if self.hardened {
                mtd_shuffled_indices(s.fields.len(), self.mtd_seed, &s.name)
            } else {
                (0..s.fields.len()).collect()
            };
            for &idx in &order {
                let f = &s.fields[idx];
                let ct = self.slot_ctype(&s.name, true, &f.ty);
                self.out.push_str(&format!("    {} {};\n", ct, f.name));
            }
            self.out
                .push_str(&format!("}} isurus_struct_{};\n", s.name));
            if self.named_has_rc(&s.name) {
                let ct = format!("isurus_struct_{}", s.name);
                self.out.push_str(&format!(
                    "static inline {} {}_inc({} s);\nstatic inline void {}_dec({} s);\n",
                    ct, ct, ct, ct, ct
                ));
                if self.type_graph.is_deep(&Type::Named(s.name.clone())) {
                    self.emit_release_decl(&ct);
                }
            }
            self.out.push('\n');
        }

        // 3d. Dynamic trait vtable & fat-pointer typedefs (before deferred vec[dyn Trait])
        let mut used_dyn_traits: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut scan_dyn_ty = |t: &Type| {
            fn walk(ty: &Type, out: &mut std::collections::BTreeSet<String>) {
                match ty {
                    Type::DynTrait(n) => { out.insert(n.clone()); }
                    Type::Opt(i) | Type::Vec(i) | Type::Chan(i) | Type::Task(i)
                    | Type::Secret(i) | Type::Untrusted(i) | Type::Canary(i)
                    | Type::Uncertain(i) | Type::Tensor(i, _) => walk(i, out),
                    Type::Res(a, b) | Type::Map(a, b) => { walk(a, out); walk(b, out); }
                    Type::GenericInst(_, args) => { for a in args { walk(a, out); } }
                    Type::Fn(ps, r, _) => { for p in ps { walk(p, out); } walk(r, out); }
                    _ => {}
                }
            }
            walk(t, &mut used_dyn_traits);
        };
        for s in &self.module.structs {
            for fld in &s.fields { scan_dyn_ty(&fld.ty); }
        }
        for e in &self.module.enums {
            for v in &e.variants {
                if let Some(ref p) = v.payload { scan_dyn_ty(p); }
            }
        }
        for f in &self.module.functions {
            for p in &f.params { scan_dyn_ty(&p.ty); }
            scan_dyn_ty(&f.ret_ty);
        }
        for im in &self.module.impls {
            for m in &im.methods {
                for p in &m.params { scan_dyn_ty(&p.ty); }
                scan_dyn_ty(&m.ret_ty);
            }
        }
        for t in self.type_info.let_types.values() { scan_dyn_ty(t); }
        for t in self.type_info.expr_types.values() { scan_dyn_ty(t); }
        for tr_name in &used_dyn_traits {
            if let Some(tr) = self.module.traits.iter().find(|t| &t.name == tr_name) {
                self.out.push_str(&format!("typedef struct {{\n    void (*rc_inc)(void*);\n    void (*rc_dec)(void*);\n"));
                for m in &tr.methods {
                    let rc = self.c_type(&m.ret_ty);
                    let mut ps = vec!["void*".to_string()];
                    for p in m.params.iter().skip(1) {
                        ps.push(self.c_type(&p.ty));
                    }
                    self.out.push_str(&format!("    {} (*{})({});\n", rc, m.name, ps.join(", ")));
                }
                self.out.push_str(&format!("}} IsurusVTable_{tr_name};\n"));
                self.out.push_str(&format!(
                    "typedef struct {{\n    void* data;\n    const IsurusVTable_{tr_name}* vtable;\n}} IsurusDyn_{tr_name};\n\
                     static inline IsurusDyn_{tr_name} IsurusDyn_{tr_name}_inc(IsurusDyn_{tr_name} d) {{\n\
                         if (d.vtable && d.vtable->rc_inc && d.data) d.vtable->rc_inc(d.data);\n\
                         return d;\n\
                     }}\n\
                     static inline void IsurusDyn_{tr_name}_dec(IsurusDyn_{tr_name} d) {{\n\
                         if (d.vtable && d.vtable->rc_dec && d.data) d.vtable->rc_dec(d.data);\n\
                     }}\n\n"
                ));
            }
        }

        // 4. Deferred compound opt/res/vec/map templates (referencing deferred structs or compound Fn)
        for c_idx in &deferred_compound_indices {
            self.emit_generic_def(&compound_generics[*c_idx]);
        }
        if !compound_generics.is_empty() {
            self.out.push('\n');
        }

        // 4a. Box cells, now that every type they hold is complete.
        for t in &self.boxed_slot_types() {
            let inner = self.c_type(t);
            let empty = if matches!(t, Type::Opt(_)) {
                "ISURUS_BOX_IS_NONE"
            } else {
                "ISURUS_BOX_ALWAYS"
            };
            self.out.push_str(&format!(
                "ISURUS_DEFINE_BOX(isurus_box_{}, {inner}, {inner}_release, {empty})\n",
                t.c_mangled()
            ));
        }

        // 4b-1. Opt-in Perceus RC helper bodies for opt[T]/res[T, E] with managed
        // payloads. Emitted before the struct RC helpers so a struct containing
        // opt[T] can call opt[T]_inc/dec.
        if !self.pending_opt_res_rc_defs.is_empty() {
            for def in self.pending_opt_res_rc_defs.drain(..) {
                self.out.push_str(&def);
            }
            self.out.push('\n');
        }

        // 4b-2. Mockable capability handler slots & trampolines
        if !self.mocked_ops.is_empty() {
            self.emit_mock_defs();
        }

        // 4b. Perceus RC helpers for structs containing str or RC fields
        let rc_structs: Vec<&StructDecl> = self
            .pqc_structs
            .iter()
            .chain(&self.module.structs)
            .filter(|s| self.named_has_rc(&s.name))
            .collect();
        for s in &rc_structs {
            let ct = format!("isurus_struct_{}", s.name);
            self.out.push_str(&format!(
                "static inline {} {}_inc({} s);\nstatic inline void {}_dec({} s);\n",
                ct, ct, ct, ct, ct
            ));
        }
        for s in &rc_structs {
            let ct = format!("isurus_struct_{}", s.name);
            self.out
                .push_str(&format!("static inline {} {}_inc({} s) {{\n", ct, ct, ct));
            for field in &s.fields {
                if self.ty_needs_rc(&field.ty) {
                    let fct = self.slot_ctype(&s.name, true, &field.ty);
                    self.out
                        .push_str(&format!("    {}_inc(s.{});\n", fct, field.name));
                }
            }
            self.out.push_str("    return s;\n}\n");
            self.out
                .push_str(&format!("static inline void {}_dec({} s) {{\n", ct, ct));
            for field in &s.fields {
                if self.ty_needs_rc(&field.ty) {
                    let fct = self.slot_ctype(&s.name, true, &field.ty);
                    self.out
                        .push_str(&format!("    {}_dec(s.{});\n", fct, field.name));
                }
            }
            self.out.push_str("}\n");
            if self.type_graph.is_deep(&Type::Named(s.name.clone())) {
                self.out.push_str(&format!(
                    "static inline void {ct}_release({ct} s, isurus_drop_node** list) {{\n"
                ));
                for field in &s.fields {
                    let slot = format!("s.{}", field.name);
                    if let Some(stmt) = self.release_slot(&s.name, true, &field.ty, &slot) {
                        self.out.push_str(&format!("    {stmt}\n"));
                    }
                }
                self.out.push_str("}\n");
            }
        }
        if !rc_structs.is_empty() {
            self.out.push('\n');
        }
        let rc_enums: Vec<&EnumDecl> = self
            .module
            .enums
            .iter()
            .filter(|e| self.named_has_rc(&e.name))
            .collect();
        for e in &rc_enums {
            let ct = format!("isurus_enum_{}", e.name);
            for (op, ret, tail) in [("inc", ct.as_str(), "    return e;\n"), ("dec", "void", "")] {
                self.out.push_str(&format!(
                    "static inline {ret} {ct}_{op}({ct} e) {{\n    switch (e.tag) {{\n"
                ));
                for v in &e.variants {
                    if let Some(ty) = v.payload.as_ref().filter(|ty| self.ty_needs_rc(ty)) {
                        self.out.push_str(&format!(
                            "    case ISURUS_TAG_{}_{}: {}_{op}(e.data.{}); break;\n",
                            e.name,
                            v.name,
                            self.slot_ctype(&e.name, false, ty),
                            v.name
                        ));
                    }
                }
                self.out.push_str(&format!("    default: break;\n    }}\n{tail}}}\n"));
            }
            if self.type_graph.is_deep(&Type::Named(e.name.clone())) {
                self.out.push_str(&format!(
                    "static inline void {ct}_release({ct} e, isurus_drop_node** list) {{\n    switch (e.tag) {{\n"
                ));
                for v in &e.variants {
                    let value = format!("e.data.{}", v.name);
                    if let Some(stmt) = v
                        .payload
                        .as_ref()
                        .and_then(|ty| self.release_slot(&e.name, false, ty, &value))
                    {
                        self.out.push_str(&format!(
                            "    case ISURUS_TAG_{}_{}: {stmt} break;\n",
                            e.name, v.name
                        ));
                    }
                }
                self.out.push_str("    default: break;\n    }\n}\n");
            }
        }

        // 4c. #[derive(Json)] / @derive(Json) serializers and depth-bounded decoders
        self.emit_json_derives();
        self.emit_eq_clone_debug_derives();

        let pqc_insert_pos = self.out.len();

        // 5. Forward declarations
        for im in &self.module.impls {
            let tm = im.target_ty.c_mangled();
            for m in &im.methods {
                let mut fclone = m.clone();
                fclone.name = format!("__trait_{}_{}_{}", im.trait_name, tm, m.name);
                let sig = self.fn_sig_c(&fclone).replace(&format!("isurus_fn___trait_{}_{}_{}", im.trait_name, tm, m.name), &format!("isurus_trait_{}_{}_{}", im.trait_name, tm, m.name));
                self.out.push_str(&sig);
                self.out.push_str(";\n");
            }
        }
        let mut emitted_extern_syms: HashSet<String> = HashSet::new();
        for f in &self.module.functions {
            if f.name == "main" {
                continue;
            }
            if f.is_extern {
                if f.link.as_ref().and_then(|l| l.header.as_ref()).is_some() {
                    continue;
                }
                let sym = f.link_name.clone().unwrap_or_else(|| crate::loader::extern_link_name(&f.name).to_string());
                if !emitted_extern_syms.insert(sym) {
                    continue;
                }
            }
            let sig = self.fn_sig_c(f);
            if f.is_extern {
                self.out.push_str("extern ");
            }
            self.out.push_str(&sig);
            self.out.push_str(";\n");
        }
        self.out.push('\n');

        // 5b. Dynamic trait boxes, RC helpers, thunks, static const vtables & constructors
        if !used_dyn_traits.is_empty() {
            let mut emitted_boxes: HashSet<String> = HashSet::new();
            for im in &self.module.impls {
                if !used_dyn_traits.contains(&im.trait_name) {
                    continue;
                }
                let tm = im.target_ty.c_mangled();
                let tc = self.c_type(&im.target_ty);
                if emitted_boxes.insert(tm.clone()) {
                    let drop_inner = if self.is_managed_ty(&im.target_ty) {
                        format!("        {tc}_dec(box->value);\n")
                    } else {
                        String::new()
                    };
                    self.out.push_str(&format!(
                        "typedef struct {{\n    int64_t rc;\n    {tc} value;\n}} IsurusDynBox_{tm};\n\
                         static void IsurusDynBox_{tm}_rc_inc(void* data) {{\n\
                             if (data) (void)isurus_rc_add(&((IsurusDynBox_{tm}*)data)->rc, 1);\n\
                         }}\n\
                         static void IsurusDynBox_{tm}_rc_dec(void* data) {{\n\
                             if (!data) return;\n\
                             IsurusDynBox_{tm}* box = (IsurusDynBox_{tm}*)data;\n\
                             if (isurus_rc_add(&box->rc, -1) == 0) {{\n\
                         {drop_inner}        ISURUS_COUNT_LIVE(-1);\n\
                                 free(box);\n\
                             }}\n\
                         }}\n"
                    ));
                }
                let tr_name = &im.trait_name;
                if let Some(tr) = self.module.traits.iter().find(|t| &t.name == tr_name) {
                    let mut vtable_entries = vec![
                        format!("IsurusDynBox_{tm}_rc_inc"),
                        format!("IsurusDynBox_{tm}_rc_dec"),
                    ];
                    for m in &tr.methods {
                        let rc = self.c_type(&m.ret_ty);
                        let mut ps = vec!["void* __isurus_dyn_self".to_string()];
                        let mut call_args = vec!["__box->value".to_string()];
                        for (pi, p) in m.params.iter().skip(1).enumerate() {
                            ps.push(format!("{} __arg{}", self.c_type(&p.ty), pi));
                            call_args.push(format!("__arg{}", pi));
                        }
                        let thunk_name = format!("isurus_dyn_thunk_{tr_name}_{tm}_{}", m.name);
                        let ret_kw = if m.ret_ty == Type::Unit { "" } else { "return " };
                        self.out.push_str(&format!(
                            "static {rc} {thunk_name}({}) {{\n\
                                 IsurusDynBox_{tm}* __box = (IsurusDynBox_{tm}*)__isurus_dyn_self;\n\
                                 {ret_kw}isurus_trait_{tr_name}_{tm}_{}({});\n\
                             }}\n",
                            ps.join(", "),
                            m.name,
                            call_args.join(", ")
                        ));
                        vtable_entries.push(thunk_name);
                    }
                    self.out.push_str(&format!(
                        "static const IsurusVTable_{tr_name} IsurusVTable_{tr_name}_{tm} = {{ {} }};\n\
                         static inline IsurusDyn_{tr_name} IsurusDyn_{tr_name}_from_{tm}({tc} val) {{\n\
                             IsurusDynBox_{tm}* box = (IsurusDynBox_{tm}*)malloc(sizeof(IsurusDynBox_{tm}));\n\
                             if (!box) isurus_oom();\n\
                             box->rc = 1;\n\
                             box->value = val;\n\
                             ISURUS_COUNT_LIVE(1);\n\
                             IsurusDyn_{tr_name} d;\n\
                             d.data = (void*)box;\n\
                             d.vtable = &IsurusVTable_{tr_name}_{tm};\n\
                             return d;\n\
                         }}\n\n",
                        vtable_entries.join(", ")
                    ));
                }
            }
        }

        let tramp_insert_pos = self.out.len();

        // 6. Function definitions
        for im in &self.module.impls {
            let tm = im.target_ty.c_mangled();
            for f in &im.methods {
                self.rc_scopes.clear();
                self.rc_scopes.push(Vec::new());
                self.zeroize_scopes.clear();
                self.loop_rc_depths.clear();
                self.hoisted_str_lens.clear();
            self.fn_locals.clear();
                self.zeroize_scopes.push(Vec::new());
                self.track_secret_parameters(&f.params);
                let cname = format!("isurus_trait_{}_{}_{}", im.trait_name, tm, f.name);
                let mut fclone = f.clone();
                fclone.name = format!("__trait_{}_{}_{}", im.trait_name, tm, f.name);
                let sig = self.fn_sig_c(&fclone).replace(&format!("isurus_fn___trait_{}_{}_{}", im.trait_name, tm, f.name), &cname);
                self.fn_has_frame = self.fn_needs_frame(f);
                self.out.push_str(&sig);
                if self.fn_has_frame {
                    self.out.push_str(&format!(
                        " {{\n    isurus_frame_push(\"{}\", \"{}.isr\", {});\n",
                        c_escape(&cname),
                        c_escape(&self.module.name),
                        f.span.line
                    ));
                } else {
                    self.out.push_str(" {\n");
                }
                self.emit_preconditions(&fclone, &f.name);
                for s in &f.body {
                    self.emit_stmt(s, &fclone, 1);
                }
                let top_rc = self.rc_scopes.pop().unwrap_or_default();
                for (vname, cty) in top_rc.into_iter().rev() {
                    if Self::is_non_owning_rc_tag(&cty) {
                        continue;
                    }
                    self.out.push_str(&format!("    {}_dec({});\n", cty, vname));
                }
                let top_z = self.zeroize_scopes.pop().unwrap_or_default();
                for vname in top_z.into_iter().rev() {
                    self.out.push_str(&format!(
                        "    isurus_secret_barrier(&{}, sizeof({}));\n    isurus_zeroize(&{}, sizeof({}));\n",
                        vname, vname, vname, vname
                    ));
                }
                if self.fn_has_frame {
                    self.out.push_str("    isurus_frame_pop();\n");
                }
                self.out.push_str("}\n\n");
            }
        }
        for f in &self.module.functions {
            if f.is_extern {
                continue;
            }
            self.rc_scopes.clear();
            self.rc_scopes.push(Vec::new());
            self.zeroize_scopes.clear();
            self.loop_rc_depths.clear();
            self.hoisted_str_lens.clear();
            self.fn_locals.clear();
            self.zeroize_scopes.push(Vec::new());
            self.track_secret_parameters(&f.params);

            self.line_emitter.reset_function();
            if f.span.line > 0 {
                let fallback = format!("{}.isr", self.module.name);
                let filename = self.source_map.filename(f.span.file_id).unwrap_or(&fallback);
                if let Some(dir) = crate::line_map::format_line_directive(f.span.line, filename) {
                    self.out.push_str(&dir);
                }
                self.line_emitter.emit_file_line(f.span.file_id, f.span.line, filename);
            }
            if f.name == "main" {
                self.fn_has_frame = true;
                self.out.push_str(&format!(
                    "int main(int argc, char** argv) {{\n  isurus_init_args(argc, argv);\n  isurus_frame_push(\"main\", \"{}.isr\", {});\n",
                    c_escape(&self.module.name),
                    f.span.line
                ));
            } else {
                self.fn_has_frame = self.fn_needs_frame(f);
                let sig = self.fn_sig_c(f);
                self.out.push_str(&sig);
                if self.fn_has_frame {
                    self.out.push_str(&format!(
                        " {{\n    isurus_frame_push(\"{}\", \"{}.isr\", {});\n",
                        c_escape(&f.name),
                        c_escape(&self.module.name),
                        f.span.line
                    ));
                } else {
                    self.out.push_str(" {\n");
                }
            }

            self.emit_preconditions(f, &f.name);

            for stmt in &f.body {
                self.emit_stmt(stmt, f, 1);
            }

            // Emit RC dec for function-level vec locals on fallthrough
            let top_rc = self.rc_scopes.pop().unwrap_or_default();
            for (vname, cty) in top_rc.into_iter().rev() {
                if Self::is_non_owning_rc_tag(&cty) {
                    continue;
                }
                self.out.push_str(&format!("    {}_dec({});\n", cty, vname));
            }
            let top_z = self.zeroize_scopes.pop().unwrap_or_default();
            for vname in top_z.into_iter().rev() {
                self.out.push_str(&format!(
                    "    isurus_secret_barrier(&{}, sizeof({}));\n    isurus_zeroize(&{}, sizeof({}));\n",
                    vname, vname, vname, vname
                ));
            }

            if self.fn_has_frame {
                self.out.push_str("    isurus_frame_pop();\n");
            }
            if f.name == "main" && f.ret_ty == Type::Unit {
                self.out.push_str("    return 0;\n");
            }
            self.out.push_str("}\n\n");
        }

        if !self.trampolines.is_empty() {
            let tramps = std::mem::take(&mut self.trampolines);
            self.out.insert_str(tramp_insert_pos, &tramps);
        }
        let mut pqc_sources = String::new();
        if self.emits_mlkem
            || self.emits_xwing
            || self.emits_pqc_bridge_mlkem
            || self.emits_pqc_bridge_xwing
        {
            pqc_sources.push_str(include_str!("../runtime/vendor/mlkem_native.h"));
        }
        if self.emits_mlkem {
            pqc_sources.push_str(include_str!("../runtime/isurus_mlkem.h"));
        }
        if self.emits_xwing
            || self.emits_hybrid_sig
            || self.emits_ed25519
            || self.emits_argon2
            || self.emits_pqc_bridge_xwing
        {
            pqc_sources.push_str(&include_str!("../runtime/vendor/monocypher.c").replacen(
                "#include \"monocypher.h\"", include_str!("../runtime/vendor/monocypher.h"), 1,
            ));
        }
        if self.emits_argon2 {
            pqc_sources.push_str(include_str!("../runtime/isurus_argon2.h"));
        }
        if self.emits_hybrid_sig || self.emits_ed25519 {
            pqc_sources.push_str(include_str!("../runtime/isurus_ed25519.h"));
        }
        if self.emits_xwing || self.emits_pqc_bridge_xwing {
            pqc_sources.push_str(include_str!("../runtime/isurus_xwing_core.h"));
        }
        if self.emits_xwing {
            pqc_sources.push_str(include_str!("../runtime/isurus_xwing.h"));
        }
        if self.emits_mldsa || self.emits_hybrid_sig || self.emits_pqc_bridge_mldsa {
            pqc_sources.push_str(include_str!("../runtime/vendor/mldsa_native.h"));
        }
        if self.emits_mldsa {
            pqc_sources.push_str(include_str!("../runtime/isurus_mldsa.h"));
        }
        if self.emits_hybrid_sig {
            pqc_sources.push_str(include_str!("../runtime/isurus_hybrid_sig_core.h"));
            pqc_sources.push_str(include_str!("../runtime/isurus_hybrid_sig.h"));
        }
        if self.emits_pqc_bridge_mldsa
            || self.emits_pqc_bridge_mlkem
            || self.emits_pqc_bridge_xwing
        {
            if self.emits_pqc_bridge_mldsa {
                pqc_sources.push_str("#define ISURUS_PQC_BRIDGE_MLDSA 1\n");
            }
            if self.emits_pqc_bridge_mlkem {
                pqc_sources.push_str("#define ISURUS_PQC_BRIDGE_MLKEM 1\n");
            }
            if self.emits_pqc_bridge_xwing {
                pqc_sources.push_str("#define ISURUS_PQC_BRIDGE_XWING 1\n");
            }
            pqc_sources.push_str(include_str!("../runtime/isurus_pqc_bridge.h"));
        }
        if self.emits_live_net {
            pqc_sources.push_str(include_str!("../runtime/isurus_pg_client.h"));
            pqc_sources.push_str(include_str!("../runtime/isurus_redis_client.h"));
            pqc_sources.push_str(
                &include_str!("../runtime/isurus_http_client_live.h")
                    .replace("isurus_http_decode_chunked", "isurus_hc_decode_chunked"),
            );
            pqc_sources.push_str(include_str!("../runtime/isurus_live_net_bridge.h"));
            pqc_sources.push_str(
                "static inline isurus_res_str_str isurus_stdlib_pg_query(isurus_str host, int64_t port, isurus_str user, isurus_str db, isurus_str sql) { if (!isurus_policy_host_allowed(host)) return isurus_res_str_str_err(\"pg_query: host is not in [policy].allow_hosts\"); int ok = 0; char* s = isurus_live_pg_query_str(host, port, user, db, sql, &ok); isurus_str out = s ? isurus_str_own(s) : \"out of memory\"; return ok ? isurus_res_str_str_ok(out) : isurus_res_str_str_err(out); }\n\
                 static inline isurus_res_str_str isurus_stdlib_redis_cmd(isurus_str host, int64_t port, isurus_str cmd, isurus_str key, isurus_str val) { int ok = 0; char* s = isurus_live_redis_cmd_str(host, port, cmd, key, val, &ok); isurus_str out = s ? isurus_str_own(s) : \"out of memory\"; return ok ? isurus_res_str_str_ok(out) : isurus_res_str_str_err(out); }\n\
                 static inline isurus_res_str_str isurus_stdlib_http_live_request(isurus_str host, int64_t port, isurus_str method, isurus_str path, isurus_str body) { int ok = 0; char* s = isurus_live_http_req_str(host, port, method, path, NULL, body, &ok); isurus_str out = s ? isurus_str_own(s) : \"out of memory\"; return ok ? isurus_res_str_str_ok(out) : isurus_res_str_str_err(out); }\n\
                 static inline isurus_res_str_str isurus_stdlib_http_live_post_json(isurus_str host, int64_t port, isurus_str path, isurus_str body) { int ok = 0; char* s = isurus_live_http_req_str(host, port, \"POST\", path, \"Content-Type: application/json\\r\\n\", body, &ok); isurus_str out = s ? isurus_str_own(s) : \"out of memory\"; return ok ? isurus_res_str_str_ok(out) : isurus_res_str_str_err(out); }\n"
            );
        }
        if self.type_info.uses_pg {
            pqc_sources.push_str(
                "#if defined(__clang__)\n#pragma clang diagnostic push\n#pragma clang diagnostic ignored \"-Wunused-function\"\n#endif\n",
            );
            pqc_sources.push_str(include_str!("../runtime/isurus_pg_wire.h"));
            pqc_sources.push_str(include_str!("../runtime/isurus_pg_driver.h"));
            pqc_sources.push_str(include_str!("../runtime/isurus_pg_glue.h"));
            pqc_sources.push_str(&self.emit_row_derives());
            pqc_sources.push_str("#if defined(__clang__)\n#pragma clang diagnostic pop\n#endif\n");
        }
        if self.emits_async_runtime {
            let async_hdr = include_str!("../runtime/isurus_async_runtime.h")
                .replace("isurus_cancel_init", "isurus_ac_cancel_init")
                .replace("isurus_cancel_trigger", "isurus_ac_cancel_trigger")
                .replace("isurus_cancel_is_cancelled", "isurus_ac_cancel_is_cancelled");
            pqc_sources.push_str(&async_hdr);
            pqc_sources.push_str(
                "\n/* First-class async/spawn/await lazy global work-stealing pool */\n\
                 static isurus_async_runtime_t __isurus_global_rt;\n\
                 static int __isurus_global_rt_inited = 0;\n\
                 #ifndef _WIN32\n\
                 static pthread_mutex_t __isurus_global_rt_mu = PTHREAD_MUTEX_INITIALIZER;\n\
                 static pthread_once_t __isurus_global_rt_once = PTHREAD_ONCE_INIT;\n\
                 static inline void __isurus_global_rt_atexit(void) {\n\
                     int inited;\n\
                     pthread_mutex_lock(&__isurus_global_rt_mu);\n\
                     inited = __isurus_global_rt_inited;\n\
                     pthread_mutex_unlock(&__isurus_global_rt_mu);\n\
                     /* Unlocked: a task that spawns while we drain takes this lock. */\n\
                     if (inited) isurus_async_runtime_shutdown(&__isurus_global_rt, 1);\n\
                 }\n\
                 static inline void __isurus_global_rt_reg_atexit(void) {\n\
                     (void)atexit(__isurus_global_rt_atexit);\n\
                 }\n\
                 static inline isurus_async_runtime_t* __isurus_get_global_rt(void) {\n\
                     (void)pthread_once(&__isurus_global_rt_once, __isurus_global_rt_reg_atexit);\n\
                     pthread_mutex_lock(&__isurus_global_rt_mu);\n\
                     if (!__isurus_global_rt_inited) {\n\
                         if (!isurus_str_rc_mt) isurus_str_rc_mt = 1;\n\
                         if (isurus_async_runtime_init(&__isurus_global_rt, 8U, 64U) == ISURUS_ASYNC_OK) {\n\
                             __isurus_global_rt_inited = 1;\n\
                         }\n\
                     }\n\
                     pthread_mutex_unlock(&__isurus_global_rt_mu);\n\
                     return &__isurus_global_rt;\n\
                 }\n\
                 #else\n\
                 static inline void __isurus_global_rt_atexit(void) {\n\
                     if (__isurus_global_rt_inited) {\n\
                         isurus_async_runtime_shutdown(&__isurus_global_rt, 1);\n\
                     }\n\
                 }\n\
                 static inline isurus_async_runtime_t* __isurus_get_global_rt(void) {\n\
                     if (!__isurus_global_rt_inited) {\n\
                         if (!isurus_str_rc_mt) isurus_str_rc_mt = 1;\n\
                         if (isurus_async_runtime_init(&__isurus_global_rt, 8U, 64U) == ISURUS_ASYNC_OK) {\n\
                             __isurus_global_rt_inited = 1;\n\
                             (void)atexit(__isurus_global_rt_atexit);\n\
                         }\n\
                     }\n\
                     return &__isurus_global_rt;\n\
                 }\n\
                 #endif\n"
            );
        }
        if self.emits_http_server_live {
            pqc_sources.push_str(include_str!("../runtime/isurus_ws_full.h"));
            pqc_sources.push_str(include_str!("../runtime/isurus_http_server_live.h"));
            pqc_sources.push_str(
                "static inline int64_t isurus_stdlib_http_server_bind(isurus_str host, int64_t port) { return isurus_http_srv_bind(host, port); }\n\
                 static inline int64_t isurus_stdlib_http_server_port(int64_t srv) { return isurus_http_srv_port(srv); }\n\
                 static inline isurus_str isurus_stdlib_http_server_accept(int64_t srv, int64_t timeout_ms) { char* s = isurus_http_srv_accept_str(srv, timeout_ms); return s ? isurus_str_own(s) : \"\"; }\n\
                 static inline bool isurus_stdlib_http_server_respond(int64_t conn_id, int64_t status, isurus_str content_type, isurus_str body) { return isurus_http_srv_respond(conn_id, status, content_type, body) != 0; }\n\
                 static inline bool isurus_stdlib_http_server_close(int64_t srv) { return isurus_http_srv_close(srv) != 0; }\n"
            );
        }
        if self.emits_httpd {
            pqc_sources.push_str(include_str!("../runtime/isurus_http_serve.h"));
        }
        if self.emits_structured_async {
            pqc_sources.push_str(include_str!("../runtime/isurus_structured_async_bridge.h"));
            pqc_sources.push_str(
                "static inline int64_t isurus_stdlib_cancel_token_new(void) { return isurus_sa_cancel_new(); }\n\
                 static inline int64_t isurus_stdlib_cancel_token_child(int64_t parent) { return isurus_sa_cancel_child(parent); }\n\
                 static inline void isurus_stdlib_cancel_token_cancel(int64_t tok) { isurus_sa_cancel_cancel(tok); }\n\
                 static inline bool isurus_stdlib_cancel_token_is_cancelled(int64_t tok) { return isurus_sa_cancel_is_cancelled(tok) != 0; }\n\
                 static inline void isurus_stdlib_cancel_token_close(int64_t tok) { isurus_sa_cancel_close(tok); }\n\
                 static inline bool isurus_stdlib_async_sleep_ms(int64_t ms, int64_t tok) { return isurus_sa_sleep_ms(ms, tok) != 0; }\n\
                 static inline int64_t isurus_stdlib_async_chan_new(int64_t cap) { return isurus_sa_chan_new(cap); }\n\
                 static inline bool isurus_stdlib_async_chan_send(int64_t ch, int64_t val, int64_t tok) { return isurus_sa_chan_send(ch, val, tok) != 0; }\n\
                 static inline void isurus_stdlib_async_chan_close(int64_t ch) { isurus_sa_chan_close(ch); }\n\
                 static inline void isurus_stdlib_async_chan_free(int64_t ch) { isurus_sa_chan_free(ch); }\n"
            );
            if contains_c_ident(&self.out, "isurus_stdlib_async_chan_recv") {
                pqc_sources.push_str(
                    "static inline isurus_opt_i64 isurus_stdlib_async_chan_recv(int64_t ch, int64_t tok) { int64_t v = 0; return isurus_sa_chan_recv(ch, tok, &v) ? isurus_opt_i64_some(v) : isurus_opt_i64_none(); }\n"
                );
            }
            if contains_c_ident(&self.out, "isurus_stdlib_async_timeout_task") {
                pqc_sources.push_str(
                    "static inline isurus_opt_i64 isurus_stdlib_async_timeout_task(isurus_task_handle_t task, int64_t timeout_ms) { int64_t v = 0; return isurus_sa_timeout_task_i64(task, timeout_ms, &v) ? isurus_opt_i64_some(v) : isurus_opt_i64_none(); }\n"
                );
            }
            if contains_c_ident(&self.out, "isurus_stdlib_async_race_2") {
                pqc_sources.push_str(
                    "static inline int64_t isurus_stdlib_async_race_2(isurus_task_handle_t t1, isurus_task_handle_t t2) { return isurus_sa_race_2_i64(t1, t2); }\n"
                );
            }
        }
        if self.emits_c10k_net {
            pqc_sources.push_str(include_str!("../runtime/isurus_c10k_isr_bridge.h"));
            pqc_sources.push_str(
                "static inline int64_t isurus_stdlib_reactor_server_new(int64_t workers, int64_t idle_ms) { return isurus_c10k_isr_new(workers, idle_ms); }\n\
                 static inline bool isurus_stdlib_reactor_server_route(int64_t h, isurus_str path, int64_t status, isurus_str ctype, isurus_str body) { return isurus_c10k_isr_route(h, path, status, ctype, body); }\n\
                 static inline int64_t isurus_stdlib_reactor_server_start(int64_t h, isurus_str host, int64_t port) { return isurus_c10k_isr_start(h, host, port); }\n\
                 static inline int64_t isurus_stdlib_reactor_server_active_conns(int64_t h) { return isurus_c10k_isr_active_conns(h); }\n\
                 static inline int64_t isurus_stdlib_reactor_server_total_reqs(int64_t h) { return isurus_c10k_isr_total_reqs(h); }\n\
                 static inline bool isurus_stdlib_reactor_server_is_draining(int64_t h) { return isurus_c10k_isr_is_draining(h); }\n\
                 static inline int64_t isurus_stdlib_reactor_server_drain(int64_t h, int64_t timeout_ms) { return isurus_c10k_isr_drain(h, timeout_ms); }\n\
                 static inline void isurus_stdlib_reactor_server_close(int64_t h) { isurus_c10k_isr_close(h); }\n\
                 static inline isurus_str isurus_stdlib_reactor_backend_name(void) { return isurus_c10k_isr_backend(); }\n"
            );
        }
        self.out.insert_str(pqc_insert_pos, &pqc_sources);
        if !self.pending_stdlib_wrappers.is_empty() {
            let mut stdlib_defs = String::new();
            for (sym, def) in &self.pending_stdlib_wrappers {
                if contains_c_ident(&self.out, sym) {
                    stdlib_defs.push_str(def);
                }
            }
            if !stdlib_defs.is_empty() {
                self.out.insert_str(pqc_insert_pos, &stdlib_defs);
            }
        }
    }

    fn fn_sig_c(&self, f: &FnDecl) -> String {
        let params: Vec<String> = f
            .params
            .iter()
            .map(|p| format!("{} {}", self.c_type(&p.ty), p.name))
            .collect();
        let pstr = if params.is_empty() {
            if f.is_variadic { "...".to_string() } else { "void".to_string() }
        } else if f.is_variadic {
            format!("{}, ...", params.join(", "))
        } else {
            params.join(", ")
        };
        if f.is_extern {
            let link_name = f.link_name.clone().unwrap_or_else(|| crate::loader::extern_link_name(&f.name).to_string());
            format!("{} {}({})", self.c_type(&f.ret_ty), link_name, pstr)
        } else if f.is_c_abi {
            let export_name = f.export_name.clone().unwrap_or_else(|| f.name.clone());
            format!("{} {}({})", self.c_type(&f.ret_ty), export_name, pstr)
        } else {
            format!("{} isurus_fn_{}({})", self.c_type(&f.ret_ty), f.name, pstr)
        }
    }

    const ISURUS_STR_IMMORTAL: &'static str = "isurus_str_immortal";
    const ISURUS_RC_BORROWED: &'static str = "isurus_rc_borrowed";

    fn is_non_owning_rc_tag(cty: &str) -> bool {
        cty == Self::ISURUS_STR_IMMORTAL || cty == Self::ISURUS_RC_BORROWED
    }

    fn is_immortal_str_name(&self, name: &str) -> bool {
        self.rc_scopes
            .iter()
            .rev()
            .flat_map(|sc| sc.iter().rev())
            .find(|(vn, _)| vn == name)
            .map(|(_, cty)| cty == Self::ISURUS_STR_IMMORTAL)
            .unwrap_or(false)
    }

    fn is_immortal_str_expr(&self, kind: &ExprKind) -> bool {
        match kind {
            ExprKind::Str(_) => true,
            ExprKind::FStr(parts) => {
                parts.is_empty()
                    || (parts.len() == 1 && matches!(parts[0], FStrPart::Literal(_)))
            }
            ExprKind::Ident(name) => self.is_immortal_str_name(name),
            _ => false,
        }
    }

    /// Checks every `pre` clause on entry. `shown_name` is the name reported on failure.
    fn emit_preconditions(&mut self, f: &FnDecl, shown_name: &str) {
        for pre in &f.pre {
            let mut prelude = String::new();
            let cond_c = self.emit_expr(&pre.expr, f, 1, &mut prelude);
            self.out.push_str(&prelude);
            self.out.push_str(&format!(
                "    if (!({})) {{ isurus_contract_fail(\"pre\", \"{}\", \"{}\", {}); }}\n",
                cond_c,
                c_escape(shown_name),
                c_escape(&pre.raw),
                pre.span.line
            ));
        }
    }

    fn begin_temp_drops(&mut self) {
        self.temp_drops.push(Vec::new());
    }

    fn end_temp_drops(&mut self, indent: usize) {
        let mut buf = String::new();
        self.emit_temp_drops_into(&mut buf, indent);
        self.out.push_str(&buf);
    }

    fn emit_temp_drops_into(&mut self, out: &mut String, indent: usize) {
        let pad = "    ".repeat(indent);
        if let Some(temps) = self.temp_drops.pop() {
            for (tmp, ct) in temps.into_iter().rev() {
                out.push_str(&format!("{pad}{ct}_dec({tmp});\n"));
            }
        }
    }

    /// `&&` / `||` evaluate the right operand only when needed. Its prelude (owned temporaries
    /// and their drops) therefore runs inside a guarded block instead of before the expression.
    fn emit_short_circuit(
        &mut self,
        op: BinOp,
        left: &Expr,
        right: &Expr,
        f: &FnDecl,
        indent: usize,
        prelude: &mut String,
    ) -> String {
        let lc = self.emit_expr(left, f, indent, prelude);
        self.begin_temp_drops();
        let mut rhs_prelude = String::new();
        let rc = self.emit_expr(right, f, indent + 1, &mut rhs_prelude);
        if rhs_prelude.is_empty() && self.temp_drops.last().is_some_and(Vec::is_empty) {
            self.temp_drops.pop();
            return format!("({} {} {})", lc, op.symbol(), rc);
        }
        let pad = "    ".repeat(indent);
        let res = self.fresh_tmp("sc");
        let guard = if op == BinOp::And {
            res.clone()
        } else {
            format!("!{res}")
        };
        prelude.push_str(&format!("{pad}bool {res} = {lc};\n{pad}if ({guard}) {{\n"));
        prelude.push_str(&rhs_prelude);
        prelude.push_str(&format!("{pad}    {res} = {rc};\n"));
        self.emit_temp_drops_into(prelude, indent + 1);
        prelude.push_str(&format!("{pad}}}\n"));
        res
    }

    fn maybe_materialize_temp(
        &mut self,
        expr: &Expr,
        c_val: String,
        indent: usize,
        prelude: &mut String,
    ) -> String {
        let owned_ty = self
            .type_info
            .expr_types
            .get(&expr.span)
            .filter(|ty| match ty {
                Type::Str
                | Type::Opt(_)
                | Type::Res(_, _)
                | Type::Secret(_)
                | Type::Untrusted(_)
                | Type::Canary(_)
                | Type::Uncertain(_) => true,
                Type::Vec(_) | Type::Map(_, _) => true,
                Type::Named(name) => {
                    self.enums.contains_key(name) || self.structs.contains_key(name)
                }
                _ => false,
            })
            .filter(|ty| self.is_managed_ty(ty))
            .cloned();
        match owned_ty {
            Some(ty)
                if !self.temp_drops.is_empty()
                    && !self.borrows(&expr.kind)
                    && !self.is_immortal_str_expr(&expr.kind) =>
            {
                let pad = "    ".repeat(indent);
                let ct = self.c_type(&ty);
                let tmp = self.fresh_tmp("stmp");
                prelude.push_str(&format!("{pad}{ct} {tmp} = {c_val};\n"));
                if let Some(top) = self.temp_drops.last_mut() {
                    top.push((tmp.clone(), ct));
                }
                tmp
            }
            _ => c_val,
        }
    }

    /// Evaluates every index in a place expression, outermost container first.
    fn emit_place_indices(
        &mut self,
        place: &Expr,
        f: &FnDecl,
        indent: usize,
        prelude: &mut String,
        indices: &mut Vec<String>,
    ) {
        match &place.kind {
            ExprKind::FieldAccess { object, .. } => {
                self.emit_place_indices(object, f, indent, prelude, indices);
            }
            ExprKind::Index { object, index } => {
                self.emit_place_indices(object, f, indent, prelude, indices);
                let idx_c = self.emit_expr(index, f, indent, prelude);
                let tmp = self.fresh_tmp("slot_idx");
                let pad = "    ".repeat(indent);
                prelude.push_str(&format!("{pad}int64_t {tmp} = {idx_c};\n"));
                indices.push(tmp);
            }
            _ => {}
        }
    }

    /// Returns a C lvalue for a place expression. Each vector on the path is made unique
    /// first, so a write never reaches another value that shares the same buffer.
    fn emit_place(
        &mut self,
        place: &Expr,
        indices: &mut std::vec::IntoIter<String>,
        indent: usize,
        prelude: &mut String,
    ) -> String {
        match &place.kind {
            ExprKind::Ident(name) => name.clone(),
            ExprKind::FieldAccess { object, field } => {
                let obj = self.emit_place(object, indices, indent, prelude);
                format!("({obj}).{field}")
            }
            ExprKind::Index { object, .. } => {
                let vec_ty = self
                    .type_info
                    .expr_types
                    .get(&object.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Vec(Box::new(Type::I64)));
                let elem_c = match &vec_ty {
                    Type::Vec(elem) => self.c_type(elem),
                    _ => unreachable!("checker only allows vec elements as places"),
                };
                let base = self.emit_place(object, indices, indent, prelude);
                let idx = indices.next().expect("one index per Index node");
                let tmp = self.fresh_tmp("slot");
                let pad = "    ".repeat(indent);
                prelude.push_str(&format!(
                    "{pad}{elem_c}* {tmp} = {}_slot(&({base}), {idx});\n",
                    self.c_type(&vec_ty)
                ));
                format!("(*{tmp})")
            }
            _ => unreachable!("checker rejects temporaries as places"),
        }
    }

    fn emit_scrutinee_drop(
        &self,
        ty: &Type,
        scrutinee: &Expr,
        tmp: &str,
        pad: &str,
        out: &mut String,
    ) {
        if self.borrows(&scrutinee.kind) {
            return;
        }
        if self.is_managed_ty(ty) {
            let ct = self.c_type(ty);
            out.push_str(&format!("{pad}{ct}_dec({tmp});\n"));
        }
    }

    /// True when the value of `kind` is read out of something that still owns it,
    /// so whoever keeps it must take a reference of its own.
    fn borrows(&self, kind: &ExprKind) -> bool {
        match kind {
            // `vec.first()` and `vec.last()` hand out the element itself, like `get`.
            ExprKind::MethodCall { receiver, method, .. }
                if matches!(method.as_str(), "first" | "last") =>
            {
                matches!(self.type_info.expr_types.get(&receiver.span), Some(Type::Vec(_)))
            }
            ExprKind::Try(inner) => self.borrows(&inner.kind),
            _ => Self::is_borrowed_alias(kind),
        }
    }

    fn is_borrowed_alias(kind: &ExprKind) -> bool {
        match kind {
            ExprKind::Ident(_) | ExprKind::FieldAccess { .. } | ExprKind::Index { .. } => true,
            ExprKind::Call { callee, .. } => {
                matches!(callee.as_str(), "trust" | "declassify" | "settle")
            }
            ExprKind::MethodCall { method, .. } => matches!(method.as_str(), "get" | "at"),
            ExprKind::Try(inner) => Self::is_borrowed_alias(&inner.kind),
            _ => false,
        }
    }

    fn is_self_str_concat(name: &str, kind: &ExprKind) -> bool {
        match kind {
            ExprKind::Call { callee, args } if args.len() == 2 && callee == "str_concat" => {
                matches!(&args[0].kind, ExprKind::Ident(arg0) if arg0 == name)
            }
            _ => false,
        }
    }

    fn is_self_rc_update(name: &str, kind: &ExprKind) -> bool {
        match kind {
            ExprKind::MethodCall {
                receiver, method, ..
            } if matches!(method.as_str(), "push" | "set") => match &receiver.kind {
                ExprKind::Ident(r) => r == name,
                other => Self::is_self_rc_update(name, other),
            },
            _ => false,
        }
    }

    /// Whether a value built around `payload` must take its own reference to it.
    fn payload_needs_retain(&mut self, payload: &Expr, ty: &Type) -> bool {
        let returned = self.returned_payloads.contains(&payload.span);
        self.is_managed_ty(ty) && self.value_needs_retain(&payload.kind, returned)
    }

    fn value_needs_retain(&mut self, kind: &ExprKind, returned: bool) -> bool {
        match kind {
            ExprKind::Ident(name) => {
                if self.is_borrowed_binding(name) {
                    return true;
                }
                let tag = self
                    .rc_scopes
                    .iter()
                    .rev()
                    .flat_map(|sc| sc.iter().rev())
                    .find(|(vn, _)| vn == name)
                    .map(|(_, tag)| tag.as_str());
                match tag {
                    Some(Self::ISURUS_STR_IMMORTAL) => false,
                    Some(Self::ISURUS_RC_BORROWED) | None => true,
                    Some(_) => !returned || !self.moved_locals.insert(name.clone()),
                }
            }
            _ => self.borrows(kind),
        }
    }

    /// Whether `name` resolves to a `match` or `for` binding rather than to a
    /// local of the same name in `rc_scopes`.
    fn is_borrowed_binding(&self, name: &str) -> bool {
        let Some((_, depth)) = self.borrowed_bindings.iter().rev().find(|(n, _)| n == name) else {
            return false;
        };
        !self.rc_scopes[(*depth).min(self.rc_scopes.len())..]
            .iter()
            .any(|sc| sc.iter().any(|(vn, _)| vn == name))
    }

    /// Mirrors `collect_returned_vars`: marks every payload that leaves the
    /// function as part of `expr`.
    fn mark_returned_payloads(&mut self, expr: &Expr) {
        match &expr.kind {
            ExprKind::OptSome(inner) | ExprKind::ResOk(inner) | ExprKind::ResErr(inner) => {
                self.returned_payloads.insert(inner.span);
                self.mark_returned_payloads(inner);
            }
            ExprKind::EnumLit {
                payload: Some(p), ..
            } => {
                self.returned_payloads.insert(p.span);
                self.mark_returned_payloads(p);
            }
            ExprKind::Call { callee, args }
                if matches!(
                    callee.as_str(),
                    "uncertain" | "secret" | "untrusted" | "canary"
                ) =>
            {
                for arg in args {
                    self.returned_payloads.insert(arg.span);
                    self.mark_returned_payloads(arg);
                }
            }
            ExprKind::StructLit { fields, .. } => {
                for (_, value) in fields {
                    self.mark_returned_payloads(value);
                }
            }
            ExprKind::VecLit { elems, .. } => {
                for elem in elems {
                    self.mark_returned_payloads(elem);
                }
            }
            ExprKind::MatchExpr { arms, .. } => {
                for arm in arms {
                    self.mark_returned_payloads(&arm.expr);
                }
            }
            _ => {}
        }
    }

    fn collect_returned_vars(expr: &Expr, out: &mut Vec<String>) {
        match &expr.kind {
            ExprKind::Ident(v) => out.push(v.clone()),
            ExprKind::OptSome(inner) | ExprKind::ResOk(inner) | ExprKind::ResErr(inner) => {
                Self::collect_returned_vars(inner, out);
            }
            ExprKind::StructLit { fields, .. } => {
                for (_, fval) in fields {
                    if !Self::is_borrowed_alias(&fval.kind) {
                        Self::collect_returned_vars(fval, out);
                    }
                }
            }
            ExprKind::EnumLit {
                payload: Some(p), ..
            } => {
                Self::collect_returned_vars(p, out);
            }
            ExprKind::VecLit { elems, .. } => {
                for e in elems {
                    Self::collect_returned_vars(e, out);
                }
            }
            ExprKind::MatchExpr { arms, .. } => {
                for arm in arms {
                    Self::collect_returned_vars(&arm.expr, out);
                }
            }
            ExprKind::Call { callee, args }
                if matches!(
                    callee.as_str(),
                    "uncertain" | "secret" | "untrusted" | "canary"
                ) =>
            {
                for a in args {
                    Self::collect_returned_vars(a, out);
                }
            }
            _ => {}
        }
    }

    fn emit_dec_all_scopes(&mut self, indent: usize, skip_vars: &[String]) {
        let pad = "    ".repeat(indent);
        let mut to_dec = Vec::new();
        for scope in self.rc_scopes.iter().rev() {
            for (vname, cty) in scope.iter().rev() {
                if Self::is_non_owning_rc_tag(cty) || skip_vars.iter().any(|s| s == vname) {
                    continue;
                }
                to_dec.push((vname.clone(), cty.clone()));
            }
        }
        let mut to_zero = Vec::new();
        for scope in self.zeroize_scopes.iter().rev() {
            for vname in scope.iter().rev() {
                if skip_vars.iter().any(|s| s == vname) {
                    continue;
                }
                to_zero.push(vname.clone());
            }
        }
        for (vname, cty) in to_dec {
            self.out
                .push_str(&format!("{}{}_dec({});\n", pad, cty, vname));
        }
        for vname in to_zero {
            self.out.push_str(&format!(
                "{}isurus_secret_barrier(&{}, sizeof({}));\n{}isurus_zeroize(&{}, sizeof({}));\n",
                pad, vname, vname, pad, vname, vname
            ));
        }
    }

    fn track_secret_parameters(&mut self, params: &[Param]) {
        let scope = self.zeroize_scopes.last_mut().expect("function cleanup scope");
        for param in params {
            if pqc::contains_secret(&param.ty) {
                scope.push(param.name.clone());
            }
        }
    }

    fn emit_dec_top_scope(&mut self, indent: usize) {
        let pad = "    ".repeat(indent);
        if let Some(scope) = self.rc_scopes.pop() {
            for (vname, cty) in scope.into_iter().rev() {
                if Self::is_non_owning_rc_tag(&cty) {
                    continue;
                }
                self.out
                    .push_str(&format!("{}{}_dec({});\n", pad, cty, vname));
            }
        }
        if let Some(zscope) = self.zeroize_scopes.pop() {
            for vname in zscope.into_iter().rev() {
                self.out.push_str(&format!(
                    "{}isurus_secret_barrier(&{}, sizeof({}));\n{}isurus_zeroize(&{}, sizeof({}));\n",
                    pad, vname, vname, pad, vname, vname
                ));
            }
        }
    }

    fn mock_restore_str(entries: &[MockRestoreEntry], pad: &str) -> String {
        let mut s = String::new();
        for e in entries.iter().rev() {
            s.push_str(&format!(
                "{}isurus_mock_{}_fn = {};\n{}isurus_mock_{}_env = {};\n",
                pad, e.op_name, e.prev_fn_var, pad, e.op_name, e.prev_env_var
            ));
        }
        s
    }

    fn emit_dec_to_depth(&mut self, target_depth: usize, indent: usize) {
        let pad = "    ".repeat(indent);
        for entries in self.mock_stack.iter().rev() {
            for e in entries.iter().rev() {
                if e.rc_depth >= target_depth {
                    self.out.push_str(&format!(
                        "{pad}isurus_mock_{}_fn = {};\n{pad}isurus_mock_{}_env = {};\n",
                        e.op_name, e.prev_fn_var, e.op_name, e.prev_env_var
                    ));
                }
            }
        }
        for (sname, depth) in self.scope_stack.iter().rev() {
            if *depth >= target_depth {
                self.out
                    .push_str(&format!("{pad}isurus_scope_join(&{sname});\n"));
            }
        }
        for scope in self.rc_scopes.iter().skip(target_depth).rev() {
            for (vname, cty) in scope.iter().rev() {
                if Self::is_non_owning_rc_tag(&cty) {
                    continue;
                }
                self.out
                    .push_str(&format!("{}{}_dec({});\n", pad, cty, vname));
            }
        }
        for zscope in self.zeroize_scopes.iter().skip(target_depth).rev() {
            for vname in zscope.iter().rev() {
                self.out.push_str(&format!(
                    "{}isurus_secret_barrier(&{}, sizeof({}));\n{}isurus_zeroize(&{}, sizeof({}));\n",
                    pad, vname, vname, pad, vname, vname
                ));
            }
        }
    }

    fn emit_stmt(&mut self, stmt: &Stmt, f: &FnDecl, indent: usize) {
        self.emit_line_directive(Self::stmt_span(stmt));
        let pad = "    ".repeat(indent);
        match stmt {
            Stmt::Let {
                mutable,
                name,
                ty,
                value,
                span,
                ..
            } => {
                let resolved_ty = self
                    .type_info
                    .let_types
                    .get(span)
                    .cloned()
                    .or_else(|| ty.clone())
                    .or_else(|| self.type_info.expr_types.get(&value.span).cloned())
                    .unwrap_or(Type::I64);
                let ct = self.c_type(&resolved_ty);
                let mut prelude = String::new();
                self.begin_temp_drops();
                let val_c = self.emit_expr(value, f, indent, &mut prelude);
                if matches!(resolved_ty, Type::Fn(_, _, _)) {
                    self.fn_locals.insert(name.clone());
                }
                self.out.push_str(&prelude);
                let is_immortal_str =
                    resolved_ty == Type::Str && self.is_immortal_str_expr(&value.kind);
                // If aliasing an existing RC vec/map/str/struct variable or borrowing a field/index, increment refcount (Perceus RC)
                let is_managed = self.is_managed_ty(&resolved_ty);
                let src_ty_opt = self.type_info.expr_types.get(&value.span).cloned();
                let dyn_coerce = match (&resolved_ty, &src_ty_opt) {
                    (Type::DynTrait(tr_name), Some(src_ty)) if *src_ty != resolved_ty => {
                        let src_m = src_ty.c_mangled();
                        let src_c = self.c_type(src_ty);
                        let inner_arg = if self.is_managed_ty(src_ty) && self.borrows(&value.kind) {
                            format!("{src_c}_inc({val_c})")
                        } else {
                            val_c.clone()
                        };
                        Some(format!("IsurusDyn_{tr_name}_from_{src_m}({inner_arg})"))
                    }
                    _ => None,
                };
                let skip_for_borrow = dyn_coerce.is_none()
                    && !*mutable
                    && matches!(&value.kind, ExprKind::Ident(_))
                    && self.perceus.can_skip_rc_inc(&f.name, &val_c);
                let needs_inc = dyn_coerce.is_none()
                    && is_managed
                    && self.borrows(&value.kind)
                    && !is_immortal_str
                    && !skip_for_borrow;
                if let Some(coerced) = dyn_coerce {
                    self.out
                        .push_str(&format!("{}{} {} = {};\n", pad, ct, name, coerced));
                } else if needs_inc {
                    self.out.push_str(&format!(
                        "{}{} {} = {}_inc({});\n",
                        pad, ct, name, ct, val_c
                    ));
                } else {
                    self.out
                        .push_str(&format!("{}{} {} = {};\n", pad, ct, name, val_c));
                }
                self.end_temp_drops(indent);
                if pqc::contains_secret(&resolved_ty) || matches!(resolved_ty, Type::Bytes(_)) {
                    if let Some(zscope) = self.zeroize_scopes.last_mut() {
                        zscope.push(name.clone());
                    }
                }
                if is_managed {
                    if let Some(scope) = self.rc_scopes.last_mut() {
                        let tag = if skip_for_borrow {
                            Self::ISURUS_RC_BORROWED.to_string()
                        } else if is_immortal_str && !*mutable {
                            Self::ISURUS_STR_IMMORTAL.to_string()
                        } else {
                            ct
                        };
                        scope.push((name.clone(), tag));
                    }
                }
            }
            Stmt::Assign { name, value, .. } => {
                let mut prelude = String::new();
                self.begin_temp_drops();
                let val_c = self.emit_expr(value, f, indent, &mut prelude);
                self.out.push_str(&prelude);
                let rc_ct = self
                    .rc_scopes
                    .iter()
                    .rev()
                    .flat_map(|s| s.iter())
                    .find(|(vn, _)| vn == name)
                    .map(|(_, ct)| ct.clone());
                if let Some(ct) = rc_ct.filter(|c| !Self::is_non_owning_rc_tag(c)) {
                    if ct == "isurus_str" {
                        if Self::is_self_str_concat(name, &value.kind)
                            && val_c.starts_with("isurus_str_concat(")
                        {
                            let take_c = val_c.replacen(
                                "isurus_str_concat(",
                                "isurus_str_concat_take(",
                                1,
                            );
                            self.out.push_str(&format!("{}{} = {};\n", pad, name, take_c));
                        } else {
                            let skip_immortal = self.is_immortal_str_expr(&value.kind);
                            let rhs_c = if self.borrows(&value.kind) && !skip_immortal {
                                format!("{}_inc({})", ct, val_c)
                            } else {
                                val_c
                            };
                            let tmp = self.fresh_tmp("next_rc");
                            self.out.push_str(&format!(
                                "{}{{ {} {} = {}; {}_dec({}); {} = {}; }}\n",
                                pad, ct, tmp, rhs_c, ct, name, name, tmp
                            ));
                        }
                    } else if Self::is_self_rc_update(name, &value.kind) {
                        self.out
                            .push_str(&format!("{}{} = {};\n", pad, name, val_c));
                    } else {
                        let skip_immortal =
                            ct == "isurus_str" && self.is_immortal_str_expr(&value.kind);
                        let rhs_c = if self.borrows(&value.kind) && !skip_immortal {
                            format!("{}_inc({})", ct, val_c)
                        } else {
                            val_c
                        };
                        let tmp = self.fresh_tmp("next_rc");
                        self.out.push_str(&format!(
                            "{}{{ {} {} = {}; {}_dec({}); {} = {}; }}\n",
                            pad, ct, tmp, rhs_c, ct, name, name, tmp
                        ));
                    }
                } else {
                    self.out
                        .push_str(&format!("{}{} = {};\n", pad, name, val_c));
                }
                self.end_temp_drops(indent);
            }
            Stmt::FieldAssign {
                object,
                fields,
                value,
                span,
                ..
            } => {
                let mut prelude = String::new();
                self.begin_temp_drops();
                let val_c = self.emit_expr(value, f, indent, &mut prelude);
                self.out.push_str(&prelude);
                let target_c = format!("{}.{}", object, fields.join("."));
                let val_ty = self.type_info.expr_types.get(&value.span).cloned();
                let boxed = self
                    .type_info
                    .field_assign_owners
                    .get(span)
                    .zip(fields.last())
                    .and_then(|(o, name)| {
                        let ty = self.field_ty(o, name)?;
                        Some((self.slot_box(o, true, &ty)?, ty))
                    });
                if let Some((bx, ty)) = boxed {
                    let ct = self.c_type(&ty);
                    let owned = if self.borrows(&value.kind) {
                        format!("{ct}_inc({val_c})")
                    } else {
                        val_c
                    };
                    let tmp = self.fresh_tmp("next_box");
                    self.out.push_str(&format!(
                        "{pad}{{ {bx} {tmp} = {bx}_new({owned}); {bx}_dec({target_c}); {target_c} = {tmp}; }}\n"
                    ));
                    self.end_temp_drops(indent);
                    return;
                }
                let rc_ct = val_ty
                    .filter(|t| self.is_managed_ty(t))
                    .map(|t| self.c_type(&t));
                if let Some(ct) = rc_ct {
                    let skip_immortal =
                        ct == "isurus_str" && self.is_immortal_str_expr(&value.kind);
                    let rhs_c = if self.borrows(&value.kind) && !skip_immortal {
                        format!("{}_inc({})", ct, val_c)
                    } else {
                        val_c
                    };
                    let tmp = if ct == "isurus_str" && fields.len() == 1 {
                        "_isurus_next_s".to_string()
                    } else {
                        self.fresh_tmp("next_rc")
                    };
                    self.out.push_str(&format!(
                        "{}{{ {} {} = {}; {}_dec({}); {} = {}; }}\n",
                        pad, ct, tmp, rhs_c, ct, target_c, target_c, tmp
                    ));
                } else {
                    self.out
                        .push_str(&format!("{}{} = {};\n", pad, target_c, val_c));
                }
                self.end_temp_drops(indent);
            }
            Stmt::IndexAssign { target, value, .. } => {
                let mut prelude = String::new();
                self.begin_temp_drops();
                // Indices and the value are evaluated before any element pointer is taken,
                // because evaluating them may reallocate the vector.
                let mut indices = Vec::new();
                self.emit_place_indices(target, f, indent, &mut prelude, &mut indices);
                let val_c = self.emit_expr(value, f, indent, &mut prelude);
                let place_ty = self
                    .type_info
                    .expr_types
                    .get(&target.span)
                    .cloned()
                    .unwrap_or(Type::I64);
                let val_ty = self
                    .type_info
                    .expr_types
                    .get(&value.span)
                    .cloned()
                    .unwrap_or_else(|| place_ty.clone());
                let owned_c = if self.is_managed_ty(&val_ty)
                    && self.borrows(&value.kind)
                    && !self.is_immortal_str_expr(&value.kind)
                {
                    format!("{}_inc({})", self.c_type(&val_ty), val_c)
                } else {
                    val_c
                };
                let owned_c = match (&place_ty, &val_ty) {
                    (Type::DynTrait(_), Type::DynTrait(_)) => owned_c,
                    (Type::DynTrait(tr), _) => {
                        format!("IsurusDyn_{}_from_{}({})", tr, val_ty.c_mangled(), owned_c)
                    }
                    _ => owned_c,
                };
                let mut ct = self.c_type(&place_ty);
                let mut owned_c = owned_c;
                if let ExprKind::FieldAccess { object, field } = &target.kind {
                    let owner = self
                        .type_info
                        .expr_types
                        .get(&object.span)
                        .and_then(Self::struct_name_of);
                    if let Some(bx) = owner.and_then(|o| {
                        let ty = self.field_ty(&o, field)?;
                        self.slot_box(&o, true, &ty)
                    }) {
                        owned_c = format!("{bx}_new({owned_c})");
                        ct = bx;
                    }
                }
                let new_tmp = self.fresh_tmp("elem_new");
                prelude.push_str(&format!("{pad}{ct} {new_tmp} = {owned_c};\n"));
                let place = self.emit_place(target, &mut indices.into_iter(), indent, &mut prelude);
                if self.is_managed_ty(&place_ty) {
                    let old_tmp = self.fresh_tmp("elem_old");
                    prelude.push_str(&format!("{pad}{ct} {old_tmp} = {place};\n"));
                    prelude.push_str(&format!("{pad}{place} = {new_tmp};\n"));
                    prelude.push_str(&format!("{pad}{ct}_dec({old_tmp});\n"));
                } else {
                    prelude.push_str(&format!("{pad}{place} = {new_tmp};\n"));
                }
                self.out.push_str(&prelude);
                self.end_temp_drops(indent);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let mut prelude = String::new();
                self.begin_temp_drops();
                let cond_c = self.emit_expr(cond, f, indent, &mut prelude);
                self.out.push_str(&prelude);
                let has_cond_temps = self
                    .temp_drops
                    .last()
                    .is_some_and(|v| !v.is_empty());
                if let Some((target_name, then_c, else_c)) =
                    self.try_match_i64_select(then_body, else_body)
                {
                    let cond_arg = if has_cond_temps || !self.expr_is_pure_leaf(cond) {
                        let ctmp = self.fresh_tmp("cond");
                        self.out
                            .push_str(&format!("{}bool {} = {};\n", pad, ctmp, cond_c));
                        if has_cond_temps {
                            self.end_temp_drops(indent);
                        } else {
                            self.temp_drops.pop();
                        }
                        ctmp
                    } else {
                        self.temp_drops.pop();
                        cond_c
                    };
                    self.out.push_str(&format!(
                        "{}{} = isurus_i64_select({}, {}, {});\n",
                        pad, target_name, cond_arg, then_c, else_c
                    ));
                    return;
                }
                if has_cond_temps {
                    let ctmp = self.fresh_tmp("cond");
                    self.out
                        .push_str(&format!("{}bool {} = {};\n", pad, ctmp, cond_c));
                    self.end_temp_drops(indent);
                    self.out.push_str(&format!("{}if ({}) {{\n", pad, ctmp));
                } else {
                    self.temp_drops.pop();
                    self.out.push_str(&format!("{}if ({}) {{\n", pad, cond_c));
                }
                self.rc_scopes.push(Vec::new());
                self.zeroize_scopes.push(Vec::new());
                for s in then_body {
                    self.emit_stmt(s, f, indent + 1);
                }
                self.emit_dec_top_scope(indent + 1);
                self.out.push_str(&format!("{}}}", pad));
                if !else_body.is_empty() {
                    self.out.push_str(" else {\n");
                    self.rc_scopes.push(Vec::new());
                    self.zeroize_scopes.push(Vec::new());
                    for s in else_body {
                        self.emit_stmt(s, f, indent + 1);
                    }
                    self.emit_dec_top_scope(indent + 1);
                    self.out.push_str(&format!("{}}}", pad));
                }
                self.out.push('\n');
            }
            Stmt::While { cond, body, .. } => {
                // Hoist `str_len(v)` / `v.len()` for immutable `str` locals not reassigned/shadowed in body.
                let mut str_len_candidates = Vec::new();
                self.collect_str_len_idents_expr(cond, &mut str_len_candidates);
                for s in body {
                    self.collect_str_len_idents_stmt(s, &mut str_len_candidates);
                }
                let mut hoisted_map = HashMap::new();
                if !str_len_candidates.is_empty() {
                    let mut mutated = HashSet::new();
                    Self::collect_mutated_or_shadowed_idents(body, &mut mutated);
                    for var in str_len_candidates {
                        if !mutated.contains(&var) && self.lookup_hoisted_str_len(&var).is_none() {
                            let tmp = self.fresh_tmp("slen");
                            self.out.push_str(&format!(
                                "{}int64_t {} = isurus_str_len({});\n",
                                pad, tmp, var
                            ));
                            hoisted_map.insert(var, tmp);
                        }
                    }
                }
                let has_hoisted = !hoisted_map.is_empty();
                if has_hoisted {
                    self.hoisted_str_lens.push(hoisted_map);
                }

                let mut prelude = String::new();
                self.begin_temp_drops();
                let cond_c = self.emit_expr(cond, f, indent + 1, &mut prelude);
                let has_cond_temps = self
                    .temp_drops
                    .last()
                    .is_some_and(|v| !v.is_empty());
                if prelude.is_empty() && !has_cond_temps {
                    self.temp_drops.pop();
                    self.out
                        .push_str(&format!("{}while ({}) {{\n", pad, cond_c));
                } else {
                    let inner_pad = "    ".repeat(indent + 1);
                    let ctmp = self.fresh_tmp("wcond");
                    self.out.push_str(&format!("{}while (1) {{\n", pad));
                    self.out.push_str(&prelude);
                    self.out
                        .push_str(&format!("{}bool {} = {};\n", inner_pad, ctmp, cond_c));
                    self.end_temp_drops(indent + 1);
                    self.out
                        .push_str(&format!("{}if (!{}) {{ break; }}\n", inner_pad, ctmp));
                }
                self.loop_rc_depths.push(self.rc_scopes.len());
                self.rc_scopes.push(Vec::new());
                self.zeroize_scopes.push(Vec::new());
                let mut collatz_var = Self::match_while_gt_one(cond).map(|s| s.to_string());
                for s in body {
                    if let Some(cv) = collatz_var.as_deref() {
                        if let Stmt::If {
                            cond: ic,
                            then_body,
                            else_body,
                            ..
                        } = s
                        {
                            if self.try_emit_collatz_step_if(cv, ic, then_body, else_body, indent + 1)
                            {
                                collatz_var = None;
                                continue;
                            }
                        }
                        let mut stmt_mut = HashSet::new();
                        Self::collect_mutated_or_shadowed_idents(std::slice::from_ref(s), &mut stmt_mut);
                        if stmt_mut.contains(cv) {
                            collatz_var = None;
                        }
                    }
                    self.emit_stmt(s, f, indent + 1);
                }
                self.emit_dec_top_scope(indent + 1);
                self.loop_rc_depths.pop();
                if has_hoisted {
                    self.hoisted_str_lens.pop();
                }
                self.out.push_str(&format!("{}}}\n", pad));
            }
            Stmt::For {
                var,
                val_var,
                iter,
                invariants: _,
                body,
                span,
            } => {
                if let ExprKind::Range {
                    start,
                    end,
                    inclusive,
                } = &iter.kind
                {
                    let mut prelude = String::new();
                    self.begin_temp_drops();
                    let start_c = self.emit_expr(start, f, indent, &mut prelude);
                    let end_c = self.emit_expr(end, f, indent, &mut prelude);
                    self.out.push_str(&prelude);
                    let stmp = self.fresh_tmp("rstart");
                    let etmp = self.fresh_tmp("rend");
                    self.out.push_str(&format!("{}{{\n", pad));
                    self.out
                        .push_str(&format!("{}    int64_t {} = {};\n", pad, stmp, start_c));
                    self.out
                        .push_str(&format!("{}    int64_t {} = {};\n", pad, etmp, end_c));
                    // Before the body, which may return.
                    self.end_temp_drops(indent + 1);
                    if *inclusive {
                        let dtmp = self.fresh_tmp("rdone");
                        self.out
                            .push_str(&format!("{}    if ({} <= {}) {{\n", pad, stmp, etmp));
                        self.out.push_str(&format!(
                            "{}        for (int64_t {} = {}, {} = 0; !{}; {} = ({} == {}), {} = ({} ? {} : {} + 1)) {{\n",
                            pad, var, stmp, dtmp, dtmp, dtmp, var, etmp, var, dtmp, var, var
                        ));
                        self.loop_rc_depths.push(self.rc_scopes.len());
                        self.rc_scopes.push(Vec::new());
                        self.zeroize_scopes.push(Vec::new());
                        for s in body {
                            self.emit_stmt(s, f, indent + 3);
                        }
                        self.emit_dec_top_scope(indent + 3);
                        self.loop_rc_depths.pop();
                        self.out.push_str(&format!("{}        }}\n", pad));
                        self.out.push_str(&format!("{}    }}\n", pad));
                    } else {
                        self.out.push_str(&format!(
                            "{}    for (int64_t {} = {}; {} < {}; {}++) {{\n",
                            pad, var, stmp, var, etmp, var
                        ));
                        self.loop_rc_depths.push(self.rc_scopes.len());
                        self.rc_scopes.push(Vec::new());
                        self.zeroize_scopes.push(Vec::new());
                        for s in body {
                            self.emit_stmt(s, f, indent + 2);
                        }
                        self.emit_dec_top_scope(indent + 2);
                        self.loop_rc_depths.pop();
                        self.out.push_str(&format!("{}    }}\n", pad));
                    }
                    self.out.push_str(&format!("{}}}\n", pad));
                } else {
                    let mut prelude = String::new();
                    self.begin_temp_drops();
                    let iter_c = self.emit_expr(iter, f, indent, &mut prelude);
                    self.out.push_str(&prelude);
                    let iter_ty = self
                        .type_info
                        .expr_types
                        .get(&iter.span)
                        .cloned()
                        .unwrap_or_else(|| Type::Vec(Box::new(Type::I64)));
                    match &iter_ty {
                        Type::Bytes(n) => {
                            let bytes_c = self.c_type(&iter_ty);
                            let btmp = self.fresh_tmp("bytes");
                            let idx_tmp = self.fresh_tmp("idx");
                            self.out.push_str(&format!("{}{{\n", pad));
                            self.out.push_str(&format!(
                                "{}    {} {} = {};\n",
                                pad, bytes_c, btmp, iter_c
                            ));
                            self.end_temp_drops(indent + 1);
                            self.out.push_str(&format!(
                                "{}    for (int64_t {} = 0; {} < {}; {}++) {{\n",
                                pad, idx_tmp, idx_tmp, n, idx_tmp
                            ));
                            self.out.push_str(&format!(
                                "{}        uint8_t {} = {}.data[{}];\n",
                                pad, var, btmp, idx_tmp
                            ));
                            self.loop_rc_depths.push(self.rc_scopes.len());
                            self.rc_scopes.push(Vec::new());
                            self.zeroize_scopes.push(Vec::new());
                            for s in body {
                                self.emit_stmt(s, f, indent + 2);
                            }
                            self.emit_dec_top_scope(indent + 2);
                            self.loop_rc_depths.pop();
                            self.out.push_str(&format!("{}    }}\n", pad));
                            self.out.push_str(&format!("{}}}\n", pad));
                        }
                        Type::Map(k, v) => {
                            let map_c = self.c_type(&iter_ty);
                            let key_c = self.c_type(k);
                            let mtmp = self.fresh_tmp("map");
                            let idx_tmp = self.fresh_tmp("idx");
                            self.out.push_str(&format!("{}{{\n", pad));
                            // Hold a reference for the loop: the body may write to the same map.
                            let iter_c = if self.borrows(&iter.kind) {
                                format!("{map_c}_inc({iter_c})")
                            } else {
                                iter_c
                            };
                            self.out.push_str(&format!(
                                "{}    {} {} = {};\n",
                                pad, map_c, mtmp, iter_c
                            ));
                            self.end_temp_drops(indent + 1);
                            self.out.push_str(&format!(
                                "{}    for (int64_t {} = 0; {} < {}->len; {}++) {{\n",
                                pad, idx_tmp, idx_tmp, mtmp, idx_tmp
                            ));
                            self.out.push_str(&format!(
                                "{}        {} {} = {}->entries[{}].key;\n",
                                pad, key_c, var, mtmp, idx_tmp
                            ));
                            if let Some(vv) = val_var {
                                let val_ty = self
                                    .type_info
                                    .for_val_types
                                    .get(span)
                                    .cloned()
                                    .unwrap_or_else(|| (**v).clone());
                                let val_c = self.c_type(&val_ty);
                                self.out.push_str(&format!(
                                    "{}        {} {} = {}->entries[{}].val;\n",
                                    pad, val_c, vv, mtmp, idx_tmp
                                ));
                            }
                            let iter_scope = vec![(mtmp.clone(), map_c.clone())];
                            self.rc_scopes.push(iter_scope);
                            self.zeroize_scopes.push(Vec::new());
                            self.loop_rc_depths.push(self.rc_scopes.len());
                            self.borrowed_bindings
                                .push((var.clone(), self.rc_scopes.len()));
                            if let Some(vv) = val_var {
                                self.borrowed_bindings
                                    .push((vv.clone(), self.rc_scopes.len()));
                            }
                            self.rc_scopes.push(Vec::new());
                            self.zeroize_scopes.push(Vec::new());
                            for s in body {
                                self.emit_stmt(s, f, indent + 2);
                            }
                            self.emit_dec_top_scope(indent + 2);
                            if val_var.is_some() {
                                self.borrowed_bindings.pop();
                            }
                            self.borrowed_bindings.pop();
                            self.loop_rc_depths.pop();
                            self.out.push_str(&format!("{}    }}\n", pad));
                            self.emit_dec_top_scope(indent + 1);
                            self.out.push_str(&format!("{}}}\n", pad));
                        }
                        _ => {
                            let elem_ty = self
                                .type_info
                                .for_elem_types
                                .get(span)
                                .cloned()
                                .unwrap_or(Type::I64);
                            let vec_c = self.c_type(&iter_ty);
                            let elem_c = self.c_type(&elem_ty);
                            let vtmp = self.fresh_tmp("vec");
                            let idx_tmp = self.fresh_tmp("idx");
                            self.out.push_str(&format!("{}{{\n", pad));
                            // Hold a reference for the loop: the body may write to the same vector.
                            let iter_managed = self.is_managed_ty(&iter_ty);
                            let iter_c = if iter_managed && self.borrows(&iter.kind) {
                                format!("{vec_c}_inc({iter_c})")
                            } else {
                                iter_c
                            };
                            self.out.push_str(&format!(
                                "{}    {} {} = {};\n",
                                pad, vec_c, vtmp, iter_c
                            ));
                            if iter_managed {
                                self.end_temp_drops(indent + 1);
                            }
                            self.out.push_str(&format!(
                                "{}    for (int64_t {} = 0; {} < {}_len({}); {}++) {{\n",
                                pad, idx_tmp, idx_tmp, vec_c, vtmp, idx_tmp
                            ));
                            let at_fn = if matches!(iter_ty, Type::Vec(_)) {
                                "at_unchecked"
                            } else {
                                "at"
                            };
                            self.out.push_str(&format!(
                                "{}        {} {} = {}_{}({}, {});\n",
                                pad, elem_c, var, vec_c, at_fn, vtmp, idx_tmp
                            ));
                            // The scope owns that reference, so leaving the loop early releases it.
                            let mut iter_scope = Vec::new();
                            if iter_managed {
                                iter_scope.push((vtmp.clone(), vec_c.clone()));
                            }
                            self.rc_scopes.push(iter_scope);
                            self.zeroize_scopes.push(Vec::new());
                            self.loop_rc_depths.push(self.rc_scopes.len());
                            self.borrowed_bindings
                                .push((var.clone(), self.rc_scopes.len()));
                            self.rc_scopes.push(Vec::new());
                            self.zeroize_scopes.push(Vec::new());
                            for s in body {
                                self.emit_stmt(s, f, indent + 2);
                            }
                            self.emit_dec_top_scope(indent + 2);
                            self.borrowed_bindings.pop();
                            self.loop_rc_depths.pop();
                            self.out.push_str(&format!("{}    }}\n", pad));
                            self.emit_dec_top_scope(indent + 1);
                            self.out.push_str(&format!("{}}}\n", pad));
                            if !iter_managed {
                                self.end_temp_drops(indent);
                            }
                        }
                    }
                }
            }
            Stmt::Match {
                scrutinee, arms, ..
            } => {
                let mut prelude = String::new();
                self.begin_temp_drops();
                let scrut_c = self.emit_expr(scrutinee, f, indent, &mut prelude);
                self.out.push_str(&prelude);
                let scrut_ty = self
                    .type_info
                    .expr_types
                    .get(&scrutinee.span)
                    .cloned()
                    .unwrap_or(Type::I64);
                let scrut_ct = self.c_type(&scrut_ty);
                let stmp = self.fresh_tmp("match");
                self.out.push_str(&format!("{}{{\n", pad));
                // The match holds its own reference: an arm may reassign the matched
                // variable, and leaving an arm early must release a temporary.
                let mut scrut_scope = Vec::new();
                let scrut_c = if !self.is_managed_ty(&scrut_ty) {
                    scrut_c
                } else {
                    scrut_scope.push((stmp.clone(), scrut_ct.clone()));
                    if self.borrows(&scrutinee.kind) {
                        format!("{scrut_ct}_inc({scrut_c})")
                    } else {
                        scrut_c
                    }
                };
                self.out.push_str(&format!(
                    "{}    {} {} = {};\n",
                    pad, scrut_ct, stmp, scrut_c
                ));
                // The matched value is held by now, so the temporaries that made it go
                // before the arms, which may return. A pointer may still point into one.
                let points = matches!(
                    scrut_ty,
                    Type::Ptr | Type::PtrT(_) | Type::MutPtrT(_) | Type::CStr | Type::Iter(_)
                );
                if !points {
                    self.end_temp_drops(indent + 1);
                }
                self.rc_scopes.push(scrut_scope);
                self.zeroize_scopes.push(Vec::new());
                if pqc::contains_secret(&scrut_ty) {
                    self.zeroize_scopes.last_mut().unwrap().push(stmp.clone());
                }
                let has_guards = arms.iter().any(|arm| arm.guard.is_some());
                let matched_var = if has_guards {
                    let mv = self.fresh_tmp("matched");
                    self.out.push_str(&format!("{}    int {} = 0;\n", pad, mv));
                    Some(mv)
                } else {
                    None
                };
                for (i, arm) in arms.iter().enumerate() {
                    let mut conds = Vec::new();
                    let mut binds = Vec::new();
                    self.emit_pattern_check(&arm.pattern, &scrut_ty, &stmp, &mut conds, &mut binds);
                    let pat_cond = if conds.is_empty() {
                        "1".to_string()
                    } else {
                        conds.join(" && ")
                    };
                    if let Some(mv) = &matched_var {
                        self.out.push_str(&format!(
                            "{}    if (!{} && ({})) {{\n",
                            pad, mv, pat_cond
                        ));
                    } else {
                        let kw = if i == 0 { "if" } else { "else if" };
                        if pat_cond == "1" && i > 0 {
                            self.out.push_str(&format!("{}    else {{\n", pad));
                        } else {
                            self.out
                                .push_str(&format!("{}    {} ({}) {{\n", pad, kw, pat_cond));
                        }
                    }
                    for bs in &binds {
                        self.out.push_str(&format!("{}        {}\n", pad, bs));
                    }
                    let bindings = self.borrowed_bindings.len();
                    let mut pbinds = Vec::new();
                    arm.pattern.collect_bindings(&mut pbinds);
                    for name in &pbinds {
                        self.borrowed_bindings
                            .push((name.clone(), self.rc_scopes.len()));
                    }
                    if let Some(guard) = &arm.guard {
                        let mut gpre = String::new();
                        let gval = self.emit_expr(guard, f, indent + 2, &mut gpre);
                        self.out.push_str(&gpre);
                        self.out.push_str(&format!("{}        if ({}) {{\n", pad, gval));
                    }
                    if let Some(mv) = &matched_var {
                        let extra = if arm.guard.is_some() { "    " } else { "" };
                        self.out.push_str(&format!("{}        {}{} = 1;\n", pad, extra, mv));
                    }
                    self.rc_scopes.push(Vec::new());
                    self.zeroize_scopes.push(Vec::new());
                    if let Some(name) = secret_pattern_binding(&arm.pattern, &scrut_ty) {
                        self.zeroize_scopes.last_mut().unwrap().push(name.to_owned());
                    }
                    let body_indent = if arm.guard.is_some() {
                        indent + 3
                    } else {
                        indent + 2
                    };
                    for s in &arm.body {
                        self.emit_stmt(s, f, body_indent);
                    }
                    self.borrowed_bindings.truncate(bindings);
                    self.emit_dec_top_scope(body_indent);
                    if arm.guard.is_some() {
                        self.out.push_str(&format!("{}        }}\n", pad));
                    }
                    self.out.push_str(&format!("{}    }}\n", pad));
                }
                // The checker guarantees exhaustiveness (E207), but the C compiler
                // cannot see that a match whose arms all return never falls through.
                let has_unguarded_wc = arms.iter().any(|arm| {
                    arm.guard.is_none()
                        && matches!(arm.pattern, Pattern::Wildcard | Pattern::Bind(_))
                });
                if let Some(mv) = &matched_var {
                    if !has_unguarded_wc {
                        self.out
                            .push_str(&format!("{pad}    if (!{}) {{ abort(); }}\n", mv));
                    }
                } else if !has_unguarded_wc {
                    self.out.push_str(&format!("{pad}    else {{ abort(); }}\n"));
                }
                self.emit_dec_top_scope(indent + 1);
                self.out.push_str(&format!("{}}}\n", pad));
                if points {
                    self.end_temp_drops(indent);
                }
            }
            Stmt::Scope { body, .. } => {
                let sname = self.fresh_tmp("scope");
                self.out.push_str(&format!("{}{{\n", pad));
                self.out.push_str(&format!("{}    isurus_scope {} = isurus_scope_new();\n", pad, sname));
                self.scope_stack.push((sname.clone(), self.rc_scopes.len()));
                self.rc_scopes.push(Vec::new());
                self.zeroize_scopes.push(Vec::new());
                for s in body {
                    self.emit_stmt(s, f, indent + 1);
                }
                // Threads may still read locals of the block.
                self.out.push_str(&format!("{}    isurus_scope_join(&{});\n", pad, sname));
                self.emit_dec_top_scope(indent + 1);
                self.scope_stack.pop();
                self.out.push_str(&format!("{}}}\n", pad));
            }
            Stmt::Mock { handlers, body, .. } => {
                self.out.push_str(&format!("{}{{\n", pad));
                let inner_pad = "    ".repeat(indent + 1);
                let rc_depth = self.rc_scopes.len();
                self.rc_scopes.push(Vec::new());
                self.zeroize_scopes.push(Vec::new());
                let mut restore_entries = Vec::new();
                for h in handlers {
                    let prev_fn_var = self.fresh_tmp("mock_prev_fn");
                    let prev_env_var = self.fresh_tmp("mock_prev_env");
                    let h_var = self.fresh_tmp("mock_h");
                    let (fn_ty, prev_fn_decl) = match h.op_name.as_str() {
                        "clock_now_ms" => (
                            Type::Fn(vec![], Box::new(Type::I64), Vec::new()),
                            format!(
                                "{}int64_t (*{})(void*) = isurus_mock_clock_now_ms_fn;\n",
                                inner_pad, prev_fn_var
                            ),
                        ),
                        "fs_read" | "http_get" => (
                            Type::Fn(
                                vec![Type::Str],
                                Box::new(Type::Res(Box::new(Type::Str), Box::new(Type::Str))),
                                Vec::new(),
                            ),
                            format!(
                                "{}isurus_mock_fn_t {} = isurus_mock_{}_fn;\n",
                                inner_pad, prev_fn_var, h.op_name
                            ),
                        ),
                        "env_get" => (
                            Type::Fn(
                                vec![Type::Str],
                                Box::new(Type::Opt(Box::new(Type::Str))),
                                Vec::new(),
                            ),
                            format!(
                                "{}isurus_mock_fn_t {} = isurus_mock_env_get_fn;\n",
                                inner_pad, prev_fn_var
                            ),
                        ),
                        "csprng_u64" => (
                            Type::Fn(vec![], Box::new(Type::U64), Vec::new()),
                            format!(
                                "{}isurus_mock_fn_t {} = isurus_mock_csprng_u64_fn;\n",
                                inner_pad, prev_fn_var
                            ),
                        ),
                        _ => continue,
                    };
                    let fn_ct = self.c_type(&fn_ty);
                    let mut prelude = String::new();
                    self.begin_temp_drops();
                    let hc = self.emit_expr(&h.handler, f, indent + 1, &mut prelude);
                    self.out.push_str(&prelude);
                    let h_init = if self.borrows(&h.handler.kind) {
                        format!("{}_inc({})", fn_ct, hc)
                    } else {
                        hc
                    };
                    self.out.push_str(&format!("{}{} {} = {};\n", inner_pad, fn_ct, h_var, h_init));
                    self.end_temp_drops(indent + 1);
                    if let Some(top_rc) = self.rc_scopes.last_mut() {
                        top_rc.push((h_var.clone(), fn_ct));
                    }
                    self.out.push_str(&prev_fn_decl);
                    self.out.push_str(&format!(
                        "{}void* {} = isurus_mock_{}_env;\n",
                        inner_pad, prev_env_var, h.op_name
                    ));
                    if h.op_name == "clock_now_ms" {
                        self.out.push_str(&format!(
                            "{}isurus_mock_clock_now_ms_fn = {}.fn;\n",
                            inner_pad, h_var
                        ));
                    } else {
                        self.out.push_str(&format!(
                            "{}isurus_mock_{}_fn = (isurus_mock_fn_t){}.fn;\n",
                            inner_pad, h.op_name, h_var
                        ));
                    }
                    self.out.push_str(&format!(
                        "{}isurus_mock_{}_env = {}.env;\n",
                        inner_pad, h.op_name, h_var
                    ));
                    restore_entries.push(MockRestoreEntry {
                        op_name: h.op_name.clone(),
                        prev_fn_var,
                        prev_env_var,
                        rc_depth,
                    });
                }
                self.mock_stack.push(restore_entries);
                for s in body {
                    self.emit_stmt(s, f, indent + 1);
                }
                if let Some(entries) = self.mock_stack.pop() {
                    let rstr = Self::mock_restore_str(&entries, &inner_pad);
                    self.out.push_str(&rstr);
                }
                self.emit_dec_top_scope(indent + 1);
                self.out.push_str(&format!("{}}}\n", pad));
            }
            Stmt::Spawn { callee, args, .. } => {
                let scope_var = self
                    .scope_stack
                    .last()
                    .map(|(name, _)| name.clone())
                    .unwrap_or_else(|| "__isurus_missing_scope".to_string());
                let tid = self.fresh_tmp("tramp");
                let arg_struct = format!("{}_args", tid);

                // Emit arg struct + trampoline function into self.trampolines
                let mut tdef = format!("typedef struct {{\n");
                if args.is_empty() {
                    tdef.push_str("    int _unused;\n");
                } else {
                    for (i, a) in args.iter().enumerate() {
                        let aty = self
                            .type_info
                            .expr_types
                            .get(&a.span)
                            .cloned()
                            .unwrap_or(Type::I64);
                        tdef.push_str(&format!("    {} a{};\n", self.c_type(&aty), i));
                    }
                }
                tdef.push_str(&format!("}} {};\n", arg_struct));
                tdef.push_str(&format!("static void* {}(void* __raw) {{\n", tid));
                tdef.push_str(&format!("    {}* __a = ({}*)__raw;\n", arg_struct, arg_struct));
                let call_args: Vec<String> = (0..args.len()).map(|i| format!("__a->a{}", i)).collect();
                let pqc_builtin = self.pqc_builtin(callee, f);
                let c_callee = match callee.as_str() {
                    _ if pqc_builtin.is_some() => format!("isurus_{callee}"),
                    name if self.is_pg_builtin(name, f) => format!("isurus_stdlib_{name}"),
                    "print" => "isurus_print".to_string(),
                    "print_i64" => "isurus_print_i64".to_string(),
                    "print_bool" => "isurus_print_bool".to_string(),
                    "print_f64" => "isurus_print_f64".to_string(),
                    "print_f32" => "isurus_print_f32".to_string(),
                    "i64_to_f64" => "isurus_i64_to_f64".to_string(),
                    "f64_to_i64" => "isurus_f64_to_i64".to_string(),
                    "f64_to_str" => "isurus_f64_to_str".to_string(),
                    "f64_abs" => "isurus_f64_abs".to_string(),
                    "i64_to_f32" => "isurus_i64_to_f32".to_string(),
                    "f32_to_i64" => "isurus_f32_to_i64".to_string(),
                    "f32_to_f64" => "isurus_f32_to_f64".to_string(),
                    "f64_to_f32" => "isurus_f64_to_f32".to_string(),
                    "f32_to_str" => "isurus_f32_to_str".to_string(),
                    "f32_abs" => "isurus_f32_abs".to_string(),
                    "httpd_listen" | "httpd_port" | "httpd_stop"
                        if !self.module.functions.iter().any(|fun| fun.name == *callee) =>
                    {
                        self.emit_httpd_glue(callee);
                        format!("isurus_stdlib_{callee}")
                    }
                    other => {
                        if self.fn_locals.contains(other) || f.params.iter().any(|p| p.name == other && matches!(p.ty, Type::Fn(_, _, _))) {
                            other.to_string()
                        } else {
                            self.emit_integer_builtin_name(other)
                        }
                    }
                };
                let call = format!("{c_callee}({})", call_args.join(", "));
                let pqc_wipes_args = pqc_builtin
                    .as_ref()
                    .is_some_and(|b| b.params.iter().any(pqc::contains_secret));
                if let Some(builtin) = pqc_builtin {
                    if pqc::contains_secret(&builtin.ret) {
                        tdef.push_str(&format!(
                            "    {} result = {call};\n    isurus_secret_barrier(&result, sizeof(result));\n    isurus_zeroize(&result, sizeof(result));\n",
                            self.c_type(&builtin.ret)
                        ));
                    } else {
                        tdef.push_str(&format!("    {call};\n"));
                    }
                } else {
                    // Nothing receives the result of a scoped spawn.
                    let dropped = self
                        .module
                        .functions
                        .iter()
                        .find(|d| &d.name == callee && !d.is_extern)
                        .filter(|d| self.is_managed_ty(&d.ret_ty))
                        .map(|d| self.c_type(&d.ret_ty));
                    match dropped {
                        Some(ct) => tdef.push_str(&format!("    {ct}_dec({call});\n")),
                        None => tdef.push_str(&format!("    {call};\n")),
                    }
                }
                let owned_args: Vec<Option<String>> = args
                    .iter()
                    .map(|a| {
                        let ty = self.type_info.expr_types.get(&a.span)?;
                        self.is_managed_ty(ty).then(|| self.c_type(ty))
                    })
                    .collect();
                for (i, ct) in owned_args.iter().enumerate() {
                    if let Some(ct) = ct {
                        tdef.push_str(&format!("    {ct}_dec(__a->a{i});\n"));
                    }
                }
                if pqc_wipes_args {
                    tdef.push_str("    isurus_secret_barrier(__a, sizeof(*__a));\n    isurus_zeroize(__a, sizeof(*__a));\n");
                }
                tdef.push_str("    free(__a);\n    return NULL;\n}\n\n");
                self.trampolines.push_str(&tdef);

                // Emit heap-allocated args and isurus_scope_spawn call
                // Temporaries inside argument expressions die after the spawn call. Top-level managed
                // arguments are not registered: the trampoline already owns and releases them.
                self.begin_temp_drops();
                let mut prelude = String::new();
                let mut eval_args = Vec::new();
                for (a, owned) in args.iter().zip(&owned_args) {
                    let val = self.emit_expr(a, f, indent, &mut prelude);
                    // The spawner may reassign its variable while the thread runs.
                    eval_args.push(match owned {
                        Some(ct) if self.borrows(&a.kind) => format!("{ct}_inc({val})"),
                        _ => val,
                    });
                }
                self.out.push_str(&prelude);
                let ap = self.fresh_tmp("sarg");
                self.out.push_str(&format!(
                    "{}{}* {} = ({}*)malloc(sizeof({}));\n",
                    pad, arg_struct, ap, arg_struct, arg_struct
                ));
                self.out.push_str(&format!("{}if (!{}) isurus_oom();\n", pad, ap));
                for (i, val) in eval_args.iter().enumerate() {
                    self.out.push_str(&format!("{}{}->a{} = {};\n", pad, ap, i, val));
                }
                self.out.push_str(&format!(
                    "{}isurus_scope_spawn(&{}, {}, {});\n",
                    pad, scope_var, tid, ap
                ));
                self.end_temp_drops(indent);
            }
            Stmt::Continue { .. } => {
                if let Some(&depth) = self.loop_rc_depths.last() {
                    self.emit_dec_to_depth(depth, indent);
                }
                self.out.push_str(&format!("{}continue;\n", pad));
            }
            Stmt::Break { .. } => {
                if let Some(&depth) = self.loop_rc_depths.last() {
                    self.emit_dec_to_depth(depth, indent);
                }
                self.out.push_str(&format!("{}break;\n", pad));
            }
            Stmt::Return { value, .. } => match value {
                Some(expr) => {
                    let mut prelude = String::new();
                    self.begin_temp_drops();
                    self.mark_returned_payloads(expr);
                    let outer_moved = std::mem::take(&mut self.moved_locals);
                    let raw_val_c = self.emit_expr(expr, f, indent, &mut prelude);
                    self.moved_locals = outer_moved;
                    self.out.push_str(&prelude);
                    let mut moved_vars = Vec::new();
                    Self::collect_returned_vars(expr, &mut moved_vars);
                    let in_rc_scope = |v: &str| {
                        self.rc_scopes
                            .iter()
                            .any(|sc| sc.iter().any(|(vn, _)| vn == v))
                    };
                    let ret_is_managed = self.is_managed_ty(&f.ret_ty);
                    let ret_src_ty = self.type_info.expr_types.get(&expr.span).cloned();
                    let val_c = if let (Type::DynTrait(tr_name), Some(src_ty)) = (&f.ret_ty, &ret_src_ty) {
                        if *src_ty != f.ret_ty {
                            let src_m = src_ty.c_mangled();
                            let src_c = self.c_type(src_ty);
                            // If src is a local var in rc_scopes, Stmt::Return keeps it alive in moved_vars
                            // only if collect_returned_vars caught it; to be 100% leak- and UAF-safe,
                            // inc borrowed/in-scope managed values so emit_dec_all_scopes can dec the local cleanly.
                            let need_inc = self.is_managed_ty(src_ty)
                                && match &expr.kind {
                                    ExprKind::Ident(v) => !moved_vars.iter().any(|mv| mv == v) || !in_rc_scope(v) || self.is_borrowed_binding(v),
                                    ExprKind::FieldAccess { .. } | ExprKind::Index { .. } => true,
                                    _ => false,
                                };
                            let inner_arg = if need_inc {
                                format!("{src_c}_inc({raw_val_c})")
                            } else {
                                raw_val_c
                            };
                            format!("IsurusDyn_{tr_name}_from_{src_m}({inner_arg})")
                        } else {
                            match &expr.kind {
                                ExprKind::Ident(v)
                                    if ret_is_managed && (!in_rc_scope(v) || self.is_borrowed_binding(v)) =>
                                {
                                    let ct = self.c_type(&f.ret_ty);
                                    format!("{}_inc({})", ct, raw_val_c)
                                }
                                ExprKind::FieldAccess { .. } | ExprKind::Index { .. } if ret_is_managed => {
                                    let ct = self.c_type(&f.ret_ty);
                                    format!("{}_inc({})", ct, raw_val_c)
                                }
                                _ => raw_val_c,
                            }
                        }
                    } else { match &expr.kind {
                        ExprKind::Ident(v)
                            if ret_is_managed && (!in_rc_scope(v) || self.is_borrowed_binding(v)) =>
                        {
                            let ct = self.c_type(&f.ret_ty);
                            format!("{}_inc({})", ct, raw_val_c)
                        }
                        ExprKind::FieldAccess { .. } | ExprKind::Index { .. } if ret_is_managed => {
                            let ct = self.c_type(&f.ret_ty);
                            format!("{}_inc({})", ct, raw_val_c)
                        }
                        ExprKind::Call { callee, .. }
                            if ret_is_managed
                                && matches!(callee.as_str(), "trust" | "declassify" | "settle") =>
                        {
                            let ct = self.c_type(&f.ret_ty);
                            format!("{}_inc({})", ct, raw_val_c)
                        }
                        ExprKind::MethodCall { .. }
                            if ret_is_managed && self.borrows(&expr.kind) =>
                        {
                            let ct = self.c_type(&f.ret_ty);
                            format!("{}_inc({})", ct, raw_val_c)
                        }
                        ExprKind::Try(inner)
                            if ret_is_managed && self.borrows(&inner.kind) =>
                        {
                            let ct = self.c_type(&f.ret_ty);
                            format!("{}_inc({})", ct, raw_val_c)
                        }
                        _ => raw_val_c,
                    } };
                    let rt = if f.name == "main" {
                        "int".to_string()
                    } else {
                        self.c_type(&f.ret_ty)
                    };
                    self.out.push_str(&format!("{}{{\n", pad));
                    self.out
                        .push_str(&format!("{}    {} __isurus_ret = {};\n", pad, rt, val_c));
                    for post in &f.post {
                        self.out.push_str(&format!(
                            "{}    {} {} = __isurus_ret;\n",
                            pad, rt, post.result_name
                        ));
                        let mut post_pre = String::new();
                        let pcond = self.emit_expr(&post.expr, f, indent + 1, &mut post_pre);
                        self.out.push_str(&post_pre);
                        self.out.push_str(&format!(
                            "{}    if (!({})) {{ isurus_contract_fail(\"post\", \"{}\", \"{}\", {}); }}\n",
                            pad,
                            pcond,
                            c_escape(&f.name),
                            c_escape(&post.raw),
                            post.span.line
                        ));
                    }
                    self.end_temp_drops(indent + 1);
                    for entries in self.mock_stack.iter().rev() {
                        let rstr = Self::mock_restore_str(entries, &format!("{}    ", pad));
                        self.out.push_str(&rstr);
                    }
                    for (sv, _) in self.scope_stack.clone().into_iter().rev() {
                        self.out.push_str(&format!("{}    isurus_scope_join(&{});\n", pad, sv));
                    }
                    self.emit_dec_all_scopes(indent + 1, &moved_vars);
                    self.emit_mock_restores(&format!("{}    ", pad));
                    if self.fn_has_frame {
                        self.out.push_str(&format!("{}    isurus_frame_pop();\n", pad));
                    }
                    self.out.push_str(&format!("{}    return __isurus_ret;\n", pad));
                    self.out.push_str(&format!("{}}}\n", pad));
                }
                None => {
                    for entries in self.mock_stack.iter().rev() {
                        let rstr = Self::mock_restore_str(entries, &pad);
                        self.out.push_str(&rstr);
                    }
                    for (sv, _) in self.scope_stack.clone().into_iter().rev() {
                        self.out.push_str(&format!("{}isurus_scope_join(&{});\n", pad, sv));
                    }
                    self.emit_dec_all_scopes(indent, &[]);
                    self.emit_mock_restores(&pad);
                    if self.fn_has_frame {
                        self.out.push_str(&format!("{}isurus_frame_pop();\n", pad));
                    }
                    if f.name == "main" {
                        self.out.push_str(&format!("{}return 0;\n", pad));
                    } else {
                        self.out.push_str(&format!("{}return;\n", pad));
                    }
                }
            },
            Stmt::Expr { expr, .. } => {
                // Special case: v.push(x) mutates v in-place or COWs and updates variable v
                if let ExprKind::MethodCall {
                    receiver,
                    method,
                    args,
                } = &expr.kind
                {
                    let through_place = self.writes_through_index(receiver);
                    if method == "set" && !through_place {
                        let map_ty = self
                            .type_info
                            .expr_types
                            .get(&receiver.span)
                            .cloned()
                            .unwrap_or_else(|| Type::Map(Box::new(Type::Str), Box::new(Type::I64)));
                        if matches!(map_ty, Type::Map(_, _))
                            && matches!(
                                &receiver.kind,
                                ExprKind::Ident(_) | ExprKind::FieldAccess { .. }
                            )
                        {
                            let mc = self.c_type(&map_ty);
                            let mut prelude = String::new();
                            self.begin_temp_drops();
                            let lhs = match &receiver.kind {
                                ExprKind::Ident(mname) => mname.clone(),
                                ExprKind::FieldAccess { object, field } => {
                                    let obj_c = self.emit_expr(object, f, indent, &mut prelude);
                                    format!("({}).{}", obj_c, field)
                                }
                                _ => unreachable!(),
                            };
                            let k_c = self.emit_expr(&args[0], f, indent, &mut prelude);
                            let v_c = self.emit_expr(&args[1], f, indent, &mut prelude);
                            let k_ty = self.type_info.expr_types.get(&args[0].span).cloned();
                            let v_ty = self.type_info.expr_types.get(&args[1].span).cloned();
                            let k_dec = k_ty
                                .filter(|t| {
                                    self.is_managed_ty(t)
                                        && !self.borrows(&args[0].kind)
                                        && !self.is_immortal_str_expr(&args[0].kind)
                                })
                                .map(|t| (self.fresh_tmp("mkey"), self.c_type(&t)));
                            let v_dec = v_ty
                                .filter(|t| {
                                    self.is_managed_ty(t)
                                        && !self.borrows(&args[1].kind)
                                        && !self.is_immortal_str_expr(&args[1].kind)
                                })
                                .map(|t| (self.fresh_tmp("mval"), self.c_type(&t)));
                            let k_arg = if let Some((ref tmp, ref ct)) = k_dec {
                                prelude.push_str(&format!("{}{} {} = {};\n", pad, ct, tmp, k_c));
                                tmp.clone()
                            } else {
                                k_c
                            };
                            let v_arg = if let Some((ref tmp, ref ct)) = v_dec {
                                prelude.push_str(&format!("{}{} {} = {};\n", pad, ct, tmp, v_c));
                                tmp.clone()
                            } else {
                                v_c
                            };
                            self.out.push_str(&prelude);
                            self.out.push_str(&format!(
                                "{}{} = {}_set({}, {}, {});\n",
                                pad, lhs, mc, lhs, k_arg, v_arg
                            ));
                            if let Some((tmp, ct)) = k_dec {
                                self.out.push_str(&format!("{}{}_dec({});\n", pad, ct, tmp));
                            }
                            if let Some((tmp, ct)) = v_dec {
                                self.out.push_str(&format!("{}{}_dec({});\n", pad, ct, tmp));
                            }
                            self.end_temp_drops(indent);
                            return;
                        }
                    }
                    if method == "push" && !through_place {
                        if matches!(
                            &receiver.kind,
                            ExprKind::Ident(_) | ExprKind::FieldAccess { .. }
                        ) {
                            let vec_ty = self
                                .type_info
                                .expr_types
                                .get(&receiver.span)
                                .cloned()
                                .unwrap_or_else(|| Type::Vec(Box::new(Type::I64)));
                            let vc = self.c_type(&vec_ty);
                            let mut prelude = String::new();
                            self.begin_temp_drops();
                            let lhs = match &receiver.kind {
                                ExprKind::Ident(vname) => vname.clone(),
                                ExprKind::FieldAccess { object, field } => {
                                    let obj_c = self.emit_expr(object, f, indent, &mut prelude);
                                    format!("({}).{}", obj_c, field)
                                }
                                _ => unreachable!(),
                            };
                            let arg_c = self.emit_expr(&args[0], f, indent, &mut prelude);
                            let arg_ty_opt = self.type_info.expr_types.get(&args[0].span).cloned();
                            let dyn_elem_tr = match &vec_ty {
                                Type::Vec(elem) => match elem.as_ref() {
                                    Type::DynTrait(tr) => Some(tr.clone()),
                                    _ => None,
                                },
                                _ => None,
                            };
                            let (elem_arg, a_dec) = if let (Some(tr_name), Some(src_ty)) = (&dyn_elem_tr, &arg_ty_opt) {
                                if !matches!(src_ty, Type::DynTrait(_)) {
                                    let src_m = src_ty.c_mangled();
                                    let src_c = self.c_type(src_ty);
                                    let inner_arg = if self.is_managed_ty(src_ty) && self.borrows(&args[0].kind) {
                                        format!("{src_c}_inc({arg_c})")
                                    } else {
                                        arg_c
                                    };
                                    let tmp = self.fresh_tmp("vdyn");
                                    let dyn_ct = format!("IsurusDyn_{tr_name}");
                                    prelude.push_str(&format!(
                                        "{}{} {} = IsurusDyn_{}_from_{}({});\n",
                                        pad, dyn_ct, tmp, tr_name, src_m, inner_arg
                                    ));
                                    (tmp.clone(), Some((tmp, dyn_ct)))
                                } else {
                                    (arg_c, None)
                                }
                            } else {
                                let d = arg_ty_opt
                                    .filter(|t| {
                                        self.is_managed_ty(t)
                                            && !self.borrows(&args[0].kind)
                                            && !self.is_immortal_str_expr(&args[0].kind)
                                    })
                                    .map(|t| (self.fresh_tmp("varg"), self.c_type(&t)));
                                if let Some((ref tmp, ref ct)) = d {
                                    prelude.push_str(&format!("{}{} {} = {};\n", pad, ct, tmp, arg_c));
                                    (tmp.clone(), d)
                                } else {
                                    (arg_c, None)
                                }
                            };
                            self.out.push_str(&prelude);
                            self.out.push_str(&format!(
                                "{}{} = {}_push({}, {});\n",
                                pad, lhs, vc, lhs, elem_arg
                            ));
                            if let Some((tmp, ct)) = a_dec {
                                self.out.push_str(&format!("{}{}_dec({});\n", pad, ct, tmp));
                            }
                            self.end_temp_drops(indent);
                            return;
                        }
                    }
                }
                if let ExprKind::Call { callee, args } = &expr.kind {
                    if callee == "print" && args.len() == 1 {
                        let arg = &args[0];
                        let is_owned_str = self
                            .type_info
                            .expr_types
                            .get(&arg.span)
                            .is_some_and(|t| *t == Type::Str)
                            && !self.borrows(&arg.kind)
                            && !self.is_immortal_str_expr(&arg.kind);
                        if is_owned_str {
                            let mut prelude = String::new();
                            self.begin_temp_drops();
                            let arg_c = self.emit_expr(arg, f, indent, &mut prelude);
                            let tmp = self.fresh_tmp("ptmp");
                            self.out.push_str(&prelude);
                            self.out.push_str(&format!(
                                "{}{{ isurus_str {} = {}; isurus_print({}); isurus_str_dec({}); }}\n",
                                pad, tmp, arg_c, tmp, tmp
                            ));
                            self.end_temp_drops(indent);
                            return;
                        }
                    }
                }
                let mut prelude = String::new();
                self.begin_temp_drops();
                let expr_c = self.emit_expr(expr, f, indent, &mut prelude);
                self.out.push_str(&prelude);
                // `v.remove(i)` as a statement still owns what it took out.
                let removed_ty = match &expr.kind {
                    ExprKind::MethodCall { receiver, method, .. }
                        if method == "remove"
                            && matches!(self.type_info.expr_types.get(&receiver.span), Some(Type::Vec(_)))
                            && !self
                                .type_info
                                .resolved_methods
                                .contains_key(&(f.name.clone(), expr.span)) =>
                    {
                        self.type_info.expr_types.get(&expr.span).cloned()
                    }
                    _ => None,
                };
                if let Some(ty) = removed_ty {
                    if self.is_managed_ty(&ty) {
                        let ct = self.c_type(&ty);
                        self.out.push_str(&format!("{pad}{ct}_dec({expr_c});\n"));
                    } else {
                        self.out.push_str(&format!("{pad}(void){expr_c};\n"));
                    }
                    self.end_temp_drops(indent);
                    return;
                }
                let is_discarded_owned_str = self
                    .type_info
                    .expr_types
                    .get(&expr.span)
                    .is_some_and(|t| *t == Type::Str)
                    && !self.borrows(&expr.kind)
                    && !self.is_immortal_str_expr(&expr.kind);
                if is_discarded_owned_str {
                    let tmp = self.fresh_tmp("dtmp");
                    self.out.push_str(&format!(
                        "{}{{ isurus_str {} = {}; isurus_str_dec({}); }}\n",
                        pad, tmp, expr_c, tmp
                    ));
                } else if let Some(ct) = self.discarded_call_owner(expr, f) {
                    // `f()?` or `pg_exec(...)` as a statement still owns the value.
                    self.out.push_str(&format!("{pad}{ct}_dec({expr_c});\n"));
                } else if matches!(expr.kind, ExprKind::Try(_)) {
                    self.out.push_str(&format!("{pad}(void){expr_c};\n"));
                } else {
                    self.out.push_str(&format!("{}{};\n", pad, expr_c));
                }
                self.end_temp_drops(indent);
            }
        }
    }

    fn emit_pattern_check(
        &self,
        pat: &Pattern,
        scrut_ty: &Type,
        val: &str,
        conds: &mut Vec<String>,
        binds: &mut Vec<String>,
    ) {
        match pat {
            Pattern::Wildcard => {}
            Pattern::Bind(name) => {
                binds.push(format!("{} {} = {};", self.c_type(scrut_ty), name, val));
            }
            Pattern::Int(n) => {
                let lit = match scrut_ty {
                    Type::U8 => format!("((uint8_t){})", n),
                    Type::U32 => format!("((uint32_t){}U)", n),
                    Type::U64 => format!("((uint64_t){}ULL)", n),
                    _ if *n == i64::MIN => "((int64_t)(-9223372036854775807LL - 1))".to_string(),
                    _ => format!("((int64_t){}LL)", n),
                };
                conds.push(format!("{} == {}", val, lit));
            }
            Pattern::Str(s) => {
                let esc = c_escape(s);
                conds.push(format!("isurus_str_eq({}, \"{}\")", val, esc));
            }
            Pattern::OptSome(binding) => {
                conds.push(format!("{}.is_some", val));
                if let (Some(bname), Type::Opt(inner)) = (binding, scrut_ty) {
                    binds.push(format!(
                        "{} {} = {}.value;",
                        self.c_type(inner),
                        bname,
                        val
                    ));
                }
            }
            Pattern::OptSomeNested(inner_pat) => {
                conds.push(format!("{}.is_some", val));
                if let Type::Opt(inner_ty) = scrut_ty {
                    let sub_val = format!("({}.value)", val);
                    self.emit_pattern_check(inner_pat, inner_ty, &sub_val, conds, binds);
                }
            }
            Pattern::OptNone => {
                conds.push(format!("!{}.is_some", val));
            }
            Pattern::ResOk(binding) => {
                conds.push(format!("{}.is_ok", val));
                if let (Some(bname), Type::Res(ok_ty, _)) = (binding, scrut_ty) {
                    binds.push(format!(
                        "{} {} = {}.data.ok;",
                        self.c_type(ok_ty),
                        bname,
                        val
                    ));
                }
            }
            Pattern::ResOkNested(inner_pat) => {
                conds.push(format!("{}.is_ok", val));
                if let Type::Res(ok_ty, _) = scrut_ty {
                    let sub_val = format!("({}.data.ok)", val);
                    self.emit_pattern_check(inner_pat, ok_ty, &sub_val, conds, binds);
                }
            }
            Pattern::ResErr(binding) => {
                conds.push(format!("!{}.is_ok", val));
                if let (Some(bname), Type::Res(_, err_ty)) = (binding, scrut_ty) {
                    binds.push(format!(
                        "{} {} = {}.data.err;",
                        self.c_type(err_ty),
                        bname,
                        val
                    ));
                }
            }
            Pattern::ResErrNested(inner_pat) => {
                conds.push(format!("!{}.is_ok", val));
                if let Type::Res(_, err_ty) = scrut_ty {
                    let sub_val = format!("({}.data.err)", val);
                    self.emit_pattern_check(inner_pat, err_ty, &sub_val, conds, binds);
                }
            }
            Pattern::EnumVariant {
                enum_name,
                variant,
                binding,
                ..
            } => {
                conds.push(format!("{}.tag == ISURUS_TAG_{}_{}", val, enum_name, variant));
                if let Some(bname) = binding {
                    let pty = self
                        .enums
                        .get(enum_name)
                        .and_then(|e| e.variants.iter().find(|v| v.name == *variant))
                        .and_then(|v| v.payload.as_ref());
                    if let Some(t) = pty {
                        let slot = format!("{val}.data.{variant}");
                        binds.push(format!(
                            "{} {} = {};",
                            self.c_type(t),
                            bname,
                            self.slot_get(enum_name, false, t, &slot)
                        ));
                    }
                }
            }
            Pattern::EnumVariantNested {
                enum_name,
                variant,
                inner,
                ..
            } => {
                conds.push(format!("{}.tag == ISURUS_TAG_{}_{}", val, enum_name, variant));
                let pty = self
                    .enums
                    .get(enum_name)
                    .and_then(|e| e.variants.iter().find(|v| v.name == *variant))
                    .and_then(|v| v.payload.as_ref());
                if let Some(t) = pty {
                    let slot = format!("({}.data.{})", val, variant);
                    let sub_val = self.slot_get(enum_name, false, t, &slot);
                    self.emit_pattern_check(inner, t, &sub_val, conds, binds);
                }
            }
            Pattern::Struct { name, fields } => {
                if let Some(sdecl) = self.structs.get(name) {
                    for (fname, fpat) in fields {
                        if let Some(fdecl) = sdecl.fields.iter().find(|f| f.name == *fname) {
                            let slot = format!("({}.{})", val, fname);
                            let sub_val = self.slot_get(name, true, &fdecl.ty, &slot);
                            self.emit_pattern_check(fpat, &fdecl.ty, &sub_val, conds, binds);
                        }
                    }
                }
            }
            Pattern::Or(pats) => {
                let mut alt_conds = Vec::new();
                for (idx, p) in pats.iter().enumerate() {
                    let mut sc = Vec::new();
                    let mut sb = Vec::new();
                    self.emit_pattern_check(p, scrut_ty, val, &mut sc, &mut sb);
                    if idx == 0 {
                        binds.extend(sb);
                    }
                    let c = if sc.is_empty() {
                        "1".to_string()
                    } else {
                        sc.join(" && ")
                    };
                    alt_conds.push(format!("({})", c));
                }
                if !alt_conds.is_empty() {
                    conds.push(format!("({})", alt_conds.join(" || ")));
                }
            }
        }
    }

    fn emit_fstr(
        &mut self,
        parts: &[FStrPart],
        f: &FnDecl,
        indent: usize,
        prelude: &mut String,
    ) -> String {
        let pad = "    ".repeat(indent);
        let sb = self.fresh_tmp("sb");
        prelude.push_str(&format!("{pad}isurus_strbuf {sb} = isurus_strbuf_new();\n"));
        for part in parts {
            match part {
                FStrPart::Literal(s) => {
                    if !s.is_empty() {
                        let esc = c_escape(s);
                        let len = s.len();
                        prelude.push_str(&format!(
                            "{pad}if (isurus_strbuf_push(&{sb}, \"{esc}\", {len}u) != 0) isurus_oom();\n"
                        ));
                    }
                }
                FStrPart::Expr(e) => {
                    let raw_c = self.emit_expr(e, f, indent, prelude);
                    let val_c = self.maybe_materialize_temp(e, raw_c, indent, prelude);
                    let ty = self.type_info.expr_types.get(&e.span).cloned();
                    match ty {
                        Some(Type::Str) => {
                            prelude.push_str(&format!(
                                "{pad}if (isurus_strbuf_push_cstr(&{sb}, {val_c}) != 0) isurus_oom();\n"
                            ));
                        }
                        Some(Type::I64) => {
                            prelude.push_str(&format!(
                                "{pad}if (isurus_strbuf_push_i64(&{sb}, {val_c}) != 0) isurus_oom();\n"
                            ));
                        }
                        Some(Type::U8) | Some(Type::U32) | Some(Type::U64) => {
                            let tmp = self.fresh_tmp("fstr_u");
                            prelude.push_str(&format!(
                                "{pad}{{ char {tmp}[32]; int {tmp}_n = snprintf({tmp}, sizeof({tmp}), \"%llu\", (unsigned long long)({val_c})); if ({tmp}_n > 0 && isurus_strbuf_push(&{sb}, {tmp}, (size_t){tmp}_n) != 0) isurus_oom(); }}\n"
                            ));
                        }
                        Some(Type::F32) | Some(Type::F64) => {
                            let tmp = self.fresh_tmp("fstr_f");
                            prelude.push_str(&format!(
                                "{pad}{{ char {tmp}[64]; int {tmp}_n = snprintf({tmp}, sizeof({tmp}), \"%.17g\", (double)({val_c})); if ({tmp}_n > 0 && isurus_strbuf_push(&{sb}, {tmp}, (size_t){tmp}_n) != 0) isurus_oom(); }}\n"
                            ));
                        }
                        Some(Type::Bool) => {
                            prelude.push_str(&format!(
                                "{pad}if (isurus_strbuf_push_cstr(&{sb}, ({val_c}) ? \"true\" : \"false\") != 0) isurus_oom();\n"
                            ));
                        }
                        _ => {
                            prelude.push_str(&format!(
                                "{pad}if (isurus_strbuf_push_i64(&{sb}, (int64_t)({val_c})) != 0) isurus_oom();\n"
                            ));
                        }
                    }
                }
            }
        }
        let out = self.fresh_tmp("fstr");
        prelude.push_str(&format!(
            "{pad}isurus_str {out} = isurus_strbuf_finish_own(&{sb});\n{pad}isurus_strbuf_free(&{sb});\n"
        ));
        out
    }

    fn emit_expr(
        &mut self,
        expr: &Expr,
        f: &FnDecl,
        indent: usize,
        prelude: &mut String,
    ) -> String {
        let pad = "    ".repeat(indent);
        match &expr.kind {
            ExprKind::Int(n) => {
                match self.type_info.expr_types.get(&expr.span) {
                    Some(Type::U8) => format!("((uint8_t){})", n),
                    Some(Type::U32) => format!("((uint32_t){}U)", n),
                    Some(Type::U64) => format!("((uint64_t){}ULL)", n),
                    _ => format!("((int64_t){}LL)", n),
                }
            }
            ExprKind::UInt(n) => {
                match self.type_info.expr_types.get(&expr.span) {
                    Some(Type::U8) => format!("((uint8_t){}ULL)", n),
                    Some(Type::U32) => format!("((uint32_t){}ULL)", n),
                    Some(Type::I64) => format!("((int64_t){}LL)", n),
                    _ => format!("((uint64_t){}ULL)", n),
                }
            }
            ExprKind::Float(f) => match self.type_info.expr_types.get(&expr.span) {
                Some(Type::F32) => format!("((float)({f}f))"),
                _ => format!("((double){})", f),
            },
            ExprKind::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            ExprKind::Str(s) => format!("\"{}\"", c_escape(s)),
            ExprKind::FStr(parts) => {
                if parts.is_empty() {
                    "\"\"".to_string()
                } else if parts.len() == 1 {
                    if let FStrPart::Literal(s) = &parts[0] {
                        format!("\"{}\"", c_escape(s))
                    } else {
                        self.emit_fstr(parts, f, indent, prelude)
                    }
                } else {
                    self.emit_fstr(parts, f, indent, prelude)
                }
            }
            ExprKind::Ident(s) => {
                if let Some(builtin) = self.pqc_builtin(s, f) {
                    let wname = format!("isurus_fnwrap_{s}");
                    if self.fn_wrappers.insert(s.clone()) {
                        let c_ret = self.c_type(&builtin.ret);
                        let mut ps = vec!["void* __env".to_string()];
                        let mut call_args = Vec::new();
                        for (i, pr_ty) in builtin.params.iter().enumerate() {
                            ps.push(format!("{} __a{}", self.c_type(pr_ty), i));
                            call_args.push(format!("__a{}", i));
                        }
                        let body_line = if builtin.ret == Type::Unit {
                            format!("    isurus_{s}({});\n", call_args.join(", "))
                        } else {
                            format!("    return isurus_{s}({});\n", call_args.join(", "))
                        };
                        self.trampolines.push_str(&format!(
                            "static {c_ret} {wname}({}) {{\n    (void)__env;\n{body_line}}}\n\n",
                            ps.join(", ")
                        ));
                    }
                    let fn_ty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .unwrap_or_else(|| {
                            Type::Fn(
                                builtin.params.clone(),
                                Box::new(builtin.ret.clone()),
                                Vec::new(),
                            )
                        });
                    let fn_ct = self.c_type(&fn_ty);
                    format!("(({fn_ct}){{ .fn = {wname}, .env = NULL }})")
                } else if !self.fn_locals.contains(s)
                    && !f.params.iter().any(|p| p.name == *s)
                    // A local that shadows a function name is not a function reference.
                    && !self.type_info.expr_types.get(&expr.span).is_some_and(|t| !matches!(t, Type::Fn(..)))
                    && self.module.functions.iter().any(|fun| fun.name == *s)
                {
                    let target_fn = self.module.functions.iter().find(|fun| fun.name == *s).unwrap().clone();
                    let wname = format!("isurus_fnwrap_{s}");
                    if self.fn_wrappers.insert(s.clone()) {
                        let c_ret = self.c_type(&target_fn.ret_ty);
                        let mut ps = vec!["void* __env".to_string()];
                        let mut call_args = Vec::new();
                        for (i, pr) in target_fn.params.iter().enumerate() {
                            ps.push(format!("{} __a{}", self.c_type(&pr.ty), i));
                            call_args.push(format!("__a{}", i));
                        }
                        let real_callee = if target_fn.is_extern {
                            crate::loader::extern_link_name(s).to_string()
                        } else {
                            format!("isurus_fn_{s}")
                        };
                        let body_line = if target_fn.ret_ty == Type::Unit {
                            format!("    {real_callee}({});\n", call_args.join(", "))
                        } else {
                            format!("    return {real_callee}({});\n", call_args.join(", "))
                        };
                        self.trampolines.push_str(&format!(
                            "static {c_ret} {wname}({}) {{\n    (void)__env;\n{body_line}}}\n\n",
                            ps.join(", ")
                        ));
                    }
                    let fn_ty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .unwrap_or_else(|| {
                            Type::Fn(
                                target_fn.params.iter().map(|p| p.ty.clone()).collect(),
                                Box::new(target_fn.ret_ty.clone()),
                                target_fn.uses.clone(),
                            )
                        });
                    let fn_ct = self.c_type(&fn_ty);
                    format!("(({fn_ct}){{ .fn = {wname}, .env = NULL }})")
                } else {
                    s.clone()
                }
            }
            ExprKind::Cast { expr: inner, target_ty } => {
                let inner_c = self.emit_expr(inner, f, indent, prelude);
                format!("(({})({}))", self.c_type(target_ty), inner_c)
            }
            ExprKind::Unary { op, expr: inner } => {
                let inner_c = self.emit_expr(inner, f, indent, prelude);
                if *op == UnaryOp::Neg
                    && matches!(self.type_info.expr_types.get(&inner.span), Some(Type::I64))
                {
                    if self.range_plan.can_elide_overflow(expr.span) {
                        return format!("(-({}))", inner_c);
                    }
                    return format!("isurus_i64_neg({})", inner_c);
                }
                if *op == UnaryOp::BitNot {
                    return match self.type_info.expr_types.get(&inner.span) {
                        Some(Type::U8) => format!("((uint8_t)(~({})))", inner_c),
                        Some(Type::U32) => format!("((uint32_t)(~({})))", inner_c),
                        Some(Type::U64) => format!("((uint64_t)(~({})))", inner_c),
                        _ => format!("(~({}))", inner_c),
                    };
                }
                let sym = match op {
                    UnaryOp::Neg => "-",
                    UnaryOp::Not => "!",
                    UnaryOp::BitNot => "~",
                };
                format!("({}{})", sym, inner_c)
            }
            ExprKind::Binary { op, left, right } if matches!(op, BinOp::And | BinOp::Or) => {
                self.emit_short_circuit(*op, left, right, f, indent, prelude)
            }
            ExprKind::Binary { op, left, right } => {
                let lc = self.emit_expr(left, f, indent, prelude);
                let rc = self.emit_expr(right, f, indent, prelude);
                let lt = self.type_info.expr_types.get(&left.span).cloned();
                if let Some(lty) = lt.as_ref() {
                    let int_tag = match lty {
                        Type::I64 => Some("i64"),
                        Type::U8 => Some("u8"),
                        Type::U32 => Some("u32"),
                        Type::U64 => Some("u64"),
                        _ => None,
                    };
                    if let Some(tag) = int_tag {
                        let helper = match op {
                            BinOp::Add => Some("add"),
                            BinOp::Sub => Some("sub"),
                            BinOp::Mul => Some("mul"),
                            BinOp::Div => Some("div"),
                            BinOp::Mod => Some("mod"),
                            _ => None,
                        };
                        if let Some(h) = helper {
                            if tag == "i64" && self.range_plan.can_elide_overflow(expr.span) {
                                return format!("({} {} {})", lc, op.symbol(), rc);
                            }
                            return format!("isurus_{}_{}({}, {})", tag, h, lc, rc);
                        }
                        if matches!(op, BinOp::Shl | BinOp::Shr) {
                            let shift = if *op == BinOp::Shl { "shl" } else { "shr" };
                            return format!("isurus_{tag}_{shift}({lc}, {})", self.emit_bit_count(right, &rc));
                        }
                    }
                }
                if let Some(ty @ (Type::Bytes(_) | Type::Secret(_))) = lt.as_ref() {
                    if matches!(op, BinOp::Eq | BinOp::Ne) {
                        let lc = self.maybe_materialize_temp(left, lc, indent, prelude);
                        let rc = self.maybe_materialize_temp(right, rc, indent, prelude);
                        let negate = if *op == BinOp::Ne { "!" } else { "" };
                        return format!("({negate}{}_eq({lc}, {rc}))", self.c_type(ty));
                    }
                }
                if matches!(lt.as_ref(), Some(Type::Str)) && matches!(op, BinOp::Eq | BinOp::Ne) {
                    let lc = self.maybe_materialize_temp(left, lc, indent, prelude);
                    let rc = self.maybe_materialize_temp(right, rc, indent, prelude);
                    if *op == BinOp::Eq {
                        return format!("(strcmp({}, {}) == 0)", lc, rc);
                    } else {
                        return format!("(strcmp({}, {}) != 0)", lc, rc);
                    }
                }
                format!("({} {} {})", lc, op.symbol(), rc)
            }
            ExprKind::Call { callee, args } => {
                match callee.as_str() {
                    "ptr_null" | "mut_ptr_null" => return "NULL".to_string(),
                    "ptr_is_null" if args.len() == 1 => {
                        let a0 = self.emit_expr(&args[0], f, indent, prelude);
                        return format!("(({}) == NULL)", a0);
                    }
                    "ptr_addr" if args.len() == 1 => {
                        let a0 = self.emit_expr(&args[0], f, indent, prelude);
                        return format!("((uint64_t)(uintptr_t)({}))", a0);
                    }
                    "cstr_from_str" if args.len() == 1 => {
                        let a0 = self.emit_expr(&args[0], f, indent, prelude);
                        return format!("((const char*)({}))", a0);
                    }
                    "str_from_cstr" if args.len() == 1 => {
                        let a0 = self.emit_expr(&args[0], f, indent, prelude);
                        return format!("isurus_str_concat(\"\", ({}) ? (const char*)({}) : \"\")", a0, a0);
                    }
                    "cstr_len" if args.len() == 1 => {
                        self.emits_ffi_runtime = true;
                        let a0 = self.emit_expr(&args[0], f, indent, prelude);
                        return format!("((uint64_t)isurus_cstr_len_bounded((const char*)({}), (size_t)16777216u))", a0);
                    }
                    "ffi_errno" if args.is_empty() => {
                        self.emits_ffi_runtime = true;
                        return "((int64_t)isurus_ffi_errno_get())".to_string();
                    }
                    "ffi_sizeof" if args.len() == 1 => {
                        if let Some(ty) = self.type_info.expr_types.get(&args[0].span).cloned() {
                            return format!("((uint64_t)sizeof({}))", self.c_type(&ty));
                        }
                        let a0 = self.emit_expr(&args[0], f, indent, prelude);
                        return format!("((uint64_t)sizeof({}))", a0);
                    }
                    "ffi_alignof" if args.len() == 1 => {
                        if let Some(ty) = self.type_info.expr_types.get(&args[0].span).cloned() {
                            let ct = self.c_type(&ty);
                            return format!("((uint64_t)offsetof(struct {{ char _c; {} _v; }}, _v))", ct);
                        }
                        return "((uint64_t)sizeof(void*))".to_string();
                    }
                    "addr_of" | "mut_addr_of" if args.len() == 1 => {
                        let a0 = self.emit_expr(&args[0], f, indent, prelude);
                        return format!("(&({}))", a0);
                    }
                    _ => {}
                }
                let builds_wrapper = matches!(
                    callee.as_str(),
                    "uncertain" | "secret" | "untrusted" | "canary"
                );
                let callee_param_ty_fn = |idx: usize| -> Option<Type> {
                    self.module
                        .functions
                        .iter()
                        .find(|fd| fd.name == *callee)
                        .and_then(|fd| fd.params.get(idx))
                        .map(|p| p.ty.clone())
                };
                let mut ac = Vec::new();
                for (arg_idx, a) in args.iter().enumerate() {
                    let raw = self.emit_expr(a, f, indent, prelude);
                    let _is_borrowed_arg = self.perceus.is_param_borrowed(callee, arg_idx);
                    let arg_c = if let (Some(Type::DynTrait(tr_name)), Some(src_ty)) =
                        (callee_param_ty_fn(arg_idx), self.type_info.expr_types.get(&a.span).cloned())
                    {
                        if !matches!(src_ty, Type::DynTrait(_)) {
                            let src_m = src_ty.c_mangled();
                            let src_c = self.c_type(&src_ty);
                            let inner_arg = if self.is_managed_ty(&src_ty) && self.borrows(&a.kind) {
                                format!("{src_c}_inc({raw})")
                            } else {
                                raw
                            };
                            let tmp = self.fresh_tmp("cdyn");
                            let dyn_ct = format!("IsurusDyn_{tr_name}");
                            let pad = "    ".repeat(indent);
                            prelude.push_str(&format!(
                                "{pad}{dyn_ct} {tmp} = IsurusDyn_{tr_name}_from_{src_m}({inner_arg});\n"
                            ));
                            if let Some(top) = self.temp_drops.last_mut() {
                                top.push((tmp.clone(), dyn_ct));
                            }
                            tmp
                        } else {
                            self.maybe_materialize_temp(a, raw, indent, prelude)
                        }
                    } else if builds_wrapper {
                        match self.type_info.expr_types.get(&a.span).cloned() {
                            Some(ty) if self.payload_needs_retain(a, &ty) => {
                                format!("{}_inc({})", self.c_type(&ty), raw)
                            }
                            _ => raw,
                        }
                    } else {
                        self.maybe_materialize_temp(a, raw, indent, prelude)
                    };
                    ac.push(arg_c);
                }
                if self.pqc_builtin(callee, f).is_some() {
                    return format!("isurus_{callee}({})", ac.join(", "));
                }
                if callee == "pg_text" && self.is_pg_builtin(callee, f) {
                    let tainted = args
                        .first()
                        .and_then(|a| self.type_info.expr_types.get(&a.span))
                        .is_some_and(|t| matches!(t, Type::Untrusted(_)));
                    let value = if tainted { format!("({}).value", ac[0]) } else { ac[0].clone() };
                    return format!("isurus_stdlib_pg_text({value})");
                }
                let is_intrinsic = matches!(
                    callee.as_str(),
                    "bytes_zero"
                        | "csprng_bytes"
                        | "rotl"
                        | "rotr"
                        | "secret"
                        | "declassify"
                        | "untrusted"
                        | "trust"
                        | "canary"
                        | "uncertain"
                        | "confidence_of"
                        | "settle"
                        | "ct_eq"
                        | "crypto_blake2b"
                        | "crypto_blake2b_keyed"
                        | "crypto_bytes_to_hex"
                        | "hmac_sha256"
                        | "hmac_sha256_b64url"
                        | "hmac_sha256_verify_b64url"
                        | "base64url_encode"
                        | "base64url_decode"
                        | "ed25519_verify_b64url"
                        | "crypto_aead_encrypt"
                        | "crypto_aead_decrypt"
                        | "crypto_kdf"
                        | "crypto_argon2id"
                        | "honey_encrypt"
                        | "honey_decrypt"
                        | "ai_infer"
                        | "tcp_read_timeout"
                        | "tcp_write_all_timeout"
                        | "time_parse_iso8601"
                        | "json_parse_i64"
                        | "hwkey_open"
                        | "hwkey_sign"
                        | "hwkey_pubkey"
                        | "ai_infer_retry"
                        | "pqc_kem_decap"
                        | "chan_new"
                        | "chan_send"
                        | "chan_try_send"
                        | "chan_send_timeout"
                        | "chan_send_cancel"
                        | "chan_recv"
                        | "chan_try_recv"
                        | "chan_recv_timeout"
                        | "chan_recv_cancel"
                        | "chan_close"
                        | "chan_len"
                        | "mono_now_ms"
                        | "mono_now_ns"
                        | "cancel_new"
                        | "cancel_trigger"
                        | "cancel_is_cancelled"
                        | "cancel_remaining_ms"
                        | "cancel_free"
                        | "timer_new"
                        | "timer_schedule"
                        | "timer_cancel"
                        | "timer_next_timeout_ms"
                        | "timer_pop_expired"
                        | "timer_close"
                )
                    && !self.module.functions.iter().any(|fun| fun.name == *callee);
                if is_intrinsic && callee == "chan_new" {
                    let ch_ty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .unwrap_or_else(|| Type::Chan(Box::new(Type::I64)));
                    let c_ty = self.c_type(&ch_ty);
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("1");
                    return format!("{c_ty}_new({a0})");
                }
                if is_intrinsic
                    && matches!(
                        callee.as_str(),
                        "chan_send" | "chan_try_send" | "chan_send_timeout" | "chan_send_cancel"
                    )
                {
                    let ch_ty = args
                        .first()
                        .and_then(|a| self.type_info.expr_types.get(&a.span))
                        .cloned()
                        .unwrap_or_else(|| Type::Chan(Box::new(Type::I64)));
                    let c_ty = self.c_type(&ch_ty);
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("NULL");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("0");
                    return match callee.as_str() {
                        "chan_send" => format!("{c_ty}_send({a0}, {a1})"),
                        "chan_try_send" => format!("{c_ty}_try_send({a0}, {a1})"),
                        "chan_send_timeout" => format!("{c_ty}_send_timeout({a0}, {a1}, {a2})"),
                        _ => format!(
                            "{c_ty}_send_cancel({a0}, {a1}, (isurus_cancel_t*)(intptr_t)({a2}))"
                        ),
                    };
                }
                if is_intrinsic
                    && matches!(
                        callee.as_str(),
                        "chan_recv"
                            | "chan_try_recv"
                            | "chan_recv_timeout"
                            | "chan_recv_cancel"
                            | "chan_close"
                            | "chan_len"
                    )
                {
                    let ch_ty = args
                        .first()
                        .and_then(|a| self.type_info.expr_types.get(&a.span))
                        .cloned()
                        .unwrap_or_else(|| Type::Chan(Box::new(Type::I64)));
                    let c_ty = self.c_type(&ch_ty);
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("NULL");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    return match callee.as_str() {
                        "chan_recv" => format!("{c_ty}_recv({a0})"),
                        "chan_try_recv" => format!("{c_ty}_try_recv({a0})"),
                        "chan_recv_timeout" => format!("{c_ty}_recv_timeout({a0}, {a1})"),
                        "chan_recv_cancel" => format!(
                            "{c_ty}_recv_cancel({a0}, (isurus_cancel_t*)(intptr_t)({a1}))"
                        ),
                        "chan_close" => format!("{c_ty}_close({a0})"),
                        _ => format!("{c_ty}_len({a0})"),
                    };
                }
                if is_intrinsic && callee == "mono_now_ms" {
                    return "isurus_mono_now_ms()".to_string();
                }
                if is_intrinsic && callee == "mono_now_ns" {
                    return "isurus_mono_now_ns()".to_string();
                }
                if is_intrinsic && callee == "cancel_new" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("((int64_t)(intptr_t)isurus_cancel_new({a0}))");
                }
                if is_intrinsic && callee == "cancel_trigger" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("isurus_cancel_trigger((isurus_cancel_t*)(intptr_t)({a0}))");
                }
                if is_intrinsic && callee == "cancel_is_cancelled" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("(isurus_cancel_is_cancelled((const isurus_cancel_t*)(intptr_t)({a0})) != 0)");
                }
                if is_intrinsic && callee == "cancel_remaining_ms" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("isurus_cancel_remaining_ms((const isurus_cancel_t*)(intptr_t)({a0}))");
                }
                if is_intrinsic && callee == "cancel_free" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("isurus_cancel_free((isurus_cancel_t*)(intptr_t)({a0}))");
                }
                if is_intrinsic && callee == "timer_new" {
                    return "((int64_t)(intptr_t)isurus_timer_new())".to_string();
                }
                if is_intrinsic && callee == "timer_schedule" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    return format!("isurus_timer_schedule((isurus_timer_t*)(intptr_t)({a0}), {a1})");
                }
                if is_intrinsic && callee == "timer_cancel" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    return format!("isurus_timer_cancel((isurus_timer_t*)(intptr_t)({a0}), {a1})");
                }
                if is_intrinsic && callee == "timer_next_timeout_ms" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("-1");
                    return format!("isurus_timer_next_timeout_ms((isurus_timer_t*)(intptr_t)({a0}), {a1})");
                }
                if is_intrinsic && callee == "timer_pop_expired" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("isurus_timer_pop_expired((isurus_timer_t*)(intptr_t)({a0}))");
                }
                if is_intrinsic && callee == "timer_close" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("isurus_timer_close((isurus_timer_t*)(intptr_t)({a0}))");
                }
                if is_intrinsic && callee == "crypto_blake2b" {
                    let pad = "    ".repeat(indent);
                    let tmp = self.fresh_tmp("b2b");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!(
                        "{pad}isurus_bytes_32 {tmp}; isurus_blake2b_256({tmp}.data, (const uint8_t*)({a0} ? {a0} : \"\"), strlen({a0} ? {a0} : \"\"), NULL, 0U);\n"
                    ));
                    return tmp;
                }
                if is_intrinsic && callee == "crypto_blake2b_keyed" {
                    let pad = "    ".repeat(indent);
                    let tmp = self.fresh_tmp("b2bk");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!(
                        "{pad}isurus_bytes_32 {tmp}; isurus_blake2b_256({tmp}.data, (const uint8_t*)({a1} ? {a1} : \"\"), strlen({a1} ? {a1} : \"\"), ({a0}).value.data, 32U);\n"
                    ));
                    return tmp;
                }
                if is_intrinsic && callee == "crypto_bytes_to_hex" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("isurus_str_own((char*)isurus_bytes_to_hex(({a0}).data, 32U))");
                }
                if is_intrinsic && (callee == "hmac_sha256" || callee == "hmac_sha256_b64url") {
                    let pad = "    ".repeat(indent);
                    let tmp = self.fresh_tmp("hmac");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    let key = format!("(({a0}).value ? ({a0}).value : \"\")");
                    let mac = format!("{tmp}_mac");
                    if callee == "hmac_sha256" {
                        prelude.push_str(&format!(
                            "{pad}isurus_bytes_32 {tmp}; isurus_hmac_sha256((const uint8_t*){key}, strlen({key}), (const uint8_t*)({a1} ? {a1} : \"\"), strlen({a1} ? {a1} : \"\"), {tmp}.data);\n"
                        ));
                        return tmp;
                    }
                    prelude.push_str(&format!(
                        "{pad}uint8_t {mac}[32]; isurus_hmac_sha256((const uint8_t*){key}, strlen({key}), (const uint8_t*)({a1} ? {a1} : \"\"), strlen({a1} ? {a1} : \"\"), {mac});\n{pad}isurus_str {tmp} = isurus_str_own(isurus_base64url_bytes({mac}, 32U));\n"
                    ));
                    return tmp;
                }
                if is_intrinsic && callee == "base64url_encode" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    return format!(
                        "isurus_str_own(isurus_base64url_bytes((const uint8_t*)({a0} ? {a0} : \"\"), strlen({a0} ? {a0} : \"\")))"
                    );
                }
                if is_intrinsic && callee == "base64url_decode" {
                    let pad = "    ".repeat(indent);
                    let tmp = self.fresh_tmp("b64d");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!(
                        "{pad}isurus_opt_str {tmp};\n{pad}{{\n\
                         {pad}    size_t {tmp}_in = ({a0} ? strlen({a0}) : 0U);\n\
                         {pad}    size_t {tmp}_cap = {tmp}_in / 4U * 3U + 3U;\n\
                         {pad}    uint8_t* {tmp}_buf = (uint8_t*)malloc({tmp}_cap + 1U);\n\
                         {pad}    size_t {tmp}_len = 0U;\n\
                         {pad}    if (!{tmp}_buf) {{ isurus_oom(); }}\n\
                         {pad}    if (isurus_base64url_decode({a0} ? {a0} : \"\", {tmp}_in, {tmp}_buf, {tmp}_cap, &{tmp}_len) == 0 && memchr({tmp}_buf, 0, {tmp}_len) == NULL) {{\n\
                         {pad}        {tmp}_buf[{tmp}_len] = '\\0';\n\
                         {pad}        {tmp} = isurus_opt_str_some(isurus_str_own((char*){tmp}_buf));\n\
                         {pad}    }} else {{\n\
                         {pad}        free({tmp}_buf);\n\
                         {pad}        {tmp} = isurus_opt_str_none();\n\
                         {pad}    }}\n\
                         {pad}}}\n"
                    ));
                    return tmp;
                }
                if is_intrinsic && callee == "hmac_sha256_verify_b64url" {
                    let pad = "    ".repeat(indent);
                    let tmp = self.fresh_tmp("hmacv");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("\"\"");
                    let key = format!("(({a0}).value ? ({a0}).value : \"\")");
                    prelude.push_str(&format!(
                        "{pad}bool {tmp};\n{pad}{{\n\
                         {pad}    uint8_t {tmp}_sig[64];\n\
                         {pad}    size_t {tmp}_sig_len = 0U;\n\
                         {pad}    if (isurus_base64url_decode({a2} ? {a2} : \"\", {a2} ? strlen({a2}) : 0U, {tmp}_sig, 32U, &{tmp}_sig_len) == 0 && {tmp}_sig_len == 32U) {{\n\
                         {pad}        uint8_t {tmp}_mac[32];\n\
                         {pad}        isurus_hmac_sha256((const uint8_t*){key}, strlen({key}), (const uint8_t*)({a1} ? {a1} : \"\"), strlen({a1} ? {a1} : \"\"), {tmp}_mac);\n\
                         {pad}        {tmp} = isurus_ct_eq_mem({tmp}_mac, {tmp}_sig, 32U);\n\
                         {pad}        isurus_zeroize({tmp}_mac, sizeof({tmp}_mac));\n\
                         {pad}    }} else {{\n\
                         {pad}        {tmp} = false;\n\
                         {pad}    }}\n\
                         {pad}}}\n"
                    ));
                    return tmp;
                }
                if is_intrinsic && callee == "ed25519_verify_b64url" {
                    let pad = "    ".repeat(indent);
                    let tmp = self.fresh_tmp("edv");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("\"\"");
                    self.emits_ed25519 = true;
                    prelude.push_str(&format!(
                        "{pad}bool {tmp};\n{pad}{{\n\
                         {pad}    uint8_t {tmp}_pk[32];\n\
                         {pad}    uint8_t {tmp}_sig[64];\n\
                         {pad}    size_t {tmp}_pk_len = 0U;\n\
                         {pad}    size_t {tmp}_sig_len = 0U;\n\
                         {pad}    if (isurus_base64url_decode({a0} ? {a0} : \"\", {a0} ? strlen({a0}) : 0U, {tmp}_pk, 32U, &{tmp}_pk_len) == 0 && {tmp}_pk_len == 32U\n\
                         {pad}        && isurus_base64url_decode({a2} ? {a2} : \"\", {a2} ? strlen({a2}) : 0U, {tmp}_sig, 64U, &{tmp}_sig_len) == 0 && {tmp}_sig_len == 64U) {{\n\
                         {pad}        {tmp} = (isurus_ed25519_verify({tmp}_sig, {tmp}_pk, (const uint8_t*)({a1} ? {a1} : \"\"), strlen({a1} ? {a1} : \"\")) == 0);\n\
                         {pad}    }} else {{\n\
                         {pad}        {tmp} = false;\n\
                         {pad}    }}\n\
                         {pad}}}\n"
                    ));
                    return tmp;
                }
                if is_intrinsic && (callee == "crypto_aead_encrypt" || callee == "honey_encrypt") {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("\"\"");
                    return format!("isurus_str_own((char*)isurus_crypto_aead_encrypt_raw(({a0}).value.data, ({a1}).data, {a2}))");
                }
                if is_intrinsic && callee == "crypto_aead_decrypt" {
                    let pad = "    ".repeat(indent);
                    let raw_tmp = self.fresh_tmp("aead_pt");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!(
                        "{pad}char* {raw_tmp} = isurus_crypto_aead_decrypt_raw(({a0}).value.data, ({a1}).data, {a2});\n"
                    ));
                    return format!(
                        "({raw_tmp} ? isurus_res_str_str_ok({raw_tmp}) : isurus_res_str_str_err(\"authentication failed\"))"
                    );
                }
                if is_intrinsic && callee == "crypto_argon2id" {
                    self.emits_argon2 = true;
                    let pad = "    ".repeat(indent);
                    let tmp = self.fresh_tmp("argon2");
                    prelude.push_str(&format!(
                        "{pad}isurus_secret_bytes_32 {tmp}; isurus_argon2id_raw({tmp}.value.data, ({}).value, ({}).data, {}, {});\n",
                        ac[0], ac[1], ac[2], ac[3]
                    ));
                    return tmp;
                }
                if is_intrinsic && callee == "crypto_kdf" {
                    let pad = "    ".repeat(indent);
                    let tmp = self.fresh_tmp("kdf");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("1");
                    prelude.push_str(&format!(
                        "{pad}isurus_secret_bytes_32 {tmp}; isurus_crypto_kdf_raw({tmp}.value.data, ({a0}).value, ({a1}).data, {a2});\n"
                    ));
                    return tmp;
                }
                if is_intrinsic && callee == "pqc_kem_decap" {
                    let pad = "    ".repeat(indent);
                    let ss_tmp = self.fresh_tmp("pqc_ss");
                    let ok_tmp = self.fresh_tmp("pqc_ok");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!(
                        "{pad}isurus_secret_bytes_32 {ss_tmp}; memset(&{ss_tmp}, 0, sizeof({ss_tmp}));\n"
                    ));
                    prelude.push_str(&format!(
                        "{pad}bool {ok_tmp} = isurus_pqc_kem_decap_raw({ss_tmp}.value.data, {a0}, {a1});\n"
                    ));
                    return format!(
                        "({ok_tmp} ? isurus_res_secret_bytes_32_str_ok({ss_tmp}) : isurus_res_secret_bytes_32_str_err(\"invalid ciphertext\"))"
                    );
                }
                if is_intrinsic && callee == "honey_decrypt" {
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("\"\"");
                    let a3 = ac.get(3).map(|s| s.as_str()).unwrap_or("\"isurus_canary_\"");
                    return format!("isurus_honey_decrypt_raw(({a0}).value.data, ({a1}).data, {a2}, {a3})");
                }
                if is_intrinsic && callee == "tcp_read_timeout" {
                    let pad = "    ".repeat(indent);
                    let raw_tmp = self.fresh_tmp("tcp_r");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("-1");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("0");
                    prelude.push_str(&format!("{pad}char* {raw_tmp} = isurus_raw_tcp_read_timeout({a0}, {a1}, {a2});\n"));
                    return format!(
                        "({raw_tmp} ? isurus_res_untrusted_str_str_ok(((isurus_untrusted_str){{ .value = {raw_tmp} }})) : isurus_res_untrusted_str_str_err(\"tcp_read_timeout failed\"))"
                    );
                }
                if is_intrinsic && callee == "json_parse_i64" {
                    let pad = "    ".repeat(indent);
                    let ok_tmp = self.fresh_tmp("ji_ok");
                    let val_tmp = self.fresh_tmp("ji_val");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!("{pad}int64_t {val_tmp} = 0;\n"));
                    prelude.push_str(&format!("{pad}int {ok_tmp} = isurus_raw_json_parse_i64({a0}, &{val_tmp});\n"));
                    return format!(
                        "({ok_tmp} ? isurus_res_i64_str_ok({val_tmp}) : isurus_res_i64_str_err(\"invalid JSON integer\"))"
                    );
                }
                if is_intrinsic && callee == "hwkey_open" {
                    let pad = "    ".repeat(indent);
                    let ok_tmp = self.fresh_tmp("hk_ok");
                    let val_tmp = self.fresh_tmp("hk_val");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!("{pad}int64_t {val_tmp} = -1;
"));
                    prelude.push_str(&format!("{pad}int {ok_tmp} = isurus_raw_hwkey_open({a0}, &{val_tmp});
"));
                    return format!(
                        "({ok_tmp} ? isurus_res_i64_str_ok({val_tmp}) : isurus_res_i64_str_err(isurus_hwkey_last_error()))"
                    );
                }
                if is_intrinsic && callee == "hwkey_sign" {
                    let pad = "    ".repeat(indent);
                    let raw_tmp = self.fresh_tmp("hk_sig");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!("{pad}char* {raw_tmp} = isurus_raw_hwkey_sign({a0}, {a1});
"));
                    return format!(
                        "({raw_tmp} ? isurus_res_str_str_ok({raw_tmp}) : isurus_res_str_str_err(isurus_hwkey_last_error()))"
                    );
                }
                if is_intrinsic && callee == "hwkey_pubkey" {
                    let pad = "    ".repeat(indent);
                    let raw_tmp = self.fresh_tmp("hk_pub");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    prelude.push_str(&format!("{pad}char* {raw_tmp} = isurus_raw_hwkey_pubkey({a0});
"));
                    return format!(
                        "({raw_tmp} ? isurus_res_str_str_ok({raw_tmp}) : isurus_res_str_str_err(isurus_hwkey_last_error()))"
                    );
                }
                if is_intrinsic && callee == "time_parse_iso8601" {
                    let pad = "    ".repeat(indent);
                    let ok_tmp = self.fresh_tmp("tp_ok");
                    let val_tmp = self.fresh_tmp("tp_val");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!("{pad}int64_t {val_tmp} = 0;\n"));
                    prelude.push_str(&format!("{pad}int {ok_tmp} = isurus_raw_time_parse_iso8601({a0}, &{val_tmp});\n"));
                    return format!(
                        "({ok_tmp} ? isurus_res_i64_str_ok({val_tmp}) : isurus_res_i64_str_err(\"invalid ISO-8601 timestamp\"))"
                    );
                }
                if is_intrinsic && callee == "tcp_write_all_timeout" {
                    let pad = "    ".repeat(indent);
                    let raw_tmp = self.fresh_tmp("tcp_w");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("-1");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("0");
                    prelude.push_str(&format!("{pad}int64_t {raw_tmp} = isurus_raw_tcp_write_all_timeout({a0}, {a1}, {a2});\n"));
                    return format!(
                        "({raw_tmp} >= 0 ? isurus_res_i64_str_ok({raw_tmp}) : isurus_res_i64_str_err(\"tcp_write_all_timeout failed\"))"
                    );
                }
                if is_intrinsic && callee == "ai_infer" {
                    let pad = "    ".repeat(indent);
                    let raw_tmp = self.fresh_tmp("ai_res");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    prelude.push_str(&format!("{pad}char* {raw_tmp} = isurus_raw_ai_infer({a0}, {a1});\n"));
                    return format!(
                        "({raw_tmp} ? isurus_res_untrusted_str_str_ok(((isurus_untrusted_str){{ .value = {raw_tmp} }})) : isurus_res_untrusted_str_str_err(\"ai_infer failed or denied by policy\"))"
                    );
                }
                if is_intrinsic && callee == "ai_infer_retry" {
                    let pad = "    ".repeat(indent);
                    let raw_tmp = self.fresh_tmp("ai_res");
                    let a0 = ac.first().map(|s| s.as_str()).unwrap_or("\"\"");
                    let a1 = ac.get(1).map(|s| s.as_str()).unwrap_or("\"\"");
                    let a2 = ac.get(2).map(|s| s.as_str()).unwrap_or("\"\"");
                    let a3 = ac.get(3).map(|s| s.as_str()).unwrap_or("1");
                    prelude.push_str(&format!("{pad}char* {raw_tmp} = isurus_raw_ai_infer_retry({a0}, {a1}, {a2}, {a3});\n"));
                    return format!(
                        "({raw_tmp} ? isurus_res_untrusted_str_str_ok(((isurus_untrusted_str){{ .value = {raw_tmp} }})) : isurus_res_untrusted_str_str_err(\"ai_infer_retry failed\"))"
                    );
                }
                if is_intrinsic && callee == "canary" {
                    let cty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .expect("checked canary type");
                    let cc = self.c_type(&cty);
                    let arg0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("(({cc}){{ .value = ({arg0}) }})");
                }
                if is_intrinsic && callee == "uncertain" {
                    let uty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .expect("checked uncertain type");
                    let uc = self.c_type(&uty);
                    let arg0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let arg1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0.0");
                    return format!("(({uc}){{ .value = ({arg0}), .confidence = (double)({arg1}) }})");
                }
                if is_intrinsic && callee == "confidence_of" {
                    let arg0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("(({arg0}).confidence)");
                }
                if is_intrinsic && callee == "settle" {
                    let pad = "    ".repeat(indent);
                    let opt_ty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .expect("checked settle opt type");
                    let opt_c = self.c_type(&opt_ty);
                    let arg0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let arg1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0.0");
                    let utmp = self.fresh_tmp("unc");
                    let uty = args
                        .first()
                        .and_then(|a| self.type_info.expr_types.get(&a.span))
                        .cloned()
                        .unwrap_or(Type::Uncertain(Box::new(Type::Str)));
                    let uc = self.c_type(&uty);
                    prelude.push_str(&format!("{pad}{uc} {utmp} = {arg0};\n"));
                    return format!(
                        "(({utmp}).confidence >= (double)({arg1}) ? {opt_c}_some(({utmp}).value) : {opt_c}_none())"
                    );
                }
                if is_intrinsic && callee == "untrusted" {
                    let uty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .expect("checked untrusted type");
                    let uc = self.c_type(&uty);
                    let arg0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("(({uc}){{ .value = ({arg0}) }})");
                }
                if is_intrinsic && callee == "trust" {
                    let arg0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("(({arg0}).value)");
                }
                if is_intrinsic && callee == "secret" {
                    let sty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .expect("checked secret type");
                    let sc = self.c_type(&sty);
                    let arg0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("(({sc}){{ .value = ({arg0}) }})");
                }
                if is_intrinsic && callee == "declassify" {
                    let arg0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    return format!("(({arg0}).value)");
                }
                if is_intrinsic && callee == "ct_eq" {
                    let pad = "    ".repeat(indent);
                    let aty = self.type_info.expr_types.get(&args[0].span).cloned().unwrap_or(Type::I64);
                    let arg0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                    let arg1 = ac.get(1).map(|s| s.as_str()).unwrap_or("0");
                    return match aty {
                        Type::Str => format!("isurus_ct_eq_str({arg0}, {arg1})"),
                        Type::Bytes(_) | Type::Secret(_) => format!("{}_eq({arg0}, {arg1})", self.c_type(&aty)),
                        _ => {
                            let ct = self.c_type(&aty);
                            let t1 = self.fresh_tmp("ct");
                            let t2 = self.fresh_tmp("ct");
                            prelude.push_str(&format!("{pad}{ct} {t1} = {arg0}; {ct} {t2} = {arg1};\n"));
                            format!("isurus_ct_eq_mem(&{t1}, &{t2}, sizeof({t1}))")
                        }
                    };
                }
                if is_intrinsic && callee == "csprng_bytes" {
                    let pad = "    ".repeat(indent);
                    let bty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .expect("checked csprng_bytes type");
                    let bct = self.c_type(&bty);
                    let tmp = self.fresh_tmp("rng");
                    prelude.push_str(&format!("{pad}{bct} {tmp}; isurus_csprng_fill({tmp}.data, sizeof({tmp}.data));\n"));
                    return tmp;
                }
                if is_intrinsic && callee == "bytes_zero" {
                    let bty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .expect("checked bytes_zero type");
                    return format!("(({}){{0}})", self.c_type(&bty));
                }
                if matches!(callee.as_str(), "tensor_zeros" | "tensor_fill" | "tensor_from_vec")
                    && !self.module.functions.iter().any(|fun| fun.name == *callee)
                {
                    let tty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .expect("checked tensor constructor type");
                    let tc = self.c_type(&tty);
                    return match callee.as_str() {
                        "tensor_zeros" => format!("{tc}_zeros()"),
                        "tensor_fill" => {
                            let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                            format!("{tc}_fill({a0})")
                        }
                        _ => {
                            let a0 = ac.first().map(|s| s.as_str()).unwrap_or("0");
                            format!("{tc}_from_vec({a0})")
                        }
                    };
                }
                if is_intrinsic {
                    let rty = self
                        .type_info
                        .expr_types
                        .get(&expr.span)
                        .cloned()
                        .unwrap_or(Type::U64);
                    let tag = match rty {
                        Type::I64 => "i64",
                        Type::U8 => "u8",
                        Type::U32 => "u32",
                        _ => "u64",
                    };
                    let count = self.emit_bit_count(&args[1], &ac[1]);
                    return format!("isurus_{tag}_{callee}({}, {count})", ac[0]);
                }
                if callee == "str_len" && args.len() == 1 {
                    if let ExprKind::Ident(var) = &args[0].kind {
                        if let Some(tmp) = self.lookup_hoisted_str_len(var) {
                            return tmp.to_string();
                        }
                    }
                }
                let c_name = if self.mocked_ops.contains(callee.as_str()) {
                    format!("__isurus_call_{}", callee)
                } else {
                    match callee.as_str() {
                    "print" => "isurus_print".to_string(),
                    "print_i64" => "isurus_print_i64".to_string(),
                    "print_bool" => "isurus_print_bool".to_string(),
                    "print_f64" => "isurus_print_f64".to_string(),
                    "print_f32" => "isurus_print_f32".to_string(),
                    "i64_to_f64" => "isurus_i64_to_f64".to_string(),
                    "f64_to_i64" => "isurus_f64_to_i64".to_string(),
                    "f64_to_str" => "isurus_f64_to_str".to_string(),
                    "f64_abs" => "isurus_f64_abs".to_string(),
                    "i64_to_f32" => "isurus_i64_to_f32".to_string(),
                    "f32_to_i64" => "isurus_f32_to_i64".to_string(),
                    "f32_to_f64" => "isurus_f32_to_f64".to_string(),
                    "f64_to_f32" => "isurus_f64_to_f32".to_string(),
                    "f32_to_str" => "isurus_f32_to_str".to_string(),
                    "f32_abs" => "isurus_f32_abs".to_string(),
                    "rc_live" => "isurus_rc_live".to_string(),
                    "rc_reuses" => "isurus_rc_reuses".to_string(),
                    "str_rc_live" => "isurus_str_rc_live".to_string(),
                    "backtrace_capture" => "isurus_backtrace_capture".to_string(),
                    "backtrace_depth" => "isurus_backtrace_depth".to_string(),
                    "fs_read" => "isurus_stdlib_fs_read".to_string(),
                    "fs_write" => "isurus_stdlib_fs_write".to_string(),
                    "fs_exists" => "isurus_fs_exists".to_string(),
                    "fs_remove" => "isurus_stdlib_fs_remove".to_string(),
                    "fs_mkdir" => "isurus_stdlib_fs_mkdir".to_string(),
                    "fs_append" => "isurus_stdlib_fs_append".to_string(),
                    "fs_rename" => "isurus_stdlib_fs_rename".to_string(),
                    "fs_sync" => "isurus_stdlib_fs_sync".to_string(),
                    "fs_write_atomic" => "isurus_stdlib_fs_write_atomic".to_string(),
                    "fs_list_dir" => "isurus_stdlib_fs_list_dir".to_string(),
                    "env_get" => "isurus_stdlib_env_get".to_string(),
                    "args_len" => "isurus_args_len".to_string(),
                    "args_get" => "isurus_stdlib_args_get".to_string(),
                    "clock_now_ms" => "isurus_clock_now_ms".to_string(),
                    "sleep_ms" => "isurus_sleep_ms".to_string(),
                    "csprng_u64" => "isurus_csprng_u64".to_string(),
                    "pqc_kem_keygen" => "isurus_pqc_kem_keygen".to_string(),
                    "pqc_kem_encap" => "isurus_pqc_kem_encap".to_string(),
                    "pqc_sign" => "isurus_pqc_sign".to_string(),
                    "pqc_verify" => "isurus_pqc_verify".to_string(),
                    "pqc_mldsa_keygen" => {
                        self.emits_pqc_bridge_mldsa = true;
                        "isurus_pqc_mldsa_keygen".to_string()
                    }
                    "pqc_mldsa_sign" => {
                        self.emits_pqc_bridge_mldsa = true;
                        "isurus_pqc_mldsa_sign".to_string()
                    }
                    "pqc_mldsa_verify" => {
                        self.emits_pqc_bridge_mldsa = true;
                        "isurus_pqc_mldsa_verify".to_string()
                    }
                    "pqc_mlkem_keygen" => {
                        self.emits_pqc_bridge_mlkem = true;
                        "isurus_pqc_mlkem_keygen".to_string()
                    }
                    "pqc_mlkem_encap" => {
                        self.emits_pqc_bridge_mlkem = true;
                        "isurus_pqc_mlkem_encap".to_string()
                    }
                    "pqc_mlkem_decap" => {
                        self.emits_pqc_bridge_mlkem = true;
                        "isurus_pqc_mlkem_decap".to_string()
                    }
                    "pqc_xwing_keygen" => {
                        self.emits_pqc_bridge_xwing = true;
                        "isurus_pqc_xwing_keygen".to_string()
                    }
                    "pqc_xwing_encap" => {
                        self.emits_pqc_bridge_xwing = true;
                        "isurus_pqc_xwing_encap".to_string()
                    }
                    "pqc_xwing_decap" => {
                        self.emits_pqc_bridge_xwing = true;
                        "isurus_pqc_xwing_decap".to_string()
                    }
                    "proc_run" => "isurus_stdlib_proc_run".to_string(),
                    "proc_status" => "isurus_stdlib_proc_status".to_string(),
                    "http_get" => "isurus_stdlib_http_get".to_string(),
                    "http_post" => "isurus_stdlib_http_post".to_string(),
                    "pg_query" => {
                        self.emits_live_net = true;
                        "isurus_stdlib_pg_query".to_string()
                    }
                    name if self.is_pg_builtin(name, f) => format!("isurus_stdlib_{name}"),
                    "redis_cmd" => {
                        self.emits_live_net = true;
                        "isurus_stdlib_redis_cmd".to_string()
                    }
                    "http_live_request" => {
                        self.emits_live_net = true;
                        "isurus_stdlib_http_live_request".to_string()
                    }
                    "http_live_post_json" => {
                        self.emits_live_net = true;
                        "isurus_stdlib_http_live_post_json".to_string()
                    }
                    "httpd_listen" | "httpd_port" | "httpd_stop" | "httpd_serve"
                        if !self.module.functions.iter().any(|fun| fun.name == *callee) =>
                    {
                        self.emit_httpd_glue(callee);
                        format!("isurus_stdlib_{callee}")
                    }
                    "http_server_bind" => {
                        self.emits_http_server_live = true;
                        "isurus_stdlib_http_server_bind".to_string()
                    }
                    "http_server_port" => {
                        self.emits_http_server_live = true;
                        "isurus_stdlib_http_server_port".to_string()
                    }
                    "http_server_accept" => {
                        self.emits_http_server_live = true;
                        "isurus_stdlib_http_server_accept".to_string()
                    }
                    "http_server_respond" => {
                        self.emits_http_server_live = true;
                        "isurus_stdlib_http_server_respond".to_string()
                    }
                    "http_server_close" => {
                        self.emits_http_server_live = true;
                        "isurus_stdlib_http_server_close".to_string()
                    }
                    "cancel_token_new" => {
                        self.emits_structured_async = true;
                        "isurus_stdlib_cancel_token_new".to_string()
                    }
                    "cancel_token_child" => {
                        self.emits_structured_async = true;
                        "isurus_stdlib_cancel_token_child".to_string()
                    }
                    "cancel_token_cancel" => {
                        self.emits_structured_async = true;
                        "isurus_stdlib_cancel_token_cancel".to_string()
                    }
                    "cancel_token_is_cancelled" => {
                        self.emits_structured_async = true;
                        "isurus_stdlib_cancel_token_is_cancelled".to_string()
                    }
                    "cancel_token_close" => {
                        self.emits_structured_async = true;
                        "isurus_stdlib_cancel_token_close".to_string()
                    }
                    "async_sleep_ms" => {
                        self.emits_structured_async = true;
                        "isurus_stdlib_async_sleep_ms".to_string()
                    }
                    "async_chan_new" => {
                        self.emits_structured_async = true;
                        "isurus_stdlib_async_chan_new".to_string()
                    }
                    "async_chan_send" => {
                        self.emits_structured_async = true;
                        "isurus_stdlib_async_chan_send".to_string()
                    }
                    "async_chan_recv" => {
                        self.emits_structured_async = true;
                        "isurus_stdlib_async_chan_recv".to_string()
                    }
                    "async_chan_close" => {
                        self.emits_structured_async = true;
                        "isurus_stdlib_async_chan_close".to_string()
                    }
                    "async_chan_free" => {
                        self.emits_structured_async = true;
                        "isurus_stdlib_async_chan_free".to_string()
                    }
                    "async_timeout_task" => {
                        self.emits_async_runtime = true;
                        self.emits_structured_async = true;
                        "isurus_stdlib_async_timeout_task".to_string()
                    }
                    "async_race_2" => {
                        self.emits_async_runtime = true;
                        self.emits_structured_async = true;
                        "isurus_stdlib_async_race_2".to_string()
                    }
                    "reactor_server_new" => {
                        self.emits_c10k_net = true;
                        "isurus_stdlib_reactor_server_new".to_string()
                    }
                    "reactor_server_route" => {
                        self.emits_c10k_net = true;
                        "isurus_stdlib_reactor_server_route".to_string()
                    }
                    "reactor_server_start" => {
                        self.emits_c10k_net = true;
                        "isurus_stdlib_reactor_server_start".to_string()
                    }
                    "reactor_server_active_conns" => {
                        self.emits_c10k_net = true;
                        "isurus_stdlib_reactor_server_active_conns".to_string()
                    }
                    "reactor_server_total_reqs" => {
                        self.emits_c10k_net = true;
                        "isurus_stdlib_reactor_server_total_reqs".to_string()
                    }
                    "reactor_server_is_draining" => {
                        self.emits_c10k_net = true;
                        "isurus_stdlib_reactor_server_is_draining".to_string()
                    }
                    "reactor_server_drain" => {
                        self.emits_c10k_net = true;
                        "isurus_stdlib_reactor_server_drain".to_string()
                    }
                    "reactor_server_close" => {
                        self.emits_c10k_net = true;
                        "isurus_stdlib_reactor_server_close".to_string()
                    }
                    "reactor_backend_name" => {
                        self.emits_c10k_net = true;
                        "isurus_stdlib_reactor_backend_name".to_string()
                    }
                    "http_serve_once" => "isurus_stdlib_http_serve_once".to_string(),
                    "http_serve_n" => "isurus_stdlib_http_serve_n".to_string(),
                    "tcp_connect_timeout" => "isurus_tcp_connect_timeout".to_string(),
                    "hwkey_seal" => "isurus_stdlib_hwkey_seal".to_string(),
                    "hwkey_unseal" => "isurus_stdlib_hwkey_unseal".to_string(),
                    "assert" => "isurus_assert".to_string(),
                    "assert_eq" => "isurus_assert_eq".to_string(),
                    "assert_str_eq" => "isurus_assert_str_eq".to_string(),
                    "str_len" => "isurus_str_len".to_string(),
                    "str_concat" => "isurus_str_concat".to_string(),
                    "str_split" => "isurus_stdlib_str_split".to_string(),
                    "str_join" => "isurus_stdlib_str_join".to_string(),
                    "str_contains" => "isurus_str_contains".to_string(),
                    "str_trim" => "isurus_str_trim".to_string(),
                    "str_eq" => "isurus_str_eq".to_string(),
                    "str_starts_with" => "isurus_str_starts_with".to_string(),
                    "str_slice" => "isurus_str_slice".to_string(),
                    "str_replace" => "isurus_str_replace".to_string(),
                    "path_join" => "isurus_path_join".to_string(),
                    "stdin_read_line" => "isurus_stdlib_stdin_read_line".to_string(),
                    "i64_to_str" => "isurus_i64_to_str".to_string(),
                    "wrapping_add" => "isurus_i64_wrapping_add".to_string(),
                    "wrapping_sub" => "isurus_i64_wrapping_sub".to_string(),
                    "wrapping_mul" => "isurus_i64_wrapping_mul".to_string(),
                    "wrapping_neg" => "isurus_i64_wrapping_neg".to_string(),
                    "json_get" => "isurus_stdlib_json_get".to_string(),
                    "json_obj_get" => "isurus_stdlib_json_obj_get".to_string(),
                    "json_is_valid" => "isurus_raw_json_is_valid".to_string(),
                    "json_has_key" => "isurus_raw_json_has_key".to_string(),
                    "json_get_str" => "isurus_stdlib_json_get_str".to_string(),
                    "json_get_i64" => "isurus_stdlib_json_get_i64".to_string(),
                    "json_get_bool" => "isurus_stdlib_json_get_bool".to_string(),
                    "json_array_len" => "isurus_stdlib_json_array_len".to_string(),
                    "json_array_at" => "isurus_stdlib_json_array_at".to_string(),
                    "json_quote" => "isurus_raw_json_quote".to_string(),
                    "json_raw_field_raw" => "isurus_raw_json_field_raw".to_string(),
                    "json_raw_field_str" => "isurus_raw_json_field_str".to_string(),
                    "json_raw_field_i64" => "isurus_raw_json_field_i64".to_string(),
                    "json_raw_field_bool" => "isurus_raw_json_field_bool".to_string(),
                    "json_raw_object_1" => "isurus_raw_json_object_1".to_string(),
                    "json_raw_object_2" => "isurus_raw_json_object_2".to_string(),
                    "json_raw_object_3" => "isurus_raw_json_object_3".to_string(),
                    "json_encode_bool" => "isurus_raw_json_encode_bool".to_string(),
                    "json_array_build" => "isurus_stdlib_json_array_build".to_string(),
                    "json_object_build" => "isurus_stdlib_json_object_build".to_string(),
                    "strbuf_reset" => "isurus_strbuf_reset".to_string(),
                    "strbuf_reserve" => "isurus_strbuf_reserve".to_string(),
                    "strbuf_push_i64" => "isurus_strbuf_push_i64".to_string(),
                    "strbuf_push_json_str" => "isurus_strbuf_push_json_str".to_string(),
                    "strbuf_finish_own" => "isurus_strbuf_finish_own".to_string(),
                    "cli_flag" => "isurus_stdlib_cli_flag".to_string(),
                    "cli_has_flag" => "isurus_raw_cli_has_flag".to_string(),
                    "time_format_utc" => "isurus_raw_time_format_utc".to_string(),
                    "time_parse_utc" => "isurus_stdlib_time_parse_utc".to_string(),
                    "clock_now_s" => "isurus_clock_now_s".to_string(),
                    "clock_now_ns" => "isurus_clock_now_ns".to_string(),
                    "csv_parse_field" => "isurus_stdlib_csv_parse_field".to_string(),
                    "csv_escape_field" => "isurus_csv_escape_field".to_string(),
                    "csv_encode_field" => "isurus_stdlib_csv_encode_field".to_string(),
                    "csv_encode_row" => "isurus_stdlib_csv_encode_row".to_string(),
                    "toml_get" => "isurus_stdlib_toml_get".to_string(),
                    "toml_encode_str" => "isurus_toml_encode_str".to_string(),
                    "toml_encode_kv" => "isurus_stdlib_toml_encode_kv".to_string(),
                    "str_format_i64" => "isurus_str_format_i64".to_string(),
                    "time_format_tz" => "isurus_time_format_tz".to_string(),
                    "http_route_match" => "isurus_http_route_match".to_string(),
                    "http_route_param" => "isurus_stdlib_http_route_param".to_string(),
                    "ws_accept_key" => "isurus_ws_accept_key".to_string(),
                    "ws_encode_text_frame" => "isurus_ws_encode_text_frame".to_string(),
                    "ws_decode_frame" => "isurus_stdlib_ws_decode_frame".to_string(),
                    "tcp_listen_port" => "isurus_tcp_listen_port".to_string(),
                    "reactor_set_nonblock" => "isurus_reactor_set_nonblock".to_string(),
                    "reactor_accept_nb" => "isurus_reactor_accept_nb".to_string(),
                    "reactor_recv_nb" => "isurus_reactor_recv_nb".to_string(),
                    "reactor_recv_nb_status" => "isurus_reactor_recv_nb_status".to_string(),
                    "reactor_recv_last_status" => "isurus_reactor_recv_last_status".to_string(),
                    "reactor_send_nb" => "isurus_reactor_send_nb".to_string(),
                    "reactor_send_nb_off" => "isurus_reactor_send_nb_off".to_string(),
                    "http_parse_method" => "isurus_http_parse_method".to_string(),
                    "http_parse_path" => "isurus_http_parse_path".to_string(),
                    "http_parse_header" => "isurus_stdlib_http_parse_header".to_string(),
                    "http_status_reason" => "isurus_http_status_reason".to_string(),
                    "http_format_response" => "isurus_http_format_response".to_string(),
                    "http_format_response_ka" => "isurus_http_format_response_ka".to_string(),
                    "http_decode_chunked" => "isurus_stdlib_http_decode_chunked".to_string(),
                    "h2_is_preface" => "isurus_h2_is_preface_str".to_string(),
                    "h2_frame_type" => "isurus_h2_frame_type_hex".to_string(),
                    "ws_is_upgrade" => "isurus_ws_is_upgrade".to_string(),
                    "ws_upgrade_response" => "isurus_stdlib_ws_upgrade_response".to_string(),
                    "tarpit_new" => "isurus_tarpit_new".to_string(),
                    "tarpit_tick" => "isurus_tarpit_tick".to_string(),
                    "tarpit_close" => "isurus_tarpit_close".to_string(),
                    "stdout_write" => "isurus_stdout_write".to_string(),
                    "stdout_flush" => "isurus_stdout_flush".to_string(),
                    other => {
                        if self.fn_locals.contains(other) || f.params.iter().any(|p| p.name == other && matches!(p.ty, Type::Fn(_, _, _))) {
                            let mut fat_args = vec![format!("{other}.env")];
                            fat_args.extend(ac.iter().cloned());
                            return format!("{other}.fn({})", fat_args.join(", "));
                        } else {
                            self.emit_integer_builtin_name(other)
                        }
                    }
                    }
                };
                format!("{}({})", c_name, ac.join(", "))
            }
            ExprKind::StructLit { name, fields, .. } => {
                let mut inits = Vec::new();
                for (fname, fval) in fields {
                    let vc = self.emit_expr(fval, f, indent, prelude);
                    let fty = self
                        .structs
                        .get(name)
                        .and_then(|s| s.fields.iter().find(|sf| sf.name == *fname))
                        .map(|sf| sf.ty.clone())
                        .or_else(|| self.type_info.expr_types.get(&fval.span).cloned());
                    let init_c = match fty {
                        Some(ref t) if self.is_managed_ty(t) && self.borrows(&fval.kind) => {
                            let fct = self.c_type(t);
                            format!("{}_inc({})", fct, vc)
                        }
                        _ => vc,
                    };
                    let init_c = match self.field_ty(name, fname) {
                        Some(t) => self.slot_new(name, true, &t, init_c),
                        None => init_c,
                    };
                    inits.push(format!(".{} = {}", fname, init_c));
                }
                format!("((isurus_struct_{}){{ {} }})", name, inits.join(", "))
            }
            ExprKind::EnumLit {
                enum_name,
                variant,
                payload,
                ..
            } => match payload {
                Some(p) => {
                    let raw = self.emit_expr(p, f, indent, prelude);
                    let payload_ty = self.type_info.expr_types.get(&p.span).cloned();
                    let pc = match payload_ty {
                        Some(ty) if self.payload_needs_retain(p, &ty) => {
                            format!("{}_inc({})", self.c_type(&ty), raw)
                        }
                        _ => raw,
                    };
                    let declared = self
                        .enums
                        .get(enum_name)
                        .and_then(|e| e.variants.iter().find(|v| v.name == *variant))
                        .and_then(|v| v.payload.clone());
                    let pc = match declared {
                        Some(t) => self.slot_new(enum_name, false, &t, pc),
                        None => pc,
                    };
                    format!(
                        "((isurus_enum_{}){{ .tag = ISURUS_TAG_{}_{}, .data = {{ .{} = {} }} }})",
                        enum_name, enum_name, variant, variant, pc
                    )
                }
                None => format!(
                    "((isurus_enum_{}){{ .tag = ISURUS_TAG_{}_{} }})",
                    enum_name, enum_name, variant
                ),
            },
            ExprKind::FieldAccess { object, field } => {
                let oc = self.emit_expr(object, f, indent, prelude);
                let oc = self.maybe_materialize_temp(object, oc, indent, prelude);
                let slot = format!("({}).{}", oc, field);
                let owner = self
                    .type_info
                    .expr_types
                    .get(&object.span)
                    .and_then(Self::struct_name_of);
                match owner.and_then(|o| Some((self.field_ty(&o, field)?, o))) {
                    Some((ty, o)) => self.slot_get(&o, true, &ty, &slot),
                    None => slot,
                }
            }
            ExprKind::MethodCall {
                receiver,
                method,
                args,
            } => {
                let recv_ty = self
                    .type_info
                    .expr_types
                    .get(&receiver.span)
                    .cloned()
                    .unwrap_or(Type::I64);
                // --- Wave 15 Track 3: Zero-Allocation Lazy Iterator Fusion ---
                if matches!(&recv_ty, Type::Iter(_))
                    && matches!(
                        method.as_str(),
                        "collect" | "fold" | "sum" | "count" | "any" | "all" | "find"
                    )
                {
                    return self.emit_fused_iter_pipeline(
                        expr, receiver, method, args, f, indent, prelude,
                    );
                }
                if self.mutates_place(f, expr, receiver, method) {
                    return self.emit_place_mutation(receiver, method, args, f, indent, prelude);
                }
                if matches!(&recv_ty, Type::Vec(_))
                    && matches!(method.as_str(), "swap" | "sort" | "sort_by" | "insert" | "remove")
                    && !self
                        .type_info
                        .resolved_methods
                        .contains_key(&(f.name.clone(), expr.span))
                {
                    let mut indices = Vec::new();
                    self.emit_place_indices(receiver, f, indent, prelude, &mut indices);
                    let mut call_args = String::new();
                    // The comparator is made before the place is taken, so that
                    // anything it captures still shares the vector and forces a copy.
                    for a in args.iter().filter(|_| method == "sort_by") {
                        let cc = self.emit_expr(a, f, indent, prelude);
                        let fn_ct = self
                            .type_info
                            .expr_types
                            .get(&a.span)
                            .map(|t| self.c_type(t))
                            .unwrap_or_else(|| "void*".to_string());
                        let tmp = self.fresh_tmp("cmp");
                        prelude.push_str(&format!("{pad}{fn_ct} {tmp} = {cc};\n"));
                        call_args.push_str(&format!(", {tmp}.env, {tmp}.fn"));
                        if !self.borrows(&a.kind) {
                            if let Some(top) = self.temp_drops.last_mut() {
                                top.push((tmp, fn_ct));
                            }
                        }
                    }
                    for a in args.iter().filter(|_| method == "swap") {
                        let ac = self.emit_expr(a, f, indent, prelude);
                        let tmp = self.fresh_tmp("swap_idx");
                        prelude.push_str(&format!("{pad}int64_t {tmp} = {ac};\n"));
                        call_args.push_str(&format!(", {tmp}"));
                    }
                    // Arguments are held in variables, so that they are read before
                    // the place is made writable.
                    for (i, a) in args.iter().enumerate() {
                        if method != "insert" && method != "remove" {
                            break;
                        }
                        let ac = self.emit_expr(a, f, indent, prelude);
                        let ct = match &recv_ty {
                            Type::Vec(elem) if i == 1 => self.c_type(elem),
                            _ => "int64_t".to_string(),
                        };
                        let mut ac = self.maybe_materialize_temp(a, ac, indent, prelude);
                        if i == 1 && self.type_graph.is_deep(&recv_ty) && self.borrows(&a.kind) {
                            let held = self.fresh_tmp("held");
                            prelude.push_str(&format!("{pad}{ct} {held} = {ct}_inc({ac});\n"));
                            if let Some(top) = self.temp_drops.last_mut() {
                                top.push((held.clone(), ct.clone()));
                            }
                            ac = held;
                        }
                        let tmp = self.fresh_tmp("edit_arg");
                        prelude.push_str(&format!("{pad}{ct} {tmp} = {ac};\n"));
                        call_args.push_str(&format!(", {tmp}"));
                    }
                    let place = self.emit_place(receiver, &mut indices.into_iter(), indent, prelude);
                    let call = format!("{}_{}(&({}){})", self.c_type(&recv_ty), method, place, call_args);
                    return match &recv_ty {
                        Type::Vec(elem) if method == "remove" => {
                            let ct = self.c_type(elem);
                            let tmp = self.fresh_tmp("removed");
                            prelude.push_str(&format!("{pad}{ct} {tmp} = {call};\n"));
                            tmp
                        }
                        _ => call,
                    };
                }
                let rc = self.emit_expr(receiver, f, indent, prelude);
                if matches!(recv_ty, Type::Vec(_)) && method == SLICE_METHOD {
                    let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                    let start = self.emit_expr(&args[0], f, indent, prelude);
                    let end = self.emit_expr(&args[1], f, indent, prelude);
                    let ct = self.c_type(&recv_ty);
                    let tmp = self.fresh_tmp("slice");
                    prelude.push_str(&format!("{pad}{ct} {tmp} = {ct}_slice({rc}, {start}, {end});\n"));
                    return tmp;
                }
                match (&recv_ty, method.as_str()) {
                    (Type::Tensor(_, dims), "rank") => format!("((void)({rc}), (int64_t){})", dims.len()),
                    (Type::Tensor(_, dims), "len") => {
                        let total: usize = dims.iter().product();
                        format!("((void)({rc}), (int64_t){total})")
                    }
                    (Type::Tensor(_, dims), "dim") => {
                        let rank = dims.len() as i64;
                        let axis_c = self.emit_expr(&args[0], f, indent, prelude);
                        let tmp = self.fresh_tmp("axis");
                        prelude.push_str(&format!(
                            "{pad}int64_t {tmp} = {axis_c}; if ({tmp} < 0 || {tmp} >= {rank}) isurus_tensor_axis_fail({tmp}, {rank});\n"
                        ));
                        let mut expr = "0".to_string();
                        for (i, d) in dims.iter().enumerate().rev() {
                            expr = format!("({tmp} == {i} ? (int64_t){d} : {expr})");
                        }
                        expr
                    }
                    (Type::Tensor(_, dims), "get") => {
                        let idxs: Vec<String> = args
                            .iter()
                            .map(|a| self.emit_expr(a, f, indent, prelude))
                            .collect();
                        let tc = self.c_type(&recv_ty);
                        if idxs.is_empty() {
                            let _ = dims;
                            format!("({tc}){rc}")
                        } else {
                            format!("{tc}_at({rc}, {})", idxs.join(", "))
                        }
                    }
                    (Type::Tensor(_, dims), "set") => {
                        let idxs: Vec<String> = args[..dims.len()]
                            .iter()
                            .map(|a| self.emit_expr(a, f, indent, prelude))
                            .collect();
                        let val_c = self.emit_expr(&args[dims.len()], f, indent, prelude);
                        let tc = self.c_type(&recv_ty);
                        if let ExprKind::Ident(vname) = &receiver.kind {
                            prelude.push_str(&format!(
                                "{pad}{tc}_set(&{vname}, {}, {val_c});\n",
                                idxs.join(", ")
                            ));
                        }
                        format!("((void)0)")
                    }
                    (Type::Tensor(_, _), "add") => {
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        format!("{}_add({rc}, {ac})", self.c_type(&recv_ty))
                    }
                    (Type::Tensor(_, _), "sub") => {
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        format!("{}_sub({rc}, {ac})", self.c_type(&recv_ty))
                    }
                    (Type::Tensor(_, _), "scale") => {
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        format!("{}_scale({rc}, {ac})", self.c_type(&recv_ty))
                    }
                    (Type::Tensor(_, _), "relu") => {
                        format!("{}_relu({rc})", self.c_type(&recv_ty))
                    }
                    (Type::Tensor(_, _), "sum") => {
                        format!("{}_sum({rc})", self.c_type(&recv_ty))
                    }
                    (Type::Tensor(_, _), "to_vec") => {
                        format!("{}_to_vec({rc})", self.c_type(&recv_ty))
                    }
                    (Type::Tensor(elem, dims), "matmul") => {
                        let arg_ty = self
                            .type_info
                            .expr_types
                            .get(&args[0].span)
                            .cloned()
                            .unwrap_or_else(|| recv_ty.clone());
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        let (a_dims, b_dims) = match &arg_ty {
                            Type::Tensor(_, bd) => (dims.clone(), bd.clone()),
                            _ => (dims.clone(), dims.clone()),
                        };
                        if dims.len() == 2 && b_dims.len() == 2 {
                            let (m, k) = (dims[0], dims[1]);
                            let n = b_dims[1];
                            let res_ty = Type::Tensor(elem.clone(), vec![m, n]);
                            let restc = self.c_type(&res_ty);
                            let elem_c = self.c_type(elem);
                            let tc = self.c_type(&recv_ty);
                            let btc = self.c_type(&arg_ty);
                            let atmp = self.fresh_tmp("mm_a");
                            let btmp = self.fresh_tmp("mm_b");
                            let rtmp = self.fresh_tmp("mm_r");
                            prelude.push_str(&format!(
                                "{pad}{tc} {atmp} = {rc}; {btc} {btmp} = {ac};\n{pad}{restc} {rtmp}; memset(&{rtmp}, 0, sizeof({rtmp}));\n{pad}for (int64_t i = 0; i < {m}; i++) {{ {elem_c}* restrict {rtmp}_row = {rtmp}.data + i * {n}; for (int64_t k = 0; k < {k}; k++) {{ const {elem_c} {atmp}_ik = {atmp}.data[i * {k} + k]; const {elem_c}* restrict {btmp}_row = {btmp}.data + k * {n}; for (int64_t j = 0; j < {n}; j++) {rtmp}_row[j] += {atmp}_ik * {btmp}_row[j]; }} }}\n"
                            ));
                            rtmp
                        } else {
                            let _ = a_dims;
                            format!("{rc}")
                        }
                    }
                    (Type::Tensor(elem, dims), "matvec") => {
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        if dims.len() == 2 {
                            let (m, k) = (dims[0], dims[1]);
                            let res_ty = Type::Tensor(elem.clone(), vec![m]);
                            let restc = self.c_type(&res_ty);
                            let tc = self.c_type(&recv_ty);
                            let arg_ty = self
                                .type_info
                                .expr_types
                                .get(&args[0].span)
                                .cloned()
                                .unwrap_or_else(|| Type::Tensor(elem.clone(), vec![k]));
                            let vc = self.c_type(&arg_ty);
                            let atmp = self.fresh_tmp("mv_a");
                            let vtmp = self.fresh_tmp("mv_v");
                            let rtmp = self.fresh_tmp("mv_r");
                            prelude.push_str(&format!(
                                "{pad}{tc} {atmp} = {rc}; {vc} {vtmp} = {ac};\n{pad}{restc} {rtmp}; memset(&{rtmp}, 0, sizeof({rtmp}));\n{pad}for (int64_t i = 0; i < {m}; i++) for (int64_t k = 0; k < {k}; k++) {rtmp}.data[i] += {atmp}.data[i * {k} + k] * {vtmp}.data[k];\n"
                            ));
                            rtmp
                        } else {
                            format!("{rc}")
                        }
                    }
                    (Type::Bytes(n), "len") => format!("((void)({rc}), (int64_t){n})"),
                    (Type::Bytes(_), "get") => {
                        let idx_c = self.emit_expr(&args[0], f, indent, prelude);
                        format!("{}_at({rc}, {idx_c})", self.c_type(&recv_ty))
                    }
                    (Type::Bytes(n), "set") => {
                        let idx_c = self.emit_expr(&args[0], f, indent, prelude);
                        let val_c = self.emit_expr(&args[1], f, indent, prelude);
                        format!("isurus_bytes_set(({}).data, {}, {}, {})", rc, n, idx_c, val_c)
                    }
                    (Type::Str, "len") => {
                        if let ExprKind::Ident(var) = &receiver.kind {
                            if let Some(tmp) = self.lookup_hoisted_str_len(var) {
                                return tmp.to_string();
                            }
                        }
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("isurus_str_len({})", rc)
                    }
                    (Type::Vec(_), "len") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("{}_len({})", self.c_type(&recv_ty), rc)
                    }
                    (Type::Vec(_), "is_empty") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("({}_len({}) == 0)", self.c_type(&recv_ty), rc)
                    }
                    (Type::Vec(_), "first") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("{}_get({}, 0)", self.c_type(&recv_ty), rc)
                    }
                    (Type::Vec(_), "last") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let vc = self.c_type(&recv_ty);
                        let ltmp = self.fresh_tmp("vlen");
                        prelude.push_str(&format!("{pad}int64_t {ltmp} = {vc}_len({rc});
"));
                        format!("({ltmp} > 0 ? {vc}_get({rc}, {ltmp} - 1) : {vc}_get({rc}, -1))")
                    }
                    // --- Wave 13 Track 3: Higher-Order & Closures ---
                    (Type::Vec(_), "map")
                    | (Type::Vec(_), "filter")
                    | (Type::Vec(_), "fold")
                    | (Type::Vec(_), "any")
                    | (Type::Vec(_), "all")
                    | (Type::Vec(_), "find")
                    | (Type::Vec(_), "count")
                    | (Type::Vec(_), "flat_map") => {
                        self.emit_vec_hof_method(expr, receiver, &recv_ty, &rc, method, args, f, indent, prelude)
                    }
                    (Type::Map(_, _), "is_empty") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("({}_len({}) == 0)", self.c_type(&recv_ty), rc)
                    }
                    (Type::Str, "is_empty") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("(isurus_str_len({}) == 0)", rc)
                    }
                    (Type::Str, "starts_with") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        let ac = self.maybe_materialize_temp(&args[0], ac, indent, prelude);
                        format!("isurus_str_starts_with({}, {})", rc, ac)
                    }
                    (Type::Str, "ends_with") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        let ac = self.maybe_materialize_temp(&args[0], ac, indent, prelude);
                        format!("isurus_str_ends_with({}, {})", rc, ac)
                    }
                    (Type::Str, "contains") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let ac = self.emit_expr(&args[0], f, indent, prelude);
                        let ac = self.maybe_materialize_temp(&args[0], ac, indent, prelude);
                        format!("isurus_str_contains({}, {})", rc, ac)
                    }

                    (Type::Vec(_), "get") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let idx_c = self.emit_expr(&args[0], f, indent, prelude);
                        format!("{}_get({}, {})", self.c_type(&recv_ty), rc, idx_c)
                    }
                    (Type::Vec(_), "pop") => {
                        format!("{}_pop(&{})", self.c_type(&recv_ty), rc)
                    }
                    (Type::Map(_, _), "len") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        format!("{}_len({})", self.c_type(&recv_ty), rc)
                    }
                    (Type::Map(_, _), "get") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let kc = self.emit_expr(&args[0], f, indent, prelude);
                        let kc = self.maybe_materialize_temp(&args[0], kc, indent, prelude);
                        format!("{}_get({}, {})", self.c_type(&recv_ty), rc, kc)
                    }
                    (Type::Map(_, _), "has") => {
                        let rc = self.maybe_materialize_temp(receiver, rc, indent, prelude);
                        let kc = self.emit_expr(&args[0], f, indent, prelude);
                        let kc = self.maybe_materialize_temp(&args[0], kc, indent, prelude);
                        format!("{}_has({}, {})", self.c_type(&recv_ty), rc, kc)
                    }
                    (Type::Map(_, _), "remove") => {
                        let kc = self.emit_expr(&args[0], f, indent, prelude);
                        let kc = self.maybe_materialize_temp(&args[0], kc, indent, prelude);
                        format!("{}_remove(&{}, {})", self.c_type(&recv_ty), rc, kc)
                    }
                    (Type::Map(_, _), "set") => {
                        let mc = self.c_type(&recv_ty);
                        let kc = self.emit_expr(&args[0], f, indent, prelude);
                        let vc = self.emit_expr(&args[1], f, indent, prelude);
                        let k_dec = self
                            .type_info
                            .expr_types
                            .get(&args[0].span)
                            .cloned()
                            .filter(|t| {
                                (t.is_rc() || *t == Type::Str)
                                    && !self.borrows(&args[0].kind)
                                    && !self.is_immortal_str_expr(&args[0].kind)
                            })
                            .map(|t| (self.fresh_tmp("mkey"), self.c_type(&t)));
                        let v_dec = self
                            .type_info
                            .expr_types
                            .get(&args[1].span)
                            .cloned()
                            .filter(|t| {
                                (t.is_rc() || *t == Type::Str)
                                    && !self.borrows(&args[1].kind)
                                    && !self.is_immortal_str_expr(&args[1].kind)
                            })
                            .map(|t| (self.fresh_tmp("mval"), self.c_type(&t)));
                        if k_dec.is_some() || v_dec.is_some() {
                            let k_arg = if let Some((ref tmp, ref ct)) = k_dec {
                                prelude.push_str(&format!("{}{} {} = {};\n", pad, ct, tmp, kc));
                                tmp.clone()
                            } else {
                                kc
                            };
                            let v_arg = if let Some((ref tmp, ref ct)) = v_dec {
                                prelude.push_str(&format!("{}{} {} = {};\n", pad, ct, tmp, vc));
                                tmp.clone()
                            } else {
                                vc
                            };
                            let rtmp = self.fresh_tmp("mset");
                            prelude.push_str(&format!(
                                "{}{} {} = {}_set({}, {}, {});\n",
                                pad, mc, rtmp, mc, rc, k_arg, v_arg
                            ));
                            if let Some((tmp, ct)) = k_dec {
                                prelude.push_str(&format!("{}{}_dec({});\n", pad, ct, tmp));
                            }
                            if let Some((tmp, ct)) = v_dec {
                                prelude.push_str(&format!("{}{}_dec({});\n", pad, ct, tmp));
                            }
                            rtmp
                        } else {
                            format!("{}_set({}, {}, {})", mc, rc, kc, vc)
                        }
                    }
                    (Type::Vec(_), "push") => {
                        let vc = self.c_type(&recv_ty);
                        let arg_c = self.emit_expr(&args[0], f, indent, prelude);
                        let a_dec = self
                            .type_info
                            .expr_types
                            .get(&args[0].span)
                            .cloned()
                            .filter(|t| {
                                (t.is_rc() || *t == Type::Str)
                                    && !self.borrows(&args[0].kind)
                                    && !self.is_immortal_str_expr(&args[0].kind)
                            })
                            .map(|t| (self.fresh_tmp("varg"), self.c_type(&t)));
                        if let Some((tmp, ct)) = a_dec {
                            let rtmp = self.fresh_tmp("vpush");
                            prelude.push_str(&format!("{}{} {} = {};\n", pad, ct, tmp, arg_c));
                            prelude.push_str(&format!(
                                "{}{} {} = {}_push({}, {});\n",
                                pad, vc, rtmp, vc, rc, tmp
                            ));
                            prelude.push_str(&format!("{}{}_dec({});\n", pad, ct, tmp));
                            rtmp
                        } else {
                            format!("{}_push({}, {})", vc, rc, arg_c)
                        }
                    }
                    (Type::Opt(_), "is_some") | (Type::Opt(_), "is_none") => {
                        let neg = if method == "is_none" { "!" } else { "" };
                        if self.is_managed_ty(&recv_ty) && !self.borrows(&receiver.kind) {
                            let recv_c = self.c_type(&recv_ty);
                            let ttmp = self.fresh_tmp("opt_chk");
                            let rtmp = self.fresh_tmp("opt_b");
                            prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                            prelude.push_str(&format!("{pad}bool {rtmp} = {neg}{ttmp}.is_some;\n"));
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                            rtmp
                        } else {
                            format!("({neg}({}).is_some)", rc)
                        }
                    }
                    (Type::Res(_, _), "is_ok") | (Type::Res(_, _), "is_err") => {
                        let neg = if method == "is_err" { "!" } else { "" };
                        if self.is_managed_ty(&recv_ty) && !self.borrows(&receiver.kind) {
                            let recv_c = self.c_type(&recv_ty);
                            let ttmp = self.fresh_tmp("res_chk");
                            let rtmp = self.fresh_tmp("res_b");
                            prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                            prelude.push_str(&format!("{pad}bool {rtmp} = {neg}{ttmp}.is_ok;\n"));
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                            rtmp
                        } else {
                            format!("({neg}({}).is_ok)", rc)
                        }
                    }
                    (Type::Opt(elem), "unwrap_or") => {
                        let recv_c = self.c_type(&recv_ty);
                        let elem_c = self.c_type(elem);
                        let recv_managed = self.is_managed_ty(&recv_ty);
                        let elem_managed = self.is_managed_ty(elem);
                        let is_borrowed_container_get = matches!(
                            &receiver.kind,
                            ExprKind::MethodCall { method: m, .. }
                                if matches!(m.as_str(), "get" | "first" | "last")
                        );
                        let recv_owned = recv_managed
                            && !self.borrows(&receiver.kind)
                            && !is_borrowed_container_get;
                        let ttmp = self.fresh_tmp("opt_uwo");
                        let rtmp = self.fresh_tmp("opt_val");
                        prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                        prelude.push_str(&format!("{pad}{elem_c} {rtmp};\n"));
                        let ok_val = if elem_managed {
                            format!("{elem_c}_inc({ttmp}.value)")
                        } else {
                            format!("{ttmp}.value")
                        };
                        prelude.push_str(&format!("{pad}if ({ttmp}.is_some) {{\n{pad}    {rtmp} = {ok_val};\n{pad}}} else {{\n"));
                        let mut def_prelude = String::new();
                        self.temp_drops.push(Vec::new());
                        let mut def_c = self.emit_expr(&args[0], f, indent + 1, &mut def_prelude);
                        let else_drops = self.temp_drops.pop().unwrap_or_default();
                        if elem_managed && self.borrows(&args[0].kind) {
                            def_c = format!("{elem_c}_inc({def_c})");
                        }
                        prelude.push_str(&def_prelude);
                        prelude.push_str(&format!("{pad}    {rtmp} = {def_c};\n"));
                        for (dtmp, dct) in else_drops.into_iter().rev() {
                            prelude.push_str(&format!("{pad}    {dct}_dec({dtmp});\n"));
                        }
                        prelude.push_str(&format!("{pad}}}\n"));
                        if recv_owned {
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                        }
                        rtmp
                    }
                    (Type::Res(ok_ty, _), "unwrap_or") => {
                        let recv_c = self.c_type(&recv_ty);
                        let ok_c = self.c_type(ok_ty);
                        let recv_managed = self.is_managed_ty(&recv_ty);
                        let ok_managed = self.is_managed_ty(ok_ty);
                        let is_borrowed_container_get = matches!(
                            &receiver.kind,
                            ExprKind::MethodCall { method: m, .. }
                                if matches!(m.as_str(), "get" | "first" | "last")
                        );
                        let recv_owned = recv_managed
                            && !self.borrows(&receiver.kind)
                            && !is_borrowed_container_get;
                        let ttmp = self.fresh_tmp("res_uwo");
                        let rtmp = self.fresh_tmp("res_val");
                        prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                        prelude.push_str(&format!("{pad}{ok_c} {rtmp};\n"));
                        let ok_val = if ok_managed {
                            format!("{ok_c}_inc({ttmp}.data.ok)")
                        } else {
                            format!("{ttmp}.data.ok")
                        };
                        prelude.push_str(&format!("{pad}if ({ttmp}.is_ok) {{\n{pad}    {rtmp} = {ok_val};\n{pad}}} else {{\n"));
                        let mut def_prelude = String::new();
                        self.temp_drops.push(Vec::new());
                        let mut def_c = self.emit_expr(&args[0], f, indent + 1, &mut def_prelude);
                        let else_drops = self.temp_drops.pop().unwrap_or_default();
                        if ok_managed && self.borrows(&args[0].kind) {
                            def_c = format!("{ok_c}_inc({def_c})");
                        }
                        prelude.push_str(&def_prelude);
                        prelude.push_str(&format!("{pad}    {rtmp} = {def_c};\n"));
                        for (dtmp, dct) in else_drops.into_iter().rev() {
                            prelude.push_str(&format!("{pad}    {dct}_dec({dtmp});\n"));
                        }
                        prelude.push_str(&format!("{pad}}}\n"));
                        if recv_owned {
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                        }
                        rtmp
                    }
                    (Type::Opt(elem), "map") => {
                        let out_ty = self
                            .type_info
                            .expr_types
                            .get(&expr.span)
                            .cloned()
                            .unwrap_or_else(|| recv_ty.clone());
                        let out_elem_ty = match &out_ty {
                            Type::Opt(u) => (**u).clone(),
                            _ => (**elem).clone(),
                        };
                        let recv_c = self.c_type(&recv_ty);
                        let out_c = self.c_type(&out_ty);
                        let out_elem_c = self.c_type(&out_elem_ty);
                        let recv_managed = self.is_managed_ty(&recv_ty);
                        let is_borrowed_container_get = matches!(
                            &receiver.kind,
                            ExprKind::MethodCall { method: m, .. }
                                if matches!(m.as_str(), "get" | "first" | "last")
                        );
                        let recv_owned = recv_managed
                            && !self.borrows(&receiver.kind)
                            && !is_borrowed_container_get;
                        let fn_arg = &args[0];
                        let fn_ty = self
                            .type_info
                            .expr_types
                            .get(&fn_arg.span)
                            .cloned()
                            .unwrap_or_else(|| Type::Fn(vec![(**elem).clone()], Box::new(out_elem_ty.clone()), Vec::new()));
                        let fn_ct = self.c_type(&fn_ty);
                        let ttmp = self.fresh_tmp("opt_map");
                        let rtmp = self.fresh_tmp("opt_mres");
                        let fn_tmp = self.fresh_tmp("om_fn");
                        let mv = self.fresh_tmp("om_v");
                        prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                        prelude.push_str(&format!("{pad}{out_c} {rtmp};\n"));
                        prelude.push_str(&format!("{pad}if ({ttmp}.is_some) {{\n"));
                        let mut br_prelude = String::new();
                        self.temp_drops.push(Vec::new());
                        let fn_c = self.emit_expr(fn_arg, f, indent + 1, &mut br_prelude);
                        let br_drops = self.temp_drops.pop().unwrap_or_default();
                        prelude.push_str(&br_prelude);
                        prelude.push_str(&format!("{pad}    {fn_ct} {fn_tmp} = {fn_c};\n"));
                        prelude.push_str(&format!("{pad}    {out_elem_c} {mv} = {fn_tmp}.fn({fn_tmp}.env, {ttmp}.value);\n"));
                        prelude.push_str(&format!("{pad}    {rtmp} = {out_c}_some({mv});\n"));
                        if !self.borrows(&fn_arg.kind) {
                            prelude.push_str(&format!("{pad}    {fn_ct}_dec({fn_tmp});\n"));
                        }
                        for (dtmp, dct) in br_drops.into_iter().rev() {
                            prelude.push_str(&format!("{pad}    {dct}_dec({dtmp});\n"));
                        }
                        prelude.push_str(&format!("{pad}}} else {{\n{pad}    {rtmp} = {out_c}_none();\n{pad}}}\n"));
                        if recv_owned {
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                        }
                        rtmp
                    }
                    (Type::Opt(elem), "and_then") => {
                        let out_ty = self
                            .type_info
                            .expr_types
                            .get(&expr.span)
                            .cloned()
                            .unwrap_or_else(|| recv_ty.clone());
                        let recv_c = self.c_type(&recv_ty);
                        let out_c = self.c_type(&out_ty);
                        let recv_managed = self.is_managed_ty(&recv_ty);
                        let is_borrowed_container_get = matches!(
                            &receiver.kind,
                            ExprKind::MethodCall { method: m, .. }
                                if matches!(m.as_str(), "get" | "first" | "last")
                        );
                        let recv_owned = recv_managed
                            && !self.borrows(&receiver.kind)
                            && !is_borrowed_container_get;
                        let fn_arg = &args[0];
                        let fn_ty = self
                            .type_info
                            .expr_types
                            .get(&fn_arg.span)
                            .cloned()
                            .unwrap_or_else(|| Type::Fn(vec![(**elem).clone()], Box::new(out_ty.clone()), Vec::new()));
                        let fn_ct = self.c_type(&fn_ty);
                        let ttmp = self.fresh_tmp("opt_at");
                        let rtmp = self.fresh_tmp("opt_atres");
                        let fn_tmp = self.fresh_tmp("oa_fn");
                        prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                        prelude.push_str(&format!("{pad}{out_c} {rtmp};\n"));
                        prelude.push_str(&format!("{pad}if ({ttmp}.is_some) {{\n"));
                        let mut br_prelude = String::new();
                        self.temp_drops.push(Vec::new());
                        let fn_c = self.emit_expr(fn_arg, f, indent + 1, &mut br_prelude);
                        let br_drops = self.temp_drops.pop().unwrap_or_default();
                        prelude.push_str(&br_prelude);
                        prelude.push_str(&format!("{pad}    {fn_ct} {fn_tmp} = {fn_c};\n"));
                        prelude.push_str(&format!("{pad}    {rtmp} = {fn_tmp}.fn({fn_tmp}.env, {ttmp}.value);\n"));
                        if !self.borrows(&fn_arg.kind) {
                            prelude.push_str(&format!("{pad}    {fn_ct}_dec({fn_tmp});\n"));
                        }
                        for (dtmp, dct) in br_drops.into_iter().rev() {
                            prelude.push_str(&format!("{pad}    {dct}_dec({dtmp});\n"));
                        }
                        prelude.push_str(&format!("{pad}}} else {{\n{pad}    {rtmp} = {out_c}_none();\n{pad}}}\n"));
                        if recv_owned {
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                        }
                        rtmp
                    }
                    (Type::Opt(elem), "ok_or") => {
                        let out_ty = self
                            .type_info
                            .expr_types
                            .get(&expr.span)
                            .cloned()
                            .unwrap_or_else(|| Type::Res(elem.clone(), Box::new(Type::Str)));
                        let err_ty = match &out_ty {
                            Type::Res(_, e) => (**e).clone(),
                            _ => Type::Str,
                        };
                        let recv_c = self.c_type(&recv_ty);
                        let out_c = self.c_type(&out_ty);
                        let elem_c = self.c_type(elem);
                        let err_c = self.c_type(&err_ty);
                        let recv_managed = self.is_managed_ty(&recv_ty);
                        let elem_managed = self.is_managed_ty(elem);
                        let err_managed = self.is_managed_ty(&err_ty);
                        let is_borrowed_container_get = matches!(
                            &receiver.kind,
                            ExprKind::MethodCall { method: m, .. }
                                if matches!(m.as_str(), "get" | "first" | "last")
                        );
                        let recv_owned = recv_managed
                            && !self.borrows(&receiver.kind)
                            && !is_borrowed_container_get;
                        let ttmp = self.fresh_tmp("opt_oko");
                        let rtmp = self.fresh_tmp("opt_okores");
                        prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                        prelude.push_str(&format!("{pad}{out_c} {rtmp};\n"));
                        let ok_val = if elem_managed {
                            format!("{elem_c}_inc({ttmp}.value)")
                        } else {
                            format!("{ttmp}.value")
                        };
                        prelude.push_str(&format!("{pad}if ({ttmp}.is_some) {{\n{pad}    {rtmp} = {out_c}_ok({ok_val});\n{pad}}} else {{\n"));
                        let mut err_prelude = String::new();
                        self.temp_drops.push(Vec::new());
                        let mut err_expr = self.emit_expr(&args[0], f, indent + 1, &mut err_prelude);
                        let else_drops = self.temp_drops.pop().unwrap_or_default();
                        if err_managed
                            && (self.borrows(&args[0].kind)
                                || self.is_immortal_str_expr(&args[0].kind))
                        {
                            err_expr = format!("{err_c}_inc({err_expr})");
                        }
                        prelude.push_str(&err_prelude);
                        prelude.push_str(&format!("{pad}    {rtmp} = {out_c}_err({err_expr});\n"));
                        for (dtmp, dct) in else_drops.into_iter().rev() {
                            prelude.push_str(&format!("{pad}    {dct}_dec({dtmp});\n"));
                        }
                        prelude.push_str(&format!("{pad}}}\n"));
                        if recv_owned {
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                        }
                        rtmp
                    }
                    (Type::Res(ok_ty, err_ty), "map") => {
                        let out_ty = self
                            .type_info
                            .expr_types
                            .get(&expr.span)
                            .cloned()
                            .unwrap_or_else(|| recv_ty.clone());
                        let out_ok_ty = match &out_ty {
                            Type::Res(u, _) => (**u).clone(),
                            _ => (**ok_ty).clone(),
                        };
                        let recv_c = self.c_type(&recv_ty);
                        let out_c = self.c_type(&out_ty);
                        let out_ok_c = self.c_type(&out_ok_ty);
                        let err_c = self.c_type(err_ty);
                        let recv_managed = self.is_managed_ty(&recv_ty);
                        let err_managed = self.is_managed_ty(err_ty);
                        let recv_owned = recv_managed && !self.borrows(&receiver.kind);
                        let fn_arg = &args[0];
                        let fn_ty = self
                            .type_info
                            .expr_types
                            .get(&fn_arg.span)
                            .cloned()
                            .unwrap_or_else(|| Type::Fn(vec![(**ok_ty).clone()], Box::new(out_ok_ty.clone()), Vec::new()));
                        let fn_ct = self.c_type(&fn_ty);
                        let ttmp = self.fresh_tmp("res_map");
                        let rtmp = self.fresh_tmp("res_mres");
                        let fn_tmp = self.fresh_tmp("rm_fn");
                        let mv = self.fresh_tmp("rm_v");
                        prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                        prelude.push_str(&format!("{pad}{out_c} {rtmp};\n"));
                        prelude.push_str(&format!("{pad}if ({ttmp}.is_ok) {{\n"));
                        let mut br_prelude = String::new();
                        self.temp_drops.push(Vec::new());
                        let fn_c = self.emit_expr(fn_arg, f, indent + 1, &mut br_prelude);
                        let br_drops = self.temp_drops.pop().unwrap_or_default();
                        prelude.push_str(&br_prelude);
                        prelude.push_str(&format!("{pad}    {fn_ct} {fn_tmp} = {fn_c};\n"));
                        prelude.push_str(&format!("{pad}    {out_ok_c} {mv} = {fn_tmp}.fn({fn_tmp}.env, {ttmp}.data.ok);\n"));
                        prelude.push_str(&format!("{pad}    {rtmp} = {out_c}_ok({mv});\n"));
                        if !self.borrows(&fn_arg.kind) {
                            prelude.push_str(&format!("{pad}    {fn_ct}_dec({fn_tmp});\n"));
                        }
                        for (dtmp, dct) in br_drops.into_iter().rev() {
                            prelude.push_str(&format!("{pad}    {dct}_dec({dtmp});\n"));
                        }
                        let err_val = if err_managed {
                            format!("{err_c}_inc({ttmp}.data.err)")
                        } else {
                            format!("{ttmp}.data.err")
                        };
                        prelude.push_str(&format!("{pad}}} else {{\n{pad}    {rtmp} = {out_c}_err({err_val});\n{pad}}}\n"));
                        if recv_owned {
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                        }
                        rtmp
                    }
                    (Type::Res(ok_ty, err_ty), "map_err") => {
                        let out_ty = self
                            .type_info
                            .expr_types
                            .get(&expr.span)
                            .cloned()
                            .unwrap_or_else(|| recv_ty.clone());
                        let out_err_ty = match &out_ty {
                            Type::Res(_, fe) => (**fe).clone(),
                            _ => (**err_ty).clone(),
                        };
                        let recv_c = self.c_type(&recv_ty);
                        let out_c = self.c_type(&out_ty);
                        let ok_c = self.c_type(ok_ty);
                        let out_err_c = self.c_type(&out_err_ty);
                        let recv_managed = self.is_managed_ty(&recv_ty);
                        let ok_managed = self.is_managed_ty(ok_ty);
                        let recv_owned = recv_managed && !self.borrows(&receiver.kind);
                        let fn_arg = &args[0];
                        let fn_ty = self
                            .type_info
                            .expr_types
                            .get(&fn_arg.span)
                            .cloned()
                            .unwrap_or_else(|| Type::Fn(vec![(**err_ty).clone()], Box::new(out_err_ty.clone()), Vec::new()));
                        let fn_ct = self.c_type(&fn_ty);
                        let ttmp = self.fresh_tmp("res_me");
                        let rtmp = self.fresh_tmp("res_meres");
                        let fn_tmp = self.fresh_tmp("rme_fn");
                        let mv = self.fresh_tmp("rme_v");
                        prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                        prelude.push_str(&format!("{pad}{out_c} {rtmp};\n"));
                        let ok_val = if ok_managed {
                            format!("{ok_c}_inc({ttmp}.data.ok)")
                        } else {
                            format!("{ttmp}.data.ok")
                        };
                        prelude.push_str(&format!("{pad}if ({ttmp}.is_ok) {{\n{pad}    {rtmp} = {out_c}_ok({ok_val});\n{pad}}} else {{\n"));
                        let mut br_prelude = String::new();
                        self.temp_drops.push(Vec::new());
                        let fn_c = self.emit_expr(fn_arg, f, indent + 1, &mut br_prelude);
                        let br_drops = self.temp_drops.pop().unwrap_or_default();
                        prelude.push_str(&br_prelude);
                        prelude.push_str(&format!("{pad}    {fn_ct} {fn_tmp} = {fn_c};\n"));
                        prelude.push_str(&format!("{pad}    {out_err_c} {mv} = {fn_tmp}.fn({fn_tmp}.env, {ttmp}.data.err);\n"));
                        prelude.push_str(&format!("{pad}    {rtmp} = {out_c}_err({mv});\n"));
                        if !self.borrows(&fn_arg.kind) {
                            prelude.push_str(&format!("{pad}    {fn_ct}_dec({fn_tmp});\n"));
                        }
                        for (dtmp, dct) in br_drops.into_iter().rev() {
                            prelude.push_str(&format!("{pad}    {dct}_dec({dtmp});\n"));
                        }
                        prelude.push_str(&format!("{pad}}}\n"));
                        if recv_owned {
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                        }
                        rtmp
                    }
                    (Type::Res(ok_ty, err_ty), "and_then") => {
                        let out_ty = self
                            .type_info
                            .expr_types
                            .get(&expr.span)
                            .cloned()
                            .unwrap_or_else(|| recv_ty.clone());
                        let recv_c = self.c_type(&recv_ty);
                        let out_c = self.c_type(&out_ty);
                        let err_c = self.c_type(err_ty);
                        let recv_managed = self.is_managed_ty(&recv_ty);
                        let err_managed = self.is_managed_ty(err_ty);
                        let recv_owned = recv_managed && !self.borrows(&receiver.kind);
                        let fn_arg = &args[0];
                        let fn_ty = self
                            .type_info
                            .expr_types
                            .get(&fn_arg.span)
                            .cloned()
                            .unwrap_or_else(|| Type::Fn(vec![(**ok_ty).clone()], Box::new(out_ty.clone()), Vec::new()));
                        let fn_ct = self.c_type(&fn_ty);
                        let ttmp = self.fresh_tmp("res_at");
                        let rtmp = self.fresh_tmp("res_atres");
                        let fn_tmp = self.fresh_tmp("rat_fn");
                        prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                        prelude.push_str(&format!("{pad}{out_c} {rtmp};\n"));
                        prelude.push_str(&format!("{pad}if ({ttmp}.is_ok) {{\n"));
                        let mut br_prelude = String::new();
                        self.temp_drops.push(Vec::new());
                        let fn_c = self.emit_expr(fn_arg, f, indent + 1, &mut br_prelude);
                        let br_drops = self.temp_drops.pop().unwrap_or_default();
                        prelude.push_str(&br_prelude);
                        prelude.push_str(&format!("{pad}    {fn_ct} {fn_tmp} = {fn_c};\n"));
                        prelude.push_str(&format!("{pad}    {rtmp} = {fn_tmp}.fn({fn_tmp}.env, {ttmp}.data.ok);\n"));
                        if !self.borrows(&fn_arg.kind) {
                            prelude.push_str(&format!("{pad}    {fn_ct}_dec({fn_tmp});\n"));
                        }
                        for (dtmp, dct) in br_drops.into_iter().rev() {
                            prelude.push_str(&format!("{pad}    {dct}_dec({dtmp});\n"));
                        }
                        let err_val = if err_managed {
                            format!("{err_c}_inc({ttmp}.data.err)")
                        } else {
                            format!("{ttmp}.data.err")
                        };
                        prelude.push_str(&format!("{pad}}} else {{\n{pad}    {rtmp} = {out_c}_err({err_val});\n{pad}}}\n"));
                        if recv_owned {
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                        }
                        rtmp
                    }
                    (Type::Res(ok_ty, _), "context") => {
                        let recv_c = self.c_type(&recv_ty);
                        let ok_c = self.c_type(ok_ty);
                        let recv_managed = self.is_managed_ty(&recv_ty);
                        let ok_managed = self.is_managed_ty(ok_ty);
                        let recv_owned = recv_managed && !self.borrows(&receiver.kind);
                        let ttmp = self.fresh_tmp("res_ctx");
                        let rtmp = self.fresh_tmp("res_ctxres");
                        let ctx_str = self.fresh_tmp("ctx_s");
                        prelude.push_str(&format!("{pad}{recv_c} {ttmp} = {rc};\n"));
                        prelude.push_str(&format!("{pad}{recv_c} {rtmp};\n"));
                        let ok_val = if ok_managed {
                            format!("{ok_c}_inc({ttmp}.data.ok)")
                        } else {
                            format!("{ttmp}.data.ok")
                        };
                        prelude.push_str(&format!("{pad}if ({ttmp}.is_ok) {{\n{pad}    {rtmp} = {recv_c}_ok({ok_val});\n{pad}}} else {{\n"));
                        let mut msg_prelude = String::new();
                        self.temp_drops.push(Vec::new());
                        let raw_msg = self.emit_expr(&args[0], f, indent + 1, &mut msg_prelude);
                        let msg_c = self.maybe_materialize_temp(&args[0], raw_msg, indent + 1, &mut msg_prelude);
                        let else_drops = self.temp_drops.pop().unwrap_or_default();
                        prelude.push_str(&msg_prelude);
                        prelude.push_str(&format!("{pad}    isurus_str {ctx_str} = isurus_str_context({msg_c}, {ttmp}.data.err);\n"));
                        prelude.push_str(&format!("{pad}    {rtmp} = {recv_c}_err({ctx_str});\n"));
                        for (dtmp, dct) in else_drops.into_iter().rev() {
                            prelude.push_str(&format!("{pad}    {dct}_dec({dtmp});\n"));
                        }
                        prelude.push_str(&format!("{pad}}}\n"));
                        if recv_owned {
                            prelude.push_str(&format!("{pad}{recv_c}_dec({ttmp});\n"));
                        }
                        rtmp
                    }
                    _ => {
                        if let Type::DynTrait(tr_name) = &recv_ty {
                            let mut call_args = Vec::new();
                            let dyn_recv_owned = !self.borrows(&receiver.kind);
                            let recv_expr = if dyn_recv_owned {
                                let dtmp = self.fresh_tmp("dynr");
                                let dct = format!("IsurusDyn_{tr_name}");
                                prelude.push_str(&format!("{pad}{dct} {dtmp} = {rc};\n"));
                                if let Some(top) = self.temp_drops.last_mut() {
                                    top.push((dtmp.clone(), dct));
                                }
                                dtmp
                            } else {
                                rc
                            };
                            call_args.push(format!("{recv_expr}.data"));
                            for a in args {
                                let raw = self.emit_expr(a, f, indent, prelude);
                                let arg_c = self.maybe_materialize_temp(a, raw, indent, prelude);
                                call_args.push(arg_c);
                            }
                            format!("{recv_expr}.vtable->{method}({})", call_args.join(", "))
                        } else if let Some(mangled) = self.type_info.resolved_methods.get(&(f.name.clone(), expr.span)).cloned() {
                            let mut call_args = vec![self.maybe_materialize_temp(receiver, rc, indent, prelude)];
                            for a in args {
                                let raw = self.emit_expr(a, f, indent, prelude);
                                let arg_c = self.maybe_materialize_temp(a, raw, indent, prelude);
                                call_args.push(arg_c);
                            }
                            format!("{}({})", mangled, call_args.join(", "))
                        } else {
                            "0".to_string()
                        }
                    }
                }
            }
            ExprKind::Index { object, index } => {
                let obj_ty = self
                    .type_info
                    .expr_types
                    .get(&object.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Vec(Box::new(Type::I64)));
                let oc = self.emit_expr(object, f, indent, prelude);
                let oc = self.release_indexed_temporary(object, &obj_ty, oc, &pad, prelude);
                let ic = self.emit_expr(index, f, indent, prelude);
                if matches!(obj_ty, Type::Vec(_)) && self.range_plan.can_elide_bounds(expr.span) {
                    format!("{}_at_unchecked({}, {})", self.c_type(&obj_ty), oc, ic)
                } else if matches!(obj_ty, Type::Bytes(_))
                    && self.range_plan.can_elide_bounds(expr.span)
                {
                    format!("({}).data[{}]", oc, ic)
                } else if matches!(obj_ty, Type::Tensor(_, _)) {
                    format!("{}_at({}, {})", self.c_type(&obj_ty), oc, ic)
                } else {
                    format!("{}_at({}, {})", self.c_type(&obj_ty), oc, ic)
                }
            }
            ExprKind::VecLit { elems, .. } => {
                let vty = self
                    .type_info
                    .expr_types
                    .get(&expr.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Vec(Box::new(Type::I64)));
                let vc = self.c_type(&vty);
                let tmp = self.fresh_tmp("vlit");
                prelude.push_str(&format!("{}{} {} = {}_new();\n", pad, vc, tmp, vc));
                for e in elems {
                    let ec = self.emit_expr(e, f, indent, prelude);
                    let e_dec = self
                        .type_info
                        .expr_types
                        .get(&e.span)
                        .cloned()
                        .filter(|t| {
                            self.is_managed_ty(t) && !self.borrows(&e.kind)
                        })
                        .map(|t| (self.fresh_tmp("velem"), self.c_type(&t)));
                    if let Some((etmp, ect)) = e_dec {
                        prelude.push_str(&format!("{}{} {} = {};\n", pad, ect, etmp, ec));
                        prelude.push_str(&format!(
                            "{}{} = {}_push({}, {});\n",
                            pad, tmp, vc, tmp, etmp
                        ));
                        prelude.push_str(&format!("{}{}_dec({});\n", pad, ect, etmp));
                    } else {
                        prelude.push_str(&format!(
                            "{}{} = {}_push({}, {});\n",
                            pad, tmp, vc, tmp, ec
                        ));
                    }
                }
                tmp
            }
            ExprKind::MapLit { key_ty, val_ty } => {
                let mty = Type::Map(Box::new(key_ty.clone()), Box::new(val_ty.clone()));
                format!("{}_new()", self.c_type(&mty))
            }
            ExprKind::OptSome(inner) => {
                let oty = self
                    .type_info
                    .expr_types
                    .get(&expr.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Opt(Box::new(Type::I64)));
                let oc = self.c_type(&oty);
                let mut ic = self.emit_expr(inner, f, indent, prelude);
                if let Type::Opt(inner_ty) = &oty {
                    if self.payload_needs_retain(inner, inner_ty) {
                        ic = format!("{}_inc({})", self.c_type(inner_ty), ic);
                    }
                }
                format!("{}_some({})", oc, ic)
            }
            ExprKind::OptNone => {
                let oty = self
                    .type_info
                    .expr_types
                    .get(&expr.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Opt(Box::new(Type::I64)));
                let oc = self.c_type(&oty);
                format!("{}_none()", oc)
            }
            ExprKind::ResOk(inner) => {
                let rty = self
                    .type_info
                    .expr_types
                    .get(&expr.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Res(Box::new(Type::I64), Box::new(Type::Str)));
                let rc = self.c_type(&rty);
                let mut ic = self.emit_expr(inner, f, indent, prelude);
                if let Type::Res(ok_ty, _) = &rty {
                    if self.payload_needs_retain(inner, ok_ty) {
                        ic = format!("{}_inc({})", self.c_type(ok_ty), ic);
                    }
                }
                format!("{}_ok({})", rc, ic)
            }
            ExprKind::ResErr(inner) => {
                let rty = self
                    .type_info
                    .expr_types
                    .get(&expr.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Res(Box::new(Type::I64), Box::new(Type::Str)));
                let rc = self.c_type(&rty);
                let mut ic = self.emit_expr(inner, f, indent, prelude);
                if let Type::Res(_, err_ty) = &rty {
                    if self.payload_needs_retain(inner, err_ty) {
                        ic = format!("{}_inc({})", self.c_type(err_ty), ic);
                    }
                }
                format!("{}_err({})", rc, ic)
            }
            ExprKind::Spawn(inner) => {
                self.emits_async_runtime = true;
                let tid = self.fresh_tmp("atramp");
                let arg_struct = format!("{}_args", tid);
                let inner_ty = self
                    .type_info
                    .expr_types
                    .get(&inner.span)
                    .cloned()
                    .unwrap_or(Type::Unit);
                let ret_c = self.c_type(&inner_ty);
                let th = self.fresh_tmp("task");

                if let ExprKind::Call { callee, args } = &inner.kind {
                    let mut tdef = "typedef struct {\n".to_string();
                    if args.is_empty() {
                        tdef.push_str("    int _unused;\n");
                    } else {
                        for (i, a) in args.iter().enumerate() {
                            let aty = self
                                .type_info
                                .expr_types
                                .get(&a.span)
                                .cloned()
                                .unwrap_or(Type::I64);
                            tdef.push_str(&format!("    {} a{};\n", self.c_type(&aty), i));
                        }
                    }
                    tdef.push_str(&format!("}} {};\n", arg_struct));
                    tdef.push_str(&format!(
                        "static void* {}(void* __raw, isurus_cancel_token_t* __cancel) {{\n",
                        tid
                    ));
                    tdef.push_str("    (void)__cancel;\n");
                    tdef.push_str(&format!("    {}* __a = ({}*)__raw;\n", arg_struct, arg_struct));
                    let call_args: Vec<String> = (0..args.len()).map(|i| format!("__a->a{}", i)).collect();
                    let c_callee = match callee.as_str() {
                        "print" => "isurus_print".to_string(),
                        "print_i64" => "isurus_print_i64".to_string(),
                        "print_bool" => "isurus_print_bool".to_string(),
                        "print_f64" => "isurus_print_f64".to_string(),
                        "print_f32" => "isurus_print_f32".to_string(),
                        "str_concat" => "isurus_str_concat".to_string(),
                        "str_len" => "isurus_str_len".to_string(),
                        "str_format_i64" => "isurus_str_format_i64".to_string(),
                        "httpd_listen" | "httpd_port" | "httpd_stop"
                            if !self.module.functions.iter().any(|fun| fun.name == *callee) =>
                        {
                            self.emit_httpd_glue(callee);
                            format!("isurus_stdlib_{callee}")
                        }
                        other => {
                            if self.fn_locals.contains(other)
                                || f.params.iter().any(|p| p.name == other && matches!(p.ty, Type::Fn(_, _, _)))
                            {
                                other.to_string()
                            } else {
                                self.emit_integer_builtin_name(other)
                            }
                        }
                    };
                    let call = format!("{}({})", c_callee, call_args.join(", "));
                    let owned_args: Vec<Option<String>> = args
                        .iter()
                        .map(|a| {
                            let ty = self.type_info.expr_types.get(&a.span)?;
                            self.is_managed_ty(ty).then(|| self.c_type(ty))
                        })
                        .collect();
                    if inner_ty == Type::Unit {
                        tdef.push_str(&format!("    {};\n", call));
                        for (i, ct) in owned_args.iter().enumerate() {
                            if let Some(ct) = ct {
                                tdef.push_str(&format!("    {ct}_dec(__a->a{i});\n"));
                            }
                        }
                        tdef.push_str("    free(__a);\n    return NULL;\n}\n\n");
                    } else {
                        tdef.push_str(&format!(
                            "    {}* __res = ({}*)malloc(sizeof({}));\n    if (!__res) isurus_oom();\n    *__res = {};\n",
                            ret_c, ret_c, ret_c, call
                        ));
                        for (i, ct) in owned_args.iter().enumerate() {
                            if let Some(ct) = ct {
                                tdef.push_str(&format!("    {ct}_dec(__a->a{i});\n"));
                            }
                        }
                        tdef.push_str("    free(__a);\n    return (void*)__res;\n}\n\n");
                    }
                    self.trampolines.push_str(&tdef);

                    let mut eval_args = Vec::new();
                    for (a, owned) in args.iter().zip(&owned_args) {
                        let val = self.emit_expr(a, f, indent, prelude);
                        eval_args.push(match owned {
                            Some(ct) if self.borrows(&a.kind) => format!("{ct}_inc({val})"),
                            _ => val,
                        });
                    }
                    let ap = self.fresh_tmp("aarg");
                    prelude.push_str(&format!(
                        "{}{}* {} = ({}*)malloc(sizeof({}));\n{}if (!{}) isurus_oom();\n",
                        pad, arg_struct, ap, arg_struct, arg_struct, pad, ap
                    ));
                    for (i, val) in eval_args.iter().enumerate() {
                        prelude.push_str(&format!("{}{}->a{} = {};\n", pad, ap, i, val));
                    }
                    prelude.push_str(&format!(
                        "{}isurus_task_handle_t {} = isurus_async_spawn_or_run(__isurus_get_global_rt(), {}, {});\n",
                        pad, th, tid, ap
                    ));
                } else {
                    let mut val = self.emit_expr(inner, f, indent, prelude);
                    // The awaiting side owns the result, so a read takes its own reference.
                    if self.is_managed_ty(&inner_ty) && self.borrows(&inner.kind) {
                        val = format!("{ret_c}_inc({val})");
                    }
                    let mut tdef = format!("typedef struct {{ {} v; }} {};\n", if inner_ty == Type::Unit { "int" } else { &ret_c }, arg_struct);
                    tdef.push_str(&format!(
                        "static void* {}(void* __raw, isurus_cancel_token_t* __cancel) {{\n    (void)__cancel;\n",
                        tid
                    ));
                    if inner_ty == Type::Unit {
                        tdef.push_str("    free(__raw);\n    return NULL;\n}\n\n");
                    } else {
                        tdef.push_str("    return __raw;\n}\n\n");
                    }
                    self.trampolines.push_str(&tdef);
                    let ap = self.fresh_tmp("aarg");
                    prelude.push_str(&format!(
                        "{}{}* {} = ({}*)malloc(sizeof({}));\n{}if (!{}) isurus_oom();\n",
                        pad, arg_struct, ap, arg_struct, arg_struct, pad, ap
                    ));
                    if inner_ty == Type::Unit {
                        prelude.push_str(&format!("{}(void)({});\n{}{}->v = 0;\n", pad, val, pad, ap));
                    } else {
                        prelude.push_str(&format!("{}{}->v = {};\n", pad, ap, val));
                    }
                    prelude.push_str(&format!(
                        "{}isurus_task_handle_t {} = isurus_async_spawn_or_run(__isurus_get_global_rt(), {}, {});\n",
                        pad, th, tid, ap
                    ));
                }
                th
            }
            ExprKind::Await(inner) => {
                self.emits_async_runtime = true;
                let (h_var, ret_ty) = if let ExprKind::Call { .. } = &inner.kind {
                    // Direct `await foo(args)` — spawn on the work-stealing pool and join immediately.
                    let spawned = Expr {
                        kind: ExprKind::Spawn(inner.clone()),
                        span: inner.span,
                    };
                    let hv = self.emit_expr(&spawned, f, indent, prelude);
                    let rt = self
                        .type_info
                        .expr_types
                        .get(&inner.span)
                        .cloned()
                        .unwrap_or(Type::Unit);
                    (hv, rt)
                } else {
                    let inner_ty = self
                        .type_info
                        .expr_types
                        .get(&inner.span)
                        .cloned()
                        .unwrap_or_else(|| Type::Task(Box::new(Type::Unit)));
                    let rt = match inner_ty {
                        Type::Task(t) => *t,
                        other => other,
                    };
                    let v = self.emit_expr(inner, f, indent, prelude);
                    let ht = self.fresh_tmp("ath");
                    prelude.push_str(&format!("{}isurus_task_handle_t {} = {};\n", pad, ht, v));
                    let hv = ht;
                    (hv, rt)
                };
                let raw = self.fresh_tmp("araw");
                let rc = self.fresh_tmp("arc");
                prelude.push_str(&format!(
                    "{}void* {} = NULL;\n{}int {} = isurus_async_await(&{}, &{}, -1, NULL);\n{}if ({} == ISURUS_ASYNC_AWAITED) isurus_task_fail(\"task was already awaited\");\n",
                    pad, raw, pad, rc, h_var, raw, pad, rc
                ));
                if ret_ty == Type::Unit {
                    prelude.push_str(&format!("{}(void){};\n{}(void){};\n", pad, rc, pad, raw));
                    "0".to_string()
                } else {
                    let ret_c = self.c_type(&ret_ty);
                    let aval = self.fresh_tmp("aval");
                    prelude.push_str(&format!(
                        "{}{} {};\n{}memset(&{}, 0, sizeof({}));\n{}if ({} == ISURUS_ASYNC_OK && {} != NULL) {{ {} = *({}*){}; free({}); }}\n",
                        pad, ret_c, aval, pad, aval, aval, pad, rc, raw, aval, ret_c, raw, raw
                    ));
                    aval
                }
            }
            ExprKind::Try(inner) => {
                let inner_ty = self
                    .type_info
                    .expr_types
                    .get(&inner.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Opt(Box::new(Type::I64)));
                let ic = self.emit_expr(inner, f, indent, prelude);
                let ttmp = self.fresh_tmp("try");
                let inner_c = self.c_type(&inner_ty);
                let ret_c = self.c_type(&f.ret_ty);
                prelude.push_str(&format!("{}{} {} = {};\n", pad, inner_c, ttmp, ic));

                // Collect scope joins, zeroize, RC dec, and frame pop for early return
                let mut dec_lines = String::new();
                for entries in self.mock_stack.iter().rev() {
                    dec_lines.push_str(&Self::mock_restore_str(entries, &format!("{}    ", pad)));
                }
                for (sv, _) in self.scope_stack.iter().rev() {
                    dec_lines.push_str(&format!("{}    isurus_scope_join(&{});\n", pad, sv));
                }
                for scope in self.rc_scopes.iter().rev() {
                    for (vname, cty) in scope.iter().rev() {
                        if Self::is_non_owning_rc_tag(&cty) {
                            continue;
                        }
                        dec_lines
                            .push_str(&format!("{}    {}_dec({});\n", pad, cty, vname));
                    }
                }
                for scope in self.zeroize_scopes.iter().rev() {
                    for vname in scope.iter().rev() {
                        dec_lines.push_str(&format!(
                            "{}    isurus_secret_barrier(&{}, sizeof({}));\n{}    isurus_zeroize(&{}, sizeof({}));\n",
                            pad, vname, vname, pad, vname, vname
                        ));
                    }
                }
                for temps in self.temp_drops.iter().rev() {
                    for (tmp, ct) in temps.iter().rev() {
                        dec_lines.push_str(&format!("{}    {}_dec({});\n", pad, ct, tmp));
                    }
                }
                if self.fn_has_frame {
                    dec_lines.push_str(&format!("{}    isurus_frame_pop();\n", pad));
                }

                match &inner_ty {
                    Type::Opt(_) => {
                        prelude.push_str(&format!(
                            "{}if (!{}.is_some) {{\n{}{}    return {}_none();\n{}}}\n",
                            pad, ttmp, dec_lines, pad, ret_c, pad
                        ));
                        format!("{}.value", ttmp)
                    }
                    Type::Res(_, _) => {
                        // The error outlives the local result it came from.
                        if self.is_managed_ty(&inner_ty) && self.borrows(&inner.kind) {
                            dec_lines.insert_str(0, &format!("{pad}    {inner_c}_inc({ttmp});\n"));
                        }
                        prelude.push_str(&format!(
                            "{}if (!{}.is_ok) {{\n{}{}    return {}_err({}.data.err);\n{}}}\n",
                            pad, ttmp, dec_lines, pad, ret_c, ttmp, pad
                        ));
                        format!("{}.data.ok", ttmp)
                    }
                    _ => ttmp,
                }
            }
            ExprKind::Closure {
                params,
                ret_ty,
                uses,
                body,
            } => {
                let cname = self.fresh_tmp("closure");
                let captures = self
                    .type_info
                    .closure_captures
                    .get(&expr.span)
                    .cloned()
                    .unwrap_or_default();
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&expr.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        Type::Fn(
                            params.iter().map(|p| p.ty.clone()).collect(),
                            Box::new(ret_ty.clone()),
                            uses.clone(),
                        )
                    });
                // --- Wave 13 Track 3: Higher-Order & Closures ---
                let (resolved_param_tys, resolved_ret_ty) = match &fn_ty {
                    Type::Fn(ps, r, _) if ps.len() == params.len() => (ps.clone(), (**r).clone()),
                    _ => (
                        params.iter().map(|p| p.ty.clone()).collect(),
                        ret_ty.clone(),
                    ),
                };
                let c_ret = self.c_type(&resolved_ret_ty);
                let fn_ct = self.c_type(&fn_ty);

                let mut c_params: Vec<String> = vec!["void* __env".to_string()];
                c_params.extend(
                    params
                        .iter()
                        .zip(resolved_param_tys.iter())
                        .map(|(pr, rty)| format!("{} {}", self.c_type(rty), pr.name)),
                );

                let env_struct_name = format!("isurus_env_{cname}");
                let env_drop_name = format!("isurus_env_drop_{cname}");
                let mut env_defs = String::new();
                if !captures.is_empty() {
                    env_defs.push_str(&format!("typedef struct {{\n    isurus_closure_env_hdr hdr;\n"));
                    for cap in &captures {
                        env_defs.push_str(&format!("    {} {};\n", self.c_type(&cap.ty), cap.name));
                    }
                    env_defs.push_str(&format!("}} {env_struct_name};\n"));
                    env_defs.push_str(&format!("static void {env_drop_name}(void* __raw) {{\n"));
                    env_defs.push_str(&format!("    {env_struct_name}* __e = ({env_struct_name}*)__raw;\n"));
                    env_defs.push_str("    (void)__e;\n");
                    for cap in &captures {
                        if self.is_managed_ty(&cap.ty) {
                            let cap_ct = self.c_type(&cap.ty);
                            env_defs.push_str(&format!("    {cap_ct}_dec(__e->{});\n", cap.name));
                        }
                        if pqc::contains_secret(&cap.ty) || matches!(cap.ty, Type::Bytes(_)) {
                            env_defs.push_str(&format!(
                                "    isurus_secret_barrier(&__e->{0}, sizeof(__e->{0}));\n    isurus_zeroize(&__e->{0}, sizeof(__e->{0}));\n",
                                cap.name
                            ));
                        }
                    }
                    env_defs.push_str("}\n\n");
                }

                let saved_out = std::mem::take(&mut self.out);
                let saved_rc = std::mem::take(&mut self.rc_scopes);
                let saved_z = std::mem::take(&mut self.zeroize_scopes);
                let saved_loop_rc = std::mem::take(&mut self.loop_rc_depths);
                let saved_hoisted_str_lens = std::mem::take(&mut self.hoisted_str_lens);
                let saved_scopes = std::mem::take(&mut self.scope_stack);
                let saved_mocks = std::mem::take(&mut self.mock_stack);
                let saved_temps = std::mem::take(&mut self.temp_drops);
                let saved_fn_locals = std::mem::take(&mut self.fn_locals);
                let saved_bindings = std::mem::take(&mut self.borrowed_bindings);
                let saved_mock_restore = std::mem::take(&mut self.mock_restore_stack);
                self.rc_scopes.push(Vec::new());
                self.zeroize_scopes.push(Vec::new());
                self.out.push_str(&format!(
                    "static {} {}({}) {{\n",
                    c_ret,
                    cname,
                    c_params.join(", ")
                ));
                if captures.is_empty() {
                    self.out.push_str("    (void)__env;\n");
                } else {
                    self.out.push_str(&format!(
                        "    {env_struct_name}* __e = ({env_struct_name}*)__env;\n"
                    ));
                    for cap in &captures {
                        let cap_ct = self.c_type(&cap.ty);
                        self.out.push_str(&format!(
                            "    {cap_ct} {0} = __e->{0};\n",
                            cap.name
                        ));
                        if matches!(cap.ty, Type::Fn(_, _, _)) {
                            self.fn_locals.insert(cap.name.clone());
                        }
                    }
                }
                let resolved_closure_params: Vec<Param> = params
                    .iter()
                    .zip(resolved_param_tys.iter())
                    .map(|(pr, rty)| Param {
                        name: pr.name.clone(),
                        ty: rty.clone(),
                        span: pr.span,
                    })
                    .collect();
                let closure_fn = FnDecl {
                    is_pub: false,
                    is_extern: false,
                    is_c_abi: false,
                    is_variadic: false,
                    is_no_heap: false,
                    is_async: false,
                    link: None,
                    link_name: None,
                    export_name: None,
                    name: cname.clone(),
                    type_params: Vec::new(),
                    type_param_bounds: Vec::new(),
                    required_trait_impls: Vec::new(),
                    params: resolved_closure_params,
                    ret_ty: resolved_ret_ty,
                    uses: uses.clone(),
                    pre: Vec::new(),
                    post: Vec::new(),
                    body: body.clone(),
                    span: expr.span,
                };
                // A closure need not use every argument it is given.
                for p in params {
                    self.out.push_str(&format!("    (void){};\n", p.name));
                }
                for st in body {
                    self.emit_stmt(st, &closure_fn, 1);
                }
                let top_rc = self.rc_scopes.pop().unwrap_or_default();
                for (vname, cty) in top_rc.into_iter().rev() {
                    if Self::is_non_owning_rc_tag(&cty) {
                        continue;
                    }
                    self.out.push_str(&format!("    {cty}_dec({vname});\n"));
                }
                let top_z = self.zeroize_scopes.pop().unwrap_or_default();
                for vname in top_z.into_iter().rev() {
                    self.out.push_str(&format!(
                        "    isurus_secret_barrier(&{0}, sizeof({0}));\n    isurus_zeroize(&{0}, sizeof({0}));\n",
                        vname
                    ));
                }
                self.out.push_str("}\n\n");
                let fn_def = std::mem::replace(&mut self.out, saved_out);
                self.rc_scopes = saved_rc;
                self.zeroize_scopes = saved_z;
                self.loop_rc_depths = saved_loop_rc;
                self.hoisted_str_lens = saved_hoisted_str_lens;
                self.scope_stack = saved_scopes;
                self.mock_stack = saved_mocks;
                self.temp_drops = saved_temps;
                self.fn_locals = saved_fn_locals;
                self.borrowed_bindings = saved_bindings;
                self.mock_restore_stack = saved_mock_restore;
                self.trampolines.push_str(&env_defs);
                self.trampolines.push_str(&fn_def);

                if captures.is_empty() {
                    format!("(({fn_ct}){{ .fn = {cname}, .env = NULL }})")
                } else {
                    let pad = "    ".repeat(indent);
                    let env_tmp = self.fresh_tmp("cenv");
                    prelude.push_str(&format!(
                        "{pad}{env_struct_name}* {env_tmp} = ({env_struct_name}*)malloc(sizeof({env_struct_name}));\n                         {pad}if (!{env_tmp}) isurus_oom();\n                         {pad}{env_tmp}->hdr.rc = 1;\n                         {pad}{env_tmp}->hdr.drop = {env_drop_name};\n                         {pad}ISURUS_COUNT_LIVE(1);\n"
                    ));
                    for cap in &captures {
                        if self.is_managed_ty(&cap.ty) {
                            let cap_ct = self.c_type(&cap.ty);
                            prelude.push_str(&format!(
                                "{pad}{env_tmp}->{0} = {cap_ct}_inc({0});\n",
                                cap.name
                            ));
                        } else {
                            prelude.push_str(&format!("{pad}{env_tmp}->{0} = {0};\n", cap.name));
                        }
                    }
                    format!("(({fn_ct}){{ .fn = {cname}, .env = (void*){env_tmp} }})")
                }
            }
            // Each branch retains what it borrows, so the result is always owned
            // and `collect_returned_vars` need not look inside.
            ExprKind::If {
                cond,
                then_expr,
                else_expr,
            } => {
                let res_ty = self
                    .type_info
                    .expr_types
                    .get(&expr.span)
                    .cloned()
                    .unwrap_or(Type::I64);
                let rct = self.c_type(&res_ty);
                let cc = self.emit_expr(cond, f, indent, prelude);
                let rtmp = self.fresh_tmp("ifres");
                prelude.push_str(&format!("{pad}{rct} {rtmp};\n{pad}if ({cc}) {{\n"));
                self.emit_branch_value(then_expr, &res_ty, &rtmp, f, indent + 1, prelude);
                prelude.push_str(&format!("{pad}}} else {{\n"));
                self.emit_branch_value(else_expr, &res_ty, &rtmp, f, indent + 1, prelude);
                prelude.push_str(&format!("{pad}}}\n"));
                rtmp
            }
            ExprKind::MatchExpr { scrutinee, arms } => {
                let scrut_ty = self
                    .type_info
                    .expr_types
                    .get(&scrutinee.span)
                    .cloned()
                    .unwrap_or(Type::I64);
                let res_ty = self
                    .type_info
                    .expr_types
                    .get(&expr.span)
                    .cloned()
                    .unwrap_or(Type::I64);
                let sc = self.emit_expr(scrutinee, f, indent, prelude);
                let stmp = self.fresh_tmp("mscrut");
                let rtmp = self.fresh_tmp("mres");
                let sct = self.c_type(&scrut_ty);
                let rct = self.c_type(&res_ty);

                prelude.push_str(&format!("{}{} {} = {};\n", pad, sct, stmp, sc));
                prelude.push_str(&format!("{}{} {};\n", pad, rct, rtmp));
                let has_guards = arms.iter().any(|arm| arm.guard.is_some());
                let matched_var = if has_guards {
                    let mv = self.fresh_tmp("matched");
                    prelude.push_str(&format!("{}int {} = 0;\n", pad, mv));
                    Some(mv)
                } else {
                    None
                };
                for (i, arm) in arms.iter().enumerate() {
                    let mut conds = Vec::new();
                    let mut binds = Vec::new();
                    self.emit_pattern_check(&arm.pattern, &scrut_ty, &stmp, &mut conds, &mut binds);
                    let pat_cond = if conds.is_empty() {
                        "1".to_string()
                    } else {
                        conds.join(" && ")
                    };
                    if let Some(mv) = &matched_var {
                        prelude.push_str(&format!(
                            "{}if (!{} && ({})) {{\n",
                            pad, mv, pat_cond
                        ));
                    } else {
                        let kw = if i == 0 { "if" } else { "else if" };
                        if pat_cond == "1" && i > 0 {
                            prelude.push_str(&format!("{}else {{\n", pad));
                        } else {
                            prelude.push_str(&format!("{}{} ({}) {{\n", pad, kw, pat_cond));
                        }
                    }
                    for bs in &binds {
                        prelude.push_str(&format!("{}    {}\n", pad, bs));
                    }
                    let bindings = self.borrowed_bindings.len();
                    let mut pbinds = Vec::new();
                    arm.pattern.collect_bindings(&mut pbinds);
                    for name in &pbinds {
                        self.borrowed_bindings
                            .push((name.clone(), self.rc_scopes.len()));
                    }
                    let arm_indent = if arm.guard.is_some() {
                        indent + 2
                    } else {
                        indent + 1
                    };
                    let arm_pad = "    ".repeat(arm_indent);
                    if let Some(guard) = &arm.guard {
                        let mut gpre = String::new();
                        let gval = self.emit_expr(guard, f, indent + 1, &mut gpre);
                        prelude.push_str(&gpre);
                        prelude.push_str(&format!("{}    if ({}) {{\n", pad, gval));
                    }
                    if let Some(mv) = &matched_var {
                        prelude.push_str(&format!("{}{} = 1;\n", arm_pad, mv));
                    }
                    let mut arm_pre = String::new();
                    self.begin_temp_drops();
                    let arm_val = self.emit_expr(&arm.expr, f, arm_indent, &mut arm_pre);
                    self.borrowed_bindings.truncate(bindings);
                    prelude.push_str(&arm_pre);
                    let skip_immortal =
                        res_ty == Type::Str && self.is_immortal_str_expr(&arm.expr.kind);
                    let retain_arm = self.is_managed_ty(&res_ty)
                        && self.borrows(&arm.expr.kind)
                        && !skip_immortal;
                    if retain_arm {
                        prelude.push_str(&format!(
                            "{}{} = {}_inc({});\n",
                            arm_pad, rtmp, rct, arm_val
                        ));
                    } else {
                        prelude.push_str(&format!("{}{} = {};\n", arm_pad, rtmp, arm_val));
                    }
                    self.emit_temp_drops_into(prelude, arm_indent);
                    if let Some(name) = secret_pattern_binding(&arm.pattern, &scrut_ty) {
                        prelude.push_str(&format!(
                            "{arm_pad}isurus_secret_barrier(&{name}, sizeof({name}));\n{arm_pad}isurus_zeroize(&{name}, sizeof({name}));\n"
                        ));
                    }
                    if arm.guard.is_some() {
                        prelude.push_str(&format!("{}    }}\n", pad));
                    }
                    prelude.push_str(&format!("{}}}\n", pad));
                }
                // The checker guarantees exhaustiveness (E207), but the C compiler
                // cannot see that the result is assigned on every path.
                let has_unguarded_wc = arms.iter().any(|arm| {
                    arm.guard.is_none()
                        && matches!(arm.pattern, Pattern::Wildcard | Pattern::Bind(_))
                });
                if let Some(mv) = &matched_var {
                    if !has_unguarded_wc {
                        prelude.push_str(&format!("{pad}if (!{}) {{ abort(); }}\n", mv));
                    }
                } else if !has_unguarded_wc {
                    prelude.push_str(&format!("{pad}else {{ abort(); }}\n"));
                }
                self.emit_scrutinee_drop(&scrut_ty, scrutinee, &stmp, &pad, prelude);
                if pqc::contains_secret(&scrut_ty) {
                    prelude.push_str(&format!(
                        "{pad}isurus_secret_barrier(&{stmp}, sizeof({stmp}));\n{pad}isurus_zeroize(&{stmp}, sizeof({stmp}));\n"
                    ));
                }
                rtmp
            }
            ExprKind::Range { .. } => "0".to_string(),
        }
    }

    /// Indexing a vector that an `if`, a slice or `remove` produced must release it,
    /// at the end of the statement: the element read from it is borrowed until
    /// its consumer has taken a reference of its own.
    fn release_indexed_temporary(
        &mut self,
        object: &Expr,
        ty: &Type,
        value: String,
        pad: &str,
        prelude: &mut String,
    ) -> String {
        let made_here = match &object.kind {
            ExprKind::If { .. } => true,
            ExprKind::MethodCall { method, .. } => method == SLICE_METHOD || method == "remove",
            _ => false,
        };
        if !matches!(ty, Type::Vec(_)) || !made_here {
            return value;
        }
        let ct = self.c_type(ty);
        let tmp = self.fresh_tmp("stmp");
        prelude.push_str(&format!("{pad}{ct} {tmp} = {value};\n"));
        if let Some(top) = self.temp_drops.last_mut() {
            top.push((tmp.clone(), ct));
        }
        tmp
    }

    /// Evaluates one branch of an `if` expression into `result`, with its own
    /// temporaries, so that only the taken branch runs.
    fn emit_branch_value(
        &mut self,
        branch: &Expr,
        ty: &Type,
        result: &str,
        f: &FnDecl,
        indent: usize,
        prelude: &mut String,
    ) {
        let pad = "    ".repeat(indent);
        self.begin_temp_drops();
        let mut branch_pre = String::new();
        let value = self.emit_expr(branch, f, indent, &mut branch_pre);
        prelude.push_str(&branch_pre);
        let immortal = *ty == Type::Str && self.is_immortal_str_expr(&branch.kind);
        if self.is_managed_ty(ty) && self.borrows(&branch.kind) && !immortal {
            let ct = self.c_type(ty);
            prelude.push_str(&format!("{pad}{result} = {ct}_inc({value});\n"));
        } else {
            prelude.push_str(&format!("{pad}{result} = {value};\n"));
        }
        self.emit_temp_drops_into(prelude, indent);
    }

    fn emit_bit_count(&self, expr: &Expr, value: &str) -> String {
        if self.type_info.expr_types.get(&expr.span) == Some(&Type::U64) {
            format!("isurus_u64_to_i64({value})")
        } else {
            format!("(int64_t)({value})")
        }
    }

    fn emit_integer_builtin_name(&self, name: &str) -> String {
        if matches!(
            name,
            "print_u8" | "print_u32" | "print_u64" | "arena_mark" | "arena_reset" | "signal_trap_int" | "signal_interrupted" | "str_ends_with" | "json_escape" | "utf8_char_count" | "regex_match" | "time_format_iso8601" | "tcp_listen" | "tcp_listen_addr" | "tcp_accept_timeout" | "tcp_close" | "io_poll_sleep_ms" | "http_set_sock_timeouts" | "reactor_new" | "reactor_add" | "reactor_mod" | "reactor_del" | "reactor_poll" | "reactor_poll_events" | "reactor_last_events" | "reactor_close" | "hwkey_close" | "deception_alert" | "deception_pow_verify" | "u8_to_i64" | "u32_to_i64"
                | "u64_to_i64" | "i64_to_u64" | "human_approve" | "autonomy_budget_check"
        ) && !self.module.functions.iter().any(|fun| fun.name == name)
        {
            format!("isurus_{name}")
        } else if matches!(name, "ai_embed" | "ml_dot" | "ml_cosine_sim")
            && !self.module.functions.iter().any(|fun| fun.name == name)
        {
            format!("isurus_stdlib_{name}")
        } else if let Some(fun) = self.module.functions.iter().find(|fun| fun.name == name && fun.is_extern) {
            fun.link_name.clone().unwrap_or_else(|| crate::loader::extern_link_name(name).to_string())
        } else if let Some(fun) = self.module.functions.iter().find(|fun| fun.name == name && fun.is_c_abi) {
            fun.export_name.clone().unwrap_or_else(|| fun.name.clone())
        } else {
            format!("isurus_fn_{name}")
        }
    }
}

#[allow(dead_code)]
fn pattern_binding(pattern: &Pattern) -> Option<&str> {
    match pattern {
        Pattern::EnumVariant { binding, .. }
        | Pattern::OptSome(binding)
        | Pattern::ResOk(binding)
        | Pattern::ResErr(binding) => binding.as_deref(),
        Pattern::Bind(name) => Some(name.as_str()),
        Pattern::OptNone
        | Pattern::Int(_)
        | Pattern::Str(_)
        | Pattern::Wildcard
        | Pattern::OptSomeNested(_)
        | Pattern::ResOkNested(_)
        | Pattern::ResErrNested(_)
        | Pattern::EnumVariantNested { .. }
        | Pattern::Struct { .. }
        | Pattern::Or(_) => None,
    }
}

fn secret_pattern_binding<'a>(pattern: &'a Pattern, ty: &Type) -> Option<&'a str> {
    let (binding, payload) = match (pattern, ty) {
        (Pattern::ResOk(name), Type::Res(ok, _)) => (name, ok),
        (Pattern::ResErr(name), Type::Res(_, err)) => (name, err),
        (Pattern::OptSome(name), Type::Opt(inner)) => (name, inner),
        _ => return None,
    };
    binding.as_deref().filter(|_| pqc::contains_secret(payload))
}

fn contains_c_ident(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        let before_ok = pos == 0 || !is_ident(bytes[pos - 1]);
        let after = pos + nlen;
        let after_ok = after == bytes.len() || !is_ident(bytes[after]);
        if before_ok && after_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn collect_stmts_mocked_ops(stmts: &[Stmt], out: &mut HashSet<String>) {
    for s in stmts {
        match s {
            Stmt::Mock { handlers, body, .. } => {
                for h in handlers {
                    out.insert(h.op_name.clone());
                }
                collect_stmts_mocked_ops(body, out);
            }
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_stmts_mocked_ops(then_body, out);
                collect_stmts_mocked_ops(else_body, out);
            }
            Stmt::While { body, .. } | Stmt::For { body, .. } | Stmt::Scope { body, .. } => {
                collect_stmts_mocked_ops(body, out);
            }
            Stmt::Match { arms, .. } => {
                for arm in arms {
                    collect_stmts_mocked_ops(&arm.body, out);
                }
            }
            _ => {}
        }
    }
}

fn collect_module_mocked_ops(module: &Module) -> HashSet<String> {
    let mut ops = HashSet::new();
    for f in &module.functions {
        collect_stmts_mocked_ops(&f.body, &mut ops);
    }
    ops
}

pub(crate) fn module_has_mock(module: &Module) -> bool {
    !collect_module_mocked_ops(module).is_empty()
}

impl<'a> CGen<'a> {
    fn emit_mock_restores(&mut self, pad: &str) {
        for frame in self.mock_restore_stack.iter().rev() {
            for (op, prev_active, prev_fn) in frame.iter().rev() {
                self.out.push_str(&format!(
                    "{}__isurus_mock_active_{} = {};\n",
                    pad, op, prev_active
                ));
                self.out.push_str(&format!(
                    "{}__isurus_mock_fn_{} = {};\n",
                    pad, op, prev_fn
                ));
            }
        }
    }

    fn emit_mock_defs(&mut self) {
        let mut ops: Vec<String> = self.mocked_ops.iter().cloned().collect();
        ops.sort();
        for op in &ops {
            let Some((_, params, ret)) = crate::checker::mock_op_spec(op) else {
                continue;
            };
            let fn_ty = Type::Fn(params.clone(), Box::new(ret.clone()), Vec::new());
            let fn_ct = self.c_type(&fn_ty);
            let ret_ct = self.c_type(&ret);
            self.out.push_str(&format!(
                "static bool __isurus_mock_active_{op} = false;\nstatic {fn_ct} __isurus_mock_fn_{op};\n"
            ));
            let c_params: Vec<String> = params
                .iter()
                .enumerate()
                .map(|(i, t)| format!("{} __a{}", self.c_type(t), i))
                .collect();
            let p_str = if c_params.is_empty() {
                "void".to_string()
            } else {
                c_params.join(", ")
            };
            let call_args: Vec<String> = (0..params.len()).map(|i| format!("__a{}", i)).collect();
            let mut fn_call_args = vec![format!("__isurus_mock_fn_{op}.env")];
            fn_call_args.extend(call_args.iter().cloned());
            let fallback = match op.as_str() {
                "clock_now_ms" => "return isurus_clock_now_ms();".to_string(),
                "clock_now_s" => "return isurus_clock_now_s();".to_string(),
                "clock_now_ns" => "return isurus_clock_now_ns();".to_string(),
                "env_get" => "if (isurus_mock_env_get_fn != NULL) { return ((isurus_opt_str (*)(void*, isurus_str))isurus_mock_env_get_fn)(isurus_mock_env_get_env, __a0); } isurus_str v = isurus_raw_env_get(__a0); return v ? isurus_opt_str_some(v) : isurus_opt_str_none();".to_string(),
                "fs_read" => "if (isurus_mock_fs_read_fn != NULL) { return ((isurus_res_str_str (*)(void*, isurus_str))isurus_mock_fs_read_fn)(isurus_mock_fs_read_env, __a0); } char* b = isurus_raw_fs_read(__a0); return b ? isurus_res_str_str_ok(b) : isurus_res_str_str_err(\"fs_read failed\");".to_string(),
                "fs_write" => "int64_t n = isurus_raw_fs_write(__a0, __a1); return n >= 0 ? isurus_res_i64_str_ok(n) : isurus_res_i64_str_err(\"fs_write failed\");".to_string(),
                "http_get" => "if (isurus_mock_http_get_fn != NULL) { return ((isurus_res_str_str (*)(void*, isurus_str))isurus_mock_http_get_fn)(isurus_mock_http_get_env, __a0); } char* b = isurus_raw_http_get(__a0); return b ? isurus_res_str_str_ok(b) : isurus_res_str_str_err(\"http_get failed\");".to_string(),
                "http_post" => "char* b = isurus_raw_http_post(__a0, __a1); return b ? isurus_res_str_str_ok(b) : isurus_res_str_str_err(\"http_post failed\");".to_string(),
                "print" => "isurus_print(__a0);".to_string(),
                "csprng_u64" => "return isurus_csprng_u64();".to_string(),
                _ => continue,
            };
            if ret == Type::Unit {
                self.out.push_str(&format!(
                    "static inline void __isurus_call_{op}({p_str}) {{\n    if (__isurus_mock_active_{op}) {{ __isurus_mock_fn_{op}.fn({}); return; }}\n    {fallback}\n}}\n",
                    fn_call_args.join(", ")
                ));
            } else {
                self.out.push_str(&format!(
                    "static inline {ret_ct} __isurus_call_{op}({p_str}) {{\n    if (__isurus_mock_active_{op}) {{ return __isurus_mock_fn_{op}.fn({}); }}\n    {fallback}\n}}\n",
                    fn_call_args.join(", ")
                ));
            }
        }
        self.out.push_str("static void isurus_reset_mocks(void) {\n");
        for op in &ops {
            self.out
                .push_str(&format!("    __isurus_mock_active_{op} = false;\n"));
        }
        self.out.push_str("}\n\n");
    }

    // --- Wave 13 Track 3: Higher-Order & Closures ---
    #[allow(clippy::too_many_arguments)]
    fn emit_vec_hof_method(
        &mut self,
        call_expr: &Expr,
        receiver: &Expr,
        recv_ty: &Type,
        rc: &str,
        method: &str,
        args: &[Expr],
        f: &FnDecl,
        indent: usize,
        prelude: &mut String,
    ) -> String {
        let pad = "    ".repeat(indent);
        let elem_ty = match recv_ty {
            Type::Vec(inner) => (**inner).clone(),
            _ => return rc.to_string(),
        };
        let vc = self.c_type(recv_ty);
        let elem_ct = self.c_type(&elem_ty);
        let src = self.maybe_materialize_temp(receiver, rc.to_string(), indent, prelude);
        let idx = self.fresh_tmp("hi");
        let len_tmp = self.fresh_tmp("hlen");

        match method {
            "map" => {
                let fn_arg = &args[0];
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Fn(vec![elem_ty.clone()], Box::new(elem_ty.clone()), Vec::new()));
                let fn_ct = self.c_type(&fn_ty);
                let out_ty = self
                    .type_info
                    .expr_types
                    .get(&call_expr.span)
                    .cloned()
                    .unwrap_or_else(|| recv_ty.clone());
                let out_vc = self.c_type(&out_ty);
                let out_elem_ty = match &out_ty {
                    Type::Vec(inner) => (**inner).clone(),
                    _ => elem_ty.clone(),
                };
                let out_elem_ct = self.c_type(&out_elem_ty);

                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                let fn_tmp = self.fresh_tmp("hfn");
                prelude.push_str(&format!("{pad}{fn_ct} {fn_tmp} = {fn_c};\n"));
                let out = self.fresh_tmp("hmap");
                let ev = self.fresh_tmp("he");
                let mv = self.fresh_tmp("hm");
                prelude.push_str(&format!("{pad}{out_vc} {out} = {out_vc}_new();\n"));
                prelude.push_str(&format!("{pad}int64_t {len_tmp} = {vc}_len({src});\n"));
                prelude.push_str(&format!(
                    "{pad}for (int64_t {idx} = 0; {idx} < {len_tmp}; {idx}++) {{\n"
                ));
                prelude.push_str(&format!("{pad}    {elem_ct} {ev} = {vc}_at({src}, {idx});\n"));
                prelude.push_str(&format!(
                    "{pad}    {out_elem_ct} {mv} = {fn_tmp}.fn({fn_tmp}.env, {ev});\n"
                ));
                prelude.push_str(&format!("{pad}    {out} = {out_vc}_push({out}, {mv});\n"));
                if self.is_managed_ty(&out_elem_ty) {
                    prelude.push_str(&format!("{pad}    {out_elem_ct}_dec({mv});\n"));
                }
                prelude.push_str(&format!("{pad}}}\n"));
                if !self.borrows(&fn_arg.kind) {
                    prelude.push_str(&format!("{pad}{fn_ct}_dec({fn_tmp});\n"));
                }
                out
            }
            "filter" => {
                let fn_arg = &args[0];
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Fn(vec![elem_ty.clone()], Box::new(Type::Bool), Vec::new()));
                let fn_ct = self.c_type(&fn_ty);

                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                let fn_tmp = self.fresh_tmp("hfn");
                prelude.push_str(&format!("{pad}{fn_ct} {fn_tmp} = {fn_c};\n"));
                let out = self.fresh_tmp("hfilt");
                let ev = self.fresh_tmp("he");
                prelude.push_str(&format!("{pad}{vc} {out} = {vc}_new();\n"));
                prelude.push_str(&format!("{pad}int64_t {len_tmp} = {vc}_len({src});\n"));
                prelude.push_str(&format!(
                    "{pad}for (int64_t {idx} = 0; {idx} < {len_tmp}; {idx}++) {{\n"
                ));
                prelude.push_str(&format!("{pad}    {elem_ct} {ev} = {vc}_at({src}, {idx});\n"));
                prelude.push_str(&format!(
                    "{pad}    if ({fn_tmp}.fn({fn_tmp}.env, {ev})) {{ {out} = {vc}_push({out}, {ev}); }}\n"
                ));
                prelude.push_str(&format!("{pad}}}\n"));
                if !self.borrows(&fn_arg.kind) {
                    prelude.push_str(&format!("{pad}{fn_ct}_dec({fn_tmp});\n"));
                }
                out
            }
            "fold" => {
                let init_arg = &args[0];
                let fn_arg = &args[1];
                let acc_ty = self
                    .type_info
                    .expr_types
                    .get(&call_expr.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        self.type_info
                            .expr_types
                            .get(&init_arg.span)
                            .cloned()
                            .unwrap_or(Type::I64)
                    });
                let acc_ct = self.c_type(&acc_ty);
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        Type::Fn(
                            vec![acc_ty.clone(), elem_ty.clone()],
                            Box::new(acc_ty.clone()),
                            Vec::new(),
                        )
                    });
                let fn_ct = self.c_type(&fn_ty);

                let init_c = self.emit_expr(init_arg, f, indent, prelude);
                let acc = self.fresh_tmp("hacc");
                prelude.push_str(&format!("{pad}{acc_ct} {acc} = {init_c};\n"));
                if self.is_managed_ty(&acc_ty)
                    && (self.borrows(&init_arg.kind)
                        || self.is_immortal_str_expr(&init_arg.kind))
                {
                    prelude.push_str(&format!("{pad}{acc} = {acc_ct}_inc({acc});\n"));
                }
                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                let fn_tmp = self.fresh_tmp("hfn");
                prelude.push_str(&format!("{pad}{fn_ct} {fn_tmp} = {fn_c};\n"));
                let ev = self.fresh_tmp("he");
                let next = self.fresh_tmp("hnext");
                prelude.push_str(&format!("{pad}int64_t {len_tmp} = {vc}_len({src});\n"));
                prelude.push_str(&format!(
                    "{pad}for (int64_t {idx} = 0; {idx} < {len_tmp}; {idx}++) {{\n"
                ));
                prelude.push_str(&format!("{pad}    {elem_ct} {ev} = {vc}_at({src}, {idx});\n"));
                prelude.push_str(&format!(
                    "{pad}    {acc_ct} {next} = {fn_tmp}.fn({fn_tmp}.env, {acc}, {ev});\n"
                ));
                if self.is_managed_ty(&acc_ty) {
                    prelude.push_str(&format!("{pad}    {acc_ct}_dec({acc});\n"));
                }
                prelude.push_str(&format!("{pad}    {acc} = {next};\n"));
                prelude.push_str(&format!("{pad}}}\n"));
                if !self.borrows(&fn_arg.kind) {
                    prelude.push_str(&format!("{pad}{fn_ct}_dec({fn_tmp});\n"));
                }
                acc
            }
            "any" | "all" => {
                let is_any = method == "any";
                let fn_arg = &args[0];
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| Type::Fn(vec![elem_ty.clone()], Box::new(Type::Bool), Vec::new()));
                let fn_ct = self.c_type(&fn_ty);

                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                let fn_tmp = self.fresh_tmp("hfn");
                prelude.push_str(&format!("{pad}{fn_ct} {fn_tmp} = {fn_c};\n"));
                let res = self.fresh_tmp("hres");
                let ev = self.fresh_tmp("he");
                prelude.push_str(&format!(
                    "{pad}bool {res} = {};\n",
                    if is_any { "false" } else { "true" }
                ));
                prelude.push_str(&format!("{pad}int64_t {len_tmp} = {vc}_len({src});\n"));
                prelude.push_str(&format!(
                    "{pad}for (int64_t {idx} = 0; {idx} < {len_tmp}; {idx}++) {{\n"
                ));
                prelude.push_str(&format!("{pad}    {elem_ct} {ev} = {vc}_at({src}, {idx});\n"));
                if is_any {
                    prelude.push_str(&format!(
                        "{pad}    if ({fn_tmp}.fn({fn_tmp}.env, {ev})) {{ {res} = true; break; }}\n"
                    ));
                } else {
                    prelude.push_str(&format!(
                        "{pad}    if (!{fn_tmp}.fn({fn_tmp}.env, {ev})) {{ {res} = false; break; }}\n"
                    ));
                }
                prelude.push_str(&format!("{pad}}}\n"));
                if !self.borrows(&fn_arg.kind) {
                    prelude.push_str(&format!("{pad}{fn_ct}_dec({fn_tmp});\n"));
                }
                res
            }
            "find" => {
                let fn_arg = &args[0];
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        Type::Fn(vec![elem_ty.clone()], Box::new(Type::Bool), Vec::new())
                    });
                let fn_ct = self.c_type(&fn_ty);
                let opt_ty = Type::Opt(Box::new(elem_ty.clone()));
                let opt_ct = self.c_type(&opt_ty);

                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                let fn_tmp = self.fresh_tmp("hfn");
                prelude.push_str(&format!("{pad}{fn_ct} {fn_tmp} = {fn_c};\n"));
                let res = self.fresh_tmp("hfind");
                let ev = self.fresh_tmp("he");
                prelude.push_str(&format!("{pad}{opt_ct} {res} = {opt_ct}_none();\n"));
                prelude.push_str(&format!("{pad}int64_t {len_tmp} = {vc}_len({src});\n"));
                prelude.push_str(&format!(
                    "{pad}for (int64_t {idx} = 0; {idx} < {len_tmp}; {idx}++) {{\n"
                ));
                prelude.push_str(&format!("{pad}    {elem_ct} {ev} = {vc}_at({src}, {idx});\n"));
                let some_val = if self.is_managed_ty(&elem_ty) {
                    format!("{elem_ct}_inc({ev})")
                } else {
                    ev.clone()
                };
                prelude.push_str(&format!(
                    "{pad}    if ({fn_tmp}.fn({fn_tmp}.env, {ev})) {{ {res} = {opt_ct}_some({some_val}); break; }}\n"
                ));
                prelude.push_str(&format!("{pad}}}\n"));
                if !self.borrows(&fn_arg.kind) {
                    prelude.push_str(&format!("{pad}{fn_ct}_dec({fn_tmp});\n"));
                }
                res
            }
            "count" => {
                let fn_arg = &args[0];
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        Type::Fn(vec![elem_ty.clone()], Box::new(Type::Bool), Vec::new())
                    });
                let fn_ct = self.c_type(&fn_ty);

                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                let fn_tmp = self.fresh_tmp("hfn");
                prelude.push_str(&format!("{pad}{fn_ct} {fn_tmp} = {fn_c};\n"));
                let res = self.fresh_tmp("hcnt");
                let ev = self.fresh_tmp("he");
                prelude.push_str(&format!("{pad}int64_t {res} = 0;\n"));
                prelude.push_str(&format!("{pad}int64_t {len_tmp} = {vc}_len({src});\n"));
                prelude.push_str(&format!(
                    "{pad}for (int64_t {idx} = 0; {idx} < {len_tmp}; {idx}++) {{\n"
                ));
                prelude.push_str(&format!("{pad}    {elem_ct} {ev} = {vc}_at({src}, {idx});\n"));
                prelude.push_str(&format!(
                    "{pad}    if ({fn_tmp}.fn({fn_tmp}.env, {ev})) {{ {res}++; }}\n"
                ));
                prelude.push_str(&format!("{pad}}}\n"));
                if !self.borrows(&fn_arg.kind) {
                    prelude.push_str(&format!("{pad}{fn_ct}_dec({fn_tmp});\n"));
                }
                res
            }
            "flat_map" => {
                let fn_arg = &args[0];
                let out_ty = self
                    .type_info
                    .expr_types
                    .get(&call_expr.span)
                    .cloned()
                    .unwrap_or_else(|| recv_ty.clone());
                let out_vc = self.c_type(&out_ty);
                let out_elem_ty = match &out_ty {
                    Type::Vec(inner) => (**inner).clone(),
                    _ => elem_ty.clone(),
                };
                let out_elem_ct = self.c_type(&out_elem_ty);
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        Type::Fn(vec![elem_ty.clone()], Box::new(out_ty.clone()), Vec::new())
                    });
                let fn_ct = self.c_type(&fn_ty);

                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                let fn_tmp = self.fresh_tmp("hfn");
                prelude.push_str(&format!("{pad}{fn_ct} {fn_tmp} = {fn_c};\n"));
                let out = self.fresh_tmp("hfmap");
                let ev = self.fresh_tmp("he");
                let mv = self.fresh_tmp("hinner");
                let mlen = self.fresh_tmp("hilen");
                let jidx = self.fresh_tmp("hj");
                let me = self.fresh_tmp("hie");
                prelude.push_str(&format!("{pad}{out_vc} {out} = {out_vc}_new();\n"));
                prelude.push_str(&format!("{pad}int64_t {len_tmp} = {vc}_len({src});\n"));
                prelude.push_str(&format!(
                    "{pad}for (int64_t {idx} = 0; {idx} < {len_tmp}; {idx}++) {{\n"
                ));
                prelude.push_str(&format!("{pad}    {elem_ct} {ev} = {vc}_at({src}, {idx});\n"));
                prelude.push_str(&format!(
                    "{pad}    {out_vc} {mv} = {fn_tmp}.fn({fn_tmp}.env, {ev});\n"
                ));
                prelude.push_str(&format!("{pad}    int64_t {mlen} = {out_vc}_len({mv});\n"));
                prelude.push_str(&format!(
                    "{pad}    for (int64_t {jidx} = 0; {jidx} < {mlen}; {jidx}++) {{\n"
                ));
                prelude.push_str(&format!(
                    "{pad}        {out_elem_ct} {me} = {out_vc}_at({mv}, {jidx});\n"
                ));
                prelude.push_str(&format!("{pad}        {out} = {out_vc}_push({out}, {me});\n"));
                prelude.push_str(&format!("{pad}    }}\n"));
                prelude.push_str(&format!("{pad}    {out_vc}_dec({mv});\n"));
                prelude.push_str(&format!("{pad}}}\n"));
                if !self.borrows(&fn_arg.kind) {
                    prelude.push_str(&format!("{pad}{fn_ct}_dec({fn_tmp});\n"));
                }
                out
            }
            _ => rc.to_string(),
        }
    }

    // --- Wave 15 Track 3: Zero-Allocation Lazy Iterator Fusion ---
    fn emit_fused_iter_pipeline(
        &mut self,
        call_expr: &Expr,
        receiver: &Expr,
        terminal: &str,
        term_args: &[Expr],
        f: &FnDecl,
        indent: usize,
        prelude: &mut String,
    ) -> String {
        enum IterStage<'a> {
            Filter {
                fn_arg: &'a Expr,
                elem_ty: Type,
            },
            Map {
                fn_arg: &'a Expr,
                in_ty: Type,
                out_ty: Type,
            },
            Take {
                n_arg: &'a Expr,
            },
            Skip {
                n_arg: &'a Expr,
            },
        }

        let pad = "    ".repeat(indent);

        // Unwind the lazy iterator chain backwards back to `<vec>.iter()`.
        let mut stages: Vec<IterStage<'_>> = Vec::new();
        let mut cur = receiver;
        let root_vec_expr: &Expr = loop {
            match &cur.kind {
                ExprKind::MethodCall {
                    receiver: inner_recv,
                    method,
                    args,
                } => match method.as_str() {
                    "iter" => {
                        break inner_recv;
                    }
                    "filter" => {
                        let elem_ty = match self.type_info.expr_types.get(&cur.span) {
                            Some(Type::Iter(inner)) => (**inner).clone(),
                            _ => Type::I64,
                        };
                        stages.push(IterStage::Filter {
                            fn_arg: &args[0],
                            elem_ty,
                        });
                        cur = inner_recv;
                    }
                    "map" => {
                        let in_ty = match self.type_info.expr_types.get(&inner_recv.span) {
                            Some(Type::Iter(inner)) => (**inner).clone(),
                            _ => Type::I64,
                        };
                        let out_ty = match self.type_info.expr_types.get(&cur.span) {
                            Some(Type::Iter(inner)) => (**inner).clone(),
                            _ => in_ty.clone(),
                        };
                        stages.push(IterStage::Map {
                            fn_arg: &args[0],
                            in_ty,
                            out_ty,
                        });
                        cur = inner_recv;
                    }
                    "take" => {
                        stages.push(IterStage::Take { n_arg: &args[0] });
                        cur = inner_recv;
                    }
                    "skip" => {
                        stages.push(IterStage::Skip { n_arg: &args[0] });
                        cur = inner_recv;
                    }
                    other => panic!("unsupported lazy iterator stage: {}", other),
                },
                _ => panic!("lazy iterator pipeline must originate from vec.iter()"),
            }
        };
        stages.reverse();

        let src_vec_ty = self
            .type_info
            .expr_types
            .get(&root_vec_expr.span)
            .cloned()
            .unwrap_or_else(|| Type::Vec(Box::new(Type::I64)));
        let src_elem_ty = match &src_vec_ty {
            Type::Vec(inner) => (**inner).clone(),
            _ => Type::I64,
        };
        let src_vc = self.c_type(&src_vec_ty);
        let src_elem_ct = self.c_type(&src_elem_ty);

        let src_raw = self.emit_expr(root_vec_expr, f, indent, prelude);
        let src = self.maybe_materialize_temp(root_vec_expr, src_raw, indent, prelude);

        // Pre-emit stage state variables & closures outside the fused loop.
        struct PreparedStage {
            kind: PreparedStageKind,
        }
        enum PreparedStageKind {
            Filter {
                fn_tmp: String,
            },
            Map {
                fn_tmp: String,
                out_ty: Type,
                out_ct: String,
            },
            Take {
                limit_tmp: String,
                seen_tmp: String,
            },
            Skip {
                limit_tmp: String,
                seen_tmp: String,
            },
        }

        let mut prepared_stages = Vec::with_capacity(stages.len());
        let mut owned_closures: Vec<(String, String)> = Vec::new(); // (c_type, tmp_var)

        for st in &stages {
            match st {
                IterStage::Filter { fn_arg, elem_ty } => {
                    let fn_ty = self
                        .type_info
                        .expr_types
                        .get(&fn_arg.span)
                        .cloned()
                        .unwrap_or_else(|| {
                            Type::Fn(vec![elem_ty.clone()], Box::new(Type::Bool), Vec::new())
                        });
                    let fn_ct = self.c_type(&fn_ty);
                    let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                    let fn_tmp = self.fresh_tmp("ifn");
                    prelude.push_str(&format!("{pad}{fn_ct} {fn_tmp} = {fn_c};\n"));
                    if !self.borrows(&fn_arg.kind) {
                        owned_closures.push((fn_ct, fn_tmp.clone()));
                    }
                    prepared_stages.push(PreparedStage {
                        kind: PreparedStageKind::Filter { fn_tmp },
                    });
                }
                IterStage::Map {
                    fn_arg,
                    in_ty,
                    out_ty,
                } => {
                    let fn_ty = self
                        .type_info
                        .expr_types
                        .get(&fn_arg.span)
                        .cloned()
                        .unwrap_or_else(|| {
                            Type::Fn(vec![in_ty.clone()], Box::new(out_ty.clone()), Vec::new())
                        });
                    let fn_ct = self.c_type(&fn_ty);
                    let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                    let fn_tmp = self.fresh_tmp("ifn");
                    prelude.push_str(&format!("{pad}{fn_ct} {fn_tmp} = {fn_c};\n"));
                    if !self.borrows(&fn_arg.kind) {
                        owned_closures.push((fn_ct, fn_tmp.clone()));
                    }
                    let out_ct = self.c_type(out_ty);
                    prepared_stages.push(PreparedStage {
                        kind: PreparedStageKind::Map {
                            fn_tmp,
                            out_ty: out_ty.clone(),
                            out_ct,
                        },
                    });
                }
                IterStage::Take { n_arg } => {
                    let n_c = self.emit_expr(n_arg, f, indent, prelude);
                    let limit_tmp = self.fresh_tmp("itakelim");
                    let seen_tmp = self.fresh_tmp("itakeseen");
                    prelude.push_str(&format!("{pad}int64_t {limit_tmp} = {n_c};\n"));
                    prelude.push_str(&format!("{pad}int64_t {seen_tmp} = 0;\n"));
                    prepared_stages.push(PreparedStage {
                        kind: PreparedStageKind::Take {
                            limit_tmp,
                            seen_tmp,
                        },
                    });
                }
                IterStage::Skip { n_arg } => {
                    let n_c = self.emit_expr(n_arg, f, indent, prelude);
                    let limit_tmp = self.fresh_tmp("iskiplim");
                    let seen_tmp = self.fresh_tmp("iskipseen");
                    prelude.push_str(&format!("{pad}int64_t {limit_tmp} = {n_c};\n"));
                    prelude.push_str(&format!("{pad}int64_t {seen_tmp} = 0;\n"));
                    prepared_stages.push(PreparedStage {
                        kind: PreparedStageKind::Skip {
                            limit_tmp,
                            seen_tmp,
                        },
                    });
                }
            }
        }

        // Determine final element type leaving the stage pipeline.
        let final_elem_ty = match self.type_info.expr_types.get(&receiver.span) {
            Some(Type::Iter(inner)) => (**inner).clone(),
            _ => src_elem_ty.clone(),
        };
        let final_elem_ct = self.c_type(&final_elem_ty);

        // Pre-emit terminal accumulator / closure outside the fused loop.
        let res_var: String;
        let mut term_fn_tmp = String::new();
        let mut acc_ty_opt: Option<Type> = None;
        let mut out_vc_opt: Option<String> = None;
        let mut opt_ct_opt: Option<String> = None;

        match terminal {
            "collect" => {
                let out_ty = Type::Vec(Box::new(final_elem_ty.clone()));
                let out_vc = self.c_type(&out_ty);
                res_var = self.fresh_tmp("icol");
                prelude.push_str(&format!("{pad}{out_vc} {res_var} = {out_vc}_new();\n"));
                out_vc_opt = Some(out_vc);
            }
            "count" => {
                res_var = self.fresh_tmp("icnt");
                prelude.push_str(&format!("{pad}int64_t {res_var} = 0;\n"));
            }
            "sum" => {
                res_var = self.fresh_tmp("isum");
                let zero = match final_elem_ty {
                    Type::F32 => "0.0f",
                    Type::F64 => "0.0",
                    _ => "0",
                };
                prelude.push_str(&format!("{pad}{final_elem_ct} {res_var} = {zero};\n"));
            }
            "fold" => {
                let init_arg = &term_args[0];
                let fn_arg = &term_args[1];
                let acc_ty = self
                    .type_info
                    .expr_types
                    .get(&call_expr.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        self.type_info
                            .expr_types
                            .get(&init_arg.span)
                            .cloned()
                            .unwrap_or(Type::I64)
                    });
                let acc_ct = self.c_type(&acc_ty);
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        Type::Fn(
                            vec![acc_ty.clone(), final_elem_ty.clone()],
                            Box::new(acc_ty.clone()),
                            Vec::new(),
                        )
                    });
                let fn_ct = self.c_type(&fn_ty);
                let init_c = self.emit_expr(init_arg, f, indent, prelude);
                res_var = self.fresh_tmp("iacc");
                prelude.push_str(&format!("{pad}{acc_ct} {res_var} = {init_c};\n"));
                if self.is_managed_ty(&acc_ty)
                    && (self.borrows(&init_arg.kind)
                        || self.is_immortal_str_expr(&init_arg.kind))
                {
                    prelude.push_str(&format!("{pad}{res_var} = {acc_ct}_inc({res_var});\n"));
                }
                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                term_fn_tmp = self.fresh_tmp("ifn");
                prelude.push_str(&format!("{pad}{fn_ct} {term_fn_tmp} = {fn_c};\n"));
                if !self.borrows(&fn_arg.kind) {
                    owned_closures.push((fn_ct, term_fn_tmp.clone()));
                }
                acc_ty_opt = Some(acc_ty);
            }
            "any" | "all" => {
                let is_any = terminal == "any";
                let fn_arg = &term_args[0];
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        Type::Fn(
                            vec![final_elem_ty.clone()],
                            Box::new(Type::Bool),
                            Vec::new(),
                        )
                    });
                let fn_ct = self.c_type(&fn_ty);
                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                term_fn_tmp = self.fresh_tmp("ifn");
                prelude.push_str(&format!("{pad}{fn_ct} {term_fn_tmp} = {fn_c};\n"));
                if !self.borrows(&fn_arg.kind) {
                    owned_closures.push((fn_ct, term_fn_tmp.clone()));
                }
                res_var = self.fresh_tmp("ibool");
                prelude.push_str(&format!(
                    "{pad}bool {res_var} = {};\n",
                    if is_any { "false" } else { "true" }
                ));
            }
            "find" => {
                let fn_arg = &term_args[0];
                let fn_ty = self
                    .type_info
                    .expr_types
                    .get(&fn_arg.span)
                    .cloned()
                    .unwrap_or_else(|| {
                        Type::Fn(
                            vec![final_elem_ty.clone()],
                            Box::new(Type::Bool),
                            Vec::new(),
                        )
                    });
                let fn_ct = self.c_type(&fn_ty);
                let fn_c = self.emit_expr(fn_arg, f, indent, prelude);
                term_fn_tmp = self.fresh_tmp("ifn");
                prelude.push_str(&format!("{pad}{fn_ct} {term_fn_tmp} = {fn_c};\n"));
                if !self.borrows(&fn_arg.kind) {
                    owned_closures.push((fn_ct, term_fn_tmp.clone()));
                }
                let opt_ty = Type::Opt(Box::new(final_elem_ty.clone()));
                let opt_ct = self.c_type(&opt_ty);
                res_var = self.fresh_tmp("ifind");
                prelude.push_str(&format!("{pad}{opt_ct} {res_var} = {opt_ct}_none();\n"));
                opt_ct_opt = Some(opt_ct);
            }
            other => panic!("unsupported iterator terminal: {}", other),
        }

        // Emit ONE single fused C99 `for` loop!
        let idx = self.fresh_tmp("ii");
        let len_tmp = self.fresh_tmp("ilen");
        let mut cur_var = self.fresh_tmp("ie");
        let mut cur_ty = src_elem_ty.clone();
        let mut cur_ct = src_elem_ct.clone();
        let mut cur_owned = false; // vc_at() borrows element from source vec

        prelude.push_str(&format!("{pad}int64_t {len_tmp} = {src_vc}_len({src});\n"));
        prelude.push_str(&format!(
            "{pad}for (int64_t {idx} = 0; {idx} < {len_tmp}; {idx}++) {{\n"
        ));
        prelude.push_str(&format!(
            "{pad}    {cur_ct} {cur_var} = {src_vc}_at({src}, {idx});\n"
        ));

        for st in &prepared_stages {
            match &st.kind {
                PreparedStageKind::Skip {
                    limit_tmp,
                    seen_tmp,
                } => {
                    let dec_stmt = if cur_owned && self.is_managed_ty(&cur_ty) {
                        format!("{cur_ct}_dec({cur_var}); ")
                    } else {
                        String::new()
                    };
                    prelude.push_str(&format!(
                        "{pad}    if ({seen_tmp} < {limit_tmp}) {{ {seen_tmp}++; {dec_stmt}continue; }}\n"
                    ));
                }
                PreparedStageKind::Take {
                    limit_tmp,
                    seen_tmp,
                } => {
                    let dec_stmt = if cur_owned && self.is_managed_ty(&cur_ty) {
                        format!("{cur_ct}_dec({cur_var}); ")
                    } else {
                        String::new()
                    };
                    prelude.push_str(&format!(
                        "{pad}    if ({seen_tmp} >= {limit_tmp}) {{ {dec_stmt}break; }}\n"
                    ));
                    prelude.push_str(&format!("{pad}    {seen_tmp}++;\n"));
                }
                PreparedStageKind::Filter { fn_tmp } => {
                    let dec_stmt = if cur_owned && self.is_managed_ty(&cur_ty) {
                        format!("{cur_ct}_dec({cur_var}); ")
                    } else {
                        String::new()
                    };
                    prelude.push_str(&format!(
                        "{pad}    if (!{fn_tmp}.fn({fn_tmp}.env, {cur_var})) {{ {dec_stmt}continue; }}\n"
                    ));
                }
                PreparedStageKind::Map {
                    fn_tmp,
                    out_ty,
                    out_ct,
                } => {
                    let next_var = self.fresh_tmp("im");
                    prelude.push_str(&format!(
                        "{pad}    {out_ct} {next_var} = {fn_tmp}.fn({fn_tmp}.env, {cur_var});\n"
                    ));
                    if cur_owned && self.is_managed_ty(&cur_ty) {
                        prelude.push_str(&format!("{pad}    {cur_ct}_dec({cur_var});\n"));
                    }
                    cur_var = next_var;
                    cur_ty = out_ty.clone();
                    cur_ct = out_ct.clone();
                    cur_owned = true;
                }
            }
        }

        // Terminal consumer body inside the same fused loop.
        match terminal {
            "collect" => {
                let out_vc = out_vc_opt.as_ref().unwrap();
                prelude.push_str(&format!(
                    "{pad}    {res_var} = {out_vc}_push({res_var}, {cur_var});\n"
                ));
                if cur_owned && self.is_managed_ty(&cur_ty) {
                    prelude.push_str(&format!("{pad}    {cur_ct}_dec({cur_var});\n"));
                }
            }
            "count" => {
                prelude.push_str(&format!("{pad}    {res_var}++;\n"));
                if cur_owned && self.is_managed_ty(&cur_ty) {
                    prelude.push_str(&format!("{pad}    {cur_ct}_dec({cur_var});\n"));
                }
            }
            "sum" => {
                prelude.push_str(&format!("{pad}    {res_var} += {cur_var};\n"));
            }
            "fold" => {
                let acc_ty = acc_ty_opt.as_ref().unwrap();
                let acc_ct = self.c_type(acc_ty);
                let next_acc = self.fresh_tmp("inext");
                prelude.push_str(&format!(
                    "{pad}    {acc_ct} {next_acc} = {term_fn_tmp}.fn({term_fn_tmp}.env, {res_var}, {cur_var});\n"
                ));
                if self.is_managed_ty(acc_ty) {
                    prelude.push_str(&format!("{pad}    {acc_ct}_dec({res_var});\n"));
                }
                prelude.push_str(&format!("{pad}    {res_var} = {next_acc};\n"));
                if cur_owned && self.is_managed_ty(&cur_ty) {
                    prelude.push_str(&format!("{pad}    {cur_ct}_dec({cur_var});\n"));
                }
            }
            "any" => {
                let dec_stmt = if cur_owned && self.is_managed_ty(&cur_ty) {
                    format!("{cur_ct}_dec({cur_var}); ")
                } else {
                    String::new()
                };
                prelude.push_str(&format!(
                    "{pad}    if ({term_fn_tmp}.fn({term_fn_tmp}.env, {cur_var})) {{ {dec_stmt}{res_var} = true; break; }}\n"
                ));
                if cur_owned && self.is_managed_ty(&cur_ty) {
                    prelude.push_str(&format!("{pad}    {cur_ct}_dec({cur_var});\n"));
                }
            }
            "all" => {
                let dec_stmt = if cur_owned && self.is_managed_ty(&cur_ty) {
                    format!("{cur_ct}_dec({cur_var}); ")
                } else {
                    String::new()
                };
                prelude.push_str(&format!(
                    "{pad}    if (!{term_fn_tmp}.fn({term_fn_tmp}.env, {cur_var})) {{ {dec_stmt}{res_var} = false; break; }}\n"
                ));
                if cur_owned && self.is_managed_ty(&cur_ty) {
                    prelude.push_str(&format!("{pad}    {cur_ct}_dec({cur_var});\n"));
                }
            }
            "find" => {
                let opt_ct = opt_ct_opt.as_ref().unwrap();
                let some_val = if !self.is_managed_ty(&cur_ty) || cur_owned {
                    cur_var.clone()
                } else {
                    format!("{cur_ct}_inc({cur_var})")
                };
                prelude.push_str(&format!(
                    "{pad}    if ({term_fn_tmp}.fn({term_fn_tmp}.env, {cur_var})) {{ {res_var} = {opt_ct}_some({some_val}); break; }}\n"
                ));
                if cur_owned && self.is_managed_ty(&cur_ty) {
                    prelude.push_str(&format!("{pad}    {cur_ct}_dec({cur_var});\n"));
                }
            }
            _ => unreachable!(),
        }

        prelude.push_str(&format!("{pad}}}\n"));

        // Release all owned closure environments hoisted before the loop.
        for (fn_ct, fn_tmp) in owned_closures.into_iter().rev() {
            prelude.push_str(&format!("{pad}{fn_ct}_dec({fn_tmp});\n"));
        }

        res_var
    }
}

fn c_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) <= 0x1f || (c as u32) == 0x7f => {
                use std::fmt::Write;
                let _ = write!(out, "\\{:03o}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}



#[cfg(test)]
mod tests {
    use super::c_escape;

    #[test]
    fn c_escape_escapes_ascii_control_bytes_as_octal() {
        assert_eq!(c_escape("\x1b[31mhi\x07\x7f\n\t\"\\"), "\\033[31mhi\\007\\177\\n\\t\\\"\\\\");
    }
}
