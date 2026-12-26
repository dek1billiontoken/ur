use crate::checker;
use crate::diag::json_escape;
use crate::fmt;
use crate::lexer;
use crate::lsp_v31_hints;
use crate::parser;
use std::collections::HashMap;
use std::io::{self, BufRead, Write};

fn read_lsp_message<R: BufRead>(reader: &mut R) -> io::Result<Option<String>> {
    loop {
        let mut content_len: Option<usize> = None;
        let mut saw_any_header = false;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                return Ok(None);
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                break;
            }
            saw_any_header = true;
            if trimmed.len() >= 15 && trimmed[..15].eq_ignore_ascii_case("content-length:") {
                content_len = trimmed[15..].trim().parse::<usize>().ok();
            }
        }
        if let Some(len) = content_len {
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf)?;
            return Ok(Some(String::from_utf8_lossy(&buf).to_string()));
        }
        if !saw_any_header {
            continue;
        }
    }
}

fn write_lsp_message<W: Write>(writer: &mut W, body: &str) -> io::Result<()> {
    write!(writer, "Content-Length: {}\r\n\r\n{}", body.len(), body)?;
    writer.flush()
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let idx = json.find(&pat)?;
    let rest = &json[idx + pat.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = after[1..].chars();
    while let Some(c) = chars.next() {
        if c == '"' {
            return Some(out);
        } else if c == '\\' {
            if let Some(esc) = chars.next() {
                match esc {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000C}'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'u' => {
                        let mut hex = String::with_capacity(4);
                        for _ in 0..4 {
                            if let Some(h) = chars.next() {
                                hex.push(h);
                            }
                        }
                        if let Ok(code) = u32::from_str_radix(&hex, 16) {
                            if let Some(ch) = char::from_u32(code) {
                                out.push(ch);
                            }
                        }
                    }
                    other => out.push(other),
                }
            }
        } else {
            out.push(c);
        }
    }
    None
}

fn extract_json_id(json: &str) -> Option<String> {
    let bytes = json.as_bytes();
    let mut i = 0;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            b'"' => {
                if depth == 1 && json[i..].starts_with("\"id\"") {
                    let rest = &json[i + 4..];
                    let trimmed = rest.trim_start();
                    if let Some(after_colon) = trimmed.strip_prefix(':') {
                        let after = after_colon.trim_start();
                        if after.starts_with('"') {
                            let mut out = String::from("\"");
                            let mut esc = false;
                            for c in after[1..].chars() {
                                out.push(c);
                                if esc {
                                    esc = false;
                                } else if c == '\\' {
                                    esc = true;
                                } else if c == '"' {
                                    return Some(out);
                                }
                            }
                            return None;
                        } else if after.starts_with("null") {
                            return Some("null".to_string());
                        } else {
                            let num: String = after
                                .chars()
                                .take_while(|c| c.is_ascii_digit() || *c == '-')
                                .collect();
                            return if num.is_empty() { None } else { Some(num) };
                        }
                    }
                }
                in_str = true;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{}\"", key);
    let idx = json.find(&pat)?;
    let rest = &json[idx + pat.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let num: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    num.parse().ok()
}

fn extract_range_lines(json: &str, text: &str) -> (usize, usize) {
    let default_end = text.lines().count();
    let Some(range_idx) = json.find("\"range\"") else {
        return (0, default_end);
    };
    let range_slice = &json[range_idx..];
    let start_line = range_slice
        .find("\"start\"")
        .and_then(|i| extract_json_u64(&range_slice[i..], "line"))
        .map(|n| n as usize)
        .unwrap_or(0);
    let end_line = range_slice
        .find("\"end\"")
        .and_then(|i| extract_json_u64(&range_slice[i..], "line"))
        .map(|n| n as usize)
        .unwrap_or(default_end);
    (start_line, end_line)
}

fn diagnostics_notification(uri: &str, text: &str) -> String {
    let mut lsp_diags = Vec::new();
    match lexer::tokenize(uri, text).and_then(|t| parser::parse_module(uri, &t)) {
        Ok(m) => {
            let res = checker::check_module(uri, &m);
            for d in res.diags {
                let line = d.line.saturating_sub(1);
                let col = d.col.saturating_sub(1);
                lsp_diags.push(format!(
                    "{{\"range\":{{\"start\":{{\"line\":{},\"character\":{}}},\"end\":{{\"line\":{},\"character\":{}}}}},\"severity\":1,\"code\":\"{}\",\"source\":\"isurus\",\"message\":\"{}\"}}",
                    line,
                    col,
                    line,
                    col + 1,
                    json_escape(&d.code),
                    json_escape(&d.message)
                ));
            }
        }
        Err(diags) => {
            for d in diags {
                let line = d.line.saturating_sub(1);
                let col = d.col.saturating_sub(1);
                lsp_diags.push(format!(
                    "{{\"range\":{{\"start\":{{\"line\":{},\"character\":{}}},\"end\":{{\"line\":{},\"character\":{}}}}},\"severity\":1,\"code\":\"{}\",\"source\":\"isurus\",\"message\":\"{}\"}}",
                    line,
                    col,
                    line,
                    col + 1,
                    json_escape(&d.code),
                    json_escape(&d.message)
                ));
            }
        }
    }

    format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{{\"uri\":\"{}\",\"diagnostics\":[{}]}}}}",
        json_escape(uri),
        lsp_diags.join(",")
    )
}

fn format_fn_signature(f: &crate::ast::FnDecl) -> String {
    let vis = if f.is_pub { "pub " } else { "" };
    let tparams = if f.type_params.is_empty() {
        String::new()
    } else {
        format!("[{}]", f.type_params.join(", "))
    };
    let params: Vec<String> = f
        .params
        .iter()
        .map(|p| format!("{}: {}", p.name, p.ty.display()))
        .collect();
    let uses_clause = if f.uses.is_empty() {
        String::new()
    } else {
        format!(" uses [{}]", f.uses.join(", "))
    };
    format!(
        "{}fn {}{}({}) -> {}{}",
        vis,
        f.name,
        tparams,
        params.join(", "),
        f.ret_ty.display(),
        uses_clause
    )
}

fn format_fn_hover(f: &crate::ast::FnDecl) -> String {
    let caps = if f.uses.is_empty() {
        "pure".to_string()
    } else {
        format!("uses [{}]", f.uses.join(", "))
    };
    let params: Vec<String> = f
        .params
        .iter()
        .map(|p| format!("{}: {}", p.name, p.ty.display()))
        .collect();
    let heap_tag = if f.is_no_heap { " #[no_heap]" } else { "" };
    let mut md = format!(
        "fn {} ({}){} — {} pre, {} post\n\n`fn {}({}) -> {}{}`",
        f.name,
        caps,
        heap_tag,
        f.pre.len(),
        f.post.len(),
        f.name,
        params.join(", "),
        f.ret_ty.display(),
        if f.uses.is_empty() {
            String::new()
        } else {
            format!(" uses [{}]", f.uses.join(", "))
        }
    );
    if !f.pre.is_empty() || !f.post.is_empty() {
        md.push_str("\n\nContracts:");
        for p in &f.pre {
            md.push_str(&format!("\n- `pre`: `{}`", p.raw));
        }
        for p in &f.post {
            md.push_str(&format!("\n- `post({})`: `{}`", p.result_name, p.raw));
        }
    }
    md
}

fn format_fn_hover_with_v31(f: &crate::ast::FnDecl, text: &str) -> String {
    let base = format_fn_hover(f);
    if let Some(info) = lsp_v31_hints::analyze_module_hints(text)
        .into_iter()
        .find(|h| h.name == f.name)
    {
        format!("{}\n\n{}", base, lsp_v31_hints::format_v31_fn_hover(&info))
    } else {
        base
    }
}

fn hover_info(uri: &str, text: &str, line_zero: usize, char_zero: usize) -> Option<String> {
    let tokens = lexer::tokenize(uri, text).ok()?;
    let module = parser::parse_module(uri, &tokens).ok()?;
    if let Some(ident) = word_at(text, line_zero, char_zero) {
        for f in &module.functions {
            if f.name == ident {
                return Some(format_fn_hover_with_v31(f, text));
            }
        }
        for imp in &module.impls {
            for m in &imp.methods {
                if m.name == ident {
                    return Some(format!(
                        "impl {} for {}\n\n{}",
                        imp.trait_name,
                        imp.target_ty.display(),
                        format_fn_hover(m)
                    ));
                }
            }
        }
        match ident.as_str() {
        "ptr_null" => return Some("```isurus\nfn ptr_null[T]() -> Ptr[T]\n```\nReturns a typed NULL pointer.".to_string()),
        "ptr_is_null" => return Some("```isurus\nfn ptr_is_null[T](p: Ptr[T]) -> bool\n```\nReturns `true` if the C pointer is NULL.".to_string()),
        "cstr_from_str" => return Some("```isurus\nfn cstr_from_str(s: str) -> c_str\n```\nZero-copy conversion from `str` to `const char*`.".to_string()),
        "str_from_cstr" => return Some("```isurus\nfn str_from_cstr(p: c_str) -> str\n```\nCopies a NUL-terminated `const char*` into an owned `str`.".to_string()),
        _ => {}
    }
        for o in &module.opaque_types {
        if o.name == ident {
            let vis = if o.is_pub { "pub " } else { "" };
            return Some(format!("```isurus\n{vis}opaque type {};\n```\nOpaque C FFI handle (pass via `Ptr[{}]` or `MutPtr[{}]`).", o.name, o.name, o.name));
        }
    }
    for s in &module.structs {
            if s.name == ident {
                let kind = if s.is_repr_c { "#[repr(C)] struct" } else if s.is_linear { "linear struct" } else { "struct" };
                let tparams = if s.type_params.is_empty() {
                    String::new()
                } else {
                    format!("[{}]", s.type_params.join(", "))
                };
                let fields: Vec<String> = s
                    .fields
                    .iter()
                    .map(|fd| format!("{}: {}", fd.name, fd.ty.display()))
                    .collect();
                return Some(format!(
                    "{} {}{} {{ {} }}",
                    kind,
                    s.name,
                    tparams,
                    fields.join(", ")
                ));
            }
        }
        for e in &module.enums {
            if e.name == ident {
                let tparams = if e.type_params.is_empty() {
                    String::new()
                } else {
                    format!("[{}]", e.type_params.join(", "))
                };
                let vars: Vec<String> = e
                    .variants
                    .iter()
                    .map(|v| {
                        if let Some(ref p) = v.payload {
                            format!("{}({})", v.name, p.display())
                        } else {
                            v.name.clone()
                        }
                    })
                    .collect();
                return Some(format!("enum {}{} {{ {} }}", e.name, tparams, vars.join(", ")));
            }
        }
        for t in &module.traits {
            if t.name == ident {
                let meths: Vec<String> = t.methods.iter().map(|m| m.name.clone()).collect();
                if meths.is_empty() {
                    return Some(format!("trait {} (0 methods)", t.name));
                }
                return Some(format!(
                    "trait {} ({} methods): {}",
                    t.name,
                    t.methods.len(),
                    meths.join(", ")
                ));
            }
        }
        for e in &module.enums {
            for v in &e.variants {
                if v.name == ident {
                    return if let Some(ref p) = v.payload {
                        Some(format!("variant {}::{}({})", e.name, v.name, p.display()))
                    } else {
                        Some(format!("variant {}::{}", e.name, v.name))
                    };
                }
            }
        }
        if let Some(doc) = wave15_hover_doc(&ident) {
            return Some(doc.to_string());
        }
    }
    let target_line = line_zero + 1;
    for f in &module.functions {
        if f.span.line == target_line
            || (target_line >= f.span.line && target_line <= f.span.line + 2)
        {
            return Some(format_fn_hover_with_v31(f, text));
        }
    }
    None
}

fn word_at(text: &str, line_zero: usize, char_zero: usize) -> Option<String> {
    let line = text.lines().nth(line_zero)?;
    let bytes = line.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let is_id = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut idx = char_zero.min(bytes.len().saturating_sub(1));
    if !is_id(bytes[idx]) {
        if char_zero > 0 && char_zero <= bytes.len() && is_id(bytes[char_zero - 1]) {
            idx = char_zero - 1;
        } else {
            return None;
        }
    }
    let mut start = idx;
    while start > 0 && is_id(bytes[start - 1]) {
        start -= 1;
    }
    let mut end = idx + 1;
    while end < bytes.len() && is_id(bytes[end]) {
        end += 1;
    }
    Some(line[start..end].to_string())
}

fn definition_line_col(
    uri: &str,
    text: &str,
    line_zero: usize,
    char_zero: usize,
) -> Option<(usize, usize, usize)> {
    let ident = word_at(text, line_zero, char_zero)?;
    let tokens = lexer::tokenize(uri, text).ok()?;
    let module = parser::parse_module(uri, &tokens).ok()?;
    for f in &module.functions {
        if f.name == ident {
            return Some((
                f.span.line.saturating_sub(1),
                f.span.col.saturating_sub(1),
                ident.len(),
            ));
        }
    }
    for imp in &module.impls {
        for m in &imp.methods {
            if m.name == ident {
                return Some((
                    m.span.line.saturating_sub(1),
                    m.span.col.saturating_sub(1),
                    ident.len(),
                ));
            }
        }
    }
    for s in &module.structs {
        if s.name == ident {
            return Some((
                s.span.line.saturating_sub(1),
                s.span.col.saturating_sub(1),
                ident.len(),
            ));
        }
    }
    for e in &module.enums {
        if e.name == ident {
            return Some((
                e.span.line.saturating_sub(1),
                e.span.col.saturating_sub(1),
                ident.len(),
            ));
        }
    }
    for t in &module.traits {
        if t.name == ident {
            return Some((
                t.span.line.saturating_sub(1),
                t.span.col.saturating_sub(1),
                ident.len(),
            ));
        }
    }
    for e in &module.enums {
        for v in &e.variants {
            if v.name == ident {
                return Some((
                    v.span.line.saturating_sub(1),
                    v.span.col.saturating_sub(1),
                    ident.len(),
                ));
            }
        }
    }
    None
}

fn document_symbols_json(uri: &str, text: &str) -> String {
    let Ok(tokens) = lexer::tokenize(uri, text) else {
        return "[]".to_string();
    };
    let Ok(module) = parser::parse_module(uri, &tokens) else {
        return "[]".to_string();
    };
    let mut items = Vec::new();
    let push_sym = |items: &mut Vec<String>, name: &str, kind: u8, span: crate::ast::Span| {
        let line = span.line.saturating_sub(1);
        let col = span.col.saturating_sub(1);
        let end_col = col + name.len().max(1);
        items.push(format!(
            "{{\"name\":\"{}\",\"kind\":{},\"location\":{{\"uri\":\"{}\",\"range\":{{\"start\":{{\"line\":{},\"character\":{}}},\"end\":{{\"line\":{},\"character\":{}}}}}}}}}",
            json_escape(name),
            kind,
            json_escape(uri),
            line,
            col,
            line,
            end_col
        ));
    };
    for o in &module.opaque_types {
        push_sym(&mut items, &o.name, 23, o.span);
    }
    for s in &module.structs {
        push_sym(&mut items, &s.name, 23, s.span);
    }
    for e in &module.enums {
        push_sym(&mut items, &e.name, 10, e.span);
    }
    for t in &module.traits {
        push_sym(&mut items, &t.name, 11, t.span);
    }
    for f in &module.functions {
        push_sym(&mut items, &f.name, 12, f.span);
    }
    for imp in &module.impls {
        for m in &imp.methods {
            let full_name = format!("{}.{}", imp.target_ty.display(), m.name);
            push_sym(&mut items, &full_name, 6, m.span);
        }
    }
    format!("[{}]", items.join(","))
}

const ISURUS_KEYWORDS: &[&str] = &[
    "mod", "import", "pub", "struct", "linear", "enum", "trait", "impl", "extern", "opaque", "fn", "uses",
    "pre", "post", "invariant", "let", "mut", "if", "else", "while", "for", "in", "match",
    "scope", "spawn", "async", "await", "dyn", "mock", "return", "continue", "break", "true",
    "false", "Some", "None", "Ok", "Err",
];

const ISURUS_TYPES: &[&str] = &[
    "i64", "u8", "u32", "u64", "f32", "f64", "bool", "str", "unit", "ptr", "Ptr", "MutPtr", "c_str", "c_char", "c_int", "c_uint", "c_long", "c_ulong", "c_size", "c_ssize", "c_void", "bytes", "tensor",
    "secret", "untrusted", "canary", "uncertain", "opt", "res", "vec", "chan", "map", "Task",
];

const ISURUS_BUILTINS: &[(&str, &str)] = &[
    ("ptr_null", "fn ptr_null[T]() -> Ptr[T] — typed NULL C pointer"),
    ("ptr_is_null", "fn ptr_is_null[T](p: Ptr[T]) -> bool — check if C pointer is NULL"),
    ("ptr_cast", "fn ptr_cast[T, U](p: Ptr[T]) -> Ptr[U] — reinterpret C pointer type"),
    ("ptr_offset", "fn ptr_offset[T](p: Ptr[T], n: i64) -> Ptr[T] — pointer arithmetic"),
    ("ptr_read", "fn ptr_read[T](p: Ptr[T]) -> T — dereference C pointer"),
    ("ptr_write", "fn ptr_write[T](p: MutPtr[T], v: T) — write through mutable C pointer"),
    ("cstr_from_str", "fn cstr_from_str(s: str) -> c_str — zero-copy str to const char*"),
    ("str_from_cstr", "fn str_from_cstr(p: c_str) -> str — copy const char* into owned str"),
    ("c_sizeof", "fn c_sizeof[T]() -> c_size — C sizeof(T) in bytes"),
    ("c_alignof", "fn c_alignof[T]() -> c_size — C alignof(T) in bytes"),
    ("ffi_sizeof", "fn ffi_sizeof[T]() -> c_size — C sizeof(T) in bytes"),
    ("ffi_errno", "fn ffi_errno() -> c_int — read thread-local C errno"),
    (
        "iter",
        "method / builtin — Creates a lazy iterator over a collection (vec, range, or string) for chaining `.map`, `.filter`, `.fold`, `.collect`.",
    ),
    (
        "backtrace_capture",
        "fn backtrace_capture() -> str — Captures the current call stack trace as a formatted string.",
    ),
    (
        "backtrace_depth",
        "fn backtrace_depth() -> i64 — Returns the number of active frames in the current call stack.",
    ),
    (
        "cancel_token_new",
        "fn cancel_token_new() -> i64 — Allocates a new cooperative cancellation token handle for async tasks.",
    ),
    (
        "cancel_token_cancel",
        "fn cancel_token_cancel(token: i64) -> unit — Marks a cancellation token as cancelled, signalling cooperative tasks to stop.",
    ),
    (
        "cancel_token_is_cancelled",
        "fn cancel_token_is_cancelled(token: i64) -> bool — Returns `true` if the given cancellation token has been cancelled.",
    ),
    (
        "async_timeout_task",
        "fn async_timeout_task(task: Task[T], timeout_ms: i64) -> opt[T] — Awaits `task` up to `timeout_ms` milliseconds, returning `None` on timeout.",
    ),
    (
        "async_race_2",
        "fn async_race_2(a: Task[T], b: Task[T]) -> T — Awaits two tasks concurrently and returns the result of whichever completes first.",
    ),
    (
        "async_chan_new",
        "fn async_chan_new() -> chan[T] — Creates an asynchronous bounded/unbounded channel for passing values between spawned tasks.",
    ),
    (
        "pqc_mldsa_keygen",
        "fn pqc_mldsa_keygen() -> str uses [Crypto.Rng] — Generates a FIPS 204 ML-DSA-65 keypair encoded as `pk_hex:sk_hex`.",
    ),
    (
        "pqc_mlkem_keygen",
        "fn pqc_mlkem_keygen() -> str uses [Crypto.Rng] — Generates a FIPS 203 ML-KEM-768 keypair encoded as `pk_hex:sk_hex`.",
    ),
    (
        "pqc_xwing_keygen",
        "fn pqc_xwing_keygen() -> str uses [Crypto.Rng] — Generates an X-Wing hybrid ML-KEM-768 + X25519 keypair encoded as `pk_hex:sk_hex`.",
    ),
    (
        "http_server_bind",
        "fn http_server_bind(addr: str) -> i64 uses [Net.Listen] — Binds a TCP listening socket for the built-in HTTP server and returns the server handle.",
    ),
    (
        "reactor_server_new",
        "fn reactor_server_new(workers: i64, idle_timeout_ms: i64) -> i64 uses [Net] — Allocates a multi-core non-blocking C10K reactor HTTP server handle.",
    ),
    (
        "reactor_server_route",
        "fn reactor_server_route(srv: i64, path: str, status: i64, content_type: str, body: str) -> bool uses [Net] — Registers a static route handler on a C10K reactor server.",
    ),
    (
        "reactor_server_start",
        "fn reactor_server_start(srv: i64, host: str, port: i64) -> i64 uses [Net] — Binds and starts non-blocking epoll/kqueue worker threads; returns the bound port or -1.",
    ),
    (
        "reactor_server_active_conns",
        "fn reactor_server_active_conns(srv: i64) -> i64 uses [Net] — Returns the current count of active connections on the reactor server.",
    ),
    (
        "reactor_server_total_reqs",
        "fn reactor_server_total_reqs(srv: i64) -> i64 uses [Net] — Returns the total number of HTTP requests served by the reactor server.",
    ),
    (
        "reactor_server_is_draining",
        "fn reactor_server_is_draining(srv: i64) -> bool uses [Net] — Returns true once graceful drain has been initiated on the reactor server.",
    ),
    (
        "reactor_server_drain",
        "fn reactor_server_drain(srv: i64, timeout_ms: i64) -> i64 uses [Net] — Initiates zero-drop graceful drain, stops accepting new connections, and returns drained request count.",
    ),
    (
        "reactor_server_close",
        "fn reactor_server_close(srv: i64) -> () uses [Net] — Joins all reactor worker threads and frees server resources cleanly.",
    ),
    (
        "reactor_backend_name",
        "fn reactor_backend_name() -> str — Returns the active OS I/O multiplexer backend (`epoll`, `kqueue`, `wsapoll`, or `poll`).",
    ),
];

const ISURUS_KEYWORD_DOCS: &[(&str, &str)] = &[
    (
        "dyn",
        "keyword `dyn` — Trait object dynamic dispatch qualifier (e.g., `dyn Trait`).",
    ),
    (
        "async",
        "keyword `async` — Declares an asynchronous function (`async fn`) executable via `spawn` or `await`.",
    ),
    (
        "spawn",
        "keyword `spawn` — Spawns an async call concurrently, returning a `Task[T]` handle.",
    ),
    (
        "await",
        "keyword `await` — Suspends execution until a `Task[T]` or `async fn` call resolves to `T`.",
    ),
    (
        "Task",
        "type `Task[T]` — Handle to a spawned asynchronous computation producing a value of type `T`.",
    ),
];

fn wave15_hover_doc(ident: &str) -> Option<&'static str> {
    for &(name, doc) in ISURUS_KEYWORD_DOCS {
        if name == ident {
            return Some(doc);
        }
    }
    for &(name, doc) in ISURUS_BUILTINS {
        if name == ident {
            return Some(doc);
        }
    }
    None
}

fn is_type_completion_context(text: &str, line_zero: usize, char_zero: usize) -> bool {
    let Some(line) = text.lines().nth(line_zero) else {
        return false;
    };
    let end = char_zero.min(line.len());
    let before = line[..end].trim_end();
    // Trim trailing identifier chars being typed
    let before_ident = before.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
    let trimmed = before_ident.trim_end();
    (trimmed.ends_with(':') && !trimmed.ends_with("::")) || trimmed.ends_with("->")
}

fn completion_items_json(uri: &str, text: &str, line_zero: usize, char_zero: usize) -> String {
    let prefix = word_at(text, line_zero, char_zero).unwrap_or_default();
    let matches_prefix = |label: &str| prefix.is_empty() || label.starts_with(&prefix);
    let type_ctx = is_type_completion_context(text, line_zero, char_zero);
    let mut items = Vec::new();
    let module = lexer::tokenize(uri, text)
        .and_then(|t| parser::parse_module(uri, &t))
        .ok();

    let push_types_and_decls = |items: &mut Vec<String>| {
        for ty in ISURUS_TYPES {
            if matches_prefix(ty) {
                items.push(format!(
                    "{{\"label\":\"{}\",\"kind\":25}}",
                    json_escape(ty)
                ));
            }
        }
        if let Some(ref m) = module {
            for o in &m.opaque_types {
                if matches_prefix(&o.name) {
                    items.push(format!(
                        "{{\"label\":\"{}\",\"kind\":22,\"detail\":\"opaque type\"}}",
                        json_escape(&o.name)
                    ));
                }
            }
            for s in &m.structs {
                if matches_prefix(&s.name) {
                    let detail = format!("struct ({} fields)", s.fields.len());
                    items.push(format!(
                        "{{\"label\":\"{}\",\"kind\":22,\"detail\":\"{}\"}}",
                        json_escape(&s.name),
                        json_escape(&detail)
                    ));
                }
            }
            for e in &m.enums {
                if matches_prefix(&e.name) {
                    let detail = format!("enum ({} variants)", e.variants.len());
                    items.push(format!(
                        "{{\"label\":\"{}\",\"kind\":13,\"detail\":\"{}\"}}",
                        json_escape(&e.name),
                        json_escape(&detail)
                    ));
                }
            }
            for t in &m.traits {
                if matches_prefix(&t.name) {
                    let detail = format!("trait ({} methods)", t.methods.len());
                    items.push(format!(
                        "{{\"label\":\"{}\",\"kind\":8,\"detail\":\"{}\"}}",
                        json_escape(&t.name),
                        json_escape(&detail)
                    ));
                }
            }
        }
    };

    if type_ctx {
        push_types_and_decls(&mut items);
        return format!("[{}]", items.join(","));
    }

    for kw in ISURUS_KEYWORDS {
        if matches_prefix(kw) {
            items.push(format!(
                "{{\"label\":\"{}\",\"kind\":14}}",
                json_escape(kw)
            ));
        }
    }
    for &(name, doc) in ISURUS_BUILTINS {
        if matches_prefix(name) {
            items.push(format!(
                "{{\"label\":\"{}\",\"kind\":3,\"detail\":\"{}\",\"documentation\":\"{}\"}}",
                json_escape(name),
                json_escape(doc),
                json_escape(doc)
            ));
        }
    }
    push_types_and_decls(&mut items);
    if let Some(ref m) = module {
        for f in &m.functions {
            if matches_prefix(&f.name) {
                let detail = format_fn_signature(f);
                items.push(format!(
                    "{{\"label\":\"{}\",\"kind\":3,\"detail\":\"{}\"}}",
                    json_escape(&f.name),
                    json_escape(&detail)
                ));
            }
        }
        for imp in &m.impls {
            for method in &imp.methods {
                if matches_prefix(&method.name) {
                    let detail = format_fn_signature(method);
                    items.push(format!(
                        "{{\"label\":\"{}\",\"kind\":2,\"detail\":\"{}\"}}",
                        json_escape(&method.name),
                        json_escape(&detail)
                    ));
                }
            }
        }
        for e in &m.enums {
            for v in &e.variants {
                if matches_prefix(&v.name) {
                    let detail = format!("variant of {}", e.name);
                    items.push(format!(
                        "{{\"label\":\"{}\",\"kind\":20,\"detail\":\"{}\"}}",
                        json_escape(&v.name),
                        json_escape(&detail)
                    ));
                }
            }
        }
    }
    format!("[{}]", items.join(","))
}

struct SimpleDiag {
    line: usize,
    code: String,
    message: String,
}

fn extract_context_diagnostics(json: &str) -> Vec<SimpleDiag> {
    let mut out = Vec::new();
    let Some(diag_key) = json.find("\"diagnostics\"") else {
        return out;
    };
    let after_key = &json[diag_key + "\"diagnostics\"".len()..];
    let Some(arr_start) = after_key.find('[') else {
        return out;
    };
    let arr = &after_key[arr_start..];
    let bytes = arr.as_bytes();
    let mut depth = 0usize;
    let mut obj_start = None;
    let mut in_str = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => {
                if depth == 1 {
                    obj_start = Some(i);
                }
                depth += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 1 {
                    if let Some(s) = obj_start.take() {
                        let obj = &arr[s..=i];
                        let line = obj
                            .find("\"start\"")
                            .and_then(|k| extract_json_u64(&obj[k..], "line"))
                            .map(|n| n as usize)
                            .unwrap_or(0);
                        let code = extract_json_str(obj, "code").unwrap_or_default();
                        let message = extract_json_str(obj, "message").unwrap_or_default();
                        if !message.is_empty() {
                            out.push(SimpleDiag { line, code, message });
                        }
                    }
                }
            }
            b'[' => {
                depth += 1;
            }
            b']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
    }
    out
}

fn extract_missing_capability(message: &str) -> Option<String> {
    for pat in [
        "requires capability '",
        "missing capability '",
        "undeclared capability '",
    ] {
        if let Some(idx) = message.find(pat) {
            let rest = &message[idx + pat.len()..];
            if let Some(end) = rest.find('\'') {
                let cap = rest[..end].trim();
                if !cap.is_empty() {
                    return Some(cap.to_string());
                }
            }
        }
    }
    None
}

fn extract_unused_binding(code: &str, message: &str) -> Option<String> {
    let lower = message.to_ascii_lowercase();
    let is_unused = lower.contains("unused variable")
        || lower.contains("unused binding")
        || lower.contains("never used")
        || code.to_ascii_uppercase().contains("UNUSED");
    if !is_unused {
        return None;
    }
    for quote in ['\'', '`', '"'] {
        if let Some(start) = message.find(quote) {
            let rest = &message[start + quote.len_utf8()..];
            if let Some(end) = rest.find(quote) {
                let name = rest[..end].trim();
                if !name.is_empty()
                    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    return Some(name.to_string());
                }
            }
        }
    }
    None
}

fn find_enclosing_fn_uses_edit(
    text: &str,
    diag_line_zero: usize,
    cap: &str,
) -> Option<(usize, usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return None;
    }
    let start_scan = diag_line_zero.min(lines.len().saturating_sub(1));
    let mut fn_line_idx = None;
    for i in (0..=start_scan).rev() {
        let t = lines[i].trim_start();
        if t.starts_with("fn ") || t.starts_with("pub fn ") || t.starts_with("async fn ") || t.starts_with("pub async fn ") {
            fn_line_idx = Some(i);
            break;
        }
    }
    let fn_line = fn_line_idx?;
    // Scan from fn_line forward to locate opening `{` of the function body
    let mut brace_pos: Option<(usize, usize)> = None;
    let mut uses_range: Option<(usize, usize, usize, usize)> = None; // (open_line, open_col, close_line, close_col)
    for (i, line) in lines.iter().enumerate().skip(fn_line) {
        if let Some(u_idx) = line.find("uses") {
            let rest = &line[u_idx + 4..];
            if let Some(rel_open) = rest.find('[') {
                let open_col = u_idx + 4 + rel_open;
                if let Some(rel_close) = line[open_col + 1..].find(']') {
                    let close_col = open_col + 1 + rel_close;
                    uses_range = Some((i, open_col, i, close_col));
                }
            }
        }
        if let Some(b_idx) = line.find('{') {
            brace_pos = Some((i, b_idx));
            break;
        }
    }
    if let Some((open_line, open_col, close_line, close_col)) = uses_range {
        if open_line == close_line {
            let existing = lines[open_line][open_col + 1..close_col].trim();
            if existing.split(',').any(|c| c.trim() == cap) {
                return None;
            }
            let insert_text = if existing.is_empty() {
                cap.to_string()
            } else {
                format!(", {}", cap)
            };
            return Some((close_line, close_col, insert_text));
        }
    }
    if let Some((bl, bc)) = brace_pos {
        let before = &lines[bl][..bc];
        if before.ends_with(' ') {
            return Some((bl, bc - 1, format!(" uses [{}]", cap)));
        }
        return Some((bl, bc, format!(" uses [{}] ", cap)));
    }
    None
}

fn find_unused_binding_edit(
    text: &str,
    diag_line_zero: usize,
    name: &str,
) -> Option<(usize, usize)> {
    if name.starts_with('_') {
        return None;
    }
    let line = text.lines().nth(diag_line_zero)?;
    for prefix in ["let mut ", "let "] {
        if let Some(p_idx) = line.find(prefix) {
            let after = &line[p_idx + prefix.len()..];
            let trimmed_ws = after.len() - after.trim_start().len();
            let ident_start = p_idx + prefix.len() + trimmed_ws;
            let rest = &line[ident_start..];
            if let Some(after_name) = rest.strip_prefix(name) {
                let boundary_ok = after_name.is_empty()
                    || !after_name
                        .as_bytes()[0]
                        .is_ascii_alphanumeric()
                        && after_name.as_bytes()[0] != b'_';
                if boundary_ok {
                    return Some((diag_line_zero, ident_start));
                }
            }
        }
    }
    // Fallback: word-bounded search on that line
    let mut from = 0;
    while let Some(rel) = line[from..].find(name) {
        let idx = from + rel;
        let end = idx + name.len();
        let prev_ok = idx == 0
            || (!line.as_bytes()[idx - 1].is_ascii_alphanumeric()
                && line.as_bytes()[idx - 1] != b'_');
        let next_ok = end == line.len()
            || (!line.as_bytes()[end].is_ascii_alphanumeric()
                && line.as_bytes()[end] != b'_');
        if prev_ok && next_ok {
            return Some((diag_line_zero, idx));
        }
        from = idx + 1;
    }
    None
}

fn code_actions_json(uri: &str, text: &str, msg: &str) -> String {
    let (start_line, end_line) = extract_range_lines(msg, text);
    let mut diags = extract_context_diagnostics(msg);

    // Also include live checker diagnostics so codeAction works even when client omits context.diagnostics
    if let Ok(m) = lexer::tokenize(uri, text).and_then(|t| parser::parse_module(uri, &t)) {
        let res = checker::check_module(uri, &m);
        for d in res.diags {
            let line = d.line.saturating_sub(1);
            diags.push(SimpleDiag {
                line,
                code: d.code.to_string(),
                message: d.message,
            });
        }
    }

    let mut actions = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for d in &diags {
        if d.line < start_line || d.line > end_line {
            continue;
        }
        if let Some(cap) = extract_missing_capability(&d.message) {
            if let Some((el, ec, new_text)) = find_enclosing_fn_uses_edit(text, d.line, &cap) {
                let title = format!("Add uses [{}] to function", cap);
                if seen.insert((title.clone(), el, ec, new_text.clone())) {
                    actions.push(format!(
                        "{{\"title\":\"{}\",\"kind\":\"quickfix\",\"isPreferred\":true,\"edit\":{{\"changes\":{{\"{}\":[{{\"range\":{{\"start\":{{\"line\":{},\"character\":{}}},\"end\":{{\"line\":{},\"character\":{}}}}},\"newText\":\"{}\"}}]}}}}}}",
                        json_escape(&title),
                        json_escape(uri),
                        el,
                        ec,
                        el,
                        ec,
                        json_escape(&new_text)
                    ));
                }
            }
        }
        if let Some(name) = extract_unused_binding(&d.code, &d.message) {
            if let Some((el, ec)) = find_unused_binding_edit(text, d.line, &name) {
                let title = format!("Prefix with underscore (_{})", name);
                let new_text = "_".to_string();
                if seen.insert((title.clone(), el, ec, new_text.clone())) {
                    actions.push(format!(
                        "{{\"title\":\"{}\",\"kind\":\"quickfix\",\"edit\":{{\"changes\":{{\"{}\":[{{\"range\":{{\"start\":{{\"line\":{},\"character\":{}}},\"end\":{{\"line\":{},\"character\":{}}}}},\"newText\":\"_\"}}]}}}}}}",
                        json_escape(&title),
                        json_escape(uri),
                        el,
                        ec,
                        el,
                        ec
                    ));
                }
            }
        }
    }

    format!("[{}]", actions.join(","))
}

fn handle_lsp_message(msg: &str, docs: &mut HashMap<String, String>) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    let method = extract_json_str(msg, "method").unwrap_or_default();
    let id = extract_json_id(msg);

    match method.as_str() {
        "initialize" => {
            if let Some(id_str) = id {
                out.push(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"capabilities\":{{\"textDocumentSync\":1,\"hoverProvider\":true,\"definitionProvider\":true,\"documentFormattingProvider\":true,\"documentSymbolProvider\":true,\"codeActionProvider\":true,{},\"completionProvider\":{{\"triggerCharacters\":[\".\",\":\"]}}}},\"serverInfo\":{{\"name\":\"isurus-lsp\",\"version\":\"{}\"}}}}}}",
                    id_str,
                    lsp_v31_hints::v31_server_capabilities_fragment(),
                    env!("CARGO_PKG_VERSION")
                ));
            }
        }
        "textDocument/didOpen" | "textDocument/didChange" => {
            if let (Some(uri), Some(text)) =
                (extract_json_str(msg, "uri"), extract_json_str(msg, "text"))
            {
                docs.insert(uri.clone(), text.clone());
                out.push(diagnostics_notification(&uri, &text));
            }
        }
        "textDocument/didClose" => {
            if let Some(uri) = extract_json_str(msg, "uri") {
                docs.remove(&uri);
                out.push(format!(
                    "{{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/publishDiagnostics\",\"params\":{{\"uri\":\"{}\",\"diagnostics\":[]}}}}",
                    json_escape(&uri)
                ));
            }
        }
        "textDocument/hover" => {
            if let Some(id_str) = id {
                let uri = extract_json_str(msg, "uri").unwrap_or_default();
                let line = extract_json_u64(msg, "line").unwrap_or(0) as usize;
                let character = extract_json_u64(msg, "character").unwrap_or(0) as usize;
                let text = docs.get(&uri).cloned().unwrap_or_default();
                let resp = if let Some(info) = hover_info(&uri, &text, line, character) {
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"contents\":{{\"kind\":\"markdown\",\"value\":\"{}\"}}}}}}",
                        id_str,
                        json_escape(&info)
                    )
                } else {
                    format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":null}}", id_str)
                };
                out.push(resp);
            }
        }
        "textDocument/definition" => {
            if let Some(id_str) = id {
                let uri = extract_json_str(msg, "uri").unwrap_or_default();
                let line = extract_json_u64(msg, "line").unwrap_or(0) as usize;
                let character = extract_json_u64(msg, "character").unwrap_or(0) as usize;
                let text = docs.get(&uri).cloned().unwrap_or_default();
                let resp = if let Some((dl, dc, len)) =
                    definition_line_col(&uri, &text, line, character)
                {
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"uri\":\"{}\",\"range\":{{\"start\":{{\"line\":{},\"character\":{}}},\"end\":{{\"line\":{},\"character\":{}}}}}}}}}",
                        id_str,
                        json_escape(&uri),
                        dl,
                        dc,
                        dl,
                        dc + len.max(1)
                    )
                } else {
                    format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":null}}", id_str)
                };
                out.push(resp);
            }
        }
        "textDocument/documentSymbol" => {
            if let Some(id_str) = id {
                let uri = extract_json_str(msg, "uri").unwrap_or_default();
                let text = docs.get(&uri).cloned().unwrap_or_default();
                let syms = document_symbols_json(&uri, &text);
                out.push(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}",
                    id_str, syms
                ));
            }
        }
        "textDocument/completion" => {
            if let Some(id_str) = id {
                let uri = extract_json_str(msg, "uri").unwrap_or_default();
                let line = extract_json_u64(msg, "line").unwrap_or(0) as usize;
                let character = extract_json_u64(msg, "character").unwrap_or(0) as usize;
                let text = docs.get(&uri).cloned().unwrap_or_default();
                let items = completion_items_json(&uri, &text, line, character);
                out.push(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}",
                    id_str, items
                ));
            }
        }
        "textDocument/formatting" => {
            if let Some(id_str) = id {
                let uri = extract_json_str(msg, "uri").unwrap_or_default();
                let text = docs.get(&uri).cloned().unwrap_or_default();
                let formatted = lexer::tokenize(&uri, &text)
                    .ok()
                    .and_then(|toks| parser::parse_module(&uri, &toks).ok())
                    .and_then(|m| fmt::format_source(&text, &m).ok());
                let resp = if let Some(new_text) = formatted {
                    let end_line = text.lines().count();
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":[{{\"range\":{{\"start\":{{\"line\":0,\"character\":0}},\"end\":{{\"line\":{},\"character\":0}}}},\"newText\":\"{}\"}}]}}",
                        id_str,
                        end_line,
                        json_escape(&new_text)
                    )
                } else {
                    format!("{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":[]}}", id_str)
                };
                out.push(resp);
            }
        }
        "textDocument/inlayHint" => {
            if let Some(id_str) = id {
                let uri = extract_json_str(msg, "uri").unwrap_or_default();
                let text = docs.get(&uri).cloned().unwrap_or_default();
                let (start_line, end_line) = extract_range_lines(msg, &text);
                out.push(lsp_v31_hints::handle_inlay_hint_request(
                    &id_str,
                    start_line,
                    end_line,
                    &text,
                ));
            }
        }
        "textDocument/codeAction" => {
            if let Some(id_str) = id {
                let uri = extract_json_str(msg, "uri").unwrap_or_default();
                let text = docs.get(&uri).cloned().unwrap_or_default();
                let actions = code_actions_json(&uri, &text, msg);
                out.push(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{}}}",
                    id_str, actions
                ));
            }
        }
        "shutdown" => {
            if let Some(id_str) = id {
                out.push(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":null}}",
                    id_str
                ));
            }
        }
        "exit" => return (out, true),
        _ => {
            if let Some(id_str) = id {
                out.push(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32601,\"message\":\"Method not found: {}\"}}}}",
                    id_str,
                    json_escape(&method)
                ));
            }
        }
    }

    (out, false)
}

pub fn run_lsp_server() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let mut docs: HashMap<String, String> = HashMap::new();

    while let Ok(Some(msg)) = read_lsp_message(&mut reader) {
        let (responses, should_exit) = handle_lsp_message(&msg, &mut docs);
        for resp in responses {
            let _ = write_lsp_message(&mut writer, &resp);
        }
        if should_exit {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn read_lsp_message_handles_case_insensitive_header_and_skips_missing_length() {
        let raw = "X-Bad: 1\r\n\r\ncontent-length: 11\r\n\r\n{\"id\":1}\r\n!";
        let mut cursor = Cursor::new(raw.as_bytes());
        let msg = read_lsp_message(&mut cursor).unwrap().unwrap();
        assert_eq!(msg, "{\"id\":1}\r\n!");
        assert!(read_lsp_message(&mut cursor).unwrap().is_none());
    }

    #[test]
    fn extract_json_str_decodes_unicode_and_slash_escapes() {
        let json = r#"{"text":"hi\/there\u0041\n"}"#;
        assert_eq!(extract_json_str(json, "text").as_deref(), Some("hi/thereA\n"));
    }

    #[test]
    fn extract_json_id_handles_num_string_escaped_and_null() {
        assert_eq!(extract_json_id(r#"{"id":42}"#).as_deref(), Some("42"));
        assert_eq!(extract_json_id(r#"{"id":"abc"}"#).as_deref(), Some("\"abc\""));
        assert_eq!(
            extract_json_id(r#"{"id":"a\"b"}"#).as_deref(),
            Some("\"a\\\"b\"")
        );
        assert_eq!(extract_json_id(r#"{"id":null}"#).as_deref(), Some("null"));
        assert_eq!(extract_json_id(r#"{"method":"exit"}"#), None);
    }

    #[test]
    fn initialize_advertises_symbols_and_completion() {
        let mut docs = HashMap::new();
        let (resps, exit) = handle_lsp_message(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            &mut docs,
        );
        assert!(!exit);
        assert_eq!(resps.len(), 1);
        assert!(resps[0].contains("\"documentSymbolProvider\":true"));
        assert!(resps[0].contains("\"completionProvider\":"));
        assert!(resps[0].contains("\"hoverProvider\":true"));
        assert!(resps[0].contains("\"definitionProvider\":true"));
        assert!(resps[0].contains("\"documentFormattingProvider\":true"));
    }

    #[test]
    fn did_close_removes_doc_and_clears_diagnostics() {
        let mut docs = HashMap::new();
        let uri = "file:///test.isr";
        let (open_resps, _) = handle_lsp_message(
            &format!(
                r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":"{}","text":"fn main() -> i64 {{ return 1; }}"}}}}}}"#,
                uri
            ),
            &mut docs,
        );
        assert_eq!(open_resps.len(), 1);
        assert!(docs.contains_key(uri));

        let (close_resps, _) = handle_lsp_message(
            &format!(
                r#"{{"jsonrpc":"2.0","method":"textDocument/didClose","params":{{"textDocument":{{"uri":"{}"}}}}}}"#,
                uri
            ),
            &mut docs,
        );
        assert!(!docs.contains_key(uri));
        assert_eq!(close_resps.len(), 1);
        assert!(close_resps[0].contains("\"diagnostics\":[]"));
    }

    #[test]
    fn hover_resolves_call_site_struct_and_header() {
        let mut docs = HashMap::new();
        let uri = "file:///hover.isr";
        let src = "mod h\npub struct Point {\n    x: i64,\n    y: i64,\n}\n\npub fn add(a: i64, b: i64) -> i64 {\n    return a + b\n}\n\npub fn main() -> i64 {\n    return add(1, 2)\n}\n";
        docs.insert(uri.to_string(), src.to_string());

        // Hover on `add` at call site on line 11, char 11
        let (resps, _) = handle_lsp_message(
            &format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":11,"character":11}}}}}}"#,
                uri
            ),
            &mut docs,
        );
        assert!(resps[0].contains("fn add (pure) — 0 pre, 0 post"), "{}", resps[0]);
        assert!(resps[0].contains("fn add(a: i64, b: i64) -> i64"), "{}", resps[0]);

        // Hover on `Point` struct decl on line 1, char 12
        let (sresps, _) = handle_lsp_message(
            &format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"textDocument/hover","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":1,"character":12}}}}}}"#,
                uri
            ),
            &mut docs,
        );
        assert!(sresps[0].contains("struct Point { x: i64, y: i64 }"), "{}", sresps[0]);
    }

    #[test]
    fn document_symbols_lists_structs_enums_and_functions() {
        let mut docs = HashMap::new();
        let uri = "file:///sym.isr";
        let src = "mod s\npub struct S {\n    x: i64,\n}\npub enum E {\n    A,\n    B,\n}\npub fn helper() -> i64 {\n    return 0\n}\n";
        docs.insert(uri.to_string(), src.to_string());

        let (resps, _) = handle_lsp_message(
            &format!(
                r#"{{"jsonrpc":"2.0","id":4,"method":"textDocument/documentSymbol","params":{{"textDocument":{{"uri":"{}"}}}}}}"#,
                uri
            ),
            &mut docs,
        );
        assert!(resps[0].contains(r#""name":"S","kind":23"#), "{}", resps[0]);
        assert!(resps[0].contains(r#""name":"E","kind":10"#), "{}", resps[0]);
        assert!(resps[0].contains(r#""name":"helper","kind":12"#), "{}", resps[0]);
    }

    #[test]
    fn completion_filters_by_prefix_and_includes_local_symbols() {
        let mut docs = HashMap::new();
        let uri = "file:///comp.isr";
        let src = "mod c\npub fn compute_sum(x: i64) -> i64 {\n    return x\n}\npub fn main() -> i64 {\n    return com\n}\n";
        docs.insert(uri.to_string(), src.to_string());

        let (resps, _) = handle_lsp_message(
            &format!(
                r#"{{"jsonrpc":"2.0","id":5,"method":"textDocument/completion","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":5,"character":14}}}}}}"#,
                uri
            ),
            &mut docs,
        );
        assert!(resps[0].contains(r#""label":"compute_sum","kind":3"#), "{}", resps[0]);
        assert!(!resps[0].contains(r#""label":"struct""#), "{}", resps[0]);
    }

    #[test]
    fn unknown_request_returns_method_not_found_and_notification_is_silent() {
        let mut docs = HashMap::new();
        let (req_resps, _) = handle_lsp_message(
            r#"{"jsonrpc":"2.0","id":99,"method":"textDocument/nonExistent"}"#,
            &mut docs,
        );
        assert_eq!(req_resps.len(), 1);
        assert!(req_resps[0].contains("-32601"));
        assert!(req_resps[0].contains("\"id\":99"));

        let (notif_resps, _) = handle_lsp_message(
            r#"{"jsonrpc":"2.0","method":"$/cancelRequest","params":{"id":99}}"#,
            &mut docs,
        );
        assert!(notif_resps.is_empty());
    }

    #[test]
    fn inlay_hint_and_v31_hover_integration() {
        let mut docs = HashMap::new();
        let (init_resps, _) = handle_lsp_message(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            &mut docs,
        );
        assert!(init_resps[0].contains("\"inlayHintProvider\":true"), "{}", init_resps[0]);

        let uri = "file:///v31.isr";
        let src = "mod v\npub fn inspect(xs: vec[i64], n: i64) -> i64 {\n    return n\n}\npub fn leaky() -> unit {\n    fs.read(\"a\")\n}\n";
        docs.insert(uri.to_string(), src.to_string());

        let (hover_resps, _) = handle_lsp_message(
            &format!(
                r#"{{"jsonrpc":"2.0","id":2,"method":"textDocument/hover","params":{{"textDocument":{{"uri":"{}"}},"position":{{"line":1,"character":9}}}}}}"#,
                uri
            ),
            &mut docs,
        );
        assert!(hover_resps[0].contains("fn inspect (pure) — 0 pre, 0 post"), "{}", hover_resps[0]);
        assert!(hover_resps[0].contains("inferred: pure"), "{}", hover_resps[0]);
        assert!(hover_resps[0].contains("Perceus borrowed params: `xs`"), "{}", hover_resps[0]);

        let (hint_resps, _) = handle_lsp_message(
            &format!(
                r#"{{"jsonrpc":"2.0","id":3,"method":"textDocument/inlayHint","params":{{"textDocument":{{"uri":"{}"}},"range":{{"start":{{"line":0,"character":0}},"end":{{"line":3,"character":0}}}}}}}}"#,
                uri
            ),
            &mut docs,
        );
        assert!(hint_resps[0].contains(" &borrowed"), "{}", hint_resps[0]);
        assert!(hint_resps[0].contains("#[no_heap]"), "{}", hint_resps[0]);
        assert!(!hint_resps[0].contains("!undeclared:[fs]"), "{}", hint_resps[0]);
    }

    #[test]
    fn code_action_adds_uses_clause_and_prefixes_unused_binding() {
        let mut docs = HashMap::new();
        let (init_resps, _) = handle_lsp_message(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            &mut docs,
        );
        assert!(init_resps[0].contains("\"codeActionProvider\":true"), "{}", init_resps[0]);

        let uri = "file:///qa.isr";
        let src = "mod q\npub fn fetch() -> unit {\n    let unused_val = 42\n    println(\"hi\")\n}\n";
        docs.insert(uri.to_string(), src.to_string());

        let req = format!(
            r#"{{"jsonrpc":"2.0","id":10,"method":"textDocument/codeAction","params":{{"textDocument":{{"uri":"{}"}},"range":{{"start":{{"line":0,"character":0}},"end":{{"line":4,"character":0}}}},"context":{{"diagnostics":[{{"range":{{"start":{{"line":2,"character":8}},"end":{{"line":2,"character":18}}}},"message":"unused variable 'unused_val'"}},{{"range":{{"start":{{"line":3,"character":4}},"end":{{"line":3,"character":11}}}},"message":"call to 'println' requires capability 'IO'"}}]}}}}}}"#,
            uri
        );
        let (resps, _) = handle_lsp_message(&req, &mut docs);
        assert_eq!(resps.len(), 1);
        assert!(
            resps[0].contains("Add uses [IO] to function"),
            "{}",
            resps[0]
        );
        assert!(
            resps[0].contains("Prefix with underscore (_unused_val)"),
            "{}",
            resps[0]
        );
        assert!(resps[0].contains("\"newText\":\" uses [IO]\""), "{}", resps[0]);

        // Also test appending to an existing `uses [Net]` clause
        let uri2 = "file:///qa2.isr";
        let src2 = "mod q2\npub fn fetch2() -> unit uses [Net] {\n    println(\"hi\")\n}\n";
        docs.insert(uri2.to_string(), src2.to_string());
        let req2 = format!(
            r#"{{"jsonrpc":"2.0","id":11,"method":"textDocument/codeAction","params":{{"textDocument":{{"uri":"{}"}},"range":{{"start":{{"line":0,"character":0}},"end":{{"line":3,"character":0}}}},"context":{{"diagnostics":[{{"range":{{"start":{{"line":2,"character":4}},"end":{{"line":2,"character":11}}}},"message":"call to 'println' requires capability 'IO'"}}]}}}}}}"#,
            uri2
        );
        let (resps2, _) = handle_lsp_message(&req2, &mut docs);
        assert!(resps2[0].contains("Add uses [IO] to function"), "{}", resps2[0]);
        assert!(resps2[0].contains("\"newText\":\", IO\""), "{}", resps2[0]);
    }
}
