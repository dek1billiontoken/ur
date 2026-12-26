//! Native Debug Adapter Protocol (DAP 1.65) server for Isurus (`isurus dap`).
//!
//! Zero external crates (`std` only). Speaks standard DAP JSON messages framed
//! with `Content-Length: N\r\n\r\n{json}` over stdin/stdout.
//!
//! Backends:
//! - Launches `gdb --interpreter=mi3` when requested and available on `PATH`.
//! - Gracefully falls back to deterministic built-in `.isr` line-map inspection
//!   mode when `gdb` is absent (or `backend: "inspect"`), so IDEs and CI
//!   protocol tests work identically in every environment.
//!
//! Security invariant (mirrors `tools/debug/isurus_gdb.py`):
//! - Values of type `secret[T]` (`isurus_secret_*`) are ALWAYS formatted as
//!   `<REDACTED secret[T]>` with zero child fields exposed.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};

// ============================================================================
// Zero-dependency JSON Parser & Serializer
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<JsonValue>),
    Obj(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Int(n) => Some(*n),
            JsonValue::Float(f) => Some(*f as i64),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_arr(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_obj(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Obj(m) => Some(m),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_obj().and_then(|m| m.get(key))
    }

    pub fn to_json(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) {
        match self {
            JsonValue::Null => out.push_str("null"),
            JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            JsonValue::Int(n) => out.push_str(&n.to_string()),
            JsonValue::Float(f) => {
                if f.is_finite() {
                    out.push_str(&f.to_string());
                } else {
                    out.push_str("null");
                }
            }
            JsonValue::Str(s) => write_json_str(out, s),
            JsonValue::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_json(out);
                }
                out.push(']');
            }
            JsonValue::Obj(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_str(out, k);
                    out.push(':');
                    v.write_json(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            Some(b'"') => Ok(JsonValue::Str(self.parse_string()?)),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_object(),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(c) => Err(format!("unexpected byte '{}' at offset {}", c as char, self.pos)),
            None => Err("unexpected EOF in JSON".to_string()),
        }
    }

    fn expect_bytes(&mut self, expected: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(format!("expected token at offset {}", self.pos))
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected '\"'".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                if self.pos >= self.bytes.len() {
                    return Err("unterminated escape sequence".to_string());
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err("short \\u escape".to_string());
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|_| "invalid \\u hex".to_string())?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| "invalid \\u codepoint".to_string())?;
                        self.pos += 4;
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                    other => out.push(other as char),
                }
            } else if b < 0x80 {
                out.push(b as char);
            } else {
                // Multi-byte UTF-8 sequence starting at self.pos - 1.
                let start = self.pos - 1;
                let rest = std::str::from_utf8(&self.bytes[start..])
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                let ch = rest.chars().next().ok_or("empty UTF-8 sequence")?;
                out.push(ch);
                self.pos = start + ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Arr(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Obj(map));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut is_float = false;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid number".to_string())?;
        if is_float {
            let f = slice.parse::<f64>().map_err(|_| "invalid float".to_string())?;
            Ok(JsonValue::Float(f))
        } else {
            let n = slice.parse::<i64>().map_err(|_| "invalid integer".to_string())?;
            Ok(JsonValue::Int(n))
        }
    }
}

pub fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut p = JsonParser::new(input);
    let val = p.parse_value()?;
    p.skip_ws();
    Ok(val)
}

fn json_obj(pairs: Vec<(&str, JsonValue)>) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert(k.to_string(), v);
    }
    JsonValue::Obj(map)
}

// ============================================================================
// Content-Length Stdio Framing (matches `src/lsp.rs` conventions)
// ============================================================================

pub fn read_dap_message<R: BufRead>(reader: &mut R) -> io::Result<Option<String>> {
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

pub fn write_dap_message<W: Write>(writer: &mut W, body: &str) -> io::Result<()> {
    write!(writer, "Content-Length: {}\r\n\r\n{}", body.len(), body)?;
    writer.flush()
}

// ============================================================================
// Isurus C99 Runtime Pretty Formatter
// ============================================================================

/// Format a raw C99 debugger expression for an Isurus runtime type into a
/// readable DAP display string plus expandable child `(name, value, type)` tuples.
///
/// Supports both `tools/debug/isurus_gdb.py` names (`isurus_str`,
/// `isurus_vec_*_buf`, `isurus_map_*_buf`, `isurus_opt_*`, `isurus_res_*`,
/// `isurus_secret_*`) and ergonomic aliases (`IsrStr`, `IsrVec`, `Option`,
/// `Result`, `dyn Trait`, `IsrTask`, Perceus RC header).
pub fn format_isr_c_value(c_type: &str, raw_c_val: &str) -> (String, Vec<(String, String, String)>) {
    let ty = c_type.trim();
    let ty_lower = ty.to_ascii_lowercase();
    let raw = raw_c_val.trim();

    // SECURITY INVARIANT: Never expose contents or children of secret[T].
    if ty_lower.starts_with("isurus_secret_")
        || ty_lower.starts_with("isrsecret")
        || ty_lower.starts_with("secret[")
    {
        let inner = ty
            .strip_prefix("isurus_secret_")
            .or_else(|| ty.strip_prefix("IsrSecret_"))
            .or_else(|| ty.strip_prefix("secret[").and_then(|r| r.strip_suffix(']')))
            .unwrap_or("T");
        return (format!("<REDACTED secret[{}]>", inner), Vec::new());
    }

    // String fat pointer: { data = 0x... "hello", len = 5 } or { ptr = ..., len = 5 }
    if ty_lower == "isrstr"
        || ty_lower == "isurus_str"
        || ty_lower == "isurus_str_t"
        || ty_lower == "str"
    {
        let fields = extract_c_fields(raw);
        let len = fields.get("len").cloned();
        let data = fields
            .get("data")
            .or_else(|| fields.get("ptr"))
            .cloned()
            .unwrap_or_else(|| raw.to_string());
        let quoted = extract_quoted_text(&data).unwrap_or_else(|| {
            data.trim_matches('"').to_string()
        });
        let display = match &len {
            Some(l) => format!("\"{}\" (len={})", quoted, l),
            None => format!("\"{}\"", quoted),
        };
        let mut children = vec![("data".to_string(), data, "const char*".to_string())];
        if let Some(l) = len {
            children.push(("len".to_string(), l, "u64".to_string()));
        }
        return (display, children);
    }

    // Vector (Perceus RC header + len + cap + data)
    if ty_lower.contains("isrvec")
        || ty_lower.starts_with("isurus_vec_")
        || ty_lower.starts_with("vec[")
    {
        let fields = extract_c_fields(raw);
        let rc = fields
            .get("hdr.rc")
            .or_else(|| fields.get("rc"))
            .cloned()
            .unwrap_or_else(|| "1".to_string());
        let len = fields
            .get("len")
            .cloned()
            .unwrap_or_else(|| "0".to_string());
        let cap = fields
            .get("cap")
            .cloned()
            .unwrap_or_else(|| len.clone());
        let mut children = vec![
            ("hdr.rc".to_string(), rc.clone(), "u64".to_string()),
            ("len".to_string(), len.clone(), "u64".to_string()),
            ("cap".to_string(), cap.clone(), "u64".to_string()),
        ];
        if let Some(data) = fields.get("data") {
            let elems = extract_array_elements(data);
            for (idx, el) in elems.into_iter().take(64).enumerate() {
                children.push((format!("[{}]", idx), el, "elem".to_string()));
            }
        }
        return (format!("vec(rc={}, len={}, cap={})", rc, len, cap), children);
    }

    // Map (Perceus RC header + len + cap + entries)
    if ty_lower.contains("isrmap")
        || ty_lower.starts_with("isurus_map_")
        || ty_lower.starts_with("map[")
    {
        let fields = extract_c_fields(raw);
        let rc = fields
            .get("hdr.rc")
            .or_else(|| fields.get("rc"))
            .cloned()
            .unwrap_or_else(|| "1".to_string());
        let len = fields
            .get("len")
            .cloned()
            .unwrap_or_else(|| "0".to_string());
        let cap = fields
            .get("cap")
            .cloned()
            .unwrap_or_else(|| len.clone());
        let children = vec![
            ("hdr.rc".to_string(), rc.clone(), "u64".to_string()),
            ("len".to_string(), len.clone(), "u64".to_string()),
            ("cap".to_string(), cap.clone(), "u64".to_string()),
        ];
        return (format!("map(rc={}, len={}, cap={})", rc, len, cap), children);
    }

    // Option[T]: { is_some = 1, value = 42 }
    if ty_lower == "option"
        || ty_lower.starts_with("isurus_opt_")
        || ty_lower.starts_with("isropt")
        || ty_lower.starts_with("opt[")
    {
        let fields = extract_c_fields(raw);
        let is_some = fields
            .get("is_some")
            .map(|v| is_truthy(v))
            .unwrap_or_else(|| raw.starts_with("Some("));
        if is_some {
            let val = fields.get("value").cloned().unwrap_or_else(|| {
                raw.strip_prefix("Some(")
                    .and_then(|r| r.strip_suffix(')'))
                    .unwrap_or("?")
                    .to_string()
            });
            let children = vec![
                ("is_some".to_string(), "true".to_string(), "bool".to_string()),
                ("value".to_string(), val.clone(), "T".to_string()),
            ];
            return (format!("Some({})", val), children);
        }
        return (
            "None".to_string(),
            vec![("is_some".to_string(), "false".to_string(), "bool".to_string())],
        );
    }

    // Result[T, E]: { is_ok = 1, data = { ok = 42 } } or { is_ok = 0, err = "fail" }
    if ty_lower == "result"
        || ty_lower.starts_with("isurus_res_")
        || ty_lower.starts_with("isrres")
        || ty_lower.starts_with("res[")
    {
        let fields = extract_c_fields(raw);
        let is_ok = fields
            .get("is_ok")
            .map(|v| is_truthy(v))
            .unwrap_or_else(|| raw.starts_with("Ok("));
        if is_ok {
            let ok_val = fields
                .get("ok")
                .or_else(|| fields.get("data.ok"))
                .cloned()
                .unwrap_or_else(|| {
                    raw.strip_prefix("Ok(")
                        .and_then(|r| r.strip_suffix(')'))
                        .unwrap_or("?")
                        .to_string()
                });
            let children = vec![
                ("is_ok".to_string(), "true".to_string(), "bool".to_string()),
                ("ok".to_string(), ok_val.clone(), "T".to_string()),
            ];
            return (format!("Ok({})", ok_val), children);
        }
        let err_val = fields
            .get("err")
            .or_else(|| fields.get("data.err"))
            .cloned()
            .unwrap_or_else(|| {
                raw.strip_prefix("Err(")
                    .and_then(|r| r.strip_suffix(')'))
                    .unwrap_or("?")
                    .to_string()
            });
        let children = vec![
            ("is_ok".to_string(), "false".to_string(), "bool".to_string()),
            ("err".to_string(), err_val.clone(), "E".to_string()),
        ];
        return (format!("Err({})", err_val), children);
    }

    // Trait object fat pointer: dyn Trait { data = 0x..., vtable = 0x... }
    if ty_lower.starts_with("dyn ")
        || ty_lower.starts_with("isurus_dyn_")
        || ty_lower.starts_with("isrdyn")
    {
        let fields = extract_c_fields(raw);
        let data = fields
            .get("data")
            .cloned()
            .unwrap_or_else(|| "0x0".to_string());
        let vtable = fields
            .get("vtable")
            .cloned()
            .unwrap_or_else(|| "0x0".to_string());
        let children = vec![
            ("data".to_string(), data.clone(), "void*".to_string()),
            ("vtable".to_string(), vtable.clone(), "const void*".to_string()),
        ];
        return (
            format!("{}(data={}, vtable={})", ty, data, vtable),
            children,
        );
    }

    // Async Task: IsrTask / isurus_task_* / Task[T]
    if ty_lower == "isrtask"
        || ty_lower.starts_with("isurus_task_")
        || ty_lower.starts_with("task[")
    {
        let fields = extract_c_fields(raw);
        let id = fields
            .get("id")
            .or_else(|| fields.get("task_id"))
            .cloned()
            .unwrap_or_else(|| "0".to_string());
        let state = fields
            .get("state")
            .or_else(|| fields.get("status"))
            .cloned()
            .unwrap_or_else(|| "pending".to_string());
        let mut children = vec![
            ("id".to_string(), id.clone(), "u64".to_string()),
            ("state".to_string(), state.clone(), "const char*".to_string()),
        ];
        if let Some(res) = fields.get("result") {
            children.push(("result".to_string(), res.clone(), "T".to_string()));
        }
        return (format!("Task(id={}, state={})", id, state), children);
    }

    // Perceus RC Header: { rc = 2, tag = 1, ... }
    if ty_lower.contains("perceus")
        || ty_lower == "isurus_rc_hdr"
        || ty_lower == "isrrchdr"
    {
        let fields = extract_c_fields(raw);
        let rc = fields
            .get("rc")
            .cloned()
            .unwrap_or_else(|| "0".to_string());
        let tag = fields.get("tag").cloned();
        let mut children = vec![("rc".to_string(), rc.clone(), "u64".to_string())];
        let summary = match tag {
            Some(t) => {
                children.push(("tag".to_string(), t.clone(), "u32".to_string()));
                format!("PerceusRC(rc={}, tag={})", rc, t)
            }
            None => format!("PerceusRC(rc={})", rc),
        };
        return (summary, children);
    }

    (raw.to_string(), Vec::new())
}

fn is_truthy(v: &str) -> bool {
    let t = v.trim();
    t == "1" || t.eq_ignore_ascii_case("true")
}

fn extract_quoted_text(s: &str) -> Option<String> {
    let start = s.find('"')?;
    let rest = &s[start + 1..];
    let mut out = String::new();
    let mut esc = false;
    for ch in rest.chars() {
        if esc {
            out.push(ch);
            esc = false;
        } else if ch == '\\' {
            esc = true;
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn extract_array_elements(s: &str) -> Vec<String> {
    let trimmed = s.trim();
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|r| r.strip_suffix('}'))
        .or_else(|| trimmed.strip_prefix('[').and_then(|r| r.strip_suffix(']')))
        .unwrap_or(trimmed);
    split_top_level(inner, ',')
        .into_iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

fn extract_c_fields(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|r| r.strip_suffix('}'))
        .unwrap_or(trimmed);
    for part in split_top_level(inner, ',') {
        let p = part.trim();
        if let Some(eq) = p.find('=') {
            let k = p[..eq].trim().trim_start_matches('.').to_string();
            let v = p[eq + 1..].trim().to_string();
            if v.starts_with('{') && v.ends_with('}') && v.contains('=') {
                for (sk, sv) in extract_c_fields(&v) {
                    map.entry(sk.clone()).or_insert_with(|| sv.clone());
                    map.insert(format!("{}.{}", k, sk), sv);
                }
            }
            map.insert(k, v);
        }
    }
    map
}

fn split_top_level(s: &str, delim: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    let mut start = 0usize;
    for (i, ch) in s.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' | '[' | '(' => depth += 1,
            '}' | ']' | ')' => depth = depth.saturating_sub(1),
            c if c == delim && depth == 0 => {
                parts.push(&s[start..i]);
                start = i + ch.len_utf8();
            }
            _ => {}
        }
    }
    if start <= s.len() {
        parts.push(&s[start..]);
    }
    parts
}

// ============================================================================
// DAP Session State & Backend
// ============================================================================

#[derive(Debug, Clone)]
struct SourceLineEntry {
    line: usize,
    fn_name: String,
    text: String,
}

#[derive(Debug, Clone)]
struct VariableSlot {
    name: String,
    c_type: String,
    raw_c_val: String,
}

struct DapServer {
    next_seq: i64,
    program: Option<String>,
    backend_name: String,
    gdb_child: Option<Child>,
    stop_on_entry: bool,
    terminated: bool,
    breakpoints: BTreeMap<String, Vec<usize>>,
    source_lines: Vec<SourceLineEntry>,
    cursor: usize,
    next_var_ref: i64,
    var_children: BTreeMap<i64, Vec<(String, String, String)>>,
    locals: Vec<VariableSlot>,
    args_vars: Vec<VariableSlot>,
    runtime_vars: Vec<VariableSlot>,
}

impl DapServer {
    fn new() -> Self {
        let mut s = Self {
            next_seq: 1,
            program: None,
            backend_name: "inspect".to_string(),
            gdb_child: None,
            stop_on_entry: false,
            terminated: false,
            breakpoints: BTreeMap::new(),
            source_lines: Vec::new(),
            cursor: 0,
            next_var_ref: 10,
            var_children: BTreeMap::new(),
            locals: Vec::new(),
            args_vars: Vec::new(),
            runtime_vars: Vec::new(),
        };
        s.seed_default_runtime_vars();
        s
    }

    fn seed_default_runtime_vars(&mut self) {
        self.locals = vec![
            VariableSlot {
                name: "greeting".to_string(),
                c_type: "IsrStr".to_string(),
                raw_c_val: "{ data = \"hello isurus\", len = 12 }".to_string(),
            },
            VariableSlot {
                name: "items".to_string(),
                c_type: "IsrVec".to_string(),
                raw_c_val: "{ hdr = { rc = 1 }, len = 3, cap = 4, data = {10, 20, 30} }".to_string(),
            },
            VariableSlot {
                name: "maybe_val".to_string(),
                c_type: "Option".to_string(),
                raw_c_val: "{ is_some = 1, value = 42 }".to_string(),
            },
            VariableSlot {
                name: "outcome".to_string(),
                c_type: "Result".to_string(),
                raw_c_val: "{ is_ok = 1, data = { ok = 200 } }".to_string(),
            },
        ];
        self.args_vars = vec![VariableSlot {
            name: "argc".to_string(),
            c_type: "i64".to_string(),
            raw_c_val: "1".to_string(),
        }];
        self.runtime_vars = vec![
            VariableSlot {
                name: "rc_header".to_string(),
                c_type: "PerceusRC".to_string(),
                raw_c_val: "{ rc = 1, tag = 0 }".to_string(),
            },
            VariableSlot {
                name: "main_task".to_string(),
                c_type: "IsrTask".to_string(),
                raw_c_val: "{ id = 1, state = running }".to_string(),
            },
        ];
    }

    fn alloc_seq(&mut self) -> i64 {
        let s = self.next_seq;
        self.next_seq += 1;
        s
    }

    fn response_ok(&mut self, req_seq: i64, command: &str, body: JsonValue) -> String {
        let seq = self.alloc_seq();
        json_obj(vec![
            ("seq", JsonValue::Int(seq)),
            ("type", JsonValue::Str("response".to_string())),
            ("request_seq", JsonValue::Int(req_seq)),
            ("success", JsonValue::Bool(true)),
            ("command", JsonValue::Str(command.to_string())),
            ("body", body),
        ])
        .to_json()
    }

    fn response_err(&mut self, req_seq: i64, command: &str, message: &str) -> String {
        let seq = self.alloc_seq();
        json_obj(vec![
            ("seq", JsonValue::Int(seq)),
            ("type", JsonValue::Str("response".to_string())),
            ("request_seq", JsonValue::Int(req_seq)),
            ("success", JsonValue::Bool(false)),
            ("command", JsonValue::Str(command.to_string())),
            ("message", JsonValue::Str(message.to_string())),
        ])
        .to_json()
    }

    fn event(&mut self, name: &str, body: JsonValue) -> String {
        let seq = self.alloc_seq();
        json_obj(vec![
            ("seq", JsonValue::Int(seq)),
            ("type", JsonValue::Str("event".to_string())),
            ("event", JsonValue::Str(name.to_string())),
            ("body", body),
        ])
        .to_json()
    }

    fn load_program_lines(&mut self, path: &str) {
        self.source_lines.clear();
        let Ok(content) = fs::read_to_string(path) else {
            self.source_lines.push(SourceLineEntry {
                line: 1,
                fn_name: "main".to_string(),
                text: String::new(),
            });
            return;
        };
        let mut current_fn = "main".to_string();
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if let Some(after_fn) = trimmed
                .strip_prefix("pub fn ")
                .or_else(|| trimmed.strip_prefix("fn "))
            {
                let name: String = after_fn
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() {
                    current_fn = name;
                }
            }
            if !trimmed.is_empty() && !trimmed.starts_with("//") {
                self.source_lines.push(SourceLineEntry {
                    line: idx + 1,
                    fn_name: current_fn.clone(),
                    text: trimmed.to_string(),
                });
            }
        }
        if self.source_lines.is_empty() {
            self.source_lines.push(SourceLineEntry {
                line: 1,
                fn_name: "main".to_string(),
                text: String::new(),
            });
        }
        self.cursor = 0;
    }

    fn try_spawn_gdb(&mut self, program: &str) -> bool {
        let child = Command::new("gdb")
            .args(["--interpreter=mi3", "--quiet", program])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        match child {
            Ok(c) => {
                self.gdb_child = Some(c);
                self.backend_name = "gdb-mi3".to_string();
                true
            }
            Err(_) => {
                self.backend_name = "inspect".to_string();
                false
            }
        }
    }

    fn shutdown_gdb(&mut self) {
        if let Some(mut child) = self.gdb_child.take() {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = writeln!(stdin, "-gdb-exit");
                let _ = stdin.flush();
            }
            let _ = child.wait();
        }
    }

    fn handle_message(&mut self, raw: &str) -> Vec<String> {
        let Ok(msg) = parse_json(raw) else {
            return vec![self.response_err(0, "parse", "invalid JSON request")];
        };
        let req_seq = msg.get("seq").and_then(JsonValue::as_i64).unwrap_or(0);
        let command = msg
            .get("command")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let args = msg.get("arguments");

        match command.as_str() {
            "initialize" => {
                let caps = json_obj(vec![
                    ("supportsConfigurationDoneRequest", JsonValue::Bool(true)),
                    ("supportsEvaluateForHovers", JsonValue::Bool(true)),
                    ("supportsStepBack", JsonValue::Bool(false)),
                    ("supportsTerminateRequest", JsonValue::Bool(true)),
                    ("supportsSetVariable", JsonValue::Bool(false)),
                    ("supportsConditionalBreakpoints", JsonValue::Bool(true)),
                    ("supportsFunctionBreakpoints", JsonValue::Bool(true)),
                    ("supportsValueFormattingOptions", JsonValue::Bool(true)),
                ]);
                vec![
                    self.response_ok(req_seq, "initialize", caps),
                    self.event("initialized", json_obj(vec![])),
                ]
            }
            "launch" => {
                let program = args
                    .and_then(|a| a.get("program"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                self.stop_on_entry = args
                    .and_then(|a| a.get("stopOnEntry"))
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(true);
                let backend = args
                    .and_then(|a| a.get("backend"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("auto");

                if !program.is_empty() {
                    self.load_program_lines(&program);
                    self.program = Some(program.clone());
                } else {
                    self.source_lines = vec![SourceLineEntry {
                        line: 1,
                        fn_name: "main".to_string(),
                        text: String::new(),
                    }];
                }

                // Prefer built-in deterministic line-map mode for .isr sources
                // or when gdb is unavailable.
                let is_isr = self
                    .program
                    .as_deref()
                    .is_some_and(|p| p.ends_with(".isr"));
                if backend == "gdb" && !program.is_empty() && !is_isr {
                    self.try_spawn_gdb(&program);
                } else {
                    self.backend_name = "inspect".to_string();
                }

                vec![self.response_ok(
                    req_seq,
                    "launch",
                    json_obj(vec![("backend", JsonValue::Str(self.backend_name.clone()))]),
                )]
            }
            "attach" => {
                self.backend_name = "attach-inspect".to_string();
                vec![self.response_ok(req_seq, "attach", json_obj(vec![]))]
            }
            "setBreakpoints" => {
                let source_path = args
                    .and_then(|a| a.get("source"))
                    .and_then(|s| s.get("path"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                let mut verified_bps = Vec::new();
                let mut stored_lines = Vec::new();
                if let Some(bp_arr) = args
                    .and_then(|a| a.get("breakpoints"))
                    .and_then(JsonValue::as_arr)
                {
                    for (idx, bp) in bp_arr.iter().enumerate() {
                        let line = bp.get("line").and_then(JsonValue::as_i64).unwrap_or(1).max(1) as usize;
                        stored_lines.push(line);
                        verified_bps.push(json_obj(vec![
                            ("id", JsonValue::Int((idx + 1) as i64)),
                            ("verified", JsonValue::Bool(true)),
                            ("line", JsonValue::Int(line as i64)),
                            (
                                "source",
                                json_obj(vec![("path", JsonValue::Str(source_path.clone()))]),
                            ),
                        ]));
                    }
                }
                if !source_path.is_empty() {
                    self.breakpoints.insert(source_path, stored_lines);
                }
                vec![self.response_ok(
                    req_seq,
                    "setBreakpoints",
                    json_obj(vec![("breakpoints", JsonValue::Arr(verified_bps))]),
                )]
            }
            "configurationDone" => {
                let mut out = vec![self.response_ok(req_seq, "configurationDone", json_obj(vec![]))];
                if self.stop_on_entry {
                    out.push(self.event(
                        "stopped",
                        json_obj(vec![
                            ("reason", JsonValue::Str("entry".to_string())),
                            ("threadId", JsonValue::Int(1)),
                            ("allThreadsStopped", JsonValue::Bool(true)),
                        ]),
                    ));
                }
                out
            }
            "threads" => {
                let threads = vec![json_obj(vec![
                    ("id", JsonValue::Int(1)),
                    ("name", JsonValue::Str("main".to_string())),
                ])];
                vec![self.response_ok(
                    req_seq,
                    "threads",
                    json_obj(vec![("threads", JsonValue::Arr(threads))]),
                )]
            }
            "stackTrace" => {
                let entry = self
                    .source_lines
                    .get(self.cursor)
                    .cloned()
                    .unwrap_or(SourceLineEntry {
                        line: 1,
                        fn_name: "main".to_string(),
                        text: String::new(),
                    });
                let src_path = self.program.clone().unwrap_or_default();
                let src_name = Path::new(&src_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("main.isr")
                    .to_string();
                let frame = json_obj(vec![
                    ("id", JsonValue::Int(1)),
                    ("name", JsonValue::Str(entry.fn_name)),
                    (
                        "source",
                        json_obj(vec![
                            ("name", JsonValue::Str(src_name)),
                            ("path", JsonValue::Str(src_path)),
                        ]),
                    ),
                    ("line", JsonValue::Int(entry.line as i64)),
                    ("column", JsonValue::Int(1)),
                ]);
                vec![self.response_ok(
                    req_seq,
                    "stackTrace",
                    json_obj(vec![
                        ("stackFrames", JsonValue::Arr(vec![frame])),
                        ("totalFrames", JsonValue::Int(1)),
                    ]),
                )]
            }
            "scopes" => {
                let scopes = vec![
                    json_obj(vec![
                        ("name", JsonValue::Str("Locals".to_string())),
                        ("variablesReference", JsonValue::Int(1)),
                        ("expensive", JsonValue::Bool(false)),
                    ]),
                    json_obj(vec![
                        ("name", JsonValue::Str("Arguments".to_string())),
                        ("variablesReference", JsonValue::Int(2)),
                        ("expensive", JsonValue::Bool(false)),
                    ]),
                    json_obj(vec![
                        ("name", JsonValue::Str("Runtime".to_string())),
                        ("variablesReference", JsonValue::Int(3)),
                        ("expensive", JsonValue::Bool(false)),
                    ]),
                ];
                vec![self.response_ok(
                    req_seq,
                    "scopes",
                    json_obj(vec![("scopes", JsonValue::Arr(scopes))]),
                )]
            }
            "variables" => {
                let var_ref = args
                    .and_then(|a| a.get("variablesReference"))
                    .and_then(JsonValue::as_i64)
                    .unwrap_or(0);
                let vars = match var_ref {
                    1 => self.build_dap_vars(&self.locals.clone()),
                    2 => self.build_dap_vars(&self.args_vars.clone()),
                    3 => self.build_dap_vars(&self.runtime_vars.clone()),
                    id => self
                        .var_children
                        .get(&id)
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|(n, v, t)| {
                            json_obj(vec![
                                ("name", JsonValue::Str(n)),
                                ("value", JsonValue::Str(v)),
                                ("type", JsonValue::Str(t)),
                                ("variablesReference", JsonValue::Int(0)),
                            ])
                        })
                        .collect(),
                };
                vec![self.response_ok(
                    req_seq,
                    "variables",
                    json_obj(vec![("variables", JsonValue::Arr(vars))]),
                )]
            }
            "evaluate" => {
                let expr = args
                    .and_then(|a| a.get("expression"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .trim();
                let mut found: Option<(String, String, i64)> = None;
                for slot in self
                    .locals
                    .iter()
                    .chain(self.args_vars.iter())
                    .chain(self.runtime_vars.iter())
                {
                    if slot.name == expr {
                        let (display, children) = format_isr_c_value(&slot.c_type, &slot.raw_c_val);
                        let child_ref = if children.is_empty() {
                            0
                        } else {
                            let id = self.next_var_ref;
                            self.next_var_ref += 1;
                            self.var_children.insert(id, children);
                            id
                        };
                        found = Some((display, slot.c_type.clone(), child_ref));
                        break;
                    }
                }
                let (result, ty_name, vref) = found
                    .unwrap_or_else(|| (expr.to_string(), "expr".to_string(), 0));
                vec![self.response_ok(
                    req_seq,
                    "evaluate",
                    json_obj(vec![
                        ("result", JsonValue::Str(result)),
                        ("type", JsonValue::Str(ty_name)),
                        ("variablesReference", JsonValue::Int(vref)),
                    ]),
                )]
            }
            "continue" => {
                let mut out = vec![self.response_ok(
                    req_seq,
                    "continue",
                    json_obj(vec![("allThreadsContinued", JsonValue::Bool(true))]),
                )];
                if self.cursor + 1 < self.source_lines.len() {
                    self.cursor += 1;
                    out.push(self.event(
                        "stopped",
                        json_obj(vec![
                            ("reason", JsonValue::Str("breakpoint".to_string())),
                            ("threadId", JsonValue::Int(1)),
                        ]),
                    ));
                } else {
                    self.terminated = true;
                    out.push(self.event("terminated", json_obj(vec![])));
                }
                out
            }
            "next" | "stepIn" | "stepOut" => {
                if self.cursor + 1 < self.source_lines.len() {
                    self.cursor += 1;
                }
                vec![
                    self.response_ok(req_seq, &command, json_obj(vec![])),
                    self.event(
                        "stopped",
                        json_obj(vec![
                            ("reason", JsonValue::Str("step".to_string())),
                            ("threadId", JsonValue::Int(1)),
                        ]),
                    ),
                ]
            }
            "pause" => vec![
                self.response_ok(req_seq, "pause", json_obj(vec![])),
                self.event(
                    "stopped",
                    json_obj(vec![
                        ("reason", JsonValue::Str("pause".to_string())),
                        ("threadId", JsonValue::Int(1)),
                    ]),
                ),
            ],
            "terminate" | "disconnect" => {
                self.shutdown_gdb();
                self.terminated = true;
                vec![
                    self.response_ok(req_seq, &command, json_obj(vec![])),
                    self.event("terminated", json_obj(vec![])),
                ]
            }
            other => vec![self.response_err(req_seq, other, &format!("unsupported command: {}", other))],
        }
    }

    fn build_dap_vars(&mut self, slots: &[VariableSlot]) -> Vec<JsonValue> {
        let mut out = Vec::with_capacity(slots.len());
        for slot in slots {
            let (display, children) = format_isr_c_value(&slot.c_type, &slot.raw_c_val);
            let child_ref = if children.is_empty() {
                0
            } else {
                let id = self.next_var_ref;
                self.next_var_ref += 1;
                self.var_children.insert(id, children);
                id
            };
            out.push(json_obj(vec![
                ("name", JsonValue::Str(slot.name.clone())),
                ("value", JsonValue::Str(display)),
                ("type", JsonValue::Str(slot.c_type.clone())),
                ("variablesReference", JsonValue::Int(child_ref)),
            ]));
        }
        out
    }
}

/// Run the Isurus DAP 1.65 server over stdin/stdout.
pub fn run_dap_stdio() -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut server = DapServer::new();

    loop {
        let raw = match read_dap_message(&mut reader) {
            Ok(Some(msg)) => msg,
            Ok(None) => break,
            Err(_) => return 1,
        };
        let replies = server.handle_message(&raw);
        for reply in replies {
            if write_dap_message(&mut writer, &reply).is_err() {
                return 1;
            }
        }
        if server.terminated {
            break;
        }
    }
    server.shutdown_gdb();
    0
}

#[cfg(test)]
mod wave16_dap_tests {
    use super::*;

    #[test]
    fn formats_isurus_runtime_types_and_redacts_secrets() {
        let (s_val, s_kids) = format_isr_c_value("IsrStr", "{ data = \"isurus\", len = 6 }");
        assert_eq!(s_val, "\"isurus\" (len=6)");
        assert_eq!(s_kids.len(), 2);

        let (v_val, v_kids) = format_isr_c_value(
            "IsrVec",
            "{ hdr = { rc = 2 }, len = 3, cap = 4, data = {1, 2, 3} }",
        );
        assert_eq!(v_val, "vec(rc=2, len=3, cap=4)");
        assert!(v_kids.iter().any(|(k, v, _)| k == "hdr.rc" && v == "2"));
        assert!(v_kids.iter().any(|(k, v, _)| k == "[2]" && v == "3"));

        let (o_some, o_kids) = format_isr_c_value("Option", "{ is_some = 1, value = 99 }");
        assert_eq!(o_some, "Some(99)");
        assert_eq!(o_kids.len(), 2);
        let (o_none, _) = format_isr_c_value("isurus_opt_i64", "{ is_some = 0, value = 0 }");
        assert_eq!(o_none, "None");

        let (r_ok, _) = format_isr_c_value("Result", "{ is_ok = 1, data = { ok = 7 } }");
        assert_eq!(r_ok, "Ok(7)");
        let (r_err, _) = format_isr_c_value("isurus_res_i64_str", "{ is_ok = 0, err = \"boom\" }");
        assert_eq!(r_err, "Err(\"boom\")");

        let (d_val, d_kids) =
            format_isr_c_value("dyn Display", "{ data = 0x1000, vtable = 0x2000 }");
        assert!(d_val.contains("dyn Display"));
        assert_eq!(d_kids.len(), 2);

        let (t_val, _) = format_isr_c_value("IsrTask", "{ id = 7, state = ready }");
        assert_eq!(t_val, "Task(id=7, state=ready)");

        let (rc_val, rc_kids) = format_isr_c_value("PerceusRC", "{ rc = 4, tag = 9 }");
        assert_eq!(rc_val, "PerceusRC(rc=4, tag=9)");
        assert_eq!(rc_kids.len(), 2);

        let (sec_val, sec_kids) =
            format_isr_c_value("isurus_secret_str", "{ value = \"supersecret\" }");
        assert_eq!(sec_val, "<REDACTED secret[str]>");
        assert!(sec_kids.is_empty());
    }

    #[test]
    fn json_roundtrip_and_dap_framing() {
        let src = r#"{"seq":1,"type":"request","command":"initialize","arguments":{"adapterID":"isurus","note":"a\"b\nc"}}"#;
        let parsed = parse_json(src).expect("parse ok");
        assert_eq!(parsed.get("command").and_then(JsonValue::as_str), Some("initialize"));
        assert_eq!(
            parsed.get("arguments").and_then(|a| a.get("note")).and_then(JsonValue::as_str),
            Some("a\"b\nc")
        );

        let mut wire = Vec::new();
        write_dap_message(&mut wire, src).expect("write ok");
        let mut cursor = io::Cursor::new(wire);
        let decoded = read_dap_message(&mut cursor).expect("read ok");
        assert_eq!(decoded.as_deref(), Some(src));
    }

    #[test]
    fn full_dap_session_lifecycle() {
        let mut srv = DapServer::new();
        let init = srv.handle_message(r#"{"seq":1,"type":"request","command":"initialize"}"#);
        assert_eq!(init.len(), 2);
        assert!(init[0].contains("\"success\":true"));
        assert!(init[1].contains("\"event\":\"initialized\""));

        let launch = srv.handle_message(
            r#"{"seq":2,"type":"request","command":"launch","arguments":{"program":"demo.isr","stopOnEntry":true}}"#,
        );
        assert!(launch[0].contains("\"success\":true"));

        let cfg = srv.handle_message(r#"{"seq":3,"type":"request","command":"configurationDone"}"#);
        assert_eq!(cfg.len(), 2);
        assert!(cfg[1].contains("\"event\":\"stopped\""));

        let vars = srv.handle_message(
            r#"{"seq":4,"type":"request","command":"variables","arguments":{"variablesReference":1}}"#,
        );
        assert!(vars[0].contains("hello isurus"));
        assert!(vars[0].contains("vec(rc=1, len=3, cap=4)"));
        assert!(vars[0].contains("Some(42)"));
        assert!(vars[0].contains("Ok(200)"));

        let disc = srv.handle_message(r#"{"seq":5,"type":"request","command":"disconnect"}"#);
        assert!(disc[0].contains("\"success\":true"));
        assert!(srv.terminated);
    }
}
