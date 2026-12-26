use std::fs;
use std::path::{Path, PathBuf};

use crate::ast::*;
use crate::lexer::{self, Comment, Token, TokenKind};
use crate::parser::{self, expr_to_string, pattern_to_string};

/// Configuration for the Isurus source formatter (`isurus fmt`).
///
/// Discovered automatically from `.isurusfmt.toml` or `isurusfmt.toml`
/// in the target directory or any parent directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FmtConfig {
    /// Number of spaces per indentation level.
    pub indent_width: usize,
    /// Soft maximum line width (reserved for line-wrapping decisions).
    pub max_line_width: usize,
    /// Emit trailing commas on the last struct field and enum variant.
    pub trailing_commas: bool,
    /// Sort contiguous comment-free `import` blocks alphabetically.
    pub sort_imports: bool,
}

impl Default for FmtConfig {
    fn default() -> Self {
        Self {
            indent_width: 4,
            max_line_width: 100,
            trailing_commas: true,
            sort_imports: false,
        }
    }
}

impl FmtConfig {
    /// Parses a minimal TOML subset for formatter configuration with zero external crates.
    pub fn from_toml(text: &str) -> FmtConfig {
        let mut cfg = FmtConfig::default();
        for raw_line in text.lines() {
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() || (line.starts_with('[') && line.ends_with(']')) {
                continue;
            }
            let Some((raw_key, raw_val)) = line.split_once('=') else {
                continue;
            };
            let key = raw_key.trim();
            let val = raw_val.trim().trim_matches('"').trim_matches('\'');
            match key {
                "indent_width" => {
                    if let Ok(n) = val.parse::<usize>() {
                        if n > 0 && n <= 16 {
                            cfg.indent_width = n;
                        }
                    }
                }
                "max_line_width" => {
                    if let Ok(n) = val.parse::<usize>() {
                        if n > 0 {
                            cfg.max_line_width = n;
                        }
                    }
                }
                "trailing_commas" => {
                    if let Some(b) = parse_bool(val) {
                        cfg.trailing_commas = b;
                    }
                }
                "sort_imports" => {
                    if let Some(b) = parse_bool(val) {
                        cfg.sort_imports = b;
                    }
                }
                _ => {}
            }
        }
        cfg
    }

    /// Walks upward from `start_dir` looking for `.isurusfmt.toml` or `isurusfmt.toml`.
    /// Returns `FmtConfig::default()` if no config file is found or readable.
    pub fn discover(start_dir: &Path) -> FmtConfig {
        let initial = if start_dir.is_file() {
            start_dir.parent().unwrap_or_else(|| Path::new("."))
        } else {
            start_dir
        };
        let mut cur = Some(initial);
        while let Some(dir) = cur {
            for name in [".isurusfmt.toml", "isurusfmt.toml"] {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    if let Ok(text) = fs::read_to_string(&candidate) {
                        return Self::from_toml(&text);
                    }
                }
            }
            cur = dir.parent();
        }
        FmtConfig::default()
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Formats `src`, which `module` must have been parsed from, using default settings.
pub fn format_source(src: &str, module: &Module) -> Result<String, String> {
    format_source_with_config(src, module, &FmtConfig::default())
}

/// Formats `src`, which `module` must have been parsed from, using `cfg`.
pub fn format_source_with_config(
    src: &str,
    module: &Module,
    cfg: &FmtConfig,
) -> Result<String, String> {
    let (tokens, comments) = lexer::tokenize_with_comments("<source>", src)
        .map_err(|_| "the source has lexical errors".to_string())?;
    // The caller's module has been lowered; print the one that mirrors the source.
    let surface = parser::parse_surface("<source>", &tokens)
        .map_err(|_| "the source has syntax errors".to_string())?;
    debug_assert_eq!(surface.name, module.name);
    let module = &surface;
    let formatted = Printer::new(&tokens, &comments, cfg).module(module);

    let unsupported = || "the formatter doesn't support some syntax in this file yet".to_string();
    let (formatted_tokens, formatted_comments) =
        lexer::tokenize_with_comments("<formatted>", &formatted).map_err(|_| unsupported())?;
    let again =
        parser::parse_surface("<formatted>", &formatted_tokens).map_err(|_| unsupported())?;

    if cfg.sort_imports {
        let mut expected = module.clone();
        let mut got = again;
        expected.imports.sort_by(|a, b| a.name.cmp(&b.name));
        got.imports.sort_by(|a, b| a.name.cmp(&b.name));
        if without_spans(&got) != without_spans(&expected) {
            return Err(unsupported());
        }
    } else if without_spans(&again) != without_spans(module) {
        return Err(unsupported());
    }

    if comment_texts(&formatted_comments) != comment_texts(&comments) {
        return Err("the formatter would move or drop a comment".to_string());
    }
    Ok(formatted)
}

/// Prints a closure that sits inside a larger expression, with no comments.
pub fn closure_to_string(expr: &Expr) -> String {
    let cfg = FmtConfig::default();
    Printer::new(&[], &[], &cfg).closure(expr, 0)
}

/// Produces a standard unified diff (`--- a/...`, `+++ b/...`, `@@ ... @@`)
/// between `original` and `formatted` using only the Rust standard library.
pub fn unified_diff(path: &str, original: &str, formatted: &str) -> String {
    let orig_norm = original.replace("\r\n", "\n");
    let fmt_norm = formatted.replace("\r\n", "\n");
    if orig_norm == fmt_norm {
        return String::new();
    }

    let old_lines: Vec<&str> = orig_norm.lines().collect();
    let new_lines: Vec<&str> = fmt_norm.lines().collect();

    let mut prefix = 0usize;
    let min_len = old_lines.len().min(new_lines.len());
    while prefix < min_len && old_lines[prefix] == new_lines[prefix] {
        prefix += 1;
    }

    let mut suffix = 0usize;
    while suffix < (old_lines.len() - prefix)
        && suffix < (new_lines.len() - prefix)
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let old_mid_end = old_lines.len() - suffix;
    let new_mid_end = new_lines.len() - suffix;
    let old_mid = &old_lines[prefix..old_mid_end];
    let new_mid = &new_lines[prefix..new_mid_end];

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Op {
        Equal(usize, usize),
        Delete(usize),
        Insert(usize),
    }

    let mut ops: Vec<Op> = Vec::with_capacity(old_lines.len() + new_lines.len());
    for i in 0..prefix {
        ops.push(Op::Equal(i, i));
    }

    let max_cells = 4_000_000usize;
    if old_mid.len().saturating_mul(new_mid.len()) <= max_cells {
        let m = old_mid.len();
        let n = new_mid.len();
        let stride = n + 1;
        let mut dp = vec![0u32; (m + 1) * stride];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i * stride + j] = if old_mid[i] == new_mid[j] {
                    dp[(i + 1) * stride + (j + 1)] + 1
                } else {
                    dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
                };
            }
        }
        let mut i = 0usize;
        let mut j = 0usize;
        while i < m && j < n {
            if old_mid[i] == new_mid[j] {
                ops.push(Op::Equal(prefix + i, prefix + j));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
                ops.push(Op::Delete(prefix + i));
                i += 1;
            } else {
                ops.push(Op::Insert(prefix + j));
                j += 1;
            }
        }
        while i < m {
            ops.push(Op::Delete(prefix + i));
            i += 1;
        }
        while j < n {
            ops.push(Op::Insert(prefix + j));
            j += 1;
        }
    } else {
        for i in prefix..old_mid_end {
            ops.push(Op::Delete(i));
        }
        for j in prefix..new_mid_end {
            ops.push(Op::Insert(j));
        }
    }

    for k in 0..suffix {
        ops.push(Op::Equal(old_mid_end + k, new_mid_end + k));
    }

    const CONTEXT: usize = 3;
    let changed: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| match op {
            Op::Equal(_, _) => None,
            _ => Some(idx),
        })
        .collect();

    if changed.is_empty() {
        return format!(
            "--- a/{path}\n+++ b/{path}\n@@ -{},0 +{},0 @@\n",
            old_lines.len(),
            new_lines.len()
        );
    }

    let mut hunks: Vec<(usize, usize)> = Vec::new();
    let mut start = changed[0].saturating_sub(CONTEXT);
    let mut end = (changed[0] + CONTEXT + 1).min(ops.len());
    for &idx in &changed[1..] {
        let next_start = idx.saturating_sub(CONTEXT);
        let next_end = (idx + CONTEXT + 1).min(ops.len());
        if next_start <= end {
            end = next_end;
        } else {
            hunks.push((start, end));
            start = next_start;
            end = next_end;
        }
    }
    hunks.push((start, end));

    let mut out = String::new();
    out.push_str(&format!("--- a/{path}\n+++ b/{path}\n"));
    for (h_start, h_end) in hunks {
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        let mut old_first: Option<usize> = None;
        let mut new_first: Option<usize> = None;
        let mut old_cursor = 0usize;
        let mut new_cursor = 0usize;
        for op in &ops[..h_start] {
            match op {
                Op::Equal(_, _) => {
                    old_cursor += 1;
                    new_cursor += 1;
                }
                Op::Delete(_) => old_cursor += 1,
                Op::Insert(_) => new_cursor += 1,
            }
        }
        for op in &ops[h_start..h_end] {
            match *op {
                Op::Equal(oi, ni) => {
                    old_first.get_or_insert(oi + 1);
                    new_first.get_or_insert(ni + 1);
                    old_count += 1;
                    new_count += 1;
                }
                Op::Delete(oi) => {
                    old_first.get_or_insert(oi + 1);
                    old_count += 1;
                }
                Op::Insert(ni) => {
                    new_first.get_or_insert(ni + 1);
                    new_count += 1;
                }
            }
        }
        let old_start = if old_count == 0 {
            old_cursor
        } else {
            old_first.unwrap_or(old_cursor + 1)
        };
        let new_start = if new_count == 0 {
            new_cursor
        } else {
            new_first.unwrap_or(new_cursor + 1)
        };
        out.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            old_start, old_count, new_start, new_count
        ));
        for op in &ops[h_start..h_end] {
            match *op {
                Op::Equal(oi, _) => {
                    out.push(' ');
                    out.push_str(old_lines[oi]);
                    out.push('\n');
                }
                Op::Delete(oi) => {
                    out.push('-');
                    out.push_str(old_lines[oi]);
                    out.push('\n');
                }
                Op::Insert(ni) => {
                    out.push('+');
                    out.push_str(new_lines[ni]);
                    out.push('\n');
                }
            }
        }
    }
    out
}

/// Recursively collects `.isr` source files from the given files or directories,
/// skipping `.git`, `target`, `.isr`, and `node_modules`.
pub fn collect_isr_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    for path in paths {
        if !path.exists() {
            return Err(format!("path not found: {}", path.display()));
        }
        if path.is_file() {
            files.push(path.to_path_buf());
        } else if path.is_dir() {
            walk_isr_dir(path, &mut files)?;
        }
    }
    files.sort();
    files.dedup();
    Ok(files)
}

fn walk_isr_dir(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory {}: {}", dir.display(), e))?;
    let mut children: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed to read entry in {}: {}", dir.display(), e))?;
        children.push(entry.path());
    }
    children.sort();
    for path in children {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if path.is_dir() {
            if matches!(name, ".git" | "target" | ".isr" | "node_modules") {
                continue;
            }
            walk_isr_dir(&path, out)?;
        } else if path.is_file()
            && path.extension().and_then(|e| e.to_str()) == Some("isr")
        {
            out.push(path);
        }
    }
    Ok(())
}

fn without_spans(module: &Module) -> String {
    let text = format!("{:?}", module);
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(at) = rest.find("Span { file_id: ") {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        rest = tail.find('}').map_or("", |end| &tail[end + 1..]);
    }
    out.push_str(rest);
    out
}

fn comment_texts(comments: &[Comment]) -> Vec<&str> {
    comments.iter().map(|c| c.text.as_str()).collect()
}

struct Printer<'a> {
    tokens: &'a [Token],
    comments: &'a [Comment],
    cfg: &'a FmtConfig,
    matching_rbrace: Vec<Option<usize>>,
    next_comment: usize,
    inline_depth: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FnContext {
    TopLevel,
    Trait,
    Impl,
}

enum Item<'m> {
    Import(&'m ImportDecl),
    Const(&'m ConstDecl),
    Opaque(&'m OpaqueTypeDecl),
    Struct(&'m StructDecl),
    Enum(&'m EnumDecl),
    Trait(&'m TraitDecl),
    Impl(&'m ImplDecl),
    Function(&'m FnDecl),
}

impl Item<'_> {
    fn position(&self) -> (usize, usize) {
        let span = match self {
            Item::Import(item) => item.span,
            Item::Const(item) => item.span,
            Item::Opaque(item) => item.span,
            Item::Struct(item) => item.span,
            Item::Enum(item) => item.span,
            Item::Trait(item) => item.span,
            Item::Impl(item) => item.span,
            Item::Function(item) => item.span,
        };
        (span.line, span.col)
    }
}

impl<'a> Printer<'a> {
    fn new(tokens: &'a [Token], comments: &'a [Comment], cfg: &'a FmtConfig) -> Self {
        let mut matching_rbrace = vec![None; tokens.len()];
        let mut stack: Vec<usize> = Vec::new();
        for (i, token) in tokens.iter().enumerate() {
            match token.kind {
                TokenKind::LBrace => stack.push(i),
                TokenKind::RBrace => {
                    if let Some(open) = stack.pop() {
                        matching_rbrace[open] = Some(i);
                    }
                }
                _ => {}
            }
        }
        Printer {
            tokens,
            comments,
            cfg,
            matching_rbrace,
            next_comment: 0,
            inline_depth: 0,
        }
    }

    fn pad(&self, indent: usize) -> String {
        " ".repeat(indent * self.cfg.indent_width)
    }

    fn module(&mut self, module: &Module) -> String {
        let mut items: Vec<Item> = Vec::new();
        items.extend(module.imports.iter().map(Item::Import));
        items.extend(module.consts.iter().map(Item::Const));
        items.extend(module.opaque_types.iter().map(Item::Opaque));
        items.extend(module.structs.iter().map(Item::Struct));
        items.extend(module.enums.iter().map(Item::Enum));
        items.extend(module.traits.iter().map(Item::Trait));
        items.extend(module.impls.iter().map(Item::Impl));
        items.extend(module.functions.iter().map(Item::Function));
        items.sort_by_key(|item| item.position());

        let mut out = String::new();
        let mod_line = self.tokens.first().map_or(0, |token| token.span.line);
        self.leading(mod_line, 0, &mut out);
        out.push_str(&format!("mod {}", module.name));
        out.push_str(&self.trailing(mod_line));
        out.push('\n');

        let mut idx = 0usize;
        while idx < items.len() {
            if matches!(items[idx], Item::Import(_)) {
                let run_start = idx;
                while idx < items.len() && matches!(items[idx], Item::Import(_)) {
                    idx += 1;
                }
                let run = &items[run_start..idx];
                let first_line = run[0].position().0;
                let last_line = run[run.len() - 1].position().0;
                if self.cfg.sort_imports
                    && run.len() > 1
                    && !self.comment_within(first_line, last_line)
                {
                    self.leading(first_line, 0, &mut out);
                    let mut names: Vec<&str> = run
                        .iter()
                        .filter_map(|it| match it {
                            Item::Import(imp) => Some(imp.name.as_str()),
                            _ => None,
                        })
                        .collect();
                    names.sort();
                    for name in names {
                        out.push_str(&format!("import {}\n", name));
                    }
                } else {
                    for item in run {
                        if let Item::Import(import) = item {
                            self.emit(
                                &mut out,
                                0,
                                import.span.line,
                                &format!("import {}", import.name),
                            );
                        }
                    }
                }
                continue;
            }

            match &items[idx] {
                Item::Const(c) => {
                    // Constants written one after another stay together.
                    let follows_const = idx > 0 && matches!(items[idx - 1], Item::Const(_));
                    if !follows_const {
                        out.push('\n');
                    }
                    let vis = if c.is_pub { "pub " } else { "" };
                    let value = fmt_expr(&c.value);
                    self.emit(
                        &mut out,
                        0,
                        c.span.line,
                        &format!("{vis}const {}: {} = {value}", c.name, c.ty.display()),
                    );
                }
                Item::Opaque(o) => {
                    out.push('\n');
                    let vis = if o.is_pub { "pub " } else { "" };
                    self.emit(&mut out, 0, o.span.line, &format!("{vis}opaque type {};", o.name));
                }
                Item::Struct(s) => {
                    out.push('\n');
                    self.struct_decl(s, &mut out);
                }
                Item::Enum(e) => {
                    out.push('\n');
                    self.enum_decl(e, &mut out);
                }
                Item::Trait(t) => {
                    out.push('\n');
                    self.trait_decl(t, &mut out);
                }
                Item::Impl(i) => {
                    out.push('\n');
                    self.impl_decl(i, &mut out);
                }
                Item::Function(f) => {
                    out.push('\n');
                    self.function(f, 0, FnContext::TopLevel, &mut out);
                }
                Item::Import(_) => unreachable!(),
            }
            idx += 1;
        }
        self.leading(usize::MAX, 0, &mut out);
        out
    }

    fn leading(&mut self, before_line: usize, indent: usize, out: &mut String) {
        if self.inline_depth > 0 {
            return;
        }
        let comments = self.comments;
        let pad = self.pad(indent);
        while let Some(comment) = comments.get(self.next_comment) {
            if comment.line >= before_line {
                break;
            }
            out.push_str(&pad);
            out.push_str(&comment.text);
            out.push('\n');
            self.next_comment += 1;
        }
    }

    fn trailing(&mut self, line: usize) -> String {
        if self.inline_depth > 0 {
            return String::new();
        }
        let comments = self.comments;
        match comments.get(self.next_comment) {
            Some(comment) if comment.line == line => {
                self.next_comment += 1;
                format!(" {}", comment.text)
            }
            _ => String::new(),
        }
    }

    fn emit(&mut self, out: &mut String, indent: usize, line: usize, text: &str) {
        self.leading(line, indent, out);
        out.push_str(&self.pad(indent));
        out.push_str(text);
        out.push_str(&self.trailing(line));
        out.push('\n');
    }

    fn open(&mut self, out: &mut String, indent: usize, open_line: usize, text: &str) {
        self.leading(open_line, indent, out);
        out.push_str(&self.pad(indent));
        out.push_str(text);
        out.push_str(&self.trailing(open_line));
        out.push('\n');
    }

    fn write_block(&mut self, body: &[Stmt], indent: usize, close_line: usize, out: &mut String) {
        for stmt in body {
            self.stmt(stmt, indent, out);
        }
        self.leading(close_line, indent, out);
    }

    fn struct_decl(&mut self, s: &StructDecl, out: &mut String) {
        self.leading(s.span.line, 0, out);
        if s.is_repr_c {
            self.emit(out, 0, s.span.line, "#[repr(C)]");
        }
        if !s.derives.is_empty() {
            self.emit(
                out,
                0,
                s.span.line,
                &format!("#[derive({})]", s.derives.join(", ")),
            );
        }
        let vis = if s.is_pub { "pub " } else { "" };
        let linear = if s.is_linear { "linear " } else { "" };
        let header = format!(
            "{vis}{linear}struct {}{} {{",
            s.name,
            type_params_text(&s.type_params, &s.type_param_bounds)
        );
        let (open, close) = self.brace_lines(self.braces_from_span(s.span), s.span.line);
        self.open(out, 0, open, &header);
        let last_idx = s.fields.len().saturating_sub(1);
        for (i, field) in s.fields.iter().enumerate() {
            let comma = if i < last_idx || self.cfg.trailing_commas {
                ","
            } else {
                ""
            };
            self.emit(
                out,
                1,
                field.span.line,
                &format!("{}: {}{comma}", field.name, field.ty.display()),
            );
        }
        self.leading(close, 1, out);
        self.emit(out, 0, close, "}");
    }

    fn enum_decl(&mut self, e: &EnumDecl, out: &mut String) {
        self.leading(e.span.line, 0, out);
        if !e.derives.is_empty() {
            self.emit(
                out,
                0,
                e.span.line,
                &format!("#[derive({})]", e.derives.join(", ")),
            );
        }
        let vis = if e.is_pub { "pub " } else { "" };
        let header = format!(
            "{vis}enum {}{} {{",
            e.name,
            type_params_text(&e.type_params, &e.type_param_bounds)
        );
        let (open, close) = self.brace_lines(self.braces_from_span(e.span), e.span.line);
        self.open(out, 0, open, &header);
        let last_idx = e.variants.len().saturating_sub(1);
        for (i, variant) in e.variants.iter().enumerate() {
            let comma = if i < last_idx || self.cfg.trailing_commas {
                ","
            } else {
                ""
            };
            let text = match &variant.payload {
                Some(ty) => format!("{}({}){comma}", variant.name, ty.display()),
                None => format!("{}{comma}", variant.name),
            };
            self.emit(out, 1, variant.span.line, &text);
        }
        self.leading(close, 1, out);
        self.emit(out, 0, close, "}");
    }

    fn trait_decl(&mut self, t: &TraitDecl, out: &mut String) {
        self.leading(t.span.line, 0, out);
        let vis = if t.is_pub { "pub " } else { "" };
        let (open, close) = self.brace_lines(self.braces_from_span(t.span), t.span.line);
        self.open(out, 0, open, &format!("{vis}trait {} {{", t.name));
        for method in &t.methods {
            self.function(method, 1, FnContext::Trait, out);
        }
        self.leading(close, 1, out);
        self.emit(out, 0, close, "}");
    }

    fn impl_decl(&mut self, i: &ImplDecl, out: &mut String) {
        self.leading(i.span.line, 0, out);
        let (open, close) = self.brace_lines(self.braces_from_span(i.span), i.span.line);
        self.open(
            out,
            0,
            open,
            &format!("impl {} for {} {{", i.trait_name, i.target_ty.display()),
        );
        for method in &i.methods {
            self.function(method, 1, FnContext::Impl, out);
        }
        self.leading(close, 1, out);
        self.emit(out, 0, close, "}");
    }

    fn function(&mut self, f: &FnDecl, indent: usize, context: FnContext, out: &mut String) {
        self.leading(f.span.line, indent, out);
        if f.is_no_heap {
            self.emit(out, indent, f.span.line, "#[no_heap]");
        }
        if let Some(ref lk) = f.link {
            let mut parts = Vec::new();
            if let Some(ref lib) = lk.lib {
                parts.push(format!("lib = \"{}\"", lib));
            }
            if let Some(ref hdr) = lk.header {
                parts.push(format!("header = \"{}\"", hdr));
            }
            if let Some(ref fw) = lk.framework {
                parts.push(format!("framework = \"{}\"", fw));
            }
            if !parts.is_empty() {
                self.emit(out, indent, f.span.line, &format!("#[link({})]", parts.join(", ")));
            }
        }
        if let Some(ref ln) = f.link_name {
            self.emit(out, indent, f.span.line, &format!("#[link_name = \"{}\"]", ln));
        }
        if let Some(ref en) = f.export_name {
            self.emit(out, indent, f.span.line, &format!("#[export_name = \"{}\"]", en));
        }
        let prefix = match context {
            FnContext::TopLevel => format!(
                "{}{}{}",
                if f.is_pub { "pub " } else { "" },
                if f.is_c_abi {
                    "extern \"C\" "
                } else if f.is_extern {
                    "extern "
                } else {
                    ""
                },
                if f.is_async { "async " } else { "" }
            ),
            FnContext::Trait | FnContext::Impl => {
                if f.is_async {
                    "async ".to_string()
                } else {
                    String::new()
                }
            }
        };
        let header = format!(
            "{prefix}fn {}{}({}){}",
            f.name,
            type_params_text(&f.type_params, &f.type_param_bounds),
            params_text_variadic(&f.params, f.is_variadic),
            ret_text(&f.ret_ty)
        );
        let has_body = match context {
            FnContext::TopLevel => !f.is_extern,
            FnContext::Trait => !f.body.is_empty(),
            FnContext::Impl => true,
        };
        let has_clauses = !f.uses.is_empty() || !f.pre.is_empty() || !f.post.is_empty();
        let (open, close) = if has_body {
            self.brace_lines(self.braces_from_span(f.span), f.span.line)
        } else {
            (f.span.line, 0)
        };

        if has_clauses {
            self.emit(out, indent, f.span.line, &header);
            if !f.uses.is_empty() {
                self.emit(
                    out,
                    indent + 1,
                    f.span.line,
                    &format!("uses [{}]", f.uses.join(", ")),
                );
            }
            for pre in &f.pre {
                let text = format!("pre  {}", fmt_expr(&pre.expr));
                self.emit(out, indent + 1, pre.span.line, &text);
            }
            for post in &f.post {
                let text = format!(
                    "post ({}) => {}",
                    post.result_name,
                    fmt_expr(&post.expr)
                );
                self.emit(out, indent + 1, post.span.line, &text);
            }
            if !has_body {
                return;
            }
            self.open(out, indent, open, "{");
        } else if has_body {
            self.open(out, indent, open, &format!("{header} {{"));
        } else {
            self.emit(out, indent, f.span.line, &header);
            return;
        }

        self.write_block(&f.body, indent + 1, close, out);
        self.emit(out, indent, close, "}");
    }

    fn stmt(&mut self, stmt: &Stmt, indent: usize, out: &mut String) {
        let span = stmt_span(stmt);
        self.leading(span.line, indent, out);
        match stmt {
            Stmt::Let {
                mutable,
                name,
                ty,
                value,
                ..
            } => {
                let mut_kw = if *mutable { "mut " } else { "" };
                let ty_ann = match ty {
                    Some(t) => format!(": {}", t.display()),
                    None => String::new(),
                };
                let value = self.value(value, indent);
                self.emit(
                    out,
                    indent,
                    span.line,
                    &format!("let {mut_kw}{name}{ty_ann} = {value}"),
                );
            }
            Stmt::Assign { name, value, op, .. } => {
                let tail = self.assign_tail(value, *op, indent);
                self.emit(out, indent, span.line, &format!("{name} {tail}"));
            }
            Stmt::IndexAssign { target, value, op, .. } => {
                let target = self.value(target, indent);
                let tail = self.assign_tail(value, *op, indent);
                self.emit(out, indent, span.line, &format!("{target} {tail}"));
            }
            Stmt::FieldAssign {
                object,
                fields,
                value,
                op,
                ..
            } => {
                let tail = self.assign_tail(value, *op, indent);
                self.emit(
                    out,
                    indent,
                    span.line,
                    &format!("{object}.{} {tail}", fields.join(".")),
                );
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let then_braces = self.braces_from_span(span);
                let (then_open, then_close) = self.brace_lines(then_braces, span.line);
                self.open(
                    out,
                    indent,
                    then_open,
                    &format!("if {} {{", fmt_expr(cond)),
                );
                self.write_block(then_body, indent + 1, then_close, out);
                if else_body.is_empty() {
                    self.emit(out, indent, then_close, "}");
                } else if else_body.len() == 1 && matches!(else_body[0], Stmt::If { .. }) {
                    out.push_str(&self.pad(indent));
                    out.push_str("} else ");
                    let mut nested = String::new();
                    self.stmt(&else_body[0], indent, &mut nested);
                    out.push_str(nested.trim_start());
                } else {
                    let (else_open, else_close) =
                        self.brace_lines(self.else_braces(then_braces), span.line);
                    self.open(out, indent, else_open, "} else {");
                    self.write_block(else_body, indent + 1, else_close, out);
                    self.emit(out, indent, else_close, "}");
                }
            }
            Stmt::While {
                cond,
                invariants,
                body,
                ..
            } => {
                let inv_suffix: String = invariants
                    .iter()
                    .map(|inv| format!(" invariant {}", fmt_expr(inv)))
                    .collect();
                let header = format!("while {}{} {{", fmt_expr(cond), inv_suffix);
                self.block_stmt(out, indent, span, &header, body);
            }
            Stmt::For {
                var,
                val_var,
                iter,
                invariants,
                body,
                ..
            } => {
                let binding = match val_var {
                    Some(v) => format!("({var}, {v})"),
                    None => var.clone(),
                };
                let inv_suffix: String = invariants
                    .iter()
                    .map(|inv| format!(" invariant {}", fmt_expr(inv)))
                    .collect();
                let header = format!(
                    "for {} in {}{} {{",
                    binding,
                    fmt_expr(iter),
                    inv_suffix
                );
                self.block_stmt(out, indent, span, &header, body);
            }
            Stmt::Match {
                scrutinee, arms, ..
            } => {
                let (open, close) = self.brace_lines(self.braces_from_span(span), span.line);
                self.open(
                    out,
                    indent,
                    open,
                    &format!("match {} {{", fmt_expr(scrutinee)),
                );
                for arm in arms {
                    self.match_arm(arm, indent + 1, out);
                }
                self.leading(close, indent + 1, out);
                self.emit(out, indent, close, "}");
            }
            Stmt::Scope { body, .. } => {
                self.block_stmt(out, indent, span, "scope {", body);
            }
            Stmt::Mock {
                capability,
                handlers,
                body,
                ..
            } => {
                let mut hdr = String::from("mock ");
                if let Some(cap) = capability {
                    hdr.push_str(cap);
                    hdr.push(' ');
                }
                hdr.push('{');
                if !handlers.is_empty() {
                    let parts: Vec<String> = handlers
                        .iter()
                        .map(|h| format!("{}: {}", h.op_name, self.value(&h.handler, indent)))
                        .collect();
                    hdr.push(' ');
                    hdr.push_str(&parts.join(", "));
                    hdr.push(' ');
                }
                hdr.push_str("} {");
                self.block_stmt(out, indent, span, &hdr, body);
            }
            Stmt::Spawn { callee, args, .. } => {
                let mut parts = Vec::new();
                for arg in args {
                    parts.push(self.value(arg, indent));
                }
                self.emit(
                    out,
                    indent,
                    span.line,
                    &format!("spawn {}({})", callee, parts.join(", ")),
                );
            }
            Stmt::Return { value, .. } => match value {
                Some(expr) => {
                    let value = self.value(expr, indent);
                    self.emit(out, indent, span.line, &format!("return {value}"));
                }
                None => self.emit(out, indent, span.line, "return"),
            },
            Stmt::Continue { .. } => self.emit(out, indent, span.line, "continue"),
            Stmt::Break { .. } => self.emit(out, indent, span.line, "break"),
            Stmt::Expr { expr, .. } => {
                let text = self.value(expr, indent);
                self.emit(out, indent, span.line, &text);
            }
        }
    }

    fn block_stmt(
        &mut self,
        out: &mut String,
        indent: usize,
        span: Span,
        header: &str,
        body: &[Stmt],
    ) {
        let (open, close) = self.brace_lines(self.braces_from_span(span), span.line);
        self.open(out, indent, open, header);
        self.write_block(body, indent + 1, close, out);
        self.emit(out, indent, close, "}");
    }

    fn match_arm(&mut self, arm: &MatchArm, indent: usize, out: &mut String) {
        self.leading(arm.span.line, indent, out);
        let mut pattern = pattern_to_string(&arm.pattern);
        if let Some(guard) = &arm.guard {
            pattern.push_str(&format!(" if {}", fmt_expr(guard)));
        }
        let (open, close) = self.brace_lines(self.arm_braces(arm.span), arm.span.line);
        let is_compound = matches!(
            arm.body.first(),
            Some(Stmt::If { .. } | Stmt::While { .. } | Stmt::For { .. } | Stmt::Match { .. })
        );
        let inline = arm.body.len() == 1 && !is_compound && !self.comment_within(open, close);
        if inline {
            let body = self.inline_stmt(&arm.body[0]);
            self.emit(out, indent, arm.span.line, &format!("{pattern} => {body},"));
        } else {
            self.open(out, indent, open, &format!("{pattern} => {{"));
            self.write_block(&arm.body, indent + 1, close, out);
            self.emit(out, indent, close, "}");
        }
    }

    fn arm_braces(&self, span: Span) -> Option<(usize, usize)> {
        let start = self.token_index(span);
        let arrow = start
            + self
                .tokens
                .get(start..)?
                .iter()
                .position(|t| t.kind == TokenKind::FatArrow)?;
        if self.tokens.get(arrow + 1)?.kind != TokenKind::LBrace {
            return None;
        }
        self.braces_from(arrow + 1)
    }

    fn comment_within(&self, first: usize, last: usize) -> bool {
        if last == 0 {
            return false;
        }
        let rest = self.comments.get(self.next_comment..).unwrap_or_default();
        let idx = rest.partition_point(|comment| comment.line < first);
        rest.get(idx).is_some_and(|comment| comment.line <= last)
    }

    fn inline_stmt(&mut self, stmt: &Stmt) -> String {
        self.inline_depth += 1;
        let mut text = String::new();
        self.stmt(stmt, 0, &mut text);
        self.inline_depth -= 1;
        text.trim().to_string()
    }

    fn value(&mut self, expr: &Expr, indent: usize) -> String {
        match expr.kind {
            ExprKind::Closure { .. } => self.closure(expr, indent),
            _ => fmt_expr(expr),
        }
    }

    /// `= value`, or `op= rhs` for a compound assignment.
    fn assign_tail(&mut self, value: &Expr, op: Option<BinOp>, indent: usize) -> String {
        match (op, &value.kind) {
            (Some(op), ExprKind::Binary { right, .. }) => {
                format!("{}= {}", op.symbol(), self.value(right, indent))
            }
            _ => format!("= {}", self.value(value, indent)),
        }
    }

    fn closure(&mut self, expr: &Expr, indent: usize) -> String {
        let ExprKind::Closure {
            params,
            ret_ty,
            uses,
            body,
        } = &expr.kind
        else {
            return fmt_expr(expr);
        };
        let (open, close) = self.brace_lines(self.braces_from_span(expr.span), expr.span.line);
        let mut text = format!("fn({}){}", params_text(params), ret_text(ret_ty));
        if !uses.is_empty() {
            text.push_str(&format!(" uses [{}]", uses.join(", ")));
        }
        text.push_str(" {");
        text.push_str(&self.trailing(open));
        text.push('\n');
        self.write_block(body, indent + 1, close, &mut text);
        text.push_str(&self.pad(indent));
        text.push('}');
        text
    }

    fn token_index(&self, span: Span) -> usize {
        self.tokens
            .partition_point(|token| (token.span.line, token.span.col) < (span.line, span.col))
    }

    fn braces_from_span(&self, span: Span) -> Option<(usize, usize)> {
        self.braces_from(self.token_index(span))
    }

    fn braces_from(&self, start: usize) -> Option<(usize, usize)> {
        let open = start
            + self
                .tokens
                .get(start..)?
                .iter()
                .position(|t| t.kind == TokenKind::LBrace)?;
        let close = (*self.matching_rbrace.get(open)?)?;
        Some((open, close))
    }

    fn else_braces(&self, then: Option<(usize, usize)>) -> Option<(usize, usize)> {
        let (_, close) = then?;
        if self.tokens.get(close + 1)?.kind != TokenKind::Else {
            return None;
        }
        self.braces_from(close + 2)
    }

    fn brace_lines(&self, braces: Option<(usize, usize)>, fallback_open: usize) -> (usize, usize) {
        match braces {
            Some((open, close)) => (self.tokens[open].span.line, self.tokens[close].span.line),
            None => (fallback_open, 0),
        }
    }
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

fn params_text_variadic(params: &[Param], is_variadic: bool) -> String {
    let mut parts: Vec<String> = params
        .iter()
        .map(|p| format!("{}: {}", p.name, p.ty.display()))
        .collect();
    if is_variadic {
        parts.push("...".to_string());
    }
    parts.join(", ")
}

fn params_text(params: &[Param]) -> String {
    params
        .iter()
        .map(|p| format!("{}: {}", p.name, p.ty.display()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn ret_text(ret: &Type) -> String {
    if *ret == Type::Unit {
        String::new()
    } else {
        format!(" -> {}", ret.display())
    }
}

fn type_params_text(params: &[String], bounds: &[(String, Vec<String>)]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let items: Vec<String> = params
        .iter()
        .map(
            |name| match bounds.iter().find(|(bound_name, _)| bound_name == name) {
                Some((_, traits)) => format!("{}: {}", name, traits.join(" + ")),
                None => name.clone(),
            },
        )
        .collect();
    format!("[{}]", items.join(", "))
}

fn fmt_operand(expr: &Expr, prec: u8, is_right: bool) -> String {
    let needs_parens = match &expr.kind {
        ExprKind::Binary { op, .. } => {
            op.precedence() < prec || (is_right && op.precedence() == prec)
        }
        ExprKind::If { .. } | ExprKind::MatchExpr { .. } | ExprKind::Closure { .. } => true,
        _ => false,
    };
    if needs_parens {
        format!("({})", fmt_expr(expr))
    } else {
        fmt_expr(expr)
    }
}

fn fmt_postfix_base(expr: &Expr) -> String {
    match &expr.kind {
        ExprKind::Binary { .. }
        | ExprKind::Unary { .. }
        | ExprKind::If { .. }
        | ExprKind::MatchExpr { .. }
        | ExprKind::Closure { .. } => format!("({})", fmt_expr(expr)),
        _ => fmt_expr(expr),
    }
}

fn fmt_expr(expr: &Expr) -> String {
    match &expr.kind {
        ExprKind::Cast { expr: inner, target_ty } => format!("{} as {}", fmt_expr(inner), target_ty.display()),
        ExprKind::Spawn(inner) => format!("spawn {}", fmt_expr(inner)),
        ExprKind::Await(inner) => format!("await {}", fmt_expr(inner)),
        ExprKind::FStr(parts) => {
            let mut out = String::from("f\"");
            for part in parts {
                match part {
                    FStrPart::Literal(s) => {
                        let esc = parser::escape_str(s).replace('{', "{{").replace('}', "}}");
                        out.push_str(&esc);
                    }
                    FStrPart::Expr(e) => {
                        out.push('{');
                        out.push_str(&fmt_expr(e));
                        out.push('}');
                    }
                }
            }
            out.push('"');
            out
        }
        ExprKind::Unary { op, expr } => {
            let sym = match op {
                UnaryOp::Neg => "-",
                UnaryOp::Not => "!",
                UnaryOp::BitNot => "~",
            };
            format!("{}{}", sym, fmt_operand(expr, u8::MAX, false))
        }
        ExprKind::Binary { op, left, right } => format!(
            "{} {} {}",
            fmt_operand(left, op.precedence(), false),
            op.symbol(),
            fmt_operand(right, op.precedence(), true)
        ),
        ExprKind::Call { callee, args } => {
            let a: Vec<String> = args.iter().map(fmt_expr).collect();
            format!("{}({})", callee, a.join(", "))
        }
        ExprKind::StructLit {
            name,
            type_args,
            fields,
        } => {
            let ta = if type_args.is_empty() {
                String::new()
            } else {
                let ts: Vec<String> = type_args.iter().map(|t| t.display()).collect();
                format!("[{}]", ts.join(", "))
            };
            let fs: Vec<String> = fields
                .iter()
                .map(|(k, v)| format!("{}: {}", k, fmt_expr(v)))
                .collect();
            format!("{}{} {{ {} }}", name, ta, fs.join(", "))
        }
        ExprKind::EnumLit {
            enum_name,
            type_args,
            variant,
            payload,
        } => {
            let ta = if type_args.is_empty() {
                String::new()
            } else {
                let ts: Vec<String> = type_args.iter().map(|t| t.display()).collect();
                format!("[{}]", ts.join(", "))
            };
            match payload {
                Some(p) => format!("{}{}.{}({})", enum_name, ta, variant, fmt_expr(p)),
                None => format!("{}{}.{}", enum_name, ta, variant),
            }
        }
        ExprKind::FieldAccess { object, field } => {
            format!("{}.{}", fmt_postfix_base(object), field)
        }
        ExprKind::MethodCall {
            receiver,
            method,
            args,
        } => {
            let a: Vec<String> = args.iter().map(fmt_expr).collect();
            if method == SLICE_METHOD {
                format!("{}[{}]", fmt_postfix_base(receiver), a.join(".."))
            } else {
                format!("{}.{}({})", fmt_postfix_base(receiver), method, a.join(", "))
            }
        }
        ExprKind::Index { object, index } => {
            format!("{}[{}]", fmt_postfix_base(object), fmt_expr(index))
        }
        ExprKind::VecLit { elem_ty, elems } => {
            if elems.is_empty() {
                if let Some(t) = elem_ty {
                    return format!("vec[{}]()", t.display());
                }
            }
            let es: Vec<String> = elems.iter().map(fmt_expr).collect();
            format!("[{}]", es.join(", "))
        }
        ExprKind::Range {
            start,
            end,
            inclusive,
        } => {
            let op = if *inclusive { "..=" } else { ".." };
            format!("{}{}{}", fmt_expr(start), op, fmt_expr(end))
        }
        ExprKind::OptSome(inner) => format!("Some({})", fmt_expr(inner)),
        ExprKind::ResOk(inner) => format!("Ok({})", fmt_expr(inner)),
        ExprKind::ResErr(inner) => format!("Err({})", fmt_expr(inner)),
        ExprKind::Try(inner) => format!("{}?", fmt_postfix_base(inner)),
        ExprKind::Closure { .. } => closure_to_string(expr),
        ExprKind::If {
            cond,
            then_expr,
            else_expr,
        } => {
            let tail = match else_expr.kind {
                ExprKind::If { .. } => fmt_expr(else_expr),
                _ => format!("{{ {} }}", fmt_expr(else_expr)),
            };
            format!(
                "if {} {{ {} }} else {tail}",
                fmt_expr(cond),
                fmt_expr(then_expr)
            )
        }
        ExprKind::MatchExpr { scrutinee, arms } => {
            let a: Vec<String> = arms
                .iter()
                .map(|arm| {
                    let pat = pattern_to_string(&arm.pattern);
                    let guard = match &arm.guard {
                        Some(g) => format!(" if {}", fmt_expr(g)),
                        None => String::new(),
                    };
                    format!("{}{} => {}", pat, guard, fmt_expr(&arm.expr))
                })
                .collect();
            format!("match {} {{ {} }}", fmt_expr(scrutinee), a.join(", "))
        }
        ExprKind::Int(_)
        | ExprKind::UInt(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Str(_)
        | ExprKind::Ident(_)
        | ExprKind::OptNone
        | ExprKind::MapLit { .. } => expr_to_string(expr),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn format(src: &str) -> Result<String, String> {
        let (tokens, _) = lexer::tokenize_with_comments("t.isr", src).expect("lex");
        let module = parser::parse_module("t.isr", &tokens).expect("parse");
        format_source(src, &module)
    }

    fn format_expr(expr: &str) -> String {
        let src = format!("mod t\n\nfn f() -> bool {{\n    return {}\n}}\n", expr);
        let out = format(&src).expect("format");
        let line = out.lines().find(|l| l.contains("return")).expect("return");
        line.trim().trim_start_matches("return ").to_string()
    }

    #[test]
    fn keeps_parentheses_that_change_meaning() {
        for expr in [
            "a && (b || c)",
            "(a || b) && c",
            "!(a && b)",
            "x - (y - z)",
            "x - (y + z)",
            "(x + y) * z",
            "x / (y * z)",
            "-(x + y)",
            "(x + y).abs()",
            "(-x).abs()",
            "(x & y) == z",
            "x << (y << z)",
        ] {
            assert_eq!(format_expr(expr), expr);
        }
    }

    #[test]
    fn drops_redundant_parentheses() {
        assert_eq!(
            format_expr("(a && b) || (x == (y + z))"),
            "a && b || x == y + z"
        );
        assert_eq!(format_expr("((x - y) - z) > 0"), "x - y - z > 0");
    }

    #[test]
    fn formatting_twice_gives_the_same_text() {
        let src = "mod t\n\nfn f() -> i64 {\n// a\nlet g = fn(x: i64) -> i64 { // b\nreturn x }\nreturn 1 // c\n}\n";
        let once = format(src).unwrap();
        assert_eq!(format(&once).unwrap(), once);
    }
}

#[cfg(test)]
mod wave16_fmt_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn format_with(src: &str, cfg: &FmtConfig) -> Result<String, String> {
        let (tokens, _) = lexer::tokenize_with_comments("t.isr", src).expect("lex");
        let module = parser::parse_module("t.isr", &tokens).expect("parse");
        format_source_with_config(src, &module, cfg)
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("isurus_w16_fmt_{label}_{nanos}"));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn config_default_and_from_toml() {
        let def = FmtConfig::default();
        assert_eq!(def.indent_width, 4);
        assert_eq!(def.max_line_width, 100);
        assert!(def.trailing_commas);
        assert!(!def.sort_imports);

        let parsed = FmtConfig::from_toml(
            "# formatter config\n[fmt]\nindent_width = 2 # spaces\nmax_line_width = 80\ntrailing_commas = false\nsort_imports = true\n",
        );
        assert_eq!(parsed.indent_width, 2);
        assert_eq!(parsed.max_line_width, 80);
        assert!(!parsed.trailing_commas);
        assert!(parsed.sort_imports);
    }

    #[test]
    fn config_discover_walks_upward() {
        let root = temp_dir("discover");
        let nested = root.join("src").join("sub");
        fs::create_dir_all(&nested).expect("mkdir nested");
        fs::write(root.join(".isurusfmt.toml"), "indent_width = 2\nsort_imports = true\n").expect("write");
        let found = FmtConfig::discover(&nested);
        assert_eq!(found.indent_width, 2);
        assert!(found.sort_imports);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unified_diff_empty_when_equal_and_clean_when_changed() {
        assert_eq!(unified_diff("a.isr", "mod a\n", "mod a\n"), "");
        let diff = unified_diff(
            "a.isr",
            "mod a\n\nfn f() -> i64 {\n  return 1\n}\n",
            "mod a\n\nfn f() -> i64 {\n    return 1\n}\n",
        );
        assert!(diff.contains("--- a/a.isr\n"));
        assert!(diff.contains("+++ b/a.isr\n"));
        assert!(diff.contains("@@ "));
    }

    #[test]
    fn collect_isr_files_skips_ignored_dirs() {
        let root = temp_dir("collect");
        for d in ["src", "target", ".git", ".isr", "node_modules"] {
            fs::create_dir_all(root.join(d)).expect("mkdir");
        }
        fs::write(root.join("main.isr"), "mod main\n").expect("write");
        fs::write(root.join("src/lib.isr"), "mod lib\n").expect("write");
        fs::write(root.join("target/gen.isr"), "mod gen\n").expect("write");
        fs::write(root.join(".git/hook.isr"), "mod hook\n").expect("write");
        fs::write(root.join(".isr/cache.isr"), "mod cache\n").expect("write");
        fs::write(root.join("node_modules/pkg.isr"), "mod pkg\n").expect("write");
        let files = collect_isr_files(&[root.clone()]).expect("collect");
        let names: Vec<String> = files
            .iter()
            .filter_map(|p| p.strip_prefix(&root).ok())
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .collect();
        assert_eq!(names, vec!["main.isr", "src/lib.isr"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn format_with_config_indent_imports_and_idempotence() {
        let src = "mod t\nimport zebra\nimport alpha\n\nstruct P {\n    x: i64,\n    y: i64,\n}\n\nfn f() -> i64 {\n    return 1\n}\n";
        let cfg = FmtConfig {
            indent_width: 2,
            max_line_width: 80,
            trailing_commas: false,
            sort_imports: true,
        };
        let once = format_with(src, &cfg).expect("fmt once");
        assert!(once.contains("import alpha\nimport zebra\n"));
        assert!(once.contains("  x: i64,\n  y: i64\n"));
        assert!(once.contains("  return 1\n"));
        assert_eq!(format_with(&once, &cfg).expect("fmt twice"), once);
    }
}
