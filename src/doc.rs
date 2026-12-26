//! Multi-format API documentation generator for Isurus (`isurus doc`).
//!
//! Supports Markdown, JSON, single-file HTML, and multi-module searchable HTML
//! documentation sites using only the Rust standard library (`std`) and zero
//! external CDNs.

use crate::ast::*;
use crate::parser::expr_to_string;
use std::fs;
use std::path::{Path, PathBuf};

/// Supported output formats for `isurus doc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocFormat {
    Markdown,
    Html,
    Json,
}

impl DocFormat {
    /// Parse a CLI format specifier (case-insensitive).
    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "md" | "markdown" => Some(DocFormat::Markdown),
            "html" | "htm" => Some(DocFormat::Html),
            "json" => Some(DocFormat::Json),
            _ => None,
        }
    }

    /// Canonical lowercase format name.
    pub fn as_str(&self) -> &'static str {
        match self {
            DocFormat::Markdown => "md",
            DocFormat::Html => "html",
            DocFormat::Json => "json",
        }
    }
}

/// Structured doc-comment extracted from `//!` (module) or `///` / `//` (item) lines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedDoc {
    pub summary: String,
    pub params: Vec<(String, String)>,
    pub returns: Option<String>,
    pub examples: Vec<String>,
    pub deprecated: Option<String>,
    pub effects: Vec<(String, String)>,
}

impl ParsedDoc {
    pub fn is_empty(&self) -> bool {
        self.summary.is_empty()
            && self.params.is_empty()
            && self.returns.is_none()
            && self.examples.is_empty()
            && self.deprecated.is_none()
            && self.effects.is_empty()
    }
}

/// Kind of documented Isurus API item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocItemKind {
    Struct,
    Enum,
    Trait,
    Impl,
    Function,
    Method,
}

impl DocItemKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            DocItemKind::Struct => "struct",
            DocItemKind::Enum => "enum",
            DocItemKind::Trait => "trait",
            DocItemKind::Impl => "impl",
            DocItemKind::Function => "fn",
            DocItemKind::Method => "method",
        }
    }
}

/// A named typed field or parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocField {
    pub name: String,
    pub ty: String,
}

/// An enum variant with optional payload type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocVariant {
    pub name: String,
    pub payload: Option<String>,
}

/// Structured representation of a documented item inside a module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocItem {
    pub kind: DocItemKind,
    pub name: String,
    pub anchor: String,
    pub signature: String,
    pub is_pub: bool,
    pub is_linear: bool,
    pub is_async: bool,
    pub is_extern: bool,
    pub is_no_heap: bool,
    pub is_default_method: bool,
    pub derives: Vec<String>,
    pub type_params: Vec<String>,
    pub type_param_bounds: Vec<(String, Vec<String>)>,
    pub uses: Vec<String>,
    pub pre: Vec<String>,
    pub post: Vec<(String, String)>,
    pub fields: Vec<DocField>,
    pub variants: Vec<DocVariant>,
    pub params: Vec<DocField>,
    pub ret_ty: Option<String>,
    pub methods: Vec<DocItem>,
    pub trait_name: Option<String>,
    pub target_ty: Option<String>,
    pub doc: ParsedDoc,
    pub line: usize,
}

/// Structured representation of a documented Isurus module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleDoc {
    pub name: String,
    pub file_slug: String,
    pub doc: ParsedDoc,
    pub imports: Vec<String>,
    pub structs: Vec<DocItem>,
    pub enums: Vec<DocItem>,
    pub traits: Vec<DocItem>,
    pub impls: Vec<DocItem>,
    pub functions: Vec<DocItem>,
}

impl ModuleDoc {
    /// Iterate over all top-level items in display order.
    pub fn all_items(&self) -> Vec<&DocItem> {
        let mut items = Vec::new();
        items.extend(self.structs.iter());
        items.extend(self.enums.iter());
        items.extend(self.traits.iter());
        items.extend(self.impls.iter());
        items.extend(self.functions.iter());
        items
    }
}

/// Build the structured `ModuleDoc` for a parsed module and its source text.
pub fn build_module_doc(module: &Module, src: &str, include_private: bool) -> ModuleDoc {
    let lines: Vec<&str> = src.lines().collect();
    let mod_doc = extract_module_doc_raw(&lines)
        .map(|raw| parse_doc_tags(&raw))
        .unwrap_or_default();

    let imports = module.imports.iter().map(|i| i.name.clone()).collect();

    let mut structs = Vec::new();
    for s in &module.structs {
        if !include_private && !s.is_pub {
            continue;
        }
        let doc = extract_doc_comment(&lines, s.span.line)
            .map(|raw| parse_doc_tags(&raw))
            .unwrap_or_default();
        let fields: Vec<DocField> = s
            .fields
            .iter()
            .map(|f| DocField {
                name: f.name.clone(),
                ty: f.ty.display(),
            })
            .collect();
        structs.push(DocItem {
            kind: DocItemKind::Struct,
            name: s.name.clone(),
            anchor: format!("struct-{}", sanitize_anchor(&s.name)),
            signature: format_struct_signature(s),
            is_pub: s.is_pub,
            is_linear: s.is_linear,
            is_async: false,
            is_extern: false,
            is_no_heap: false,
            is_default_method: false,
            derives: s.derives.clone(),
            type_params: s.type_params.clone(),
            type_param_bounds: s.type_param_bounds.clone(),
            uses: Vec::new(),
            pre: Vec::new(),
            post: Vec::new(),
            fields,
            variants: Vec::new(),
            params: Vec::new(),
            ret_ty: None,
            methods: Vec::new(),
            trait_name: None,
            target_ty: None,
            doc,
            line: s.span.line,
        });
    }

    let mut enums = Vec::new();
    for e in &module.enums {
        if !include_private && !e.is_pub {
            continue;
        }
        let doc = extract_doc_comment(&lines, e.span.line)
            .map(|raw| parse_doc_tags(&raw))
            .unwrap_or_default();
        let variants: Vec<DocVariant> = e
            .variants
            .iter()
            .map(|v| DocVariant {
                name: v.name.clone(),
                payload: v.payload.as_ref().map(|ty| ty.display()),
            })
            .collect();
        enums.push(DocItem {
            kind: DocItemKind::Enum,
            name: e.name.clone(),
            anchor: format!("enum-{}", sanitize_anchor(&e.name)),
            signature: format_enum_signature(e),
            is_pub: e.is_pub,
            is_linear: false,
            is_async: false,
            is_extern: false,
            is_no_heap: false,
            is_default_method: false,
            derives: e.derives.clone(),
            type_params: e.type_params.clone(),
            type_param_bounds: e.type_param_bounds.clone(),
            uses: Vec::new(),
            pre: Vec::new(),
            post: Vec::new(),
            fields: Vec::new(),
            variants,
            params: Vec::new(),
            ret_ty: None,
            methods: Vec::new(),
            trait_name: None,
            target_ty: None,
            doc,
            line: e.span.line,
        });
    }

    let mut traits = Vec::new();
    for t in &module.traits {
        if !include_private && !t.is_pub {
            continue;
        }
        let doc = extract_doc_comment(&lines, t.span.line)
            .map(|raw| parse_doc_tags(&raw))
            .unwrap_or_default();
        let methods = t
            .methods
            .iter()
            .map(|m| build_fn_doc_item(m, &lines, DocItemKind::Method, Some(&t.name)))
            .collect();
        traits.push(DocItem {
            kind: DocItemKind::Trait,
            name: t.name.clone(),
            anchor: format!("trait-{}", sanitize_anchor(&t.name)),
            signature: format_trait_signature(t),
            is_pub: t.is_pub,
            is_linear: false,
            is_async: false,
            is_extern: false,
            is_no_heap: false,
            is_default_method: false,
            derives: Vec::new(),
            type_params: Vec::new(),
            type_param_bounds: Vec::new(),
            uses: Vec::new(),
            pre: Vec::new(),
            post: Vec::new(),
            fields: Vec::new(),
            variants: Vec::new(),
            params: Vec::new(),
            ret_ty: None,
            methods,
            trait_name: Some(t.name.clone()),
            target_ty: None,
            doc,
            line: t.span.line,
        });
    }

    let mut impls = Vec::new();
    for im in &module.impls {
        let target_disp = im.target_ty.display();
        let impl_name = format!("{} for {}", im.trait_name, target_disp);
        let anchor_prefix = format!(
            "impl-{}-{}",
            sanitize_anchor(&im.trait_name),
            sanitize_anchor(&target_disp)
        );
        let doc = extract_doc_comment(&lines, im.span.line)
            .map(|raw| parse_doc_tags(&raw))
            .unwrap_or_default();
        let methods = im
            .methods
            .iter()
            .map(|m| build_fn_doc_item(m, &lines, DocItemKind::Method, Some(&anchor_prefix)))
            .collect();
        impls.push(DocItem {
            kind: DocItemKind::Impl,
            name: impl_name,
            anchor: anchor_prefix,
            signature: format!("impl {} for {}", im.trait_name, target_disp),
            is_pub: true,
            is_linear: false,
            is_async: false,
            is_extern: false,
            is_no_heap: false,
            is_default_method: false,
            derives: Vec::new(),
            type_params: Vec::new(),
            type_param_bounds: Vec::new(),
            uses: Vec::new(),
            pre: Vec::new(),
            post: Vec::new(),
            fields: Vec::new(),
            variants: Vec::new(),
            params: Vec::new(),
            ret_ty: None,
            methods,
            trait_name: Some(im.trait_name.clone()),
            target_ty: Some(target_disp),
            doc,
            line: im.span.line,
        });
    }

    let mut functions = Vec::new();
    for f in &module.functions {
        if !include_private && !f.is_pub {
            continue;
        }
        functions.push(build_fn_doc_item(f, &lines, DocItemKind::Function, None));
    }

    ModuleDoc {
        name: module.name.clone(),
        file_slug: sanitize_filename(&module.name),
        doc: mod_doc,
        imports,
        structs,
        enums,
        traits,
        impls,
        functions,
    }
}

fn build_fn_doc_item(
    f: &FnDecl,
    lines: &[&str],
    kind: DocItemKind,
    anchor_scope: Option<&str>,
) -> DocItem {
    let doc = extract_doc_comment(lines, f.span.line)
        .map(|raw| parse_doc_tags(&raw))
        .unwrap_or_default();
    let anchor = match anchor_scope {
        Some(scope) => format!(
            "{}-method-{}",
            sanitize_anchor(scope),
            sanitize_anchor(&f.name)
        ),
        None => format!("fn-{}", sanitize_anchor(&f.name)),
    };
    let params = f
        .params
        .iter()
        .map(|p| DocField {
            name: p.name.clone(),
            ty: p.ty.display(),
        })
        .collect();
    let ret_ty = if f.ret_ty == Type::Unit {
        None
    } else {
        Some(f.ret_ty.display())
    };
    let pre = f.pre.iter().map(|p| expr_to_string(&p.expr)).collect();
    let post = f
        .post
        .iter()
        .map(|p| (p.result_name.clone(), expr_to_string(&p.expr)))
        .collect();
    let is_default_method = matches!(kind, DocItemKind::Method) && !f.body.is_empty();

    DocItem {
        kind,
        name: f.name.clone(),
        anchor,
        signature: format_fn_signature(f),
        is_pub: f.is_pub,
        is_linear: false,
        is_async: f.is_async,
        is_extern: f.is_extern,
        is_no_heap: f.is_no_heap,
        is_default_method,
        derives: Vec::new(),
        type_params: f.type_params.clone(),
        type_param_bounds: f.type_param_bounds.clone(),
        uses: f.uses.clone(),
        pre,
        post,
        fields: Vec::new(),
        variants: Vec::new(),
        params,
        ret_ty,
        methods: Vec::new(),
        trait_name: None,
        target_ty: None,
        doc,
        line: f.span.line,
    }
}

/// Generate Markdown API documentation for a parsed Isurus module.
///
/// Preserves full backward compatibility (includes private items by default).
pub fn generate_markdown(module: &Module, src: &str) -> String {
    generate_markdown_with_options(module, src, true)
}

/// Generate Markdown API documentation with configurable visibility filtering.
pub fn generate_markdown_with_options(
    module: &Module,
    src: &str,
    include_private: bool,
) -> String {
    let mdoc = build_module_doc(module, src, include_private);
    render_module_markdown(&mdoc)
}

fn render_module_markdown(mdoc: &ModuleDoc) -> String {
    let mut out = String::new();
    out.push_str(&format!("# Module `{}`\n", mdoc.name));
    append_parsed_doc_md(&mut out, &mdoc.doc);

    if !mdoc.imports.is_empty() {
        out.push_str("\n## Imports\n\n");
        for imp in &mdoc.imports {
            out.push_str(&format!("- `{}`\n", imp));
        }
    }

    if !mdoc.structs.is_empty() {
        out.push_str("\n## Structs\n");
        for s in &mdoc.structs {
            out.push('\n');
            out.push_str(&format!("### `{}`\n", s.name));
            let mut markers = Vec::new();
            markers.push(if s.is_pub { "`pub`" } else { "`private`" });
            if s.is_linear {
                markers.push("`linear`");
            }
            if s.doc.deprecated.is_some() {
                markers.push("`deprecated`");
            }
            out.push_str(&format!("\n_Markers:_ {}\n", markers.join(", ")));
            append_parsed_doc_md(&mut out, &s.doc);
            out.push_str(&format!("\n```isurus\n{}\n```\n", s.signature));
            if !s.fields.is_empty() {
                out.push_str("\n**Fields:**\n\n");
                for f in &s.fields {
                    out.push_str(&format!("- `{}: {}`\n", f.name, f.ty));
                }
            }
        }
    }

    if !mdoc.enums.is_empty() {
        out.push_str("\n## Enums\n");
        for e in &mdoc.enums {
            out.push('\n');
            out.push_str(&format!("### `{}`\n", e.name));
            let mut markers = vec![if e.is_pub { "`pub`" } else { "`private`" }];
            if e.doc.deprecated.is_some() {
                markers.push("`deprecated`");
            }
            out.push_str(&format!("\n_Markers:_ {}\n", markers.join(", ")));
            append_parsed_doc_md(&mut out, &e.doc);
            out.push_str(&format!("\n```isurus\n{}\n```\n", e.signature));
            if !e.variants.is_empty() {
                out.push_str("\n**Variants:**\n\n");
                for v in &e.variants {
                    match &v.payload {
                        Some(ty) => out.push_str(&format!("- `{}({})`\n", v.name, ty)),
                        None => out.push_str(&format!("- `{}`\n", v.name)),
                    }
                }
            }
        }
    }

    if !mdoc.traits.is_empty() {
        out.push_str("\n## Traits\n");
        for t in &mdoc.traits {
            out.push('\n');
            out.push_str(&format!("### `{}`\n", t.name));
            let mut markers = vec![if t.is_pub { "`pub`" } else { "`private`" }];
            if t.doc.deprecated.is_some() {
                markers.push("`deprecated`");
            }
            out.push_str(&format!("\n_Markers:_ {}\n", markers.join(", ")));
            append_parsed_doc_md(&mut out, &t.doc);
            if !t.methods.is_empty() {
                out.push_str("\n**Methods:**\n\n");
                for m in &t.methods {
                    let eff = if m.uses.is_empty() {
                        "pure".to_string()
                    } else {
                        format!("uses [{}]", m.uses.join(", "))
                    };
                    let def_tag = if m.is_default_method { ", default" } else { "" };
                    out.push_str(&format!("- `{}` ({}{})\n", m.signature, eff, def_tag));
                }
            }
        }
    }

    if !mdoc.impls.is_empty() {
        out.push_str("\n## Implementations\n");
        for im in &mdoc.impls {
            out.push('\n');
            out.push_str(&format!(
                "### `{}` for `{}`\n",
                im.trait_name.as_deref().unwrap_or(""),
                im.target_ty.as_deref().unwrap_or("")
            ));
            append_parsed_doc_md(&mut out, &im.doc);
            if !im.methods.is_empty() {
                out.push_str("\n**Methods:**\n\n");
                for m in &im.methods {
                    let eff = if m.uses.is_empty() {
                        "pure".to_string()
                    } else {
                        format!("uses [{}]", m.uses.join(", "))
                    };
                    out.push_str(&format!("- `{}` ({})\n", m.signature, eff));
                }
            }
        }
    }

    if !mdoc.functions.is_empty() {
        out.push_str("\n## Functions\n");
        for f in &mdoc.functions {
            out.push('\n');
            out.push_str(&format!("### `{}`\n", f.name));
            let mut markers = Vec::new();
            markers.push(if f.is_pub {
                "`pub`".to_string()
            } else {
                "`private`".to_string()
            });
            if f.is_extern {
                markers.push("`extern`".to_string());
            }
            if f.is_async {
                markers.push("`async`".to_string());
            }
            if f.is_no_heap {
                markers.push("`no_heap`".to_string());
            }
            if f.uses.is_empty() {
                markers.push("`pure`".to_string());
            } else {
                let caps: Vec<String> = f.uses.iter().map(|c| format!("`{}`", c)).collect();
                markers.push(format!("uses: {}", caps.join(", ")));
            }
            if f.doc.deprecated.is_some() {
                markers.push("`deprecated`".to_string());
            }
            out.push_str(&format!("\n_Markers:_ {}\n", markers.join(", ")));
            append_parsed_doc_md(&mut out, &f.doc);
            out.push_str(&format!("\n```isurus\n{}\n```\n", f.signature));
            if !f.pre.is_empty() || !f.post.is_empty() {
                out.push_str("\n**Contracts:**\n\n");
                for pre in &f.pre {
                    out.push_str(&format!("- `pre {}`\n", pre));
                }
                for (res_name, expr) in &f.post {
                    out.push_str(&format!("- `post ({}) => {}`\n", res_name, expr));
                }
            }
        }
    }

    out
}

fn append_parsed_doc_md(out: &mut String, doc: &ParsedDoc) {
    if !doc.summary.is_empty() {
        out.push('\n');
        out.push_str(&doc.summary);
        out.push('\n');
    }
    if let Some(dep) = &doc.deprecated {
        if dep.is_empty() {
            out.push_str("\n> **Deprecated**\n");
        } else {
            out.push_str(&format!("\n> **Deprecated:** {}\n", dep));
        }
    }
    if !doc.params.is_empty() {
        out.push_str("\n**Parameters:**\n\n");
        for (name, desc) in &doc.params {
            out.push_str(&format!("- `{}`: {}\n", name, desc));
        }
    }
    if let Some(ret) = &doc.returns {
        out.push_str(&format!("\n**Returns:** {}\n", ret));
    }
    if !doc.effects.is_empty() {
        out.push_str("\n**Effects:**\n\n");
        for (cap, desc) in &doc.effects {
            if desc.is_empty() {
                out.push_str(&format!("- `{}`\n", cap));
            } else {
                out.push_str(&format!("- `{}`: {}\n", cap, desc));
            }
        }
    }
    for ex in &doc.examples {
        out.push_str("\n**Example:**\n\n```isurus\n");
        out.push_str(ex);
        if !ex.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("```\n");
    }
}

/// Generate structured JSON API documentation for a parsed Isurus module.
pub fn generate_json(module: &Module, src: &str) -> String {
    generate_json_with_options(module, src, true)
}

/// Generate structured JSON API documentation with visibility filtering.
pub fn generate_json_with_options(module: &Module, src: &str, include_private: bool) -> String {
    let mdoc = build_module_doc(module, src, include_private);
    render_module_json(&mdoc)
}

fn render_module_json(mdoc: &ModuleDoc) -> String {
    let mut out = String::new();
    out.push('{');
    out.push_str(&format!("\"module\":{},", json_str(&mdoc.name)));
    out.push_str(&format!("\"slug\":{},", json_str(&mdoc.file_slug)));
    out.push_str(&format!("\"doc\":{},", parsed_doc_to_json(&mdoc.doc)));
    out.push_str("\"imports\":[");
    for (i, imp) in mdoc.imports.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_str(imp));
    }
    out.push_str("],\"structs\":");
    write_items_json(&mut out, &mdoc.structs);
    out.push_str(",\"enums\":");
    write_items_json(&mut out, &mdoc.enums);
    out.push_str(",\"traits\":");
    write_items_json(&mut out, &mdoc.traits);
    out.push_str(",\"impls\":");
    write_items_json(&mut out, &mdoc.impls);
    out.push_str(",\"functions\":");
    write_items_json(&mut out, &mdoc.functions);
    out.push('}');
    out
}

fn parsed_doc_to_json(doc: &ParsedDoc) -> String {
    let mut out = String::new();
    out.push('{');
    out.push_str(&format!("\"summary\":{},\"params\":[", json_str(&doc.summary)));
    for (i, (k, v)) in doc.params.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"name\":{},\"description\":{}}}",
            json_str(k),
            json_str(v)
        ));
    }
    out.push_str("],\"returns\":");
    match &doc.returns {
        Some(r) => out.push_str(&json_str(r)),
        None => out.push_str("null"),
    }
    out.push_str(",\"examples\":[");
    for (i, ex) in doc.examples.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_str(ex));
    }
    out.push_str("],\"deprecated\":");
    match &doc.deprecated {
        Some(d) => out.push_str(&json_str(d)),
        None => out.push_str("null"),
    }
    out.push_str(",\"effects\":[");
    for (i, (cap, desc)) in doc.effects.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"capability\":{},\"description\":{}}}",
            json_str(cap),
            json_str(desc)
        ));
    }
    out.push_str("]}");
    out
}

fn write_items_json(out: &mut String, items: &[DocItem]) {
    out.push('[');
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_item_json(out, item);
    }
    out.push(']');
}

fn write_item_json(out: &mut String, item: &DocItem) {
    out.push('{');
    out.push_str(&format!("\"kind\":{},", json_str(item.kind.as_str())));
    out.push_str(&format!("\"name\":{},", json_str(&item.name)));
    out.push_str(&format!("\"anchor\":{},", json_str(&item.anchor)));
    out.push_str(&format!("\"signature\":{},", json_str(&item.signature)));
    out.push_str(&format!("\"is_pub\":{},", item.is_pub));
    out.push_str(&format!("\"is_linear\":{},", item.is_linear));
    out.push_str(&format!("\"is_async\":{},", item.is_async));
    out.push_str(&format!("\"is_extern\":{},", item.is_extern));
    out.push_str(&format!("\"is_no_heap\":{},", item.is_no_heap));
    out.push_str(&format!("\"is_default_method\":{},", item.is_default_method));
    out.push_str(&format!("\"line\":{},\"derives\":[", item.line));
    for (i, d) in item.derives.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_str(d));
    }
    out.push_str("],\"type_params\":[");
    for (i, tp) in item.type_params.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_str(tp));
    }
    out.push_str("],\"uses\":[");
    for (i, u) in item.uses.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_str(u));
    }
    out.push_str("],\"pre\":[");
    for (i, p) in item.pre.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_str(p));
    }
    out.push_str("],\"post\":[");
    for (i, (rn, ex)) in item.post.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"result\":{},\"expr\":{}}}",
            json_str(rn),
            json_str(ex)
        ));
    }
    out.push_str("],\"fields\":[");
    for (i, f) in item.fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"name\":{},\"type\":{}}}",
            json_str(&f.name),
            json_str(&f.ty)
        ));
    }
    out.push_str("],\"variants\":[");
    for (i, v) in item.variants.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!("{{\"name\":{},\"payload\":", json_str(&v.name)));
        match &v.payload {
            Some(p) => out.push_str(&json_str(p)),
            None => out.push_str("null"),
        }
        out.push('}');
    }
    out.push_str("],\"params\":[");
    for (i, p) in item.params.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"name\":{},\"type\":{}}}",
            json_str(&p.name),
            json_str(&p.ty)
        ));
    }
    out.push_str("],\"ret_ty\":");
    match &item.ret_ty {
        Some(rt) => out.push_str(&json_str(rt)),
        None => out.push_str("null"),
    }
    out.push_str(",\"methods\":");
    write_items_json(out, &item.methods);
    out.push_str(&format!(",\"doc\":{}}}", parsed_doc_to_json(&item.doc)));
}

/// Generate a self-contained single-file HTML documentation page for one module.
pub fn generate_html_single(module: &Module, src: &str) -> String {
    generate_html_single_with_options(module, src, true)
}

/// Generate a self-contained single-file HTML documentation page with visibility filtering.
pub fn generate_html_single_with_options(
    module: &Module,
    src: &str,
    include_private: bool,
) -> String {
    let mdoc = build_module_doc(module, src, include_private);
    let search_json = build_search_index_json(std::slice::from_ref(&mdoc));
    let mut page = render_module_html(&mdoc, &[&mdoc], &mdoc.name, true);
    let inline_js = build_search_js(&search_json, true);
    if let Some(pos) = page.rfind("</body>") {
        page.insert_str(pos, &format!("<script>\n{}\n</script>\n", inline_js));
    }
    page
}

/// Generate a searchable multi-page static HTML documentation site.
pub fn generate_html_site(
    modules: &[(&Module, &str)],
    out_dir: &Path,
    title: &str,
) -> Result<Vec<PathBuf>, String> {
    generate_html_site_with_options(modules, out_dir, title, true)
}

/// Generate a searchable multi-page static HTML documentation site with visibility filtering.
pub fn generate_html_site_with_options(
    modules: &[(&Module, &str)],
    out_dir: &Path,
    title: &str,
    include_private: bool,
) -> Result<Vec<PathBuf>, String> {
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create doc output directory {}: {}", out_dir.display(), e))?;

    let mut mdocs: Vec<ModuleDoc> = modules
        .iter()
        .map(|(m, s)| build_module_doc(m, s, include_private))
        .collect();
    mdocs.sort_by(|a, b| a.name.cmp(&b.name));

    let mdoc_refs: Vec<&ModuleDoc> = mdocs.iter().collect();
    let mut written = Vec::new();

    let search_json = build_search_index_json(&mdocs);
    let search_index_path = out_dir.join("search_index.json");
    fs::write(&search_index_path, &search_json)
        .map_err(|e| format!("failed to write {}: {}", search_index_path.display(), e))?;
    written.push(search_index_path);

    let search_js = build_search_js(&search_json, false);
    let search_js_path = out_dir.join("search.js");
    fs::write(&search_js_path, &search_js)
        .map_err(|e| format!("failed to write {}: {}", search_js_path.display(), e))?;
    written.push(search_js_path);

    let index_html = render_index_html(&mdoc_refs, title);
    let index_path = out_dir.join("index.html");
    fs::write(&index_path, &index_html)
        .map_err(|e| format!("failed to write {}: {}", index_path.display(), e))?;
    written.push(index_path);

    for mdoc in &mdocs {
        let html = render_module_html(mdoc, &mdoc_refs, title, false);
        let mod_path = out_dir.join(format!("{}.html", mdoc.file_slug));
        fs::write(&mod_path, &html)
            .map_err(|e| format!("failed to write {}: {}", mod_path.display(), e))?;
        written.push(mod_path);
    }

    Ok(written)
}

fn build_search_index_json(mdocs: &[ModuleDoc]) -> String {
    let mut out = String::new();
    out.push('[');
    let mut first = true;
    let mut push_entry = |kind: &str,
                          name: &str,
                          module: &str,
                          href: &str,
                          signature: &str,
                          summary: &str,
                          uses: &[String]| {
        if !first {
            out.push(',');
        }
        first = false;
        out.push('{');
        out.push_str(&format!("\"kind\":{},", json_str(kind)));
        out.push_str(&format!("\"name\":{},", json_str(name)));
        out.push_str(&format!("\"module\":{},", json_str(module)));
        out.push_str(&format!("\"href\":{},", json_str(href)));
        out.push_str(&format!("\"signature\":{},", json_str(signature)));
        out.push_str(&format!("\"summary\":{},\"uses\":[", json_str(summary)));
        for (i, u) in uses.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&json_str(u));
        }
        out.push_str("]}");
    };

    for mdoc in mdocs {
        let mod_page = format!("{}.html", mdoc.file_slug);
        push_entry(
            "module",
            &mdoc.name,
            &mdoc.name,
            &mod_page,
            &format!("mod {}", mdoc.name),
            &first_line(&mdoc.doc.summary),
            &[],
        );
        for item in mdoc.all_items() {
            let href = format!("{}#{}", mod_page, item.anchor);
            push_entry(
                item.kind.as_str(),
                &item.name,
                &mdoc.name,
                &href,
                &item.signature,
                &first_line(&item.doc.summary),
                &item.uses,
            );
            for method in &item.methods {
                let mhref = format!("{}#{}", mod_page, method.anchor);
                push_entry(
                    method.kind.as_str(),
                    &format!("{}::{}", item.name, method.name),
                    &mdoc.name,
                    &mhref,
                    &method.signature,
                    &first_line(&method.doc.summary),
                    &method.uses,
                );
            }
        }
    }
    out.push(']');
    out
}

fn build_search_js(search_index_json: &str, single_file: bool) -> String {
    let safe_json = search_index_json.replace("</", "<\\/");
    let href_rewrite = if single_file {
        "function resolveHref(h){var idx=h.indexOf('#');return idx>=0?h.slice(idx):'#';}"
    } else {
        "function resolveHref(h){return h;}"
    };
    format!(
        r#"(function(){{
  var INDEX = {safe_json};
  {href_rewrite}
  function escapeHtml(s){{
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }}
  function fuzzyScore(needle, hay){{
    needle = needle.toLowerCase();
    hay = hay.toLowerCase();
    if (!needle) return 0;
    if (hay === needle) return 1000;
    var idx = hay.indexOf(needle);
    if (idx === 0) return 500 - hay.length * 0.1;
    if (idx > 0) return 250 - idx - hay.length * 0.05;
    var ni = 0, score = 0, streak = 0;
    for (var hi = 0; hi < hay.length && ni < needle.length; hi++) {{
      if (hay[hi] === needle[ni]) {{
        ni++; streak++; score += 10 + streak * 4;
      }} else {{
        streak = 0;
      }}
    }}
    return ni === needle.length ? score : -1;
  }}
  function renderResults(container, query){{
    query = query.trim();
    if (!query) {{ container.innerHTML = ''; container.hidden = true; return; }}
    var matches = [];
    for (var i = 0; i < INDEX.length; i++) {{
      var item = INDEX[i];
      var best = Math.max(
        fuzzyScore(query, item.name),
        fuzzyScore(query, item.module) * 0.5,
        fuzzyScore(query, item.signature) * 0.4,
        fuzzyScore(query, item.summary) * 0.3
      );
      if (best > 0) matches.push({{ item: item, score: best }});
    }}
    matches.sort(function(a,b){{ return b.score - a.score; }});
    if (matches.length === 0) {{
      container.innerHTML = '<div class="search-empty">No matching items for &ldquo;' + escapeHtml(query) + '&rdquo;</div>';
      container.hidden = false;
      return;
    }}
    var html = '';
    for (var j = 0; j < Math.min(matches.length, 40); j++) {{
      var it = matches[j].item;
      html += '<a class="search-hit" href="' + escapeHtml(resolveHref(it.href)) + '">' +
        '<span class="badge badge-kind">' + escapeHtml(it.kind) + '</span> ' +
        '<strong>' + escapeHtml(it.name) + '</strong> ' +
        '<span class="search-mod">in ' + escapeHtml(it.module) + '</span>' +
        (it.summary ? '<div class="search-sum">' + escapeHtml(it.summary) + '</div>' : '') +
        '</a>';
    }}
    container.innerHTML = html;
    container.hidden = false;
  }}
  function initTheme(){{
    var saved = null;
    try {{ saved = localStorage.getItem('isurus-doc-theme'); }} catch (e) {{}}
    if (saved === 'light' || saved === 'dark') document.documentElement.setAttribute('data-theme', saved);
    var btn = document.getElementById('theme-toggle');
    if (btn) btn.addEventListener('click', function(){{
      var cur = document.documentElement.getAttribute('data-theme') || 'dark';
      var next = cur === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      try {{ localStorage.setItem('isurus-doc-theme', next); }} catch (e) {{}}
    }});
  }}
  function initSearch(){{
    var input = document.getElementById('doc-search');
    var results = document.getElementById('search-results');
    if (!input || !results) return;
    input.addEventListener('input', function(){{ renderResults(results, input.value); }});
    input.addEventListener('keydown', function(e){{
      if (e.key === 'Escape') {{ input.value = ''; renderResults(results, ''); input.blur(); }}
    }});
    document.addEventListener('keydown', function(e){{
      if (e.key === '/' && document.activeElement !== input) {{ e.preventDefault(); input.focus(); }}
    }});
  }}
  window.ISURUS_SEARCH_INDEX = INDEX;
  if (document.readyState === 'loading') {{
    document.addEventListener('DOMContentLoaded', function(){{ initTheme(); initSearch(); }});
  }} else {{
    initTheme(); initSearch();
  }}
}})();"#,
        safe_json = safe_json,
        href_rewrite = href_rewrite
    )
}

fn render_index_html(modules: &[&ModuleDoc], title: &str) -> String {
    let total_structs: usize = modules.iter().map(|m| m.structs.len()).sum();
    let total_enums: usize = modules.iter().map(|m| m.enums.len()).sum();
    let total_traits: usize = modules.iter().map(|m| m.traits.len()).sum();
    let total_impls: usize = modules.iter().map(|m| m.impls.len()).sum();
    let total_fns: usize = modules.iter().map(|m| m.functions.len()).sum();

    let mut out = String::new();
    out.push_str(&html_head(title));
    out.push_str("<body>\n<div class=\"layout\">\n<aside class=\"sidebar\">\n");
    out.push_str(&format!(
        "<div class=\"brand\"><a href=\"index.html\">{}</a></div>\n<div class=\"nav-group\"><div class=\"nav-title\">Modules</div>\n",
        escape_html(title)
    ));
    for m in modules {
        out.push_str(&format!(
            "<a class=\"nav-link\" href=\"{}.html\">{}</a>\n",
            escape_html(&m.file_slug),
            escape_html(&m.name)
        ));
    }
    out.push_str("</div>\n</aside>\n<main class=\"content\">\n");
    out.push_str(&topbar_html(title));
    out.push_str(&format!(
        "<h1>{}</h1>\n<p class=\"subtitle\">Isurus API Documentation &middot; zero external dependencies</p>\n<div class=\"stats\">\n",
        escape_html(title)
    ));
    for (label, count) in [
        ("Modules", modules.len()),
        ("Structs", total_structs),
        ("Enums", total_enums),
        ("Traits", total_traits),
        ("Impls", total_impls),
        ("Functions", total_fns),
    ] {
        out.push_str(&format!(
            "<div class=\"stat-card\"><div class=\"stat-num\">{}</div><div class=\"stat-lbl\">{}</div></div>\n",
            count, label
        ));
    }
    out.push_str("</div>\n<h2>Modules</h2>\n<div class=\"mod-list\">\n");
    for m in modules {
        let sum = first_line(&m.doc.summary);
        out.push_str(&format!(
            "<a class=\"mod-card\" href=\"{}.html\"><div class=\"mod-card-title\">{}</div><div class=\"mod-card-meta\">{} structs &middot; {} enums &middot; {} traits &middot; {} fns</div>",
            escape_html(&m.file_slug),
            escape_html(&m.name),
            m.structs.len(),
            m.enums.len(),
            m.traits.len(),
            m.functions.len()
        ));
        if !sum.is_empty() {
            out.push_str(&format!("<p class=\"mod-card-desc\">{}</p>", escape_html(&sum)));
        }
        out.push_str("</a>\n");
    }
    out.push_str("</div>\n</main>\n</div>\n<script src=\"search.js\"></script>\n</body>\n</html>\n");
    out
}

fn render_module_html(
    mdoc: &ModuleDoc,
    all_modules: &[&ModuleDoc],
    site_title: &str,
    single_file: bool,
) -> String {
    let mut out = String::new();
    let page_title = format!("{} — {}", mdoc.name, site_title);
    out.push_str(&html_head(&page_title));
    out.push_str("<body>\n<div class=\"layout\">\n<aside class=\"sidebar\">\n");
    if single_file {
        out.push_str(&format!(
            "<div class=\"brand\">{}</div>\n",
            escape_html(&mdoc.name)
        ));
    } else {
        out.push_str(&format!(
            "<div class=\"brand\"><a href=\"index.html\">{}</a></div>\n<div class=\"nav-group\"><div class=\"nav-title\">Modules</div>\n",
            escape_html(site_title)
        ));
        for m in all_modules {
            let active = if m.name == mdoc.name { " active" } else { "" };
            out.push_str(&format!(
                "<a class=\"nav-link{}\" href=\"{}.html\">{}</a>\n",
                active,
                escape_html(&m.file_slug),
                escape_html(&m.name)
            ));
        }
        out.push_str("</div>\n");
    }

    render_sidebar_section(&mut out, "Structs", &mdoc.structs);
    render_sidebar_section(&mut out, "Enums", &mdoc.enums);
    render_sidebar_section(&mut out, "Traits", &mdoc.traits);
    render_sidebar_section(&mut out, "Implementations", &mdoc.impls);
    render_sidebar_section(&mut out, "Functions", &mdoc.functions);
    out.push_str("</aside>\n<main class=\"content\">\n");
    out.push_str(&topbar_html(site_title));
    out.push_str(&format!(
        "<h1><span class=\"kw\">mod</span> {}</h1>\n",
        escape_html(&mdoc.name)
    ));
    render_parsed_doc_html(&mut out, &mdoc.doc);

    if !mdoc.imports.is_empty() {
        out.push_str("<section id=\"imports\"><h2>Imports</h2><ul class=\"inline-list\">\n");
        for imp in &mdoc.imports {
            out.push_str(&format!("<li><code>{}</code></li>\n", escape_html(imp)));
        }
        out.push_str("</ul></section>\n");
    }

    render_items_section_html(&mut out, "structs", "Structs", &mdoc.structs);
    render_items_section_html(&mut out, "enums", "Enums", &mdoc.enums);
    render_items_section_html(&mut out, "traits", "Traits", &mdoc.traits);
    render_items_section_html(&mut out, "impls", "Implementations", &mdoc.impls);
    render_items_section_html(&mut out, "functions", "Functions", &mdoc.functions);

    out.push_str("</main>\n</div>\n");
    if !single_file {
        out.push_str("<script src=\"search.js\"></script>\n");
    }
    out.push_str("</body>\n</html>\n");
    out
}

fn render_sidebar_section(out: &mut String, heading: &str, items: &[DocItem]) {
    if items.is_empty() {
        return;
    }
    out.push_str(&format!(
        "<div class=\"nav-group\"><div class=\"nav-title\">{}</div>\n",
        escape_html(heading)
    ));
    for item in items {
        out.push_str(&format!(
            "<a class=\"nav-link\" href=\"#{}\">{}</a>\n",
            escape_html(&item.anchor),
            escape_html(&item.name)
        ));
    }
    out.push_str("</div>\n");
}

fn render_items_section_html(out: &mut String, id: &str, heading: &str, items: &[DocItem]) {
    if items.is_empty() {
        return;
    }
    out.push_str(&format!("<section id=\"{}\"><h2>{}</h2>\n", id, heading));
    for item in items {
        out.push_str(&format!(
            "<article class=\"item-card\" id=\"{}\">\n<div class=\"item-header\">\n<a class=\"anchor\" href=\"#{}\">#</a> <span class=\"badge badge-kind\">{}</span> <span class=\"item-name\">{}</span> ",
            escape_html(&item.anchor),
            escape_html(&item.anchor),
            escape_html(item.kind.as_str()),
            escape_html(&item.name)
        ));
        render_item_badges_html(out, item);
        out.push_str(&format!(
            "</div>\n<pre class=\"signature\"><code>{}</code></pre>\n",
            escape_html(&item.signature)
        ));
        render_parsed_doc_html(out, &item.doc);

        if !item.fields.is_empty() {
            out.push_str("<h4>Fields</h4><ul class=\"detail-list\">\n");
            for f in &item.fields {
                out.push_str(&format!(
                    "<li><code>{}: {}</code></li>\n",
                    escape_html(&f.name),
                    escape_html(&f.ty)
                ));
            }
            out.push_str("</ul>\n");
        }
        if !item.variants.is_empty() {
            out.push_str("<h4>Variants</h4><ul class=\"detail-list\">\n");
            for v in &item.variants {
                match &v.payload {
                    Some(p) => out.push_str(&format!(
                        "<li><code>{}({})</code></li>\n",
                        escape_html(&v.name),
                        escape_html(p)
                    )),
                    None => out.push_str(&format!(
                        "<li><code>{}</code></li>\n",
                        escape_html(&v.name)
                    )),
                }
            }
            out.push_str("</ul>\n");
        }
        if !item.pre.is_empty() || !item.post.is_empty() {
            out.push_str("<h4>Contracts</h4><ul class=\"contract-list\">\n");
            for pre in &item.pre {
                out.push_str(&format!(
                    "<li><span class=\"badge badge-contract\">pre</span> <code>{}</code></li>\n",
                    escape_html(pre)
                ));
            }
            for (res, expr) in &item.post {
                out.push_str(&format!(
                    "<li><span class=\"badge badge-contract\">post</span> <code>({}) =&gt; {}</code></li>\n",
                    escape_html(res),
                    escape_html(expr)
                ));
            }
            out.push_str("</ul>\n");
        }
        if !item.methods.is_empty() {
            out.push_str("<h4>Methods</h4>\n");
            for m in &item.methods {
                out.push_str(&format!(
                    "<div class=\"method-card\" id=\"{}\">\n<pre class=\"signature method-sig\"><code>{}</code></pre>\n<div class=\"method-badges\">",
                    escape_html(&m.anchor),
                    escape_html(&m.signature)
                ));
                render_item_badges_html(out, m);
                out.push_str("</div>\n");
                render_parsed_doc_html(out, &m.doc);
                if !m.pre.is_empty() || !m.post.is_empty() {
                    out.push_str("<ul class=\"contract-list\">\n");
                    for pre in &m.pre {
                        out.push_str(&format!(
                            "<li><span class=\"badge badge-contract\">pre</span> <code>{}</code></li>\n",
                            escape_html(pre)
                        ));
                    }
                    for (res, expr) in &m.post {
                        out.push_str(&format!(
                            "<li><span class=\"badge badge-contract\">post</span> <code>({}) =&gt; {}</code></li>\n",
                            escape_html(res),
                            escape_html(expr)
                        ));
                    }
                    out.push_str("</ul>\n");
                }
                out.push_str("</div>\n");
            }
        }
        out.push_str("</article>\n");
    }
    out.push_str("</section>\n");
}

fn render_item_badges_html(out: &mut String, item: &DocItem) {
    if item.is_pub {
        out.push_str("<span class=\"badge badge-pub\">pub</span>");
    } else {
        out.push_str("<span class=\"badge badge-priv\">private</span>");
    }
    if item.is_linear {
        out.push_str("<span class=\"badge badge-linear\">linear</span>");
    }
    if item.is_async {
        out.push_str("<span class=\"badge badge-async\">async</span>");
    }
    if item.is_extern {
        out.push_str("<span class=\"badge badge-extern\">extern</span>");
    }
    if item.is_no_heap {
        out.push_str("<span class=\"badge badge-noheap\">no_heap</span>");
    }
    if item.is_default_method {
        out.push_str("<span class=\"badge badge-default\">default</span>");
    }
    if matches!(item.kind, DocItemKind::Function | DocItemKind::Method) {
        if item.uses.is_empty() {
            out.push_str("<span class=\"badge badge-pure\">pure</span>");
        } else {
            for cap in &item.uses {
                out.push_str(&format!(
                    "<span class=\"badge badge-effect\">uses {}</span>",
                    escape_html(cap)
                ));
            }
        }
    }
    if item.doc.deprecated.is_some() {
        out.push_str("<span class=\"badge badge-deprecated\">deprecated</span>");
    }
}

fn render_parsed_doc_html(out: &mut String, doc: &ParsedDoc) {
    if doc.is_empty() {
        return;
    }
    if !doc.summary.is_empty() {
        out.push_str(&format!(
            "<p class=\"doc-summary\">{}</p>\n",
            escape_html(&doc.summary).replace('\n', "<br>\n")
        ));
    }
    if let Some(dep) = &doc.deprecated {
        let msg = if dep.is_empty() {
            "This item is deprecated.".to_string()
        } else {
            escape_html(dep)
        };
        out.push_str(&format!(
            "<div class=\"callout-deprecated\"><strong>Deprecated:</strong> {}</div>\n",
            msg
        ));
    }
    if !doc.params.is_empty() {
        out.push_str("<h4>Parameters</h4><ul class=\"detail-list\">\n");
        for (name, desc) in &doc.params {
            out.push_str(&format!(
                "<li><code>{}</code> — {}</li>\n",
                escape_html(name),
                escape_html(desc)
            ));
        }
        out.push_str("</ul>\n");
    }
    if let Some(ret) = &doc.returns {
        out.push_str(&format!("<h4>Returns</h4><p>{}</p>\n", escape_html(ret)));
    }
    if !doc.effects.is_empty() {
        out.push_str("<h4>Effects</h4><ul class=\"detail-list\">\n");
        for (cap, desc) in &doc.effects {
            if desc.is_empty() {
                out.push_str(&format!("<li><code>{}</code></li>\n", escape_html(cap)));
            } else {
                out.push_str(&format!(
                    "<li><code>{}</code> — {}</li>\n",
                    escape_html(cap),
                    escape_html(desc)
                ));
            }
        }
        out.push_str("</ul>\n");
    }
    for ex in &doc.examples {
        out.push_str(&format!(
            "<h4>Example</h4><pre class=\"example\"><code>{}</code></pre>\n",
            escape_html(ex)
        ));
    }
}

fn topbar_html(title: &str) -> String {
    format!(
        "<header class=\"topbar\">\n<input id=\"doc-search\" type=\"search\" placeholder=\"Search {} (press /)...\" autocomplete=\"off\">\n<button id=\"theme-toggle\" type=\"button\" title=\"Toggle light/dark theme\">Theme</button>\n</header>\n<div id=\"search-results\" class=\"search-results\" hidden></div>\n",
        escape_html(title)
    )
}

fn html_head(title: &str) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
:root {{
  --bg: #0f1419; --panel: #161d26; --border: #2a3441;
  --text: #e6edf3; --muted: #8b949e; --accent: #58a6ff;
  --code-bg: #0b0f14; --warn-bg: #3b2316; --warn-fg: #ffb86c;
}}
[data-theme="light"] {{
  --bg: #ffffff; --panel: #f6f8fa; --border: #d0d7de;
  --text: #1f2328; --muted: #57606a; --accent: #0969da;
  --code-bg: #f0f3f6; --warn-bg: #fff3cd; --warn-fg: #7a4f01;
}}
* {{ box-sizing: border-box; }}
body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.55; }}
a {{ color: var(--accent); text-decoration: none; }}
a:hover {{ text-decoration: underline; }}
.layout {{ display: flex; min-height: 100vh; }}
.sidebar {{ width: 250px; flex-shrink: 0; background: var(--panel); border-right: 1px solid var(--border); padding: 16px; position: sticky; top: 0; height: 100vh; overflow-y: auto; }}
.brand {{ font-weight: 700; font-size: 1.05rem; margin-bottom: 16px; }}
.nav-group {{ margin-bottom: 14px; }}
.nav-title {{ font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin-bottom: 4px; }}
.nav-link {{ display: block; padding: 3px 6px; border-radius: 4px; color: var(--text); font-size: 0.88rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
.nav-link:hover, .nav-link.active {{ background: var(--border); text-decoration: none; }}
.content {{ flex: 1; padding: 20px 36px 60px; max-width: 960px; }}
.topbar {{ display: flex; gap: 10px; align-items: center; margin-bottom: 16px; }}
#doc-search {{ flex: 1; padding: 8px 12px; border: 1px solid var(--border); border-radius: 6px; background: var(--panel); color: var(--text); font-size: 0.92rem; }}
#theme-toggle {{ padding: 8px 12px; border: 1px solid var(--border); border-radius: 6px; background: var(--panel); color: var(--text); cursor: pointer; }}
.search-results {{ background: var(--panel); border: 1px solid var(--border); border-radius: 6px; margin-bottom: 18px; max-height: 360px; overflow-y: auto; }}
.search-hit {{ display: block; padding: 8px 12px; border-bottom: 1px solid var(--border); color: var(--text); }}
.search-hit:last-child {{ border-bottom: none; }}
.search-hit:hover {{ background: var(--border); text-decoration: none; }}
.search-mod {{ color: var(--muted); font-size: 0.82rem; }}
.search-sum {{ color: var(--muted); font-size: 0.82rem; margin-top: 2px; }}
.search-empty {{ padding: 12px; color: var(--muted); }}
.subtitle {{ color: var(--muted); margin-top: -8px; }}
.stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(110px, 1fr)); gap: 10px; margin: 18px 0; }}
.stat-card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 6px; padding: 12px; text-align: center; }}
.stat-num {{ font-size: 1.4rem; font-weight: 700; }}
.stat-lbl {{ font-size: 0.78rem; color: var(--muted); }}
.mod-list {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 12px; }}
.mod-card {{ display: block; background: var(--panel); border: 1px solid var(--border); border-radius: 6px; padding: 14px; color: var(--text); }}
.mod-card:hover {{ border-color: var(--accent); text-decoration: none; }}
.mod-card-title {{ font-weight: 700; font-size: 1.02rem; }}
.mod-card-meta {{ font-size: 0.78rem; color: var(--muted); margin-top: 2px; }}
.mod-card-desc {{ font-size: 0.86rem; margin: 8px 0 0; color: var(--muted); }}
.item-card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 16px 18px; margin-bottom: 14px; }}
.item-header {{ display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-bottom: 8px; }}
.item-name {{ font-weight: 700; font-size: 1.08rem; }}
.anchor {{ color: var(--muted); font-weight: 400; }}
.signature, .example {{ background: var(--code-bg); border: 1px solid var(--border); border-radius: 6px; padding: 10px 12px; overflow-x: auto; font-size: 0.88rem; margin: 8px 0; }}
.method-card {{ border-top: 1px solid var(--border); margin-top: 10px; padding-top: 10px; }}
.method-badges {{ display: flex; flex-wrap: wrap; gap: 4px; margin-bottom: 6px; }}
.badge {{ display: inline-block; padding: 1px 7px; border-radius: 10px; font-size: 0.72rem; font-weight: 600; border: 1px solid var(--border); }}
.badge-kind {{ background: var(--border); }}
.badge-pub {{ color: #3fb950; border-color: #3fb950; }}
.badge-priv {{ color: var(--muted); }}
.badge-linear {{ color: #d2a8ff; border-color: #d2a8ff; }}
.badge-async {{ color: #58a6ff; border-color: #58a6ff; }}
.badge-extern {{ color: #f0883e; border-color: #f0883e; }}
.badge-noheap {{ color: #79c0ff; border-color: #79c0ff; }}
.badge-default {{ color: var(--muted); }}
.badge-pure {{ color: #3fb950; border-color: #3fb950; }}
.badge-effect {{ color: #ffa657; border-color: #ffa657; }}
.badge-contract {{ color: #a5d6ff; border-color: #a5d6ff; }}
.badge-deprecated {{ color: var(--warn-fg); background: var(--warn-bg); border-color: var(--warn-fg); }}
.callout-deprecated {{ background: var(--warn-bg); color: var(--warn-fg); border: 1px solid var(--warn-fg); border-radius: 6px; padding: 8px 12px; margin: 8px 0; }}
.kw {{ color: var(--muted); font-weight: 500; }}
.inline-list {{ list-style: none; padding: 0; display: flex; flex-wrap: wrap; gap: 8px; }}
.detail-list, .contract-list {{ margin: 4px 0 8px 18px; padding: 0; }}
h4 {{ margin: 10px 0 4px; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }}
@media (max-width: 760px) {{
  .layout {{ flex-direction: column; }}
  .sidebar {{ width: 100%; height: auto; position: static; }}
  .content {{ padding: 16px; }}
}}
</style>
</head>
"#,
        title = escape_html(title)
    )
}

fn format_struct_signature(s: &StructDecl) -> String {
    let vis = if s.is_pub { "pub " } else { "" };
    let lin = if s.is_linear { "linear " } else { "" };
    let tp = format_type_params(&s.type_params, &s.type_param_bounds);
    if s.fields.is_empty() {
        format!("{}{}struct {}{} {{}}", vis, lin, s.name, tp)
    } else {
        let mut out = format!("{}{}struct {}{} {{\n", vis, lin, s.name, tp);
        for f in &s.fields {
            out.push_str(&format!("    {}: {},\n", f.name, f.ty.display()));
        }
        out.push('}');
        out
    }
}

fn format_enum_signature(e: &EnumDecl) -> String {
    let vis = if e.is_pub { "pub " } else { "" };
    let tp = format_type_params(&e.type_params, &e.type_param_bounds);
    if e.variants.is_empty() {
        format!("{}enum {}{} {{}}", vis, e.name, tp)
    } else {
        let mut out = format!("{}enum {}{} {{\n", vis, e.name, tp);
        for v in &e.variants {
            match &v.payload {
                Some(ty) => out.push_str(&format!("    {}({}),\n", v.name, ty.display())),
                None => out.push_str(&format!("    {},\n", v.name)),
            }
        }
        out.push('}');
        out
    }
}

fn format_trait_signature(t: &TraitDecl) -> String {
    let vis = if t.is_pub { "pub " } else { "" };
    format!("{}trait {}", vis, t.name)
}

fn format_fn_signature(f: &FnDecl) -> String {
    let vis = if f.is_pub { "pub " } else { "" };
    let ext = if f.is_extern { "extern " } else { "" };
    let asy = if f.is_async { "async " } else { "" };
    let tp = format_type_params(&f.type_params, &f.type_param_bounds);
    let params: Vec<String> = f
        .params
        .iter()
        .map(|p| format!("{}: {}", p.name, p.ty.display()))
        .collect();
    let ret = if f.ret_ty == Type::Unit {
        String::new()
    } else {
        format!(" -> {}", f.ret_ty.display())
    };
    let uses = if f.uses.is_empty() {
        String::new()
    } else {
        format!(" uses [{}]", f.uses.join(", "))
    };
    format!(
        "{}{}{}fn {}{}({}){}{}",
        vis,
        ext,
        asy,
        f.name,
        tp,
        params.join(", "),
        ret,
        uses
    )
}

fn format_type_params(params: &[String], bounds: &[(String, Vec<String>)]) -> String {
    if params.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = params
        .iter()
        .map(|tp| {
            if let Some((_, bs)) = bounds.iter().find(|(n, _)| n == tp) {
                if !bs.is_empty() {
                    return format!("{}: {}", tp, bs.join(" + "));
                }
            }
            tp.clone()
        })
        .collect();
    format!("[{}]", parts.join(", "))
}

fn strip_item_comment_prefix(trimmed: &str) -> Option<&str> {
    if trimmed.starts_with("//!") {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("///") {
        Some(rest.strip_prefix(' ').unwrap_or(rest))
    } else if let Some(rest) = trimmed.strip_prefix("//") {
        Some(rest.strip_prefix(' ').unwrap_or(rest))
    } else {
        None
    }
}

fn strip_inner_mod_comment(trimmed: &str) -> Option<&str> {
    trimmed
        .strip_prefix("//!")
        .map(|rest| rest.strip_prefix(' ').unwrap_or(rest))
}

fn extract_module_doc_raw(lines: &[&str]) -> Option<String> {
    let mut inner = Vec::new();
    for line in lines {
        let trimmed = line.trim();
        if let Some(text) = strip_inner_mod_comment(trimmed) {
            inner.push(text);
        } else if trimmed.is_empty() && inner.is_empty() {
            continue;
        } else if trimmed.is_empty() {
            inner.push("");
        } else {
            break;
        }
    }
    while inner.last().is_some_and(|l| l.is_empty()) {
        inner.pop();
    }
    if !inner.is_empty() {
        return Some(inner.join("\n"));
    }

    let mod_idx = lines.iter().position(|l| {
        let t = l.trim();
        t == "mod" || t.starts_with("mod ")
    })?;
    extract_doc_comment(lines, mod_idx + 1)
}

fn extract_doc_comment(lines: &[&str], item_line_1based: usize) -> Option<String> {
    if item_line_1based <= 1 {
        return None;
    }
    let mut idx = item_line_1based - 2;
    let mut collected = Vec::new();
    loop {
        let Some(line) = lines.get(idx) else {
            break;
        };
        let trimmed = line.trim();
        if let Some(text) = strip_item_comment_prefix(trimmed) {
            collected.push(text);
        } else {
            break;
        }
        if idx == 0 {
            break;
        }
        idx -= 1;
    }
    if collected.is_empty() {
        return None;
    }
    collected.reverse();
    Some(collected.join("\n"))
}

/// Parse `@param`, `@return`, `@example`, `@deprecated`, and `@effect` tags.
pub fn parse_doc_tags(raw: &str) -> ParsedDoc {
    let mut doc = ParsedDoc::default();
    let mut summary_lines: Vec<String> = Vec::new();
    let mut current_example: Option<Vec<String>> = None;

    let flush_example = |cur: &mut Option<Vec<String>>, examples: &mut Vec<String>| {
        if let Some(mut lines) = cur.take() {
            while lines.last().is_some_and(|l| l.trim().is_empty()) {
                lines.pop();
            }
            if !lines.is_empty() {
                examples.push(lines.join("\n"));
            }
        }
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("@param ") {
            flush_example(&mut current_example, &mut doc.examples);
            let mut parts = rest.trim().splitn(2, char::is_whitespace);
            if let Some(name) = parts.next() {
                let desc = parts.next().unwrap_or("").trim().to_string();
                doc.params.push((name.to_string(), desc));
            }
        } else if let Some(rest) = trimmed
            .strip_prefix("@return ")
            .or_else(|| trimmed.strip_prefix("@returns "))
        {
            flush_example(&mut current_example, &mut doc.examples);
            doc.returns = Some(rest.trim().to_string());
        } else if let Some(rest) = trimmed.strip_prefix("@deprecated") {
            if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                flush_example(&mut current_example, &mut doc.examples);
                doc.deprecated = Some(rest.trim().to_string());
            } else {
                summary_lines.push(line.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("@effect ") {
            flush_example(&mut current_example, &mut doc.examples);
            let mut parts = rest.trim().splitn(2, char::is_whitespace);
            if let Some(cap) = parts.next() {
                let desc = parts.next().unwrap_or("").trim().to_string();
                doc.effects.push((cap.to_string(), desc));
            }
        } else if let Some(rest) = trimmed.strip_prefix("@example") {
            if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                flush_example(&mut current_example, &mut doc.examples);
                let mut buf = Vec::new();
                let first = rest.trim();
                if !first.is_empty() {
                    buf.push(first.to_string());
                }
                current_example = Some(buf);
            } else {
                summary_lines.push(line.to_string());
            }
        } else if let Some(buf) = &mut current_example {
            buf.push(line.to_string());
        } else {
            summary_lines.push(line.to_string());
        }
    }
    flush_example(&mut current_example, &mut doc.examples);

    while summary_lines.last().is_some_and(|l| l.trim().is_empty()) {
        summary_lines.pop();
    }
    doc.summary = summary_lines.join("\n");
    doc
}

/// Escape text for safe inclusion in HTML elements and quoted attributes.
pub fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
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
    out
}

fn sanitize_anchor(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    out
}

fn sanitize_filename(name: &str) -> String {
    let cleaned = sanitize_anchor(name).trim_matches('-').to_string();
    if cleaned.is_empty() {
        "module".to_string()
    } else {
        cleaned
    }
}

fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or("").trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer;
    use crate::parser;

    fn doc_for(src: &str) -> String {
        let tokens = lexer::tokenize("test.isr", src).expect("lex ok");
        let module = parser::parse_module("test.isr", &tokens).expect("parse ok");
        generate_markdown(&module, src)
    }

    #[test]
    fn generates_module_structs_enums_and_functions() {
        let src = r#"// Core geometry types and helpers.
mod geom
import math

/// A 2D point.
pub struct Point {
    x: i64,
    y: i64,
}

// Result of classifying a point.
pub enum Quad {
    Origin,
    Offset(i64),
}

/// Pure distance-squared helper.
pub fn dist_sq(p: Point) -> i64
    pre p.x >= 0
    post (r) => r >= 0
{
    return p.x * p.x + p.y * p.y
}

fn log_point(p: Point) uses [IO] {
    print("ok")
}
"#;
        let md = doc_for(src);
        assert!(md.contains("# Module `geom`"));
        assert!(md.contains("Core geometry types and helpers."));
        assert!(md.contains("## Imports\n\n- `math`"));
        assert!(md.contains("## Structs"));
        assert!(md.contains("### `Point`"));
        assert!(md.contains("A 2D point."));
        assert!(md.contains("- `x: i64`"));
        assert!(md.contains("- `y: i64`"));
        assert!(md.contains("## Enums"));
        assert!(md.contains("### `Quad`"));
        assert!(md.contains("Result of classifying a point."));
        assert!(md.contains("- `Origin`"));
        assert!(md.contains("- `Offset(i64)`"));
        assert!(md.contains("## Functions"));
        assert!(md.contains("### `dist_sq`"));
        assert!(md.contains("`pub`, `pure`"));
        assert!(md.contains("Pure distance-squared helper."));
        assert!(md.contains("pub fn dist_sq(p: Point) -> i64"));
        assert!(md.contains("- `pre p.x >= 0`"));
        assert!(md.contains("- `post (r) => r >= 0`"));
        assert!(md.contains("### `log_point`"));
        assert!(md.contains("`private`, uses: `IO`"));
        assert!(md.contains("fn log_point(p: Point) uses [IO]"));
    }

    #[test]
    fn handles_linear_struct_and_type_params_and_blank_line_breaks_comment() {
        let src = r#"mod caps

// Detached comment should not attach.

pub linear struct Handle {
    fd: i64,
}

pub fn id[T](x: T) -> T {
    return x
}
"#;
        let md = doc_for(src);
        assert!(!md.contains("Detached comment should not attach."));
        assert!(md.contains("`pub`, `linear`"));
        assert!(md.contains("pub linear struct Handle {"));
        assert!(md.contains("pub fn id[T](x: T) -> T"));
    }

    #[test]
    fn handles_empty_structs_and_enums() {
        let src = r#"mod empty

struct Marker {}

enum Empty {}
"#;
        let md = doc_for(src);
        assert!(md.contains("struct Marker {}"));
        assert!(md.contains("enum Empty {}"));
        assert!(!md.contains("**Fields:**"));
        assert!(!md.contains("**Variants:**"));
    }
}

#[cfg(test)]
mod wave16_doc_tests {
    use super::*;
    use crate::lexer;
    use crate::parser;

    fn parse(src: &str) -> Module {
        let tokens = lexer::tokenize("w16.isr", src).expect("lex ok");
        parser::parse_module("w16.isr", &tokens).expect("parse ok")
    }

    #[test]
    fn parses_inner_mod_doc_and_structured_tags() {
        let src = r#"//! Wave 16 math utilities.
//! Provides safe arithmetic helpers.
mod mathw16

/// Divide two integers safely.
/// @param a Numerator value.
/// @param b Denominator value.
/// @return Quotient when b != 0.
/// @effect IO Logs division errors.
/// @deprecated Use safe_div_v2 instead.
/// @example
/// let q = safe_div(10, 2)
pub fn safe_div(a: i64, b: i64) -> i64
    pre b != 0
    post (r) => r >= 0
    uses [IO]
{
    return a / b
}
"#;
        let m = parse(src);
        let mdoc = build_module_doc(&m, src, false);
        assert!(mdoc.doc.summary.contains("Wave 16 math utilities."));
        assert_eq!(mdoc.functions.len(), 1);
        let f = &mdoc.functions[0];
        assert_eq!(f.doc.params.len(), 2);
        assert_eq!(f.doc.params[0].0, "a");
        assert_eq!(f.doc.returns.as_deref(), Some("Quotient when b != 0."));
        assert_eq!(f.doc.effects.len(), 1);
        assert_eq!(f.doc.effects[0].0, "IO");
        assert_eq!(
            f.doc.deprecated.as_deref(),
            Some("Use safe_div_v2 instead.")
        );
        assert_eq!(f.doc.examples.len(), 1);
        assert!(f.doc.examples[0].contains("safe_div(10, 2)"));

        let md = generate_markdown(&m, src);
        assert!(md.contains("**Parameters:**"));
        assert!(md.contains("**Returns:**"));
        assert!(md.contains("**Effects:**"));
        assert!(md.contains("**Deprecated:**"));
        assert!(md.contains("**Example:**"));
    }

    #[test]
    fn generates_valid_escaped_json() {
        let src = "/// Line \"one\" \\ two\nmod jsonmod\n\n/// Doc with <tag> & \"quotes\".\npub fn greet() -> i64 {\n    return 1\n}\n";
        let m = parse(src);
        let json = generate_json(&m, src);
        assert!(json.starts_with('{') && json.ends_with('}'));
        assert!(json.contains("\"module\":\"jsonmod\""));
        assert!(json.contains("\\\"one\\\" \\\\ two"));
        assert!(json.contains("\\\"quotes\\\""));
        assert!(!json.contains("\"one\" \\ two"));
    }

    #[test]
    fn html_single_and_site_escape_xss_and_have_no_cdns() {
        let src = "/// <script>alert(\"xss\")</script>\nmod safe_mod\n\n/// Uses <b>bold</b> & 'quotes'.\npub fn check_xss() -> i64 {\n    return 0\n}\n\nfn hidden_helper() -> i64 {\n    return 1\n}\n";
        let m = parse(src);
        let single = generate_html_single(&m, src);
        assert!(single.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));
        assert!(!single.contains("<script>alert(\"xss\")</script>"));
        assert!(single.contains("theme-toggle"));
        assert!(!single.contains("https://cdn"));
        assert!(!single.contains("http://cdn"));

        let dir = std::env::temp_dir().join(format!("isurus_w16_doc_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let files = generate_html_site_with_options(&[(&m, src)], &dir, "Isurus Docs", false)
            .expect("site ok");
        assert!(files.len() >= 4);
        let idx = fs::read_to_string(dir.join("index.html")).expect("read index");
        let mod_html = fs::read_to_string(dir.join("safe_mod.html")).expect("read mod");
        let search_idx = fs::read_to_string(dir.join("search_index.json")).expect("read search");
        let search_js = fs::read_to_string(dir.join("search.js")).expect("read js");
        assert!(idx.contains("safe_mod.html"));
        assert!(mod_html.contains("check_xss"));
        assert!(!mod_html.contains("hidden_helper"));
        assert!(search_idx.contains("check_xss"));
        assert!(search_js.contains("fuzzyScore"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn doc_format_parser_accepts_aliases() {
        assert_eq!(DocFormat::parse_str("md"), Some(DocFormat::Markdown));
        assert_eq!(DocFormat::parse_str("MARKDOWN"), Some(DocFormat::Markdown));
        assert_eq!(DocFormat::parse_str("html"), Some(DocFormat::Html));
        assert_eq!(DocFormat::parse_str("json"), Some(DocFormat::Json));
        assert_eq!(DocFormat::parse_str("pdf"), None);
    }
}
