//! Perceus Borrowed-Parameter Inference and In-Place Reuse Analysis (FBIP)
//! for Isurus v3.1.
//!
//! Zero external dependencies (pure Rust `std` only).
//! Operates directly over `crate::ast::{Module, FnDecl, Stmt, Expr, ExprKind, Type, Span, ...}`.
//! (Note: Isurus's top-level AST node is `ast::Module`; `pub type Program = Module;`
//! is re-exported here for callers referencing the `Program` terminology.)
//!
//! Design goals:
//! 1. Interprocedural fixed-point borrowed-parameter inference:
//!    Identify RC-managed parameters (`str`, `vec[T]`, `map[K, V]`, closures, and
//!    structs containing RC fields) that are strictly read-only within a function
//!    (never returned, mutated, stored in aggregates, captured by closures, spawned,
//!    or passed to owning parameters). Callers and loops can elide `_inc`/`_dec` pairs.
//! 2. In-place reuse analysis (Functional But In-Place):
//!    Detect drop-immediately-before-alloc opportunities:
//!    - Overwriting `Assign` of a managed variable with a fresh matching allocation.
//!    - `Let` binding allocating a value where a local owned variable of matching
//!      kind has its last use immediately prior (and is never a borrowed parameter).
//!    - `Match` arm allocating an enum variant of the same enum as a dead owned scrutinee.
//! 3. Soundness first:
//!    Any unknown callee, extern function, indirect/closure call, or ambiguous
//!    aliasing conservatively marks parameters as `Owned` and avoids unsafe reuse.

#![allow(dead_code)]

use crate::ast::*;
use std::collections::{HashMap, HashSet};

/// Convenience alias matching Perceus/compiler literature naming.
pub type Program = Module;

/// Ownership classification inferred for a function parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParamOwnership {
    /// Non-RC scalar/value type; no refcounting applies.
    NonRc,
    /// RC-managed parameter that is strictly read-only in the callee.
    /// Safe to skip retain/release at call sites and inside loops.
    Borrowed,
    /// RC-managed parameter that may escape, be stored, mutated, or returned.
    Owned,
}

impl ParamOwnership {
    pub fn is_borrowed(self) -> bool {
        self == ParamOwnership::Borrowed
    }

    pub fn is_owned(self) -> bool {
        self == ParamOwnership::Owned
    }
}

/// Kind of allocation that can reuse a just-dropped allocation in place.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ReuseKind {
    StructInPlace { struct_name: String },
    EnumInPlace { enum_name: String, variant: String },
    VecInPlace,
    MapInPlace,
}

/// A detected drop-immediately-before-alloc reuse opportunity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReuseSite {
    pub fn_name: String,
    /// Local variable whose storage becomes dead immediately before allocation.
    pub drop_var: String,
    /// Source span of the variable's last-use / overwrite statement.
    pub drop_span: Span,
    /// Source span of the allocation expression that can reuse `drop_var`.
    pub alloc_span: Span,
    pub kind: ReuseKind,
    /// Whether this reuse site occurs inside a `while` or `for` loop body.
    pub in_loop: bool,
    /// Short human-readable justification for diagnostics / codegen comments.
    pub reason: String,
}

/// Hint that an RC retain/release for `var_name` inside a loop can be elided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopSkipHint {
    pub fn_name: String,
    pub var_name: String,
    pub span: Span,
    pub is_borrowed_param: bool,
}

/// Complete Perceus analysis summary for a single function or impl method.
#[derive(Debug, Clone)]
pub struct FnPerceusInfo {
    pub fn_name: String,
    pub param_modes: Vec<(String, ParamOwnership)>,
    pub borrowed_params: HashSet<String>,
    pub owned_params: HashSet<String>,
    pub reuse_sites: Vec<ReuseSite>,
    pub loop_skip_hints: Vec<LoopSkipHint>,
}

impl FnPerceusInfo {
    pub fn param_mode_by_index(&self, idx: usize) -> Option<ParamOwnership> {
        self.param_modes.get(idx).map(|(_, m)| *m)
    }

    pub fn is_borrowed(&self, name: &str) -> bool {
        self.borrowed_params.contains(name)
    }
}

/// Whole-module Perceus optimization plan consumed by `codegen_c.rs`.
#[derive(Debug, Clone, Default)]
pub struct PerceusPlan {
    pub functions: HashMap<String, FnPerceusInfo>,
}

impl PerceusPlan {
    /// True if parameter `param_idx` of `fn_name` was inferred as `Borrowed`.
    pub fn is_param_borrowed(&self, fn_name: &str, param_idx: usize) -> bool {
        self.functions
            .get(fn_name)
            .and_then(|info| info.param_mode_by_index(param_idx))
            .is_some_and(ParamOwnership::is_borrowed)
    }

    /// True if parameter named `param_name` of `fn_name` was inferred as `Borrowed`.
    pub fn is_param_name_borrowed(&self, fn_name: &str, param_name: &str) -> bool {
        self.functions
            .get(fn_name)
            .is_some_and(|info| info.is_borrowed(param_name))
    }

    /// True if `codegen_c.rs` can safely skip an `_inc` for `var_name` inside `fn_name`.
    pub fn can_skip_rc_inc(&self, fn_name: &str, var_name: &str) -> bool {
        self.is_param_name_borrowed(fn_name, var_name)
    }

    /// Look up a reuse site keyed by the allocation expression's span.
    pub fn reuse_site_at(&self, alloc_span: Span) -> Option<&ReuseSite> {
        self.functions
            .values()
            .flat_map(|info| info.reuse_sites.iter())
            .find(|site| site.alloc_span == alloc_span)
    }

    /// Look up reuse sites for a specific function.
    pub fn reuse_sites_for(&self, fn_name: &str) -> &[ReuseSite] {
        self.functions
            .get(fn_name)
            .map(|i| i.reuse_sites.as_slice())
            .unwrap_or(&[])
    }

    pub fn total_borrowed_params(&self) -> usize {
        self.functions
            .values()
            .map(|i| i.borrowed_params.len())
            .sum()
    }

    pub fn total_reuse_sites(&self) -> usize {
        self.functions.values().map(|i| i.reuse_sites.len()).sum()
    }

    pub fn total_loop_skips(&self) -> usize {
        self.functions
            .values()
            .map(|i| i.loop_skip_hints.len())
            .sum()
    }
}

/// Analyze an entire Isurus `Module` (`Program`) and produce a `PerceusPlan`.
pub fn analyze_module(module: &Module) -> PerceusPlan {
    let structs: HashMap<String, &StructDecl> = module
        .structs
        .iter()
        .map(|s| (s.name.clone(), s))
        .collect();

    // Collect all callable functions and impl methods under their codegen names.
    let mut callables: Vec<(String, &FnDecl)> = Vec::new();
    for im in &module.impls {
        let tm = im.target_ty.c_mangled();
        for f in &im.methods {
            let key = format!("__trait_{}_{}_{}", im.trait_name, tm, f.name);
            callables.push((key, f));
        }
    }
    for f in &module.functions {
        callables.push((f.name.clone(), f));
    }

    // Initialize optimistic ownership summary:
    // - extern functions: conservative Owned for all managed params.
    // - non-extern functions: optimistic Borrowed for all managed params.
    let mut ownership: HashMap<String, Vec<ParamOwnership>> = HashMap::new();
    let mut total_params = 0usize;
    for (name, f) in &callables {
        let modes: Vec<ParamOwnership> = f
            .params
            .iter()
            .map(|p| {
                if !is_managed_ty(&p.ty, &structs) {
                    ParamOwnership::NonRc
                } else if f.is_extern {
                    ParamOwnership::Owned
                } else {
                    ParamOwnership::Borrowed
                }
            })
            .collect();
        total_params += modes.len();
        ownership.insert(name.clone(), modes);
    }

    // Interprocedural fixed-point iteration for borrowed-parameter inference.
    let max_iters = total_params.saturating_add(4);
    for _ in 0..max_iters {
        let mut changed = false;
        let snapshot = ownership.clone();
        for (name, f) in &callables {
            if f.is_extern {
                continue;
            }
            let escaped = find_escaped_params(f, &snapshot, &structs);
            let modes = ownership.get_mut(name).expect("callable initialized");
            for (idx, mode) in modes.iter_mut().enumerate() {
                if *mode == ParamOwnership::Borrowed && escaped.contains(&idx) {
                    *mode = ParamOwnership::Owned;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Build final FnPerceusInfo entries including reuse analysis and loop hints.
    let mut functions = HashMap::new();
    for (name, f) in &callables {
        let modes = ownership.get(name).cloned().unwrap_or_default();
        let mut param_modes = Vec::with_capacity(f.params.len());
        let mut borrowed_params = HashSet::new();
        let mut owned_params = HashSet::new();

        for (p, mode) in f.params.iter().zip(modes.into_iter()) {
            match mode {
                ParamOwnership::Borrowed => {
                    borrowed_params.insert(p.name.clone());
                }
                ParamOwnership::Owned => {
                    owned_params.insert(p.name.clone());
                }
                ParamOwnership::NonRc => {}
            }
            param_modes.push((p.name.clone(), mode));
        }

        let loop_skip_hints = if f.is_extern || borrowed_params.is_empty() {
            Vec::new()
        } else {
            collect_loop_skip_hints(name, &f.body, &borrowed_params)
        };

        let reuse_sites = if f.is_extern {
            Vec::new()
        } else {
            analyze_fn_reuse(name, f, &borrowed_params, &structs)
        };

        functions.insert(
            name.clone(),
            FnPerceusInfo {
                fn_name: name.clone(),
                param_modes,
                borrowed_params,
                owned_params,
                reuse_sites,
                loop_skip_hints,
            },
        );
    }

    PerceusPlan { functions }
}

/// Convenience helper for analyzing a single standalone function with no module context.
pub fn analyze_fn(f: &FnDecl) -> FnPerceusInfo {
    let structs: HashMap<String, &StructDecl> = HashMap::new();
    let mut ownership: HashMap<String, Vec<ParamOwnership>> = HashMap::new();
    let modes: Vec<ParamOwnership> = f
        .params
        .iter()
        .map(|p| {
            if !is_managed_ty(&p.ty, &structs) {
                ParamOwnership::NonRc
            } else if f.is_extern {
                ParamOwnership::Owned
            } else {
                ParamOwnership::Borrowed
            }
        })
        .collect();
    ownership.insert(f.name.clone(), modes.clone());

    let escaped = if f.is_extern {
        (0..f.params.len()).collect()
    } else {
        find_escaped_params(f, &ownership, &structs)
    };

    let mut param_modes = Vec::with_capacity(f.params.len());
    let mut borrowed_params = HashSet::new();
    let mut owned_params = HashSet::new();

    for (idx, p) in f.params.iter().enumerate() {
        let mode = if !is_managed_ty(&p.ty, &structs) {
            ParamOwnership::NonRc
        } else if escaped.contains(&idx) {
            ParamOwnership::Owned
        } else {
            ParamOwnership::Borrowed
        };
        match mode {
            ParamOwnership::Borrowed => {
                borrowed_params.insert(p.name.clone());
            }
            ParamOwnership::Owned => {
                owned_params.insert(p.name.clone());
            }
            ParamOwnership::NonRc => {}
        }
        param_modes.push((p.name.clone(), mode));
    }

    let loop_skip_hints = if f.is_extern || borrowed_params.is_empty() {
        Vec::new()
    } else {
        collect_loop_skip_hints(&f.name, &f.body, &borrowed_params)
    };

    let reuse_sites = if f.is_extern {
        Vec::new()
    } else {
        analyze_fn_reuse(&f.name, f, &borrowed_params, &structs)
    };

    FnPerceusInfo {
        fn_name: f.name.clone(),
        param_modes,
        borrowed_params,
        owned_params,
        reuse_sites,
        loop_skip_hints,
    }
}

// ---------------------------------------------------------------------------
// Managed / RC type classification (mirrors codegen_c.rs::is_managed_ty)
// ---------------------------------------------------------------------------

fn struct_has_rc_fields(
    name: &str,
    structs: &HashMap<String, &StructDecl>,
    visited: &mut HashSet<String>,
) -> bool {
    if !visited.insert(name.to_string()) {
        return false;
    }
    let Some(s) = structs.get(name) else {
        return false;
    };
    s.fields.iter().any(|f| match &f.ty {
        Type::Str => true,
        t if t.is_rc() => true,
        Type::Named(n) => struct_has_rc_fields(n, structs, visited),
        _ => false,
    })
}

pub fn is_managed_ty(ty: &Type, structs: &HashMap<String, &StructDecl>) -> bool {
    match ty {
        Type::Str => true,
        t if t.is_rc() => true,
        Type::Named(n) => {
            let mut visited = HashSet::new();
            struct_has_rc_fields(n, structs, &mut visited)
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Borrowed-Parameter Inference
// ---------------------------------------------------------------------------

fn is_readonly_builtin(callee: &str) -> bool {
    matches!(
        callee,
        "len"
            | "str_len"
            | "str_eq"
            | "str_contains"
            | "str_starts_with"
            | "str_ends_with"
            | "print"
            | "println"
            | "eprint"
            | "eprintln"
            | "assert"
            | "assert_eq"
            | "ct_eq"
            | "confidence_of"
            | "ml_dot"
            | "ml_cosine_sim"
            | "json_get"
            | "json_get_str"
            | "json_get_i64"
            | "json_get_bool"
            | "json_array_len"
            | "json_array_at"
            | "bytes_eq"
            | "bytes_at"
    )
}

fn is_passthrough_wrapper(callee: &str) -> bool {
    matches!(
        callee,
        "uncertain" | "secret" | "untrusted" | "canary" | "trust" | "declassify" | "settle"
    )
}

fn is_readonly_method(method: &str) -> bool {
    matches!(
        method,
        "len" | "is_empty" | "get" | "at" | "contains" | "starts_with" | "ends_with" | "sum"
    )
}

struct EscapeCtx<'a> {
    param_index: HashMap<String, usize>,
    alias_to_params: HashMap<String, HashSet<usize>>,
    escaped: HashSet<usize>,
    ownership: &'a HashMap<String, Vec<ParamOwnership>>,
    structs: &'a HashMap<String, &'a StructDecl>,
}

impl<'a> EscapeCtx<'a> {
    fn new(
        f: &FnDecl,
        ownership: &'a HashMap<String, Vec<ParamOwnership>>,
        structs: &'a HashMap<String, &'a StructDecl>,
    ) -> Self {
        let mut param_index = HashMap::new();
        for (idx, p) in f.params.iter().enumerate() {
            if is_managed_ty(&p.ty, structs) {
                param_index.insert(p.name.clone(), idx);
            }
        }
        Self {
            param_index,
            alias_to_params: HashMap::new(),
            escaped: HashSet::new(),
            ownership,
            structs,
        }
    }

    fn params_for_var(&self, name: &str) -> HashSet<usize> {
        let mut out = HashSet::new();
        if let Some(&idx) = self.param_index.get(name) {
            out.insert(idx);
        }
        if let Some(aliased) = self.alias_to_params.get(name) {
            out.extend(aliased.iter().copied());
        }
        out
    }

    fn mark_var_escaped(&mut self, name: &str) {
        let ps = self.params_for_var(name);
        self.escaped.extend(ps);
    }

    fn collect_expr_param_sources(&self, expr: &Expr, out: &mut HashSet<usize>) {
        match &expr.kind {
            ExprKind::Ident(v) => {
                out.extend(self.params_for_var(v));
            }
            ExprKind::FieldAccess { object, .. } => {
                self.collect_expr_param_sources(object, out);
            }
            ExprKind::Index { object, .. } => {
                self.collect_expr_param_sources(object, out);
            }
            ExprKind::Try(inner)
            | ExprKind::OptSome(inner)
            | ExprKind::ResOk(inner)
            | ExprKind::ResErr(inner) => {
                self.collect_expr_param_sources(inner, out);
            }
            ExprKind::Call { callee, args } if is_passthrough_wrapper(callee) => {
                for a in args {
                    self.collect_expr_param_sources(a, out);
                }
            }
            ExprKind::MethodCall {
                receiver, method, ..
            } if matches!(method.as_str(), "get" | "at") => {
                self.collect_expr_param_sources(receiver, out);
            }
            ExprKind::If {
                then_expr,
                else_expr,
                ..
            } => {
                self.collect_expr_param_sources(then_expr, out);
                self.collect_expr_param_sources(else_expr, out);
            }
            ExprKind::MatchExpr { arms, .. } => {
                for arm in arms {
                    self.collect_expr_param_sources(&arm.expr, out);
                }
            }
            _ => {}
        }
    }

    fn mark_expr_escaped(&mut self, expr: &Expr) {
        let mut sources = HashSet::new();
        self.collect_expr_param_sources(expr, &mut sources);
        self.escaped.extend(sources);
        // Also walk sub-expressions to catch nested escapes / calls / closures.
        self.visit_expr(expr, true);
    }

    fn visit_stmts(&mut self, stmts: &[Stmt]) {
        for s in stmts {
            self.visit_stmt(s);
        }
    }

    fn visit_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Let { name, value, .. } => {
                let mut src_params = HashSet::new();
                self.collect_expr_param_sources(value, &mut src_params);
                if !src_params.is_empty() {
                    self.alias_to_params
                        .entry(name.clone())
                        .or_default()
                        .extend(src_params);
                }
                self.visit_expr(value, false);
            }
            Stmt::Assign { name, value, .. } => {
                // Reassigning a parameter directly makes it Owned.
                if let Some(&idx) = self.param_index.get(name) {
                    self.escaped.insert(idx);
                }
                // Reassigning a local alias propagates its new sources.
                let mut src_params = HashSet::new();
                self.collect_expr_param_sources(value, &mut src_params);
                if !src_params.is_empty() {
                    self.alias_to_params
                        .entry(name.clone())
                        .or_default()
                        .extend(src_params);
                }
                self.visit_expr(value, false);
            }
            Stmt::FieldAssign { object, value, .. } => {
                // Mutating a field on a parameter or alias forces Owned.
                self.mark_var_escaped(object);
                // Storing a value into a struct field escapes the value.
                self.mark_expr_escaped(value);
            }
            Stmt::IndexAssign { target, value, .. } => {
                // Writing an element mutates the container, so its parameter must be Owned.
                self.mark_expr_escaped(target);
                self.mark_expr_escaped(value);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.visit_expr(cond, false);
                self.visit_stmts(then_body);
                self.visit_stmts(else_body);
            }
            Stmt::While { cond, body, .. } => {
                self.visit_expr(cond, false);
                self.visit_stmts(body);
            }
            Stmt::For { var, val_var, iter, body, .. } => {
                // Iterating over a borrowed collection only reads it;
                // however, if the loop variable is later escaped, trace it back.
                let mut iter_params = HashSet::new();
                self.collect_expr_param_sources(iter, &mut iter_params);
                self.visit_expr(iter, false);
                let prev_alias = if !iter_params.is_empty() {
                    self.alias_to_params.insert(var.clone(), iter_params.clone())
                } else {
                    self.alias_to_params.remove(var)
                };
                let prev_val_alias = val_var.as_ref().map(|vv| {
                    if !iter_params.is_empty() {
                        self.alias_to_params.insert(vv.clone(), iter_params.clone())
                    } else {
                        self.alias_to_params.remove(vv)
                    }
                });
                self.visit_stmts(body);
                if let (Some(vv), Some(prev)) = (val_var, prev_val_alias) {
                    match prev {
                        Some(old) => {
                            self.alias_to_params.insert(vv.clone(), old);
                        }
                        None => {
                            self.alias_to_params.remove(vv);
                        }
                    }
                }
                match prev_alias {
                    Some(old) => {
                        self.alias_to_params.insert(var.clone(), old);
                    }
                    None => {
                        self.alias_to_params.remove(var);
                    }
                }
            }
            Stmt::Match {
                scrutinee, arms, ..
            } => {
                let mut scr_params = HashSet::new();
                self.collect_expr_param_sources(scrutinee, &mut scr_params);
                self.visit_expr(scrutinee, false);
                for arm in arms {
                    let bound = pattern_binding(&arm.pattern);
                    let prev = bound.and_then(|b| {
                        if !scr_params.is_empty() {
                            self.alias_to_params.insert(b.to_string(), scr_params.clone())
                        } else {
                            None
                        }
                    });
                    self.visit_stmts(&arm.body);
                    if let Some(b) = bound {
                        match prev {
                            Some(old) => {
                                self.alias_to_params.insert(b.to_string(), old);
                            }
                            None => {
                                self.alias_to_params.remove(b);
                            }
                        }
                    }
                }
            }
            Stmt::Scope { body, .. } => {
                self.visit_stmts(body);
            }
            Stmt::Mock { handlers, body, .. } => {
                for h in handlers {
                    self.mark_expr_escaped(&h.handler);
                }
                self.visit_stmts(body);
            }
            Stmt::Spawn { args, .. } => {
                // Spawning transfers values across threads: conservatively escape all args.
                for a in args {
                    self.mark_expr_escaped(a);
                }
            }
            Stmt::Return { value: Some(e), .. } => {
                self.mark_expr_escaped(e);
            }
            Stmt::Return { value: None, .. } | Stmt::Continue { .. } | Stmt::Break { .. } => {}
            Stmt::Expr { expr, .. } => {
                self.visit_expr(expr, false);
            }
        }
    }

    fn visit_expr(&mut self, expr: &Expr, escaping: bool) {
        match &expr.kind {
            ExprKind::Ident(v) => {
                if escaping {
                    self.mark_var_escaped(v);
                }
            }
            ExprKind::Unary { expr: inner, .. } | ExprKind::Cast { expr: inner, .. } => {
                self.visit_expr(inner, false);
            }
            ExprKind::Spawn(inner) => {
                self.visit_expr(inner, true);
            }
            ExprKind::Await(inner) => {
                self.visit_expr(inner, false);
            }
            ExprKind::Binary { left, right, .. } => {
                self.visit_expr(left, false);
                self.visit_expr(right, false);
            }
            ExprKind::Call { callee, args } => {
                if is_passthrough_wrapper(callee) {
                    for a in args {
                        self.visit_expr(a, escaping);
                    }
                } else if is_readonly_builtin(callee) {
                    for a in args {
                        self.visit_expr(a, false);
                    }
                } else if let Some(callee_modes) = self.ownership.get(callee) {
                    for (idx, a) in args.iter().enumerate() {
                        let arg_escapes = match callee_modes.get(idx) {
                            Some(ParamOwnership::Borrowed) | Some(ParamOwnership::NonRc) => false,
                            Some(ParamOwnership::Owned) | None => true,
                        };
                        if arg_escapes {
                            self.mark_expr_escaped(a);
                        } else {
                            self.visit_expr(a, false);
                        }
                    }
                } else {
                    // Unknown callee or closure variable: conservatively escape all args.
                    for a in args {
                        self.mark_expr_escaped(a);
                    }
                }
            }
            ExprKind::MethodCall {
                receiver,
                method,
                args,
            } => {
                if is_readonly_method(method) {
                    self.visit_expr(receiver, escaping);
                    for a in args {
                        self.visit_expr(a, false);
                    }
                } else {
                    // Mutating / storing / unknown method escapes receiver & args.
                    self.mark_expr_escaped(receiver);
                    for a in args {
                        self.mark_expr_escaped(a);
                    }
                }
            }
            ExprKind::StructLit { fields, .. } => {
                // Storing into a struct field always escapes the field value.
                for (_, fval) in fields {
                    self.mark_expr_escaped(fval);
                }
            }
            ExprKind::EnumLit {
                payload: Some(p), ..
            } => {
                self.mark_expr_escaped(p);
            }
            ExprKind::EnumLit { payload: None, .. } => {}
            ExprKind::VecLit { elems, .. } => {
                for e in elems {
                    self.mark_expr_escaped(e);
                }
            }
            ExprKind::MapLit { .. } => {}
            ExprKind::Range { start, end, .. } => {
                self.visit_expr(start, false);
                self.visit_expr(end, false);
            }
            ExprKind::OptSome(inner) | ExprKind::ResOk(inner) | ExprKind::ResErr(inner) => {
                self.mark_expr_escaped(inner);
            }
            ExprKind::OptNone => {}
            ExprKind::Try(inner) => {
                self.visit_expr(inner, escaping);
            }
            ExprKind::FieldAccess { object, .. } => {
                self.visit_expr(object, escaping);
            }
            ExprKind::Index { object, index } => {
                self.visit_expr(object, escaping);
                self.visit_expr(index, false);
            }
            ExprKind::If {
                cond,
                then_expr,
                else_expr,
            } => {
                self.visit_expr(cond, false);
                self.visit_expr(then_expr, escaping);
                self.visit_expr(else_expr, escaping);
            }
            ExprKind::MatchExpr { scrutinee, arms } => {
                let mut scr_params = HashSet::new();
                self.collect_expr_param_sources(scrutinee, &mut scr_params);
                self.visit_expr(scrutinee, false);
                for arm in arms {
                    let bound = pattern_binding(&arm.pattern);
                    let prev = bound.and_then(|b| {
                        if !scr_params.is_empty() {
                            self.alias_to_params.insert(b.to_string(), scr_params.clone())
                        } else {
                            None
                        }
                    });
                    self.visit_expr(&arm.expr, escaping);
                    if let Some(b) = bound {
                        match prev {
                            Some(old) => {
                                self.alias_to_params.insert(b.to_string(), old);
                            }
                            None => {
                                self.alias_to_params.remove(b);
                            }
                        }
                    }
                }
            }
            ExprKind::Closure {
                params, body, ..
            } => {
                // Any outer param or alias referenced free inside a closure escapes.
                let mut local_shadow: HashSet<String> =
                    params.iter().map(|p| p.name.clone()).collect();
                let mut free_vars = HashSet::new();
                collect_free_vars_in_stmts(body, &mut local_shadow, &mut free_vars);
                for fv in free_vars {
                    self.mark_var_escaped(&fv);
                }
            }
            ExprKind::FStr(parts) => {
                for part in parts {
                    if let FStrPart::Expr(e) = part {
                        self.visit_expr(e, false);
                    }
                }
            }
            ExprKind::Int(_)
            | ExprKind::UInt(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Str(_) => {}
        }
    }
}

fn find_escaped_params(
    f: &FnDecl,
    ownership: &HashMap<String, Vec<ParamOwnership>>,
    structs: &HashMap<String, &StructDecl>,
) -> HashSet<usize> {
    let mut ctx = EscapeCtx::new(f, ownership, structs);
    // Run local escape propagation to convergence for chained aliases.
    for _ in 0..(f.params.len() + 4) {
        let before = ctx.escaped.len();
        ctx.visit_stmts(&f.body);
        if ctx.escaped.len() == before {
            break;
        }
    }
    ctx.escaped
}

fn pattern_binding(pat: &Pattern) -> Option<&str> {
    match pat {
        Pattern::EnumVariant { binding, .. } => binding.as_deref(),
        Pattern::OptSome(b) | Pattern::ResOk(b) | Pattern::ResErr(b) => b.as_deref(),
        Pattern::Bind(b) => Some(b.as_str()),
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

fn collect_free_vars_in_stmts(
    stmts: &[Stmt],
    bound: &mut HashSet<String>,
    free: &mut HashSet<String>,
) {
    for s in stmts {
        match s {
            Stmt::Let { name, value, .. } => {
                collect_free_vars_in_expr(value, bound, free);
                bound.insert(name.clone());
            }
            Stmt::Assign { name, value, .. } => {
                if !bound.contains(name) {
                    free.insert(name.clone());
                }
                collect_free_vars_in_expr(value, bound, free);
            }
            Stmt::FieldAssign { object, value, .. } => {
                if !bound.contains(object) {
                    free.insert(object.clone());
                }
                collect_free_vars_in_expr(value, bound, free);
            }
            Stmt::IndexAssign { target, value, .. } => {
                collect_free_vars_in_expr(target, bound, free);
                collect_free_vars_in_expr(value, bound, free);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_free_vars_in_expr(cond, bound, free);
                let mut tb = bound.clone();
                collect_free_vars_in_stmts(then_body, &mut tb, free);
                let mut eb = bound.clone();
                collect_free_vars_in_stmts(else_body, &mut eb, free);
            }
            Stmt::While { cond, body, .. } => {
                collect_free_vars_in_expr(cond, bound, free);
                let mut bb = bound.clone();
                collect_free_vars_in_stmts(body, &mut bb, free);
            }
            Stmt::For { var, val_var, iter, body, .. } => {
                collect_free_vars_in_expr(iter, bound, free);
                let mut bb = bound.clone();
                bb.insert(var.clone());
                if let Some(vv) = val_var {
                    bb.insert(vv.clone());
                }
                collect_free_vars_in_stmts(body, &mut bb, free);
            }
            Stmt::Match {
                scrutinee, arms, ..
            } => {
                collect_free_vars_in_expr(scrutinee, bound, free);
                for arm in arms {
                    let mut ab = bound.clone();
                    if let Some(b) = pattern_binding(&arm.pattern) {
                        ab.insert(b.to_string());
                    }
                    collect_free_vars_in_stmts(&arm.body, &mut ab, free);
                }
            }
            Stmt::Scope { body, .. } => {
                let mut sb = bound.clone();
                collect_free_vars_in_stmts(body, &mut sb, free);
            }
            Stmt::Mock { handlers, body, .. } => {
                for h in handlers {
                    collect_free_vars_in_expr(&h.handler, bound, free);
                }
                let mut sb = bound.clone();
                collect_free_vars_in_stmts(body, &mut sb, free);
            }
            Stmt::Spawn { args, .. } => {
                for a in args {
                    collect_free_vars_in_expr(a, bound, free);
                }
            }
            Stmt::Return { value: Some(e), .. } => {
                collect_free_vars_in_expr(e, bound, free);
            }
            Stmt::Return { value: None, .. } | Stmt::Continue { .. } | Stmt::Break { .. } => {}
            Stmt::Expr { expr, .. } => {
                collect_free_vars_in_expr(expr, bound, free);
            }
        }
    }
}

fn collect_free_vars_in_expr(
    expr: &Expr,
    bound: &HashSet<String>,
    free: &mut HashSet<String>,
) {
    match &expr.kind {
        ExprKind::Ident(v) => {
            if !bound.contains(v) {
                free.insert(v.clone());
            }
        }
        ExprKind::Unary { expr: inner, .. }
        | ExprKind::Try(inner)
        | ExprKind::OptSome(inner)
        | ExprKind::ResOk(inner)
        | ExprKind::ResErr(inner)
        | ExprKind::FieldAccess { object: inner, .. } => {
            collect_free_vars_in_expr(inner, bound, free);
        }
        ExprKind::Binary { left, right, .. }
        | ExprKind::Index {
            object: left,
            index: right,
        } => {
            collect_free_vars_in_expr(left, bound, free);
            collect_free_vars_in_expr(right, bound, free);
        }
        ExprKind::Call { args, .. } => {
            for a in args {
                collect_free_vars_in_expr(a, bound, free);
            }
        }
        ExprKind::MethodCall { receiver, args, .. } => {
            collect_free_vars_in_expr(receiver, bound, free);
            for a in args {
                collect_free_vars_in_expr(a, bound, free);
            }
        }
        ExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                collect_free_vars_in_expr(v, bound, free);
            }
        }
        ExprKind::EnumLit {
            payload: Some(p), ..
        } => {
            collect_free_vars_in_expr(p, bound, free);
        }
        ExprKind::VecLit { elems, .. } => {
            for e in elems {
                collect_free_vars_in_expr(e, bound, free);
            }
        }
        ExprKind::FStr(parts) => {
            for part in parts {
                if let FStrPart::Expr(e) = part {
                    collect_free_vars_in_expr(e, bound, free);
                }
            }
        }
        ExprKind::If {
            cond,
            then_expr,
            else_expr,
        } => {
            collect_free_vars_in_expr(cond, bound, free);
            collect_free_vars_in_expr(then_expr, bound, free);
            collect_free_vars_in_expr(else_expr, bound, free);
        }
        ExprKind::MatchExpr { scrutinee, arms } => {
            collect_free_vars_in_expr(scrutinee, bound, free);
            for arm in arms {
                let mut ab = bound.clone();
                if let Some(b) = pattern_binding(&arm.pattern) {
                    ab.insert(b.to_string());
                }
                collect_free_vars_in_expr(&arm.expr, &ab, free);
            }
        }
        ExprKind::Closure { params, body, .. } => {
            let mut cb = bound.clone();
            for p in params {
                cb.insert(p.name.clone());
            }
            collect_free_vars_in_stmts(body, &mut cb, free);
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Loop RC-skip hint collection
// ---------------------------------------------------------------------------

fn collect_loop_skip_hints(
    fn_name: &str,
    stmts: &[Stmt],
    borrowed_params: &HashSet<String>,
) -> Vec<LoopSkipHint> {
    let mut hints = Vec::new();
    let mut seen = HashSet::new();
    collect_loop_hints_in_stmts(fn_name, stmts, borrowed_params, false, &mut seen, &mut hints);
    hints
}

fn collect_loop_hints_in_stmts(
    fn_name: &str,
    stmts: &[Stmt],
    borrowed_params: &HashSet<String>,
    in_loop: bool,
    seen: &mut HashSet<(String, usize, usize)>,
    hints: &mut Vec<LoopSkipHint>,
) {
    for s in stmts {
        match s {
            Stmt::While { cond, body, .. } => {
                collect_loop_hints_in_expr(fn_name, cond, borrowed_params, true, seen, hints);
                collect_loop_hints_in_stmts(fn_name, body, borrowed_params, true, seen, hints);
            }
            Stmt::For { iter, body, .. } => {
                collect_loop_hints_in_expr(fn_name, iter, borrowed_params, true, seen, hints);
                collect_loop_hints_in_stmts(fn_name, body, borrowed_params, true, seen, hints);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                collect_loop_hints_in_expr(fn_name, cond, borrowed_params, in_loop, seen, hints);
                collect_loop_hints_in_stmts(
                    fn_name,
                    then_body,
                    borrowed_params,
                    in_loop,
                    seen,
                    hints,
                );
                collect_loop_hints_in_stmts(
                    fn_name,
                    else_body,
                    borrowed_params,
                    in_loop,
                    seen,
                    hints,
                );
            }
            Stmt::Match {
                scrutinee, arms, ..
            } => {
                collect_loop_hints_in_expr(
                    fn_name,
                    scrutinee,
                    borrowed_params,
                    in_loop,
                    seen,
                    hints,
                );
                for arm in arms {
                    collect_loop_hints_in_stmts(
                        fn_name,
                        &arm.body,
                        borrowed_params,
                        in_loop,
                        seen,
                        hints,
                    );
                }
            }
            Stmt::Scope { body, .. } => {
                collect_loop_hints_in_stmts(fn_name, body, borrowed_params, in_loop, seen, hints);
            }
            Stmt::Mock { handlers, body, .. } => {
                for h in handlers {
                    collect_loop_hints_in_expr(fn_name, &h.handler, borrowed_params, in_loop, seen, hints);
                }
                collect_loop_hints_in_stmts(fn_name, body, borrowed_params, in_loop, seen, hints);
            }
            Stmt::Let { value, .. } | Stmt::Assign { value, .. } | Stmt::FieldAssign { value, .. } => {
                collect_loop_hints_in_expr(fn_name, value, borrowed_params, in_loop, seen, hints);
            }
            Stmt::IndexAssign { target, value, .. } => {
                collect_loop_hints_in_expr(fn_name, target, borrowed_params, in_loop, seen, hints);
                collect_loop_hints_in_expr(fn_name, value, borrowed_params, in_loop, seen, hints);
            }
            Stmt::Expr { expr, .. } => {
                collect_loop_hints_in_expr(fn_name, expr, borrowed_params, in_loop, seen, hints);
            }
            Stmt::Return { value: Some(e), .. } => {
                collect_loop_hints_in_expr(fn_name, e, borrowed_params, in_loop, seen, hints);
            }
            Stmt::Spawn { args, .. } => {
                for a in args {
                    collect_loop_hints_in_expr(fn_name, a, borrowed_params, in_loop, seen, hints);
                }
            }
            _ => {}
        }
    }
}

fn collect_loop_hints_in_expr(
    fn_name: &str,
    expr: &Expr,
    borrowed_params: &HashSet<String>,
    in_loop: bool,
    seen: &mut HashSet<(String, usize, usize)>,
    hints: &mut Vec<LoopSkipHint>,
) {
    if in_loop {
        if let ExprKind::Ident(v) = &expr.kind {
            if borrowed_params.contains(v) && seen.insert((v.clone(), expr.span.line, expr.span.col))
            {
                hints.push(LoopSkipHint {
                    fn_name: fn_name.to_string(),
                    var_name: v.clone(),
                    span: expr.span,
                    is_borrowed_param: true,
                });
            }
        }
    }
    match &expr.kind {
        ExprKind::Unary { expr: inner, .. }
        | ExprKind::Try(inner)
        | ExprKind::OptSome(inner)
        | ExprKind::ResOk(inner)
        | ExprKind::ResErr(inner)
        | ExprKind::FieldAccess { object: inner, .. } => {
            collect_loop_hints_in_expr(fn_name, inner, borrowed_params, in_loop, seen, hints);
        }
        ExprKind::Binary { left, right, .. }
        | ExprKind::Index {
            object: left,
            index: right,
        } => {
            collect_loop_hints_in_expr(fn_name, left, borrowed_params, in_loop, seen, hints);
            collect_loop_hints_in_expr(fn_name, right, borrowed_params, in_loop, seen, hints);
        }
        ExprKind::Call { args, .. } => {
            for a in args {
                collect_loop_hints_in_expr(fn_name, a, borrowed_params, in_loop, seen, hints);
            }
        }
        ExprKind::MethodCall { receiver, args, .. } => {
            collect_loop_hints_in_expr(fn_name, receiver, borrowed_params, in_loop, seen, hints);
            for a in args {
                collect_loop_hints_in_expr(fn_name, a, borrowed_params, in_loop, seen, hints);
            }
        }
        ExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                collect_loop_hints_in_expr(fn_name, v, borrowed_params, in_loop, seen, hints);
            }
        }
        ExprKind::EnumLit {
            payload: Some(p), ..
        } => {
            collect_loop_hints_in_expr(fn_name, p, borrowed_params, in_loop, seen, hints);
        }
        ExprKind::VecLit { elems, .. } => {
            for e in elems {
                collect_loop_hints_in_expr(fn_name, e, borrowed_params, in_loop, seen, hints);
            }
        }
        ExprKind::FStr(parts) => {
            for part in parts {
                if let FStrPart::Expr(e) = part {
                    collect_loop_hints_in_expr(fn_name, e, borrowed_params, in_loop, seen, hints);
                }
            }
        }
        ExprKind::If {
            cond,
            then_expr,
            else_expr,
        } => {
            for e in [cond, then_expr, else_expr] {
                collect_loop_hints_in_expr(fn_name, e, borrowed_params, in_loop, seen, hints);
            }
        }
        ExprKind::MatchExpr { scrutinee, arms } => {
            collect_loop_hints_in_expr(fn_name, scrutinee, borrowed_params, in_loop, seen, hints);
            for arm in arms {
                collect_loop_hints_in_expr(
                    fn_name,
                    &arm.expr,
                    borrowed_params,
                    in_loop,
                    seen,
                    hints,
                );
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// In-Place Reuse Analysis (FBIP: drop-immediately-before-alloc)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum AllocShape {
    Struct(String),
    Enum(String),
    Vec,
    Map,
}

fn infer_alloc_shape(expr: &Expr) -> Option<(AllocShape, ReuseKind)> {
    match &expr.kind {
        ExprKind::StructLit { name, .. } => Some((
            AllocShape::Struct(name.clone()),
            ReuseKind::StructInPlace {
                struct_name: name.clone(),
            },
        )),
        ExprKind::EnumLit {
            enum_name, variant, ..
        } => Some((
            AllocShape::Enum(enum_name.clone()),
            ReuseKind::EnumInPlace {
                enum_name: enum_name.clone(),
                variant: variant.clone(),
            },
        )),
        ExprKind::VecLit { .. } => Some((AllocShape::Vec, ReuseKind::VecInPlace)),
        ExprKind::MapLit { .. } => Some((AllocShape::Map, ReuseKind::MapInPlace)),
        _ => None,
    }
}

fn shape_from_type(ty: &Type) -> Option<AllocShape> {
    match ty {
        Type::Named(n) => Some(AllocShape::Struct(n.clone())),
        Type::Vec(_) => Some(AllocShape::Vec),
        Type::Map(_, _) => Some(AllocShape::Map),
        _ => None,
    }
}

fn shapes_compatible(var_shape: &AllocShape, alloc_shape: &AllocShape) -> bool {
    match (var_shape, alloc_shape) {
        (AllocShape::Struct(a), AllocShape::Struct(b)) => a == b,
        (AllocShape::Enum(a), AllocShape::Enum(b)) => a == b,
        // For untyped local bindings initialized from an enum name matched via Named(e)
        (AllocShape::Struct(a), AllocShape::Enum(b))
        | (AllocShape::Enum(a), AllocShape::Struct(b)) => a == b,
        (AllocShape::Vec, AllocShape::Vec) => true,
        (AllocShape::Map, AllocShape::Map) => true,
        _ => false,
    }
}

fn analyze_fn_reuse(
    fn_name: &str,
    f: &FnDecl,
    borrowed_params: &HashSet<String>,
    structs: &HashMap<String, &StructDecl>,
) -> Vec<ReuseSite> {
    let mut local_shapes: HashMap<String, AllocShape> = HashMap::new();
    for p in &f.params {
        // Borrowed params must NEVER be reuse targets.
        if !borrowed_params.contains(&p.name) && is_managed_ty(&p.ty, structs) {
            if let Some(sh) = shape_from_type(&p.ty) {
                local_shapes.insert(p.name.clone(), sh);
            }
        }
    }
    let mut sites = Vec::new();
    analyze_block_reuse(
        fn_name,
        &f.body,
        borrowed_params,
        &mut local_shapes,
        false,
        &mut sites,
    );
    sites
}

fn analyze_block_reuse(
    fn_name: &str,
    stmts: &[Stmt],
    borrowed_params: &HashSet<String>,
    local_shapes: &mut HashMap<String, AllocShape>,
    in_loop: bool,
    sites: &mut Vec<ReuseSite>,
) {
    // Precompute which variables are referenced strictly after index `i` in this block.
    let mut used_after: Vec<HashSet<String>> = vec![HashSet::new(); stmts.len()];
    let mut running = HashSet::new();
    for i in (0..stmts.len()).rev() {
        used_after[i] = running.clone();
        collect_used_vars_in_stmt(&stmts[i], &mut running);
    }

    for (i, stmt) in stmts.iter().enumerate() {
        match stmt {
            Stmt::Assign { name, value, span, .. } => {
                // Pattern 1: Self-overwrite `x = Alloc(...)` where `x` is owned and compatible.
                if !borrowed_params.contains(name) {
                    if let (Some(var_shape), Some((alloc_shape, kind))) =
                        (local_shapes.get(name), infer_alloc_shape(value))
                    {
                        if shapes_compatible(var_shape, &alloc_shape) {
                            sites.push(ReuseSite {
                                fn_name: fn_name.to_string(),
                                drop_var: name.clone(),
                                drop_span: *span,
                                alloc_span: value.span,
                                kind,
                                in_loop,
                                reason: format!(
                                    "overwrite of owned `{}` immediately before matching allocation",
                                    name
                                ),
                            });
                        }
                    }
                }
            }
            Stmt::Let {
                name,
                ty,
                value,
                span,
                ..
            } => {
                // Pattern 2: `let y = Alloc(... old ...)` where `old` is dead after this `let`
                // and is not a borrowed parameter.
                if let Some((alloc_shape, kind)) = infer_alloc_shape(value) {
                    let mut rhs_vars = HashSet::new();
                    collect_used_vars_in_expr(value, &mut rhs_vars);
                    let mut candidate: Option<String> = None;
                    for v in &rhs_vars {
                        if borrowed_params.contains(v) || used_after[i].contains(v) {
                            continue;
                        }
                        if let Some(vs) = local_shapes.get(v) {
                            if shapes_compatible(vs, &alloc_shape) {
                                candidate = Some(v.clone());
                                break;
                            }
                        }
                    }
                    // Also check a dead-drop immediately preceding statement `old` (e.g. `Stmt::Expr(Ident(old))`).
                    if candidate.is_none() && i > 0 {
                        if let Stmt::Expr {
                            expr:
                                Expr {
                                    kind: ExprKind::Ident(prev_v),
                                    ..
                                },
                            ..
                        } = &stmts[i - 1]
                        {
                            if !borrowed_params.contains(prev_v)
                                && !used_after[i].contains(prev_v)
                                && local_shapes
                                    .get(prev_v)
                                    .is_some_and(|vs| shapes_compatible(vs, &alloc_shape))
                            {
                                candidate = Some(prev_v.clone());
                            }
                        }
                    }
                    if let Some(drop_var) = candidate {
                        sites.push(ReuseSite {
                            fn_name: fn_name.to_string(),
                            drop_var: drop_var.clone(),
                            drop_span: *span,
                            alloc_span: value.span,
                            kind,
                            in_loop,
                            reason: format!(
                                "last use of owned `{}` immediately before matching allocation `{}`",
                                drop_var, name
                            ),
                        });
                    }
                }
                if let Some((alloc_shape, _)) = infer_alloc_shape(value) {
                    local_shapes.insert(name.clone(), alloc_shape);
                } else if let Some(t) = ty {
                    if let Some(sh) = shape_from_type(t) {
                        local_shapes.insert(name.clone(), sh);
                    }
                }
            }
            Stmt::Match {
                scrutinee,
                arms,
                span,
            } => {
                // Pattern 3: Classic Perceus match-arm reuse.
                let dead_scrutinee = match &scrutinee.kind {
                    ExprKind::Ident(s)
                        if !borrowed_params.contains(s) && !used_after[i].contains(s) =>
                    {
                        local_shapes.get(s).map(|sh| (s.clone(), sh.clone()))
                    }
                    _ => None,
                };
                for arm in arms {
                    if let Some((ref scr_name, ref scr_shape)) = dead_scrutinee {
                        if let Some(alloc_expr) = find_reuse_candidate_in_arm(&arm.body) {
                            if let Some((alloc_shape, kind)) = infer_alloc_shape(alloc_expr) {
                                if shapes_compatible(scr_shape, &alloc_shape) {
                                    sites.push(ReuseSite {
                                        fn_name: fn_name.to_string(),
                                        drop_var: scr_name.clone(),
                                        drop_span: *span,
                                        alloc_span: alloc_expr.span,
                                        kind,
                                        in_loop,
                                        reason: format!(
                                            "match arm allocates matching value after last use of owned scrutinee `{}`",
                                            scr_name
                                        ),
                                    });
                                }
                            }
                        }
                    }
                    let mut arm_shapes = local_shapes.clone();
                    analyze_block_reuse(
                        fn_name,
                        &arm.body,
                        borrowed_params,
                        &mut arm_shapes,
                        in_loop,
                        sites,
                    );
                }
            }
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                let mut ts = local_shapes.clone();
                analyze_block_reuse(fn_name, then_body, borrowed_params, &mut ts, in_loop, sites);
                let mut es = local_shapes.clone();
                analyze_block_reuse(fn_name, else_body, borrowed_params, &mut es, in_loop, sites);
            }
            Stmt::While { body, .. } | Stmt::For { body, .. } => {
                let mut ls = local_shapes.clone();
                analyze_block_reuse(fn_name, body, borrowed_params, &mut ls, true, sites);
            }
            Stmt::Scope { body, .. } => {
                let mut ss = local_shapes.clone();
                analyze_block_reuse(fn_name, body, borrowed_params, &mut ss, in_loop, sites);
            }
            Stmt::Mock { body, .. } => {
                let mut ss = local_shapes.clone();
                analyze_block_reuse(fn_name, body, borrowed_params, &mut ss, in_loop, sites);
            }
            _ => {}
        }
    }
}

fn find_reuse_candidate_in_arm(body: &[Stmt]) -> Option<&Expr> {
    for stmt in body {
        match stmt {
            Stmt::Return {
                value: Some(e), ..
            } => {
                if infer_alloc_shape(e).is_some() {
                    return Some(e);
                }
            }
            Stmt::Let { value, .. } | Stmt::Assign { value, .. } => {
                if infer_alloc_shape(value).is_some() {
                    return Some(value);
                }
            }
            _ => {}
        }
    }
    None
}

fn collect_used_vars_in_stmt(stmt: &Stmt, out: &mut HashSet<String>) {
    match stmt {
        Stmt::Let { value, .. } | Stmt::Expr { expr: value, .. } => {
            collect_used_vars_in_expr(value, out);
        }
        Stmt::Assign { name, value, .. } => {
            out.insert(name.clone());
            collect_used_vars_in_expr(value, out);
        }
        Stmt::FieldAssign { object, value, .. } => {
            out.insert(object.clone());
            collect_used_vars_in_expr(value, out);
        }
        Stmt::IndexAssign { target, value, .. } => {
            collect_used_vars_in_expr(target, out);
            collect_used_vars_in_expr(value, out);
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            collect_used_vars_in_expr(cond, out);
            for s in then_body.iter().chain(else_body.iter()) {
                collect_used_vars_in_stmt(s, out);
            }
        }
        Stmt::While { cond, body, .. } => {
            collect_used_vars_in_expr(cond, out);
            for s in body {
                collect_used_vars_in_stmt(s, out);
            }
        }
        Stmt::For { iter, body, .. } => {
            collect_used_vars_in_expr(iter, out);
            for s in body {
                collect_used_vars_in_stmt(s, out);
            }
        }
        Stmt::Match {
            scrutinee, arms, ..
        } => {
            collect_used_vars_in_expr(scrutinee, out);
            for arm in arms {
                for s in &arm.body {
                    collect_used_vars_in_stmt(s, out);
                }
            }
        }
        Stmt::Scope { body, .. } => {
            for s in body {
                collect_used_vars_in_stmt(s, out);
            }
        }
        Stmt::Mock { handlers, body, .. } => {
            for h in handlers {
                collect_used_vars_in_expr(&h.handler, out);
            }
            for s in body {
                collect_used_vars_in_stmt(s, out);
            }
        }
        Stmt::Spawn { args, .. } => {
            for a in args {
                collect_used_vars_in_expr(a, out);
            }
        }
        Stmt::Return { value: Some(e), .. } => {
            collect_used_vars_in_expr(e, out);
        }
        Stmt::Return { value: None, .. } | Stmt::Continue { .. } | Stmt::Break { .. } => {}
    }
}

fn collect_used_vars_in_expr(expr: &Expr, out: &mut HashSet<String>) {
    match &expr.kind {
        ExprKind::Ident(v) => {
            out.insert(v.clone());
        }
        ExprKind::Unary { expr: inner, .. }
        | ExprKind::Try(inner)
        | ExprKind::OptSome(inner)
        | ExprKind::ResOk(inner)
        | ExprKind::ResErr(inner)
        | ExprKind::FieldAccess { object: inner, .. } => {
            collect_used_vars_in_expr(inner, out);
        }
        ExprKind::Binary { left, right, .. }
        | ExprKind::Index {
            object: left,
            index: right,
        } => {
            collect_used_vars_in_expr(left, out);
            collect_used_vars_in_expr(right, out);
        }
        ExprKind::Call { args, .. } => {
            for a in args {
                collect_used_vars_in_expr(a, out);
            }
        }
        ExprKind::MethodCall { receiver, args, .. } => {
            collect_used_vars_in_expr(receiver, out);
            for a in args {
                collect_used_vars_in_expr(a, out);
            }
        }
        ExprKind::StructLit { fields, .. } => {
            for (_, v) in fields {
                collect_used_vars_in_expr(v, out);
            }
        }
        ExprKind::EnumLit {
            payload: Some(p), ..
        } => {
            collect_used_vars_in_expr(p, out);
        }
        ExprKind::VecLit { elems, .. } => {
            for e in elems {
                collect_used_vars_in_expr(e, out);
            }
        }
        ExprKind::FStr(parts) => {
            for part in parts {
                if let FStrPart::Expr(e) = part {
                    collect_used_vars_in_expr(e, out);
                }
            }
        }
        ExprKind::MatchExpr { scrutinee, arms } => {
            collect_used_vars_in_expr(scrutinee, out);
            for arm in arms {
                collect_used_vars_in_expr(&arm.expr, out);
            }
        }
        ExprKind::Closure { body, .. } => {
            for s in body {
                collect_used_vars_in_stmt(s, out);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sp(line: usize, col: usize) -> Span {
        Span {
            file_id: 0,
            line,
            col,
        }
    }

    fn ident(name: &str, line: usize) -> Expr {
        Expr {
            kind: ExprKind::Ident(name.to_string()),
            span: sp(line, 1),
        }
    }

    fn int_expr(n: i64, line: usize) -> Expr {
        Expr {
            kind: ExprKind::Int(n),
            span: sp(line, 1),
        }
    }

    fn make_fn(name: &str, params: Vec<(&str, Type)>, ret_ty: Type, body: Vec<Stmt>) -> FnDecl {
        FnDecl {
            is_pub: false,
            is_c_abi: false,
            is_variadic: false,
            link: None,
            link_name: None,
            export_name: None,
            is_extern: false,
            is_no_heap: false,
            is_async: false,
            name: name.to_string(),
            type_params: Vec::new(),
            type_param_bounds: Vec::new(),
            required_trait_impls: Vec::new(),
            params: params
                .into_iter()
                .map(|(n, ty)| Param {
                    name: n.to_string(),
                    ty,
                    span: sp(1, 1),
                })
                .collect(),
            ret_ty,
            uses: Vec::new(),
            pre: Vec::new(),
            post: Vec::new(),
            body,
            span: sp(1, 1),
        }
    }

    fn make_module(structs: Vec<StructDecl>, functions: Vec<FnDecl>) -> Module {
        Module {
            consts: Vec::new(),
            const_exports: Default::default(),
            const_pins: Default::default(),
            opaque_types: vec![],
            links: vec![],
            name: "test".to_string(),
            imports: Vec::new(),
            structs,
            enums: Vec::new(),
            traits: Vec::new(),
            impls: Vec::new(),
            functions,
        }
    }

    #[test]
    fn test_readonly_vec_param_is_borrowed() {
        let f = make_fn(
            "sum_len",
            vec![("v", Type::Vec(Box::new(Type::I64))), ("n", Type::I64)],
            Type::I64,
            vec![Stmt::Return {
                value: Some(Expr {
                    kind: ExprKind::Binary {
                        op: BinOp::Add,
                        left: Box::new(Expr {
                            kind: ExprKind::MethodCall {
                                receiver: Box::new(ident("v", 2)),
                                method: "len".to_string(),
                                args: Vec::new(),
                            },
                            span: sp(2, 5),
                        }),
                        right: Box::new(ident("n", 2)),
                    },
                    span: sp(2, 1),
                }),
                span: sp(2, 1),
            }],
        );
        let plan = analyze_module(&make_module(Vec::new(), vec![f]));
        assert!(plan.is_param_borrowed("sum_len", 0));
        assert!(plan.is_param_name_borrowed("sum_len", "v"));
        assert!(!plan.is_param_borrowed("sum_len", 1)); // i64 is NonRc
        assert_eq!(
            plan.functions["sum_len"].param_mode_by_index(1),
            Some(ParamOwnership::NonRc)
        );
        assert_eq!(plan.total_borrowed_params(), 1);
    }

    #[test]
    fn test_returned_param_is_owned() {
        let f = make_fn(
            "id_str",
            vec![("s", Type::Str)],
            Type::Str,
            vec![Stmt::Return {
                value: Some(ident("s", 2)),
                span: sp(2, 1),
            }],
        );
        let plan = analyze_module(&make_module(Vec::new(), vec![f]));
        assert!(!plan.is_param_borrowed("id_str", 0));
        assert_eq!(
            plan.functions["id_str"].param_mode_by_index(0),
            Some(ParamOwnership::Owned)
        );
    }

    #[test]
    fn test_aliased_then_returned_param_is_owned() {
        let f = make_fn(
            "alias_escape",
            vec![("s", Type::Str)],
            Type::Str,
            vec![
                Stmt::Let {
                    mutable: false,
                    name: "local_alias".to_string(),
                    ty: Some(Type::Str),
                    value: ident("s", 2),
                    span: sp(2, 1),
                },
                Stmt::Return {
                    value: Some(ident("local_alias", 3)),
                    span: sp(3, 1),
                },
            ],
        );
        let info = analyze_fn(&f);
        assert!(!info.is_borrowed("s"));
        assert!(info.owned_params.contains("s"));
    }

    #[test]
    fn test_interprocedural_borrow_propagation() {
        let leaf = make_fn(
            "leaf_read",
            vec![("s", Type::Str)],
            Type::I64,
            vec![Stmt::Return {
                value: Some(Expr {
                    kind: ExprKind::Call {
                        callee: "str_len".to_string(),
                        args: vec![ident("s", 2)],
                    },
                    span: sp(2, 1),
                }),
                span: sp(2, 1),
            }],
        );
        let caller = make_fn(
            "caller_read",
            vec![("x", Type::Str)],
            Type::I64,
            vec![Stmt::Return {
                value: Some(Expr {
                    kind: ExprKind::Call {
                        callee: "leaf_read".to_string(),
                        args: vec![ident("x", 6)],
                    },
                    span: sp(6, 1),
                }),
                span: sp(6, 1),
            }],
        );
        let plan = analyze_module(&make_module(Vec::new(), vec![leaf, caller]));
        assert!(plan.is_param_borrowed("leaf_read", 0));
        assert!(plan.is_param_borrowed("caller_read", 0));
        assert!(plan.can_skip_rc_inc("caller_read", "x"));
    }

    #[test]
    fn test_interprocedural_escape_propagation() {
        let sink = make_fn(
            "sink_store",
            vec![("s", Type::Str)],
            Type::Str,
            vec![Stmt::Return {
                value: Some(ident("s", 2)),
                span: sp(2, 1),
            }],
        );
        let caller = make_fn(
            "caller_store",
            vec![("x", Type::Str)],
            Type::Str,
            vec![Stmt::Return {
                value: Some(Expr {
                    kind: ExprKind::Call {
                        callee: "sink_store".to_string(),
                        args: vec![ident("x", 6)],
                    },
                    span: sp(6, 1),
                }),
                span: sp(6, 1),
            }],
        );
        let plan = analyze_module(&make_module(Vec::new(), vec![sink, caller]));
        assert!(!plan.is_param_borrowed("sink_store", 0));
        assert!(!plan.is_param_borrowed("caller_store", 0));
    }

    #[test]
    fn test_extern_fn_param_is_conservatively_owned() {
        let mut ext = make_fn("ext_c", vec![("s", Type::Str)], Type::I64, Vec::new());
        ext.is_extern = true;
        let caller = make_fn(
            "call_ext",
            vec![("s", Type::Str)],
            Type::I64,
            vec![Stmt::Return {
                value: Some(Expr {
                    kind: ExprKind::Call {
                        callee: "ext_c".to_string(),
                        args: vec![ident("s", 4)],
                    },
                    span: sp(4, 1),
                }),
                span: sp(4, 1),
            }],
        );
        let plan = analyze_module(&make_module(Vec::new(), vec![ext, caller]));
        assert!(!plan.is_param_borrowed("ext_c", 0));
        assert!(!plan.is_param_borrowed("call_ext", 0));
    }

    #[test]
    fn test_struct_field_storage_and_closure_capture_escape() {
        let box_struct = StructDecl {
            is_pub: false,
            is_repr_c: false,
            is_linear: false,
            name: "BoxStr".to_string(),
            type_params: Vec::new(),
            type_param_bounds: Vec::new(),
            derives: Vec::new(),
            fields: vec![FieldDecl {
                name: "val".to_string(),
                ty: Type::Str,
                span: sp(1, 1),
            }],
            span: sp(1, 1),
        };
        let f_store = make_fn(
            "store_in_struct",
            vec![("s", Type::Str)],
            Type::Unit,
            vec![Stmt::Let {
                mutable: false,
                name: "b".to_string(),
                ty: Some(Type::Named("BoxStr".to_string())),
                value: Expr {
                    kind: ExprKind::StructLit {
                        name: "BoxStr".to_string(),
                        type_args: Vec::new(),
                        fields: vec![("val".to_string(), ident("s", 3))],
                    },
                    span: sp(3, 1),
                },
                span: sp(3, 1),
            }],
        );
        let f_closure = make_fn(
            "capture_in_closure",
            vec![("s", Type::Str)],
            Type::Unit,
            vec![Stmt::Let {
                mutable: false,
                name: "c".to_string(),
                ty: None,
                value: Expr {
                    kind: ExprKind::Closure {
                        params: Vec::new(),
                        ret_ty: Type::I64,
                        uses: Vec::new(),
                        body: vec![Stmt::Return {
                            value: Some(Expr {
                                kind: ExprKind::Call {
                                    callee: "str_len".to_string(),
                                    args: vec![ident("s", 7)],
                                },
                                span: sp(7, 1),
                            }),
                            span: sp(7, 1),
                        }],
                    },
                    span: sp(6, 1),
                },
                span: sp(6, 1),
            }],
        );
        let plan = analyze_module(&make_module(vec![box_struct], vec![f_store, f_closure]));
        assert!(!plan.is_param_borrowed("store_in_struct", 0));
        assert!(!plan.is_param_borrowed("capture_in_closure", 0));
    }

    #[test]
    fn test_loop_skip_hint_for_borrowed_param() {
        let f = make_fn(
            "loop_reader",
            vec![("s", Type::Str), ("n", Type::I64)],
            Type::I64,
            vec![Stmt::While {
                cond: Expr {
                    kind: ExprKind::Binary {
                        op: BinOp::Lt,
                        left: Box::new(Expr {
                            kind: ExprKind::Call {
                                callee: "str_len".to_string(),
                                args: vec![ident("s", 3)],
                            },
                            span: sp(3, 1),
                        }),
                        right: Box::new(ident("n", 3)),
                    },
                    span: sp(3, 1),
                },
                invariants: Vec::new(),
                body: vec![Stmt::Expr {
                    expr: Expr {
                        kind: ExprKind::Call {
                            callee: "println".to_string(),
                            args: vec![ident("s", 4)],
                        },
                        span: sp(4, 1),
                    },
                    span: sp(4, 1),
                }],
                span: sp(3, 1),
            }],
        );
        let plan = analyze_module(&make_module(Vec::new(), vec![f]));
        assert!(plan.is_param_borrowed("loop_reader", 0));
        assert_eq!(plan.total_loop_skips(), 2);
    }

    #[test]
    fn test_reuse_on_self_assign_struct() {
        let node = StructDecl {
            is_pub: false,
            is_repr_c: false,
            is_linear: false,
            name: "Node".to_string(),
            type_params: Vec::new(),
            type_param_bounds: Vec::new(),
            derives: Vec::new(),
            fields: vec![
                FieldDecl {
                    name: "label".to_string(),
                    ty: Type::Str,
                    span: sp(1, 1),
                },
                FieldDecl {
                    name: "val".to_string(),
                    ty: Type::I64,
                    span: sp(1, 1),
                },
            ],
            span: sp(1, 1),
        };
        let alloc_expr = Expr {
            kind: ExprKind::StructLit {
                name: "Node".to_string(),
                type_args: Vec::new(),
                fields: vec![
                    ("label".to_string(), ident("s", 5)),
                    ("val".to_string(), int_expr(42, 5)),
                ],
            },
            span: sp(5, 10),
        };
        let f = make_fn(
            "replace_node",
            vec![("s", Type::Str)],
            Type::Unit,
            vec![
                Stmt::Let {
                    mutable: true,
                    name: "n".to_string(),
                    ty: Some(Type::Named("Node".to_string())),
                    value: Expr {
                        kind: ExprKind::StructLit {
                            name: "Node".to_string(),
                            type_args: Vec::new(),
                            fields: vec![
                                ("label".to_string(), ident("s", 3)),
                                ("val".to_string(), int_expr(1, 3)),
                            ],
                        },
                        span: sp(3, 10),
                    },
                    span: sp(3, 1),
                },
                Stmt::Assign {
                    op: None,
                    name: "n".to_string(),
                    value: alloc_expr,
                    span: sp(5, 1),
                },
            ],
        );
        let plan = analyze_module(&make_module(vec![node], vec![f]));
        assert_eq!(plan.total_reuse_sites(), 1);
        let site = plan.reuse_site_at(sp(5, 10)).expect("expected reuse site");
        assert_eq!(site.drop_var, "n");
        assert_eq!(
            site.kind,
            ReuseKind::StructInPlace {
                struct_name: "Node".to_string()
            }
        );
    }

    #[test]
    fn test_reuse_on_dead_let_and_no_reuse_on_borrowed_param() {
        let f = make_fn(
            "dead_vec_reuse",
            vec![("bp", Type::Vec(Box::new(Type::I64)))],
            Type::Vec(Box::new(Type::I64)),
            vec![
                Stmt::Let {
                    mutable: false,
                    name: "tmp".to_string(),
                    ty: Some(Type::Vec(Box::new(Type::I64))),
                    value: Expr {
                        kind: ExprKind::VecLit {
                            elem_ty: Some(Type::I64),
                            elems: vec![int_expr(1, 2)],
                        },
                        span: sp(2, 10),
                    },
                    span: sp(2, 1),
                },
                Stmt::Let {
                    mutable: false,
                    name: "next".to_string(),
                    ty: Some(Type::Vec(Box::new(Type::I64))),
                    value: Expr {
                        kind: ExprKind::VecLit {
                            elem_ty: Some(Type::I64),
                            elems: vec![Expr {
                                kind: ExprKind::MethodCall {
                                    receiver: Box::new(ident("tmp", 3)),
                                    method: "len".to_string(),
                                    args: Vec::new(),
                                },
                                span: sp(3, 12),
                            }],
                        },
                        span: sp(3, 10),
                    },
                    span: sp(3, 1),
                },
                Stmt::Expr {
                    expr: Expr {
                        kind: ExprKind::MethodCall {
                            receiver: Box::new(ident("bp", 4)),
                            method: "len".to_string(),
                            args: Vec::new(),
                        },
                        span: sp(4, 1),
                    },
                    span: sp(4, 1),
                },
                Stmt::Return {
                    value: Some(ident("next", 5)),
                    span: sp(5, 1),
                },
            ],
        );
        let plan = analyze_module(&make_module(Vec::new(), vec![f]));
        assert!(plan.is_param_borrowed("dead_vec_reuse", 0));
        assert_eq!(plan.total_reuse_sites(), 1);
        let site = plan.reuse_site_at(sp(3, 10)).expect("expected vec reuse");
        assert_eq!(site.drop_var, "tmp");
        assert_eq!(site.kind, ReuseKind::VecInPlace);
    }

    #[test]
    fn test_reuse_on_match_arm_owned_scrutinee() {
        let f = make_fn(
            "flip_enum",
            vec![("e", Type::Named("List".to_string()))],
            Type::Named("List".to_string()),
            vec![Stmt::Match {
                scrutinee: ident("e", 2),
                arms: vec![MatchArm {
                    pattern: Pattern::EnumVariant {
                        enum_name: "List".to_string(),
                        type_args: Vec::new(),
                        variant: "Cons".to_string(),
                        binding: Some("x".to_string()),
                    },
                    guard: None,
                    body: vec![Stmt::Return {
                        value: Some(Expr {
                            kind: ExprKind::EnumLit {
                                enum_name: "List".to_string(),
                                type_args: Vec::new(),
                                variant: "Cons".to_string(),
                                payload: Some(Box::new(ident("x", 3))),
                            },
                            span: sp(3, 8),
                        }),
                        span: sp(3, 1),
                    }],
                    span: sp(2, 5),
                }],
                span: sp(2, 1),
            }],
        );
        // Mark `e` as owned by providing a List struct with an RC field so `is_managed_ty` is true.
        let list_s = StructDecl {
            is_pub: false,
            is_repr_c: false,
            is_linear: false,
            name: "List".to_string(),
            type_params: Vec::new(),
            type_param_bounds: Vec::new(),
            derives: Vec::new(),
            fields: vec![FieldDecl {
                name: "head".to_string(),
                ty: Type::Str,
                span: sp(1, 1),
            }],
            span: sp(1, 1),
        };
        let plan = analyze_module(&make_module(vec![list_s], vec![f]));
        // `e` escapes through the EnumLit payload return? Actually `x` is a binding of `e`.
        // Either way, when `e` is returned via the arm (or escaped), `e` is Owned and eligible for reuse!
        assert_eq!(plan.total_reuse_sites(), 1);
        let site = plan.reuse_site_at(sp(3, 8)).expect("expected enum reuse");
        assert_eq!(site.drop_var, "e");
        assert_eq!(
            site.kind,
            ReuseKind::EnumInPlace {
                enum_name: "List".to_string(),
                variant: "Cons".to_string(),
            }
        );
    }

    #[test]
    fn test_spawn_escapes_param() {
        let f = make_fn(
            "spawner",
            vec![("s", Type::Str)],
            Type::Unit,
            vec![Stmt::Spawn {
                callee: "worker".to_string(),
                args: vec![ident("s", 2)],
                span: sp(2, 1),
            }],
        );
        let plan = analyze_module(&make_module(Vec::new(), vec![f]));
        assert!(!plan.is_param_borrowed("spawner", 0));
    }
}
