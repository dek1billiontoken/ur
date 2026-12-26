#![allow(dead_code)]

use crate::ast::{
    EnumDecl, Expr, ExprKind, FStrPart, FnDecl, Module, Stmt, StructDecl, Type,
};
use crate::checker::TypeInfo;
use crate::diag::Diagnostic;
use std::collections::{HashMap, HashSet};

pub const E262_NO_HEAP_VIOLATION: &str = "E262_NO_HEAP_VIOLATION";

/// Returns `true` when an attribute spelling enables zero-allocation checking.
pub fn is_no_heap_attr(attr: &str) -> bool {
    matches!(attr.trim(), "no_heap" | "#[no_heap]" | "@no_heap")
}

/// Builtin functions known to allocate heap/RC memory (strings, lists, maps, I/O).
const KNOWN_HEAP_BUILTINS: &[&str] = &[
    "print",
    "println",
    "str_concat",
    "str_format_i64",
    "json_escape",
    "json_obj_get",
    "json_parse_i64",
    "json_raw_field_raw",
    "json_raw_field_str",
    "json_raw_field_i64",
    "json_raw_field_bool",
    "json_raw_object_1",
    "json_raw_object_2",
    "json_raw_object_3",
    "strbuf_reserve",
    "strbuf_push_i64",
    "strbuf_push_json_str",
    "strbuf_finish_own",
    "csv_parse_field",
    "csv_escape_field",
    "csv_encode_field",
    "csv_encode_row",
    "toml_get",
    "toml_encode_str",
    "toml_encode_kv",
    "time_format_iso8601",
    "time_parse_iso8601",
    "time_format_tz",
    "http_parse_method",
    "http_parse_path",
    "http_parse_header",
    "http_status_reason",
    "http_format_response",
    "http_format_response_ka",
    "http_decode_chunked",
    "ws_accept_key",
    "ws_encode_text_frame",
    "ws_decode_frame",
    "ws_upgrade_response",
    "tcp_read_timeout",
    "tcp_write_all_timeout",
    "reactor_recv_nb",
    "hwkey_sign",
    "hwkey_pubkey",
    "hwkey_export",
    "hwkey_seal",
    "hwkey_unseal",
];

/// Returns `true` if `name` is a known builtin that allocates on the heap or via RC.
pub fn is_known_heap_builtin(name: &str) -> bool {
    KNOWN_HEAP_BUILTINS.contains(&name)
}

/// Returns a human-readable reason if `ty` requires heap or RC allocation,
/// recursively inspecting generic wrappers, structs, and enums.
pub fn type_heap_reason(
    ty: &Type,
    structs: &HashMap<String, &StructDecl>,
    enums: &HashMap<String, &EnumDecl>,
) -> Option<String> {
    let mut visited = HashSet::new();
    type_heap_reason_inner(ty, structs, enums, &mut visited)
}

/// Returns `true` if `ty` requires heap or RC allocation.
pub fn is_heap_type(
    ty: &Type,
    structs: &HashMap<String, &StructDecl>,
    enums: &HashMap<String, &EnumDecl>,
) -> bool {
    type_heap_reason(ty, structs, enums).is_some()
}

fn type_heap_reason_inner(
    ty: &Type,
    structs: &HashMap<String, &StructDecl>,
    enums: &HashMap<String, &EnumDecl>,
    visited: &mut HashSet<String>,
) -> Option<String> {
    match ty {
        Type::I64
        | Type::U8
        | Type::U32
        | Type::U64
        | Type::F32
        | Type::F64
        | Type::Bool
        | Type::Unit
        | Type::Ptr | Type::PtrT(_) | Type::MutPtrT(_) | Type::CStr | Type::CInt | Type::CUInt | Type::CLong | Type::CULong | Type::CShort | Type::CUShort | Type::CChar | Type::CUChar | Type::CSize | Type::CSSize | Type::CFloat | Type::CDouble | Type::CVoid
        | Type::Bytes(_) => None,
        Type::Str => Some("`str` is heap/RC-allocated".to_string()),
        Type::Vec(_) => Some(format!("`{}` is a heap/RC dynamic list", ty.display())),
        Type::Iter(_) => None,
        Type::Chan(_) => Some(format!("`{}` is a heap/RC bounded channel", ty.display())),
        Type::Task(_) => Some(format!("`{}` is an async task handle requiring heap/threads", ty.display())),
        Type::Map(_, _) => Some(format!("`{}` is a heap/RC dynamic map", ty.display())),
        Type::Fn(_, _, _) => Some(format!(
            "`{}` is a heap/RC closure or function value",
            ty.display()
        )),
        Type::DynTrait(_) => Some(format!(
            "`{}` is a heap/RC trait object",
            ty.display()
        )),
        Type::Tensor(elem, _)
        | Type::Secret(elem)
        | Type::Untrusted(elem)
        | Type::Canary(elem)
        | Type::Uncertain(elem)
        | Type::Opt(elem) => type_heap_reason_inner(elem, structs, enums, visited),
        Type::Res(ok, err) => type_heap_reason_inner(ok, structs, enums, visited)
            .or_else(|| type_heap_reason_inner(err, structs, enums, visited)),
        Type::GenericInst(name, args) => {
            for arg in args {
                if let Some(reason) = type_heap_reason_inner(arg, structs, enums, visited) {
                    return Some(format!(
                        "generic type `{}` instantiates heap type ({})",
                        ty.display(),
                        reason
                    ));
                }
            }
            check_named_type_heap(name, structs, enums, visited)
        }
        Type::Named(name) => check_named_type_heap(name, structs, enums, visited),
    }
}

fn check_named_type_heap(
    name: &str,
    structs: &HashMap<String, &StructDecl>,
    enums: &HashMap<String, &EnumDecl>,
    visited: &mut HashSet<String>,
) -> Option<String> {
    if !visited.insert(name.to_string()) {
        // A type met again on its own path holds itself, through a `vec` or a
        // box. Either way the value lives on the heap.
        return Some(format!("`{name}` is a recursive type, stored on the heap"));
    }
    let result = if let Some(s) = structs.get(name) {
        s.fields.iter().find_map(|f| {
            type_heap_reason_inner(&f.ty, structs, enums, visited).map(|r| {
                format!("struct `{}` field `{}` contains heap type ({})", s.name, f.name, r)
            })
        })
    } else if let Some(e) = enums.get(name) {
        e.variants.iter().find_map(|v| {
            v.payload.as_ref().and_then(|p| {
                type_heap_reason_inner(p, structs, enums, visited).map(|r| {
                    format!(
                        "enum `{}` variant `{}` contains heap type ({})",
                        e.name, v.name, r
                    )
                })
            })
        })
    } else {
        None
    };
    visited.remove(name);
    result
}

/// Statically verifies all functions listed in `no_heap_fns` do not allocate
/// heap/RC strings, dynamic lists/maps, closures with heap captures, spawn tasks,
/// or call non-`no_heap` functions.
pub fn check_module_no_heap(
    file: &str,
    module: &Module,
    type_info: &TypeInfo,
    no_heap_fns: &HashSet<String>,
) -> Vec<Diagnostic> {
    let structs: HashMap<String, &StructDecl> = module
        .structs
        .iter()
        .map(|s| (s.name.clone(), s))
        .collect();
    let enums: HashMap<String, &EnumDecl> = module
        .enums
        .iter()
        .map(|e| (e.name.clone(), e))
        .collect();

    let mut ctx = NoHeapChecker {
        file,
        structs: &structs,
        enums: &enums,
        type_info,
        no_heap_fns,
        diags: Vec::new(),
    };

    for f in &module.functions {
        if no_heap_fns.contains(&f.name) {
            ctx.check_fn(f);
        }
    }
    for im in &module.impls {
        for m in &im.methods {
            let qualified = format!("{}::{}", im.target_ty.display(), m.name);
            if no_heap_fns.contains(&qualified) || no_heap_fns.contains(&m.name) {
                ctx.check_fn(m);
            }
        }
    }

    ctx.diags
}

struct NoHeapChecker<'a> {
    file: &'a str,
    structs: &'a HashMap<String, &'a StructDecl>,
    enums: &'a HashMap<String, &'a EnumDecl>,
    type_info: &'a TypeInfo,
    no_heap_fns: &'a HashSet<String>,
    diags: Vec<Diagnostic>,
}

impl<'a> NoHeapChecker<'a> {
    fn emit(&mut self, line: usize, col: usize, message: impl Into<String>, hint: impl Into<String>) {
        self.diags.push(
            Diagnostic::new(E262_NO_HEAP_VIOLATION, self.file, line, col, message)
                .with_patch(hint),
        );
    }

    fn check_fn(&mut self, f: &FnDecl) {
        for p in &f.params {
            if let Some(reason) = type_heap_reason(&p.ty, self.structs, self.enums) {
                self.emit(
                    p.span.line,
                    p.span.col,
                    format!(
                        "#[no_heap] function `{}` parameter `{}` uses heap type `{}` ({})",
                        f.name,
                        p.name,
                        p.ty.display(),
                        reason
                    ),
                    "replace parameter with a stack-only scalar, `bytes[N]`, `tensor[...]`, or stack-only struct",
                );
            }
        }

        if let Some(reason) = type_heap_reason(&f.ret_ty, self.structs, self.enums) {
            self.emit(
                f.span.line,
                f.span.col,
                format!(
                    "#[no_heap] function `{}` returns heap type `{}` ({})",
                    f.name,
                    f.ret_ty.display(),
                    reason
                ),
                "return a stack-only value such as a numeric scalar, `bool`, `unit`, `bytes[N]`, or stack-only struct",
            );
        }

        for stmt in &f.body {
            self.check_stmt(&f.name, stmt);
        }
    }

    fn check_stmt(&mut self, fn_name: &str, stmt: &Stmt) {
        match stmt {
            Stmt::Let {
                name,
                ty,
                value,
                span,
                ..
            } => {
                if let Some(annot) = ty {
                    if let Some(reason) = type_heap_reason(annot, self.structs, self.enums) {
                        self.emit(
                            span.line,
                            span.col,
                            format!(
                                "#[no_heap] function `{}` binding `{}` has heap type `{}` ({})",
                                fn_name,
                                name,
                                annot.display(),
                                reason
                            ),
                            "use a stack-only type (`i64`, `u8`, `u32`, `u64`, `f32`, `f64`, `bool`, `bytes[N]`, or stack-only struct)",
                        );
                    }
                } else if let Some(inferred) = self.type_info.let_types.get(span) {
                    if let Some(reason) = type_heap_reason(inferred, self.structs, self.enums) {
                        self.emit(
                            span.line,
                            span.col,
                            format!(
                                "#[no_heap] function `{}` binding `{}` infers heap type `{}` ({})",
                                fn_name,
                                name,
                                inferred.display(),
                                reason
                            ),
                            "avoid heap/RC values in `#[no_heap]` functions or move this binding to a non-`no_heap` caller",
                        );
                    }
                }
                self.check_expr(fn_name, value);
            }
            Stmt::Assign { value, .. } | Stmt::FieldAssign { value, .. } => {
                self.check_expr(fn_name, value);
            }
            Stmt::IndexAssign { target, value, span, .. } => {
                self.emit(
                    span.line,
                    span.col,
                    format!("#[no_heap] function `{}` assigns to a vec element, which may copy the vec", fn_name),
                    "use a fixed-size `bytes[N]` value or move this write to a non-`no_heap` caller",
                );
                self.check_expr(fn_name, target);
                self.check_expr(fn_name, value);
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.check_expr(fn_name, cond);
                for s in then_body {
                    self.check_stmt(fn_name, s);
                }
                for s in else_body {
                    self.check_stmt(fn_name, s);
                }
            }
            Stmt::While { cond, body, .. } => {
                self.check_expr(fn_name, cond);
                for s in body {
                    self.check_stmt(fn_name, s);
                }
            }
            Stmt::For { iter, body, .. } => {
                self.check_expr(fn_name, iter);
                for s in body {
                    self.check_stmt(fn_name, s);
                }
            }
            Stmt::Match {
                scrutinee, arms, ..
            } => {
                self.check_expr(fn_name, scrutinee);
                for arm in arms {
                    for s in &arm.body {
                        self.check_stmt(fn_name, s);
                    }
                }
            }
            Stmt::Scope { body, .. } => {
                for s in body {
                    self.check_stmt(fn_name, s);
                }
            }
            Stmt::Mock { handlers, body, .. } => {
                for h in handlers {
                    self.check_expr(fn_name, &h.handler);
                }
                for s in body {
                    self.check_stmt(fn_name, s);
                }
            }
            Stmt::Spawn { callee, args, span } => {
                self.emit(
                    span.line,
                    span.col,
                    format!(
                        "#[no_heap] function `{}` cannot `spawn` task `{}` (task frame allocation violates zero-allocation guarantee)",
                        fn_name, callee
                    ),
                    "remove `spawn` from this `#[no_heap]` function or call a synchronous `#[no_heap]` helper directly",
                );
                for arg in args {
                    self.check_expr(fn_name, arg);
                }
            }
            Stmt::Return { value, .. } => {
                if let Some(v) = value {
                    self.check_expr(fn_name, v);
                }
            }
            Stmt::Expr { expr, .. } => {
                self.check_expr(fn_name, expr);
            }
            Stmt::Continue { .. } | Stmt::Break { .. } => {}
        }
    }

    fn check_expr(&mut self, fn_name: &str, expr: &Expr) {
        let span = expr.span;
        match &expr.kind {
            ExprKind::Int(_) | ExprKind::UInt(_) | ExprKind::Float(_) | ExprKind::Bool(_) | ExprKind::Ident(_) | ExprKind::OptNone => {}
            ExprKind::Cast { expr: inner, .. } => self.check_expr(fn_name, inner),
            ExprKind::Spawn(inner) | ExprKind::Await(inner) => {
                self.emit(
                    span.line,
                    span.col,
                    format!(
                        "#[no_heap] function `{}` cannot use async 'spawn'/'await'",
                        fn_name
                    ),
                    "move async task spawning/awaiting outside `#[no_heap]`",
                );
                self.check_expr(fn_name, inner);
            }
            ExprKind::Str(_) => {
                self.emit(
                    span.line,
                    span.col,
                    format!(
                        "#[no_heap] function `{}` allocates heap/RC string literal",
                        fn_name
                    ),
                    "use fixed-size `bytes[N]`, integer status codes, or handle strings outside `#[no_heap]`",
                );
            }
            ExprKind::FStr(parts) => {
                let has_expr = parts.iter().any(|p| matches!(p, FStrPart::Expr(_)));
                if has_expr {
                    self.emit(
                        span.line,
                        span.col,
                        format!(
                            "#[no_heap] function `{}` allocates heap/RC interpolated f-string",
                            fn_name
                        ),
                        "use fixed-size `bytes[N]`, integer status codes, or handle f-strings outside `#[no_heap]`",
                    );
                }
                for part in parts {
                    if let FStrPart::Expr(e) = part {
                        self.check_expr(fn_name, e);
                    }
                }
            }
            ExprKind::VecLit { .. } => {
                self.emit(
                    span.line,
                    span.col,
                    format!(
                        "#[no_heap] function `{}` allocates dynamic `vec[...]` on the heap",
                        fn_name
                    ),
                    "replace `vec[T]` with fixed-size `bytes[N]`, `tensor[T, ...]`, or stack-allocated struct fields",
                );
            }
            ExprKind::MapLit { key_ty, val_ty } => {
                self.emit(
                    span.line,
                    span.col,
                    format!(
                        "#[no_heap] function `{}` allocates dynamic `map[{}, {}]` on the heap",
                        fn_name,
                        key_ty.display(),
                        val_ty.display()
                    ),
                    "replace `map[K, V]` with a fixed-size stack lookup, enum match, or precomputed table",
                );
            }
            ExprKind::Closure {
                params,
                ret_ty,
                body,
                ..
            } => {
                if let Some(captures) = self.type_info.closure_captures.get(&span) {
                    if !captures.is_empty() {
                        let cap_desc: Vec<String> = captures
                            .iter()
                            .map(|c| {
                                if type_heap_reason(&c.ty, self.structs, self.enums).is_some() {
                                    format!("{}: {} (heap)", c.name, c.ty.display())
                                } else {
                                    format!("{}: {}", c.name, c.ty.display())
                                }
                            })
                            .collect();
                        self.emit(
                            span.line,
                            span.col,
                            format!(
                                "#[no_heap] function `{}` creates closure with heap-allocated capture environment [{}]",
                                fn_name,
                                cap_desc.join(", ")
                            ),
                            "inline the closure body or pass captured values explicitly as `#[no_heap]` function parameters",
                        );
                    }
                }
                for p in params {
                    if let Some(reason) = type_heap_reason(&p.ty, self.structs, self.enums) {
                        self.emit(
                            p.span.line,
                            p.span.col,
                            format!(
                                "#[no_heap] function `{}` closure parameter `{}` uses heap type `{}` ({})",
                                fn_name,
                                p.name,
                                p.ty.display(),
                                reason
                            ),
                            "use stack-only parameter types in closures inside `#[no_heap]` functions",
                        );
                    }
                }
                if let Some(reason) = type_heap_reason(ret_ty, self.structs, self.enums) {
                    self.emit(
                        span.line,
                        span.col,
                        format!(
                            "#[no_heap] function `{}` closure returns heap type `{}` ({})",
                            fn_name,
                            ret_ty.display(),
                            reason
                        ),
                        "return a stack-only type from closures inside `#[no_heap]` functions",
                    );
                }
                for s in body {
                    self.check_stmt(fn_name, s);
                }
            }
            ExprKind::Call { callee, args } => {
                if !self.no_heap_fns.contains(callee) {
                    let hint = if is_known_heap_builtin(callee) {
                        format!(
                            "builtin `{}` allocates heap/RC memory; remove this call or move it outside `#[no_heap]`",
                            callee
                        )
                    } else {
                        format!(
                            "mark `{}` with `#[no_heap]` (if it performs no allocation) or move the call outside `{}`",
                            callee, fn_name
                        )
                    };
                    self.emit(
                        span.line,
                        span.col,
                        format!(
                            "#[no_heap] function `{}` calls non-`no_heap` function `{}`",
                            fn_name, callee
                        ),
                        hint,
                    );
                }
                for arg in args {
                    self.check_expr(fn_name, arg);
                }
            }
            ExprKind::MethodCall {
                receiver,
                method,
                args,
            } => {
                let resolved = self
                    .type_info
                    .resolved_methods
                    .get(&(method.clone(), span));
                let allowed = match resolved {
                    Some(full) => self.no_heap_fns.contains(full) || self.no_heap_fns.contains(method),
                    None => self.no_heap_fns.contains(method),
                };
                if !allowed {
                    let display_name = resolved.map(String::as_str).unwrap_or(method.as_str());
                    self.emit(
                        span.line,
                        span.col,
                        format!(
                            "#[no_heap] function `{}` calls non-`no_heap` method `{}`",
                            fn_name, display_name
                        ),
                        format!(
                            "mark method `{}` with `#[no_heap]` or remove the method call from `{}`",
                            display_name, fn_name
                        ),
                    );
                }
                self.check_expr(fn_name, receiver);
                for arg in args {
                    self.check_expr(fn_name, arg);
                }
            }
            ExprKind::Unary { expr: inner, .. }
            | ExprKind::FieldAccess { object: inner, .. }
            | ExprKind::OptSome(inner)
            | ExprKind::ResOk(inner)
            | ExprKind::ResErr(inner)
            | ExprKind::Try(inner) => {
                self.check_expr(fn_name, inner);
            }
            ExprKind::Binary { left, right, .. }
            | ExprKind::Range { start: left, end: right, .. } => {
                self.check_expr(fn_name, left);
                self.check_expr(fn_name, right);
            }
            ExprKind::Index { object, index } => {
                self.check_expr(fn_name, object);
                self.check_expr(fn_name, index);
            }
            ExprKind::StructLit { fields, .. } => {
                for (_, fexpr) in fields {
                    self.check_expr(fn_name, fexpr);
                }
            }
            ExprKind::EnumLit { payload, .. } => {
                if let Some(p) = payload {
                    self.check_expr(fn_name, p);
                }
            }
            ExprKind::If {
                cond,
                then_expr,
                else_expr,
            } => {
                self.check_expr(fn_name, cond);
                self.check_expr(fn_name, then_expr);
                self.check_expr(fn_name, else_expr);
            }
            ExprKind::MatchExpr { scrutinee, arms } => {
                self.check_expr(fn_name, scrutinee);
                for arm in arms {
                    self.check_expr(fn_name, &arm.expr);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{BinOp, FieldDecl, Param, Span};
    use crate::checker::CaptureInfo;

    fn sp(line: usize, col: usize) -> Span {
        Span {
            file_id: 1,
            line,
            col,
        }
    }

    fn empty_module(structs: Vec<StructDecl>, functions: Vec<FnDecl>) -> Module {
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

    fn make_fn(name: &str, params: Vec<Param>, ret_ty: Type, body: Vec<Stmt>) -> FnDecl {
        FnDecl {
            is_pub: true,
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
            params,
            ret_ty,
            uses: Vec::new(),
            pre: Vec::new(),
            post: Vec::new(),
            body,
            span: sp(1, 1),
        }
    }

    #[test]
    fn accepts_stack_only_numeric_and_linear_struct_functions() {
        let linear_token = StructDecl {
            is_pub: true,
            is_repr_c: false,
            is_linear: true,
            name: "Token".to_string(),
            type_params: Vec::new(),
            type_param_bounds: Vec::new(),
            derives: Vec::new(),
            fields: vec![
                FieldDecl {
                    name: "id".to_string(),
                    ty: Type::U64,
                    span: sp(1, 10),
                },
                FieldDecl {
                    name: "tag".to_string(),
                    ty: Type::Bytes(16),
                    span: sp(2, 10),
                },
            ],
            span: sp(1, 1),
        };

        let helper = make_fn(
            "add_i64",
            vec![
                Param { name: "a".into(), ty: Type::I64, span: sp(5, 10) },
                Param { name: "b".into(), ty: Type::I64, span: sp(5, 20) },
            ],
            Type::I64,
            vec![Stmt::Return {
                value: Some(Expr {
                    kind: ExprKind::Binary {
                        op: BinOp::Add,
                        left: Box::new(Expr { kind: ExprKind::Ident("a".into()), span: sp(6, 12) }),
                        right: Box::new(Expr { kind: ExprKind::Ident("b".into()), span: sp(6, 16) }),
                    },
                    span: sp(6, 12),
                }),
                span: sp(6, 5),
            }],
        );

        let caller = make_fn(
            "compute",
            vec![Param {
                name: "tok".into(),
                ty: Type::Named("Token".into()),
                span: sp(9, 10),
            }],
            Type::I64,
            vec![Stmt::Return {
                value: Some(Expr {
                    kind: ExprKind::Call {
                        callee: "add_i64".into(),
                        args: vec![
                            Expr { kind: ExprKind::Int(20), span: sp(10, 20) },
                            Expr { kind: ExprKind::Int(22), span: sp(10, 24) },
                        ],
                    },
                    span: sp(10, 12),
                }),
                span: sp(10, 5),
            }],
        );

        let module = empty_module(vec![linear_token], vec![helper, caller]);
        let mut no_heap = HashSet::new();
        no_heap.insert("add_i64".to_string());
        no_heap.insert("compute".to_string());

        let diags = check_module_no_heap("test.isr", &module, &TypeInfo::default(), &no_heap);
        assert!(diags.is_empty(), "expected no diagnostics, got {:?}", diags);
    }

    #[test]
    fn rejects_string_literal_and_heap_param() {
        let f = make_fn(
            "bad_str",
            vec![Param {
                name: "s".into(),
                ty: Type::Str,
                span: sp(2, 12),
            }],
            Type::Str,
            vec![Stmt::Return {
                value: Some(Expr {
                    kind: ExprKind::Str("alloc".into()),
                    span: sp(3, 12),
                }),
                span: sp(3, 5),
            }],
        );

        let module = empty_module(vec![], vec![f]);
        let mut no_heap = HashSet::new();
        no_heap.insert("bad_str".to_string());

        let diags = check_module_no_heap("test.isr", &module, &TypeInfo::default(), &no_heap);
        assert_eq!(diags.len(), 3);
        for d in &diags {
            assert_eq!(d.code, E262_NO_HEAP_VIOLATION);
            assert!(d.suggested_patch.is_some());
        }
    }

    #[test]
    fn rejects_vec_and_map_allocations() {
        let f = make_fn(
            "bad_collections",
            vec![],
            Type::Unit,
            vec![
                Stmt::Let {
                    mutable: false,
                    name: "xs".into(),
                    ty: Some(Type::Vec(Box::new(Type::I64))),
                    value: Expr {
                        kind: ExprKind::VecLit {
                            elem_ty: Some(Type::I64),
                            elems: vec![Expr { kind: ExprKind::Int(1), span: sp(3, 20) }],
                        },
                        span: sp(3, 15),
                    },
                    span: sp(3, 5),
                },
                Stmt::Let {
                    mutable: false,
                    name: "m".into(),
                    ty: None,
                    value: Expr {
                        kind: ExprKind::MapLit {
                            key_ty: Type::I64,
                            val_ty: Type::I64,
                        },
                        span: sp(4, 13),
                    },
                    span: sp(4, 5),
                },
            ],
        );

        let module = empty_module(vec![], vec![f]);
        let mut no_heap = HashSet::new();
        no_heap.insert("bad_collections".to_string());

        let diags = check_module_no_heap("test.isr", &module, &TypeInfo::default(), &no_heap);
        assert_eq!(diags.len(), 3, "got {:?}", diags);
        assert!(diags.iter().all(|d| d.code == E262_NO_HEAP_VIOLATION));
    }

    #[test]
    fn rejects_closure_with_heap_capture() {
        let closure_span = sp(5, 13);
        let f = make_fn(
            "bad_closure",
            vec![],
            Type::I64,
            vec![Stmt::Let {
                mutable: false,
                name: "cl".into(),
                ty: None,
                value: Expr {
                    kind: ExprKind::Closure {
                        params: vec![Param {
                            name: "x".into(),
                            ty: Type::I64,
                            span: sp(5, 16),
                        }],
                        ret_ty: Type::I64,
                        uses: Vec::new(),
                        body: vec![],
                    },
                    span: closure_span,
                },
                span: sp(5, 5),
            }],
        );

        let mut type_info = TypeInfo::default();
        type_info.closure_captures.insert(
            closure_span,
            vec![CaptureInfo {
                name: "buf".to_string(),
                ty: Type::Vec(Box::new(Type::U8)),
            }],
        );

        let module = empty_module(vec![], vec![f]);
        let mut no_heap = HashSet::new();
        no_heap.insert("bad_closure".to_string());

        let diags = check_module_no_heap("test.isr", &module, &type_info, &no_heap);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, E262_NO_HEAP_VIOLATION);
        assert!(diags[0].message.contains("buf"));
        assert!(diags[0].message.contains("capture"));
    }

    #[test]
    fn rejects_call_to_non_no_heap_function_and_builtin() {
        let other = make_fn("helper_alloc", vec![], Type::Unit, vec![]);
        let caller = make_fn(
            "caller",
            vec![],
            Type::Unit,
            vec![
                Stmt::Expr {
                    expr: Expr {
                        kind: ExprKind::Call {
                            callee: "helper_alloc".into(),
                            args: vec![],
                        },
                        span: sp(4, 5),
                    },
                    span: sp(4, 5),
                },
                Stmt::Expr {
                    expr: Expr {
                        kind: ExprKind::Call {
                            callee: "str_format_i64".into(),
                            args: vec![],
                        },
                        span: sp(5, 5),
                    },
                    span: sp(5, 5),
                },
            ],
        );

        let module = empty_module(vec![], vec![other, caller]);
        let mut no_heap = HashSet::new();
        no_heap.insert("caller".to_string());

        let diags = check_module_no_heap("test.isr", &module, &TypeInfo::default(), &no_heap);
        assert_eq!(diags.len(), 2);
        assert!(diags[0].message.contains("helper_alloc"));
        assert!(diags[1].message.contains("str_format_i64"));
        assert!(diags[1].suggested_patch.as_deref().unwrap().contains("builtin"));
    }

    #[test]
    fn rejects_linear_struct_containing_heap_field() {
        let bad_struct = StructDecl {
            is_pub: true,
            is_repr_c: false,
            is_linear: true,
            name: "Packet".to_string(),
            type_params: Vec::new(),
            type_param_bounds: Vec::new(),
            derives: Vec::new(),
            fields: vec![FieldDecl {
                name: "payload".to_string(),
                ty: Type::Str,
                span: sp(2, 5),
            }],
            span: sp(1, 1),
        };
        let f = make_fn(
            "consume_packet",
            vec![Param {
                name: "p".into(),
                ty: Type::Named("Packet".into()),
                span: sp(5, 19),
            }],
            Type::Unit,
            vec![],
        );

        let module = empty_module(vec![bad_struct], vec![f]);
        let mut no_heap = HashSet::new();
        no_heap.insert("consume_packet".to_string());

        let diags = check_module_no_heap("test.isr", &module, &TypeInfo::default(), &no_heap);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, E262_NO_HEAP_VIOLATION);
        assert!(diags[0].message.contains("Packet"));
    }

    #[test]
    fn rejects_spawn_inside_no_heap_fn() {
        let f = make_fn(
            "no_spawn",
            vec![],
            Type::Unit,
            vec![Stmt::Spawn {
                callee: "worker".into(),
                args: vec![],
                span: sp(3, 5),
            }],
        );
        let module = empty_module(vec![], vec![f]);
        let mut no_heap = HashSet::new();
        no_heap.insert("no_spawn".to_string());

        let diags = check_module_no_heap("test.isr", &module, &TypeInfo::default(), &no_heap);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, E262_NO_HEAP_VIOLATION);
        assert!(diags[0].message.contains("spawn"));
    }

    #[test]
    fn attr_helper_accepts_expected_spellings() {
        assert!(is_no_heap_attr("no_heap"));
        assert!(is_no_heap_attr("#[no_heap]"));
        assert!(is_no_heap_attr("@no_heap"));
        assert!(!is_no_heap_attr("inline"));
    }

    fn check_source_e2e(src: &str) -> Vec<Diagnostic> {
        let tokens = crate::lexer::tokenize("e2e.isr", src).expect("lex failed");
        let module = crate::parser::parse_module("e2e.isr", &tokens).expect("parse failed");
        crate::checker::check_module("e2e.isr", &module).diags
    }

    #[test]
    fn e2e_accepts_stack_only_no_heap_fns_both_spellings() {
        let src = r#"
mod e2e

#[no_heap]
fn add_pure(a: i64, b: i64) -> i64 {
    return a + b;
}

@no_heap
pub fn compute(x: i64) -> i64 {
    return add_pure(x, 42);
}
"#;
        let diags = check_source_e2e(src);
        assert!(
            diags.is_empty(),
            "expected no diagnostics for valid #[no_heap]/@no_heap code, got {:?}",
            diags
        );
    }

    #[test]
    fn e2e_rejects_heap_allocations_in_hash_and_at_no_heap_fns() {
        let src = r#"
mod e2e

fn normal_helper() -> i64 {
    return 1;
}

#[no_heap]
fn bad_hash() -> str {
    return "heap";
}

@no_heap
fn bad_at() -> i64 {
    return normal_helper();
}
"#;
        let diags = check_source_e2e(src);
        let nh_diags: Vec<_> = diags
            .iter()
            .filter(|d| d.code == E262_NO_HEAP_VIOLATION)
            .collect();
        assert!(
            nh_diags.len() >= 3,
            "expected >=3 E262_NO_HEAP_VIOLATION diagnostics (ret str, str lit, call non-no_heap), got {:?}",
            diags
        );
    }
}
