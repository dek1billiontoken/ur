#![allow(dead_code)]

use crate::typegraph::TypeGraph;
use crate::ast::{
    BinOp, Expr, ExprKind, FStrPart, FnDecl, Module, Pattern, Stmt, Type, UnaryOp,
};
use crate::checker::TypeInfo;
use crate::diag::json_escape;
use crate::range_opt::{self, RangePlan};
use std::cell::RefCell;

thread_local! {
    static ACTIVE_RANGE_PLAN: RefCell<Option<RangePlan>> = const { RefCell::new(None) };
}

struct RangePlanGuard;
impl Drop for RangePlanGuard {
    fn drop(&mut self) {
        ACTIVE_RANGE_PLAN.with(|cell| {
            *cell.borrow_mut() = None;
        });
    }
}

fn can_elide_ovf(span: crate::ast::Span) -> bool {
    ACTIVE_RANGE_PLAN.with(|cell| {
        cell.borrow()
            .as_ref()
            .map_or(false, |p| p.can_elide_overflow(span))
    })
}

fn can_elide_bnd(span: crate::ast::Span) -> bool {
    ACTIVE_RANGE_PLAN.with(|cell| {
        cell.borrow()
            .as_ref()
            .map_or(false, |p| p.can_elide_bounds(span))
    })
}

/// Isurus Dev IR schema version emitted by this module.
pub const YDIR_VERSION: u32 = 1;

/// Exit status defined by the Cranelift backend spec for unsupported IR constructs,
/// signaling core `isurus` to fall back to the C99 backend.
pub const UNSUPPORTED_EXIT_CODE: i32 = 75;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YdirError {
    /// Static policy requires falling back to C99 (extern fn, `uses [FFI]`,
    /// `secret[T]`, or `canary[T]`).
    C99Fallback(String),
    /// AST construct is outside YDIR v1 lowering coverage.
    Unsupported(String),
}

impl std::fmt::Display for YdirError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            YdirError::C99Fallback(reason) => write!(f, "c99 fallback required: {}", reason),
            YdirError::Unsupported(what) => write!(f, "unsupported in YDIR v1: {}", what),
        }
    }
}

/// Static fallback scanner required by the Cranelift backend spec.
///
/// Returns `Some(reason)` when `module` must be compiled by the C99 backend
/// (a recursive type, `is_extern`, `uses [FFI]`, `Type::Secret`, or `Type::Canary`).
pub fn needs_c99_fallback(module: &Module) -> Option<String> {
    if let Some(name) = TypeGraph::new(module).first_recursive() {
        return Some(format!("recursive type '{name}'"));
    }
    for s in &module.structs {
        for field in &s.fields {
            if let Some(kind) = type_fallback_reason(&field.ty) {
                return Some(format!("struct '{}' field '{}' uses {}", s.name, field.name, kind));
            }
        }
    }
    for e in &module.enums {
        for v in &e.variants {
            if let Some(payload) = &v.payload {
                if let Some(kind) = type_fallback_reason(payload) {
                    return Some(format!(
                        "enum '{}' variant '{}' uses {}",
                        e.name, v.name, kind
                    ));
                }
            }
        }
    }
    for tr in &module.traits {
        for m in &tr.methods {
            if let Some(reason) = fn_fallback_reason(m) {
                return Some(reason);
            }
        }
    }
    for im in &module.impls {
        if let Some(kind) = type_fallback_reason(&im.target_ty) {
            return Some(format!("impl '{}' target uses {}", im.trait_name, kind));
        }
        for m in &im.methods {
            if let Some(reason) = fn_fallback_reason(m) {
                return Some(reason);
            }
        }
    }
    for f in &module.functions {
        if let Some(reason) = fn_fallback_reason(f) {
            return Some(reason);
        }
    }
    None
}

fn fn_fallback_reason(f: &FnDecl) -> Option<String> {
    if f.is_extern {
        return Some(format!("extern fn '{}'", f.name));
    }
    if uses_ffi(&f.uses) {
        return Some(format!("fn '{}' uses [FFI]", f.name));
    }
    for p in &f.params {
        if let Some(kind) = type_fallback_reason(&p.ty) {
            return Some(format!("fn '{}' param '{}' uses {}", f.name, p.name, kind));
        }
    }
    if let Some(kind) = type_fallback_reason(&f.ret_ty) {
        return Some(format!("fn '{}' return type uses {}", f.name, kind));
    }
    for pre in &f.pre {
        if let Some(reason) = expr_fallback_reason(&pre.expr) {
            return Some(format!("fn '{}' pre contract {}", f.name, reason));
        }
    }
    for post in &f.post {
        if let Some(reason) = expr_fallback_reason(&post.expr) {
            return Some(format!("fn '{}' post contract {}", f.name, reason));
        }
    }
    for stmt in &f.body {
        if let Some(reason) = stmt_fallback_reason(stmt) {
            return Some(format!("fn '{}' {}", f.name, reason));
        }
    }
    None
}

fn uses_ffi(uses: &[String]) -> bool {
    uses.iter().any(|cap| cap == "FFI" || cap.starts_with("FFI("))
}

fn type_fallback_reason(ty: &Type) -> Option<&'static str> {
    match ty {
        Type::PtrT(_) | Type::MutPtrT(_) | Type::CStr | Type::CInt | Type::CUInt | Type::CLong | Type::CULong | Type::CShort | Type::CUShort | Type::CChar | Type::CUChar | Type::CSize | Type::CSSize | Type::CFloat | Type::CDouble | Type::CVoid => Some("C FFI type"),
        Type::Secret(_) => Some("secret[T]"),
        Type::Canary(_) => Some("canary[T]"),
        Type::Untrusted(inner)
        | Type::Uncertain(inner)
        | Type::Opt(inner)
        | Type::Vec(inner)
        | Type::Iter(inner)
        | Type::Chan(inner)
        | Type::Task(inner)
        | Type::Tensor(inner, _) => type_fallback_reason(inner),
        Type::Res(ok, err) => type_fallback_reason(ok).or_else(|| type_fallback_reason(err)),
        Type::Map(k, v) => type_fallback_reason(k).or_else(|| type_fallback_reason(v)),
        Type::GenericInst(_, args) => args.iter().find_map(type_fallback_reason),
        Type::Fn(params, ret, uses) => {
            if uses_ffi(uses) {
                return Some("uses [FFI]");
            }
            for p in params {
                if let Some(kind) = type_fallback_reason(p) {
                    return Some(kind);
                }
            }
            type_fallback_reason(ret)
        }
        Type::I64
        | Type::U8
        | Type::U32
        | Type::U64
        | Type::F32
        | Type::F64
        | Type::Bool
        | Type::Str
        | Type::Unit
        | Type::Ptr
        | Type::Bytes(_)
        | Type::Named(_) => None,
        Type::DynTrait(_) => Some("dyn Trait"),
    }
}

fn stmt_fallback_reason(stmt: &Stmt) -> Option<String> {
    match stmt {
        Stmt::Let { ty, value, .. } => {
            if let Some(t) = ty {
                if let Some(kind) = type_fallback_reason(t) {
                    return Some(format!("let binding uses {}", kind));
                }
            }
            expr_fallback_reason(value)
        }
        Stmt::Assign { value, .. } | Stmt::FieldAssign { value, .. } => expr_fallback_reason(value),
        Stmt::IndexAssign { .. } => Some("vec element assignment".to_string()),
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => expr_fallback_reason(cond)
            .or_else(|| then_body.iter().find_map(stmt_fallback_reason))
            .or_else(|| else_body.iter().find_map(stmt_fallback_reason)),
        Stmt::While { cond, body, .. } => {
            expr_fallback_reason(cond).or_else(|| body.iter().find_map(stmt_fallback_reason))
        }
        Stmt::For { iter, body, .. } => {
            expr_fallback_reason(iter).or_else(|| body.iter().find_map(stmt_fallback_reason))
        }
        Stmt::Match {
            scrutinee, arms, ..
        } => expr_fallback_reason(scrutinee).or_else(|| {
            arms.iter()
                .find_map(|arm| arm.body.iter().find_map(stmt_fallback_reason))
        }),
        Stmt::Scope { body, .. } => body.iter().find_map(stmt_fallback_reason),
        Stmt::Mock { .. } => Some("mock block".to_string()),
        Stmt::Spawn { args, .. } => args.iter().find_map(expr_fallback_reason),
        Stmt::Return { value, .. } => value.as_ref().and_then(expr_fallback_reason),
        Stmt::Continue { .. } | Stmt::Break { .. } => None,
        Stmt::Expr { expr, .. } => expr_fallback_reason(expr),
    }
}

fn expr_fallback_reason(expr: &Expr) -> Option<String> {
    match &expr.kind {
        ExprKind::Int(_)
        | ExprKind::UInt(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Str(_)
        | ExprKind::Ident(_)
        | ExprKind::OptNone => None,
        ExprKind::FStr(parts) => parts.iter().find_map(|p| match p {
            FStrPart::Literal(_) => None,
            FStrPart::Expr(e) => expr_fallback_reason(e),
        }),
        ExprKind::Cast { expr, .. }
        | ExprKind::Unary { expr, .. }
        | ExprKind::FieldAccess { object: expr, .. }
        | ExprKind::OptSome(expr)
        | ExprKind::ResOk(expr)
        | ExprKind::ResErr(expr)
        | ExprKind::Try(expr)
        | ExprKind::Spawn(expr)
        | ExprKind::Await(expr) => expr_fallback_reason(expr),
        ExprKind::Binary { left, right, .. } => {
            expr_fallback_reason(left).or_else(|| expr_fallback_reason(right))
        }
        ExprKind::Call { args, .. } => args.iter().find_map(expr_fallback_reason),
        ExprKind::StructLit { fields, .. } => fields.iter().find_map(|(_, v)| expr_fallback_reason(v)),
        ExprKind::EnumLit { payload, .. } => payload.as_deref().and_then(expr_fallback_reason),
        ExprKind::MethodCall { method, .. } if matches!(method.as_str(), "swap" | "sort" | "sort_by" | "insert" | "remove" | "[..]") => {
            Some(format!("method '{}'", method))
        }
        ExprKind::MethodCall { receiver, args, .. } => {
            expr_fallback_reason(receiver).or_else(|| args.iter().find_map(expr_fallback_reason))
        }
        ExprKind::Index { object, index } => {
            expr_fallback_reason(object).or_else(|| expr_fallback_reason(index))
        }
        ExprKind::VecLit { elem_ty, elems } => {
            if let Some(t) = elem_ty {
                if let Some(kind) = type_fallback_reason(t) {
                    return Some(format!("vec literal uses {}", kind));
                }
            }
            elems.iter().find_map(expr_fallback_reason)
        }
        ExprKind::MapLit { key_ty, val_ty } => type_fallback_reason(key_ty)
            .or_else(|| type_fallback_reason(val_ty))
            .map(|kind| format!("map literal uses {}", kind)),
        ExprKind::Range { start, end, .. } => {
            expr_fallback_reason(start).or_else(|| expr_fallback_reason(end))
        }
        ExprKind::If { .. } => Some("if expression".to_string()),
        ExprKind::MatchExpr { scrutinee, arms } => expr_fallback_reason(scrutinee)
            .or_else(|| arms.iter().find_map(|a| expr_fallback_reason(&a.expr))),
        ExprKind::Closure {
            params,
            ret_ty,
            uses,
            body,
        } => {
            if uses_ffi(uses) {
                return Some("closure uses [FFI]".to_string());
            }
            for p in params {
                if let Some(kind) = type_fallback_reason(&p.ty) {
                    return Some(format!("closure param '{}' uses {}", p.name, kind));
                }
            }
            if let Some(kind) = type_fallback_reason(ret_ty) {
                return Some(format!("closure return type uses {}", kind));
            }
            body.iter().find_map(stmt_fallback_reason)
        }
    }
}

/// Emit Isurus Dev IR v1 JSON for a checked, monomorphized module.
pub fn emit_ydir_json(module: &Module, type_info: &TypeInfo) -> Result<String, YdirError> {
    if let Some(reason) = needs_c99_fallback(module) {
        return Err(YdirError::C99Fallback(reason));
    }
    if !module.traits.is_empty() {
        return Err(YdirError::Unsupported("trait declarations".to_string()));
    }
    if !module.impls.is_empty() {
        return Err(YdirError::Unsupported("impl declarations".to_string()));
    }

    let mut structs_json = Vec::with_capacity(module.structs.len());
    for s in &module.structs {
        let mut fields_json = Vec::with_capacity(s.fields.len());
        for field in &s.fields {
            let ty = ydir_type_name(&field.ty)?;
            fields_json.push(format!(
                "{{\"name\":\"{}\",\"ty\":\"{}\"}}",
                json_escape(&field.name),
                json_escape(&ty)
            ));
        }
        structs_json.push(format!(
            "{{\"name\":\"{}\",\"fields\":[{}]}}",
            json_escape(&s.name),
            fields_json.join(",")
        ));
    }
    let mut enums_json = Vec::with_capacity(module.enums.len());
    for e in &module.enums {
        let mut variants_json = Vec::with_capacity(e.variants.len());
        for (tag, v) in e.variants.iter().enumerate() {
            let payload_json = match &v.payload {
                Some(payload) => format!("\"{}\"", json_escape(&ydir_type_name(payload)?)),
                None => "null".to_string(),
            };
            variants_json.push(format!(
                "{{\"name\":\"{}\",\"tag\":{},\"payload_ty\":{}}}",
                json_escape(&v.name),
                tag,
                payload_json
            ));
        }
        enums_json.push(format!(
            "{{\"name\":\"{}\",\"variants\":[{}]}}",
            json_escape(&e.name),
            variants_json.join(",")
        ));
    }

    let _guard = RangePlanGuard;
    ACTIVE_RANGE_PLAN.with(|cell| {
        *cell.borrow_mut() = Some(range_opt::analyze_module(module));
    });

    let mut fns_json = Vec::with_capacity(module.functions.len());
    for f in &module.functions {
        fns_json.push(emit_fn(f, type_info)?);
    }

    Ok(format!(
        "{{\"ydir_version\":{},\"module\":\"{}\",\"functions\":[{}],\"structs\":[{}],\"enums\":[{}]}}",
        YDIR_VERSION,
        json_escape(&module.name),
        fns_json.join(","),
        structs_json.join(","),
        enums_json.join(",")
    ))
}

fn emit_fn(f: &FnDecl, type_info: &TypeInfo) -> Result<String, YdirError> {
    if !f.pre.is_empty() || !f.post.is_empty() {
        return Err(YdirError::Unsupported(format!(
            "pre/post contracts on fn '{}'",
            f.name
        )));
    }
    if !f.type_params.is_empty() {
        return Err(YdirError::Unsupported(format!(
            "unmonomorphized generic fn '{}'",
            f.name
        )));
    }
    let mut params = Vec::with_capacity(f.params.len());
    for p in &f.params {
        let ty = ydir_type_name(&p.ty)?;
        params.push(format!(
            "{{\"name\":\"{}\",\"ty\":\"{}\"}}",
            json_escape(&p.name),
            json_escape(&ty)
        ));
    }
    let ret_ty = ydir_type_name(&f.ret_ty)?;
    let uses: Vec<String> = f
        .uses
        .iter()
        .map(|u| format!("\"{}\"", json_escape(u)))
        .collect();

    let mut body = Vec::with_capacity(f.body.len());
    for stmt in &f.body {
        body.push(emit_stmt(stmt, type_info)?);
    }

    Ok(format!(
        "{{\"name\":\"{}\",\"is_pub\":{},\"params\":[{}],\"ret_ty\":\"{}\",\"uses\":[{}],\"body\":[{}]}}",
        json_escape(&f.name),
        f.is_pub,
        params.join(","),
        json_escape(&ret_ty),
        uses.join(","),
        body.join(",")
    ))
}

fn ydir_type_name(ty: &Type) -> Result<String, YdirError> {
    match ty {
        Type::I64 => Ok("i64".to_string()),
        Type::U8 => Ok("u8".to_string()),
        Type::U32 => Ok("u32".to_string()),
        Type::U64 => Ok("u64".to_string()),
        Type::F32 => Ok("f32".to_string()),
        Type::F64 => Ok("f64".to_string()),
        Type::Bool => Ok("bool".to_string()),
        Type::Str => Ok("str".to_string()),
        Type::Unit => Ok("unit".to_string()),
        Type::Ptr => Ok("ptr".to_string()),
        Type::Named(name) => Ok(name.clone()),
        Type::Vec(inner) => Ok(format!("vec[{}]", ydir_type_name(inner)?)),
        Type::Chan(inner) => Ok(format!("chan[{}]", ydir_type_name(inner)?)),
        Type::Map(k, v) => Ok(format!("map[{},{}]", ydir_type_name(k)?, ydir_type_name(v)?)),
        Type::Opt(inner) => Ok(format!("opt[{}]", ydir_type_name(inner)?)),
        Type::Res(ok, err) => Ok(format!("res[{},{}]", ydir_type_name(ok)?, ydir_type_name(err)?)),
        Type::Secret(_) => Err(YdirError::C99Fallback("secret[T]".to_string())),
        Type::Canary(_) => Err(YdirError::C99Fallback("canary[T]".to_string())),
        other => Err(YdirError::Unsupported(format!("type {}", other.display()))),
    }
}

fn emit_pattern(pat: &Pattern) -> String {
    match pat {
        Pattern::EnumVariant {
            enum_name,
            variant,
            binding,
            ..
        } => {
            let bind_json = match binding {
                Some(b) => format!("\"{}\"", json_escape(b)),
                None => "null".to_string(),
            };
            format!(
                "{{\"pat\":\"enum_variant\",\"enum_name\":\"{}\",\"variant\":\"{}\",\"binding\":{}}}",
                json_escape(enum_name),
                json_escape(variant),
                bind_json
            )
        }
        Pattern::OptSome(binding) => {
            let bind_json = match binding {
                Some(b) => format!("\"{}\"", json_escape(b)),
                None => "null".to_string(),
            };
            format!("{{\"pat\":\"opt_some\",\"binding\":{}}}", bind_json)
        }
        Pattern::OptNone => "{\"pat\":\"opt_none\"}".to_string(),
        Pattern::ResOk(binding) => {
            let bind_json = match binding {
                Some(b) => format!("\"{}\"", json_escape(b)),
                None => "null".to_string(),
            };
            format!("{{\"pat\":\"res_ok\",\"binding\":{}}}", bind_json)
        }
        Pattern::ResErr(binding) => {
            let bind_json = match binding {
                Some(b) => format!("\"{}\"", json_escape(b)),
                None => "null".to_string(),
            };
            format!("{{\"pat\":\"res_err\",\"binding\":{}}}", bind_json)
        }
        Pattern::Int(n) => format!("{{\"pat\":\"int\",\"value\":{}}}", n),
        Pattern::Str(s) => format!("{{\"pat\":\"str\",\"value\":\"{}\"}}", json_escape(s)),
        Pattern::Bind(b) => format!("{{\"pat\":\"bind\",\"name\":\"{}\"}}", json_escape(b)),
        Pattern::OptSomeNested(inner) => format!("{{\"pat\":\"opt_some_nested\",\"inner\":{}}}", emit_pattern(inner)),
        Pattern::ResOkNested(inner) => format!("{{\"pat\":\"res_ok_nested\",\"inner\":{}}}", emit_pattern(inner)),
        Pattern::ResErrNested(inner) => format!("{{\"pat\":\"res_err_nested\",\"inner\":{}}}", emit_pattern(inner)),
        Pattern::EnumVariantNested { enum_name, variant, inner, .. } => format!(
            "{{\"pat\":\"enum_variant_nested\",\"enum_name\":\"{}\",\"variant\":\"{}\",\"inner\":{}}}",
            json_escape(enum_name),
            json_escape(variant),
            emit_pattern(inner)
        ),
        Pattern::Struct { name, fields } => {
            let fs: Vec<String> = fields
                .iter()
                .map(|(fn_, fp)| format!("{{\"field\":\"{}\",\"pat\":{}}}", json_escape(fn_), emit_pattern(fp)))
                .collect();
            format!("{{\"pat\":\"struct\",\"name\":\"{}\",\"fields\":[{}]}}", json_escape(name), fs.join(","))
        }
        Pattern::Or(pats) => {
            let ps: Vec<String> = pats.iter().map(emit_pattern).collect();
            format!("{{\"pat\":\"or\",\"patterns\":[{}]}}", ps.join(","))
        }
        Pattern::Wildcard => "{\"pat\":\"wildcard\"}".to_string(),
    }
}

fn emit_stmt(stmt: &Stmt, type_info: &TypeInfo) -> Result<String, YdirError> {
    match stmt {
        Stmt::Let {
            mutable,
            name,
            ty,
            value,
            span,
        } => {
            let resolved_ty = ty
                .as_ref()
                .or_else(|| type_info.let_types.get(span))
                .or_else(|| type_info.expr_types.get(&value.span));
            let ty_json = match resolved_ty {
                Some(t) => format!("\"{}\"", json_escape(&ydir_type_name(t)?)),
                None => "null".to_string(),
            };
            Ok(format!(
                "{{\"op\":\"let\",\"name\":\"{}\",\"mutable\":{},\"ty\":{},\"value\":{}}}",
                json_escape(name),
                mutable,
                ty_json,
                emit_expr(value)?
            ))
        }
        Stmt::Assign { name, value, .. } => Ok(format!(
            "{{\"op\":\"assign\",\"name\":\"{}\",\"value\":{}}}",
            json_escape(name),
            emit_expr(value)?
        )),
        Stmt::IndexAssign { .. } => Err(YdirError::Unsupported("vec element assignment".to_string())),
        Stmt::FieldAssign {
            object,
            fields,
            value,
            ..
        } => {
            let fields_json: Vec<String> = fields
                .iter()
                .map(|f| format!("\"{}\"", json_escape(f)))
                .collect();
            Ok(format!(
                "{{\"op\":\"field_assign\",\"object\":\"{}\",\"fields\":[{}],\"value\":{}}}",
                json_escape(object),
                fields_json.join(","),
                emit_expr(value)?
            ))
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            let mut then_json = Vec::with_capacity(then_body.len());
            for s in then_body {
                then_json.push(emit_stmt(s, type_info)?);
            }
            let mut else_json = Vec::with_capacity(else_body.len());
            for s in else_body {
                else_json.push(emit_stmt(s, type_info)?);
            }
            Ok(format!(
                "{{\"op\":\"if\",\"cond\":{},\"then\":[{}],\"else\":[{}]}}",
                emit_expr(cond)?,
                then_json.join(","),
                else_json.join(",")
            ))
        }
        Stmt::While { cond, body, .. } => {
            let mut body_json = Vec::with_capacity(body.len());
            for s in body {
                body_json.push(emit_stmt(s, type_info)?);
            }
            Ok(format!(
                "{{\"op\":\"while\",\"cond\":{},\"body\":[{}]}}",
                emit_expr(cond)?,
                body_json.join(",")
            ))
        }
        Stmt::For {
            var, iter, body, ..
        } => {
            let mut body_json = Vec::with_capacity(body.len());
            for s in body {
                body_json.push(emit_stmt(s, type_info)?);
            }
            Ok(format!(
                "{{\"op\":\"for\",\"var\":\"{}\",\"iter\":{},\"body\":[{}]}}",
                json_escape(var),
                emit_expr(iter)?,
                body_json.join(",")
            ))
        }
        Stmt::Match {
            scrutinee, arms, ..
        } => {
            let mut arms_json = Vec::with_capacity(arms.len());
            for arm in arms {
                let mut body_json = Vec::with_capacity(arm.body.len());
                for s in &arm.body {
                    body_json.push(emit_stmt(s, type_info)?);
                }
                arms_json.push(format!(
                    "{{\"pattern\":{},\"body\":[{}]}}",
                    emit_pattern(&arm.pattern),
                    body_json.join(",")
                ));
            }
            Ok(format!(
                "{{\"op\":\"match\",\"scrutinee\":{},\"arms\":[{}]}}",
                emit_expr(scrutinee)?,
                arms_json.join(",")
            ))
        }
        Stmt::Continue { .. } => Ok("{\"op\":\"continue\"}".to_string()),
        Stmt::Break { .. } => Ok("{\"op\":\"break\"}".to_string()),
        Stmt::Return { value, .. } => {
            let val_json = match value {
                Some(e) => emit_expr(e)?,
                None => "null".to_string(),
            };
            Ok(format!("{{\"op\":\"return\",\"value\":{}}}", val_json))
        }
        Stmt::Expr { expr, .. } => Ok(format!("{{\"op\":\"expr\",\"value\":{}}}", emit_expr(expr)?)),
        Stmt::Scope { .. } => Err(YdirError::Unsupported("scope block".to_string())),
        Stmt::Mock { .. } => Err(YdirError::Unsupported("mock block".to_string())),
        Stmt::Spawn { .. } => Err(YdirError::Unsupported("spawn statement".to_string())),
    }
}

fn unary_op_symbol(op: UnaryOp) -> &'static str {
    match op {
        UnaryOp::Neg => "-",
        UnaryOp::Not => "!",
        UnaryOp::BitNot => "~",
    }
}

fn bin_op_symbol(op: BinOp) -> &'static str {
    op.symbol()
}

fn emit_expr(expr: &Expr) -> Result<String, YdirError> {
    match &expr.kind {
        ExprKind::Cast { expr, target_ty } => Ok(format!("{{\"kind\":\"cast\",\"target\":\"{}\",\"expr\":{}}}", json_escape(&target_ty.display()), emit_expr(expr)?)),
        ExprKind::Int(n) => Ok(format!("{{\"kind\":\"int\",\"value\":{}}}", n)),
        ExprKind::Spawn(inner) => Ok(format!("{{\"kind\":\"spawn\",\"expr\":{}}}", emit_expr(inner)?)),
        ExprKind::Await(inner) => Ok(format!("{{\"kind\":\"await\",\"expr\":{}}}", emit_expr(inner)?)),
        ExprKind::UInt(n) => Ok(format!("{{\"kind\":\"uint\",\"value\":{}}}", n)),
        ExprKind::Float(s) => {
            let clean = s.replace('_', "");
            Ok(format!("{{\"kind\":\"float\",\"value\":\"{}\"}}", json_escape(&clean)))
        }
        ExprKind::Bool(b) => Ok(format!("{{\"kind\":\"bool\",\"value\":{}}}", b)),
        ExprKind::Str(s) => Ok(format!("{{\"kind\":\"str\",\"value\":\"{}\"}}", json_escape(s))),
        ExprKind::FStr(parts) => {
            let mut items = Vec::with_capacity(parts.len());
            for part in parts {
                match part {
                    FStrPart::Literal(s) => items.push(format!(
                        "{{\"kind\":\"literal\",\"value\":\"{}\"}}",
                        json_escape(s)
                    )),
                    FStrPart::Expr(e) => items.push(format!(
                        "{{\"kind\":\"expr\",\"expr\":{}}}",
                        emit_expr(e)?
                    )),
                }
            }
            Ok(format!("{{\"kind\":\"fstr\",\"parts\":[{}]}}", items.join(",")))
        }
        ExprKind::Ident(name) => Ok(format!(
            "{{\"kind\":\"ident\",\"name\":\"{}\"}}",
            json_escape(name)
        )),
        ExprKind::Unary { op, expr: inner } => Ok(format!(
            "{{\"kind\":\"unary\",\"op\":\"{}\",\"expr\":{},\"elide_overflow\":{}}}",
            unary_op_symbol(*op),
            emit_expr(inner)?,
            can_elide_ovf(expr.span)
        )),
        ExprKind::Binary { op, left, right } => Ok(format!(
            "{{\"kind\":\"binary\",\"op\":\"{}\",\"left\":{},\"right\":{},\"elide_overflow\":{}}}",
            bin_op_symbol(*op),
            emit_expr(left)?,
            emit_expr(right)?,
            can_elide_ovf(expr.span)
        )),
        ExprKind::Call { callee, args } => {
            let mut args_json = Vec::with_capacity(args.len());
            for a in args {
                args_json.push(emit_expr(a)?);
            }
            Ok(format!(
                "{{\"kind\":\"call\",\"callee\":\"{}\",\"args\":[{}]}}",
                json_escape(callee),
                args_json.join(",")
            ))
        }
        ExprKind::StructLit { name, fields, .. } => {
            let mut fields_json = Vec::with_capacity(fields.len());
            for (fname, fexpr) in fields {
                fields_json.push(format!(
                    "{{\"name\":\"{}\",\"value\":{}}}",
                    json_escape(fname),
                    emit_expr(fexpr)?
                ));
            }
            Ok(format!(
                "{{\"kind\":\"struct_lit\",\"name\":\"{}\",\"fields\":[{}]}}",
                json_escape(name),
                fields_json.join(",")
            ))
        }
        ExprKind::EnumLit {
            enum_name,
            variant,
            payload,
            ..
        } => {
            let payload_json = match payload {
                Some(p) => emit_expr(p)?,
                None => "null".to_string(),
            };
            Ok(format!(
                "{{\"kind\":\"enum_lit\",\"enum_name\":\"{}\",\"variant\":\"{}\",\"payload\":{}}}",
                json_escape(enum_name),
                json_escape(variant),
                payload_json
            ))
        }
        ExprKind::FieldAccess { object, field } => Ok(format!(
            "{{\"kind\":\"field\",\"object\":{},\"field\":\"{}\"}}",
            emit_expr(object)?,
            json_escape(field)
        )),
        ExprKind::MethodCall {
            receiver,
            method,
            args,
        } => {
            let mut args_json = Vec::with_capacity(args.len());
            for a in args {
                args_json.push(emit_expr(a)?);
            }
            Ok(format!(
                "{{\"kind\":\"method_call\",\"receiver\":{},\"method\":\"{}\",\"args\":[{}]}}",
                emit_expr(receiver)?,
                json_escape(method),
                args_json.join(",")
            ))
        }
        ExprKind::Index { object, index } => Ok(format!(
            "{{\"kind\":\"index\",\"object\":{},\"index\":{},\"elide_bounds\":{}}}",
            emit_expr(object)?,
            emit_expr(index)?,
            can_elide_bnd(expr.span)
        )),
        ExprKind::VecLit { elems, .. } => {
            let mut elems_json = Vec::with_capacity(elems.len());
            for e in elems {
                elems_json.push(emit_expr(e)?);
            }
            Ok(format!(
                "{{\"kind\":\"vec_lit\",\"elems\":[{}]}}",
                elems_json.join(",")
            ))
        }
        ExprKind::MapLit { .. } => Ok("{\"kind\":\"map_lit\"}".to_string()),
        ExprKind::Range { .. } => Err(YdirError::Unsupported("range".to_string())),
        ExprKind::OptSome(inner) => Ok(format!(
            "{{\"kind\":\"opt_some\",\"value\":{}}}",
            emit_expr(inner)?
        )),
        ExprKind::OptNone => Ok("{\"kind\":\"opt_none\"}".to_string()),
        ExprKind::ResOk(inner) => Ok(format!(
            "{{\"kind\":\"res_ok\",\"value\":{}}}",
            emit_expr(inner)?
        )),
        ExprKind::ResErr(inner) => Ok(format!(
            "{{\"kind\":\"res_err\",\"value\":{}}}",
            emit_expr(inner)?
        )),
        ExprKind::Try(inner) => Ok(format!(
            "{{\"kind\":\"try\",\"expr\":{}}}",
            emit_expr(inner)?
        )),
        ExprKind::If { .. } => Err(YdirError::Unsupported("if expression".to_string())),
        ExprKind::MatchExpr { scrutinee, arms } => {
            let mut arms_json = Vec::with_capacity(arms.len());
            for arm in arms {
                arms_json.push(format!(
                    "{{\"pattern\":{},\"expr\":{}}}",
                    emit_pattern(&arm.pattern),
                    emit_expr(&arm.expr)?
                ));
            }
            Ok(format!(
                "{{\"kind\":\"match_expr\",\"scrutinee\":{},\"arms\":[{}]}}",
                emit_expr(scrutinee)?,
                arms_json.join(",")
            ))
        }
        ExprKind::Closure { .. } => Err(YdirError::Unsupported("closure".to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checker::check_module;
    use crate::lexer::tokenize;
    use crate::parser::parse_module;

    fn parse_and_check(src: &str) -> (Module, TypeInfo) {
        let tokens = tokenize("test.isr", src).expect("lex failed");
        let module = parse_module("test.isr", &tokens).expect("parse failed");
        let res = check_module("test.isr", &module);
        assert!(res.diags.is_empty(), "check failed: {:?}", res.diags);
        (module, res.type_info)
    }

    #[test]
    fn emits_version_header_and_scalar_control_flow() {
        let src = r#"
mod scalar_demo

fn add(a: i64, b: i64) -> i64 {
    return a + b
}

pub fn main() -> i64 {
    let mut i: i64 = 0
    let mut acc: i64 = 0
    while i < 5 {
        i = i + 1
        if i == 2 {
            continue
        }
        if i == 4 {
            break
        }
        acc = add(acc, i)
    }
    if acc > 0 {
        return acc
    } else {
        return 0
    }
}
"#;
        let (module, type_info) = parse_and_check(src);
        assert_eq!(needs_c99_fallback(&module), None);

        let json = emit_ydir_json(&module, &type_info).expect("emit failed");
        assert!(json.starts_with("{\"ydir_version\":1,\"module\":\"scalar_demo\","));
        assert!(json.contains("\"name\":\"add\""));
        assert!(json.contains("\"op\":\"let\",\"name\":\"i\",\"mutable\":true,\"ty\":\"i64\""));
        assert!(json.contains("\"op\":\"assign\",\"name\":\"i\""));
        assert!(json.contains("\"op\":\"while\""));
        assert!(json.contains("{\"op\":\"continue\"}"));
        assert!(json.contains("{\"op\":\"break\"}"));
        assert!(json.contains("\"kind\":\"call\",\"callee\":\"add\""));
        assert!(json.contains("\"op\":\"if\""));
        assert!(json.contains("\"else\":[{\"op\":\"return\""));
    }

    #[test]
    fn detects_extern_and_ffi_fallback() {
        let extern_src = "mod ext_demo\nextern fn puts(s: str) -> i64 uses [FFI]\n";
        let (m_ext, ti_ext) = parse_and_check(extern_src);
        let reason = needs_c99_fallback(&m_ext).expect("expected extern fallback");
        assert!(reason.contains("extern fn"));
        assert!(matches!(
            emit_ydir_json(&m_ext, &ti_ext),
            Err(YdirError::C99Fallback(_))
        ));

        let ffi_src = "mod ffi_demo\nfn call_c() -> i64 uses [FFI] {\n    return 0\n}\n";
        let (m_ffi, ti_ffi) = parse_and_check(ffi_src);
        let reason = needs_c99_fallback(&m_ffi).expect("expected FFI fallback");
        assert!(reason.contains("FFI"));
        assert!(matches!(
            emit_ydir_json(&m_ffi, &ti_ffi),
            Err(YdirError::C99Fallback(_))
        ));
    }

    #[test]
    fn detects_secret_and_canary_fallback() {
        let secret_src = "mod sec_demo\nfn wrap(k: secret[i64]) -> i64 {\n    return 0\n}\n";
        let (m_sec, ti_sec) = parse_and_check(secret_src);
        let reason = needs_c99_fallback(&m_sec).expect("expected secret fallback");
        assert!(reason.contains("secret[T]"));
        assert!(matches!(
            emit_ydir_json(&m_sec, &ti_sec),
            Err(YdirError::C99Fallback(_))
        ));

        let canary_src = "mod can_demo\nfn trap(c: canary[str]) -> i64 {\n    return 0\n}\n";
        let (m_can, ti_can) = parse_and_check(canary_src);
        let reason = needs_c99_fallback(&m_can).expect("expected canary fallback");
        assert!(reason.contains("canary[T]"));
        assert!(matches!(
            emit_ydir_json(&m_can, &ti_can),
            Err(YdirError::C99Fallback(_))
        ));
    }

    #[test]
    fn emits_struct_enum_match_vec_map_constructs() {
        let src = r#"
mod agg_demo

struct Point { x: i64, y: i64 }

enum Shape {
    Circle(i64),
    Empty,
}

pub fn main() -> i64 {
    let mut p = Point { x: 1, y: 2 }
    p.x = 10
    let s = Shape.Circle(p.x + p.y)
    let mut v: vec[i64] = [1, 2, 3]
    v.push(4)
    let mut m: map[str, i64] = map[str, i64]()
    m.set("a", v[0])
    let mut acc: i64 = 0
    for item in v {
        acc = acc + item
    }
    match s {
        Shape.Circle(r) => { return acc + r }
        Shape.Empty => { return 0 }
    }
}
"#;
        let (module, type_info) = parse_and_check(src);
        assert_eq!(needs_c99_fallback(&module), None);
        let json = emit_ydir_json(&module, &type_info).expect("emit aggregates failed");
        assert!(json.contains("\"kind\":\"struct_lit\",\"name\":\"Point\""));
        assert!(json.contains("\"op\":\"field_assign\",\"object\":\"p\""));
        assert!(json.contains("\"kind\":\"enum_lit\",\"enum_name\":\"Shape\",\"variant\":\"Circle\""));
        assert!(json.contains("\"kind\":\"vec_lit\""));
        assert!(json.contains("\"kind\":\"map_lit\""));
        assert!(json.contains("\"op\":\"for\",\"var\":\"item\""));
        assert!(json.contains("\"op\":\"match\""));
    }
}
