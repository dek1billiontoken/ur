//! Rewrites surface syntax into the core forms the rest of the compiler knows.

use crate::ast::{
    BinOp, ConstData, ConstDecl, ConstValue, Expr, ExprKind, FStrPart, FnDecl, Module, Pattern,
    Span, Stmt, Type, UnaryOp,
};
use crate::diag::Diagnostic;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Every function body in `module`, including trait and impl methods.
pub(crate) fn functions_mut(module: &mut Module) -> impl Iterator<Item = &mut FnDecl> {
    module
        .functions
        .iter_mut()
        .chain(module.traits.iter_mut().flat_map(|t| t.methods.iter_mut()))
        .chain(module.impls.iter_mut().flat_map(|i| i.methods.iter_mut()))
}

/// Calls `f` on each direct child expression of `expr`. Closure bodies are
/// statements, so callers handle `ExprKind::Closure` themselves.
pub(crate) fn each_child(expr: &mut Expr, f: &mut dyn FnMut(&mut Expr)) {
    match &mut expr.kind {
        ExprKind::Unary { expr, .. }
        | ExprKind::Cast { expr, .. }
        | ExprKind::OptSome(expr)
        | ExprKind::ResOk(expr)
        | ExprKind::ResErr(expr)
        | ExprKind::Try(expr)
        | ExprKind::Spawn(expr)
        | ExprKind::Await(expr) => f(expr),
        ExprKind::Binary { left, right, .. } => {
            f(left);
            f(right);
        }
        ExprKind::Call { args, .. } => args.iter_mut().for_each(f),
        ExprKind::StructLit { fields, .. } => fields.iter_mut().for_each(|(_, v)| f(v)),
        ExprKind::EnumLit { payload, .. } => {
            if let Some(p) = payload {
                f(p);
            }
        }
        ExprKind::FieldAccess { object, .. } => f(object),
        ExprKind::MethodCall { receiver, args, .. } => {
            f(receiver);
            args.iter_mut().for_each(f);
        }
        ExprKind::Index { object, index } => {
            f(object);
            f(index);
        }
        ExprKind::VecLit { elems, .. } => elems.iter_mut().for_each(f),
        ExprKind::Range { start, end, .. } => {
            f(start);
            f(end);
        }
        ExprKind::If {
            cond,
            then_expr,
            else_expr,
        } => {
            f(cond);
            f(then_expr);
            f(else_expr);
        }
        ExprKind::MatchExpr { scrutinee, arms } => {
            f(scrutinee);
            for arm in arms {
                if let Some(g) = &mut arm.guard {
                    f(g);
                }
                f(&mut arm.expr);
            }
        }
        ExprKind::FStr(parts) => {
            for part in parts {
                if let FStrPart::Expr(e) = part {
                    f(e);
                }
            }
        }
        ExprKind::Int(_)
        | ExprKind::UInt(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Str(_)
        | ExprKind::Ident(_)
        | ExprKind::MapLit { .. }
        | ExprKind::OptNone
        | ExprKind::Closure { .. } => {}
    }
}

/// Calls `on_expr` on each expression of a statement and `on_block` on each nested block.
pub(crate) fn each_in_stmt(
    stmt: &mut Stmt,
    on_expr: &mut dyn FnMut(&mut Expr),
    on_block: &mut dyn FnMut(&mut Vec<Stmt>),
) {
    match stmt {
        Stmt::Let { value, .. }
        | Stmt::Assign { value, .. }
        | Stmt::FieldAssign { value, .. } => on_expr(value),
        Stmt::IndexAssign { target, value, .. } => {
            on_expr(target);
            on_expr(value);
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            on_expr(cond);
            on_block(then_body);
            on_block(else_body);
        }
        Stmt::While {
            cond,
            invariants,
            body,
            ..
        } => {
            on_expr(cond);
            invariants.iter_mut().for_each(&mut *on_expr);
            on_block(body);
        }
        Stmt::For {
            iter,
            invariants,
            body,
            ..
        } => {
            on_expr(iter);
            invariants.iter_mut().for_each(&mut *on_expr);
            on_block(body);
        }
        Stmt::Match {
            scrutinee, arms, ..
        } => {
            on_expr(scrutinee);
            for arm in arms {
                if let Some(g) = &mut arm.guard {
                    on_expr(g);
                }
                on_block(&mut arm.body);
            }
        }
        Stmt::Scope { body, .. } => on_block(body),
        Stmt::Mock { handlers, body, .. } => {
            handlers.iter_mut().for_each(|h| on_expr(&mut h.handler));
            on_block(body);
        }
        Stmt::Spawn { args, .. } => args.iter_mut().for_each(on_expr),
        Stmt::Return { value: Some(v), .. } => on_expr(v),
        Stmt::Expr { expr, .. } => on_expr(expr),
        Stmt::Return { value: None, .. } | Stmt::Continue { .. } | Stmt::Break { .. } => {}
    }
}

/// Substitutes constants and rewrites compound assignments. `imported` holds the
/// constants of imported modules. While `complete` is false those are not known
/// yet, so names that might refer to one are left for the loader. Running this
/// again on a lowered module does nothing.
pub fn lower_module(
    file: &str,
    module: &mut Module,
    imported: &BTreeMap<String, ConstValue>,
    complete: bool,
) -> Vec<Diagnostic> {
    let diags = lower_consts(file, module, imported, complete);
    for f in functions_mut(module) {
        lower_block(&mut f.body);
    }
    diags
}

fn lower_block(stmts: &mut Vec<Stmt>) {
    let mut out = Vec::with_capacity(stmts.len());
    for mut stmt in stmts.drain(..) {
        each_in_stmt(&mut stmt, &mut lower_expr, &mut lower_block);
        hoist_compound_indices(&mut stmt, &mut out);
        out.push(stmt);
    }
    *stmts = out;
}

/// Reaches the statement blocks held by closures.
fn lower_expr(expr: &mut Expr) {
    if let ExprKind::Closure { body, .. } = &mut expr.kind {
        lower_block(body);
    } else {
        each_child(expr, &mut lower_expr);
    }
}

/// Evaluating these again has no effect and gives the same value or the same trap.
fn is_pure(expr: &Expr) -> bool {
    match &expr.kind {
        ExprKind::Int(_) | ExprKind::UInt(_) | ExprKind::Bool(_) | ExprKind::Ident(_) => true,
        ExprKind::FieldAccess { object, .. } => is_pure(object),
        ExprKind::Unary { expr, .. } | ExprKind::Cast { expr, .. } => is_pure(expr),
        ExprKind::Binary { left, right, .. } => is_pure(left) && is_pure(right),
        _ => false,
    }
}

/// `v[f()] += 1` would call `f` twice as `v[f()] = v[f()] + 1`. When any index
/// on the path is not pure, bind all of them first, outermost container first,
/// which keeps their evaluation order.
fn hoist_compound_indices(stmt: &mut Stmt, out: &mut Vec<Stmt>) {
    let Stmt::IndexAssign {
        target,
        value,
        op: Some(_),
        span,
    } = stmt
    else {
        return;
    };
    if place_is_pure(target) {
        return;
    }
    let mut temps = Vec::new();
    bind_indices(target, *span, &mut temps, out);
    if let ExprKind::Binary { left, .. } = &mut value.kind {
        **left = target.clone();
    }
}

fn place_is_pure(place: &Expr) -> bool {
    match &place.kind {
        ExprKind::FieldAccess { object, .. } => place_is_pure(object),
        ExprKind::Index { object, index } => place_is_pure(object) && is_pure(index),
        _ => true,
    }
}

fn bind_indices(
    place: &mut Expr,
    span: crate::ast::Span,
    temps: &mut Vec<String>,
    out: &mut Vec<Stmt>,
) {
    match &mut place.kind {
        ExprKind::FieldAccess { object, .. } => bind_indices(object, span, temps, out),
        ExprKind::Index { object, index } => {
            bind_indices(object, span, temps, out);
            let name = format!("isr_ix_{}_{}_{}", span.line, span.col, temps.len());
            temps.push(name.clone());
            let index_span = index.span;
            let value = std::mem::replace(
                &mut **index,
                Expr {
                    kind: ExprKind::Ident(name.clone()),
                    span: index_span,
                },
            );
            out.push(Stmt::Let {
                mutable: false,
                name,
                ty: None,
                value,
                span,
            });
        }
        _ => {}
    }
}

/// Longest chain of constants defined in terms of each other.
const MAX_CONST_DEPTH: usize = 256;

enum EvalError {
    /// Needs a constant from a module that has not been loaded yet.
    Deferred,
    Invalid(&'static str, Span, String),
}

fn invalid<T>(span: Span, msg: impl Into<String>) -> Result<T, EvalError> {
    Err(EvalError::Invalid("E270_CONST_EVAL", span, msg.into()))
}

fn mismatch<T>(span: Span, msg: impl Into<String>) -> Result<T, EvalError> {
    Err(EvalError::Invalid("E202_TYPE_MISMATCH", span, msg.into()))
}

fn int_range(ty: &Type) -> Option<(i128, i128, u32)> {
    match ty {
        Type::I64 => Some((i64::MIN.into(), i64::MAX.into(), 64)),
        Type::U8 => Some((0, u8::MAX.into(), 8)),
        Type::U32 => Some((0, u32::MAX.into(), 32)),
        Type::U64 => Some((0, u64::MAX.into(), 64)),
        _ => None,
    }
}

fn is_float(ty: &Type) -> bool {
    matches!(ty, Type::F32 | Type::F64)
}

fn int_value(span: Span, ty: Type, v: Option<i128>) -> Result<ConstValue, EvalError> {
    match (v, int_range(&ty)) {
        (Some(v), Some((min, max, _))) if v >= min && v <= max => Ok(ConstValue {
            ty,
            data: ConstData::Int(v),
        }),
        _ => invalid(span, format!("constant expression overflows {}", ty.display())),
    }
}

fn float_value(span: Span, ty: Type, v: f64) -> Result<ConstValue, EvalError> {
    let v = if ty == Type::F32 { f64::from(v as f32) } else { v };
    if !v.is_finite() {
        return invalid(span, format!("constant expression is not a finite {}", ty.display()));
    }
    Ok(ConstValue {
        ty,
        data: ConstData::Float(v),
    })
}

fn bool_value(v: bool) -> ConstValue {
    ConstValue {
        ty: Type::Bool,
        data: ConstData::Bool(v),
    }
}

struct Evaluator<'a> {
    decls: HashMap<&'a str, &'a ConstDecl>,
    imported: &'a BTreeMap<String, ConstValue>,
    complete: bool,
    done: HashMap<String, ConstValue>,
    stack: Vec<String>,
}

impl Evaluator<'_> {
    fn constant(&mut self, name: &str, span: Span) -> Result<ConstValue, EvalError> {
        if let Some(v) = self.done.get(name) {
            return Ok(v.clone());
        }
        let Some(decl) = self.decls.get(name).copied() else {
            return match self.imported.get(name) {
                Some(v) => Ok(v.clone()),
                None if !self.complete => Err(EvalError::Deferred),
                None => invalid(span, format!("'{name}' is not a constant")),
            };
        };
        if let Some(at) = self.stack.iter().position(|n| n == name) {
            let mut cycle = self.stack[at..].to_vec();
            cycle.push(name.to_string());
            return invalid(
                decl.span,
                format!("constant '{name}' depends on itself: {}", cycle.join(" -> ")),
            );
        }
        if self.stack.len() >= MAX_CONST_DEPTH {
            return invalid(decl.span, "constants are nested too deeply");
        }
        if int_range(&decl.ty).is_none() && !matches!(decl.ty, Type::F32 | Type::F64 | Type::Bool | Type::Str) {
            return mismatch(
                decl.span,
                format!(
                    "a constant must be an integer, float, bool or str, not {}",
                    decl.ty.display()
                ),
            );
        }
        self.stack.push(name.to_string());
        let value = self.expr(&decl.value, Some(&decl.ty));
        self.stack.pop();
        let value = value?;
        if value.ty != decl.ty {
            return mismatch(
                decl.span,
                format!(
                    "constant '{name}' is declared {} but its value is {}",
                    decl.ty.display(),
                    value.ty.display()
                ),
            );
        }
        self.done.insert(name.to_string(), value.clone());
        Ok(value)
    }

    /// The type an expression has on its own, when it mentions a constant.
    fn natural_type(&self, e: &Expr) -> Option<Type> {
        match &e.kind {
            ExprKind::Ident(n) => self
                .decls
                .get(n.as_str())
                .map(|d| d.ty.clone())
                .or_else(|| self.imported.get(n).map(|v| v.ty.clone())),
            ExprKind::Unary { expr, .. } => self.natural_type(expr),
            ExprKind::Binary { op, left, right } if !is_comparison(*op) => self
                .natural_type(left)
                .or_else(|| match op {
                    BinOp::Shl | BinOp::Shr => None,
                    _ => self.natural_type(right),
                }),
            _ => None,
        }
    }

    fn expr(&mut self, e: &Expr, expected: Option<&Type>) -> Result<ConstValue, EvalError> {
        let span = e.span;
        match &e.kind {
            ExprKind::Int(n) => self.literal_int(span, i128::from(*n), Type::I64, expected),
            ExprKind::UInt(n) => self.literal_int(span, i128::from(*n), Type::U64, expected),
            ExprKind::Float(raw) => {
                let ty = expected.filter(|t| is_float(t)).cloned().unwrap_or(Type::F64);
                match raw.parse() {
                    Ok(v) => float_value(span, ty, v),
                    Err(_) => invalid(span, "invalid float literal"),
                }
            }
            ExprKind::Bool(b) => Ok(bool_value(*b)),
            ExprKind::Str(s) => Ok(ConstValue {
                ty: Type::Str,
                data: ConstData::Str(s.clone()),
            }),
            ExprKind::Ident(name) => self.constant(name, span),
            ExprKind::Unary { op, expr } => self.unary(span, *op, expr, expected),
            ExprKind::Binary { op, left, right } => self.binary(span, *op, left, right, expected),
            _ => invalid(
                span,
                "a constant may only use literals, other constants and operators",
            ),
        }
    }

    fn literal_int(
        &self,
        span: Span,
        n: i128,
        default: Type,
        expected: Option<&Type>,
    ) -> Result<ConstValue, EvalError> {
        let ty = expected
            .filter(|t| int_range(t).is_some())
            .cloned()
            .unwrap_or(default);
        int_value(span, ty, Some(n))
    }

    fn unary(
        &mut self,
        span: Span,
        op: UnaryOp,
        inner: &Expr,
        expected: Option<&Type>,
    ) -> Result<ConstValue, EvalError> {
        // The most negative i64 is only writable as the negation of a u64 literal.
        if let (UnaryOp::Neg, ExprKind::UInt(n)) = (op, &inner.kind) {
            if *n == 1u64 << 63 && expected.is_none_or(|t| *t == Type::I64) {
                return int_value(span, Type::I64, Some(i64::MIN.into()));
            }
        }
        let v = self.expr(inner, expected)?;
        match (op, v.data) {
            (UnaryOp::Neg, ConstData::Int(n)) if v.ty == Type::I64 => {
                int_value(span, v.ty, Some(-n))
            }
            (UnaryOp::Neg, ConstData::Float(f)) => float_value(span, v.ty, -f),
            (UnaryOp::Not, ConstData::Bool(b)) => Ok(bool_value(!b)),
            (UnaryOp::BitNot, ConstData::Int(n)) => {
                let flipped = match int_range(&v.ty) {
                    Some((min, max, _)) if min == 0 => max - n,
                    _ => !n,
                };
                int_value(span, v.ty, Some(flipped))
            }
            _ => mismatch(span, format!("operator cannot be applied to {}", v.ty.display())),
        }
    }

    fn binary(
        &mut self,
        span: Span,
        op: BinOp,
        left: &Expr,
        right: &Expr,
        expected: Option<&Type>,
    ) -> Result<ConstValue, EvalError> {
        let shift = matches!(op, BinOp::Shl | BinOp::Shr);
        let hint = if is_comparison(op) {
            self.natural_type(left).or_else(|| self.natural_type(right))
        } else {
            self.natural_type(left)
                .or_else(|| if shift { None } else { self.natural_type(right) })
                .or_else(|| expected.cloned())
        };
        let l = self.expr(left, hint.as_ref())?;
        let r = if shift {
            self.expr(right, None)?
        } else {
            self.expr(right, Some(&l.ty))?
        };
        if shift {
            let (ConstData::Int(a), ConstData::Int(n)) = (&l.data, &r.data) else {
                return mismatch(span, "shifts need integers");
            };
            let Some((min, max, width)) = int_range(&l.ty) else {
                return mismatch(span, "shifts need integers");
            };
            let Some(n) = u32::try_from(*n).ok().filter(|n| *n < width) else {
                return invalid(span, format!("shift count must be between 0 and {}", width - 1));
            };
            // Like at run time, bits shifted out are dropped and >> keeps the sign.
            let out = if op == BinOp::Shr {
                a >> n
            } else {
                let kept = ((*a as u128) << n) & ((1u128 << width) - 1);
                let kept = kept as i128;
                if min < 0 && kept > max {
                    kept - (1i128 << width)
                } else {
                    kept
                }
            };
            return int_value(span, l.ty, Some(out));
        }
        if l.ty != r.ty {
            return mismatch(
                span,
                format!(
                    "operator '{}' requires matching types, got ({}, {})",
                    op.symbol(),
                    l.ty.display(),
                    r.ty.display()
                ),
            );
        }
        let ty = l.ty;
        let unsupported = || {
            mismatch(
                span,
                format!("operator '{}' cannot be applied to {}", op.symbol(), ty.display()),
            )
        };
        match (l.data, r.data) {
            (ConstData::Int(a), ConstData::Int(b)) => {
                if matches!(op, BinOp::Div | BinOp::Mod) && b == 0 {
                    return invalid(span, "constant expression divides by zero");
                }
                let min = int_range(&ty).map_or(0, |r| r.0);
                if matches!(op, BinOp::Div | BinOp::Mod) && min < 0 && a == min && b == -1 {
                    return invalid(span, format!("constant expression overflows {}", ty.display()));
                }
                let v = match op {
                    BinOp::Add => a.checked_add(b),
                    BinOp::Sub => a.checked_sub(b),
                    BinOp::Mul => a.checked_mul(b),
                    BinOp::Div => a.checked_div(b),
                    BinOp::Mod => a.checked_rem(b),
                    BinOp::BitAnd => Some(a & b),
                    BinOp::BitOr => Some(a | b),
                    BinOp::BitXor => Some(a ^ b),
                    BinOp::Eq => return Ok(bool_value(a == b)),
                    BinOp::Ne => return Ok(bool_value(a != b)),
                    BinOp::Lt => return Ok(bool_value(a < b)),
                    BinOp::Le => return Ok(bool_value(a <= b)),
                    BinOp::Gt => return Ok(bool_value(a > b)),
                    BinOp::Ge => return Ok(bool_value(a >= b)),
                    BinOp::And | BinOp::Or | BinOp::Shl | BinOp::Shr => return unsupported(),
                };
                int_value(span, ty.clone(), v)
            }
            (ConstData::Float(a), ConstData::Float(b)) => {
                let v = match op {
                    BinOp::Add => a + b,
                    BinOp::Sub => a - b,
                    BinOp::Mul => a * b,
                    BinOp::Div => a / b,
                    BinOp::Eq => return Ok(bool_value(a == b)),
                    BinOp::Ne => return Ok(bool_value(a != b)),
                    BinOp::Lt => return Ok(bool_value(a < b)),
                    BinOp::Le => return Ok(bool_value(a <= b)),
                    BinOp::Gt => return Ok(bool_value(a > b)),
                    BinOp::Ge => return Ok(bool_value(a >= b)),
                    _ => return unsupported(),
                };
                float_value(span, ty.clone(), v)
            }
            (ConstData::Bool(a), ConstData::Bool(b)) => Ok(bool_value(match op {
                BinOp::And => a && b,
                BinOp::Or => a || b,
                BinOp::Eq => a == b,
                BinOp::Ne => a != b,
                _ => return unsupported(),
            })),
            (ConstData::Str(a), ConstData::Str(b)) => Ok(bool_value(match op {
                BinOp::Eq => a == b,
                BinOp::Ne => a != b,
                _ => return unsupported(),
            })),
            _ => unsupported(),
        }
    }
}

fn is_comparison(op: BinOp) -> bool {
    matches!(
        op,
        BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge
    )
}

/// Replaces the `Ident` at `expr` with literals spelling `value`, written the way
/// source code would write them so that later passes need no new cases.
fn substitute(expr: &mut Expr, value: &ConstValue, pins: &mut HashMap<Span, Type>) {
    let root = expr.span;
    // Extra nodes need spans of their own: types are recorded per span.
    let extra = |k: u32| Span {
        file_id: root.file_id ^ (0x9E37_79B9u32.wrapping_mul(k)),
        ..root
    };
    let mut node = |span: Span, kind: ExprKind| {
        pins.insert(span, value.ty.clone());
        Box::new(Expr { kind, span })
    };
    let negate = |inner| ExprKind::Unary {
        op: UnaryOp::Neg,
        expr: inner,
    };
    let kind = match &value.data {
        ConstData::Int(v) if *v == i128::from(i64::MIN) => {
            let max = node(extra(1), ExprKind::Int(i64::MAX));
            let neg_max = node(extra(2), negate(max));
            let one = node(extra(3), ExprKind::Int(1));
            ExprKind::Binary {
                op: BinOp::Sub,
                left: neg_max,
                right: one,
            }
        }
        ConstData::Int(v) if *v < 0 => negate(node(extra(1), ExprKind::Int(v.unsigned_abs() as i64))),
        ConstData::Int(v) if *v > i128::from(i64::MAX) => ExprKind::UInt(*v as u64),
        ConstData::Int(v) => ExprKind::Int(*v as i64),
        ConstData::Float(f) => {
            // `Display` never uses an exponent; keep a decimal point.
            let magnitude = if value.ty == Type::F32 {
                format!("{}", (*f as f32).abs())
            } else {
                format!("{}", f.abs())
            };
            let literal = if magnitude.contains('.') {
                magnitude
            } else {
                format!("{magnitude}.0")
            };
            if f.is_sign_negative() {
                negate(node(extra(1), ExprKind::Float(literal)))
            } else {
                ExprKind::Float(literal)
            }
        }
        ConstData::Bool(b) => ExprKind::Bool(*b),
        ConstData::Str(s) => ExprKind::Str(s.clone()),
    };
    *expr = *node(root, kind);
}

struct Substitution<'a> {
    values: HashMap<String, ConstValue>,
    /// Every constant in scope, including ones whose value is not known yet.
    names: HashSet<String>,
    pins: &'a mut HashMap<Span, Type>,
    errors: Vec<(&'static str, Span, String)>,
}

impl Substitution<'_> {
    fn binding(&mut self, name: &str, span: Span) {
        if self.names.contains(name) {
            self.errors.push((
                "E263_SYMBOL_CONFLICT",
                span,
                format!("'{name}' is a constant and cannot be reused as a local name"),
            ));
        }
    }

    fn assignment(&mut self, name: &str, span: Span) {
        if self.names.contains(name) {
            self.errors.push((
                "E203_IMMUTABLE_ASSIGN",
                span,
                format!("cannot assign to constant '{name}'"),
            ));
        }
    }

    fn pattern(&mut self, pattern: &Pattern, span: Span) {
        let mut names = Vec::new();
        pattern.collect_bindings(&mut names);
        for n in names {
            self.binding(&n, span);
        }
    }

    fn block(&mut self, stmts: &mut [Stmt]) {
        for stmt in stmts {
            match stmt {
                Stmt::Let { name, span, .. } => self.binding(name, *span),
                Stmt::Assign { name, span, .. } => self.assignment(name, *span),
                Stmt::FieldAssign { object, span, .. } => self.assignment(object, *span),
                Stmt::IndexAssign { target, span, .. } => {
                    if let Some(root) = place_root(target) {
                        self.assignment(root, *span);
                    }
                }
                Stmt::For {
                    var, val_var, span, ..
                } => {
                    self.binding(var, *span);
                    if let Some(v) = val_var {
                        self.binding(v, *span);
                    }
                }
                Stmt::Match { arms, .. } => {
                    for arm in arms {
                        self.pattern(&arm.pattern, arm.span);
                    }
                }
                _ => {}
            }
            let this = std::cell::RefCell::new(&mut *self);
            each_in_stmt(
                stmt,
                &mut |e| this.borrow_mut().expr(e),
                &mut |b| this.borrow_mut().block(b),
            );
        }
    }

    fn expr(&mut self, expr: &mut Expr) {
        match &mut expr.kind {
            ExprKind::Ident(name) => {
                if let Some(v) = self.values.get(name) {
                    substitute(expr, v, self.pins);
                }
                return;
            }
            ExprKind::Closure { params, body, .. } => {
                for p in params {
                    self.binding(&p.name, p.span);
                }
                self.block(body);
                return;
            }
            ExprKind::MatchExpr { arms, .. } => {
                for arm in arms {
                    self.pattern(&arm.pattern, arm.span);
                }
            }
            _ => {}
        }
        each_child(expr, &mut |e| self.expr(e));
    }
}

fn place_root(place: &Expr) -> Option<&str> {
    match &place.kind {
        ExprKind::Ident(n) => Some(n),
        ExprKind::FieldAccess { object, .. } | ExprKind::Index { object, .. } => place_root(object),
        _ => None,
    }
}

fn lower_consts(
    file: &str,
    module: &mut Module,
    imported: &BTreeMap<String, ConstValue>,
    complete: bool,
) -> Vec<Diagnostic> {
    let diag = |code: &'static str, span: Span, msg: String| {
        Diagnostic::new(code, file, span.line, span.col, msg)
    };
    let mut diags = Vec::new();
    module.const_exports = imported.clone();
    if module.consts.is_empty() && imported.is_empty() {
        return diags;
    }

    let consts = std::mem::take(&mut module.consts);
    let mut decls: HashMap<&str, &ConstDecl> = HashMap::new();
    for c in &consts {
        let taken = if decls.insert(&c.name, c).is_some() {
            Some("another constant")
        } else if imported.contains_key(&c.name) {
            Some("an imported constant")
        } else if module.functions.iter().any(|f| f.name == c.name) {
            Some("a function")
        } else if module.structs.iter().any(|s| s.name == c.name)
            || module.enums.iter().any(|e| e.name == c.name)
        {
            Some("a type")
        } else {
            None
        };
        if let Some(taken) = taken {
            diags.push(diag(
                "E263_SYMBOL_CONFLICT",
                c.span,
                format!("constant '{}' has the same name as {taken}", c.name),
            ));
        }
    }

    let mut eval = Evaluator {
        decls,
        imported,
        complete,
        done: HashMap::new(),
        stack: Vec::new(),
    };
    for c in &consts {
        match eval.constant(&c.name, c.span) {
            Ok(v) => {
                if c.is_pub {
                    module.const_exports.insert(c.name.clone(), v);
                }
            }
            Err(EvalError::Deferred) => {}
            Err(EvalError::Invalid(code, span, msg)) => diags.push(diag(code, span, msg)),
        }
    }

    let mut values: HashMap<String, ConstValue> =
        imported.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    values.extend(eval.done);
    let mut names: HashSet<String> = values.keys().cloned().collect();
    names.extend(consts.iter().map(|c| c.name.clone()));

    let mut pins = std::mem::take(&mut module.const_pins);
    let mut sub = Substitution {
        values,
        names,
        pins: &mut pins,
        errors: Vec::new(),
    };
    for f in functions_mut(module) {
        for p in &f.params {
            sub.binding(&p.name, p.span);
        }
        for c in &mut f.pre {
            sub.expr(&mut c.expr);
        }
        for c in &mut f.post {
            sub.binding(&c.result_name, c.span);
            sub.expr(&mut c.expr);
        }
        sub.block(&mut f.body);
    }
    diags.extend(sub.errors.into_iter().map(|(code, span, msg)| diag(code, span, msg)));
    module.const_pins = pins;
    module.consts = consts;
    diags
}
