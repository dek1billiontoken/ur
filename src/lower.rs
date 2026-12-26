//! Rewrites surface syntax into the core forms the rest of the compiler knows.

use crate::ast::{Expr, ExprKind, FStrPart, FnDecl, Module, Stmt};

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

pub fn lower_module(module: &mut Module) {
    for f in functions_mut(module) {
        lower_block(&mut f.body);
    }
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
