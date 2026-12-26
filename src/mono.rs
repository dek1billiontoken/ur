use crate::ast::*;
use std::collections::{HashMap, HashSet};

const MAX_MONO_DEPTH: usize = 16;
const MAX_MONO_INSTANCES: usize = 512;

fn subst_type(ty: &Type, subst: &HashMap<String, Type>) -> Type {
    match ty {
        Type::Named(n) => subst.get(n).cloned().unwrap_or_else(|| Type::Named(n.clone())),
        Type::GenericInst(n, args) => Type::GenericInst(
            n.clone(),
            args.iter().map(|a| subst_type(a, subst)).collect(),
        ),
        Type::Tensor(inner, dims) => Type::Tensor(Box::new(subst_type(inner, subst)), dims.clone()),
        Type::Secret(inner) => Type::Secret(Box::new(subst_type(inner, subst))),
        Type::Untrusted(inner) => Type::Untrusted(Box::new(subst_type(inner, subst))),
        Type::Canary(inner) => Type::Canary(Box::new(subst_type(inner, subst))),
        Type::Uncertain(inner) => Type::Uncertain(Box::new(subst_type(inner, subst))),
        Type::Fn(params, ret, uses) => Type::Fn(
            params.iter().map(|p| subst_type(p, subst)).collect(),
            Box::new(subst_type(ret, subst)),
            uses.clone(),
        ),
        Type::Opt(inner) => Type::Opt(Box::new(subst_type(inner, subst))),
        Type::Res(ok, err) => Type::Res(
            Box::new(subst_type(ok, subst)),
            Box::new(subst_type(err, subst)),
        ),
        Type::Vec(inner) => Type::Vec(Box::new(subst_type(inner, subst))),
        Type::Iter(inner) => Type::Iter(Box::new(subst_type(inner, subst))),
        Type::Chan(inner) => Type::Chan(Box::new(subst_type(inner, subst))),
        Type::Task(inner) => Type::Task(Box::new(subst_type(inner, subst))),
        Type::Map(k, v) => Type::Map(
            Box::new(subst_type(k, subst)),
            Box::new(subst_type(v, subst)),
        ),
        other => other.clone(),
    }
}

fn unify_type(
    param_ty: &Type,
    arg_ty: &Type,
    tp_set: &HashSet<&str>,
    mangled_origin: &HashMap<String, (String, Vec<Type>)>,
    subst: &mut HashMap<String, Type>,
) {
    match (param_ty, arg_ty) {
        (Type::Named(n), concrete) if tp_set.contains(n.as_str()) => {
            subst.entry(n.clone()).or_insert_with(|| concrete.clone());
        }
        (Type::GenericInst(n1, a1), Type::GenericInst(n2, a2))
            if n1 == n2 && a1.len() == a2.len() =>
        {
            for (x, y) in a1.iter().zip(a2.iter()) {
                unify_type(x, y, tp_set, mangled_origin, subst);
            }
        }
        (Type::GenericInst(n1, a1), Type::Named(mangled)) => {
            if let Some((orig, concrete_args)) = mangled_origin.get(mangled) {
                if orig == n1 && a1.len() == concrete_args.len() {
                    for (x, y) in a1.iter().zip(concrete_args.iter()) {
                        unify_type(x, y, tp_set, mangled_origin, subst);
                    }
                }
            }
        }
        (Type::Tensor(a, _), Type::Tensor(b, _)) => {
            unify_type(a, b, tp_set, mangled_origin, subst);
        }
        (Type::Secret(a), Type::Secret(b)) => unify_type(a, b, tp_set, mangled_origin, subst),
        (Type::Untrusted(a), Type::Untrusted(b)) => unify_type(a, b, tp_set, mangled_origin, subst),
        (Type::Canary(a), Type::Canary(b)) => unify_type(a, b, tp_set, mangled_origin, subst),
        (Type::Uncertain(a), Type::Uncertain(b)) => unify_type(a, b, tp_set, mangled_origin, subst),
        (Type::Fn(pa, ra, _), Type::Fn(pb, rb, _)) if pa.len() == pb.len() => {
            for (a, b) in pa.iter().zip(pb.iter()) {
                unify_type(a, b, tp_set, mangled_origin, subst);
            }
            unify_type(ra, rb, tp_set, mangled_origin, subst);
        }
        (Type::Opt(a), Type::Opt(b)) => unify_type(a, b, tp_set, mangled_origin, subst),
        (Type::Res(a1, a2), Type::Res(b1, b2)) => {
            unify_type(a1, b1, tp_set, mangled_origin, subst);
            unify_type(a2, b2, tp_set, mangled_origin, subst);
        }
        (Type::Vec(a), Type::Vec(b)) => unify_type(a, b, tp_set, mangled_origin, subst),
        (Type::Iter(a), Type::Iter(b)) => unify_type(a, b, tp_set, mangled_origin, subst),
        (Type::Chan(a), Type::Chan(b)) => unify_type(a, b, tp_set, mangled_origin, subst),
        (Type::Map(k1, v1), Type::Map(k2, v2)) => {
            unify_type(k1, k2, tp_set, mangled_origin, subst);
            unify_type(v1, v2, tp_set, mangled_origin, subst);
        }
        _ => {}
    }
}

fn subst_pattern(pat: &mut Pattern, subst: &HashMap<String, Type>) {
    if let Pattern::EnumVariant { type_args, .. } = pat {
        for a in type_args.iter_mut() {
            *a = subst_type(a, subst);
        }
    }
}

fn subst_expr(expr: &mut Expr, subst: &HashMap<String, Type>) {
    match &mut expr.kind {
        ExprKind::Cast { expr: inner, target_ty } => {
            subst_expr(inner, subst);
            *target_ty = subst_type(target_ty, subst);
        }
        ExprKind::Unary { expr: inner, .. }
        | ExprKind::Spawn(inner)
        | ExprKind::Await(inner) => subst_expr(inner, subst),
        ExprKind::Binary { left, right, .. } => {
            subst_expr(left, subst);
            subst_expr(right, subst);
        }
        ExprKind::Call { args, .. } => {
            for a in args {
                subst_expr(a, subst);
            }
        }
        ExprKind::StructLit {
            type_args, fields, ..
        } => {
            for a in type_args.iter_mut() {
                *a = subst_type(a, subst);
            }
            for (_, v) in fields {
                subst_expr(v, subst);
            }
        }
        ExprKind::EnumLit {
            type_args, payload, ..
        } => {
            for a in type_args.iter_mut() {
                *a = subst_type(a, subst);
            }
            if let Some(p) = payload {
                subst_expr(p, subst);
            }
        }
        ExprKind::FieldAccess { object, .. } => subst_expr(object, subst),
        ExprKind::MethodCall { receiver, args, .. } => {
            subst_expr(receiver, subst);
            for a in args {
                subst_expr(a, subst);
            }
        }
        ExprKind::Index { object, index } => {
            subst_expr(object, subst);
            subst_expr(index, subst);
        }
        ExprKind::VecLit { elem_ty, elems } => {
            if let Some(t) = elem_ty {
                *t = subst_type(t, subst);
            }
            for it in elems {
                subst_expr(it, subst);
            }
        }
        ExprKind::MapLit { key_ty, val_ty } => {
            *key_ty = subst_type(key_ty, subst);
            *val_ty = subst_type(val_ty, subst);
        }
        ExprKind::Range { start, end, .. } => {
            subst_expr(start, subst);
            subst_expr(end, subst);
        }
        ExprKind::OptSome(inner)
        | ExprKind::ResOk(inner)
        | ExprKind::ResErr(inner)
        | ExprKind::Try(inner) => {
            subst_expr(inner, subst);
        }
        ExprKind::Closure {
            params,
            ret_ty,
            body,
            ..
        } => {
            for pr in params {
                pr.ty = subst_type(&pr.ty, subst);
            }
            *ret_ty = subst_type(ret_ty, subst);
            for st in body {
                subst_stmt(st, subst);
            }
        }
        ExprKind::If {
            cond,
            then_expr,
            else_expr,
        } => {
            subst_expr(cond, subst);
            subst_expr(then_expr, subst);
            subst_expr(else_expr, subst);
        }
        ExprKind::MatchExpr { scrutinee, arms } => {
            subst_expr(scrutinee, subst);
            for arm in arms {
                subst_pattern(&mut arm.pattern, subst);
                subst_expr(&mut arm.expr, subst);
            }
        }
        ExprKind::FStr(parts) => {
            for part in parts {
                if let FStrPart::Expr(e) = part {
                    subst_expr(e, subst);
                }
            }
        }
        ExprKind::Int(_)
        | ExprKind::UInt(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Str(_)
        | ExprKind::Ident(_)
        | ExprKind::OptNone => {}
    }
}

fn subst_stmt(stmt: &mut Stmt, subst: &HashMap<String, Type>) {
    match stmt {
        Stmt::Let { ty, value, .. } => {
            if let Some(t) = ty {
                *t = subst_type(t, subst);
            }
            subst_expr(value, subst);
        }
        Stmt::Assign { value, .. } | Stmt::FieldAssign { value, .. } => subst_expr(value, subst),
        Stmt::IndexAssign { target, value, .. } => {
            subst_expr(target, subst);
            subst_expr(value, subst);
        }
        Stmt::Expr { expr, .. } => subst_expr(expr, subst),
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            subst_expr(cond, subst);
            for s in then_body {
                subst_stmt(s, subst);
            }
            for s in else_body {
                subst_stmt(s, subst);
            }
        }
        Stmt::While { cond, body, .. } => {
            subst_expr(cond, subst);
            for s in body {
                subst_stmt(s, subst);
            }
        }
        Stmt::For { iter, body, .. } => {
            subst_expr(iter, subst);
            for s in body {
                subst_stmt(s, subst);
            }
        }
        Stmt::Match {
            scrutinee, arms, ..
        } => {
            subst_expr(scrutinee, subst);
            for arm in arms {
                subst_pattern(&mut arm.pattern, subst);
                for s in &mut arm.body {
                    subst_stmt(s, subst);
                }
            }
        }
        Stmt::Scope { body, .. } => {
            for s in body {
                subst_stmt(s, subst);
            }
        }
        Stmt::Mock { handlers, body, .. } => {
            for h in handlers {
                subst_expr(&mut h.handler, subst);
            }
            for s in body {
                subst_stmt(s, subst);
            }
        }
        Stmt::Spawn { args, .. } => {
            for a in args {
                subst_expr(a, subst);
            }
        }
        Stmt::Return { value, .. } => {
            if let Some(v) = value {
                subst_expr(v, subst);
            }
        }
        Stmt::Continue { .. } | Stmt::Break { .. } => {}
    }
}

struct MonoCtx {
    generics: HashMap<String, FnDecl>,
    generic_structs: HashMap<String, StructDecl>,
    generic_enums: HashMap<String, EnumDecl>,
    struct_fields: HashMap<String, HashMap<String, Type>>,
    enum_variants: HashMap<String, HashMap<String, Option<Type>>>,
    mangled_origin: HashMap<String, (String, Vec<Type>)>,
    fn_rets: HashMap<String, Type>,
    const_pins: HashMap<Span, Type>,
    generated_fns: HashSet<String>,
    generated_types: HashSet<String>,
    out_structs: Vec<StructDecl>,
    out_enums: Vec<EnumDecl>,
    queue: Vec<FnDecl>,
    depth: usize,
    instances: usize,
}

impl MonoCtx {
    fn infer_quick_type(&self, expr: &Expr, env: &HashMap<String, Type>) -> Option<Type> {
        if let Some(ty) = self.const_pins.get(&expr.span) {
            return Some(ty.clone());
        }
        match &expr.kind {
            ExprKind::Int(_) => Some(Type::I64),
            ExprKind::UInt(_) => Some(Type::U64),
            ExprKind::Float(_) => Some(Type::F64),
            ExprKind::Bool(_) => Some(Type::Bool),
            ExprKind::Str(_) => Some(Type::Str),
            ExprKind::Ident(n) => env.get(n).cloned(),
            ExprKind::If { then_expr, .. } => self.infer_quick_type(then_expr, env),
            ExprKind::StructLit {
                name, type_args, ..
            } => {
                if type_args.is_empty() {
                    Some(Type::Named(name.clone()))
                } else {
                    Some(Type::GenericInst(name.clone(), type_args.clone()))
                }
            }
            ExprKind::EnumLit {
                enum_name,
                type_args,
                ..
            } => {
                if type_args.is_empty() {
                    Some(Type::Named(enum_name.clone()))
                } else {
                    Some(Type::GenericInst(enum_name.clone(), type_args.clone()))
                }
            }
            ExprKind::FieldAccess { object, field } => {
                let obj_ty = self.infer_quick_type(object, env)?;
                if let Type::Named(sname) = obj_ty {
                    self.struct_fields
                        .get(&sname)
                        .and_then(|fs| fs.get(field).cloned())
                } else {
                    None
                }
            }
            ExprKind::OptSome(inner) => self
                .infer_quick_type(inner, env)
                .map(|t| Type::Opt(Box::new(t))),
            ExprKind::VecLit { elem_ty, elems } => elem_ty
                .clone()
                .or_else(|| elems.first().and_then(|e| self.infer_quick_type(e, env)))
                .map(|t| Type::Vec(Box::new(t))),
            ExprKind::MapLit { key_ty, val_ty } => {
                Some(Type::Map(Box::new(key_ty.clone()), Box::new(val_ty.clone())))
            }
            ExprKind::Closure {
                params,
                ret_ty,
                uses,
                ..
            } => Some(Type::Fn(
                params.iter().map(|p| p.ty.clone()).collect(),
                Box::new(ret_ty.clone()),
                uses.clone(),
            )),
            ExprKind::Call { callee, .. } => self.fn_rets.get(callee).cloned().or_else(|| {
                if let Some(prefix) = callee.strip_suffix("_clone") {
                    if self.mangled_origin.contains_key(prefix) {
                        return Some(Type::Named(prefix.to_string()));
                    }
                }
                if let Some(prefix) = callee.strip_suffix("_from_json") {
                    if self.mangled_origin.contains_key(prefix) {
                        return Some(Type::Res(
                            Box::new(Type::Named(prefix.to_string())),
                            Box::new(Type::Str),
                        ));
                    }
                }
                if callee.ends_with("_to_json") || callee.ends_with("_debug") {
                    return Some(Type::Str);
                }
                if callee.ends_with("_eq") {
                    return Some(Type::Bool);
                }
                None
            }),
            ExprKind::Unary { expr: inner, .. } => self.infer_quick_type(inner, env),
            ExprKind::Binary { op, left, .. } => match op {
                BinOp::Eq
                | BinOp::Ne
                | BinOp::Lt
                | BinOp::Le
                | BinOp::Gt
                | BinOp::Ge
                | BinOp::And
                | BinOp::Or => Some(Type::Bool),
                _ => self.infer_quick_type(left, env),
            },
            _ => None,
        }
    }

    fn instantiate_struct(&mut self, name: &str, args: &[Type]) -> String {
        let resolved_args: Vec<Type> = args.iter().map(|a| self.resolve_type(a)).collect();
        let suffix: Vec<String> = resolved_args.iter().map(|a| a.c_mangled()).collect();
        let mangled = format!("{}__{}", name, suffix.join("__"));
        self.mangled_origin
            .entry(mangled.clone())
            .or_insert_with(|| (name.to_string(), resolved_args.clone()));

        if self.depth >= MAX_MONO_DEPTH || self.instances >= MAX_MONO_INSTANCES {
            return mangled;
        }
        if !self.generated_types.insert(mangled.clone()) {
            return mangled;
        }
        let Some(gen_s) = self.generic_structs.get(name).cloned() else {
            return name.to_string();
        };
        if gen_s.type_params.len() != resolved_args.len() {
            return name.to_string();
        }
        self.instances += 1;
        self.depth += 1;

        let mut subst = HashMap::new();
        for (tp, arg) in gen_s.type_params.iter().zip(resolved_args.iter()) {
            subst.insert(tp.clone(), arg.clone());
        }
        let mut fields = Vec::with_capacity(gen_s.fields.len());
        let mut fmap = HashMap::new();
        for f in &gen_s.fields {
            let sub_ty = subst_type(&f.ty, &subst);
            let final_ty = self.resolve_type(&sub_ty);
            fmap.insert(f.name.clone(), final_ty.clone());
            fields.push(FieldDecl {
                name: f.name.clone(),
                ty: final_ty,
                span: f.span,
            });
        }
        self.struct_fields.insert(mangled.clone(), fmap);
        self.out_structs.push(StructDecl {
            is_pub: gen_s.is_pub,
            is_linear: gen_s.is_linear,
            is_repr_c: gen_s.is_repr_c,
            name: mangled.clone(),
            type_params: Vec::new(),
            type_param_bounds: Vec::new(),
            derives: gen_s.derives.clone(),
            fields,
            span: gen_s.span,
        });
        self.depth -= 1;
        mangled
    }

    fn instantiate_enum(&mut self, name: &str, args: &[Type]) -> String {
        let resolved_args: Vec<Type> = args.iter().map(|a| self.resolve_type(a)).collect();
        let suffix: Vec<String> = resolved_args.iter().map(|a| a.c_mangled()).collect();
        let mangled = format!("{}__{}", name, suffix.join("__"));
        self.mangled_origin
            .entry(mangled.clone())
            .or_insert_with(|| (name.to_string(), resolved_args.clone()));

        if self.depth >= MAX_MONO_DEPTH || self.instances >= MAX_MONO_INSTANCES {
            return mangled;
        }
        if !self.generated_types.insert(mangled.clone()) {
            return mangled;
        }
        let Some(gen_e) = self.generic_enums.get(name).cloned() else {
            return name.to_string();
        };
        if gen_e.type_params.len() != resolved_args.len() {
            return name.to_string();
        }
        self.instances += 1;
        self.depth += 1;

        let mut subst = HashMap::new();
        for (tp, arg) in gen_e.type_params.iter().zip(resolved_args.iter()) {
            subst.insert(tp.clone(), arg.clone());
        }
        let mut variants = Vec::with_capacity(gen_e.variants.len());
        let mut vmap = HashMap::new();
        for v in &gen_e.variants {
            let final_payload = v.payload.as_ref().map(|pt| {
                let sub = subst_type(pt, &subst);
                self.resolve_type(&sub)
            });
            vmap.insert(v.name.clone(), final_payload.clone());
            variants.push(VariantDecl {
                name: v.name.clone(),
                payload: final_payload,
                span: v.span,
            });
        }
        self.enum_variants.insert(mangled.clone(), vmap);
        self.out_enums.push(EnumDecl {
            is_pub: gen_e.is_pub,
            is_repr_c: gen_e.is_repr_c,
            name: mangled.clone(),
            type_params: Vec::new(),
            type_param_bounds: Vec::new(),
            derives: gen_e.derives.clone(),
            variants,
            span: gen_e.span,
        });
        self.depth -= 1;
        mangled
    }

    fn resolve_type(&mut self, ty: &Type) -> Type {
        match ty {
            Type::GenericInst(name, args) => {
                let resolved_args: Vec<Type> = args.iter().map(|a| self.resolve_type(a)).collect();
                if self.generic_structs.contains_key(name) {
                    Type::Named(self.instantiate_struct(name, &resolved_args))
                } else if self.generic_enums.contains_key(name) {
                    Type::Named(self.instantiate_enum(name, &resolved_args))
                } else {
                    Type::GenericInst(name.clone(), resolved_args)
                }
            }
            Type::Tensor(inner, dims) => {
                Type::Tensor(Box::new(self.resolve_type(inner)), dims.clone())
            }
            Type::Secret(inner) => Type::Secret(Box::new(self.resolve_type(inner))),
            Type::Untrusted(inner) => Type::Untrusted(Box::new(self.resolve_type(inner))),
            Type::Canary(inner) => Type::Canary(Box::new(self.resolve_type(inner))),
            Type::Uncertain(inner) => Type::Uncertain(Box::new(self.resolve_type(inner))),
            Type::Opt(inner) => Type::Opt(Box::new(self.resolve_type(inner))),
            Type::Res(ok, err) => Type::Res(
                Box::new(self.resolve_type(ok)),
                Box::new(self.resolve_type(err)),
            ),
            Type::Vec(inner) => Type::Vec(Box::new(self.resolve_type(inner))),
            Type::Iter(inner) => Type::Iter(Box::new(self.resolve_type(inner))),
            Type::Chan(inner) => Type::Chan(Box::new(self.resolve_type(inner))),
            Type::Map(k, v) => Type::Map(
                Box::new(self.resolve_type(k)),
                Box::new(self.resolve_type(v)),
            ),
            Type::Fn(params, ret, uses) => Type::Fn(
                params.iter().map(|p| self.resolve_type(p)).collect(),
                Box::new(self.resolve_type(ret)),
                uses.clone(),
            ),
            other => other.clone(),
        }
    }

    fn rewrite_pattern(&mut self, pat: &mut Pattern, scrutinee_ty: Option<&Type>, env: &mut HashMap<String, Type>) {
        match pat {
            Pattern::EnumVariant {
                enum_name,
                type_args,
                variant,
                binding,
            } => {
                if !type_args.is_empty() && self.generic_enums.contains_key(enum_name.as_str()) {
                    let mangled = self.instantiate_enum(enum_name, type_args);
                    *enum_name = mangled;
                    type_args.clear();
                } else if self.generic_enums.contains_key(enum_name.as_str()) {
                    if let Some(Type::Named(mangled)) = scrutinee_ty {
                        if let Some((orig, _)) = self.mangled_origin.get(mangled) {
                            if orig == enum_name {
                                *enum_name = mangled.clone();
                            }
                        }
                    }
                }
                if let Some(b) = binding {
                    if let Some(vmap) = self.enum_variants.get(enum_name.as_str()) {
                        if let Some(Some(pty)) = vmap.get(variant.as_str()) {
                            env.insert(b.clone(), pty.clone());
                        }
                    }
                }
            }
            Pattern::OptSome(Some(b)) => {
                if let Some(Type::Opt(inner)) = scrutinee_ty {
                    env.insert(b.clone(), (**inner).clone());
                }
            }
            Pattern::ResOk(Some(b)) => {
                if let Some(Type::Res(ok, _)) = scrutinee_ty {
                    env.insert(b.clone(), (**ok).clone());
                }
            }
            Pattern::ResErr(Some(b)) => {
                if let Some(Type::Res(_, err)) = scrutinee_ty {
                    env.insert(b.clone(), (**err).clone());
                }
            }
            _ => {}
        }
    }

    fn try_rewrite_generic_derive_call(
        &mut self,
        callee: &mut String,
        args: &[Expr],
        env: &HashMap<String, Type>,
        expected_ty: Option<&Type>,
    ) {
        let suffixes = ["_to_json", "_from_json", "_eq", "_clone", "_debug"];
        let Some((orig_name, suffix)) = suffixes.iter().find_map(|sfx| {
            callee
                .strip_suffix(sfx)
                .map(|orig| (orig.to_string(), *sfx))
        }) else {
            return;
        };
        let is_gen_struct = self.generic_structs.contains_key(&orig_name);
        let is_gen_enum = self.generic_enums.contains_key(&orig_name);
        if !is_gen_struct && !is_gen_enum {
            return;
        }
        let target_ty = if suffix == "_from_json" {
            match expected_ty {
                Some(Type::Res(ok_ty, _)) => Some(self.resolve_type(ok_ty)),
                _ => None,
            }
        } else {
            args.first()
                .and_then(|a| self.infer_quick_type(a, env))
                .map(|t| self.resolve_type(&t))
        };
        let Some(Type::Named(mangled)) = target_ty else {
            return;
        };
        let matches_orig = self
            .mangled_origin
            .get(&mangled)
            .is_some_and(|(orig, _)| orig == &orig_name);
        if !matches_orig {
            return;
        }
        let new_callee = format!("{}{}", mangled, suffix);
        let ret_ty = match suffix {
            "_to_json" | "_debug" => Type::Str,
            "_eq" => Type::Bool,
            "_clone" => Type::Named(mangled.clone()),
            "_from_json" => Type::Res(Box::new(Type::Named(mangled.clone())), Box::new(Type::Str)),
            _ => unreachable!(),
        };
        self.fn_rets.insert(new_callee.clone(), ret_ty);
        *callee = new_callee;
    }

    fn rewrite_expr(&mut self, expr: &mut Expr, env: &HashMap<String, Type>, expected_ty: Option<&Type>) {
        match &mut expr.kind {
            ExprKind::Cast { expr: inner, target_ty } => {
                self.rewrite_expr(inner, env, None);
                *target_ty = self.resolve_type(target_ty);
            }
            ExprKind::Unary { expr: inner, .. }
            | ExprKind::Spawn(inner)
            | ExprKind::Await(inner) => self.rewrite_expr(inner, env, None),
            ExprKind::Binary { left, right, .. } => {
                self.rewrite_expr(left, env, None);
                self.rewrite_expr(right, env, None);
            }
            ExprKind::Call { callee, args } => {
                for a in args.iter_mut() {
                    self.rewrite_expr(a, env, None);
                }
                if let Some(gen_fn) = self.generics.get(callee).cloned() {
                    let tp_set: HashSet<&str> =
                        gen_fn.type_params.iter().map(|s| s.as_str()).collect();
                    let mut subst: HashMap<String, Type> = HashMap::new();
                    for (param, arg) in gen_fn.params.iter().zip(args.iter()) {
                        if let Some(arg_ty) = self.infer_quick_type(arg, env) {
                            unify_type(&param.ty, &arg_ty, &tp_set, &self.mangled_origin, &mut subst);
                        }
                    }
                    if let Some(exp) = expected_ty {
                        unify_type(&gen_fn.ret_ty, exp, &tp_set, &self.mangled_origin, &mut subst);
                    }
                    if gen_fn.type_params.iter().all(|tp| subst.contains_key(tp))
                        && self.depth < MAX_MONO_DEPTH
                        && self.instances < MAX_MONO_INSTANCES
                    {
                        let resolved_subst: HashMap<String, Type> = subst
                            .iter()
                            .map(|(k, v)| (k.clone(), self.resolve_type(v)))
                            .collect();
                        let suffix: Vec<String> = gen_fn
                            .type_params
                            .iter()
                            .map(|tp| resolved_subst[tp].c_mangled())
                            .collect();
                        let mangled = format!("{}__{}", gen_fn.name, suffix.join("__"));
                        *callee = mangled.clone();
                        if self.generated_fns.insert(mangled.clone()) {
                            self.instances += 1;
                            self.depth += 1;
                            let mut spec = gen_fn.clone();
                            spec.name = mangled.clone();
                            let mut req_impls = Vec::new();
                            for (tp_name, bounds) in &spec.type_param_bounds {
                                if let Some(concrete_ty) = resolved_subst.get(tp_name) {
                                    for tr_name in bounds {
                                        req_impls.push((
                                            concrete_ty.clone(),
                                            tr_name.clone(),
                                            expr.span,
                                        ));
                                    }
                                }
                            }
                            spec.type_params.clear();
                            spec.type_param_bounds.clear();
                            spec.required_trait_impls.extend(req_impls);
                            for p in &mut spec.params {
                                let t = subst_type(&p.ty, &resolved_subst);
                                p.ty = self.resolve_type(&t);
                            }
                            let ret = subst_type(&spec.ret_ty, &resolved_subst);
                            spec.ret_ty = self.resolve_type(&ret);
                            for pre in &mut spec.pre {
                                subst_expr(&mut pre.expr, &resolved_subst);
                            }
                            for post in &mut spec.post {
                                subst_expr(&mut post.expr, &resolved_subst);
                            }
                            for s in &mut spec.body {
                                subst_stmt(s, &resolved_subst);
                            }
                            self.fn_rets.insert(mangled, spec.ret_ty.clone());
                            self.queue.push(spec);
                            self.depth -= 1;
                        }
                    }
                } else {
                    self.try_rewrite_generic_derive_call(callee, args, env, expected_ty);
                }
            }
            ExprKind::StructLit {
                name,
                type_args,
                fields,
            } => {
                for (_, v) in fields.iter_mut() {
                    self.rewrite_expr(v, env, None);
                }
                if self.generic_structs.contains_key(name.as_str()) {
                    if !type_args.is_empty() {
                        let mangled = self.instantiate_struct(name, type_args);
                        *name = mangled;
                        type_args.clear();
                    } else if let Some(Type::Named(mangled)) = expected_ty {
                        if let Some((orig, _)) = self.mangled_origin.get(mangled) {
                            if orig == name {
                                *name = mangled.clone();
                            }
                        }
                    } else if let Some(gen_s) = self.generic_structs.get(name.as_str()).cloned() {
                        let tp_set: HashSet<&str> =
                            gen_s.type_params.iter().map(|s| s.as_str()).collect();
                        let mut subst = HashMap::new();
                        for (fname, fexpr) in fields.iter() {
                            if let Some(fdecl) = gen_s.fields.iter().find(|fd| fd.name == *fname) {
                                if let Some(fty) = self.infer_quick_type(fexpr, env) {
                                    unify_type(&fdecl.ty, &fty, &tp_set, &self.mangled_origin, &mut subst);
                                }
                            }
                        }
                        if gen_s.type_params.iter().all(|tp| subst.contains_key(tp)) {
                            let inferred: Vec<Type> =
                                gen_s.type_params.iter().map(|tp| subst[tp].clone()).collect();
                            let mangled = self.instantiate_struct(name, &inferred);
                            *name = mangled;
                        }
                    }
                }
            }
            ExprKind::EnumLit {
                enum_name,
                type_args,
                variant,
                payload,
            } => {
                if let Some(p) = payload {
                    self.rewrite_expr(p, env, None);
                }
                if self.generic_enums.contains_key(enum_name.as_str()) {
                    if !type_args.is_empty() {
                        let mangled = self.instantiate_enum(enum_name, type_args);
                        *enum_name = mangled;
                        type_args.clear();
                    } else if let Some(Type::Named(mangled)) = expected_ty {
                        if let Some((orig, _)) = self.mangled_origin.get(mangled) {
                            if orig == enum_name {
                                *enum_name = mangled.clone();
                            }
                        }
                    } else if let Some(gen_e) = self.generic_enums.get(enum_name.as_str()).cloned() {
                        if gen_e.type_params.len() == 1 {
                            if let Some(p) = payload.as_deref() {
                                if let Some(vdecl) = gen_e.variants.iter().find(|vd| vd.name == *variant) {
                                    if let (Some(pty), Some(arg_ty)) = (&vdecl.payload, self.infer_quick_type(p, env)) {
                                        let tp_set: HashSet<&str> =
                                            gen_e.type_params.iter().map(|s| s.as_str()).collect();
                                        let mut subst = HashMap::new();
                                        unify_type(pty, &arg_ty, &tp_set, &self.mangled_origin, &mut subst);
                                        if let Some(t) = subst.get(&gen_e.type_params[0]) {
                                            let mangled = self.instantiate_enum(enum_name, &[t.clone()]);
                                            *enum_name = mangled;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            ExprKind::FieldAccess { object, .. } => self.rewrite_expr(object, env, None),
            ExprKind::MethodCall { receiver, args, .. } => {
                self.rewrite_expr(receiver, env, None);
                for a in args {
                    self.rewrite_expr(a, env, None);
                }
            }
            ExprKind::Index { object, index } => {
                self.rewrite_expr(object, env, None);
                self.rewrite_expr(index, env, None);
            }
            ExprKind::VecLit { elem_ty, elems } => {
                if let Some(t) = elem_ty {
                    *t = self.resolve_type(t);
                }
                for it in elems {
                    self.rewrite_expr(it, env, None);
                }
            }
            ExprKind::MapLit { key_ty, val_ty } => {
                *key_ty = self.resolve_type(key_ty);
                *val_ty = self.resolve_type(val_ty);
            }
            ExprKind::Range { start, end, .. } => {
                self.rewrite_expr(start, env, None);
                self.rewrite_expr(end, env, None);
            }
            ExprKind::OptSome(inner)
            | ExprKind::ResOk(inner)
            | ExprKind::ResErr(inner)
            | ExprKind::Try(inner) => {
                self.rewrite_expr(inner, env, None);
            }
            ExprKind::Closure {
                params,
                ret_ty,
                body,
                ..
            } => {
                let mut inner_env = env.clone();
                for p in params.iter_mut() {
                    p.ty = self.resolve_type(&p.ty);
                    inner_env.insert(p.name.clone(), p.ty.clone());
                }
                *ret_ty = self.resolve_type(ret_ty);
                let ret_clone = ret_ty.clone();
                for st in body {
                    self.rewrite_stmt(st, &mut inner_env, Some(&ret_clone));
                }
            }
            ExprKind::If {
                cond,
                then_expr,
                else_expr,
            } => {
                self.rewrite_expr(cond, env, Some(&Type::Bool));
                self.rewrite_expr(then_expr, env, expected_ty);
                self.rewrite_expr(else_expr, env, expected_ty);
            }
            ExprKind::MatchExpr { scrutinee, arms } => {
                self.rewrite_expr(scrutinee, env, None);
                let scr_ty = self.infer_quick_type(scrutinee, env);
                for arm in arms {
                    let mut ea = env.clone();
                    self.rewrite_pattern(&mut arm.pattern, scr_ty.as_ref(), &mut ea);
                    self.rewrite_expr(&mut arm.expr, &ea, expected_ty);
                }
            }
            ExprKind::FStr(parts) => {
                for part in parts {
                    if let FStrPart::Expr(e) = part {
                        self.rewrite_expr(e, env, None);
                    }
                }
            }
            ExprKind::Int(_)
            | ExprKind::UInt(_)
            | ExprKind::Float(_)
            | ExprKind::Bool(_)
            | ExprKind::Str(_)
            | ExprKind::Ident(_)
            | ExprKind::OptNone => {}
        }
    }

    fn rewrite_stmt(
        &mut self,
        stmt: &mut Stmt,
        env: &mut HashMap<String, Type>,
        fn_ret_ty: Option<&Type>,
    ) {
        match stmt {
            Stmt::Let {
                name, ty, value, ..
            } => {
                let resolved_ty = ty.as_ref().map(|t| self.resolve_type(t));
                if let Some(rt) = &resolved_ty {
                    *ty = Some(rt.clone());
                }
                self.rewrite_expr(value, env, resolved_ty.as_ref());
                if let Some(t) = resolved_ty
                    .or_else(|| self.infer_quick_type(value, env))
                {
                    env.insert(name.clone(), t);
                }
            }
            Stmt::Assign { name, value, .. } => {
                let exp = env.get(name).cloned();
                self.rewrite_expr(value, env, exp.as_ref());
            }
            Stmt::FieldAssign { value, .. } => self.rewrite_expr(value, env, None),
            Stmt::IndexAssign { target, value, .. } => {
                self.rewrite_expr(target, env, None);
                let expected = self.infer_quick_type(target, env);
                self.rewrite_expr(value, env, expected.as_ref());
            }
            Stmt::Expr { expr, .. } => self.rewrite_expr(expr, env, None),
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.rewrite_expr(cond, env, None);
                let mut e1 = env.clone();
                for s in then_body {
                    self.rewrite_stmt(s, &mut e1, fn_ret_ty);
                }
                let mut e2 = env.clone();
                for s in else_body {
                    self.rewrite_stmt(s, &mut e2, fn_ret_ty);
                }
            }
            Stmt::While { cond, body, .. } => {
                self.rewrite_expr(cond, env, None);
                let mut eb = env.clone();
                for s in body {
                    self.rewrite_stmt(s, &mut eb, fn_ret_ty);
                }
            }
            Stmt::For { iter, body, .. } => {
                self.rewrite_expr(iter, env, None);
                let mut eb = env.clone();
                for s in body {
                    self.rewrite_stmt(s, &mut eb, fn_ret_ty);
                }
            }
            Stmt::Match {
                scrutinee, arms, ..
            } => {
                self.rewrite_expr(scrutinee, env, None);
                let scr_ty = self.infer_quick_type(scrutinee, env);
                for arm in arms {
                    let mut ea = env.clone();
                    self.rewrite_pattern(&mut arm.pattern, scr_ty.as_ref(), &mut ea);
                    for s in &mut arm.body {
                        self.rewrite_stmt(s, &mut ea, fn_ret_ty);
                    }
                }
            }
            Stmt::Scope { body, .. } => {
                let mut eb = env.clone();
                for s in body {
                    self.rewrite_stmt(s, &mut eb, fn_ret_ty);
                }
            }
            Stmt::Mock { handlers, body, .. } => {
                for h in handlers {
                    self.rewrite_expr(&mut h.handler, env, None);
                }
                let mut eb = env.clone();
                for s in body {
                    self.rewrite_stmt(s, &mut eb, fn_ret_ty);
                }
            }
            Stmt::Spawn { args, .. } => {
                for a in args {
                    self.rewrite_expr(a, env, None);
                }
            }
            Stmt::Return { value, .. } => {
                if let Some(v) = value {
                    self.rewrite_expr(v, env, fn_ret_ty);
                }
            }
            Stmt::Continue { .. } | Stmt::Break { .. } => {}
        }
    }
}

fn synthesize_default_trait_methods(module: &mut Module) {
    let mut trait_defaults: HashMap<String, Vec<FnDecl>> = HashMap::new();
    for tr in &module.traits {
        let defaults: Vec<FnDecl> = tr
            .methods
            .iter()
            .filter(|m| !m.is_extern)
            .cloned()
            .collect();
        if !defaults.is_empty() {
            trait_defaults.insert(tr.name.clone(), defaults);
        }
    }
    if trait_defaults.is_empty() {
        return;
    }
    for im in &mut module.impls {
        let Some(defaults) = trait_defaults.get(&im.trait_name) else {
            continue;
        };
        let existing: HashSet<String> = im.methods.iter().map(|m| m.name.clone()).collect();
        let mut self_subst = HashMap::new();
        self_subst.insert("Self".to_string(), im.target_ty.clone());
        for def in defaults {
            if existing.contains(&def.name) {
                continue;
            }
            let mut synth = def.clone();
            for p in &mut synth.params {
                p.ty = subst_type(&p.ty, &self_subst);
            }
            synth.ret_ty = subst_type(&synth.ret_ty, &self_subst);
            for pre in &mut synth.pre {
                subst_expr(&mut pre.expr, &self_subst);
            }
            for post in &mut synth.post {
                subst_expr(&mut post.expr, &self_subst);
            }
            for s in &mut synth.body {
                subst_stmt(s, &self_subst);
            }
            im.methods.push(synth);
        }
    }
}

pub fn monomorphize_module(module: &mut Module) {
    synthesize_default_trait_methods(module);
    let has_generics = module.functions.iter().any(|f| !f.type_params.is_empty())
        || module.structs.iter().any(|s| !s.type_params.is_empty())
        || module.enums.iter().any(|e| !e.type_params.is_empty());
    if !has_generics {
        return;
    }

    let mut generic_structs = HashMap::new();
    let mut concrete_structs = Vec::new();
    let mut deferred_derived_generics = Vec::new();
    let mut struct_fields = HashMap::new();
    for s in module.structs.drain(..) {
        if s.type_params.is_empty() {
            let mut fmap = HashMap::new();
            for f in &s.fields {
                fmap.insert(f.name.clone(), f.ty.clone());
            }
            struct_fields.insert(s.name.clone(), fmap);
            concrete_structs.push(s);
        } else {
            if !s.derives.is_empty() {
                // Keep generic structs with #[derive(...)] so checker::check_and_register_derives
                // can emit E202_TYPE_MISMATCH / E201_UNKNOWN_SYMBOL after monomorphization.
                deferred_derived_generics.push(s.clone());
            }
            generic_structs.insert(s.name.clone(), s);
        }
    }

    let mut generic_enums = HashMap::new();
    let mut concrete_enums = Vec::new();
    let mut deferred_derived_enums = Vec::new();
    let mut enum_variants = HashMap::new();
    for e in module.enums.drain(..) {
        if e.type_params.is_empty() {
            let mut vmap = HashMap::new();
            for v in &e.variants {
                vmap.insert(v.name.clone(), v.payload.clone());
            }
            enum_variants.insert(e.name.clone(), vmap);
            concrete_enums.push(e);
        } else {
            if !e.derives.is_empty() {
                // Keep generic enums with #[derive(...)] so checker::check_and_register_derives
                // can emit E202_TYPE_MISMATCH / E201_UNKNOWN_SYMBOL after monomorphization.
                deferred_derived_enums.push(e.clone());
            }
            generic_enums.insert(e.name.clone(), e);
        }
    }

    let mut generics = HashMap::new();
    let mut concrete = Vec::new();
    let mut fn_rets = HashMap::new();
    for f in module.functions.drain(..) {
        if f.type_params.is_empty() {
            fn_rets.insert(f.name.clone(), f.ret_ty.clone());
            concrete.push(f);
        } else {
            generics.insert(f.name.clone(), f);
        }
    }

    let mut ctx = MonoCtx {
        generics,
        generic_structs,
        generic_enums,
        struct_fields,
        enum_variants,
        mangled_origin: HashMap::new(),
        fn_rets,
        const_pins: module.const_pins.clone(),
        generated_fns: HashSet::new(),
        generated_types: HashSet::new(),
        out_structs: Vec::new(),
        out_enums: Vec::new(),
        queue: Vec::new(),
        depth: 0,
        instances: 0,
    };

    // Resolve generic type instantiations in concrete struct/enum definitions
    for s in &mut concrete_structs {
        let mut fmap = HashMap::new();
        for f in &mut s.fields {
            f.ty = ctx.resolve_type(&f.ty);
            fmap.insert(f.name.clone(), f.ty.clone());
        }
        ctx.struct_fields.insert(s.name.clone(), fmap);
    }
    for e in &mut concrete_enums {
        let mut vmap = HashMap::new();
        for v in &mut e.variants {
            if let Some(p) = &mut v.payload {
                *p = ctx.resolve_type(p);
            }
            vmap.insert(v.name.clone(), v.payload.clone());
        }
        ctx.enum_variants.insert(e.name.clone(), vmap);
    }

    // Resolve generic type instantiations in trait/impl signatures & bodies
    for im in &mut module.impls {
        im.target_ty = ctx.resolve_type(&im.target_ty);
        for m in &mut im.methods {
            for p in &mut m.params {
                p.ty = ctx.resolve_type(&p.ty);
            }
            m.ret_ty = ctx.resolve_type(&m.ret_ty);
            let mut env = HashMap::new();
            for p in &m.params {
                env.insert(p.name.clone(), p.ty.clone());
            }
            let ret_clone = m.ret_ty.clone();
            for s in &mut m.body {
                ctx.rewrite_stmt(s, &mut env, Some(&ret_clone));
            }
        }
    }

    // Refresh fn_rets with resolved return types before rewriting bodies
    for f in &mut concrete {
        for p in &mut f.params {
            p.ty = ctx.resolve_type(&p.ty);
        }
        f.ret_ty = ctx.resolve_type(&f.ret_ty);
        ctx.fn_rets.insert(f.name.clone(), f.ret_ty.clone());
    }

    let mut out = Vec::new();
    let mut worklist = concrete;
    while !worklist.is_empty() {
        for mut f in worklist.drain(..) {
            let mut env = HashMap::new();
            for p in &mut f.params {
                p.ty = ctx.resolve_type(&p.ty);
                env.insert(p.name.clone(), p.ty.clone());
            }
            f.ret_ty = ctx.resolve_type(&f.ret_ty);
            ctx.fn_rets.insert(f.name.clone(), f.ret_ty.clone());
            let ret_clone = f.ret_ty.clone();
            for pre in &mut f.pre {
                ctx.rewrite_expr(&mut pre.expr, &env, None);
            }
            for post in &mut f.post {
                let mut penv = env.clone();
                penv.insert(post.result_name.clone(), ret_clone.clone());
                ctx.rewrite_expr(&mut post.expr, &penv, None);
            }
            for s in &mut f.body {
                ctx.rewrite_stmt(s, &mut env, Some(&ret_clone));
            }
            out.push(f);
        }
        worklist.append(&mut ctx.queue);
    }

    deferred_derived_generics
        .retain(|s| !ctx.mangled_origin.values().any(|(orig, _)| orig == &s.name));
    deferred_derived_enums
        .retain(|e| !ctx.mangled_origin.values().any(|(orig, _)| orig == &e.name));
    concrete_structs.append(&mut ctx.out_structs);
    concrete_structs.append(&mut deferred_derived_generics);
    concrete_enums.append(&mut ctx.out_enums);
    concrete_enums.append(&mut deferred_derived_enums);
    module.structs = concrete_structs;
    module.enums = concrete_enums;
    module.functions = out;
}
