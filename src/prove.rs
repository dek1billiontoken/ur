use crate::ast::*;
use crate::diag::json_escape;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::process::{Command, Stdio};

#[derive(Debug, Clone)]
pub struct ProveResult {
    pub fn_name: String,
    pub status: String, // "proved" | "counterexample" | "skipped" | "unsupported"
    pub smt2: String,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ProveOptions {
    pub ieee754: bool,
    pub assume_finite: bool,
}

const SMT_FP64_SORT: &str = "(_ FloatingPoint 11 53)";

fn smt_sort(ty: &Type, ieee754: bool) -> Option<&'static str> {
    match ty {
        Type::I64 | Type::U8 | Type::U32 | Type::U64 => Some("Int"),
        Type::F64 => Some(if ieee754 { SMT_FP64_SORT } else { "Real" }),
        Type::Bool => Some("Bool"),
        _ => None,
    }
}

fn smt_range_axiom(name: &str, ty: &Type) -> Option<String> {
    match ty {
        Type::U8 => Some(format!("(assert (and (>= {} 0) (<= {} 255)))", name, name)),
        Type::U32 => Some(format!(
            "(assert (and (>= {} 0) (<= {} 4294967295)))",
            name, name
        )),
        Type::U64 => Some(format!(
            "(assert (and (>= {} 0) (<= {} 18446744073709551615)))",
            name, name
        )),
        _ => None,
    }
}

/// Formats an Isurus float literal as a valid SMT-LIB2 Real numeral/decimal.
fn format_smt_real(raw: &str) -> Result<String, String> {
    let s = raw.trim().replace('_', "");
    if s.is_empty() {
        return Err("empty float literal in SMT mode".to_string());
    }
    let (neg, body) = if let Some(rest) = s.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix('+') {
        (false, rest)
    } else {
        (false, s.as_str())
    };

    let real_str = if let Some(pos) = body.find(['e', 'E']) {
        let mantissa = &body[..pos];
        let exp: i32 = body[pos + 1..]
            .parse()
            .map_err(|_| format!("invalid float exponent in '{}'", raw))?;
        let (int_part, frac_part) = match mantissa.split_once('.') {
            Some((a, b)) => (a, b),
            None => (mantissa, ""),
        };
        let digits = format!("{}{}", int_part, frac_part);
        let shift = exp - frac_part.len() as i32;
        if shift >= 0 {
            let zeros = "0".repeat(shift as usize);
            format!("{}{}.0", digits.trim_start_matches('0').max("0"), zeros)
        } else {
            let frac_len = (-shift) as usize;
            if digits.len() > frac_len {
                let split = digits.len() - frac_len;
                let left = digits[..split].trim_start_matches('0');
                let left = if left.is_empty() { "0" } else { left };
                format!("{}.{}", left, &digits[split..])
            } else {
                let lead_zeros = "0".repeat(frac_len - digits.len());
                format!("0.{}{}", lead_zeros, digits)
            }
        }
    } else if body.ends_with('.') {
        format!("{}0", body)
    } else if body.starts_with('.') {
        format!("0{}", body)
    } else if body.contains('.') {
        body.to_string()
    } else {
        format!("{}.0", body)
    };

    if neg {
        Ok(format!("(- {})", real_str))
    } else {
        Ok(real_str)
    }
}

struct SmtCtx<'a> {
    module: Option<&'a Module>,
    ieee754: bool,
    real_vars: HashSet<String>,
    has_real: bool,
    has_int: bool,
    has_uf: bool,
    decls: Vec<String>,
    declared_fns: HashSet<String>,
    fresh_id: usize,
}

impl<'a> SmtCtx<'a> {
    fn new(module: Option<&'a Module>, ieee754: bool) -> Self {
        Self {
            module,
            ieee754,
            real_vars: HashSet::new(),
            has_real: false,
            has_int: false,
            has_uf: false,
            decls: Vec::new(),
            declared_fns: HashSet::new(),
            fresh_id: 0,
        }
    }

    fn float_sort(&self) -> &'static str {
        if self.ieee754 {
            SMT_FP64_SORT
        } else {
            "Real"
        }
    }

    fn next_fresh(&mut self, prefix: &str, name: &str) -> String {
        self.fresh_id += 1;
        format!("__{}_{}_{}", prefix, name, self.fresh_id)
    }

    fn find_fn(&self, name: &str) -> Option<&'a FnDecl> {
        self.module
            .and_then(|m| m.functions.iter().find(|f| f.name == name))
    }

    fn is_real_expr(&self, expr: &Expr) -> bool {
        match &expr.kind {
            ExprKind::Float(_) => true,
            ExprKind::Ident(name) => self.real_vars.contains(name),
            ExprKind::Unary {
                op: UnaryOp::Neg,
                expr: inner,
            } => self.is_real_expr(inner),
            ExprKind::Binary { op, left, right } => match op {
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div => {
                    self.is_real_expr(left) || self.is_real_expr(right)
                }
                _ => false,
            },
            ExprKind::Call { callee, .. } => self
                .find_fn(callee)
                .map(|f| matches!(f.ret_ty, Type::F64))
                .unwrap_or(false),
            _ => false,
        }
    }

    fn ensure_callee_declared(&mut self, callee: &str) -> Result<String, String> {
        let fn_decl = self
            .find_fn(callee)
            .ok_or_else(|| format!("unsupported expression in SMT proof model (unknown call '{}')", callee))?;
        let ret_sort = smt_sort(&fn_decl.ret_ty, self.ieee754).ok_or_else(|| {
            format!(
                "call '{}' return type '{}' not supported in SMT mode",
                callee,
                fn_decl.ret_ty.display()
            )
        })?;
        let sym = format!("fn_{}", callee);
        if !self.declared_fns.insert(callee.to_string()) {
            return Ok(sym);
        }
        self.has_uf = true;
        if ret_sort == self.float_sort() {
            self.has_real = true;
        } else if ret_sort == "Int" {
            self.has_int = true;
        }
        let mut arg_sorts = Vec::new();
        for p in &fn_decl.params {
            let s = smt_sort(&p.ty, self.ieee754).ok_or_else(|| {
                format!(
                    "call '{}' param '{}' type '{}' not supported in SMT mode",
                    callee,
                    p.name,
                    p.ty.display()
                )
            })?;
            if s == self.float_sort() {
                self.has_real = true;
            } else if s == "Int" {
                self.has_int = true;
            }
            arg_sorts.push(s);
        }
        self.decls.push(format!(
            "(declare-fun {} ({}) {})",
            sym,
            arg_sorts.join(" "),
            ret_sort
        ));

        // Emit modular contract axiom for pure callees with post-contracts.
        if fn_decl.uses.is_empty() && !fn_decl.post.is_empty() && !fn_decl.params.is_empty() {
            let mut binders = Vec::new();
            let mut call_args = Vec::new();
            let mut c_env = HashMap::new();
            let saved_real = self.real_vars.clone();
            for p in &fn_decl.params {
                let s = smt_sort(&p.ty, self.ieee754).unwrap();
                let psym = format!("p_{}", p.name);
                binders.push(format!("({} {})", psym, s));
                call_args.push(psym.clone());
                c_env.insert(p.name.clone(), psym);
                if matches!(p.ty, Type::F64) {
                    self.real_vars.insert(p.name.clone());
                } else {
                    self.real_vars.remove(&p.name);
                }
            }
            let mut pre_clauses = Vec::new();
            for pre in &fn_decl.pre {
                if let Ok(p_smt) = self.expr_to_smt(&pre.expr, &c_env) {
                    pre_clauses.push(p_smt);
                }
            }
            let mut post_clauses = Vec::new();
            for post in &fn_decl.post {
                let mut penv = c_env.clone();
                penv.insert(post.result_name.clone(), "__res".to_string());
                if matches!(fn_decl.ret_ty, Type::F64) {
                    self.real_vars.insert(post.result_name.clone());
                } else {
                    self.real_vars.remove(&post.result_name);
                }
                if let Ok(po_smt) = self.expr_to_smt(&post.expr, &penv) {
                    post_clauses.push(po_smt);
                }
            }
            self.real_vars = saved_real;

            if !post_clauses.is_empty() {
                let post_body = if post_clauses.len() == 1 {
                    post_clauses[0].clone()
                } else {
                    format!("(and {})", post_clauses.join(" "))
                };
                let let_body = format!(
                    "(let ((__res ({} {}))) {})",
                    sym,
                    call_args.join(" "),
                    post_body
                );
                let body = if pre_clauses.is_empty() {
                    let_body
                } else {
                    let pre_body = if pre_clauses.len() == 1 {
                        pre_clauses[0].clone()
                    } else {
                        format!("(and {})", pre_clauses.join(" "))
                    };
                    format!("(=> {} {})", pre_body, let_body)
                };
                self.decls
                    .push(format!("; contract axiom for fn {}", callee));
                self.decls
                    .push(format!("(assert (forall ({}) {}))", binders.join(" "), body));
            }
        }
        Ok(sym)
    }

    fn ensure_vec_len_declared(&mut self) -> &'static str {
        const SYM: &str = "isurus_vec_len";
        if self.declared_fns.insert(SYM.to_string()) {
            self.has_uf = true;
            self.has_int = true;
            self.decls
                .push("(declare-fun isurus_vec_len (Int) Int)".to_string());
            self.decls
                .push("; vec length non-negativity axiom".to_string());
            self.decls
                .push("(assert (forall ((__v Int)) (>= (isurus_vec_len __v) 0)))".to_string());
        }
        SYM
    }

    fn ensure_str_len_declared(&mut self) -> &'static str {
        const SYM: &str = "isurus_str_len";
        if self.declared_fns.insert(SYM.to_string()) {
            self.has_uf = true;
            self.has_int = true;
            self.decls
                .push("(declare-fun isurus_str_len (Int) Int)".to_string());
            self.decls
                .push("; str length non-negativity axiom".to_string());
            self.decls
                .push("(assert (forall ((__s Int)) (>= (isurus_str_len __s) 0)))".to_string());
        }
        SYM
    }

    fn ensure_vec_get_declared(&mut self) -> &'static str {
        const SYM: &str = "isurus_vec_get";
        if self.declared_fns.insert(SYM.to_string()) {
            self.has_uf = true;
            self.has_int = true;
            self.ensure_vec_len_declared();
            self.decls
                .push("(declare-fun isurus_vec_get (Int Int) Int)".to_string());
        }
        SYM
    }

    fn ensure_vec_bounds_declared(&mut self) -> &'static str {
        const SYM: &str = "isurus_vec_in_bounds";
        if self.declared_fns.insert(SYM.to_string()) {
            self.has_uf = true;
            self.has_int = true;
            self.ensure_vec_len_declared();
            self.decls
                .push("; vec bounds predicate axiom".to_string());
            self.decls.push(
                "(define-fun isurus_vec_in_bounds ((__v Int) (__i Int)) Bool (and (>= __i 0) (< __i (isurus_vec_len __v))))".to_string(),
            );
        }
        SYM
    }

    fn ensure_slice_len_declared(&mut self) -> &'static str {
        const SYM: &str = "isurus_slice_len";
        if self.declared_fns.insert(SYM.to_string()) {
            self.has_uf = true;
            self.has_int = true;
            self.ensure_vec_len_declared();
            self.decls
                .push("(declare-fun isurus_slice_len (Int Int Int) Int)".to_string());
            self.decls.push(
                "; slice length & bounds axiom: 0 <= start <= end <= len(v) => slice_len(v, start, end) = end - start"
                    .to_string(),
            );
            self.decls.push(
                "(assert (forall ((__v Int) (__s Int) (__e Int)) (=> (and (>= __s 0) (<= __s __e) (<= __e (isurus_vec_len __v))) (and (= (isurus_slice_len __v __s __e) (- __e __s)) (>= (isurus_slice_len __v __s __e) 0)))))".to_string(),
            );
        }
        SYM
    }

    fn expr_to_smt(&mut self, expr: &Expr, env: &HashMap<String, String>) -> Result<String, String> {
        match &expr.kind {
            ExprKind::Int(n) => {
                if *n < 0 {
                    Ok(format!("(- {})", (*n as i128).abs()))
                } else {
                    Ok(format!("{}", n))
                }
            }
            ExprKind::UInt(n) => Ok(format!("{}", n)),
            ExprKind::Float(raw) => {
                self.has_real = true;
                let real_lit = format_smt_real(raw)?;
                if self.ieee754 {
                    Ok(format!("((_ to_fp 11 53) RNE {})", real_lit))
                } else {
                    Ok(real_lit)
                }
            }
            ExprKind::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
            ExprKind::Ident(name) => env
                .get(name)
                .cloned()
                .ok_or_else(|| format!("unbound variable '{}' in SMT proof model", name)),
            ExprKind::Unary { op, expr } => {
                let is_fp = self.ieee754 && self.is_real_expr(expr);
                let inner = self.expr_to_smt(expr, env)?;
                match op {
                    UnaryOp::Neg => {
                        if is_fp {
                            Ok(format!("(fp.neg {})", inner))
                        } else {
                            Ok(format!("(- {})", inner))
                        }
                    }
                    UnaryOp::Not => Ok(format!("(not {})", inner)),
                    UnaryOp::BitNot => {
                        Err("bitwise ~ is not supported in Int SMT mode".to_string())
                    }
                }
            }
            ExprKind::Binary { op, left, right } => {
                let is_real = self.is_real_expr(left) || self.is_real_expr(right);
                let l = self.expr_to_smt(left, env)?;
                let r = self.expr_to_smt(right, env)?;
                let s = if self.ieee754 && is_real {
                    match op {
                        BinOp::Add => format!("(fp.add RNE {} {})", l, r),
                        BinOp::Sub => format!("(fp.sub RNE {} {})", l, r),
                        BinOp::Mul => format!("(fp.mul RNE {} {})", l, r),
                        BinOp::Div => format!("(fp.div RNE {} {})", l, r),
                        BinOp::Mod => {
                            return Err("modulo '%' is not supported for f64/FP in SMT mode"
                                .to_string());
                        }
                        BinOp::Eq => format!("(fp.eq {} {})", l, r),
                        BinOp::Ne => format!("(not (fp.eq {} {}))", l, r),
                        BinOp::Lt => format!("(fp.lt {} {})", l, r),
                        BinOp::Le => format!("(fp.leq {} {})", l, r),
                        BinOp::Gt => format!("(fp.gt {} {})", l, r),
                        BinOp::Ge => format!("(fp.geq {} {})", l, r),
                        BinOp::And => format!("(and {} {})", l, r),
                        BinOp::Or => format!("(or {} {})", l, r),
                        _ => {
                            return Err(format!(
                                "operator '{}' is not supported in SMT mode",
                                op.symbol()
                            ))
                        }
                    }
                } else {
                    match op {
                        BinOp::Add => format!("(+ {} {})", l, r),
                        BinOp::Sub => format!("(- {} {})", l, r),
                        BinOp::Mul => format!("(* {} {})", l, r),
                        BinOp::Div => {
                            if is_real {
                                format!("(/ {} {})", l, r)
                            } else {
                                format!("(div {} {})", l, r)
                            }
                        }
                        BinOp::Mod => {
                            if is_real {
                                return Err("modulo '%' is not supported for f64/Real in SMT mode"
                                    .to_string());
                            }
                            format!("(mod {} {})", l, r)
                        }
                        BinOp::Eq => format!("(= {} {})", l, r),
                        BinOp::Ne => format!("(not (= {} {}))", l, r),
                        BinOp::Lt => format!("(< {} {})", l, r),
                        BinOp::Le => format!("(<= {} {})", l, r),
                        BinOp::Gt => format!("(> {} {})", l, r),
                        BinOp::Ge => format!("(>= {} {})", l, r),
                        BinOp::And => format!("(and {} {})", l, r),
                        BinOp::Or => format!("(or {} {})", l, r),
                        _ => {
                            return Err(format!(
                                "operator '{}' is not supported in SMT mode",
                                op.symbol()
                            ))
                        }
                    }
                };
                Ok(s)
            }
            ExprKind::Call { callee, args } => {
                if self.ieee754 && args.len() == 1 {
                    match callee.as_str() {
                        "is_nan" | "f64_is_nan" => {
                            self.has_real = true;
                            let x = self.expr_to_smt(&args[0], env)?;
                            return Ok(format!("(fp.isNaN {})", x));
                        }
                        "is_inf" | "f64_is_inf" => {
                            self.has_real = true;
                            let x = self.expr_to_smt(&args[0], env)?;
                            return Ok(format!("(fp.isInfinite {})", x));
                        }
                        "is_finite" | "f64_is_finite" => {
                            self.has_real = true;
                            let x = self.expr_to_smt(&args[0], env)?;
                            return Ok(format!(
                                "(not (or (fp.isNaN {}) (fp.isInfinite {})))",
                                x, x
                            ));
                        }
                        _ => {}
                    }
                }
                match (callee.as_str(), args.len()) {
                    ("vec_len", 1) => {
                        let sym = self.ensure_vec_len_declared();
                        let v = self.expr_to_smt(&args[0], env)?;
                        return Ok(format!("({} {})", sym, v));
                    }
                    ("str_len", 1) => {
                        let sym = self.ensure_str_len_declared();
                        let s = self.expr_to_smt(&args[0], env)?;
                        return Ok(format!("({} {})", sym, s));
                    }
                    ("vec_get", 2) => {
                        let sym = self.ensure_vec_get_declared();
                        let v = self.expr_to_smt(&args[0], env)?;
                        let i = self.expr_to_smt(&args[1], env)?;
                        return Ok(format!("({} {} {})", sym, v, i));
                    }
                    ("slice_len", 3) => {
                        let sym = self.ensure_slice_len_declared();
                        let v = self.expr_to_smt(&args[0], env)?;
                        let s = self.expr_to_smt(&args[1], env)?;
                        let e = self.expr_to_smt(&args[2], env)?;
                        return Ok(format!("({} {} {} {})", sym, v, s, e));
                    }
                    ("in_bounds", 2) => {
                        let sym = self.ensure_vec_bounds_declared();
                        let v = self.expr_to_smt(&args[0], env)?;
                        let i = self.expr_to_smt(&args[1], env)?;
                        return Ok(format!("({} {} {})", sym, v, i));
                    }
                    _ => {}
                }
                let sym = self.ensure_callee_declared(callee)?;
                let mut smt_args = Vec::with_capacity(args.len());
                for a in args {
                    smt_args.push(self.expr_to_smt(a, env)?);
                }
                if smt_args.is_empty() {
                    Ok(sym)
                } else {
                    Ok(format!("({} {})", sym, smt_args.join(" ")))
                }
            }
            ExprKind::MethodCall {
                receiver,
                method,
                args,
            } => match (method.as_str(), args.len()) {
                ("len", 0) => {
                    let sym = self.ensure_vec_len_declared();
                    let r = self.expr_to_smt(receiver, env)?;
                    Ok(format!("({} {})", sym, r))
                }
                ("get", 1) => {
                    let sym = self.ensure_vec_get_declared();
                    let r = self.expr_to_smt(receiver, env)?;
                    let i = self.expr_to_smt(&args[0], env)?;
                    Ok(format!("({} {} {})", sym, r, i))
                }
                _ => Err("unsupported method call in SMT proof model".to_string()),
            },
            ExprKind::Index { object, index } => {
                let sym = self.ensure_vec_get_declared();
                let o = self.expr_to_smt(object, env)?;
                let i = self.expr_to_smt(index, env)?;
                Ok(format!("({} {} {})", sym, o, i))
            }
            _ => Err("unsupported expression in SMT proof model".to_string()),
        }
    }

    fn collect_assigned_vars(stmts: &[Stmt], out: &mut Vec<String>) {
        for stmt in stmts {
            match stmt {
                Stmt::Assign { name, .. } => {
                    if !out.contains(name) {
                        out.push(name.clone());
                    }
                }
                Stmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    Self::collect_assigned_vars(then_body, out);
                    Self::collect_assigned_vars(else_body, out);
                }
                Stmt::While { body, .. } | Stmt::For { body, .. } => {
                    Self::collect_assigned_vars(body, out);
                }
                _ => {}
            }
        }
    }

    /// Symbolically evaluates a pure straight-line / branching function body into an SMT return expression.
    fn eval_block_return(
        &mut self,
        stmts: &[Stmt],
        env: &mut HashMap<String, String>,
        top_level: bool,
    ) -> Result<Option<String>, String> {
        for (idx, stmt) in stmts.iter().enumerate() {
            match stmt {
                Stmt::Let { name, ty, value, .. } => {
                    let is_real = matches!(ty, Some(Type::F64)) || self.is_real_expr(value);
                    let v = self.expr_to_smt(value, env)?;
                    if is_real {
                        self.real_vars.insert(name.clone());
                        self.has_real = true;
                    }
                    if top_level && is_real {
                        let sym = self.next_fresh("let", name);
                        self.decls
                            .push(format!("(declare-const {} {})", sym, self.float_sort()));
                        self.decls.push(format!("(assert (= {} {}))", sym, v));
                        env.insert(name.clone(), sym);
                    } else {
                        env.insert(name.clone(), v);
                    }
                }
                Stmt::Assign { name, value, .. } => {
                    let is_real = self.real_vars.contains(name) || self.is_real_expr(value);
                    let v = self.expr_to_smt(value, env)?;
                    if is_real {
                        self.real_vars.insert(name.clone());
                        self.has_real = true;
                    }
                    if top_level && is_real {
                        let sym = self.next_fresh("assign", name);
                        self.decls
                            .push(format!("(declare-const {} {})", sym, self.float_sort()));
                        self.decls.push(format!("(assert (= {} {}))", sym, v));
                        env.insert(name.clone(), sym);
                    } else {
                        env.insert(name.clone(), v);
                    }
                }
                Stmt::IndexAssign { .. } => {
                    return Err("vec element mutation not supported in prover".to_string());
                }
                Stmt::FieldAssign { .. } => {
                    return Err("struct field mutation not supported in prover".to_string());
                }
                Stmt::Return { value: Some(e), .. } => {
                    return Ok(Some(self.expr_to_smt(e, env)?));
                }
                Stmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    let c = self.expr_to_smt(cond, env)?;
                    let mut then_env = env.clone();
                    let mut else_env = env.clone();
                    let then_ret = self.eval_block_return(then_body, &mut then_env, false)?;
                    let else_ret = if else_body.is_empty() {
                        self.eval_block_return(&stmts[idx + 1..], &mut else_env, false)?
                    } else {
                        let r = self.eval_block_return(else_body, &mut else_env, false)?;
                        if r.is_some() {
                            r
                        } else {
                            self.eval_block_return(&stmts[idx + 1..], &mut else_env, false)?
                        }
                    };
                    match (then_ret, else_ret) {
                        (Some(t), Some(e)) => return Ok(Some(format!("(ite {} {} {})", c, t, e))),
                        (Some(t), None) => {
                            let rest =
                                self.eval_block_return(&stmts[idx + 1..], &mut else_env, false)?;
                            if let Some(e) = rest {
                                return Ok(Some(format!("(ite {} {} {})", c, t, e)));
                            }
                            return Err("if branch missing return on fallback path".to_string());
                        }
                        (None, Some(e)) => {
                            let rest =
                                self.eval_block_return(&stmts[idx + 1..], &mut then_env, false)?;
                            if let Some(t) = rest {
                                return Ok(Some(format!("(ite {} {} {})", c, t, e)));
                            }
                            return Err("else branch missing return on fallback path".to_string());
                        }
                        (None, None) => {
                            // Merge variables defined in both branches with ite and continue
                            let mut keys: Vec<String> = then_env
                                .keys()
                                .chain(else_env.keys())
                                .cloned()
                                .collect();
                            keys.sort();
                            keys.dedup();
                            for k in keys {
                                match (then_env.get(&k), else_env.get(&k)) {
                                    (Some(tv), Some(ev)) => {
                                        if tv != ev {
                                            env.insert(k, format!("(ite {} {} {})", c, tv, ev));
                                        } else {
                                            env.insert(k, tv.clone());
                                        }
                                    }
                                    _ => {
                                        // Only defined in one branch (e.g., branch-local `let`);
                                        // do not leak it or synthesize an unbound `v_<k>`.
                                    }
                                }
                            }
                        }
                    }
                }
                Stmt::While { body, .. } | Stmt::For { body, .. } => {
                    // Sound over-approximation (havoc) for loops without invariant annotations.
                    let mut mutated = Vec::new();
                    Self::collect_assigned_vars(body, &mut mutated);
                    if !mutated.is_empty() {
                        self.decls.push(format!(
                            "; loop over-approximated (havoc of mutated vars: {})",
                            mutated.join(", ")
                        ));
                    }
                    for name in mutated {
                        let is_real = self.real_vars.contains(&name);
                        let sort = if is_real { self.float_sort() } else { "Int" };
                        let sym = self.next_fresh("loop", &name);
                        self.decls.push(format!("(declare-const {} {})", sym, sort));
                        env.insert(name, sym);
                    }
                }
                _ => {}
            }
        }
        Ok(None)
    }

    /// Symbolically executes a straight-line / branching statement block without havoc,
    /// updating `env` and tracking variable sorts for inductive loop verification.
    fn exec_block_env(
        &mut self,
        stmts: &[Stmt],
        env: &mut HashMap<String, String>,
        var_sorts: &mut HashMap<String, &'static str>,
        top_level: bool,
    ) -> Result<(), String> {
        for stmt in stmts {
            match stmt {
                Stmt::Let { name, ty, value, .. } => {
                    let is_real = matches!(ty, Some(Type::F64)) || self.is_real_expr(value);
                    let v = self.expr_to_smt(value, env)?;
                    let sort = match ty.as_ref().and_then(|t| smt_sort(t, self.ieee754)) {
                        Some(s) => s,
                        None if is_real => self.float_sort(),
                        None if matches!(value.kind, ExprKind::Bool(_)) => "Bool",
                        None => "Int",
                    };
                    if is_real {
                        self.real_vars.insert(name.clone());
                        self.has_real = true;
                    } else if sort == "Int" {
                        self.has_int = true;
                    }
                    var_sorts.insert(name.clone(), sort);
                    if top_level && is_real {
                        let sym = self.next_fresh("let", name);
                        self.decls
                            .push(format!("(declare-const {} {})", sym, self.float_sort()));
                        self.decls.push(format!("(assert (= {} {}))", sym, v));
                        env.insert(name.clone(), sym);
                    } else {
                        env.insert(name.clone(), v);
                    }
                }
                Stmt::Assign { name, value, .. } => {
                    let is_real = self.real_vars.contains(name) || self.is_real_expr(value);
                    let v = self.expr_to_smt(value, env)?;
                    if is_real {
                        self.real_vars.insert(name.clone());
                        self.has_real = true;
                        var_sorts.insert(name.clone(), self.float_sort());
                    } else if !var_sorts.contains_key(name) {
                        let sort = if matches!(value.kind, ExprKind::Bool(_)) {
                            "Bool"
                        } else {
                            self.has_int = true;
                            "Int"
                        };
                        var_sorts.insert(name.clone(), sort);
                    }
                    if top_level && is_real {
                        let sym = self.next_fresh("assign", name);
                        self.decls
                            .push(format!("(declare-const {} {})", sym, self.float_sort()));
                        self.decls.push(format!("(assert (= {} {}))", sym, v));
                        env.insert(name.clone(), sym);
                    } else {
                        env.insert(name.clone(), v);
                    }
                }
                Stmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    let c = self.expr_to_smt(cond, env)?;
                    let mut then_env = env.clone();
                    let mut else_env = env.clone();
                    self.exec_block_env(then_body, &mut then_env, var_sorts, false)?;
                    self.exec_block_env(else_body, &mut else_env, var_sorts, false)?;
                    let mut keys: Vec<String> = then_env
                        .keys()
                        .chain(else_env.keys())
                        .cloned()
                        .collect();
                    keys.sort();
                    keys.dedup();
                    for k in keys {
                        match (then_env.get(&k), else_env.get(&k)) {
                            (Some(tv), Some(ev)) => {
                                if tv != ev {
                                    env.insert(k, format!("(ite {} {} {})", c, tv, ev));
                                } else {
                                    env.insert(k, tv.clone());
                                }
                            }
                            _ => {
                                // Only defined in one branch (e.g., branch-local `let`);
                                // do not leak it or synthesize an unbound `v_<k>`.
                            }
                        }
                    }
                }
                Stmt::IndexAssign { .. } => {
                    return Err("vec element mutation not supported in prover".to_string());
                }
                Stmt::FieldAssign { .. } => {
                    return Err(
                        "struct field mutation not supported in inductive loop prover".to_string(),
                    );
                }
                Stmt::While {
                    cond,
                    invariants,
                    body,
                    ..
                } => {
                    let mut mutated = Vec::new();
                    Self::collect_assigned_vars(body, &mut mutated);
                    if !invariants.is_empty() {
                        // Summarize nested loop by assuming its invariants and negated guard after havoc.
                        let mut post_clauses = Vec::new();
                        for name in &mutated {
                            let is_real = self.real_vars.contains(name);
                            let sort = if is_real { self.float_sort() } else { "Int" };
                            let sym = self.next_fresh("nloop", name);
                            self.decls.push(format!("(declare-const {} {})", sym, sort));
                            env.insert(name.clone(), sym);
                            var_sorts.insert(name.clone(), sort);
                        }
                        for inv in invariants {
                            post_clauses.push(self.expr_to_smt(inv, env)?);
                        }
                        let guard_exit = self.expr_to_smt(cond, env)?;
                        post_clauses.push(format!("(not {})", guard_exit));
                        self.decls.push(format!(
                            "; nested while loop summarized via invariant (mutated: {})",
                            mutated.join(", ")
                        ));
                        self.decls
                            .push(format!("(assert {})", combine_conj(&post_clauses)));
                    } else {
                        self.decls.push(format!(
                            "; nested while loop over-approximated (havoc: {})",
                            mutated.join(", ")
                        ));
                        for name in mutated {
                            let is_real = self.real_vars.contains(&name);
                            let sort = if is_real { self.float_sort() } else { "Int" };
                            let sym = self.next_fresh("nloop", &name);
                            self.decls.push(format!("(declare-const {} {})", sym, sort));
                            env.insert(name.clone(), sym);
                            var_sorts.insert(name, sort);
                        }
                    }
                }
                Stmt::For {
                    var,
                    iter,
                    invariants,
                    body,
                    ..
                } => {
                    let mut mutated = Vec::new();
                    Self::collect_assigned_vars(body, &mut mutated);
                    if !invariants.is_empty() {
                        let range_bounds = if let ExprKind::Range {
                            start,
                            end,
                            inclusive,
                        } = &iter.kind
                        {
                            Some((
                                self.expr_to_smt(start, env)?,
                                self.expr_to_smt(end, env)?,
                                *inclusive,
                            ))
                        } else {
                            None
                        };
                        let vsym = self.next_fresh("nfor", var);
                        self.has_int = true;
                        self.decls.push(format!("(declare-const {} Int)", vsym));
                        let saved_var = env.insert(var.clone(), vsym.clone());
                        for name in &mutated {
                            if name == var {
                                continue;
                            }
                            let is_real = self.real_vars.contains(name);
                            let sort = if is_real { self.float_sort() } else { "Int" };
                            let sym = self.next_fresh("nloop", name);
                            self.decls.push(format!("(declare-const {} {})", sym, sort));
                            env.insert(name.clone(), sym);
                            var_sorts.insert(name.clone(), sort);
                        }
                        let mut post_clauses = Vec::new();
                        for inv in invariants {
                            post_clauses.push(self.expr_to_smt(inv, env)?);
                        }
                        if let Some((start_smt, end_smt, inclusive)) = range_bounds {
                            post_clauses.push(format!("(>= {} {})", vsym, start_smt));
                            let exit_cmp = if inclusive {
                                format!("(> {} {})", vsym, end_smt)
                            } else {
                                format!("(>= {} {})", vsym, end_smt)
                            };
                            post_clauses.push(exit_cmp);
                        }
                        self.decls.push(format!(
                            "; nested for loop summarized via invariant (iter: {}, mutated: {})",
                            var,
                            mutated.join(", ")
                        ));
                        self.decls
                            .push(format!("(assert {})", combine_conj(&post_clauses)));
                        match saved_var {
                            Some(prev) => {
                                env.insert(var.clone(), prev);
                            }
                            None => {
                                env.remove(var);
                            }
                        }
                    } else {
                        self.decls.push(format!(
                            "; nested for loop over-approximated (havoc: {})",
                            mutated.join(", ")
                        ));
                        for name in mutated {
                            let is_real = self.real_vars.contains(&name);
                            let sort = if is_real { self.float_sort() } else { "Int" };
                            let sym = self.next_fresh("nloop", &name);
                            self.decls.push(format!("(declare-const {} {})", sym, sort));
                            env.insert(name.clone(), sym);
                            var_sorts.insert(name, sort);
                        }
                    }
                }
                Stmt::Return { .. } => {
                    return Err(
                        "early return inside loop prefix/body is not supported in inductive verification"
                            .to_string(),
                    );
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[allow(dead_code)]
pub fn emit_fn_smt2(f: &FnDecl) -> Result<String, String> {
    emit_fn_smt2_ctx(f, None, ProveOptions::default())
}

fn select_smt_logic(ieee754: bool, has_real: bool, has_int: bool, has_uf: bool) -> &'static str {
    if ieee754 && has_real {
        if has_int || has_uf {
            "ALL"
        } else {
            "QF_FP"
        }
    } else if has_real && (has_int || has_uf) {
        "AUFNIRA"
    } else if has_real {
        "QF_NRA"
    } else {
        "ALL"
    }
}

fn combine_conj(clauses: &[String]) -> String {
    if clauses.len() == 1 {
        clauses[0].clone()
    } else {
        format!("(and {})", clauses.join(" "))
    }
}

fn emit_fn_smt2_ctx(
    f: &FnDecl,
    module: Option<&Module>,
    opts: ProveOptions,
) -> Result<String, String> {
    if !f.uses.is_empty() {
        return Err("only pure functions (uses []) can be formally proved".to_string());
    }
    if f.post.is_empty() {
        return Err("function has no post-contract to prove".to_string());
    }
    let ret_sort = smt_sort(&f.ret_ty, opts.ieee754)
        .ok_or_else(|| format!("return type '{}' not supported in SMT mode", f.ret_ty.display()))?;

    let mut ctx = SmtCtx::new(module, opts.ieee754);
    if ret_sort == ctx.float_sort() {
        ctx.has_real = true;
    } else if ret_sort == "Int" {
        ctx.has_int = true;
    }

    let mut env = HashMap::new();
    for p in &f.params {
        let sort = smt_sort(&p.ty, opts.ieee754).ok_or_else(|| {
            format!(
                "param '{}' type '{}' not supported in SMT mode",
                p.name,
                p.ty.display()
            )
        })?;
        if sort == ctx.float_sort() {
            ctx.has_real = true;
            ctx.real_vars.insert(p.name.clone());
        } else if sort == "Int" {
            ctx.has_int = true;
        }
        let sym = format!("v_{}", p.name);
        ctx.decls.push(format!("(declare-const {} {})", sym, sort));
        if let Some(ax) = smt_range_axiom(&sym, &p.ty) {
            ctx.decls.push(ax);
        }
        if opts.ieee754 && opts.assume_finite && matches!(p.ty, Type::F64) {
            ctx.decls.push(format!(
                "(assert (not (or (fp.isNaN {}) (fp.isInfinite {}))))",
                sym, sym
            ));
        }
        env.insert(p.name.clone(), sym);
    }

    let mut pre_lines = Vec::new();
    for pre in &f.pre {
        let pre_smt = ctx.expr_to_smt(&pre.expr, &env)?;
        pre_lines.push(format!("; pre: {}\n(assert {})\n", pre.raw, pre_smt));
    }

    let ret_expr = ctx
        .eval_block_return(&f.body, &mut env, true)?
        .ok_or_else(|| "could not derive symbolic return expression".to_string())?;

    let mut post_clauses = Vec::new();
    let mut post_comments = Vec::new();
    for post in &f.post {
        let mut penv = env.clone();
        penv.insert(post.result_name.clone(), "__isurus_result".to_string());
        if ret_sort == ctx.float_sort() {
            ctx.real_vars.insert(post.result_name.clone());
        } else {
            ctx.real_vars.remove(&post.result_name);
        }
        let p_smt = ctx.expr_to_smt(&post.expr, &penv)?;
        post_comments.push(format!("; post ({}) => {}\n", post.result_name, post.raw));
        post_clauses.push(p_smt);
    }

    let logic = select_smt_logic(ctx.ieee754, ctx.has_real, ctx.has_int, ctx.has_uf);

    let mut out = String::new();
    out.push_str(&format!(
        "; Isurus SMT-LIB2 proof obligation for fn {}\n",
        f.name
    ));
    out.push_str(&format!("(set-logic {})\n", logic));
    for line in &ctx.decls {
        out.push_str(line);
        out.push('\n');
    }
    for line in &pre_lines {
        out.push_str(line);
    }
    out.push_str(&format!("(declare-const __isurus_result {})\n", ret_sort));
    out.push_str(&format!("(assert (= __isurus_result {}))\n", ret_expr));
    for line in &post_comments {
        out.push_str(line);
    }
    let combined = combine_conj(&post_clauses);
    out.push_str(&format!("(assert (not {}))\n", combined));
    out.push_str("(check-sat)\n(get-model)\n");
    Ok(out)
}

/// Inductive verification specification for a single `while` loop.
/// Kept inside `prove.rs` so callers do not need to modify `ast.rs` or `parser.rs`.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct LoopInvariantSpec {
    pub invariants: Vec<Expr>,
}

/// SMT-LIB2 proof obligations for sound inductive verification of a single `while` loop:
/// - `base_case_smt2`: entry state satisfies the invariant (unsat => initiation holds).
/// - `inductive_step_smt2`: invariant /\ guard preserves invariant across body (unsat => consecution holds).
/// - `exit_condition_smt2`: invariant /\ !guard implies postcondition (unsat => exit post holds).
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct LoopInductiveObligations {
    pub base_case_smt2: String,
    pub inductive_step_smt2: String,
    pub exit_condition_smt2: String,
}

fn eval_invariants_smt(
    ctx: &mut SmtCtx<'_>,
    invariants: &[Expr],
    env: &HashMap<String, String>,
) -> Result<String, String> {
    let mut clauses = Vec::with_capacity(invariants.len());
    for inv in invariants {
        clauses.push(ctx.expr_to_smt(inv, env)?);
    }
    Ok(combine_conj(&clauses))
}

fn write_smt_header(
    out: &mut String,
    title: &str,
    logic: &str,
    decls: &[String],
    pre_lines: &[String],
) {
    out.push_str(&format!("; {}\n", title));
    out.push_str(&format!("(set-logic {})\n", logic));
    for line in decls {
        out.push_str(line);
        out.push('\n');
    }
    for line in pre_lines {
        out.push_str(line);
    }
}

/// Emits sound inductive SMT-LIB2 proof obligations (base case, inductive step, exit condition)
/// for a pure function containing a single top-level `while` loop or integer range `for` loop
/// with one or more `invariant` clauses.
#[allow(dead_code)]
pub fn emit_loop_inductive_smt2(
    f: &FnDecl,
    module: Option<&Module>,
    spec: &LoopInvariantSpec,
    opts: ProveOptions,
) -> Result<LoopInductiveObligations, String> {
    if !f.uses.is_empty() {
        return Err("only pure functions (uses []) can be formally proved".to_string());
    }
    if f.post.is_empty() {
        return Err("function has no post-contract to prove".to_string());
    }
    if spec.invariants.is_empty() {
        return Err("loop invariant specification must contain at least one invariant".to_string());
    }
    let ret_sort = smt_sort(&f.ret_ty, opts.ieee754)
        .ok_or_else(|| format!("return type '{}' not supported in SMT mode", f.ret_ty.display()))?;

    enum LoopShape<'a> {
        While {
            cond: &'a Expr,
            body: &'a [Stmt],
        },
        ForRange {
            var: &'a str,
            start: &'a Expr,
            end: &'a Expr,
            inclusive: bool,
            body: &'a [Stmt],
        },
    }

    let loop_idx = f
        .body
        .iter()
        .position(|s| matches!(s, Stmt::While { .. } | Stmt::For { .. }))
        .ok_or_else(|| "function body does not contain a top-level loop".to_string())?;
    let pre_loop = &f.body[..loop_idx];
    let shape = match &f.body[loop_idx] {
        Stmt::While { cond, body, .. } => LoopShape::While { cond, body },
        Stmt::For { var, iter, body, .. } => match &iter.kind {
            ExprKind::Range {
                start,
                end,
                inclusive,
            } => LoopShape::ForRange {
                var: var.as_str(),
                start,
                end,
                inclusive: *inclusive,
                body,
            },
            _ => {
                return Err(
                    "for loop invariant prover only supports integer range loops (a..b / a..=b)"
                        .to_string(),
                )
            }
        },
        _ => unreachable!(),
    };
    let post_loop = &f.body[loop_idx + 1..];

    let mut base_ctx = SmtCtx::new(module, opts.ieee754);
    if ret_sort == base_ctx.float_sort() {
        base_ctx.has_real = true;
    } else if ret_sort == "Int" {
        base_ctx.has_int = true;
    }

    let mut env = HashMap::new();
    let mut var_sorts = HashMap::new();
    let mut var_types: HashMap<String, Type> = HashMap::new();
    for p in &f.params {
        let sort = smt_sort(&p.ty, opts.ieee754).ok_or_else(|| {
            format!(
                "param '{}' type '{}' not supported in SMT mode",
                p.name,
                p.ty.display()
            )
        })?;
        if sort == base_ctx.float_sort() {
            base_ctx.has_real = true;
            base_ctx.real_vars.insert(p.name.clone());
        } else if sort == "Int" {
            base_ctx.has_int = true;
        }
        let sym = format!("v_{}", p.name);
        base_ctx.decls.push(format!("(declare-const {} {})", sym, sort));
        if let Some(ax) = smt_range_axiom(&sym, &p.ty) {
            base_ctx.decls.push(ax);
        }
        if opts.ieee754 && opts.assume_finite && matches!(p.ty, Type::F64) {
            base_ctx.decls.push(format!(
                "(assert (not (or (fp.isNaN {}) (fp.isInfinite {}))))",
                sym, sym
            ));
        }
        var_sorts.insert(p.name.clone(), sort);
        var_types.insert(p.name.clone(), p.ty.clone());
        env.insert(p.name.clone(), sym);
    }

    let mut pre_lines = Vec::new();
    for pre in &f.pre {
        let pre_smt = base_ctx.expr_to_smt(&pre.expr, &env)?;
        pre_lines.push(format!("; pre: {}\n(assert {})\n", pre.raw, pre_smt));
    }

    // Symbolically execute straight-line/branching statements before the loop.
    base_ctx.exec_block_env(pre_loop, &mut env, &mut var_sorts, true)?;
    for stmt in pre_loop {
        if let Stmt::Let {
            name,
            ty: Some(ty),
            ..
        } = stmt
        {
            var_types.insert(name.clone(), ty.clone());
        }
    }

    // For range loops, evaluate cached start/end bounds in the pre-loop environment
    // and bind the loop variable to its entry value for the initiation obligation.
    let mut entry_end_smt: Option<String> = None;
    if let LoopShape::ForRange {
        var, start, end, ..
    } = &shape
    {
        let start_smt = base_ctx.expr_to_smt(start, &env)?;
        let end_smt = base_ctx.expr_to_smt(end, &env)?;
        env.insert((*var).to_string(), start_smt);
        var_sorts.insert((*var).to_string(), "Int");
        var_types.insert((*var).to_string(), Type::I64);
        base_ctx.has_int = true;
        entry_end_smt = Some(end_smt);
    }

    let loop_body: &[Stmt] = match &shape {
        LoopShape::While { body, .. } => body,
        LoopShape::ForRange { body, .. } => body,
    };
    let mut mutated = Vec::new();
    SmtCtx::collect_assigned_vars(loop_body, &mut mutated);
    if let LoopShape::ForRange { var, .. } = &shape {
        if !mutated.iter().any(|n| n == var) {
            mutated.push((*var).to_string());
        }
    }

    // Clone shared prefix state for independent inductive-step and exit-condition emission.
    let mut step_ctx = SmtCtx {
        module,
        ieee754: opts.ieee754,
        real_vars: base_ctx.real_vars.clone(),
        has_real: base_ctx.has_real,
        has_int: base_ctx.has_int,
        has_uf: base_ctx.has_uf,
        decls: base_ctx.decls.clone(),
        declared_fns: base_ctx.declared_fns.clone(),
        fresh_id: base_ctx.fresh_id,
    };
    let mut exit_ctx = SmtCtx {
        module,
        ieee754: opts.ieee754,
        real_vars: base_ctx.real_vars.clone(),
        has_real: base_ctx.has_real,
        has_int: base_ctx.has_int,
        has_uf: base_ctx.has_uf,
        decls: base_ctx.decls.clone(),
        declared_fns: base_ctx.declared_fns.clone(),
        fresh_id: base_ctx.fresh_id,
    };

    // 1. Base case (initiation): pre /\ entry_state => inv
    let inv_entry = eval_invariants_smt(&mut base_ctx, &spec.invariants, &env)?;
    let base_logic = select_smt_logic(
        base_ctx.ieee754,
        base_ctx.has_real,
        base_ctx.has_int,
        base_ctx.has_uf,
    );
    let mut base_case_smt2 = String::new();
    write_smt_header(
        &mut base_case_smt2,
        &format!("Isurus inductive loop base case for fn {}", f.name),
        base_logic,
        &base_ctx.decls,
        &pre_lines,
    );
    base_case_smt2.push_str("; base case: assert negation of loop invariant on entry\n");
    base_case_smt2.push_str(&format!("(assert (not {}))\n", inv_entry));
    base_case_smt2.push_str("(check-sat)\n(get-model)\n");

    // 2. Inductive step (consecution): pre /\ inv /\ guard /\ body => inv'
    let mut step_env = env.clone();
    let mut step_sorts = var_sorts.clone();
    for name in &mutated {
        let sort = *step_sorts.get(name).unwrap_or(&if step_ctx.real_vars.contains(name) {
            step_ctx.float_sort()
        } else {
            step_ctx.has_int = true;
            "Int"
        });
        let sym = format!("st_{}", name);
        step_ctx.decls.push(format!("(declare-const {} {})", sym, sort));
        if let Some(ty) = var_types.get(name) {
            if let Some(ax) = smt_range_axiom(&sym, ty) {
                step_ctx.decls.push(ax);
            }
        }
        if opts.ieee754 && opts.assume_finite && sort == step_ctx.float_sort() {
            step_ctx.decls.push(format!(
                "(assert (not (or (fp.isNaN {}) (fp.isInfinite {}))))",
                sym, sym
            ));
        }
        step_env.insert(name.clone(), sym);
    }
    let inv_before = eval_invariants_smt(&mut step_ctx, &spec.invariants, &step_env)?;
    let guard_step = match &shape {
        LoopShape::While { cond, .. } => step_ctx.expr_to_smt(cond, &step_env)?,
        LoopShape::ForRange { var, inclusive, .. } => {
            let v = step_env
                .get(*var)
                .cloned()
                .ok_or_else(|| format!("unbound range loop variable '{}'", var))?;
            let end_smt = entry_end_smt
                .clone()
                .ok_or_else(|| "missing cached range end bound".to_string())?;
            if *inclusive {
                format!("(<= {} {})", v, end_smt)
            } else {
                format!("(< {} {})", v, end_smt)
            }
        }
    };
    step_ctx.exec_block_env(loop_body, &mut step_env, &mut step_sorts, false)?;
    if let LoopShape::ForRange { var, .. } = &shape {
        let cur = step_env
            .get(*var)
            .cloned()
            .unwrap_or_else(|| format!("st_{}", var));
        step_env.insert((*var).to_string(), format!("(+ {} 1)", cur));
    }
    let inv_after = eval_invariants_smt(&mut step_ctx, &spec.invariants, &step_env)?;
    let step_logic = select_smt_logic(
        step_ctx.ieee754,
        step_ctx.has_real,
        step_ctx.has_int,
        step_ctx.has_uf,
    );
    let mut inductive_step_smt2 = String::new();
    write_smt_header(
        &mut inductive_step_smt2,
        &format!("Isurus inductive loop step for fn {}", f.name),
        step_logic,
        &step_ctx.decls,
        &pre_lines,
    );
    inductive_step_smt2.push_str("; inductive hypothesis: invariant /\\ guard\n");
    inductive_step_smt2.push_str(&format!("(assert {})\n", inv_before));
    inductive_step_smt2.push_str(&format!("(assert {})\n", guard_step));
    inductive_step_smt2.push_str("; inductive conclusion: assert negation of invariant after body\n");
    inductive_step_smt2.push_str(&format!("(assert (not {}))\n", inv_after));
    inductive_step_smt2.push_str("(check-sat)\n(get-model)\n");

    // 3. Exit condition: pre /\ inv /\ !guard /\ post_loop => post
    let mut exit_env = env;
    for name in &mutated {
        let sort = *var_sorts.get(name).unwrap_or(&if exit_ctx.real_vars.contains(name) {
            exit_ctx.float_sort()
        } else {
            exit_ctx.has_int = true;
            "Int"
        });
        let sym = format!("ex_{}", name);
        exit_ctx.decls.push(format!("(declare-const {} {})", sym, sort));
        if let Some(ty) = var_types.get(name) {
            if let Some(ax) = smt_range_axiom(&sym, ty) {
                exit_ctx.decls.push(ax);
            }
        }
        if opts.ieee754 && opts.assume_finite && sort == exit_ctx.float_sort() {
            exit_ctx.decls.push(format!(
                "(assert (not (or (fp.isNaN {}) (fp.isInfinite {}))))",
                sym, sym
            ));
        }
        exit_env.insert(name.clone(), sym);
    }
    let inv_exit = eval_invariants_smt(&mut exit_ctx, &spec.invariants, &exit_env)?;
    let guard_exit = match &shape {
        LoopShape::While { cond, .. } => exit_ctx.expr_to_smt(cond, &exit_env)?,
        LoopShape::ForRange { var, inclusive, .. } => {
            let v = exit_env
                .get(*var)
                .cloned()
                .ok_or_else(|| format!("unbound range loop variable '{}'", var))?;
            let end_smt = entry_end_smt
                .clone()
                .ok_or_else(|| "missing cached range end bound".to_string())?;
            if *inclusive {
                format!("(<= {} {})", v, end_smt)
            } else {
                format!("(< {} {})", v, end_smt)
            }
        }
    };
    let ret_expr = exit_ctx
        .eval_block_return(post_loop, &mut exit_env, true)?
        .ok_or_else(|| "could not derive symbolic return expression after loop".to_string())?;
    let mut post_clauses = Vec::new();
    let mut post_comments = Vec::new();
    for post in &f.post {
        let mut penv = exit_env.clone();
        penv.insert(post.result_name.clone(), "__isurus_result".to_string());
        if ret_sort == exit_ctx.float_sort() {
            exit_ctx.real_vars.insert(post.result_name.clone());
        } else {
            exit_ctx.real_vars.remove(&post.result_name);
        }
        let p_smt = exit_ctx.expr_to_smt(&post.expr, &penv)?;
        post_comments.push(format!("; post ({}) => {}\n", post.result_name, post.raw));
        post_clauses.push(p_smt);
    }
    let exit_logic = select_smt_logic(
        exit_ctx.ieee754,
        exit_ctx.has_real,
        exit_ctx.has_int,
        exit_ctx.has_uf,
    );
    let mut exit_condition_smt2 = String::new();
    write_smt_header(
        &mut exit_condition_smt2,
        &format!("Isurus inductive loop exit condition for fn {}", f.name),
        exit_logic,
        &exit_ctx.decls,
        &pre_lines,
    );
    exit_condition_smt2.push_str("; exit hypothesis: invariant /\\ (not guard)\n");
    exit_condition_smt2.push_str(&format!("(assert {})\n", inv_exit));
    exit_condition_smt2.push_str(&format!("(assert (not {}))\n", guard_exit));
    exit_condition_smt2.push_str(&format!("(declare-const __isurus_result {})\n", ret_sort));
    exit_condition_smt2.push_str(&format!("(assert (= __isurus_result {}))\n", ret_expr));
    for line in &post_comments {
        exit_condition_smt2.push_str(line);
    }
    exit_condition_smt2.push_str(&format!("(assert (not {}))\n", combine_conj(&post_clauses)));
    exit_condition_smt2.push_str("(check-sat)\n(get-model)\n");

    Ok(LoopInductiveObligations {
        base_case_smt2,
        inductive_step_smt2,
        exit_condition_smt2,
    })
}

fn run_z3(smt2: &str) -> Result<(String, String), String> {
    let mut child = Command::new("z3")
        .arg("-in")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "z3 not found on PATH; install Z3 or run with --emit-smt2".to_string())?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(smt2.as_bytes());
    }
    let output = child.wait_with_output().map_err(|e| format!("z3 failed: {}", e))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let first_line = stdout.lines().next().unwrap_or("").trim();
    match first_line {
        "unsat" => Ok(("proved".to_string(), "all post-contracts hold for every valid input".to_string())),
        "sat" => {
            if smt2.contains("; loop over-approximated") {
                Ok((
                    "skipped".to_string(),
                    "inconclusive: loop over-approximated (havoc) without invariant".to_string(),
                ))
            } else {
                Ok(("counterexample".to_string(), stdout))
            }
        }
        _ => Ok(("skipped".to_string(), format!("unexpected z3 output: {}", stdout))),
    }
}

/* ============================================================================
 * Sound built-in interval / constant-propagation prover fallback (no Z3)
 * ============================================================================ */

const MAX_INTERVAL_PATHS: usize = 64;
const MAX_INTERVAL_DEPTH: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Iv {
    min: i128,
    max: i128,
}

impl Iv {
    fn for_type(ty: &Type) -> Option<Self> {
        match ty {
            Type::I64 => Some(Self {
                min: i64::MIN as i128,
                max: i64::MAX as i128,
            }),
            Type::U8 => Some(Self {
                min: 0,
                max: u8::MAX as i128,
            }),
            Type::U32 => Some(Self {
                min: 0,
                max: u32::MAX as i128,
            }),
            Type::U64 => Some(Self {
                min: 0,
                max: u64::MAX as i128,
            }),
            _ => None,
        }
    }

    fn exact(v: i128) -> Self {
        Self { min: v, max: v }
    }

    fn intersect(self, other: Self) -> Option<Self> {
        let min = self.min.max(other.min);
        let max = self.max.min(other.max);
        if min <= max {
            Some(Self { min, max })
        } else {
            None
        }
    }

    fn singleton(self) -> Option<i128> {
        (self.min == self.max).then_some(self.min)
    }
}

#[derive(Debug, Clone)]
struct ProvEnv {
    vars: HashMap<String, Iv>,
}

enum NarrowStatus {
    Possible,
    Impossible,
}

fn flip_cmp(op: BinOp) -> Option<BinOp> {
    match op {
        BinOp::Eq => Some(BinOp::Eq),
        BinOp::Ne => Some(BinOp::Ne),
        BinOp::Lt => Some(BinOp::Gt),
        BinOp::Le => Some(BinOp::Ge),
        BinOp::Gt => Some(BinOp::Lt),
        BinOp::Ge => Some(BinOp::Le),
        _ => None,
    }
}

fn negate_cmp(op: BinOp) -> Option<BinOp> {
    match op {
        BinOp::Eq => Some(BinOp::Ne),
        BinOp::Ne => Some(BinOp::Eq),
        BinOp::Lt => Some(BinOp::Ge),
        BinOp::Le => Some(BinOp::Gt),
        BinOp::Gt => Some(BinOp::Le),
        BinOp::Ge => Some(BinOp::Lt),
        _ => None,
    }
}

fn eval_iv(expr: &Expr, env: &ProvEnv) -> Option<Iv> {
    match &expr.kind {
        ExprKind::Int(n) => Some(Iv::exact(*n as i128)),
        ExprKind::UInt(n) => Some(Iv::exact(*n as i128)),
        ExprKind::Ident(name) => env.vars.get(name).copied(),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => {
            let iv = eval_iv(inner, env)?;
            Some(Iv {
                min: iv.max.checked_neg()?,
                max: iv.min.checked_neg()?,
            })
        }
        ExprKind::Binary { op, left, right } => {
            let l = eval_iv(left, env)?;
            let r = eval_iv(right, env)?;
            match op {
                BinOp::Add => Some(Iv {
                    min: l.min.checked_add(r.min)?,
                    max: l.max.checked_add(r.max)?,
                }),
                BinOp::Sub => Some(Iv {
                    min: l.min.checked_sub(r.max)?,
                    max: l.max.checked_sub(r.min)?,
                }),
                BinOp::Mul => {
                    let p1 = l.min.checked_mul(r.min)?;
                    let p2 = l.min.checked_mul(r.max)?;
                    let p3 = l.max.checked_mul(r.min)?;
                    let p4 = l.max.checked_mul(r.max)?;
                    Some(Iv {
                        min: p1.min(p2).min(p3).min(p4),
                        max: p1.max(p2).max(p3).max(p4),
                    })
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn eval_bool_iv(expr: &Expr, env: &ProvEnv) -> Option<bool> {
    match &expr.kind {
        ExprKind::Bool(b) => Some(*b),
        ExprKind::Unary {
            op: UnaryOp::Not,
            expr: inner,
        } => eval_bool_iv(inner, env).map(|b| !b),
        ExprKind::Binary {
            op: BinOp::And,
            left,
            right,
        } => match (eval_bool_iv(left, env), eval_bool_iv(right, env)) {
            (Some(false), _) | (_, Some(false)) => Some(false),
            (Some(true), Some(true)) => Some(true),
            _ => None,
        },
        ExprKind::Binary {
            op: BinOp::Or,
            left,
            right,
        } => match (eval_bool_iv(left, env), eval_bool_iv(right, env)) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        },
        ExprKind::Binary { op, left, right } => {
            let l = eval_iv(left, env)?;
            let r = eval_iv(right, env)?;
            match op {
                BinOp::Eq => {
                    if let (Some(a), Some(b)) = (l.singleton(), r.singleton()) {
                        Some(a == b)
                    } else if l.max < r.min || r.max < l.min {
                        Some(false)
                    } else {
                        None
                    }
                }
                BinOp::Ne => {
                    if let (Some(a), Some(b)) = (l.singleton(), r.singleton()) {
                        Some(a != b)
                    } else if l.max < r.min || r.max < l.min {
                        Some(true)
                    } else {
                        None
                    }
                }
                BinOp::Lt => {
                    if l.max < r.min {
                        Some(true)
                    } else if l.min >= r.max {
                        Some(false)
                    } else {
                        None
                    }
                }
                BinOp::Le => {
                    if l.max <= r.min {
                        Some(true)
                    } else if l.min > r.max {
                        Some(false)
                    } else {
                        None
                    }
                }
                BinOp::Gt => {
                    if l.min > r.max {
                        Some(true)
                    } else if l.max <= r.min {
                        Some(false)
                    } else {
                        None
                    }
                }
                BinOp::Ge => {
                    if l.min >= r.max {
                        Some(true)
                    } else if l.max < r.min {
                        Some(false)
                    } else {
                        None
                    }
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn narrow_var_cmp(env: &mut ProvEnv, name: &str, op: BinOp, rhs: Iv) -> NarrowStatus {
    let Some(cur) = env.vars.get(name).copied() else {
        return NarrowStatus::Possible;
    };
    let next = match op {
        BinOp::Eq => cur.intersect(rhs),
        BinOp::Ne => {
            if let Some(k) = rhs.singleton() {
                if cur.min == k && cur.max == k {
                    None
                } else if cur.min == k {
                    Some(Iv {
                        min: k.saturating_add(1),
                        max: cur.max,
                    })
                } else if cur.max == k {
                    Some(Iv {
                        min: cur.min,
                        max: k.saturating_sub(1),
                    })
                } else {
                    Some(cur)
                }
            } else {
                Some(cur)
            }
        }
        BinOp::Lt => cur.intersect(Iv {
            min: i128::MIN,
            max: rhs.max.saturating_sub(1),
        }),
        BinOp::Le => cur.intersect(Iv {
            min: i128::MIN,
            max: rhs.max,
        }),
        BinOp::Gt => cur.intersect(Iv {
            min: rhs.min.saturating_add(1),
            max: i128::MAX,
        }),
        BinOp::Ge => cur.intersect(Iv {
            min: rhs.min,
            max: i128::MAX,
        }),
        _ => Some(cur),
    };
    match next {
        Some(iv) => {
            env.vars.insert(name.to_string(), iv);
            NarrowStatus::Possible
        }
        None => NarrowStatus::Impossible,
    }
}

fn narrow_expr_iv(env: &mut ProvEnv, expr: &Expr, truth: bool) -> NarrowStatus {
    if let Some(known) = eval_bool_iv(expr, env) {
        return if known == truth {
            NarrowStatus::Possible
        } else {
            NarrowStatus::Impossible
        };
    }
    match &expr.kind {
        ExprKind::Unary {
            op: UnaryOp::Not,
            expr: inner,
        } => narrow_expr_iv(env, inner, !truth),
        ExprKind::Binary {
            op: BinOp::And,
            left,
            right,
        } => {
            if truth {
                if matches!(narrow_expr_iv(env, left, true), NarrowStatus::Impossible) {
                    return NarrowStatus::Impossible;
                }
                narrow_expr_iv(env, right, true)
            } else {
                match (eval_bool_iv(left, env), eval_bool_iv(right, env)) {
                    (Some(true), _) => narrow_expr_iv(env, right, false),
                    (_, Some(true)) => narrow_expr_iv(env, left, false),
                    _ => NarrowStatus::Possible,
                }
            }
        }
        ExprKind::Binary {
            op: BinOp::Or,
            left,
            right,
        } => {
            if !truth {
                if matches!(narrow_expr_iv(env, left, false), NarrowStatus::Impossible) {
                    return NarrowStatus::Impossible;
                }
                narrow_expr_iv(env, right, false)
            } else {
                match (eval_bool_iv(left, env), eval_bool_iv(right, env)) {
                    (Some(false), _) => narrow_expr_iv(env, right, true),
                    (_, Some(false)) => narrow_expr_iv(env, left, true),
                    _ => NarrowStatus::Possible,
                }
            }
        }
        ExprKind::Binary { op, left, right } => {
            let eff_op = if truth {
                *op
            } else {
                match negate_cmp(*op) {
                    Some(o) => o,
                    None => return NarrowStatus::Possible,
                }
            };
            if let ExprKind::Ident(name) = &left.kind {
                if let Some(rv) = eval_iv(right, env) {
                    if matches!(narrow_var_cmp(env, name, eff_op, rv), NarrowStatus::Impossible) {
                        return NarrowStatus::Impossible;
                    }
                }
            }
            if let ExprKind::Ident(name) = &right.kind {
                if let (Some(flipped), Some(lv)) = (flip_cmp(eff_op), eval_iv(left, env)) {
                    if matches!(narrow_var_cmp(env, name, flipped, lv), NarrowStatus::Impossible) {
                        return NarrowStatus::Impossible;
                    }
                }
            }
            NarrowStatus::Possible
        }
        _ => NarrowStatus::Possible,
    }
}

fn collect_paths(
    stmts: &[Stmt],
    env: ProvEnv,
    param_names: &[&str],
    returns: &mut Vec<(ProvEnv, Iv)>,
    fallthroughs: &mut Vec<ProvEnv>,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_INTERVAL_DEPTH || returns.len() + fallthroughs.len() >= MAX_INTERVAL_PATHS {
        return Err("path limit exceeded in interval prover".to_string());
    }
    let mut active = vec![env];
    for stmt in stmts {
        let mut next_active = Vec::new();
        for mut cur in active {
            match stmt {
                Stmt::Let { name, value, .. } | Stmt::Assign { name, value, .. } => {
                    if param_names.contains(&name.as_str()) {
                        return Err("parameter shadowing/mutation not supported in interval prover".to_string());
                    }
                    let iv = eval_iv(value, &cur)
                        .ok_or_else(|| "unsupported expression in interval prover".to_string())?;
                    cur.vars.insert(name.clone(), iv);
                    next_active.push(cur);
                }
                Stmt::IndexAssign { .. } => {
                    return Err("vec element mutation not supported in prover".to_string());
                }
                Stmt::FieldAssign { .. } => {
                    return Err("struct field mutation not supported in interval prover".to_string());
                }
                Stmt::Return { value: Some(e), .. } => {
                    let ret_iv = eval_iv(e, &cur)
                        .ok_or_else(|| "unsupported return expression in interval prover".to_string())?;
                    if returns.len() >= MAX_INTERVAL_PATHS {
                        return Err("path limit exceeded in interval prover".to_string());
                    }
                    returns.push((cur, ret_iv));
                }
                Stmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    let mut then_env = cur.clone();
                    if matches!(narrow_expr_iv(&mut then_env, cond, true), NarrowStatus::Possible) {
                        collect_paths(then_body, then_env, param_names, returns, &mut next_active, depth + 1)?;
                    }
                    let mut else_env = cur;
                    if matches!(narrow_expr_iv(&mut else_env, cond, false), NarrowStatus::Possible) {
                        if else_body.is_empty() {
                            next_active.push(else_env);
                        } else {
                            collect_paths(else_body, else_env, param_names, returns, &mut next_active, depth + 1)?;
                        }
                    }
                }
                Stmt::While { .. } | Stmt::For { .. } => {
                    return Err("loops not supported in interval prover".to_string());
                }
                _ => {
                    next_active.push(cur);
                }
            }
            if returns.len() + next_active.len() > MAX_INTERVAL_PATHS {
                return Err("path limit exceeded in interval prover".to_string());
            }
        }
        active = next_active;
        if active.is_empty() {
            break;
        }
    }
    fallthroughs.extend(active);
    Ok(())
}

/* ---- Concrete witness verification (zero false counterexamples) ---- */

fn eval_concrete_int(expr: &Expr, env: &HashMap<String, i128>) -> Option<i128> {
    match &expr.kind {
        ExprKind::Int(n) => Some(*n as i128),
        ExprKind::UInt(n) => Some(*n as i128),
        ExprKind::Ident(name) => env.get(name).copied(),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => eval_concrete_int(inner, env)?.checked_neg(),
        ExprKind::Binary { op, left, right } => {
            let l = eval_concrete_int(left, env)?;
            let r = eval_concrete_int(right, env)?;
            match op {
                BinOp::Add => l.checked_add(r),
                BinOp::Sub => l.checked_sub(r),
                BinOp::Mul => l.checked_mul(r),
                _ => None,
            }
        }
        _ => None,
    }
}

fn eval_concrete_bool(expr: &Expr, env: &HashMap<String, i128>) -> Option<bool> {
    match &expr.kind {
        ExprKind::Bool(b) => Some(*b),
        ExprKind::Unary {
            op: UnaryOp::Not,
            expr: inner,
        } => Some(!eval_concrete_bool(inner, env)?),
        ExprKind::Binary {
            op: BinOp::And,
            left,
            right,
        } => Some(eval_concrete_bool(left, env)? && eval_concrete_bool(right, env)?),
        ExprKind::Binary {
            op: BinOp::Or,
            left,
            right,
        } => Some(eval_concrete_bool(left, env)? || eval_concrete_bool(right, env)?),
        ExprKind::Binary { op, left, right } => {
            let l = eval_concrete_int(left, env)?;
            let r = eval_concrete_int(right, env)?;
            Some(match op {
                BinOp::Eq => l == r,
                BinOp::Ne => l != r,
                BinOp::Lt => l < r,
                BinOp::Le => l <= r,
                BinOp::Gt => l > r,
                BinOp::Ge => l >= r,
                _ => return None,
            })
        }
        _ => None,
    }
}

fn eval_block_concrete(stmts: &[Stmt], env: &mut HashMap<String, i128>) -> Option<Option<i128>> {
    for stmt in stmts {
        match stmt {
            Stmt::Let { name, value, .. } | Stmt::Assign { name, value, .. } => {
                let v = eval_concrete_int(value, env)?;
                env.insert(name.clone(), v);
            }
            Stmt::FieldAssign { .. } | Stmt::IndexAssign { .. } => return None,
            Stmt::Return { value: Some(e), .. } => {
                return Some(Some(eval_concrete_int(e, env)?));
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let c = eval_concrete_bool(cond, env)?;
                let branch = if c { then_body } else { else_body };
                if let Some(ret) = eval_block_concrete(branch, env)? {
                    return Some(Some(ret));
                }
            }
            _ => return None,
        }
    }
    Some(None)
}

fn witness_candidates(iv: Iv) -> Vec<i128> {
    let mut vals = Vec::new();
    for v in [
        iv.min,
        iv.max,
        0,
        iv.min.saturating_add(1),
        iv.max.saturating_sub(1),
    ] {
        if v >= iv.min && v <= iv.max && !vals.contains(&v) {
            vals.push(v);
        }
    }
    vals
}

fn find_verified_counterexample(f: &FnDecl, path_env: &ProvEnv) -> Option<String> {
    // Bound combinatorial explosion: up to 4 params with candidate corners
    if f.params.len() > 4 {
        return None;
    }
    let mut param_cands: Vec<(&str, Vec<i128>)> = Vec::new();
    for p in &f.params {
        let iv = path_env.vars.get(&p.name).copied()?;
        param_cands.push((&p.name, witness_candidates(iv)));
    }
    let mut assignment: HashMap<String, i128> = HashMap::new();
    fn search(
        idx: usize,
        f: &FnDecl,
        param_cands: &[(&str, Vec<i128>)],
        assignment: &mut HashMap<String, i128>,
    ) -> Option<String> {
        if idx == param_cands.len() {
            // 1. Verify all params in type range and all pre-contracts hold
            for p in &f.params {
                let v = *assignment.get(&p.name)?;
                let ty_iv = Iv::for_type(&p.ty)?;
                if v < ty_iv.min || v > ty_iv.max {
                    return None;
                }
            }
            for pre in &f.pre {
                if eval_concrete_bool(&pre.expr, assignment) != Some(true) {
                    return None;
                }
            }
            // 2. Execute body concretely
            let mut body_env = assignment.clone();
            let ret = eval_block_concrete(&f.body, &mut body_env)??;
            // 3. Check if any post-contract evaluates to false
            for post in &f.post {
                let mut post_env = assignment.clone();
                post_env.insert(post.result_name.clone(), ret);
                if eval_concrete_bool(&post.expr, &post_env) == Some(false) {
                    let bindings: Vec<String> = f
                        .params
                        .iter()
                        .map(|p| format!("{}={}", p.name, assignment[&p.name]))
                        .collect();
                    return Some(format!(
                        "counterexample found by interval prover: ({}) => {} (violates post '{}')",
                        bindings.join(", "),
                        ret,
                        post.raw
                    ));
                }
            }
            return None;
        }
        let (name, cands) = &param_cands[idx];
        for &val in cands {
            assignment.insert((*name).to_string(), val);
            if let Some(found) = search(idx + 1, f, param_cands, assignment) {
                return Some(found);
            }
        }
        None
    }
    search(0, f, &param_cands, &mut assignment)
}

fn try_interval_prove(f: &FnDecl) -> Option<(String, String)> {
    let mut env = ProvEnv {
        vars: HashMap::new(),
    };
    for p in &f.params {
        let iv = Iv::for_type(&p.ty)?;
        env.vars.insert(p.name.clone(), iv);
    }
    for pre in &f.pre {
        if matches!(narrow_expr_iv(&mut env, &pre.expr, true), NarrowStatus::Impossible) {
            return Some((
                "proved".to_string(),
                "pre-contracts are unsatisfiable (vacuously proved by interval analysis)".to_string(),
            ));
        }
    }
    let param_names: Vec<&str> = f.params.iter().map(|p| p.name.as_str()).collect();
    let mut returns = Vec::new();
    let mut fallthroughs = Vec::new();
    if collect_paths(&f.body, env, &param_names, &mut returns, &mut fallthroughs, 0).is_err() {
        return None;
    }
    if !fallthroughs.is_empty() {
        return None;
    }
    if returns.is_empty() {
        return Some((
            "proved".to_string(),
            "no reachable return paths (vacuously proved by interval analysis)".to_string(),
        ));
    }

    let mut all_proved = true;
    for (path_env, ret_iv) in &returns {
        let mut post_env = path_env.clone();
        for post in &f.post {
            post_env.vars.insert(post.result_name.clone(), *ret_iv);
            match eval_bool_iv(&post.expr, &post_env) {
                Some(true) => {}
                Some(false) => {
                    if let Some(msg) = find_verified_counterexample(f, path_env) {
                        return Some(("counterexample".to_string(), msg));
                    }
                    all_proved = false;
                }
                None => {
                    if let Some(msg) = find_verified_counterexample(f, path_env) {
                        return Some(("counterexample".to_string(), msg));
                    }
                    all_proved = false;
                }
            }
            post_env.vars.remove(&post.result_name);
        }
    }

    if all_proved {
        Some((
            "proved".to_string(),
            "all post-contracts hold across all paths (interval analysis)".to_string(),
        ))
    } else {
        None
    }
}

/// Whether any part of a body writes into a vector in a way the model does not
/// follow: element assignment, or a mutating method anywhere in an expression.
fn mutates_vec_elements(stmts: &[Stmt]) -> bool {
    let mut found = false;
    for stmt in &mut stmts.to_vec() {
        stmt_mutates_vec(stmt, &mut found);
    }
    found
}

fn stmt_mutates_vec(stmt: &mut Stmt, found: &mut bool) {
    *found |= matches!(stmt, Stmt::IndexAssign { .. });
    let mut in_blocks = false;
    crate::lower::each_in_stmt(stmt, &mut |e| expr_mutates_vec(e, found), &mut |block| {
        for s in block {
            stmt_mutates_vec(s, &mut in_blocks);
        }
    });
    *found |= in_blocks;
}

fn expr_mutates_vec(expr: &mut Expr, found: &mut bool) {
    *found |= matches!(
        &expr.kind,
        ExprKind::MethodCall { method, .. }
            if matches!(method.as_str(), "swap" | "sort" | "sort_by" | "insert" | "remove")
    );
    crate::lower::each_child(expr, &mut |child| expr_mutates_vec(child, found));
}

pub fn prove_module(module: &Module, target_fn: Option<&str>, emit_only: bool) -> Vec<ProveResult> {
    prove_module_with_options(module, target_fn, emit_only, ProveOptions::default())
}

pub fn prove_module_with_options(
    module: &Module,
    target_fn: Option<&str>,
    emit_only: bool,
    opts: ProveOptions,
) -> Vec<ProveResult> {
    let mut results = Vec::new();
    for f in &module.functions {
        if f.post.is_empty() || !f.uses.is_empty() {
            continue;
        }
        if let Some(t) = target_fn {
            if f.name != t {
                continue;
            }
        }
        // The proof models treat a vector as an immutable value, so an element write
        // would be invisible to them and could prove a false contract.
        if mutates_vec_elements(&f.body) {
            results.push(ProveResult {
                fn_name: f.name.clone(),
                status: "unsupported".to_string(),
                smt2: String::new(),
                detail: "vec element mutation (v[i] = x, swap, sort, insert, remove) not supported in prover".to_string(),
            });
            continue;
        }
        // If the function has a top-level loop annotated with `invariant`,
        // emit and check the 3 sound inductive obligations (base, step, exit).
        let loop_inv = f.body.iter().find_map(|s| match s {
            Stmt::While { invariants, .. } if !invariants.is_empty() => {
                Some(invariants.clone())
            }
            Stmt::For {
                invariants, iter, ..
            } if !invariants.is_empty() && matches!(iter.kind, ExprKind::Range { .. }) => {
                Some(invariants.clone())
            }
            _ => None,
        });
        if let Some(invs) = loop_inv {
            let spec = LoopInvariantSpec { invariants: invs };
            match emit_loop_inductive_smt2(f, Some(module), &spec, opts) {
                Ok(ob) => {
                    let combined = format!(
                        "; === base_case ===\n{}\n; === inductive_step ===\n{}\n; === exit_condition ===\n{}\n",
                        ob.base_case_smt2.trim_end(),
                        ob.inductive_step_smt2.trim_end(),
                        ob.exit_condition_smt2.trim_end(),
                    );
                    if emit_only {
                        results.push(ProveResult {
                            fn_name: f.name.clone(),
                            status: "smt2".to_string(),
                            smt2: combined,
                            detail: "emitted inductive loop SMT-LIB2 obligations (base, step, exit)".to_string(),
                        });
                    } else {
                        let stages = [
                            ("base_case", ob.base_case_smt2.as_str()),
                            ("inductive_step", ob.inductive_step_smt2.as_str()),
                            ("exit_condition", ob.exit_condition_smt2.as_str()),
                        ];
                        let mut final_status = "proved".to_string();
                        let mut final_detail =
                            "inductive loop proof succeeded (base, step, exit)".to_string();
                        for (label, script) in stages {
                            match run_z3(script) {
                                Ok((st, det)) if st == "proved" => {
                                    let _ = det;
                                }
                                Ok((st, det)) => {
                                    final_status = st;
                                    final_detail = format!("{}: {}", label, det);
                                    break;
                                }
                                Err(msg) => {
                                    final_status = "skipped".to_string();
                                    final_detail = msg;
                                    break;
                                }
                            }
                        }
                        results.push(ProveResult {
                            fn_name: f.name.clone(),
                            status: final_status,
                            smt2: combined,
                            detail: final_detail,
                        });
                    }
                }
                Err(reason) => {
                    results.push(ProveResult {
                        fn_name: f.name.clone(),
                        status: "unsupported".to_string(),
                        smt2: String::new(),
                        detail: reason,
                    });
                }
            }
            continue;
        }
        match emit_fn_smt2_ctx(f, Some(module), opts) {
            Ok(smt2) => {
                if emit_only {
                    results.push(ProveResult {
                        fn_name: f.name.clone(),
                        status: "smt2".to_string(),
                        smt2,
                        detail: "emitted SMT-LIB2 proof obligation".to_string(),
                    });
                } else {
                    match run_z3(&smt2) {
                        Ok((status, detail)) => results.push(ProveResult {
                            fn_name: f.name.clone(),
                            status,
                            smt2,
                            detail,
                        }),
                        Err(msg) => {
                            if let Some((status, detail)) = try_interval_prove(f) {
                                results.push(ProveResult {
                                    fn_name: f.name.clone(),
                                    status,
                                    smt2,
                                    detail,
                                });
                            } else {
                                results.push(ProveResult {
                                    fn_name: f.name.clone(),
                                    status: "skipped".to_string(),
                                    smt2,
                                    detail: msg,
                                });
                            }
                        }
                    }
                }
            }
            Err(reason) => {
                results.push(ProveResult {
                    fn_name: f.name.clone(),
                    status: "unsupported".to_string(),
                    smt2: String::new(),
                    detail: reason,
                });
            }
        }
    }
    results
}

pub fn render_prove_json(results: &[ProveResult]) -> String {
    let all_ok = results.iter().all(|r| r.status != "counterexample");
    let items: Vec<String> = results
        .iter()
        .map(|r| {
            format!(
                "{{\"function\":\"{}\",\"status\":\"{}\",\"detail\":\"{}\"}}",
                json_escape(&r.fn_name),
                json_escape(&r.status),
                json_escape(&r.detail)
            )
        })
        .collect();
    format!("{{\"ok\":{},\"results\":[{}]}}", all_ok, items.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_src(src: &str) -> Module {
        let tokens = crate::lexer::tokenize("test.isr", src).unwrap();
        crate::parser::parse_module("test.isr", &tokens).unwrap()
    }

    fn parens_balanced(s: &str) -> bool {
        let mut depth: i32 = 0;
        for line in s.lines() {
            let code = line.split(';').next().unwrap_or("");
            for ch in code.chars() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth < 0 {
                            return false;
                        }
                    }
                    _ => {}
                }
            }
        }
        depth == 0
    }

    #[test]
    fn format_smt_real_handles_decimals_and_scientific() {
        assert_eq!(format_smt_real("0.0").unwrap(), "0.0");
        assert_eq!(format_smt_real("1.5").unwrap(), "1.5");
        assert_eq!(format_smt_real("-3.25").unwrap(), "(- 3.25)");
        assert_eq!(format_smt_real("1.").unwrap(), "1.0");
        assert_eq!(format_smt_real(".5").unwrap(), "0.5");
        assert_eq!(format_smt_real("1e-6").unwrap(), "0.000001");
        assert_eq!(format_smt_real("2.5e3").unwrap(), "2500.0");
        assert_eq!(format_smt_real("1_000.5").unwrap(), "1000.5");
    }

    #[test]
    fn emit_f64_pure_uses_qf_nra_and_real_division() {
        let src = r#"
mod t
pub fn half_pos(x: f64) -> f64
    uses []
    pre x >= 0.0
    post (out) => out >= 0.0
{
    let mut b: f64 = x / 2.0
    b = b * b
    return b
}
"#;
        let m = parse_src(src);
        let res = prove_module(&m, None, true);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].status, "smt2");
        let smt = &res[0].smt2;
        assert!(parens_balanced(smt), "unbalanced parens:\n{}", smt);
        assert!(smt.contains("(set-logic QF_NRA)"), "{}", smt);
        assert!(smt.contains("(declare-const v_x Real)"), "{}", smt);
        assert!(smt.contains("(declare-const __isurus_result Real)"), "{}", smt);
        assert!(smt.contains("(/ v_x 2.0)"), "{}", smt);
        assert!(!smt.contains("(div "), "{}", smt);
        assert!(smt.contains("(declare-const __let_b_1 Real)"), "{}", smt);
        assert!(smt.contains("(declare-const __assign_b_2 Real)"), "{}", smt);
    }

    #[test]
    fn emit_f64_branch_relu_produces_ite() {
        let src = r#"
mod t
pub fn relu_f64(x: f64) -> f64
    uses []
    post (out) => out >= 0.0 && out >= x
{
    if x > 0.0 {
        return x
    }
    return 0.0
}
"#;
        let m = parse_src(src);
        let res = prove_module(&m, None, true);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].status, "smt2");
        let smt = &res[0].smt2;
        assert!(parens_balanced(smt), "unbalanced parens:\n{}", smt);
        assert!(smt.contains("(set-logic QF_NRA)"), "{}", smt);
        assert!(smt.contains("(ite (> v_x 0.0) v_x 0.0)"), "{}", smt);
    }

    #[test]
    fn emit_f64_with_int_and_while_uses_aufnira_and_havoc() {
        let src = r#"
mod t
pub fn det_sqrt_f64(x: f64, iters: i64) -> f64
    uses []
    pre x >= 0.0 && iters >= 1
    post (out) => out >= 0.0
{
    if x == 0.0 {
        return 0.0
    }
    let mut g: f64 = x
    if g < 1.0 {
        g = 1.0
    }
    let mut i: i64 = 0
    while i < iters {
        g = 0.5 * (g + x / g)
        i = i + 1
    }
    return g
}
"#;
        let m = parse_src(src);
        let res = prove_module(&m, None, true);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].status, "smt2");
        let smt = &res[0].smt2;
        assert!(parens_balanced(smt), "unbalanced parens:\n{}", smt);
        assert!(smt.contains("(set-logic AUFNIRA)"), "{}", smt);
        assert!(smt.contains("(declare-const v_x Real)"), "{}", smt);
        assert!(smt.contains("(declare-const v_iters Int)"), "{}", smt);
        assert!(smt.contains("loop over-approximated"), "{}", smt);
        assert!(smt.contains("Real)"), "{}", smt);
    }

    #[test]
    fn emit_f64_callee_emits_contract_axiom() {
        let src = r#"
mod t
pub fn unit_exp(z: f64) -> f64
    uses []
    pre z <= 0.0
    post (out) => out > 0.0 && out <= 1.0
{
    let u: f64 = -z
    let mut b: f64 = 1.0 + u / 64.0
    b = b * b
    return 1.0 / b
}

pub fn sum_two(x0: f64, x1: f64, m: f64) -> f64
    uses []
    pre m >= x0 && m >= x1
    post (out) => out > 0.0 && out <= 2.0
{
    let e0: f64 = unit_exp(x0 - m)
    let e1: f64 = unit_exp(x1 - m)
    return e0 + e1
}
"#;
        let m = parse_src(src);
        let res = prove_module(&m, Some("sum_two"), true);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].status, "smt2");
        let smt = &res[0].smt2;
        assert!(parens_balanced(smt), "unbalanced parens:\n{}", smt);
        assert!(smt.contains("(set-logic AUFNIRA)"), "{}", smt);
        assert!(smt.contains("(declare-fun fn_unit_exp (Real) Real)"), "{}", smt);
        assert!(smt.contains("; contract axiom for fn unit_exp"), "{}", smt);
        assert!(smt.contains("(forall ((p_z Real))"), "{}", smt);
        assert!(smt.contains("(fn_unit_exp (- v_x0 v_m))"), "{}", smt);
    }

    #[test]
    fn emit_int_keeps_all_logic_and_int_div() {
        let src = r#"
mod t
pub fn tile_count(n: i64, tile: i64) -> i64
    uses []
    pre n >= 1 && tile >= 1
    post (out) => out >= 1
{
    return (n + tile - 1) / tile
}
"#;
        let m = parse_src(src);
        let res = prove_module(&m, None, true);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].status, "smt2");
        let smt = &res[0].smt2;
        assert!(parens_balanced(smt), "unbalanced parens:\n{}", smt);
        assert!(smt.contains("(set-logic ALL)"), "{}", smt);
        assert!(smt.contains("(div "), "{}", smt);
    }

    #[test]
    fn emit_ieee754_qf_fp_rne_ops_and_to_fp_literals() {
        let src = r#"
mod t
pub fn fp_ops(a: f64, b: f64) -> f64
    uses []
    pre a < 10.0 && a <= 10.0 && b > 0.0 && b >= 1.0 && a != b
    post (out) => out == (-a)
{
    let s: f64 = a + b
    let d: f64 = s - 0.5
    let p: f64 = d * 2.0
    let q: f64 = p / b
    return -q
}
"#;
        let m = parse_src(src);
        let opts = ProveOptions {
            ieee754: true,
            assume_finite: false,
        };
        let res = prove_module_with_options(&m, None, true, opts);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].status, "smt2");
        let smt = &res[0].smt2;
        assert!(parens_balanced(smt), "unbalanced parens:\n{}", smt);
        assert!(smt.contains("(set-logic QF_FP)"), "{}", smt);
        assert!(
            smt.contains("(declare-const v_a (_ FloatingPoint 11 53))"),
            "{}",
            smt
        );
        assert!(
            smt.contains("(declare-const __isurus_result (_ FloatingPoint 11 53))"),
            "{}",
            smt
        );
        assert!(smt.contains("((_ to_fp 11 53) RNE 10.0)"), "{}", smt);
        assert!(smt.contains("((_ to_fp 11 53) RNE 0.5)"), "{}", smt);
        assert!(smt.contains("(fp.add RNE "), "{}", smt);
        assert!(smt.contains("(fp.sub RNE "), "{}", smt);
        assert!(smt.contains("(fp.mul RNE "), "{}", smt);
        assert!(smt.contains("(fp.div RNE "), "{}", smt);
        assert!(smt.contains("(fp.neg "), "{}", smt);
        assert!(smt.contains("(fp.lt "), "{}", smt);
        assert!(smt.contains("(fp.leq "), "{}", smt);
        assert!(smt.contains("(fp.gt "), "{}", smt);
        assert!(smt.contains("(fp.geq "), "{}", smt);
        assert!(smt.contains("(fp.eq "), "{}", smt);
        assert!(smt.contains("(not (fp.eq v_a v_b))"), "{}", smt);
        assert!(!smt.contains("Real"), "{}", smt);
    }

    #[test]
    fn emit_ieee754_nan_inf_finite_and_finite_guard() {
        let src = r#"
mod t
pub fn safe_ratio(x: f64, y: f64) -> f64
    uses []
    pre is_finite(x) && !is_nan(y) && !is_inf(y)
    post (out) => is_finite(out) || is_nan(out) || is_inf(out)
{
    return x / y
}
"#;
        let m = parse_src(src);
        let opts = ProveOptions {
            ieee754: true,
            assume_finite: true,
        };
        let res = prove_module_with_options(&m, None, true, opts);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].status, "smt2");
        let smt = &res[0].smt2;
        assert!(parens_balanced(smt), "unbalanced parens:\n{}", smt);
        assert!(smt.contains("(set-logic QF_FP)"), "{}", smt);
        assert!(
            smt.contains("(assert (not (or (fp.isNaN v_x) (fp.isInfinite v_x))))"),
            "{}",
            smt
        );
        assert!(
            smt.contains("(assert (not (or (fp.isNaN v_y) (fp.isInfinite v_y))))"),
            "{}",
            smt
        );
        assert!(smt.contains("(fp.isNaN v_y)"), "{}", smt);
        assert!(smt.contains("(fp.isInfinite v_y)"), "{}", smt);
        assert!(
            smt.contains("(not (or (fp.isNaN __isurus_result) (fp.isInfinite __isurus_result)))"),
            "{}",
            smt
        );
    }

    #[test]
    fn emit_ieee754_mixed_int_uses_all_logic() {
        let src = r#"
mod t
pub fn det_sqrt_fp(x: f64, iters: i64) -> f64
    uses []
    pre x >= 0.0 && iters >= 1
    post (out) => out >= 0.0
{
    if x == 0.0 {
        return 0.0
    }
    let mut g: f64 = x
    let mut i: i64 = 0
    while i < iters {
        g = 0.5 * (g + x / g)
        i = i + 1
    }
    return g
}
"#;
        let m = parse_src(src);
        let opts = ProveOptions {
            ieee754: true,
            assume_finite: false,
        };
        let res = prove_module_with_options(&m, None, true, opts);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].status, "smt2");
        let smt = &res[0].smt2;
        assert!(parens_balanced(smt), "unbalanced parens:\n{}", smt);
        assert!(smt.contains("(set-logic ALL)"), "{}", smt);
        assert!(
            smt.contains("(declare-const v_x (_ FloatingPoint 11 53))"),
            "{}",
            smt
        );
        assert!(smt.contains("(declare-const v_iters Int)"), "{}", smt);
        assert!(smt.contains("(_ FloatingPoint 11 53))"), "{}", smt);
    }

    fn parse_invariant_expr(raw: &str) -> Expr {
        let src = format!(
            "mod inv\npub fn __inv_stub(acc: i64, i: i64, n: i64) -> i64\n    uses []\n    pre {}\n    post (r) => r == 0\n{{\n    return 0\n}}\n",
            raw
        );
        let m = parse_src(&src);
        m.functions[0].pre[0].expr.clone()
    }

    fn parse_f64_invariant_expr(raw: &str) -> Expr {
        let src = format!(
            "mod inv\npub fn __inv_stub(acc: f64, i: i64, n: i64) -> f64\n    uses []\n    pre {}\n    post (r) => r == 0.0\n{{\n    return 0.0\n}}\n",
            raw
        );
        let m = parse_src(&src);
        m.functions[0].pre[0].expr.clone()
    }

    #[test]
    fn emit_loop_inductive_sum_to_int() {
        let src = r#"
mod t
pub fn sum_to(n: i64) -> i64
    uses []
    pre n >= 0
    post (total) => total >= 0
{
    let mut acc: i64 = 0
    let mut i: i64 = 1
    while i <= n {
        acc = acc + i
        i = i + 1
    }
    return acc
}
"#;
        let m = parse_src(src);
        let f = &m.functions[0];
        let spec = LoopInvariantSpec {
            invariants: vec![parse_invariant_expr("acc >= 0 && i >= 1")],
        };

        let obl = emit_loop_inductive_smt2(f, Some(&m), &spec, ProveOptions::default()).unwrap();

        // All three obligations must be balanced, complete SMT-LIB2 scripts.
        for smt in [
            &obl.base_case_smt2,
            &obl.inductive_step_smt2,
            &obl.exit_condition_smt2,
        ] {
            assert!(parens_balanced(smt), "unbalanced parens:\n{}", smt);
            assert!(smt.contains("(set-logic ALL)"), "{}", smt);
            assert!(smt.contains("(assert (>= v_n 0))"), "{}", smt);
            assert!(smt.contains("(check-sat)"), "{}", smt);
            assert!(smt.contains("(get-model)"), "{}", smt);
        }

        // Base case: entry state (acc=0, i=1) => inv
        assert!(
            obl.base_case_smt2
                .contains("(assert (not (and (>= 0 0) (>= 1 1))))"),
            "{}",
            obl.base_case_smt2
        );

        // Inductive step: inv /\ guard => inv' after body
        assert!(
            obl.inductive_step_smt2
                .contains("(declare-const st_acc Int)"),
            "{}",
            obl.inductive_step_smt2
        );
        assert!(
            obl.inductive_step_smt2
                .contains("(declare-const st_i Int)"),
            "{}",
            obl.inductive_step_smt2
        );
        assert!(
            obl.inductive_step_smt2
                .contains("(assert (and (>= st_acc 0) (>= st_i 1)))"),
            "{}",
            obl.inductive_step_smt2
        );
        assert!(
            obl.inductive_step_smt2
                .contains("(assert (<= st_i v_n))"),
            "{}",
            obl.inductive_step_smt2
        );
        assert!(
            obl.inductive_step_smt2
                .contains("(assert (not (and (>= (+ st_acc st_i) 0) (>= (+ st_i 1) 1))))"),
            "{}",
            obl.inductive_step_smt2
        );

        // Exit condition: inv /\ !guard => post
        assert!(
            obl.exit_condition_smt2
                .contains("(declare-const ex_acc Int)"),
            "{}",
            obl.exit_condition_smt2
        );
        assert!(
            obl.exit_condition_smt2
                .contains("(assert (and (>= ex_acc 0) (>= ex_i 1)))"),
            "{}",
            obl.exit_condition_smt2
        );
        assert!(
            obl.exit_condition_smt2
                .contains("(assert (not (<= ex_i v_n)))"),
            "{}",
            obl.exit_condition_smt2
        );
        assert!(
            obl.exit_condition_smt2
                .contains("(assert (= __isurus_result ex_acc))"),
            "{}",
            obl.exit_condition_smt2
        );
        assert!(
            obl.exit_condition_smt2
                .contains("(assert (not (>= __isurus_result 0)))"),
            "{}",
            obl.exit_condition_smt2
        );
    }

    #[test]
    fn emit_loop_inductive_sum_to_real_and_ieee754() {
        let src = r#"
mod t
pub fn sum_to_f64(n: i64, step: f64) -> f64
    uses []
    pre n >= 0 && step >= 0.0
    post (total) => total >= 0.0
{
    let mut acc: f64 = 0.0
    let mut i: i64 = 1
    while i <= n {
        acc = acc + step
        i = i + 1
    }
    return acc
}
"#;
        let m = parse_src(src);
        let f = &m.functions[0];
        let spec = LoopInvariantSpec {
            invariants: vec![parse_f64_invariant_expr("acc >= 0.0 && i >= 1")],
        };

        // Real/Int mode
        let real_obl = emit_loop_inductive_smt2(f, Some(&m), &spec, ProveOptions::default()).unwrap();
        for smt in [
            &real_obl.base_case_smt2,
            &real_obl.inductive_step_smt2,
            &real_obl.exit_condition_smt2,
        ] {
            assert!(parens_balanced(smt), "unbalanced parens:\n{}", smt);
            assert!(smt.contains("(set-logic AUFNIRA)"), "{}", smt);
            assert!(smt.contains("(declare-const v_step Real)"), "{}", smt);
        }
        assert!(
            real_obl
                .inductive_step_smt2
                .contains("(declare-const st_acc Real)"),
            "{}",
            real_obl.inductive_step_smt2
        );
        assert!(
            real_obl.inductive_step_smt2.contains("(+ st_acc v_step)"),
            "{}",
            real_obl.inductive_step_smt2
        );

        // IEEE-754 mode (mixed FP64 + Int => ALL logic)
        let fp_opts = ProveOptions {
            ieee754: true,
            assume_finite: true,
        };
        let fp_obl = emit_loop_inductive_smt2(f, Some(&m), &spec, fp_opts).unwrap();
        for smt in [
            &fp_obl.base_case_smt2,
            &fp_obl.inductive_step_smt2,
            &fp_obl.exit_condition_smt2,
        ] {
            assert!(parens_balanced(smt), "unbalanced parens:\n{}", smt);
            assert!(smt.contains("(set-logic ALL)"), "{}", smt);
            assert!(
                smt.contains("(declare-const v_step (_ FloatingPoint 11 53))"),
                "{}",
                smt
            );
            assert!(
                smt.contains("(assert (not (or (fp.isNaN v_step) (fp.isInfinite v_step))))"),
                "{}",
                smt
            );
        }
        assert!(
            fp_obl
                .inductive_step_smt2
                .contains("(declare-const st_acc (_ FloatingPoint 11 53))"),
            "{}",
            fp_obl.inductive_step_smt2
        );
        assert!(
            fp_obl
                .inductive_step_smt2
                .contains("(fp.add RNE st_acc v_step)"),
            "{}",
            fp_obl.inductive_step_smt2
        );
        assert!(
            fp_obl.inductive_step_smt2.contains("(fp.geq "),
            "{}",
            fp_obl.inductive_step_smt2
        );
        assert!(
            fp_obl
                .exit_condition_smt2
                .contains("(declare-const __isurus_result (_ FloatingPoint 11 53))"),
            "{}",
            fp_obl.exit_condition_smt2
        );
        assert!(
            fp_obl.exit_condition_smt2.contains("(fp.geq __isurus_result"),
            "{}",
            fp_obl.exit_condition_smt2
        );
    }

    #[test]
    fn emit_loop_inductive_broken_invariant_and_invalid_specs() {
        // Broken inductive step: i decrements inside the loop so i >= 1 is NOT preserved.
        let broken_step_src = r#"
mod t
pub fn bad_sum(n: i64) -> i64
    uses []
    pre n >= 0
    post (total) => total >= 0
{
    let mut acc: i64 = 0
    let mut i: i64 = 1
    while i <= n {
        acc = acc + i
        i = i - 1
    }
    return acc
}
"#;
        let m_step = parse_src(broken_step_src);
        let spec = LoopInvariantSpec {
            invariants: vec![parse_invariant_expr("acc >= 0 && i >= 1")],
        };
        let obl_step = emit_loop_inductive_smt2(
            &m_step.functions[0],
            Some(&m_step),
            &spec,
            ProveOptions::default(),
        )
        .unwrap();
        assert!(parens_balanced(&obl_step.inductive_step_smt2));
        // Negated inductive conclusion contains (- st_i 1) >= 1, which is falsified at st_i = 1.
        assert!(
            obl_step
                .inductive_step_smt2
                .contains("(assert (not (and (>= (+ st_acc st_i) 0) (>= (- st_i 1) 1))))"),
            "{}",
            obl_step.inductive_step_smt2
        );

        // Broken base case: acc starts at -1, violating acc >= 0 on entry.
        let broken_base_src = r#"
mod t
pub fn bad_init(n: i64) -> i64
    uses []
    pre n >= 0
    post (total) => total >= 0
{
    let mut acc: i64 = -1
    let mut i: i64 = 1
    while i <= n {
        acc = acc + i
        i = i + 1
    }
    return acc
}
"#;
        let m_base = parse_src(broken_base_src);
        let obl_base = emit_loop_inductive_smt2(
            &m_base.functions[0],
            Some(&m_base),
            &spec,
            ProveOptions::default(),
        )
        .unwrap();
        assert!(parens_balanced(&obl_base.base_case_smt2));
        assert!(
            obl_base
                .base_case_smt2
                .contains("(assert (not (and (>= (- 1) 0) (>= 1 1))))"),
            "{}",
            obl_base.base_case_smt2
        );

        // Empty invariants rejected cleanly.
        let err_empty = emit_loop_inductive_smt2(
            &m_step.functions[0],
            Some(&m_step),
            &LoopInvariantSpec { invariants: vec![] },
            ProveOptions::default(),
        );
        assert!(err_empty.is_err());

        // Function without a while loop rejected cleanly.
        let no_loop_src = r#"
mod t
pub fn id(n: i64) -> i64
    uses []
    post (r) => r == n
{
    return n
}
"#;
        let m_noloop = parse_src(no_loop_src);
        let err_noloop = emit_loop_inductive_smt2(
            &m_noloop.functions[0],
            Some(&m_noloop),
            &spec,
            ProveOptions::default(),
        );
        assert!(err_noloop.is_err());
    }
    #[test]
    fn emit_loop_inductive_for_range_and_multiple_invariants() {
        let src = r#"
mod for_range_inv
pub fn count_up(n: i64) -> i64
    uses []
    pre n >= 0
    post (r) => r >= 0
{
    let mut acc: i64 = 0
    for x in 0..n
        invariant acc >= 0
        invariant x >= 0, x <= n
    {
        acc = acc + 1
    }
    return acc
}
"#;
        let module = parse_src(src);
        let stmt = &module.functions[0].body[1];
        let (invariants, is_for) = match stmt {
            Stmt::For {
                invariants, iter, ..
            } => {
                assert!(matches!(iter.kind, ExprKind::Range { inclusive: false, .. }));
                (invariants.clone(), true)
            }
            other => panic!("expected For, got {:?}", other),
        };
        assert!(is_for);
        assert_eq!(invariants.len(), 3);
        let obl = emit_loop_inductive_smt2(
            &module.functions[0],
            Some(&module),
            &LoopInvariantSpec { invariants },
            ProveOptions::default(),
        )
        .unwrap();
        for smt in [
            &obl.base_case_smt2,
            &obl.inductive_step_smt2,
            &obl.exit_condition_smt2,
        ] {
            assert!(parens_balanced(smt), "unbalanced parens:\n{}", smt);
        }
        assert!(
            obl.base_case_smt2
                .contains("(assert (not (and (>= 0 0) (>= 0 0) (<= 0 v_n))))"),
            "{}",
            obl.base_case_smt2
        );
        assert!(
            obl.inductive_step_smt2.contains("(assert (< st_x v_n))"),
            "{}",
            obl.inductive_step_smt2
        );
        assert!(
            obl.inductive_step_smt2
                .contains("(assert (not (and (>= (+ st_acc 1) 0) (>= (+ st_x 1) 0) (<= (+ st_x 1) v_n))))"),
            "{}",
            obl.inductive_step_smt2
        );
        assert!(
            obl.exit_condition_smt2.contains("(assert (not (< ex_x v_n)))"),
            "{}",
            obl.exit_condition_smt2
        );
        assert!(
            obl.exit_condition_smt2.contains("(assert (= __isurus_result ex_acc))"),
            "{}",
            obl.exit_condition_smt2
        );
    }

    #[test]
    fn emit_loop_inductive_for_inclusive_reports_broken_step() {
        let src = r#"
mod for_inclusive_bad
pub fn count_inclusive(n: i64) -> i64
    uses []
    pre n >= 0
    post (r) => r >= 0
{
    let mut acc: i64 = 0
    for x in 0..=n
        invariant acc >= 0
        invariant x <= n
    {
        acc = acc + 1
    }
    return acc
}
"#;
        let module = parse_src(src);
        let invariants = match &module.functions[0].body[1] {
            Stmt::For {
                invariants, iter, ..
            } => {
                assert!(matches!(iter.kind, ExprKind::Range { inclusive: true, .. }));
                invariants.clone()
            }
            other => panic!("expected For, got {:?}", other),
        };
        let obl = emit_loop_inductive_smt2(
            &module.functions[0],
            Some(&module),
            &LoopInvariantSpec { invariants },
            ProveOptions::default(),
        )
        .unwrap();
        assert!(parens_balanced(&obl.inductive_step_smt2));
        // Inclusive guard allows x == n; the synthesized increment breaks x <= n.
        assert!(
            obl.inductive_step_smt2.contains("(assert (<= st_x v_n))"),
            "{}",
            obl.inductive_step_smt2
        );
        assert!(
            obl.inductive_step_smt2
                .contains("(assert (not (and (>= (+ st_acc 1) 0) (<= (+ st_x 1) v_n))))"),
            "{}",
            obl.inductive_step_smt2
        );
        assert!(
            obl.exit_condition_smt2
                .contains("(assert (not (<= ex_x v_n)))"),
            "{}",
            obl.exit_condition_smt2
        );
    }

    #[test]
    fn prove_module_wires_for_range_and_multiple_invariants() {
        let src = r#"
mod inv_for_cli_test
pub fn sum_to(n: i64) -> i64
    pre n >= 0
    post (r) => r >= 0
{
    let mut acc: i64 = 0
    for i in 1..n
        invariant acc >= 0
        invariant i >= 1
    {
        acc = acc + i
    }
    return acc
}
"#;
        let module = parse_src(src);
        let results =
            prove_module_with_options(&module, Some("sum_to"), true, ProveOptions::default());
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].status, "smt2");
        assert!(results[0].smt2.contains("; === base_case ==="), "{}", results[0].smt2);
        assert!(
            results[0].smt2.contains("; === inductive_step ==="),
            "{}",
            results[0].smt2
        );
        assert!(
            results[0].smt2.contains("; === exit_condition ==="),
            "{}",
            results[0].smt2
        );
        assert!(!results[0].smt2.contains("; loop over-approximated"), "{}", results[0].smt2);
        assert!(
            results[0].smt2.contains("(assert (not (and (>= 0 0) (>= 1 1))))"),
            "{}",
            results[0].smt2
        );
    }

    #[test]
    fn prove_module_wires_while_invariant_clause() {
        let src = r#"
mod inv_cli_test
pub fn sum_to(n: i64) -> i64
    pre n >= 0
    post (r) => r >= 0
{
    let mut acc: i64 = 0
    let mut i: i64 = 1
    while i <= n
        invariant acc >= 0 && i >= 1
    {
        acc = acc + i
        i = i + 1
    }
    return acc
}
"#;
        let module = parse_src(src);
        let results = prove_module_with_options(&module, Some("sum_to"), true, ProveOptions::default());
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].status, "smt2");
        assert!(results[0].smt2.contains("; === base_case ==="), "{}", results[0].smt2);
        assert!(results[0].smt2.contains("; === inductive_step ==="), "{}", results[0].smt2);
        assert!(results[0].smt2.contains("; === exit_condition ==="), "{}", results[0].smt2);
        assert!(!results[0].smt2.contains("; loop over-approximated"), "{}", results[0].smt2);
    }

    #[test]
    fn emit_loop_inductive_emits_range_and_finite_axioms() {
        let u_src = r#"
mod t
pub fn loop_unsigned(n: u8, m_init: u32) -> u64
    uses []
    post (r) => r >= 0
{
    let mut b: u8 = n
    let mut m: u32 = m_init
    let mut big: u64 = 0
    while b < 10 {
        b = b + 1
        m = m + 1
        big = big + 1
    }
    return big
}
"#;
        let u_mod = parse_src(u_src);
        let u_fn = &u_mod.functions[0];
        let u_inv_src = r#"
mod inv
pub fn __inv_stub(b: u8, m: u32, big: u64) -> u64
    uses []
    pre b >= 0 && m >= 0 && big >= 0
    post (r) => r >= 0
{
    return 0
}
"#;
        let u_inv = parse_src(u_inv_src).functions[0].pre[0].expr.clone();
        let u_obl = emit_loop_inductive_smt2(
            u_fn,
            Some(&u_mod),
            &LoopInvariantSpec {
                invariants: vec![u_inv],
            },
            ProveOptions::default(),
        )
        .unwrap();

        for smt in [
            &u_obl.base_case_smt2,
            &u_obl.inductive_step_smt2,
            &u_obl.exit_condition_smt2,
        ] {
            assert!(parens_balanced(smt), "unbalanced parens:\n{}", smt);
        }
        assert!(
            u_obl
                .inductive_step_smt2
                .contains("(assert (and (>= st_b 0) (<= st_b 255)))"),
            "{}",
            u_obl.inductive_step_smt2
        );
        assert!(
            u_obl
                .inductive_step_smt2
                .contains("(assert (and (>= st_m 0) (<= st_m 4294967295)))"),
            "{}",
            u_obl.inductive_step_smt2
        );
        assert!(
            u_obl
                .inductive_step_smt2
                .contains("(assert (and (>= st_big 0) (<= st_big 18446744073709551615)))"),
            "{}",
            u_obl.inductive_step_smt2
        );
        assert!(
            u_obl
                .exit_condition_smt2
                .contains("(assert (and (>= ex_b 0) (<= ex_b 255)))"),
            "{}",
            u_obl.exit_condition_smt2
        );
        assert!(
            u_obl
                .exit_condition_smt2
                .contains("(assert (and (>= ex_m 0) (<= ex_m 4294967295)))"),
            "{}",
            u_obl.exit_condition_smt2
        );
        assert!(
            u_obl
                .exit_condition_smt2
                .contains("(assert (and (>= ex_big 0) (<= ex_big 18446744073709551615)))"),
            "{}",
            u_obl.exit_condition_smt2
        );
        assert!(!u_obl.base_case_smt2.contains("st_b"), "{}", u_obl.base_case_smt2);
        assert!(!u_obl.base_case_smt2.contains("ex_b"), "{}", u_obl.base_case_smt2);

        let f_src = r#"
mod t
pub fn loop_f64(n: i64, step: f64) -> f64
    uses []
    pre n >= 0 && step >= 0.0
    post (total) => total >= 0.0
{
    let mut acc: f64 = 0.0
    let mut i: i64 = 1
    while i <= n {
        acc = acc + step
        i = i + 1
    }
    return acc
}
"#;
        let f_mod = parse_src(f_src);
        let f_spec = LoopInvariantSpec {
            invariants: vec![parse_f64_invariant_expr("acc >= 0.0 && i >= 1")],
        };

        let fp_finite = emit_loop_inductive_smt2(
            &f_mod.functions[0],
            Some(&f_mod),
            &f_spec,
            ProveOptions {
                ieee754: true,
                assume_finite: true,
            },
        )
        .unwrap();
        assert!(parens_balanced(&fp_finite.inductive_step_smt2));
        assert!(parens_balanced(&fp_finite.exit_condition_smt2));
        assert!(
            fp_finite
                .inductive_step_smt2
                .contains("(assert (not (or (fp.isNaN st_acc) (fp.isInfinite st_acc))))"),
            "{}",
            fp_finite.inductive_step_smt2
        );
        assert!(
            fp_finite
                .exit_condition_smt2
                .contains("(assert (not (or (fp.isNaN ex_acc) (fp.isInfinite ex_acc))))"),
            "{}",
            fp_finite.exit_condition_smt2
        );

        let fp_nonfinite = emit_loop_inductive_smt2(
            &f_mod.functions[0],
            Some(&f_mod),
            &f_spec,
            ProveOptions {
                ieee754: true,
                assume_finite: false,
            },
        )
        .unwrap();
        assert!(
            !fp_nonfinite.inductive_step_smt2.contains("(fp.isNaN st_acc)"),
            "{}",
            fp_nonfinite.inductive_step_smt2
        );
        assert!(
            !fp_nonfinite.exit_condition_smt2.contains("(fp.isNaN ex_acc)"),
            "{}",
            fp_nonfinite.exit_condition_smt2
        );
    }

    #[test]
    fn exec_block_env_if_merge_handles_new_and_branch_local_vars() {
        let src = r#"
mod t
pub fn f(c: bool, x: i64) -> i64
    uses []
    pre x >= 0
    post (r) => r >= 0
{
    if c {
        let both = 10
        let same = 7
        let only_then = 1
        x = x + 1
    } else {
        let both = 20
        let same = 7
        let only_else = 2
        x = x - 1
    }
    return x
}
"#;
        let m = parse_src(src);
        let mut ctx = SmtCtx::new(Some(&m), false);
        let mut env = HashMap::new();
        env.insert("c".to_string(), "v_c".to_string());
        env.insert("x".to_string(), "v_x".to_string());
        let mut var_sorts = HashMap::new();
        var_sorts.insert("c".to_string(), "Bool");
        var_sorts.insert("x".to_string(), "Int");

        ctx.exec_block_env(&m.functions[0].body[..1], &mut env, &mut var_sorts, false)
            .unwrap();

        assert_eq!(
            env.get("x").map(String::as_str),
            Some("(ite v_c (+ v_x 1) (- v_x 1))")
        );
        assert_eq!(
            env.get("both").map(String::as_str),
            Some("(ite v_c 10 20)")
        );
        assert_eq!(env.get("same").map(String::as_str), Some("7"));
        assert!(!env.contains_key("only_then"));
        assert!(!env.contains_key("only_else"));
    }

    #[test]
    fn eval_block_return_if_merge_handles_new_and_branch_local_vars() {
        let src = r#"
mod t
pub fn f(c: bool, x: i64) -> i64
    uses []
    pre x >= 0
    post (r) => r >= 0
{
    if c {
        let both = 10
        let same = 7
        let only_then = 1
        x = x + 1
    } else {
        let both = 20
        let same = 7
        let only_else = 2
        x = x - 1
    }
    return x
}
"#;
        let m = parse_src(src);
        let mut ctx = SmtCtx::new(Some(&m), false);
        let mut env = HashMap::new();
        env.insert("c".to_string(), "v_c".to_string());
        env.insert("x".to_string(), "v_x".to_string());

        let ret = ctx
            .eval_block_return(&m.functions[0].body[..1], &mut env, false)
            .unwrap();

        assert_eq!(ret, None);
        assert_eq!(
            env.get("x").map(String::as_str),
            Some("(ite v_c (+ v_x 1) (- v_x 1))")
        );
        assert_eq!(
            env.get("both").map(String::as_str),
            Some("(ite v_c 10 20)")
        );
        assert_eq!(env.get("same").map(String::as_str), Some("7"));
        assert!(!env.contains_key("only_then"));
        assert!(!env.contains_key("only_else"));
    }

    #[test]
    fn expr_to_smt_rejects_unbound_variables_in_post_and_invariant() {
        let post_src = r#"
mod t
pub fn f(c: bool, x: i64) -> i64
    uses []
    pre x >= 0
    post (r) => r >= only_then
{
    if c {
        let only_then = 1
        x = x + only_then
    } else {
        x = x + 2
    }
    return x
}
"#;
        let m = parse_src(post_src);
        let err = emit_fn_smt2_ctx(&m.functions[0], Some(&m), ProveOptions::default())
            .expect_err("unbound variable in post must fail instead of synthesizing v_only_then");
        assert!(err.contains("unbound variable 'only_then'"), "{}", err);

        let loop_src = r#"
mod t
pub fn sum_to(n: i64) -> i64
    uses []
    pre n >= 0
    post (r) => r >= 0
{
    let i = 0
    while i < n {
        i = i + 1
    }
    return i
}
"#;
        let lm = parse_src(loop_src);
        let inv_src = r#"
mod inv
pub fn __inv_stub(ghost: i64) -> i64
    uses []
    pre ghost >= 0
    post (r) => r == 0
{
    return 0
}
"#;
        let inv = parse_src(inv_src).functions[0].pre[0].expr.clone();
        let err = emit_loop_inductive_smt2(
            &lm.functions[0],
            Some(&lm),
            &LoopInvariantSpec {
                invariants: vec![inv],
            },
            ProveOptions::default(),
        )
        .expect_err("unbound variable in loop invariant must fail instead of synthesizing v_ghost");
        assert!(err.contains("unbound variable 'ghost'"), "{}", err);
    }

}
