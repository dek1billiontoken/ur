//! Zero-dependency Pure Rust WebGPU WGSL Compute Shader emitter for Isurus v3.1.
//!
//! Lowers pure (`uses []`) Isurus functions operating on numeric scalars and
//! contiguous buffers (`vec[T]`, `tensor[T, ...]`) into deterministic WebGPU
//! Shading Language (WGSL) compute shaders targeting `@compute @workgroup_size(64)`.
//!
//! Numeric lowering (deterministic IEEE-754):
//! - `f32`, `f64` -> `f32` (WebGPU core WGSL has no `f64`)
//! - `i32`, `i64` -> `i32`
//! - `u32`, `u8`, `u64` -> `u32`
//! - `bool` -> `bool`
//! - `vec[T]`, `tensor[T, ...]` -> `@group(0) @binding(N) var<storage, read_write> name: array<T_wgsl>;`
//!
//! Compile-time GPU purity enforcement:
//! - Rejects any function with non-empty `uses [...]` (`E401_GPU_IMPURE`).
//! - Rejects forbidden host/effectful calls and `spawn` (`E402_GPU_FORBIDDEN_OP`).
//! - Rejects non-GPU types such as `str`, `map`, `secret`, `untrusted`, etc. (`E403_GPU_UNSUPPORTED_TYPE`).

use crate::typegraph::TypeGraph;
use crate::ast::{BinOp, Expr, ExprKind, FnDecl, Module, Stmt, StructDecl, Type, UnaryOp};

/// Default compute workgroup size along the X dimension.
pub const DEFAULT_WORKGROUP_SIZE: u32 = 64;

/// Structured compile-time error produced by the WGSL emitter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WgslError {
    pub code: &'static str,
    pub fn_name: String,
    pub line: usize,
    pub col: usize,
    pub message: String,
    pub hint: Option<String>,
}

impl WgslError {
    pub fn new(
        code: &'static str,
        fn_name: impl Into<String>,
        line: usize,
        col: usize,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            fn_name: fn_name.into(),
            line,
            col,
            message: message.into(),
            hint: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    #[allow(dead_code)]
    pub fn format_human(&self) -> String {
        let mut s = format!(
            "[{}] fn '{}' (line {}, col {}): {}",
            self.code, self.fn_name, self.line, self.col, self.message
        );
        if let Some(hint) = &self.hint {
            s.push_str(&format!("\n  hint: {}", hint));
        }
        s
    }
}

/// Lower an Isurus scalar element type into its deterministic WGSL equivalent.
pub fn lower_scalar_type(ty: &Type, fn_name: &str, line: usize, col: usize) -> Result<&'static str, WgslError> {
    match ty {
        Type::F32 | Type::F64 => Ok("f32"),
        Type::I64 => Ok("i32"),
        Type::U32 | Type::U8 | Type::U64 => Ok("u32"),
        Type::Bool => Ok("bool"),
        Type::Named(name) if name == "i32" => Ok("i32"),
        Type::Named(name) if name == "f32" => Ok("f32"),
        Type::Named(name) if name == "u32" => Ok("u32"),
        Type::Ptr => Err(WgslError::new(
            "E403_GPU_UNSUPPORTED_TYPE",
            fn_name,
            line,
            col,
            "raw pointer type 'ptr' is not supported in WGSL compute kernels",
        )
        .with_hint("use storage buffers (vec[T] or tensor[T, ...]) instead of raw pointers on GPU")),
        other => Err(WgslError::new(
            "E403_GPU_UNSUPPORTED_TYPE",
            fn_name,
            line,
            col,
            format!("unsupported GPU scalar type '{}'", other.display()),
        )
        .with_hint("use f32, f64, i32, i64, u32, or bool in WGSL compute kernels")),
    }
}

/// Check if a type represents a GPU storage buffer (`vec[T]` or `tensor[T, ...]`).
fn buffer_elem_type(ty: &Type) -> Option<&Type> {
    match ty {
        Type::Vec(elem) | Type::Tensor(elem, _) => Some(elem.as_ref()),
        _ => None,
    }
}

/// Returns true if the callee name is a forbidden host/effectful operation on GPU.
fn is_forbidden_host_call(callee: &str) -> bool {
    matches!(
        callee,
        "print" | "println" | "eprint" | "eprintln" | "assert" | "panic" | "exit"
    ) || callee.starts_with("fs_")
        || callee.starts_with("net_")
        || callee.starts_with("http_")
        || callee.starts_with("env_")
        || callee.starts_with("proc_")
        || callee.starts_with("crypto_")
        || callee.starts_with("str_")
        || callee.starts_with("sys_")
        || callee.starts_with("io_")
}

/// Map Isurus math/buffer intrinsics to WGSL builtins.
fn map_builtin_callee(callee: &str) -> Option<&'static str> {
    match callee {
        "abs" | "f32_abs" | "f64_abs" => Some("abs"),
        "sqrt" | "f32_sqrt" | "f64_sqrt" => Some("sqrt"),
        "min" | "f32_min" | "f64_min" => Some("min"),
        "max" | "f32_max" | "f64_max" => Some("max"),
        "clamp" | "f32_clamp" | "f64_clamp" => Some("clamp"),
        "fma" | "f32_fma" | "f64_fma" => Some("fma"),
        "sin" | "f32_sin" | "f64_sin" => Some("sin"),
        "cos" | "f32_cos" | "f64_cos" => Some("cos"),
        "exp" | "f32_exp" | "f64_exp" => Some("exp"),
        "log" | "f32_log" | "f64_log" => Some("log"),
        "floor" | "f32_floor" | "f64_floor" => Some("floor"),
        "ceil" | "f32_ceil" | "f64_ceil" => Some("ceil"),
        "pow" | "f32_pow" | "f64_pow" => Some("pow"),
        "to_f32" | "f64_to_f32" | "i64_to_f32" | "i32_to_f32" | "u32_to_f32" => Some("f32"),
        "to_i32" | "i64_to_i32" | "f32_to_i32" | "f64_to_i32" | "u32_to_i32" => Some("i32"),
        "to_u32" | "i64_to_u32" | "u64_to_u32" | "f32_to_u32" | "i32_to_u32" => Some("u32"),
        "workgroup_barrier" => Some("workgroupBarrier"),
        _ => None,
    }
}

/// Normalize a numeric float literal string into a valid WGSL `f32` literal.
fn format_wgsl_f32(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('f');
    if trimmed.contains('.') || trimmed.contains('e') || trimmed.contains('E') {
        format!("{}f", trimmed)
    } else {
        format!("{}.0f", trimmed)
    }
}

/// Enforce compile-time GPU purity on a function declaration.
pub fn enforce_gpu_purity(f: &FnDecl) -> Result<(), WgslError> {
    if !f.uses.is_empty() {
        return Err(WgslError::new(
            "E401_GPU_IMPURE",
            &f.name,
            f.span.line,
            f.span.col,
            format!(
                "GPU kernel '{}' must be pure (uses []), but declares uses [{}]",
                f.name,
                f.uses.join(", ")
            ),
        )
        .with_hint("remove side-effect capabilities or move host I/O out of the compute kernel"));
    }
    Ok(())
}

/// Emit a WGSL module header with determinism notes.
fn emit_header(module_name: &str) -> String {
    format!(
        "// Generated by Isurus v3.1 WGSL Compute Shader Backend (isurus build --target wgsl)\n\
         // Module: {module_name}\n\
         // Determinism: IEEE-754 f32 (f64 lowered to f32), i32 (i64 lowered to i32), u32\n\
         // Workgroup size: @workgroup_size({wg})\n\n",
        module_name = module_name,
        wg = DEFAULT_WORKGROUP_SIZE
    )
}

/// Emit a pure numeric struct definition if all fields are WGSL-compatible scalars.
fn try_emit_struct(s: &StructDecl) -> Option<String> {
    let mut lines = Vec::new();
    for field in &s.fields {
        let ty = lower_scalar_type(&field.ty, &s.name, field.span.line, field.span.col).ok()?;
        lines.push(format!("    {}: {},", field.name, ty));
    }
    Some(format!("struct {} {{\n{}\n}}\n\n", s.name, lines.join("\n")))
}

struct Emitter<'a> {
    fn_name: &'a str,
    indent: usize,
    scalar_params: Vec<String>,
    returns_via_out_buf: bool,
    local_is_buf: Vec<String>,
    out: String,
}

impl<'a> Emitter<'a> {
    fn new(fn_name: &'a str, scalar_params: Vec<String>, returns_via_out_buf: bool) -> Self {
        Self {
            fn_name,
            indent: 1,
            scalar_params,
            returns_via_out_buf,
            local_is_buf: Vec::new(),
            out: String::new(),
        }
    }

    fn pad(&self) -> String {
        "    ".repeat(self.indent)
    }

    fn emit_stmt(&mut self, stmt: &Stmt) -> Result<(), WgslError> {
        match stmt {
            Stmt::Let {
                mutable,
                name,
                ty,
                value,
                span,
            } => {
                let expr_s = self.emit_expr(value)?;
                let kw = if *mutable { "var" } else { "let" };
                if let Some(t) = ty {
                    if let Some(elem) = buffer_elem_type(t) {
                        let wg_elem = lower_scalar_type(elem, self.fn_name, span.line, span.col)?;
                        self.local_is_buf.push(name.clone());
                        self.out.push_str(&format!(
                            "{}{} {}: array<{}> = {};\n",
                            self.pad(),
                            kw,
                            name,
                            wg_elem,
                            expr_s
                        ));
                    } else {
                        let wg_ty = lower_scalar_type(t, self.fn_name, span.line, span.col)?;
                        self.out.push_str(&format!(
                            "{}{} {}: {} = {};\n",
                            self.pad(),
                            kw,
                            name,
                            wg_ty,
                            expr_s
                        ));
                    }
                } else {
                    self.out
                        .push_str(&format!("{}{} {} = {};\n", self.pad(), kw, name, expr_s));
                }
                Ok(())
            }
            Stmt::Assign { name, value, .. } => {
                let expr_s = self.emit_expr(value)?;
                self.out
                    .push_str(&format!("{}{} = {};\n", self.pad(), name, expr_s));
                Ok(())
            }
            Stmt::IndexAssign { span, .. } => Err(WgslError::new(
                "E404_GPU_UNSUPPORTED_EXPR",
                self.fn_name,
                span.line,
                span.col,
                "assigning to a vec element is not supported in WGSL kernels",
            )),
            Stmt::FieldAssign {
                object,
                fields,
                value,
                ..
            } => {
                let expr_s = self.emit_expr(value)?;
                self.out.push_str(&format!(
                    "{}{}.{} = {};\n",
                    self.pad(),
                    object,
                    fields.join("."),
                    expr_s
                ));
                Ok(())
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let cond_s = self.emit_expr(cond)?;
                self.out
                    .push_str(&format!("{}if ({}) {{\n", self.pad(), cond_s));
                self.indent += 1;
                for s in then_body {
                    self.emit_stmt(s)?;
                }
                self.indent -= 1;
                if else_body.is_empty() {
                    self.out.push_str(&format!("{}}}\n", self.pad()));
                } else {
                    self.out.push_str(&format!("{}}} else {{\n", self.pad()));
                    self.indent += 1;
                    for s in else_body {
                        self.emit_stmt(s)?;
                    }
                    self.indent -= 1;
                    self.out.push_str(&format!("{}}}\n", self.pad()));
                }
                Ok(())
            }
            Stmt::While { cond, body, .. } => {
                let cond_s = self.emit_expr(cond)?;
                self.out
                    .push_str(&format!("{}while ({}) {{\n", self.pad(), cond_s));
                self.indent += 1;
                for s in body {
                    self.emit_stmt(s)?;
                }
                self.indent -= 1;
                self.out.push_str(&format!("{}}}\n", self.pad()));
                Ok(())
            }
            Stmt::For {
                var,
                val_var: _,
                iter,
                invariants: _,
                body,
                span,
            } => {
                let (start_s, end_s) = match &iter.kind {
                    ExprKind::Call { callee, args } if callee == "range" && args.len() == 1 => {
                        ("0u".to_string(), self.emit_expr(&args[0])?)
                    }
                    ExprKind::Call { callee, args } if callee == "range" && args.len() == 2 => {
                        (self.emit_expr(&args[0])?, self.emit_expr(&args[1])?)
                    }
                    _ => {
                        return Err(WgslError::new(
                            "E404_GPU_UNSUPPORTED_EXPR",
                            self.fn_name,
                            span.line,
                            span.col,
                            "for-loop iterator in WGSL must be range(end) or range(start, end)",
                        ));
                    }
                };
                self.out.push_str(&format!(
                    "{}for (var {v}: u32 = {s}; {v} < {e}; {v} = {v} + 1u) {{\n",
                    self.pad(),
                    v = var,
                    s = start_s,
                    e = end_s
                ));
                self.indent += 1;
                for s in body {
                    self.emit_stmt(s)?;
                }
                self.indent -= 1;
                self.out.push_str(&format!("{}}}\n", self.pad()));
                Ok(())
            }
            Stmt::Scope { body, .. } => {
                self.out.push_str(&format!("{}{{\n", self.pad()));
                self.indent += 1;
                for s in body {
                    self.emit_stmt(s)?;
                }
                self.indent -= 1;
                self.out.push_str(&format!("{}}}\n", self.pad()));
                Ok(())
            }
            Stmt::Mock { span, .. } => Err(WgslError::new(
                "E404_GPU_UNSUPPORTED_EXPR",
                self.fn_name,
                span.line,
                span.col,
                "mock blocks are not supported on WGSL GPU targets",
            )),
            Stmt::Return { value, .. } => {
                match (self.returns_via_out_buf, value) {
                    (true, Some(expr)) => {
                        let expr_s = self.emit_expr(expr)?;
                        self.out
                            .push_str(&format!("{}_out[gid.x] = {};\n", self.pad(), expr_s));
                        self.out.push_str(&format!("{}return;\n", self.pad()));
                    }
                    (false, Some(expr)) => {
                        let expr_s = self.emit_expr(expr)?;
                        self.out
                            .push_str(&format!("{}return {};\n", self.pad(), expr_s));
                    }
                    (_, None) => {
                        self.out.push_str(&format!("{}return;\n", self.pad()));
                    }
                }
                Ok(())
            }
            Stmt::Continue { .. } => {
                self.out.push_str(&format!("{}continue;\n", self.pad()));
                Ok(())
            }
            Stmt::Break { .. } => {
                self.out.push_str(&format!("{}break;\n", self.pad()));
                Ok(())
            }
            Stmt::Expr { expr, .. } => {
                // Support buf_set(buf, idx, val) and vec_set(buf, idx, val) as assignment statements
                if let ExprKind::Call { callee, args } = &expr.kind {
                    if (callee == "buf_set" || callee == "vec_set") && args.len() == 3 {
                        let buf = self.emit_expr(&args[0])?;
                        let idx = self.emit_expr(&args[1])?;
                        let val = self.emit_expr(&args[2])?;
                        self.out
                            .push_str(&format!("{}{}[{}] = {};\n", self.pad(), buf, idx, val));
                        return Ok(());
                    }
                }
                if let ExprKind::MethodCall {
                    receiver,
                    method,
                    args,
                } = &expr.kind
                {
                    if method == "set" && args.len() == 2 {
                        let recv = self.emit_expr(receiver)?;
                        let idx = self.emit_expr(&args[0])?;
                        let val = self.emit_expr(&args[1])?;
                        self.out
                            .push_str(&format!("{}{}[{}] = {};\n", self.pad(), recv, idx, val));
                        return Ok(());
                    }
                }
                let expr_s = self.emit_expr(expr)?;
                self.out.push_str(&format!("{}{};\n", self.pad(), expr_s));
                Ok(())
            }
            Stmt::Spawn { callee, span, .. } => Err(WgslError::new(
                "E402_GPU_FORBIDDEN_OP",
                self.fn_name,
                span.line,
                span.col,
                format!("'spawn {}' is forbidden inside a GPU compute kernel", callee),
            )
            .with_hint("GPU kernels express parallelism via @builtin(global_invocation_id)")),
            Stmt::Match { span, .. } => Err(WgslError::new(
                "E404_GPU_UNSUPPORTED_EXPR",
                self.fn_name,
                span.line,
                span.col,
                "pattern matching is not yet supported in the WGSL compute backend",
            )
            .with_hint("rewrite using if/else branches over scalar values")),
        }
    }

    fn emit_expr(&self, expr: &Expr) -> Result<String, WgslError> {
        match &expr.kind {
            ExprKind::Int(n) => {
                // Deterministic clamp/cast to signed 32-bit WGSL integer literal
                let v = *n as i32;
                Ok(format!("{}i", v))
            }
            ExprKind::UInt(n) => {
                let v = *n as u32;
                Ok(format!("{}u", v))
            }
            ExprKind::Float(s) => Ok(format_wgsl_f32(s)),
            ExprKind::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
            ExprKind::Ident(name) => {
                if self.scalar_params.iter().any(|p| p == name) {
                    Ok(format!("params.{}", name))
                } else {
                    Ok(name.clone())
                }
            }
            ExprKind::Unary { op, expr: inner } => {
                let inner_s = self.emit_expr(inner)?;
                let sym = match op {
                    UnaryOp::Neg => "-",
                    UnaryOp::Not => "!",
                    UnaryOp::BitNot => "~",
                };
                Ok(format!("({}{})", sym, inner_s))
            }
            ExprKind::Binary { op, left, right } => {
                let l = self.emit_expr(left)?;
                let r = self.emit_expr(right)?;
                let sym = match op {
                    BinOp::Add => "+",
                    BinOp::Sub => "-",
                    BinOp::Mul => "*",
                    BinOp::Div => "/",
                    BinOp::Mod => "%",
                    BinOp::Eq => "==",
                    BinOp::Ne => "!=",
                    BinOp::Lt => "<",
                    BinOp::Le => "<=",
                    BinOp::Gt => ">",
                    BinOp::Ge => ">=",
                    BinOp::And => "&&",
                    BinOp::Or => "||",
                    BinOp::BitAnd => "&",
                    BinOp::BitOr => "|",
                    BinOp::BitXor => "^",
                    BinOp::Shl => "<<",
                    BinOp::Shr => ">>",
                };
                Ok(format!("({} {} {})", l, sym, r))
            }
            ExprKind::Index { object, index } => {
                let obj = self.emit_expr(object)?;
                let idx = self.emit_expr(index)?;
                Ok(format!("{}[{}]", obj, idx))
            }
            ExprKind::FieldAccess { object, field } => {
                let obj = self.emit_expr(object)?;
                Ok(format!("{}.{}", obj, field))
            }
            ExprKind::Call { callee, args } => {
                if is_forbidden_host_call(callee) {
                    return Err(WgslError::new(
                        "E402_GPU_FORBIDDEN_OP",
                        self.fn_name,
                        expr.span.line,
                        expr.span.col,
                        format!(
                            "host/effectful call '{}' is forbidden inside a pure GPU compute kernel",
                            callee
                        ),
                    ));
                }
                if callee == "relu" && args.len() == 1 {
                    let a = self.emit_expr(&args[0])?;
                    return Ok(format!("max({}, 0.0f)", a));
                }
                if (callee == "buf_get" || callee == "vec_get") && args.len() == 2 {
                    let buf = self.emit_expr(&args[0])?;
                    let idx = self.emit_expr(&args[1])?;
                    return Ok(format!("{}[{}]", buf, idx));
                }
                if (callee == "len" || callee == "vec_len" || callee == "array_len")
                    && args.len() == 1
                {
                    let buf = self.emit_expr(&args[0])?;
                    return Ok(format!("arrayLength(&{})", buf));
                }
                if callee == "global_id_x" && args.is_empty() {
                    return Ok("gid.x".to_string());
                }
                if callee == "global_id_y" && args.is_empty() {
                    return Ok("gid.y".to_string());
                }
                if callee == "global_id_z" && args.is_empty() {
                    return Ok("gid.z".to_string());
                }
                let mut lowered_args = Vec::with_capacity(args.len());
                for a in args {
                    lowered_args.push(self.emit_expr(a)?);
                }
                let target = map_builtin_callee(callee).unwrap_or(callee.as_str());
                Ok(format!("{}({})", target, lowered_args.join(", ")))
            }
            ExprKind::MethodCall {
                receiver,
                method,
                args,
            } => {
                let recv = self.emit_expr(receiver)?;
                if method == "len" && args.is_empty() {
                    return Ok(format!("arrayLength(&{})", recv));
                }
                if method == "get" && args.len() == 1 {
                    let idx = self.emit_expr(&args[0])?;
                    return Ok(format!("{}[{}]", recv, idx));
                }
                Err(WgslError::new(
                    "E404_GPU_UNSUPPORTED_EXPR",
                    self.fn_name,
                    expr.span.line,
                    expr.span.col,
                    format!("unsupported method call '.{}()' in WGSL backend", method),
                ))
            }
            ExprKind::StructLit { name, fields, .. } => {
                let mut parts = Vec::with_capacity(fields.len());
                for (_, val) in fields {
                    parts.push(self.emit_expr(val)?);
                }
                Ok(format!("{}({})", name, parts.join(", ")))
            }
            ExprKind::Closure { uses, .. } if !uses.is_empty() => Err(WgslError::new(
                "E401_GPU_IMPURE",
                self.fn_name,
                expr.span.line,
                expr.span.col,
                format!(
                    "closure inside GPU kernel '{}' has non-empty uses [{}]",
                    self.fn_name,
                    uses.join(", ")
                ),
            )),
            ExprKind::Str(_) | ExprKind::FStr(_) => Err(WgslError::new(
                "E403_GPU_UNSUPPORTED_TYPE",
                self.fn_name,
                expr.span.line,
                expr.span.col,
                "string literals are not supported in WGSL compute kernels",
            )),
            _ => Err(WgslError::new(
                "E404_GPU_UNSUPPORTED_EXPR",
                self.fn_name,
                expr.span.line,
                expr.span.col,
                "expression kind is not supported in WGSL compute kernels",
            )),
        }
    }
}

/// Emit a single pure Isurus function as a WGSL `@compute @workgroup_size(64)` kernel.
///
/// Storage buffer parameters (`vec[T]` / `tensor[T, ...]`) are bound as:
/// `@group(0) @binding(N) var<storage, read_write> <name>: array<<T_wgsl>>;`
///
/// Scalar parameters (if any) are packed into a uniform struct:
/// `@group(0) @binding(N) var<uniform> params: <fn_name>_Params;`
///
/// If the function returns a numeric scalar, an output buffer binding is appended:
/// `@group(0) @binding(N) var<storage, read_write> _out: array<<ret_wgsl>>;`
pub fn emit_wgsl_function(f: &FnDecl) -> Result<String, WgslError> {
    enforce_gpu_purity(f)?;

    let mut out = String::new();
    let mut next_binding: u32 = 0;
    let mut scalar_fields: Vec<(String, &'static str)> = Vec::new();
    let mut scalar_names: Vec<String> = Vec::new();

    for p in &f.params {
        if let Some(elem) = buffer_elem_type(&p.ty) {
            let wg_elem = lower_scalar_type(elem, &f.name, p.span.line, p.span.col)?;
            out.push_str(&format!(
                "@group(0) @binding({}) var<storage, read_write> {}: array<{}>;\n",
                next_binding, p.name, wg_elem
            ));
            next_binding += 1;
        } else {
            let wg_ty = lower_scalar_type(&p.ty, &f.name, p.span.line, p.span.col)?;
            scalar_fields.push((p.name.clone(), wg_ty));
            scalar_names.push(p.name.clone());
        }
    }

    if !scalar_fields.is_empty() {
        let params_struct = format!("{}_Params", f.name);
        out.push_str(&format!("struct {} {{\n", params_struct));
        for (name, ty) in &scalar_fields {
            out.push_str(&format!("    {}: {},\n", name, ty));
        }
        out.push_str("}\n");
        out.push_str(&format!(
            "@group(0) @binding({}) var<uniform> params: {};\n",
            next_binding, params_struct
        ));
        next_binding += 1;
    }

    let returns_via_out_buf = match &f.ret_ty {
        Type::Unit => false,
        other => {
            let wg_ret = lower_scalar_type(other, &f.name, f.span.line, f.span.col)?;
            out.push_str(&format!(
                "@group(0) @binding({}) var<storage, read_write> _out: array<{}>;\n",
                next_binding, wg_ret
            ));
            true
        }
    };

    out.push_str(&format!(
        "\n@compute @workgroup_size({})\nfn {}(@builtin(global_invocation_id) gid: vec3<u32>) {{\n",
        DEFAULT_WORKGROUP_SIZE, f.name
    ));

    let mut emitter = Emitter::new(&f.name, scalar_names, returns_via_out_buf);
    for stmt in &f.body {
        emitter.emit_stmt(stmt)?;
    }
    out.push_str(&emitter.out);
    out.push_str("}\n");
    Ok(out)
}

/// Emit WGSL compute shaders for all functions in an Isurus module.
///
/// Compile-time purity enforcement is strict: if ANY function in the module
/// declares non-empty `uses [...]` (or uses forbidden host operations /
/// unsupported types), it is recorded in the returned `Err(Vec<WgslError>)`.
pub fn emit_wgsl_module(module: &Module) -> Result<String, Vec<WgslError>> {
    let mut out = emit_header(&module.name);
    let mut errors = Vec::new();

    if let Some(name) = TypeGraph::new(module).first_recursive() {
        return Err(vec![WgslError::new(
            "E403_GPU_UNSUPPORTED_TYPE",
            name,
            1,
            1,
            format!("recursive type '{name}' cannot run on the GPU"),
        )]);
    }

    for s in &module.structs {
        if let Some(wgsl_s) = try_emit_struct(s) {
            out.push_str(&wgsl_s);
        }
    }

    for f in &module.functions {
        if f.name.starts_with("test_") {
            continue;
        }
        match emit_wgsl_function(f) {
            Ok(wgsl_fn) => {
                out.push_str(&wgsl_fn);
                out.push('\n');
            }
            Err(e) => errors.push(e),
        }
    }

    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{Param, Span};

    fn sp() -> Span {
        Span {
            file_id: 0,
            line: 1,
            col: 1,
        }
    }

    fn ident(name: &str) -> Expr {
        Expr {
            kind: ExprKind::Ident(name.to_string()),
            span: sp(),
        }
    }

    fn idx(obj: &str, i: Expr) -> Expr {
        Expr {
            kind: ExprKind::Index {
                object: Box::new(ident(obj)),
                index: Box::new(i),
            },
            span: sp(),
        }
    }

    fn bin(op: BinOp, left: Expr, right: Expr) -> Expr {
        Expr {
            kind: ExprKind::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            },
            span: sp(),
        }
    }

    fn call(callee: &str, args: Vec<Expr>) -> Expr {
        Expr {
            kind: ExprKind::Call {
                callee: callee.to_string(),
                args,
            },
            span: sp(),
        }
    }

    fn flt(s: &str) -> Expr {
        Expr {
            kind: ExprKind::Float(s.to_string()),
            span: sp(),
        }
    }

    fn uint(n: u64) -> Expr {
        Expr {
            kind: ExprKind::UInt(n),
            span: sp(),
        }
    }

    fn param(name: &str, ty: Type) -> Param {
        Param {
            name: name.to_string(),
            ty,
            span: sp(),
        }
    }

    fn make_fn(name: &str, params: Vec<Param>, ret_ty: Type, uses: Vec<&str>, body: Vec<Stmt>) -> FnDecl {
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
            type_params: vec![],
            type_param_bounds: vec![],
            required_trait_impls: vec![],
            params,
            ret_ty,
            uses: uses.into_iter().map(String::from).collect(),
            pre: vec![],
            post: vec![],
            body,
            span: sp(),
        }
    }

    #[test]
    fn test_vector_add_f32_and_f64_lowering() {
        // pub fn vec_add(a: vec[f64], b: vec[f64], out: vec[f32], n: u32) -> unit uses []
        let f = make_fn(
            "vec_add",
            vec![
                param("a", Type::Vec(Box::new(Type::F64))),
                param("b", Type::Vec(Box::new(Type::F64))),
                param("out", Type::Vec(Box::new(Type::F32))),
                param("n", Type::U32),
            ],
            Type::Unit,
            vec![],
            vec![
                Stmt::Let {
                    mutable: false,
                    name: "i".to_string(),
                    ty: Some(Type::U32),
                    value: call("global_id_x", vec![]),
                    span: sp(),
                },
                Stmt::If {
                    cond: bin(BinOp::Lt, ident("i"), ident("n")),
                    then_body: vec![Stmt::Expr {
                        expr: call(
                            "buf_set",
                            vec![
                                ident("out"),
                                ident("i"),
                                bin(BinOp::Add, idx("a", ident("i")), idx("b", ident("i"))),
                            ],
                        ),
                        span: sp(),
                    }],
                    else_body: vec![],
                    span: sp(),
                },
            ],
        );

        let wgsl = emit_wgsl_function(&f).expect("pure vec_add should emit WGSL");
        assert!(wgsl.contains("@group(0) @binding(0) var<storage, read_write> a: array<f32>;"));
        assert!(wgsl.contains("@group(0) @binding(1) var<storage, read_write> b: array<f32>;"));
        assert!(wgsl.contains("@group(0) @binding(2) var<storage, read_write> out: array<f32>;"));
        assert!(wgsl.contains("struct vec_add_Params {\n    n: u32,\n}"));
        assert!(wgsl.contains("@group(0) @binding(3) var<uniform> params: vec_add_Params;"));
        assert!(wgsl.contains("@compute @workgroup_size(64)"));
        assert!(wgsl.contains("fn vec_add(@builtin(global_invocation_id) gid: vec3<u32>)"));
        assert!(wgsl.contains("let i: u32 = gid.x;"));
        assert!(wgsl.contains("if ((i < params.n)) {"));
        assert!(wgsl.contains("out[i] = (a[i] + b[i]);"));
    }

    #[test]
    fn test_dot_product_kernel() {
        // pub fn dot_product(a: tensor[f32, 1024], b: tensor[f32, 1024], n: u32) -> f64 uses []
        let f = make_fn(
            "dot_product",
            vec![
                param("a", Type::Tensor(Box::new(Type::F32), vec![1024])),
                param("b", Type::Tensor(Box::new(Type::F32), vec![1024])),
                param("n", Type::U32),
            ],
            Type::F64,
            vec![],
            vec![
                Stmt::Let {
                    mutable: true,
                    name: "acc".to_string(),
                    ty: Some(Type::F32),
                    value: flt("0.0"),
                    span: sp(),
                },
                Stmt::For {
                    var: "i".to_string(),
                    val_var: None,
                    iter: call("range", vec![uint(0), ident("n")]),
                    invariants: Vec::new(),
                    body: vec![Stmt::Assign {
                        op: None,
                        name: "acc".to_string(),
                        value: bin(
                            BinOp::Add,
                            ident("acc"),
                            bin(BinOp::Mul, idx("a", ident("i")), idx("b", ident("i"))),
                        ),
                        span: sp(),
                    }],
                    span: sp(),
                },
                Stmt::Return {
                    value: Some(ident("acc")),
                    span: sp(),
                },
            ],
        );

        let wgsl = emit_wgsl_function(&f).expect("pure dot_product should emit WGSL");
        assert!(wgsl.contains("@group(0) @binding(0) var<storage, read_write> a: array<f32>;"));
        assert!(wgsl.contains("@group(0) @binding(1) var<storage, read_write> b: array<f32>;"));
        assert!(wgsl.contains("@group(0) @binding(2) var<uniform> params: dot_product_Params;"));
        assert!(wgsl.contains("@group(0) @binding(3) var<storage, read_write> _out: array<f32>;"));
        assert!(wgsl.contains("@compute @workgroup_size(64)"));
        assert!(wgsl.contains("var acc: f32 = 0.0f;"));
        assert!(wgsl.contains("for (var i: u32 = 0u; i < params.n; i = i + 1u) {"));
        assert!(wgsl.contains("acc = (acc + (a[i] * b[i]));"));
        assert!(wgsl.contains("_out[gid.x] = acc;"));
    }

    #[test]
    fn test_relu_kernel() {
        // pub fn relu_vec(x: vec[f32], y: vec[f32], n: u32) -> unit uses []
        let f = make_fn(
            "relu_vec",
            vec![
                param("x", Type::Vec(Box::new(Type::F32))),
                param("y", Type::Vec(Box::new(Type::F32))),
                param("n", Type::U32),
            ],
            Type::Unit,
            vec![],
            vec![
                Stmt::Let {
                    mutable: false,
                    name: "i".to_string(),
                    ty: Some(Type::U32),
                    value: call("global_id_x", vec![]),
                    span: sp(),
                },
                Stmt::If {
                    cond: bin(BinOp::Lt, ident("i"), ident("n")),
                    then_body: vec![Stmt::Expr {
                        expr: call("buf_set", vec![ident("y"), ident("i"), call("relu", vec![idx("x", ident("i"))])]),
                        span: sp(),
                    }],
                    else_body: vec![],
                    span: sp(),
                },
            ],
        );

        let wgsl = emit_wgsl_function(&f).expect("pure relu_vec should emit WGSL");
        assert!(wgsl.contains("@compute @workgroup_size(64)"));
        assert!(wgsl.contains("y[i] = max(x[i], 0.0f);"));
    }

    #[test]
    fn test_matmul_kernel() {
        // pub fn matmul(a: tensor[f32, 64, 64], b: tensor[f32, 64, 64], c: tensor[f32, 64, 64], m: u32, n: u32, k: u32) -> unit uses []
        let f = make_fn(
            "matmul",
            vec![
                param("a", Type::Tensor(Box::new(Type::F32), vec![64, 64])),
                param("b", Type::Tensor(Box::new(Type::F32), vec![64, 64])),
                param("c", Type::Tensor(Box::new(Type::F32), vec![64, 64])),
                param("m", Type::U32),
                param("n", Type::U32),
                param("k", Type::U32),
            ],
            Type::Unit,
            vec![],
            vec![
                Stmt::Let {
                    mutable: false,
                    name: "row".to_string(),
                    ty: Some(Type::U32),
                    value: call("global_id_y", vec![]),
                    span: sp(),
                },
                Stmt::Let {
                    mutable: false,
                    name: "col".to_string(),
                    ty: Some(Type::U32),
                    value: call("global_id_x", vec![]),
                    span: sp(),
                },
                Stmt::If {
                    cond: bin(
                        BinOp::And,
                        bin(BinOp::Lt, ident("row"), ident("m")),
                        bin(BinOp::Lt, ident("col"), ident("n")),
                    ),
                    then_body: vec![
                        Stmt::Let {
                            mutable: true,
                            name: "sum".to_string(),
                            ty: Some(Type::F32),
                            value: flt("0.0"),
                            span: sp(),
                        },
                        Stmt::For {
                            var: "p".to_string(),
                            val_var: None,
                            iter: call("range", vec![uint(0), ident("k")]),
                            invariants: Vec::new(),
                            body: vec![Stmt::Assign {
                                op: None,
                                name: "sum".to_string(),
                                value: bin(
                                    BinOp::Add,
                                    ident("sum"),
                                    bin(
                                        BinOp::Mul,
                                        idx(
                                            "a",
                                            bin(
                                                BinOp::Add,
                                                bin(BinOp::Mul, ident("row"), ident("k")),
                                                ident("p"),
                                            ),
                                        ),
                                        idx(
                                            "b",
                                            bin(
                                                BinOp::Add,
                                                bin(BinOp::Mul, ident("p"), ident("n")),
                                                ident("col"),
                                            ),
                                        ),
                                    ),
                                ),
                                span: sp(),
                            }],
                            span: sp(),
                        },
                        Stmt::Expr {
                            expr: call(
                                "buf_set",
                                vec![
                                    ident("c"),
                                    bin(
                                        BinOp::Add,
                                        bin(BinOp::Mul, ident("row"), ident("n")),
                                        ident("col"),
                                    ),
                                    ident("sum"),
                                ],
                            ),
                            span: sp(),
                        },
                    ],
                    else_body: vec![],
                    span: sp(),
                },
            ],
        );

        let wgsl = emit_wgsl_function(&f).expect("pure matmul should emit WGSL");
        assert!(wgsl.contains("@group(0) @binding(0) var<storage, read_write> a: array<f32>;"));
        assert!(wgsl.contains("@group(0) @binding(1) var<storage, read_write> b: array<f32>;"));
        assert!(wgsl.contains("@group(0) @binding(2) var<storage, read_write> c: array<f32>;"));
        assert!(wgsl.contains("@group(0) @binding(3) var<uniform> params: matmul_Params;"));
        assert!(wgsl.contains("@compute @workgroup_size(64)"));
        assert!(wgsl.contains("let row: u32 = gid.y;"));
        assert!(wgsl.contains("let col: u32 = gid.x;"));
        assert!(wgsl.contains("if (((row < params.m) && (col < params.n))) {"));
        assert!(wgsl.contains("for (var p: u32 = 0u; p < params.k; p = p + 1u) {"));
        assert!(wgsl.contains("sum = (sum + (a[((row * params.k) + p)] * b[((p * params.n) + col)]));"));
        assert!(wgsl.contains("c[((row * params.n) + col)] = sum;"));
    }

    #[test]
    fn test_reject_impure_io_function() {
        let f = make_fn(
            "bad_kernel",
            vec![param("x", Type::Vec(Box::new(Type::F32)))],
            Type::Unit,
            vec!["IO"],
            vec![],
        );

        let err = emit_wgsl_function(&f).expect_err("uses [IO] must be rejected");
        assert_eq!(err.code, "E401_GPU_IMPURE");
        assert!(err.message.contains("bad_kernel"));
        assert!(err.message.contains("IO"));
    }

    #[test]
    fn test_reject_forbidden_host_call_even_with_empty_uses() {
        let f = make_fn(
            "sneaky_print",
            vec![param("x", Type::F32)],
            Type::Unit,
            vec![],
            vec![Stmt::Expr {
                expr: call("println", vec![ident("x")]),
                span: sp(),
            }],
        );

        let err = emit_wgsl_function(&f).expect_err("println inside kernel must be rejected");
        assert_eq!(err.code, "E402_GPU_FORBIDDEN_OP");
        assert!(err.message.contains("println"));
    }

    #[test]
    fn test_i64_lowers_to_i32_and_module_emits_struct() {
        let m = Module {
            consts: Vec::new(),
            const_exports: Default::default(),
            const_pins: Default::default(),
            name: "shoal_gpu".to_string(),
            imports: vec![],
            opaque_types: vec![],
            links: vec![],
            structs: vec![StructDecl {
                is_pub: true,
                is_repr_c: false,
            is_linear: false,
                name: "LinearModel".to_string(),
                type_params: vec![],
                type_param_bounds: vec![],
                derives: vec![],
                fields: vec![
                    crate::ast::FieldDecl {
                        name: "w".to_string(),
                        ty: Type::F64,
                        span: sp(),
                    },
                    crate::ast::FieldDecl {
                        name: "b".to_string(),
                        ty: Type::F64,
                        span: sp(),
                    },
                    crate::ast::FieldDecl {
                        name: "step".to_string(),
                        ty: Type::I64,
                        span: sp(),
                    },
                    crate::ast::FieldDecl {
                        name: "loss".to_string(),
                        ty: Type::F64,
                        span: sp(),
                    },
                ],
                span: sp(),
            }],
            enums: vec![],
            traits: vec![],
            impls: vec![],
            functions: vec![make_fn(
                "clamp_epoch",
                vec![param("epoch", Type::I64), param("max_epochs", Type::I64)],
                Type::I64,
                vec![],
                vec![Stmt::Return {
                    value: Some(call("clamp", vec![ident("epoch"), Expr { kind: ExprKind::Int(0), span: sp() }, ident("max_epochs")])),
                    span: sp(),
                }],
            )],
        };

        let wgsl = emit_wgsl_module(&m).expect("pure shoal_gpu module should emit WGSL");
        assert!(wgsl.contains("struct LinearModel {"));
        assert!(wgsl.contains("w: f32,"));
        assert!(wgsl.contains("step: i32,"));
        assert!(wgsl.contains("epoch: i32,"));
        assert!(wgsl.contains("var<storage, read_write> _out: array<i32>;"));
        assert!(wgsl.contains("_out[gid.x] = clamp(params.epoch, 0i, params.max_epochs);"));
    }
}
