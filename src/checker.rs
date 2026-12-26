use crate::ast::*;
use crate::typegraph::TypeGraph;
use crate::diag::Diagnostic;
use std::collections::{HashMap, HashSet};

pub fn split_cap(cap: &str) -> (&str, Option<&str>) {
    if cap.ends_with("\")") {
        if let Some(idx) = cap.find("(\"") {
            return (&cap[..idx], Some(&cap[idx + 2..cap.len() - 2]));
        }
    }
    (cap, None)
}

pub fn scope_matches(pattern: &str, target: &str) -> bool {
    if pattern == "*" || pattern == target {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return target.starts_with(prefix);
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return target == suffix
            || (target.len() > suffix.len()
                && target.ends_with(suffix)
                && target.as_bytes()[target.len() - suffix.len() - 1] == b'.');
    }
    false
}

fn extract_url_host(url: &str) -> &str {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let end = rest
        .find(|c| c == '/' || c == '?' || c == '#' || c == ':')
        .unwrap_or(rest.len());
    &rest[..end]
}

pub fn cap_satisfies(allowed: &str, req: &str) -> bool {
    let (a_base, a_scope) = split_cap(allowed);
    let (r_base, r_scope) = split_cap(req);
    if a_base != r_base {
        return false;
    }
    match (a_scope, r_scope) {
        (None, _) => true,
        (Some(ap), Some(rp)) => scope_matches(ap, rp),
        (Some(_), None) => false,
    }
}

const VALID_CAPS: &[&str] = &[
    "IO",
    "FS.Read",
    "FS.Write",
    "Net",
    "Net.Http",
    "Net.Https",
    "Net.Listen",
    "Env",
    "CLI",
    "Clock",
    "Proc",
    "FFI",
    "Crypto.Rng",
    "Crypto.KeyStore",
    "Crypto.HardwareKey",
    "Deception.Alert",
    "Deception.Tarpit",
    "AI.Infer",
    "AI.Embed",
    "AI.Tool",
    "Human.Approve",
];

/// Returns `(capability, param_types, return_type)` for built-in mockable capability operations.
pub(crate) fn mock_op_spec(op: &str) -> Option<(&'static str, Vec<Type>, Type)> {
    match op {
        "clock_now_ms" | "clock_now_s" | "clock_now_ns" => Some(("Clock", vec![], Type::I64)),
        "env_get" => Some((
            "Env",
            vec![Type::Str],
            Type::Opt(Box::new(Type::Str)),
        )),
        "fs_read" => Some((
            "FS.Read",
            vec![Type::Str],
            Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
        )),
        "fs_write" => Some((
            "FS.Write",
            vec![Type::Str, Type::Str],
            Type::Res(Box::new(Type::I64), Box::new(Type::Str)),
        )),
        "http_get" => Some((
            "Net.Http",
            vec![Type::Str],
            Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
        )),
        "http_post" => Some((
            "Net.Http",
            vec![Type::Str, Type::Str],
            Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
        )),
        "print" => Some(("IO", vec![Type::Str], Type::Unit)),
        "csprng_u64" => Some(("Crypto.Rng", vec![], Type::U64)),
        _ => None,
    }
}

/// A spawn argument that holds closures. Which closures a `fn` type can stand for
/// is only known once every body is checked.
struct ThreadArg {
    span: Span,
    callee: String,
    index: usize,
    ty: Type,
    fns: Vec<Type>,
}

/// Walks a type to decide whether its values may move to another thread.
/// `vec` and `map` may: their counts are atomic once a second thread exists, and
/// a write copies a buffer that anyone else still holds.
struct SendScan<'a> {
    structs: &'a HashMap<String, &'a StructDecl>,
    enums: &'a HashMap<String, &'a EnumDecl>,
    seen: HashSet<(String, bool)>,
    /// `fn` types met on the way. Their captures are judged separately.
    fns: Vec<Type>,
}

impl<'a> SendScan<'a> {
    fn new(structs: &'a HashMap<String, &'a StructDecl>, enums: &'a HashMap<String, &'a EnumDecl>) -> Self {
        SendScan { structs, enums, seen: HashSet::new(), fns: Vec::new() }
    }

    /// `shared` is set inside a `vec` or `map`, whose elements both threads can
    /// read. `generics` names the type parameters of a generic declaration, which
    /// are judged by the type arguments.
    fn visit(&mut self, ty: &Type, shared: bool, generics: &[String]) -> Result<(), &'static str> {
        match ty {
            Type::I64 | Type::U8 | Type::U32 | Type::U64 | Type::F32 | Type::F64 | Type::Bool | Type::Str | Type::Unit | Type::Bytes(_) => Ok(()),
            Type::CInt | Type::CUInt | Type::CLong | Type::CULong | Type::CShort | Type::CUShort | Type::CChar | Type::CUChar | Type::CSize | Type::CSSize | Type::CFloat | Type::CDouble => Ok(()),
            Type::Ptr | Type::PtrT(_) | Type::MutPtrT(_) | Type::CStr | Type::CVoid => {
                Err("a raw pointer, whose target has no owner")
            }
            Type::Iter(_) => Err("an iterator, which reads state it does not own"),
            Type::DynTrait(_) => Err("a dyn value, whose concrete type is not known here"),
            Type::Vec(inner) => self.visit(inner, true, generics),
            Type::Map(key, val) => {
                self.visit(key, true, generics)?;
                self.visit(val, true, generics)
            }
            // A channel hands each value to one receiver.
            Type::Chan(inner) => self.visit(inner, false, generics),
            Type::Task(inner) => {
                if holds_buffer(inner, self.structs, self.enums, &mut HashSet::new()) {
                    return Err("a task handle whose result is a vec or map; await it here and pass the result");
                }
                self.visit(inner, shared, generics)
            }
            Type::Tensor(inner, _) | Type::Opt(inner) | Type::Secret(inner) | Type::Untrusted(inner) | Type::Canary(inner) | Type::Uncertain(inner) => {
                self.visit(inner, shared, generics)
            }
            Type::Res(ok, err) => {
                self.visit(ok, shared, generics)?;
                self.visit(err, shared, generics)
            }
            Type::Fn(_, _, _) => {
                self.fns.push(ty.clone());
                Ok(())
            }
            Type::Named(name) if generics.contains(name) => Ok(()),
            Type::Named(name) => self.visit_decl(name, shared),
            Type::GenericInst(name, args) => {
                for a in args {
                    self.visit(a, shared, generics)?;
                }
                self.visit_decl(name, shared)
            }
        }
    }

    /// A recursive type passes unless something else it holds does not.
    fn visit_decl(&mut self, name: &str, shared: bool) -> Result<(), &'static str> {
        if !self.seen.insert((name.to_string(), shared)) {
            return Ok(());
        }
        if let Some(sd) = self.structs.get(name).copied() {
            if shared && sd.is_linear {
                return Err("a linear value inside a vec or map, which both threads could use");
            }
            for f in &sd.fields {
                self.visit(&f.ty, shared, &sd.type_params)?;
            }
            Ok(())
        } else if let Some(ed) = self.enums.get(name).copied() {
            for t in ed.variants.iter().filter_map(|v| v.payload.as_ref()) {
                self.visit(t, shared, &ed.type_params)?;
            }
            Ok(())
        } else {
            Err("a value of a generic or opaque type")
        }
    }
}

/// Whether `ty` can reach a `vec`, `map` or iterator.
fn holds_buffer(
    ty: &Type,
    structs: &HashMap<String, &StructDecl>,
    enums: &HashMap<String, &EnumDecl>,
    seen: &mut HashSet<String>,
) -> bool {
    let mut go = |t: &Type| holds_buffer(t, structs, enums, seen);
    match ty {
        Type::Vec(_) | Type::Map(_, _) | Type::Iter(_) => true,
        Type::Tensor(t, _) | Type::Chan(t) | Type::Task(t) | Type::Opt(t) | Type::Secret(t) | Type::Untrusted(t) | Type::Canary(t) | Type::Uncertain(t) => go(t),
        Type::Res(a, b) => go(a) || go(b),
        Type::GenericInst(_, args) => args.iter().any(go),
        Type::Named(name) => {
            if !seen.insert(name.clone()) {
                return false;
            }
            if let Some(sd) = structs.get(name) {
                sd.fields.iter().any(|f| holds_buffer(&f.ty, structs, enums, seen))
            } else if let Some(ed) = enums.get(name) {
                ed.variants.iter().filter_map(|v| v.payload.as_ref()).any(|t| holds_buffer(t, structs, enums, seen))
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Whether a closure of type `a` could be the value of a `fn` type `b`.
/// Capabilities are ignored, and a type parameter matches anything.
fn may_be_same_fn(a: &Type, b: &Type, known: &dyn Fn(&str) -> bool) -> bool {
    let go = |x: &Type, y: &Type| may_be_same_fn(x, y, known);
    match (a, b) {
        (Type::Named(n), _) | (_, Type::Named(n)) if !known(n) => true,
        (Type::Fn(ap, ar, _), Type::Fn(bp, br, _)) => {
            ap.len() == bp.len() && ap.iter().zip(bp).all(|(x, y)| go(x, y)) && go(ar, br)
        }
        (Type::Vec(x), Type::Vec(y))
        | (Type::Iter(x), Type::Iter(y))
        | (Type::Chan(x), Type::Chan(y))
        | (Type::Task(x), Type::Task(y))
        | (Type::Opt(x), Type::Opt(y))
        | (Type::Secret(x), Type::Secret(y))
        | (Type::Untrusted(x), Type::Untrusted(y))
        | (Type::Canary(x), Type::Canary(y))
        | (Type::Uncertain(x), Type::Uncertain(y)) => go(x, y),
        (Type::Map(k, v), Type::Map(l, w)) | (Type::Res(k, v), Type::Res(l, w)) => go(k, l) && go(v, w),
        (Type::GenericInst(n, x), Type::GenericInst(m, y)) => {
            n == m && x.len() == y.len() && x.iter().zip(y).all(|(x, y)| go(x, y))
        }
        _ => a == b,
    }
}

/// E215 for spawn arguments that can carry a closure whose captures must not
/// leave the thread.
fn check_thread_closures(
    file: &str,
    args: &[ThreadArg],
    type_info: &TypeInfo,
    structs: &HashMap<String, &StructDecl>,
    enums: &HashMap<String, &EnumDecl>,
    diags: &mut Vec<Diagnostic>,
) {
    if args.is_empty() {
        return;
    }
    let known = |n: &str| structs.contains_key(n) || enums.contains_key(n);
    // Signatures of closures that hold something that may not cross, with why.
    let mut bad: Vec<(Type, &'static str)> = Vec::new();
    let mut open: Vec<(Type, Vec<Type>)> = Vec::new();
    for (span, captures) in &type_info.closure_captures {
        let Some(sig @ Type::Fn(_, _, _)) = type_info.expr_types.get(span) else {
            continue;
        };
        let mut scan = SendScan::new(structs, enums);
        let mut why: Vec<&'static str> = captures
            .iter()
            .filter_map(|c| scan.visit(&c.ty, false, &[]).err())
            .collect();
        why.sort_unstable();
        match why.first() {
            Some(w) => bad.push((sig.clone(), w)),
            None if !scan.fns.is_empty() => open.push((sig.clone(), scan.fns)),
            None => {}
        }
    }
    bad.sort_by_key(|(_, why)| *why);
    let find = |fns: &[Type], bad: &[(Type, &'static str)]| {
        bad.iter()
            .find(|(sig, _)| fns.iter().any(|f| may_be_same_fn(sig, f, &known)))
            .map(|(_, why)| *why)
    };
    // A closure that captured such a closure is one too.
    while let Some((i, why)) = open
        .iter()
        .enumerate()
        .find_map(|(i, (_, fns))| find(fns, &bad).map(|why| (i, why)))
    {
        let (sig, _) = open.swap_remove(i);
        bad.push((sig, why));
    }
    for a in args {
        if let Some(why) = find(&a.fns, &bad) {
            diags.push(
                Diagnostic::new(
                    "E215_NON_SEND_SPAWN_ARG",
                    file,
                    a.span.line,
                    a.span.col,
                    format!(
                        "arg {} of spawned '{}' has type '{}', which may hold a closure that captured {}",
                        a.index + 1,
                        a.callee,
                        a.ty.display(),
                        why
                    ),
                )
                .with_patch("pass the values themselves, or a closure that captures only values that may cross threads"),
            );
        }
    }
}

fn fn_types_assignable(expected: &Type, actual: &Type) -> bool {
    if expected == actual {
        return true;
    }
    match (expected, actual) {
        (Type::Fn(ep, er, euses), Type::Fn(ap, ar, auses)) => {
            ep.len() == ap.len()
                && ep.iter().zip(ap.iter()).all(|(e, a)| fn_types_assignable(a, e))
                && fn_types_assignable(er, ar)
                && auses.iter().all(|req| euses.iter().any(|have| cap_satisfies(have, req)))
        }
        _ => false,
    }
}

fn is_integer_type(ty: &Type) -> bool {
    matches!(ty, Type::I64 | Type::U8 | Type::U32 | Type::U64) || ty.is_c_int()
}

fn is_copy_type(ty: &Type) -> bool {
    matches!(
        ty,
        Type::I64 | Type::U8 | Type::U32 | Type::U64 | Type::F32 | Type::F64 | Type::Bool | Type::Unit
            | Type::Ptr | Type::PtrT(_) | Type::MutPtrT(_) | Type::CStr
    ) || ty.is_c_numeric()
}

fn is_valid_link_header(header: &str) -> bool {
    if header.is_empty() || header.len() > 256 {
        return false;
    }
    if header.starts_with('/') || header.starts_with('\\') || header.contains("..") {
        return false;
    }
    header.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b'+'))
}

fn is_ffi_safe_type(
    ty: &Type,
    structs: &HashMap<String, &StructDecl>,
    enums: &HashMap<String, &EnumDecl>,
    opaque_types: &HashSet<String>,
    visited: &mut HashSet<String>,
) -> bool {
    match ty {
        Type::I64 | Type::U8 | Type::U32 | Type::U64 | Type::F32 | Type::F64 | Type::Bool
        | Type::Ptr | Type::PtrT(_) | Type::MutPtrT(_) | Type::CStr => true,
        t if t.is_c_numeric() => true,
        Type::Named(name) => {
            if opaque_types.contains(name) {
                return false;
            }
            if !visited.insert(name.clone()) {
                return true;
            }
            let ok = if let Some(sd) = structs.get(name) {
                sd.is_repr_c
                    && sd.fields.iter().all(|f| is_ffi_safe_type(&f.ty, structs, enums, opaque_types, visited))
            } else if let Some(ed) = enums.get(name) {
                ed.is_repr_c && ed.variants.iter().all(|v| v.payload.is_none())
            } else {
                false
            };
            visited.remove(name);
            ok
        }
        _ => false,
    }
}

fn ffi_ptr_assignable(expected: &Type, actual: &Type) -> bool {
    match (expected, actual) {
        (Type::PtrT(a), Type::PtrT(b)) => a == b,
        (Type::PtrT(a), Type::MutPtrT(b)) => a == b,
        (Type::MutPtrT(a), Type::MutPtrT(b)) => a == b,
        (Type::Ptr, Type::Ptr | Type::PtrT(_) | Type::MutPtrT(_) | Type::CStr) => true,
        (Type::CStr, Type::CStr) => true,
        (Type::CStr, Type::PtrT(inner)) if matches!(inner.as_ref(), Type::CChar | Type::U8) => true,
        (Type::PtrT(inner), Type::CStr) if matches!(inner.as_ref(), Type::CChar | Type::U8) => true,
        _ => false,
    }
}

#[derive(Clone, Copy, Debug)]
struct Interval {
    min: i128,
    max: i128,
}

impl Interval {
    fn top(ty: &Type) -> Option<Self> {
        Some(match ty {
            Type::I64 => Self { min: i64::MIN as i128, max: i64::MAX as i128 },
            Type::U8 => Self { min: 0, max: u8::MAX as i128 },
            Type::U32 => Self { min: 0, max: u32::MAX as i128 },
            Type::U64 => Self { min: 0, max: u64::MAX as i128 },
            _ => return None,
        })
    }
    fn exact(v: i128) -> Self {
        Self { min: v, max: v }
    }
    fn is_zero(self) -> bool {
        self.min == 0 && self.max == 0
    }
    fn join(self, other: Self) -> Self {
        Self {
            min: self.min.min(other.min),
            max: self.max.max(other.max),
        }
    }
    fn intersect(self, other: Self) -> Option<Self> {
        let min = self.min.max(other.min);
        let max = self.max.min(other.max);
        (min <= max).then_some(Self { min, max })
    }
}

fn int_bit_width(ty: &Type) -> Option<u32> {
    match ty {
        Type::I64 | Type::U64 => Some(64),
        Type::U32 => Some(32),
        Type::U8 => Some(8),
        _ => None,
    }
}

fn literal_count_out_of_range(expr: &Expr, width: u32) -> bool {
    match &expr.kind {
        ExprKind::Int(n) => *n < 0 || *n >= i64::from(width),
        ExprKind::UInt(n) => *n >= u64::from(width),
        ExprKind::Unary { op: UnaryOp::Neg, expr } => match &expr.kind {
            ExprKind::Int(n) => *n > 0,
            ExprKind::UInt(_) => true,
            _ => false,
        },
        _ => false,
    }
}

#[derive(Clone)]
struct FnSig {
    params: Vec<Type>,
    ret: Type,
    uses: Vec<String>,
}

#[derive(Clone, Default)]
struct FnContract {
    param_names: Vec<String>,
    pre: Vec<Expr>,
    post: Vec<(String, Expr)>,
}

#[derive(Clone)]
struct VarInfo {
    ty: Type,
    mutable: bool,
    moved: bool,
}

#[derive(Debug, Clone)]
pub struct CaptureInfo {
    pub name: String,
    pub ty: Type,
}

#[derive(Debug, Default, Clone)]
pub struct TypeInfo {
    pub expr_types: HashMap<Span, Type>,
    pub let_types: HashMap<Span, Type>,
    pub for_elem_types: HashMap<Span, Type>,
    pub for_val_types: HashMap<Span, Type>,
    pub resolved_methods: HashMap<(String, Span), String>,
    pub closure_captures: HashMap<Span, Vec<CaptureInfo>>,
    /// For `a.b.c = x`, the struct that declares the last field, by statement.
    pub field_assign_owners: HashMap<Span, String>,
    /// The program uses the PostgreSQL built-ins, so C needs their types and driver.
    pub uses_pg: bool,
    /// Program functions that have the name of a PostgreSQL built-in.
    pub pg_shadowed: HashSet<String>,
    /// A built-in PostgreSQL type name that the program declares itself.
    pub pg_taken_type: Option<&'static str>,
}

fn subst_self_ty(ty: &Type, target: &Type) -> Type {
    match ty {
        Type::Named(n) if n == "Self" => target.clone(),
        Type::Opt(i) => Type::Opt(Box::new(subst_self_ty(i, target))),
        Type::Res(a, b) => Type::Res(
            Box::new(subst_self_ty(a, target)),
            Box::new(subst_self_ty(b, target)),
        ),
        Type::Vec(i) => Type::Vec(Box::new(subst_self_ty(i, target))),
        Type::Iter(i) => Type::Iter(Box::new(subst_self_ty(i, target))),
        Type::Chan(i) => Type::Chan(Box::new(subst_self_ty(i, target))),
        Type::Task(i) => Type::Task(Box::new(subst_self_ty(i, target))),
        Type::Map(k, v) => Type::Map(
            Box::new(subst_self_ty(k, target)),
            Box::new(subst_self_ty(v, target)),
        ),
        Type::Secret(i) => Type::Secret(Box::new(subst_self_ty(i, target))),
        Type::Untrusted(i) => Type::Untrusted(Box::new(subst_self_ty(i, target))),
        Type::Canary(i) => Type::Canary(Box::new(subst_self_ty(i, target))),
        Type::Uncertain(i) => Type::Uncertain(Box::new(subst_self_ty(i, target))),
        Type::Fn(ps, r, u) => Type::Fn(
            ps.iter().map(|p| subst_self_ty(p, target)).collect(),
            Box::new(subst_self_ty(r, target)),
            u.clone(),
        ),
        other => other.clone(),
    }
}

pub struct CheckResult {
    pub diags: Vec<Diagnostic>,
    pub type_info: TypeInfo,
}

pub fn check_module(file: &str, module: &Module) -> CheckResult {
    let mut diags = Vec::new();
    let mut type_info = TypeInfo::default();
    let mut fns: HashMap<String, FnSig> = HashMap::new();
    let mut structs: HashMap<String, &StructDecl> = HashMap::new();
    let mut enums: HashMap<String, &EnumDecl> = HashMap::new();
    let mut opaque_types: HashSet<String> = HashSet::new();
    let mut variadic_fns: HashSet<String> = HashSet::new();
    let pqc_structs = crate::pqc::structs();
    let pg_structs = crate::pg::structs();

    for ot in &module.opaque_types {
        opaque_types.insert(ot.name.clone());
    }
    for s in &module.structs {
        structs.insert(s.name.clone(), s);
    }
    for e in &module.enums {
        enums.insert(e.name.clone(), e);
    }
    let mut all_links: Vec<&LinkSpec> = module.links.iter().collect();
    for f in &module.functions {
        if let Some(ref lk) = f.link {
            all_links.push(lk);
        }
    }
    for lk in all_links {
        if let Some(ref lib) = lk.lib {
            if let Err(d) = crate::native_spec::validate_native_link_lib(file, lk.span.line, lib) {
                diags.push(d);
            }
        }
        if let Some(ref fw) = lk.framework {
            if let Err(d) = crate::native_spec::validate_native_link_lib(file, lk.span.line, fw) {
                diags.push(d);
            }
        }
        if let Some(ref hdr) = lk.header {
            if !is_valid_link_header(hdr) {
                diags.push(Diagnostic::new(
                    "E254_INVALID_NATIVE_SPEC",
                    file,
                    lk.span.line,
                    lk.span.col,
                    format!("invalid #[link(header = \"{}\")] path", hdr),
                ));
            }
        }
    }
    for s in &pqc_structs {
        if let Some(span) = structs.get(&s.name).map(|decl| decl.span)
            .or_else(|| enums.get(&s.name).map(|decl| decl.span))
        {
            diags.push(Diagnostic::new(
                "E202_TYPE_MISMATCH",
                file,
                span.line,
                span.col,
                format!("'{}' is a built-in type", s.name),
            ));
        } else {
            structs.insert(s.name.clone(), s);
        }
    }

    for s in &pg_structs {
        if crate::pg::is_taken(module, &s.name) {
            type_info.pg_taken_type = crate::pg::TYPES.iter().find(|t| **t == s.name).copied();
        } else {
            structs.insert(s.name.clone(), s);
        }
    }
    type_info.pg_shadowed = module
        .functions
        .iter()
        .filter(|f| crate::pg::BUILTINS.contains(&f.name.as_str()))
        .map(|f| f.name.clone())
        .collect();
    type_info.uses_pg = type_info.pg_taken_type.is_none()
        && (module.structs.iter().any(|s| {
            s.derives.iter().any(|d| d == crate::pg::DERIVE)
                || s.fields.iter().any(|f| crate::pg::mentions_type(&f.ty))
        }) || module.functions.iter().any(|f| {
            crate::pg::mentions_type(&f.ret_ty) || f.params.iter().any(|p| crate::pg::mentions_type(&p.ty))
        }));

    // Validate struct field types and enum variant payload types
    for s in &module.structs {
        for f in &s.fields {
            validate_type_ctx(file, &f.ty, f.span, &structs, &enums, &opaque_types, false, &mut diags);
            if s.is_repr_c {
                let mut vis = HashSet::new();
                if !is_ffi_safe_type(&f.ty, &structs, &enums, &opaque_types, &mut vis) {
                    diags.push(Diagnostic::new(
                        "E265_NON_FFI_SAFE_REPR_C",
                        file,
                        f.span.line,
                        f.span.col,
                        format!(
                            "#[repr(C)] struct '{}' field '{}' has non-FFI-safe type {}",
                            s.name, f.name, f.ty.display()
                        ),
                    ));
                }
            }
        }
    }
    for e in &module.enums {
        for v in &e.variants {
            if let Some(ty) = &v.payload {
                validate_type(file, ty, v.span, &structs, &enums, &mut diags);
            }
        }
    }

    check_type_cycles(file, module, &mut diags);
    let type_graph = TypeGraph::new(module);

    // Builtins
    for name in crate::pg::BUILTINS {
        let builtin = crate::pg::builtin(name).expect("registered PostgreSQL builtin");
        fns.insert(name.into(), FnSig {
            params: builtin.params,
            ret: builtin.ret,
            uses: if builtin.net { vec!["Net".into()] } else { vec![] },
        });
    }
    for name in crate::pqc::BUILTINS {
        let builtin = crate::pqc::builtin(name).expect("registered PQC builtin");
        fns.insert(name.into(), FnSig {
            params: builtin.params,
            ret: builtin.ret,
            uses: if builtin.rng { vec!["Crypto.Rng".into()] } else { vec![] },
        });
    }
    fns.insert(
        "arena_mark".to_string(),
        FnSig {
            params: vec![],
            ret: Type::U64,
            uses: vec![],
        },
    );
    fns.insert(
        "signal_trap_int".to_string(),
        FnSig {
            params: vec![],
            ret: Type::Unit,
            uses: vec![],
        },
    );
    fns.insert(
        "signal_interrupted".to_string(),
        FnSig {
            params: vec![],
            ret: Type::Bool,
            uses: vec![],
        },
    );
    fns.insert(
        "str_ends_with".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Bool,
            uses: vec![],
        },
    );
    fns.insert(
        "tcp_listen".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::I64,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "tcp_listen_addr".to_string(),
        FnSig {
            params: vec![Type::Str, Type::I64],
            ret: Type::I64,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "tcp_accept_timeout".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64],
            ret: Type::I64,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "tcp_close".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Unit,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "tcp_connect_timeout".to_string(),
        FnSig {
            params: vec![Type::Str, Type::I64, Type::I64],
            ret: Type::I64,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "io_poll_sleep_ms".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Unit,
            uses: vec![],
        },
    );
    fns.insert(
        "http_set_sock_timeouts".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64, Type::I64],
            ret: Type::I64,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "tcp_read_timeout".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64, Type::I64],
            ret: Type::Res(
                Box::new(Type::Untrusted(Box::new(Type::Str))),
                Box::new(Type::Str),
            ),
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "tcp_write_all_timeout".to_string(),
        FnSig {
            params: vec![Type::I64, Type::Str, Type::I64],
            ret: Type::Res(Box::new(Type::I64), Box::new(Type::Str)),
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "reactor_new".to_string(),
        FnSig {
            params: vec![],
            ret: Type::I64,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "reactor_add".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64, Type::I64],
            ret: Type::I64,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "reactor_mod".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64, Type::I64],
            ret: Type::I64,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "reactor_del".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64],
            ret: Type::I64,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "reactor_poll".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64],
            ret: Type::I64,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "reactor_poll_events".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64],
            ret: Type::I64,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "reactor_last_events".to_string(),
        FnSig {
            params: vec![],
            ret: Type::I64,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "reactor_close".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Unit,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "utf8_char_count".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::I64,
            uses: vec![],
        },
    );
    fns.insert(
        "regex_match".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Bool,
            uses: vec![],
        },
    );
    fns.insert(
        "time_format_iso8601".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "time_parse_iso8601".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Res(Box::new(Type::I64), Box::new(Type::Str)),
            uses: vec![],
        },
    );
    fns.insert(
        "json_escape".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "json_parse_i64".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Res(Box::new(Type::I64), Box::new(Type::Str)),
            uses: vec![],
        },
    );
    fns.insert(
        "hwkey_open".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Res(Box::new(Type::I64), Box::new(Type::Str)),
            uses: vec!["Crypto.HardwareKey".to_string()],
        },
    );
    fns.insert(
        "hwkey_sign".to_string(),
        FnSig {
            params: vec![Type::I64, Type::Str],
            ret: Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
            uses: vec!["Crypto.HardwareKey".to_string()],
        },
    );
    fns.insert(
        "hwkey_pubkey".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
            uses: vec!["Crypto.HardwareKey".to_string()],
        },
    );
    fns.insert(
        "hwkey_close".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Unit,
            uses: vec!["Crypto.HardwareKey".to_string()],
        },
    );
    fns.insert(
        "hwkey_export".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Str,
            uses: vec!["Crypto.HardwareKey".to_string()],
        },
    );
    fns.insert(
        "hwkey_seal".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
            uses: vec!["Crypto.HardwareKey".to_string()],
        },
    );
    fns.insert(
        "hwkey_unseal".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
            uses: vec!["Crypto.HardwareKey".to_string()],
        },
    );
    fns.insert(
        "json_obj_get".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Opt(Box::new(Type::Str)),
            uses: vec![],
        },
    );
    fns.insert(
        "csv_parse_field".to_string(),
        FnSig {
            params: vec![Type::Str, Type::I64],
            ret: Type::Opt(Box::new(Type::Str)),
            uses: vec![],
        },
    );
    fns.insert(
        "toml_get".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str, Type::Str],
            ret: Type::Opt(Box::new(Type::Str)),
            uses: vec![],
        },
    );
    fns.insert(
        "csv_escape_field".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "toml_encode_str".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "csv_encode_field".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Opt(Box::new(Type::Str)),
            uses: vec![],
        },
    );
    fns.insert(
        "csv_encode_row".to_string(),
        FnSig {
            params: vec![Type::Vec(Box::new(Type::Str))],
            ret: Type::Opt(Box::new(Type::Str)),
            uses: vec![],
        },
    );
    fns.insert(
        "toml_encode_kv".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Opt(Box::new(Type::Str)),
            uses: vec![],
        },
    );
    fns.insert(
        "str_format_i64".to_string(),
        FnSig {
            params: vec![Type::Str, Type::I64, Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "time_format_tz".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "http_route_match".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Bool,
            uses: vec![],
        },
    );
    fns.insert(
        "http_route_param".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str, Type::Str],
            ret: Type::Opt(Box::new(Type::Str)),
            uses: vec![],
        },
    );
    fns.insert(
        "ws_accept_key".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "str_rc_live".to_string(),
        FnSig {
            params: vec![],
            ret: Type::I64,
            uses: vec![],
        },
    );
    fns.insert(
        "backtrace_capture".to_string(),
        FnSig {
            params: vec![],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "backtrace_depth".to_string(),
        FnSig {
            params: vec![],
            ret: Type::I64,
            uses: vec![],
        },
    );
    fns.insert(
        "ws_encode_text_frame".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "ws_decode_frame".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Opt(Box::new(Type::Str)),
            uses: vec![],
        },
    );
    fns.insert(
        "tcp_listen_port".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::I64,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "reactor_set_nonblock".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::I64,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "reactor_accept_nb".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::I64,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "reactor_recv_nb".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64],
            ret: Type::Str,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "reactor_send_nb".to_string(),
        FnSig {
            params: vec![Type::I64, Type::Str],
            ret: Type::I64,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "reactor_recv_nb_status".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64],
            ret: Type::Str,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "reactor_recv_last_status".to_string(),
        FnSig {
            params: vec![],
            ret: Type::I64,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "reactor_send_nb_off".to_string(),
        FnSig {
            params: vec![Type::I64, Type::Str, Type::I64],
            ret: Type::I64,
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "http_parse_method".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "http_parse_path".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "http_parse_header".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Opt(Box::new(Type::Str)),
            uses: vec![],
        },
    );
    fns.insert(
        "http_status_reason".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "http_format_response".to_string(),
        FnSig {
            params: vec![Type::I64, Type::Str, Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "http_format_response_ka".to_string(),
        FnSig {
            params: vec![Type::I64, Type::Str, Type::Str, Type::Str, Type::Bool],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "http_decode_chunked".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
            uses: vec![],
        },
    );
    fns.insert(
        "h2_is_preface".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Bool,
            uses: vec![],
        },
    );
    fns.insert(
        "h2_frame_type".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::I64,
            uses: vec![],
        },
    );
    fns.insert(
        "ws_is_upgrade".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Bool,
            uses: vec![],
        },
    );
    fns.insert(
        "ws_upgrade_response".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Opt(Box::new(Type::Str)),
            uses: vec![],
        },
    );
    fns.insert(
        "tarpit_new".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64, Type::I64, Type::I64],
            ret: Type::I64,
            uses: vec!["Deception.Tarpit".to_string()],
        },
    );
    fns.insert(
        "tarpit_tick".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::I64,
            uses: vec!["Deception.Tarpit".to_string()],
        },
    );
    fns.insert(
        "tarpit_close".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Unit,
            uses: vec!["Deception.Tarpit".to_string()],
        },
    );
    fns.insert(
        "stdout_write".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Unit,
            uses: vec!["IO".to_string()],
        },
    );
    fns.insert(
        "stdout_flush".to_string(),
        FnSig {
            params: vec![],
            ret: Type::Unit,
            uses: vec!["IO".to_string()],
        },
    );
    fns.insert(
        "arena_reset".to_string(),
        FnSig {
            params: vec![Type::U64],
            ret: Type::Unit,
            uses: vec![],
        },
    );
    fns.insert(
        "print".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Unit,
            uses: vec!["IO".to_string()],
        },
    );
    fns.insert(
        "print_i64".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Unit,
            uses: vec!["IO".to_string()],
        },
    );
    fns.insert(
        "print_bool".to_string(),
        FnSig {
            params: vec![Type::Bool],
            ret: Type::Unit,
            uses: vec!["IO".to_string()],
        },
    );
    fns.insert(
        "print_f64".to_string(),
        FnSig {
            params: vec![Type::F64],
            ret: Type::Unit,
            uses: vec!["IO".to_string()],
        },
    );
    fns.insert(
        "print_f32".to_string(),
        FnSig {
            params: vec![Type::F32],
            ret: Type::Unit,
            uses: vec!["IO".to_string()],
        },
    );
    for (name, ty) in [
        ("print_u8", Type::U8),
        ("print_u32", Type::U32),
        ("print_u64", Type::U64),
    ] {
        fns.insert(
            name.to_string(),
            FnSig {
                params: vec![ty],
                ret: Type::Unit,
                uses: vec!["IO".to_string()],
            },
        );
    }
    for (name, from, to) in [
        ("u8_to_i64", Type::U8, Type::I64),
        ("u32_to_i64", Type::U32, Type::I64),
        ("u64_to_i64", Type::U64, Type::I64),
        ("i64_to_u64", Type::I64, Type::U64),
    ] {
        fns.insert(
            name.to_string(),
            FnSig {
                params: vec![from],
                ret: to,
                uses: vec![],
            },
        );
    }
    fns.insert(
        "i64_to_f64".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::F64,
            uses: vec![],
        },
    );
    fns.insert(
        "f64_to_i64".to_string(),
        FnSig {
            params: vec![Type::F64],
            ret: Type::I64,
            uses: vec![],
        },
    );
    fns.insert(
        "f64_to_str".to_string(),
        FnSig {
            params: vec![Type::F64],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "f64_abs".to_string(),
        FnSig {
            params: vec![Type::F64],
            ret: Type::F64,
            uses: vec![],
        },
    );
    for (name, params, ret) in [
        ("i64_to_f32", vec![Type::I64], Type::F32),
        ("f32_to_i64", vec![Type::F32], Type::I64),
        ("f32_to_f64", vec![Type::F32], Type::F64),
        ("f64_to_f32", vec![Type::F64], Type::F32),
        ("f32_to_str", vec![Type::F32], Type::Str),
        ("f32_abs", vec![Type::F32], Type::F32),
    ] {
        fns.insert(
            name.to_string(),
            FnSig {
                params,
                ret,
                uses: vec![],
            },
        );
    }
    fns.insert(
        "rc_live".to_string(),
        FnSig {
            params: vec![],
            ret: Type::I64,
            uses: vec![],
        },
    );
    fns.insert(
        "rc_reuses".to_string(),
        FnSig {
            params: vec![],
            ret: Type::I64,
            uses: vec![],
        },
    );
    fns.insert(
        "fs_read".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
            uses: vec!["FS.Read".to_string()],
        },
    );
    fns.insert(
        "fs_write".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Res(Box::new(Type::I64), Box::new(Type::Str)),
            uses: vec!["FS.Write".to_string()],
        },
    );
    fns.insert(
        "fs_exists".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Bool,
            uses: vec!["FS.Read".to_string()],
        },
    );
    fns.insert(
        "fs_list_dir".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
            uses: vec!["FS.Read".to_string()],
        },
    );
    fns.insert(
        "fs_remove".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Res(Box::new(Type::I64), Box::new(Type::Str)),
            uses: vec!["FS.Write".to_string()],
        },
    );
    fns.insert(
        "fs_mkdir".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Res(Box::new(Type::I64), Box::new(Type::Str)),
            uses: vec!["FS.Write".to_string()],
        },
    );
    fns.insert(
        "fs_append".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Res(Box::new(Type::I64), Box::new(Type::Str)),
            uses: vec!["FS.Write".to_string()],
        },
    );
    fns.insert(
        "fs_rename".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Res(Box::new(Type::I64), Box::new(Type::Str)),
            uses: vec!["FS.Write".to_string()],
        },
    );
    fns.insert(
        "fs_sync".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Res(Box::new(Type::I64), Box::new(Type::Str)),
            uses: vec!["FS.Write".to_string()],
        },
    );
    fns.insert(
        "fs_write_atomic".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Res(Box::new(Type::I64), Box::new(Type::Str)),
            uses: vec!["FS.Write".to_string()],
        },
    );
    fns.insert(
        "env_get".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Opt(Box::new(Type::Str)),
            uses: vec!["Env".to_string()],
        },
    );
    fns.insert(
        "args_len".to_string(),
        FnSig {
            params: vec![],
            ret: Type::I64,
            uses: vec!["CLI".to_string()],
        },
    );
    fns.insert(
        "args_get".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Opt(Box::new(Type::Str)),
            uses: vec!["CLI".to_string()],
        },
    );
    fns.insert(
        "clock_now_ms".to_string(),
        FnSig {
            params: vec![],
            ret: Type::I64,
            uses: vec!["Clock".to_string()],
        },
    );
    fns.insert(
        "sleep_ms".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Unit,
            uses: vec!["Clock".to_string()],
        },
    );
    fns.insert(
        "csprng_u64".to_string(),
        FnSig {
            params: vec![],
            ret: Type::U64,
            uses: vec!["Crypto.Rng".to_string()],
        },
    );
    fns.insert(
        "deception_alert".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Unit,
            uses: vec!["Deception.Alert".to_string()],
        },
    );
    fns.insert(
        "deception_pow_verify".to_string(),
        FnSig {
            params: vec![Type::Str, Type::U64, Type::U32],
            ret: Type::Bool,
            uses: vec!["Deception.Tarpit".to_string()],
        },
    );
    fns.insert(
        "crypto_blake2b".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Bytes(32),
            uses: vec![],
        },
    );
    fns.insert(
        "crypto_blake2b_keyed".to_string(),
        FnSig {
            params: vec![Type::Secret(Box::new(Type::Bytes(32))), Type::Str],
            ret: Type::Bytes(32),
            uses: vec![],
        },
    );
    fns.insert(
        "crypto_bytes_to_hex".to_string(),
        FnSig {
            params: vec![Type::Bytes(32)],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "hmac_sha256".to_string(),
        FnSig {
            params: vec![Type::Secret(Box::new(Type::Str)), Type::Str],
            ret: Type::Bytes(32),
            uses: vec![],
        },
    );
    fns.insert(
        "hmac_sha256_b64url".to_string(),
        FnSig {
            params: vec![Type::Secret(Box::new(Type::Str)), Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "base64url_encode".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "base64url_decode".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Opt(Box::new(Type::Str)),
            uses: vec![],
        },
    );
    fns.insert(
        "hmac_sha256_verify_b64url".to_string(),
        FnSig {
            params: vec![Type::Secret(Box::new(Type::Str)), Type::Str, Type::Str],
            ret: Type::Bool,
            uses: vec![],
        },
    );
    fns.insert(
        "ed25519_verify_b64url".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str, Type::Str],
            ret: Type::Bool,
            uses: vec![],
        },
    );
    fns.insert(
        "crypto_aead_encrypt".to_string(),
        FnSig {
            params: vec![
                Type::Secret(Box::new(Type::Bytes(32))),
                Type::Bytes(24),
                Type::Str,
            ],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "crypto_aead_decrypt".to_string(),
        FnSig {
            params: vec![
                Type::Secret(Box::new(Type::Bytes(32))),
                Type::Bytes(24),
                Type::Str,
            ],
            ret: Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
            uses: vec![],
        },
    );
    fns.insert(
        "crypto_argon2id".to_string(),
        FnSig {
            params: vec![
                Type::Secret(Box::new(Type::Str)),
                Type::Bytes(16),
                Type::U32,
                Type::U32,
            ],
            ret: Type::Secret(Box::new(Type::Bytes(32))),
            uses: vec![],
        },
    );
    fns.insert(
        "crypto_kdf".to_string(),
        FnSig {
            params: vec![
                Type::Secret(Box::new(Type::Str)),
                Type::Bytes(16),
                Type::U32,
            ],
            ret: Type::Secret(Box::new(Type::Bytes(32))),
            uses: vec![],
        },
    );
    fns.insert(
        "pqc_kem_keygen".to_string(),
        FnSig {
            params: vec![],
            ret: Type::Str,
            uses: vec!["Crypto.Rng".to_string()],
        },
    );
    fns.insert(
        "pqc_kem_encap".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Str,
            uses: vec!["Crypto.Rng".to_string()],
        },
    );
    fns.insert(
        "pqc_kem_decap".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Res(
                Box::new(Type::Secret(Box::new(Type::Bytes(32)))),
                Box::new(Type::Str),
            ),
            uses: vec![],
        },
    );
    fns.insert(
        "pqc_sign".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "pqc_verify".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str, Type::Str],
            ret: Type::Bool,
            uses: vec![],
        },
    );
    fns.insert(
        "pqc_mldsa_keygen".to_string(),
        FnSig {
            params: vec![],
            ret: Type::Str,
            uses: vec!["Crypto.Rng".to_string()],
        },
    );
    fns.insert(
        "pqc_mldsa_sign".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "pqc_mldsa_verify".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str, Type::Str],
            ret: Type::Bool,
            uses: vec![],
        },
    );
    fns.insert(
        "pqc_mlkem_keygen".to_string(),
        FnSig {
            params: vec![],
            ret: Type::Str,
            uses: vec!["Crypto.Rng".to_string()],
        },
    );
    fns.insert(
        "pqc_mlkem_encap".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Str,
            uses: vec!["Crypto.Rng".to_string()],
        },
    );
    fns.insert(
        "pqc_mlkem_decap".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "pqc_xwing_keygen".to_string(),
        FnSig {
            params: vec![],
            ret: Type::Str,
            uses: vec!["Crypto.Rng".to_string()],
        },
    );
    fns.insert(
        "pqc_xwing_encap".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Str,
            uses: vec!["Crypto.Rng".to_string()],
        },
    );
    fns.insert(
        "pqc_xwing_decap".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "honey_encrypt".to_string(),
        FnSig {
            params: vec![
                Type::Secret(Box::new(Type::Bytes(32))),
                Type::Bytes(24),
                Type::Str,
            ],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "honey_decrypt".to_string(),
        FnSig {
            params: vec![
                Type::Secret(Box::new(Type::Bytes(32))),
                Type::Bytes(24),
                Type::Str,
                Type::Str,
            ],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "ai_infer".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Res(
                Box::new(Type::Untrusted(Box::new(Type::Str))),
                Box::new(Type::Str),
            ),
            uses: vec!["AI.Infer".to_string()],
        },
    );
    fns.insert(
        "ai_infer_retry".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str, Type::Str, Type::I64],
            ret: Type::Res(
                Box::new(Type::Untrusted(Box::new(Type::Str))),
                Box::new(Type::Str),
            ),
            uses: vec!["AI.Infer".to_string()],
        },
    );
    fns.insert(
        "ai_embed".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Vec(Box::new(Type::F64)),
            uses: vec!["AI.Embed".to_string()],
        },
    );
    fns.insert(
        "ml_dot".to_string(),
        FnSig {
            params: vec![Type::Vec(Box::new(Type::F64)), Type::Vec(Box::new(Type::F64))],
            ret: Type::F64,
            uses: vec![],
        },
    );
    fns.insert(
        "ml_cosine_sim".to_string(),
        FnSig {
            params: vec![Type::Vec(Box::new(Type::F64)), Type::Vec(Box::new(Type::F64))],
            ret: Type::F64,
            uses: vec![],
        },
    );
    fns.insert(
        "human_approve".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Bool,
            uses: vec!["Human.Approve".to_string()],
        },
    );
    fns.insert(
        "autonomy_budget_check".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64],
            ret: Type::Bool,
            uses: vec![],
        },
    );
    fns.insert(
        "proc_run".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
            uses: vec!["Proc".to_string()],
        },
    );
    fns.insert(
        "proc_status".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Res(Box::new(Type::I64), Box::new(Type::Str)),
            uses: vec!["Proc".to_string()],
        },
    );
    fns.insert(
        "http_get".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
            uses: vec!["Net.Http".to_string()],
        },
    );
    fns.insert(
        "http_post".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
            uses: vec!["Net.Http".to_string()],
        },
    );
    fns.insert(
        "pg_query".to_string(),
        FnSig {
            params: vec![Type::Str, Type::I64, Type::Str, Type::Str, Type::Str],
            ret: Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
            uses: vec!["Net".to_string()],
        },
    );
    fns.insert(
        "redis_cmd".to_string(),
        FnSig {
            params: vec![Type::Str, Type::I64, Type::Str, Type::Str, Type::Str],
            ret: Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
            uses: vec!["Net".to_string()],
        },
    );
    fns.insert(
        "http_live_request".to_string(),
        FnSig {
            params: vec![Type::Str, Type::I64, Type::Str, Type::Str, Type::Str],
            ret: Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
            uses: vec!["Net".to_string()],
        },
    );
    fns.insert(
        "http_live_post_json".to_string(),
        FnSig {
            params: vec![Type::Str, Type::I64, Type::Str, Type::Str],
            ret: Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
            uses: vec!["Net".to_string()],
        },
    );
    fns.insert(
        "http_server_bind".to_string(),
        FnSig {
            params: vec![Type::Str, Type::I64],
            ret: Type::I64,
            uses: vec!["Net".to_string()],
        },
    );
    fns.insert(
        "http_server_port".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::I64,
            uses: vec!["Net".to_string()],
        },
    );
    fns.insert(
        "http_server_accept".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64],
            ret: Type::Str,
            uses: vec!["Net".to_string()],
        },
    );
    fns.insert(
        "http_server_respond".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64, Type::Str, Type::Str],
            ret: Type::Bool,
            uses: vec!["Net".to_string()],
        },
    );
    fns.insert(
        "http_server_close".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Bool,
            uses: vec!["Net".to_string()],
        },
    );
    // Structured async built-ins (Wave 15 Track 6)
    fns.insert(
        "cancel_token_new".to_string(),
        FnSig {
            params: vec![],
            ret: Type::I64,
            uses: vec![],
        },
    );
    fns.insert(
        "cancel_token_child".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::I64,
            uses: vec![],
        },
    );
    fns.insert(
        "cancel_token_cancel".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Unit,
            uses: vec![],
        },
    );
    fns.insert(
        "cancel_token_is_cancelled".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Bool,
            uses: vec![],
        },
    );
    fns.insert(
        "cancel_token_close".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Unit,
            uses: vec![],
        },
    );
    fns.insert(
        "async_sleep_ms".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64],
            ret: Type::Bool,
            uses: vec![],
        },
    );
    fns.insert(
        "async_chan_new".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::I64,
            uses: vec![],
        },
    );
    fns.insert(
        "async_chan_send".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64, Type::I64],
            ret: Type::Bool,
            uses: vec![],
        },
    );
    fns.insert(
        "async_chan_recv".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64],
            ret: Type::Opt(Box::new(Type::I64)),
            uses: vec![],
        },
    );
    fns.insert(
        "async_chan_close".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Unit,
            uses: vec![],
        },
    );
    fns.insert(
        "async_chan_free".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Unit,
            uses: vec![],
        },
    );
    fns.insert(
        "async_timeout_task".to_string(),
        FnSig {
            params: vec![Type::Task(Box::new(Type::I64)), Type::I64],
            ret: Type::Opt(Box::new(Type::I64)),
            uses: vec![],
        },
    );
    fns.insert(
        "async_race_2".to_string(),
        FnSig {
            params: vec![Type::Task(Box::new(Type::I64)), Type::Task(Box::new(Type::I64))],
            ret: Type::I64,
            uses: vec![],
        },
    );
    fns.insert(
        "reactor_server_new".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64],
            ret: Type::I64,
            uses: vec!["Net".to_string()],
        },
    );
    fns.insert(
        "reactor_server_route".to_string(),
        FnSig {
            params: vec![Type::I64, Type::Str, Type::I64, Type::Str, Type::Str],
            ret: Type::Bool,
            uses: vec!["Net".to_string()],
        },
    );
    fns.insert(
        "reactor_server_start".to_string(),
        FnSig {
            params: vec![Type::I64, Type::Str, Type::I64],
            ret: Type::I64,
            uses: vec!["Net".to_string()],
        },
    );
    fns.insert(
        "reactor_server_active_conns".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::I64,
            uses: vec!["Net".to_string()],
        },
    );
    fns.insert(
        "reactor_server_total_reqs".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::I64,
            uses: vec!["Net".to_string()],
        },
    );
    fns.insert(
        "reactor_server_is_draining".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Bool,
            uses: vec!["Net".to_string()],
        },
    );
    fns.insert(
        "reactor_server_drain".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64],
            ret: Type::I64,
            uses: vec!["Net".to_string()],
        },
    );
    fns.insert(
        "reactor_server_close".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Unit,
            uses: vec!["Net".to_string()],
        },
    );
    fns.insert(
        "reactor_backend_name".to_string(),
        FnSig {
            params: vec![],
            ret: Type::Str,
            uses: vec![],
        },
    );
    // Concurrent HTTP server. `httpd_serve` takes a handler whose capabilities
    // vary, so it has no fixed signature here: see `check_httpd_serve`.
    for (name, params, ret) in [
        ("httpd_listen", vec![Type::Str, Type::I64], Type::Res(Box::new(Type::I64), Box::new(Type::Str))),
        ("httpd_port", vec![Type::I64], Type::I64),
        ("httpd_stop", vec![Type::I64], Type::Bool),
    ] {
        fns.insert(
            name.to_string(),
            FnSig {
                params,
                ret,
                uses: vec!["Net.Listen".to_string()],
            },
        );
    }
    fns.insert(
        "http_serve_once".to_string(),
        FnSig {
            params: vec![Type::I64, Type::Str],
            ret: Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "http_serve_n".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64, Type::Str],
            ret: Type::Res(Box::new(Type::I64), Box::new(Type::Str)),
            uses: vec!["Net.Listen".to_string()],
        },
    );
    fns.insert(
        "assert".to_string(),
        FnSig {
            params: vec![Type::Bool],
            ret: Type::Unit,
            uses: vec![],
        },
    );
    fns.insert(
        "assert_eq".to_string(),
        FnSig {
            params: vec![Type::I64, Type::I64],
            ret: Type::Unit,
            uses: vec![],
        },
    );
    fns.insert(
        "assert_str_eq".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Unit,
            uses: vec![],
        },
    );
    fns.insert(
        "str_len".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::I64,
            uses: vec![],
        },
    );
    fns.insert(
        "str_concat".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "str_contains".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Bool,
            uses: vec![],
        },
    );
    fns.insert(
        "str_trim".to_string(),
        FnSig {
            params: vec![Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "str_eq".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Bool,
            uses: vec![],
        },
    );
    fns.insert(
        "str_starts_with".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Bool,
            uses: vec![],
        },
    );
    fns.insert(
        "str_slice".to_string(),
        FnSig {
            params: vec![Type::Str, Type::I64, Type::I64],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "str_replace".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str, Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "str_split".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Vec(Box::new(Type::Str)),
            uses: vec![],
        },
    );
    fns.insert(
        "str_join".to_string(),
        FnSig {
            params: vec![Type::Vec(Box::new(Type::Str)), Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "path_join".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Str,
            uses: vec![],
        },
    );
    fns.insert(
        "stdin_read_line".to_string(),
        FnSig {
            params: vec![],
            ret: Type::Opt(Box::new(Type::Str)),
            uses: vec!["IO".to_string()],
        },
    );
    fns.insert(
        "i64_to_str".to_string(),
        FnSig {
            params: vec![Type::I64],
            ret: Type::Str,
            uses: vec![],
        },
    );
    for (name, arity) in [
        ("wrapping_add", 2usize),
        ("wrapping_sub", 2),
        ("wrapping_mul", 2),
        ("wrapping_neg", 1),
    ] {
        fns.insert(
            name.to_string(),
            FnSig {
                params: vec![Type::I64; arity],
                ret: Type::I64,
                uses: vec![],
            },
        );
    }
    fns.insert(
        "json_get".to_string(),
        FnSig {
            params: vec![Type::Str, Type::Str],
            ret: Type::Opt(Box::new(Type::Str)),
            uses: vec![],
        },
    );
    // v2.6 practical stdlib: typed JSON access, JSON encoder helpers, CLI flags, UTC time.
    for (name, params, ret) in [
        (
            "json_is_valid",
            vec![Type::Str],
            Type::Bool,
        ),
        (
            "json_has_key",
            vec![Type::Str, Type::Str],
            Type::Bool,
        ),
        (
            "json_get_str",
            vec![Type::Str, Type::Str],
            Type::Opt(Box::new(Type::Str)),
        ),
        (
            "json_get_i64",
            vec![Type::Str, Type::Str],
            Type::Opt(Box::new(Type::I64)),
        ),
        (
            "json_get_bool",
            vec![Type::Str, Type::Str],
            Type::Opt(Box::new(Type::Bool)),
        ),
        (
            "json_array_len",
            vec![Type::Str],
            Type::Opt(Box::new(Type::I64)),
        ),
        (
            "json_array_at",
            vec![Type::Str, Type::I64],
            Type::Opt(Box::new(Type::Str)),
        ),
        ("json_quote", vec![Type::Str], Type::Str),
        (
            "json_raw_field_raw",
            vec![Type::Str, Type::Str],
            Type::Str,
        ),
        (
            "json_raw_field_str",
            vec![Type::Str, Type::Str],
            Type::Str,
        ),
        (
            "json_raw_field_i64",
            vec![Type::Str, Type::I64],
            Type::Str,
        ),
        (
            "json_raw_field_bool",
            vec![Type::Str, Type::Bool],
            Type::Str,
        ),
        ("json_raw_object_1", vec![Type::Str], Type::Str),
        (
            "json_raw_object_2",
            vec![Type::Str, Type::Str],
            Type::Str,
        ),
        (
            "json_raw_object_3",
            vec![Type::Str, Type::Str, Type::Str],
            Type::Str,
        ),
        ("json_encode_bool", vec![Type::Bool], Type::Str),
        (
            "json_array_build",
            vec![Type::Vec(Box::new(Type::Str))],
            Type::Str,
        ),
        (
            "json_object_build",
            vec![
                Type::Vec(Box::new(Type::Str)),
                Type::Vec(Box::new(Type::Str)),
            ],
            Type::Str,
        ),
        ("strbuf_reset", vec![Type::Ptr], Type::Unit),
        ("strbuf_reserve", vec![Type::Ptr, Type::I64], Type::I64),
        ("strbuf_push_i64", vec![Type::Ptr, Type::I64], Type::I64),
        ("strbuf_push_json_str", vec![Type::Ptr, Type::Str], Type::I64),
        ("strbuf_finish_own", vec![Type::Ptr], Type::Str),
        ("mono_now_ms", vec![], Type::I64),
        ("mono_now_ns", vec![], Type::I64),
        ("cancel_new", vec![Type::I64], Type::I64),
        ("cancel_trigger", vec![Type::I64], Type::Unit),
        ("cancel_is_cancelled", vec![Type::I64], Type::Bool),
        ("cancel_remaining_ms", vec![Type::I64], Type::I64),
        ("cancel_free", vec![Type::I64], Type::Unit),
        ("timer_new", vec![], Type::I64),
        ("timer_schedule", vec![Type::I64, Type::I64], Type::I64),
        ("timer_cancel", vec![Type::I64, Type::I64], Type::I64),
        ("timer_next_timeout_ms", vec![Type::I64, Type::I64], Type::I64),
        ("timer_pop_expired", vec![Type::I64], Type::I64),
        ("timer_close", vec![Type::I64], Type::Unit),
        (
            "time_format_utc",
            vec![Type::I64, Type::Str],
            Type::Str,
        ),
        (
            "time_parse_utc",
            vec![Type::Str],
            Type::Res(Box::new(Type::I64), Box::new(Type::Str)),
        ),
    ] {
        fns.insert(
            name.to_string(),
            FnSig {
                params,
                ret,
                uses: vec![],
            },
        );
    }
    for (name, params, ret) in [
        (
            "cli_flag",
            vec![Type::Str],
            Type::Opt(Box::new(Type::Str)),
        ),
        ("cli_has_flag", vec![Type::Str], Type::Bool),
    ] {
        fns.insert(
            name.to_string(),
            FnSig {
                params,
                ret,
                uses: vec!["CLI".to_string()],
            },
        );
    }
    for (name, ret) in [("clock_now_s", Type::I64), ("clock_now_ns", Type::I64)] {
        fns.insert(
            name.to_string(),
            FnSig {
                params: vec![],
                ret,
                uses: vec!["Clock".to_string()],
            },
        );
    }

    // Collect function signatures
    for f in &module.functions {
        for p in &f.params {
            if f.type_params.is_empty() {
                validate_type_ctx(file, &p.ty, p.span, &structs, &enums, &opaque_types, false, &mut diags);
            }
        }
        if f.type_params.is_empty() {
            validate_type_ctx(file, &f.ret_ty, f.span, &structs, &enums, &opaque_types, false, &mut diags);
        }

        for cap in &f.uses {
            let (base, _) = split_cap(cap);
            if !VALID_CAPS.contains(&base) {
                diags.push(
                    Diagnostic::new(
                        "E206_UNKNOWN_CAPABILITY",
                        file,
                        f.span.line,
                        f.span.col,
                        format!("unknown capability '{}'", cap),
                    )
                    .with_patch(format!("use one of: {}", VALID_CAPS.join(", "))),
                );
            }
        }
        let mut eff_uses = f.uses.clone();
        if f.is_extern && f.is_c_abi && !eff_uses.iter().any(|c| split_cap(c).0 == "FFI") {
            let cap_scope = f.link.as_ref().and_then(|l| l.lib.clone()).unwrap_or_else(|| "c".to_string());
            eff_uses.push(format!("FFI(\"{}\")", cap_scope));
        }
        if f.is_variadic {
            variadic_fns.insert(f.name.clone());
        }
        fns.insert(
            f.name.clone(),
            FnSig {
                params: f.params.iter().map(|p| p.ty.clone()).collect(),
                ret: f.ret_ty.clone(),
                uses: eff_uses,
            },
        );
    }

    check_and_register_derives(file, module, &structs, &enums, &mut fns, &mut diags);

    // Type + capability check each function body and contracts
    // Collect and validate static traits & impls (E229, E230, E231)
    let mut traits_map: HashMap<String, &TraitDecl> = HashMap::new();
    for tr in &module.traits {
        traits_map.insert(tr.name.clone(), tr);
    }
    let mut seen_impls: HashSet<(String, String)> = HashSet::new();
    let mut trait_methods: HashMap<(String, String), (String, FnSig)> = HashMap::new();
    for im in &module.impls {
        let key = (im.trait_name.clone(), im.target_ty.c_mangled());
        if !seen_impls.insert(key) {
            diags.push(Diagnostic::new(
                "E231_DUPLICATE_TRAIT_IMPL",
                file,
                im.span.line,
                im.span.col,
                format!("duplicate impl '{}' for type '{}'", im.trait_name, im.target_ty.display()),
            ));
            continue;
        }
        let Some(tr) = traits_map.get(&im.trait_name) else {
            diags.push(Diagnostic::new(
                "E201_UNKNOWN_SYMBOL",
                file,
                im.span.line,
                im.span.col,
                format!("unknown trait '{}'", im.trait_name),
            ));
            continue;
        };
        let mut impl_by_name: HashMap<&str, &FnDecl> = HashMap::new();
        for m in &im.methods {
            impl_by_name.insert(m.name.as_str(), m);
        }
        for req in &tr.methods {
            let Some(got) = impl_by_name.get(req.name.as_str()) else {
                if !req.is_extern {
                    let mangled = format!(
                        "isurus_trait_{}_{}_{}",
                        im.trait_name,
                        im.target_ty.c_mangled(),
                        req.name
                    );
                    let params: Vec<Type> = req
                        .params
                        .iter()
                        .map(|p| subst_self_ty(&p.ty, &im.target_ty))
                        .collect();
                    let ret = subst_self_ty(&req.ret_ty, &im.target_ty);
                    trait_methods.insert(
                        (im.target_ty.c_mangled(), req.name.clone()),
                        (
                            mangled,
                            FnSig {
                                params,
                                ret,
                                uses: req.uses.clone(),
                            },
                        ),
                    );
                    continue;
                }
                diags.push(Diagnostic::new(
                    "E229_MISSING_TRAIT_IMPL",
                    file,
                    im.span.line,
                    im.span.col,
                    format!(
                        "impl '{}' for '{}' is missing required method '{}'",
                        im.trait_name,
                        im.target_ty.display(),
                        req.name
                    ),
                ));
                continue;
            };
            let params_match = got.params.len() == req.params.len()
                && got
                    .params
                    .iter()
                    .zip(req.params.iter())
                    .all(|(g, r)| g.ty == subst_self_ty(&r.ty, &im.target_ty));
            let expected_ret = subst_self_ty(&req.ret_ty, &im.target_ty);
            let mut g_uses = got.uses.clone();
            let mut r_uses = req.uses.clone();
            g_uses.sort();
            r_uses.sort();
            if !params_match || got.ret_ty != expected_ret || g_uses != r_uses {
                diags.push(Diagnostic::new(
                    "E230_TRAIT_SIG_MISMATCH",
                    file,
                    got.span.line,
                    got.span.col,
                    format!(
                        "method '{}' in impl '{}' for '{}' does not match trait signature",
                        got.name,
                        im.trait_name,
                        im.target_ty.display()
                    ),
                ));
                continue;
            }
            let mangled = format!("isurus_trait_{}_{}_{}", im.trait_name, im.target_ty.c_mangled(), got.name);
            trait_methods.insert(
                (im.target_ty.c_mangled(), got.name.clone()),
                (
                    mangled,
                    FnSig {
                        params: got.params.iter().map(|p| p.ty.clone()).collect(),
                        ret: got.ret_ty.clone(),
                        uses: got.uses.clone(),
                    },
                ),
            );
        }
    }

    for f in &module.functions {
        for (concrete_ty, tr_name, call_span) in &f.required_trait_impls {
            if !traits_map.contains_key(tr_name) {
                diags.push(Diagnostic::new(
                    "E201_UNKNOWN_SYMBOL",
                    file,
                    call_span.line,
                    call_span.col,
                    format!("unknown trait bound '{}'", tr_name),
                ));
            } else if !seen_impls.contains(&(tr_name.clone(), concrete_ty.c_mangled())) {
                diags.push(Diagnostic::new(
                    "E260_TRAIT_BOUND_NOT_SATISFIED",
                    file,
                    call_span.line,
                    call_span.col,
                    format!(
                        "type '{}' does not implement required trait '{}'",
                        concrete_ty.display(),
                        tr_name
                    ),
                ));
            }
        }
    }

    let mut fn_contracts: HashMap<String, FnContract> = HashMap::new();
    for f in &module.functions {
        if !f.pre.is_empty() || !f.post.is_empty() {
            fn_contracts.insert(
                f.name.clone(),
                FnContract {
                    param_names: f.params.iter().map(|p| p.name.clone()).collect(),
                    pre: f.pre.iter().map(|c| c.expr.clone()).collect(),
                    post: f
                        .post
                        .iter()
                        .map(|c| (c.result_name.clone(), c.expr.clone()))
                        .collect(),
                },
            );
        }
    }

    let mut thread_args = Vec::new();
    for f in &module.functions {
        let is_lure = f.uses.iter().any(|c| {
            let (base, _) = split_cap(c);
            base == "Deception.Alert" || base == "Deception.Tarpit"
        });
        if is_lure {
            for p in &f.params {
                if matches!(p.ty, Type::Secret(_)) {
                    diags.push(Diagnostic::new(
                        "E225_REAL_SECRET_IN_LURE",
                        file,
                        p.span.line,
                        p.span.col,
                        format!("lure function '{}' cannot accept real secret parameter '{}'", f.name, p.name),
                    ));
                }
            }
            for cap in &f.uses {
                let (base, _) = split_cap(cap);
                if matches!(
                    base,
                    "FS.Read" | "FS.Write" | "Proc" | "Crypto.KeyStore" | "Crypto.HardwareKey" | "FFI"
                ) {
                    diags.push(Diagnostic::new(
                        "E226_FORBIDDEN_LURE_CAPABILITY",
                        file,
                        f.span.line,
                        f.span.col,
                        format!("lure function '{}' cannot declare privileged capability '{}'", f.name, cap),
                    ));
                }
            }
        }
        if f.is_extern {
            if !f.is_c_abi && !f.uses.iter().any(|c| split_cap(c).0 == "FFI") {
                diags.push(Diagnostic::new(
                    "E204_MISSING_CAPABILITY",
                    file,
                    f.span.line,
                    f.span.col,
                    format!("extern fn '{}' must declare 'uses [FFI]'", f.name),
                ));
            }
            continue;
        }
        let cur_post = fn_contracts
            .get(&f.name)
            .map(|c| c.post.as_slice())
            .unwrap_or(&[]);
        let mut checker = FnChecker {
            type_graph: &type_graph,
            file,
            const_pins: &module.const_pins,
            current_fn: f.name.clone(),
            fns: &fns,
            fn_contracts: &fn_contracts,
            trait_methods: &trait_methods,
            traits_map: &traits_map,
            type_param_bounds: &f.type_param_bounds,
            seen_impls: &seen_impls,
            structs: &structs,
            enums: &enums,
            opaque_types: &opaque_types,
            variadic_fns: &variadic_fns,
            diags: &mut diags,
            type_info: &mut type_info,
            scopes: vec![HashMap::new()],
            intervals: vec![HashMap::new()],
            allowed_caps: f.uses.iter().cloned().collect(),
            ret_ty: f.ret_ty.clone(),
            current_post: cur_post,
            non_send_closures: HashSet::new(),
            thread_args: &mut thread_args,
            scope_depth: 0,
            loop_depth: 0,
            ai_ratchet_latched: false,
            mocked_ops: HashSet::new(),
        };

        for p in &f.params {
            checker.insert_var(p.name.clone(), p.ty.clone(), false);
            if let Some(top) = Interval::top(&p.ty) {
                checker.set_interval(p.name.clone(), Some(top));
            }
        }

        for pre in &f.pre {
            if let Some(t) = checker.check_expr(&pre.expr, Some(&Type::Bool)) {
                if t != Type::Bool {
                    checker.err(
                        pre.span,
                        "E202_TYPE_MISMATCH",
                        format!("pre-contract must evaluate to bool, got {}", t.display()),
                    );
                    continue;
                }
            }
            let pre_env: HashMap<String, Interval> = checker
                .intervals
                .iter()
                .flat_map(|m| m.iter().map(|(k, v)| (k.clone(), *v)))
                .collect();
            if checker.eval_bool_with_env(&pre.expr, &pre_env) == Some(false) {
                checker.err_patch(
                    pre.span,
                    "E236_CONTRADICTORY_PRE",
                    "pre-contract is statically contradictory (always false)",
                    "relax or fix the conflicting pre-contract bounds",
                );
            } else if let Some((vname, narrowed)) = checker.narrow_cond(&pre.expr, false) {
                checker.update_existing_interval(&vname, Some(narrowed));
            }
        }

        for post in &f.post {
            checker.scopes.push(HashMap::new());
            checker.insert_var(post.result_name.clone(), f.ret_ty.clone(), false);
            if let Some(t) = checker.check_expr(&post.expr, Some(&Type::Bool)) {
                if t != Type::Bool {
                    checker.err(
                        post.span,
                        "E202_TYPE_MISMATCH",
                        format!("post-contract must evaluate to bool, got {}", t.display()),
                    );
                }
            }
            checker.scopes.pop();
        }

        for stmt in &f.body {
            checker.check_stmt(stmt);
        }
    }

    for im in &module.impls {
        for f in &im.methods {
            let mut fc = FnChecker {
                type_graph: &type_graph,
                file,
                const_pins: &module.const_pins,
                current_fn: format!("__trait_{}_{}_{}", im.trait_name, im.target_ty.c_mangled(), f.name),
                fns: &fns,
                fn_contracts: &fn_contracts,
                trait_methods: &trait_methods,
                traits_map: &traits_map,
                type_param_bounds: &f.type_param_bounds,
                seen_impls: &seen_impls,
                structs: &structs,
                enums: &enums,
                opaque_types: &opaque_types,
                variadic_fns: &variadic_fns,
                diags: &mut diags,
                type_info: &mut type_info,
                scopes: vec![HashMap::new()],
                intervals: vec![HashMap::new()],
                allowed_caps: f.uses.iter().cloned().collect(),
                ret_ty: f.ret_ty.clone(),
                current_post: &[],
                non_send_closures: HashSet::new(),
                thread_args: &mut thread_args,
                scope_depth: 0,
                loop_depth: 0,
                ai_ratchet_latched: false,
                mocked_ops: HashSet::new(),
            };
            for p in &f.params {
                fc.insert_var(p.name.clone(), p.ty.clone(), false);
            }
            for s in &f.body {
                fc.check_stmt(s);
            }
        }
    }
    check_thread_closures(file, &thread_args, &type_info, &structs, &enums, &mut diags);
    let mut no_heap_fns: HashSet<String> = HashSet::new();
    for f in &module.functions {
        if f.is_no_heap {
            no_heap_fns.insert(f.name.clone());
        }
    }
    for im in &module.impls {
        for m in &im.methods {
            if m.is_no_heap {
                no_heap_fns.insert(format!("{}::{}", im.target_ty.display(), m.name));
                no_heap_fns.insert(m.name.clone());
            }
        }
    }
    if !no_heap_fns.is_empty() {
        let mut nh_diags = crate::no_heap::check_module_no_heap(file, module, &type_info, &no_heap_fns);
        diags.append(&mut nh_diags);
    }

    CheckResult { diags, type_info }
}

fn is_json_field_type(
    ty: &Type,
    structs: &HashMap<String, &StructDecl>,
    enums: &HashMap<String, &EnumDecl>,
) -> bool {
    match ty {
        Type::I64
        | Type::U8
        | Type::U32
        | Type::U64
        | Type::F32
        | Type::F64
        | Type::Bool
        | Type::Str => true,
        Type::Named(n) => {
            structs
                .get(n)
                .is_some_and(|st| st.derives.iter().any(|d| d == "Json"))
                || enums
                    .get(n)
                    .is_some_and(|en| en.derives.iter().any(|d| d == "Json"))
        }
        // opt[opt[T]] is ambiguous in JSON (null cannot distinguish None from Some(None)).
        Type::Opt(inner) => {
            !matches!(inner.as_ref(), Type::Opt(_)) && is_json_field_type(inner, structs, enums)
        }
        Type::Vec(inner) => is_json_field_type(inner, structs, enums),
        Type::Map(key, val) => {
            matches!(key.as_ref(), Type::Str) && is_json_field_type(val, structs, enums)
        }
        _ => false,
    }
}

fn is_row_field_type(ty: &Type) -> bool {
    let scalar = |ty: &Type| match ty {
        Type::I64 | Type::U8 | Type::U32 | Type::U64 | Type::F32 | Type::F64 | Type::Bool | Type::Str => true,
        Type::Secret(inner) | Type::Untrusted(inner) => **inner == Type::Str,
        _ => false,
    };
    match ty {
        Type::Opt(inner) => scalar(inner),
        other => scalar(other),
    }
}

fn contains_secret_deep(ty: &Type) -> bool {
    if crate::pqc::contains_secret(ty) {
        return true;
    }
    match ty {
        Type::Vec(inner)
        | Type::Opt(inner)
        | Type::Untrusted(inner)
        | Type::Canary(inner)
        | Type::Uncertain(inner) => contains_secret_deep(inner),
        Type::Res(ok, err) => contains_secret_deep(ok) || contains_secret_deep(err),
        Type::Map(k, v) => contains_secret_deep(k) || contains_secret_deep(v),
        _ => false,
    }
}

fn is_trait_derive_field_type(
    ty: &Type,
    trait_name: &str,
    structs: &HashMap<String, &StructDecl>,
    enums: &HashMap<String, &EnumDecl>,
) -> bool {
    if contains_secret_deep(ty) {
        return false;
    }
    match ty {
        Type::I64
        | Type::U8
        | Type::U32
        | Type::U64
        | Type::F32
        | Type::F64
        | Type::Bool
        | Type::Str
        | Type::Unit
        | Type::Ptr => true,
        Type::Named(n) => {
            structs
                .get(n)
                .is_some_and(|st| st.derives.iter().any(|d| d == trait_name))
                || enums
                    .get(n)
                    .is_some_and(|en| en.derives.iter().any(|d| d == trait_name))
        }
        Type::Opt(inner) | Type::Vec(inner) => {
            is_trait_derive_field_type(inner, trait_name, structs, enums)
        }
        Type::Res(ok, err) => {
            is_trait_derive_field_type(ok, trait_name, structs, enums)
                && is_trait_derive_field_type(err, trait_name, structs, enums)
        }
        Type::Map(k, v) => {
            is_trait_derive_field_type(k, trait_name, structs, enums)
                && is_trait_derive_field_type(v, trait_name, structs, enums)
        }
        _ => false,
    }
}

fn register_derived_fn(
    file: &str,
    span: Span,
    fn_name: String,
    sig: FnSig,
    fns: &mut HashMap<String, FnSig>,
    diags: &mut Vec<Diagnostic>,
) {
    if fns.contains_key(&fn_name) {
        diags.push(Diagnostic::new(
            "E263_SYMBOL_CONFLICT",
            file,
            span.line,
            span.col,
            format!(
                "derived function '{}' conflicts with an existing function",
                fn_name
            ),
        ));
    } else {
        fns.insert(fn_name, sig);
    }
}

fn check_and_register_derives(
    file: &str,
    module: &Module,
    structs: &HashMap<String, &StructDecl>,
    enums: &HashMap<String, &EnumDecl>,
    fns: &mut HashMap<String, FnSig>,
    diags: &mut Vec<Diagnostic>,
) {
    for s in &module.structs {
        if s.derives.is_empty() {
            continue;
        }
        let (mut has_json, mut has_eq, mut has_clone, mut has_debug) =
            (false, false, false, false);
        let mut has_row = false;
        for d in &s.derives {
            match d.as_str() {
                "Json" => has_json = true,
                "Eq" => has_eq = true,
                "Clone" => has_clone = true,
                "Debug" => has_debug = true,
                "Row" => has_row = true,
                _ => {
                    diags.push(
                        Diagnostic::new(
                            "E201_UNKNOWN_SYMBOL",
                            file,
                            s.span.line,
                            s.span.col,
                            format!("unknown derive '{}' on struct '{}'", d, s.name),
                        )
                        .with_patch("supported derives: Json, Eq, Clone, Debug, Row"),
                    );
                }
            }
        }

        if has_row {
            let mut valid = true;
            let mut reject = |span: Span, message: String| {
                valid = false;
                diags.push(Diagnostic::new("E202_TYPE_MISMATCH", file, span.line, span.col, message));
            };
            if s.is_linear {
                reject(s.span, format!("#[derive(Row)] is not supported on linear struct '{}'", s.name));
            }
            if !s.type_params.is_empty() {
                reject(s.span, format!("#[derive(Row)] is not supported on generic struct '{}'", s.name));
            }
            if crate::pg::TYPES.iter().any(|t| crate::pg::is_taken(module, t)) {
                reject(s.span, "#[derive(Row)] needs the built-in types PgParam, PgRow and PgRows; rename the program's type".to_string());
            }
            for f in &s.fields {
                if !is_row_field_type(&f.ty) {
                    reject(
                        f.span,
                        format!(
                            "#[derive(Row)] field '{}.{}' has unsupported type '{}' (supported: i64, u8, u32, u64, f32, f64, bool, str, secret[str], untrusted[str], and opt of these)",
                            s.name, f.name, f.ty.display()
                        ),
                    );
                }
            }
            if valid {
                register_derived_fn(
                    file,
                    s.span,
                    format!("{}_from_row", s.name),
                    FnSig {
                        params: vec![Type::Named(crate::pg::ROW.into())],
                        ret: Type::Res(Box::new(Type::Named(s.name.clone())), Box::new(Type::Str)),
                        uses: vec![],
                    },
                    fns,
                    diags,
                );
            }
        }

        if has_json {
            let mut valid = true;
            if s.is_linear {
                valid = false;
                diags.push(Diagnostic::new(
                    "E202_TYPE_MISMATCH",
                    file,
                    s.span.line,
                    s.span.col,
                    format!(
                        "#[derive(Json)] is not supported on linear struct '{}'",
                        s.name
                    ),
                ));
            }
            if !s.type_params.is_empty() {
                valid = false;
                diags.push(Diagnostic::new(
                    "E202_TYPE_MISMATCH",
                    file,
                    s.span.line,
                    s.span.col,
                    format!(
                        "#[derive(Json)] is not supported on generic struct '{}'",
                        s.name
                    ),
                ));
            }
            for f in &s.fields {
                if !is_json_field_type(&f.ty, structs, enums) {
                    valid = false;
                    let msg = if contains_secret_deep(&f.ty) {
                        format!(
                            "#[derive(Json)] field '{}.{}' has forbidden type '{}' (secret[T] cannot be auto-serialized)",
                            s.name,
                            f.name,
                            f.ty.display()
                        )
                    } else {
                        format!(
                            "#[derive(Json)] field '{}.{}' has unsupported type '{}' (supported: i64, u8, u32, u64, f32, f64, bool, str, opt[T], vec[T], map[str, V], and nested #[derive(Json)] structs/enums)",
                            s.name,
                            f.name,
                            f.ty.display()
                        )
                    };
                    diags.push(Diagnostic::new(
                        "E202_TYPE_MISMATCH",
                        file,
                        f.span.line,
                        f.span.col,
                        msg,
                    ));
                }
            }
            if valid {
                register_derived_fn(
                    file,
                    s.span,
                    format!("{}_to_json", s.name),
                    FnSig {
                        params: vec![Type::Named(s.name.clone())],
                        ret: Type::Str,
                        uses: vec![],
                    },
                    fns,
                    diags,
                );
                register_derived_fn(
                    file,
                    s.span,
                    format!("{}_from_json", s.name),
                    FnSig {
                        params: vec![Type::Str],
                        ret: Type::Res(
                            Box::new(Type::Named(s.name.clone())),
                            Box::new(Type::Str),
                        ),
                        uses: vec![],
                    },
                    fns,
                    diags,
                );
            }
        }

        if has_eq {
            let mut valid = true;
            if s.is_linear {
                valid = false;
                diags.push(Diagnostic::new(
                    "E202_TYPE_MISMATCH",
                    file,
                    s.span.line,
                    s.span.col,
                    format!(
                        "#[derive(Eq)] is not supported on linear struct '{}'",
                        s.name
                    ),
                ));
            }
            if !s.type_params.is_empty() {
                valid = false;
                diags.push(Diagnostic::new(
                    "E202_TYPE_MISMATCH",
                    file,
                    s.span.line,
                    s.span.col,
                    format!(
                        "#[derive(Eq)] is not supported on generic struct '{}'",
                        s.name
                    ),
                ));
            }
            for f in &s.fields {
                if !is_trait_derive_field_type(&f.ty, "Eq", structs, enums) {
                    valid = false;
                    let msg = if contains_secret_deep(&f.ty) {
                        format!(
                            "#[derive(Eq)] field '{}.{}' has forbidden type '{}' (secret[T] cannot be auto-compared)",
                            s.name,
                            f.name,
                            f.ty.display()
                        )
                    } else {
                        format!(
                            "#[derive(Eq)] field '{}.{}' has unsupported type '{}' (supported: primitives, opt[T], vec[T], res[O, E], map[K, V], and nested #[derive(Eq)] structs/enums)",
                            s.name,
                            f.name,
                            f.ty.display()
                        )
                    };
                    diags.push(Diagnostic::new(
                        "E202_TYPE_MISMATCH",
                        file,
                        f.span.line,
                        f.span.col,
                        msg,
                    ));
                }
            }
            if valid {
                register_derived_fn(
                    file,
                    s.span,
                    format!("{}_eq", s.name),
                    FnSig {
                        params: vec![Type::Named(s.name.clone()), Type::Named(s.name.clone())],
                        ret: Type::Bool,
                        uses: vec![],
                    },
                    fns,
                    diags,
                );
            }
        }

        if has_clone {
            let mut valid = true;
            if s.is_linear {
                valid = false;
                diags.push(Diagnostic::new(
                    "E202_TYPE_MISMATCH",
                    file,
                    s.span.line,
                    s.span.col,
                    format!(
                        "#[derive(Clone)] is not supported on linear struct '{}'",
                        s.name
                    ),
                ));
            }
            if !s.type_params.is_empty() {
                valid = false;
                diags.push(Diagnostic::new(
                    "E202_TYPE_MISMATCH",
                    file,
                    s.span.line,
                    s.span.col,
                    format!(
                        "#[derive(Clone)] is not supported on generic struct '{}'",
                        s.name
                    ),
                ));
            }
            if valid {
                register_derived_fn(
                    file,
                    s.span,
                    format!("{}_clone", s.name),
                    FnSig {
                        params: vec![Type::Named(s.name.clone())],
                        ret: Type::Named(s.name.clone()),
                        uses: vec![],
                    },
                    fns,
                    diags,
                );
            }
        }

        if has_debug {
            let mut valid = true;
            if !s.type_params.is_empty() {
                valid = false;
                diags.push(Diagnostic::new(
                    "E202_TYPE_MISMATCH",
                    file,
                    s.span.line,
                    s.span.col,
                    format!(
                        "#[derive(Debug)] is not supported on generic struct '{}'",
                        s.name
                    ),
                ));
            }
            for f in &s.fields {
                if !is_trait_derive_field_type(&f.ty, "Debug", structs, enums) {
                    valid = false;
                    let msg = if contains_secret_deep(&f.ty) {
                        format!(
                            "#[derive(Debug)] field '{}.{}' has forbidden type '{}' (secret[T] cannot be auto-formatted)",
                            s.name,
                            f.name,
                            f.ty.display()
                        )
                    } else {
                        format!(
                            "#[derive(Debug)] field '{}.{}' has unsupported type '{}' (supported: primitives, opt[T], vec[T], res[O, E], map[K, V], and nested #[derive(Debug)] structs/enums)",
                            s.name,
                            f.name,
                            f.ty.display()
                        )
                    };
                    diags.push(Diagnostic::new(
                        "E202_TYPE_MISMATCH",
                        file,
                        f.span.line,
                        f.span.col,
                        msg,
                    ));
                }
            }
            if valid {
                register_derived_fn(
                    file,
                    s.span,
                    format!("{}_debug", s.name),
                    FnSig {
                        params: vec![Type::Named(s.name.clone())],
                        ret: Type::Str,
                        uses: vec![],
                    },
                    fns,
                    diags,
                );
            }
        }
    }

    for e in &module.enums {
        if e.derives.is_empty() {
            continue;
        }
        let (mut has_json, mut has_eq, mut has_clone, mut has_debug) =
            (false, false, false, false);
        for d in &e.derives {
            match d.as_str() {
                "Json" => has_json = true,
                "Eq" => has_eq = true,
                "Clone" => has_clone = true,
                "Debug" => has_debug = true,
                _ => {
                    diags.push(
                        Diagnostic::new(
                            "E201_UNKNOWN_SYMBOL",
                            file,
                            e.span.line,
                            e.span.col,
                            format!("unknown derive '{}' on enum '{}'", d, e.name),
                        )
                        .with_patch("supported derives: Json, Eq, Clone, Debug"),
                    );
                }
            }
        }

        if has_json {
            let mut valid = true;
            if !e.type_params.is_empty() {
                valid = false;
                diags.push(Diagnostic::new(
                    "E202_TYPE_MISMATCH",
                    file,
                    e.span.line,
                    e.span.col,
                    format!(
                        "#[derive(Json)] is not supported on generic enum '{}'",
                        e.name
                    ),
                ));
            }
            for v in &e.variants {
                if let Some(pty) = &v.payload {
                    if !is_json_field_type(pty, structs, enums) {
                        valid = false;
                        let msg = if contains_secret_deep(pty) {
                            format!(
                                "#[derive(Json)] variant '{}.{}' has forbidden type '{}' (secret[T] cannot be auto-serialized)",
                                e.name,
                                v.name,
                                pty.display()
                            )
                        } else {
                            format!(
                                "#[derive(Json)] variant '{}.{}' has unsupported type '{}' (supported: i64, u8, u32, u64, f32, f64, bool, str, opt[T], vec[T], map[str, V], and nested #[derive(Json)] structs/enums)",
                                e.name,
                                v.name,
                                pty.display()
                            )
                        };
                        diags.push(Diagnostic::new(
                            "E202_TYPE_MISMATCH",
                            file,
                            v.span.line,
                            v.span.col,
                            msg,
                        ));
                    }
                }
            }
            if valid {
                register_derived_fn(
                    file,
                    e.span,
                    format!("{}_to_json", e.name),
                    FnSig {
                        params: vec![Type::Named(e.name.clone())],
                        ret: Type::Str,
                        uses: vec![],
                    },
                    fns,
                    diags,
                );
                register_derived_fn(
                    file,
                    e.span,
                    format!("{}_from_json", e.name),
                    FnSig {
                        params: vec![Type::Str],
                        ret: Type::Res(
                            Box::new(Type::Named(e.name.clone())),
                            Box::new(Type::Str),
                        ),
                        uses: vec![],
                    },
                    fns,
                    diags,
                );
            }
        }

        if has_eq {
            let mut valid = true;
            if !e.type_params.is_empty() {
                valid = false;
                diags.push(Diagnostic::new(
                    "E202_TYPE_MISMATCH",
                    file,
                    e.span.line,
                    e.span.col,
                    format!(
                        "#[derive(Eq)] is not supported on generic enum '{}'",
                        e.name
                    ),
                ));
            }
            for v in &e.variants {
                if let Some(pty) = &v.payload {
                    if !is_trait_derive_field_type(pty, "Eq", structs, enums) {
                        valid = false;
                        let msg = if contains_secret_deep(pty) {
                            format!(
                                "#[derive(Eq)] variant '{}.{}' has forbidden type '{}' (secret[T] cannot be auto-compared)",
                                e.name,
                                v.name,
                                pty.display()
                            )
                        } else {
                            format!(
                                "#[derive(Eq)] variant '{}.{}' has unsupported type '{}' (supported: primitives, opt[T], vec[T], res[O, E], map[K, V], and nested #[derive(Eq)] structs/enums)",
                                e.name,
                                v.name,
                                pty.display()
                            )
                        };
                        diags.push(Diagnostic::new(
                            "E202_TYPE_MISMATCH",
                            file,
                            v.span.line,
                            v.span.col,
                            msg,
                        ));
                    }
                }
            }
            if valid {
                register_derived_fn(
                    file,
                    e.span,
                    format!("{}_eq", e.name),
                    FnSig {
                        params: vec![Type::Named(e.name.clone()), Type::Named(e.name.clone())],
                        ret: Type::Bool,
                        uses: vec![],
                    },
                    fns,
                    diags,
                );
            }
        }

        if has_clone {
            if !e.type_params.is_empty() {
                diags.push(Diagnostic::new(
                    "E202_TYPE_MISMATCH",
                    file,
                    e.span.line,
                    e.span.col,
                    format!(
                        "#[derive(Clone)] is not supported on generic enum '{}'",
                        e.name
                    ),
                ));
            } else {
                register_derived_fn(
                    file,
                    e.span,
                    format!("{}_clone", e.name),
                    FnSig {
                        params: vec![Type::Named(e.name.clone())],
                        ret: Type::Named(e.name.clone()),
                        uses: vec![],
                    },
                    fns,
                    diags,
                );
            }
        }

        if has_debug {
            let mut valid = true;
            if !e.type_params.is_empty() {
                valid = false;
                diags.push(Diagnostic::new(
                    "E202_TYPE_MISMATCH",
                    file,
                    e.span.line,
                    e.span.col,
                    format!(
                        "#[derive(Debug)] is not supported on generic enum '{}'",
                        e.name
                    ),
                ));
            }
            for v in &e.variants {
                if let Some(pty) = &v.payload {
                    if !is_trait_derive_field_type(pty, "Debug", structs, enums) {
                        valid = false;
                        let msg = if contains_secret_deep(pty) {
                            format!(
                                "#[derive(Debug)] variant '{}.{}' has forbidden type '{}' (secret[T] cannot be auto-formatted)",
                                e.name,
                                v.name,
                                pty.display()
                            )
                        } else {
                            format!(
                                "#[derive(Debug)] variant '{}.{}' has unsupported type '{}' (supported: primitives, opt[T], vec[T], res[O, E], map[K, V], and nested #[derive(Debug)] structs/enums)",
                                e.name,
                                v.name,
                                pty.display()
                            )
                        };
                        diags.push(Diagnostic::new(
                            "E202_TYPE_MISMATCH",
                            file,
                            v.span.line,
                            v.span.col,
                            msg,
                        ));
                    }
                }
            }
            if valid {
                register_derived_fn(
                    file,
                    e.span,
                    format!("{}_debug", e.name),
                    FnSig {
                        params: vec![Type::Named(e.name.clone())],
                        ret: Type::Str,
                        uses: vec![],
                    },
                    fns,
                    diags,
                );
            }
        }
    }
}

fn validate_type(
    file: &str,
    ty: &Type,
    span: Span,
    structs: &HashMap<String, &StructDecl>,
    enums: &HashMap<String, &EnumDecl>,
    diags: &mut Vec<Diagnostic>,
) {
    let empty_opaque = HashSet::new();
    validate_type_ctx(file, ty, span, structs, enums, &empty_opaque, false, diags);
}

#[allow(clippy::too_many_arguments)]
fn validate_type_ctx(
    file: &str,
    ty: &Type,
    span: Span,
    structs: &HashMap<String, &StructDecl>,
    enums: &HashMap<String, &EnumDecl>,
    opaque_types: &HashSet<String>,
    behind_ptr: bool,
    diags: &mut Vec<Diagnostic>,
) {
    match ty {
        Type::I64 | Type::U8 | Type::U32 | Type::U64 | Type::F32 | Type::F64 | Type::Bool | Type::Str | Type::Unit | Type::Ptr
        | Type::CStr | Type::CInt | Type::CUInt | Type::CLong | Type::CULong
        | Type::CShort | Type::CUShort | Type::CChar | Type::CUChar
        | Type::CSize | Type::CSSize | Type::CFloat | Type::CDouble => {}
        Type::CVoid => {
            if !behind_ptr {
                diags.push(Diagnostic::new(
                    "E264_OPAQUE_BY_VALUE",
                    file,
                    span.line,
                    span.col,
                    "c_void cannot be used by value; wrap in Ptr[c_void] or MutPtr[c_void]".to_string(),
                ));
            }
        }
        Type::PtrT(inner) | Type::MutPtrT(inner) => {
            validate_type_ctx(file, inner, span, structs, enums, opaque_types, true, diags);
        }
        Type::GenericInst(name, args) => {
            for a in args {
                validate_type(file, a, span, structs, enums, diags);
            }
            let mangled = format!("{}__{}", name, args.iter().map(|a| a.c_mangled()).collect::<Vec<_>>().join("__"));
            if !structs.contains_key(&mangled) && !enums.contains_key(&mangled) {
                diags.push(Diagnostic::new(
                    "E202_TYPE_MISMATCH",
                    file,
                    span.line,
                    span.col,
                    format!("unknown generic type instantiation {}[{}]", name, args.iter().map(|a| a.display()).collect::<Vec<_>>().join(", ")),
                ));
            }
        }
        Type::Tensor(elem, dims) => {
            if !matches!(elem.as_ref(), Type::F32 | Type::F64 | Type::I64) {
                diags.push(Diagnostic::new(
                    "E202_TYPE_MISMATCH",
                    file,
                    span.line,
                    span.col,
                    format!(
                        "tensor element type must be f32, f64, or i64; got {}",
                        elem.display()
                    ),
                ));
            }
            if dims.is_empty() || dims.len() > 8 {
                diags.push(Diagnostic::new(
                    "E202_TYPE_MISMATCH",
                    file,
                    span.line,
                    span.col,
                    "tensor rank must be between 1 and 8".to_string(),
                ));
            }
            let mut total: usize = 1;
            let mut overflow = false;
            for d in dims {
                if *d == 0 || *d > 1_048_576 {
                    diags.push(Diagnostic::new(
                        "E202_TYPE_MISMATCH",
                        file,
                        span.line,
                        span.col,
                        "tensor dimension must be between 1 and 1048576",
                    ));
                }
                match total.checked_mul(*d) {
                    Some(v) => total = v,
                    None => overflow = true,
                }
            }
            if overflow || total > 1_048_576 {
                diags.push(Diagnostic::new(
                    "E202_TYPE_MISMATCH",
                    file,
                    span.line,
                    span.col,
                    "tensor has more than 1048576 total elements (static value tensors are stack-sized)",
                ));
            }
        }
        Type::Bytes(n) => {
            if *n == 0 || *n > 1_048_576 {
                diags.push(Diagnostic::new(
                    "E202_TYPE_MISMATCH",
                    file,
                    span.line,
                    span.col,
                    "bytes[N] length must be between 1 and 1048576",
                ));
            }
        }
        Type::Named(name) => {
            if opaque_types.contains(name) {
                if !behind_ptr {
                    diags.push(Diagnostic::new(
                        "E264_OPAQUE_BY_VALUE",
                        file,
                        span.line,
                        span.col,
                        format!("opaque type '{}' cannot be used by value; wrap in Ptr[{}] or MutPtr[{}]", name, name, name),
                    ));
                }
            } else if !structs.contains_key(name) && !enums.contains_key(name) {
                diags.push(Diagnostic::new(
                    "E201_UNKNOWN_SYMBOL",
                    file,
                    span.line,
                    span.col,
                    format!("unknown type '{}'", name),
                ));
            }
        }
        Type::Fn(params, ret, _) => {
            for p in params {
                validate_type_ctx(file, p, span, structs, enums, opaque_types, false, diags);
            }
            validate_type_ctx(file, ret, span, structs, enums, opaque_types, false, diags);
        }
        Type::DynTrait(_) => {}
        Type::Opt(inner) | Type::Vec(inner) | Type::Iter(inner) | Type::Chan(inner) | Type::Task(inner) | Type::Secret(inner) | Type::Untrusted(inner) | Type::Canary(inner) | Type::Uncertain(inner) => {
            validate_type_ctx(file, inner, span, structs, enums, opaque_types, false, diags);
        }
        Type::Res(ok, err) => {
            validate_type_ctx(file, ok, span, structs, enums, opaque_types, false, diags);
            validate_type_ctx(file, err, span, structs, enums, opaque_types, false, diags);
        }
        Type::Map(k, v) => {
            validate_type_ctx(file, k, span, structs, enums, opaque_types, false, diags);
            validate_type_ctx(file, v, span, structs, enums, opaque_types, false, diags);
            if !matches!(k.as_ref(), Type::I64 | Type::Bool | Type::Str) {
                diags.push(Diagnostic::new(
                    "E202_TYPE_MISMATCH",
                    file,
                    span.line,
                    span.col,
                    format!("map key type must be i64, bool, or str; got {}", k.display()),
                ));
            }
        }
    }
}

struct FnChecker<'a> {
    file: &'a str,
    const_pins: &'a HashMap<Span, Type>,
    current_fn: String,
    fns: &'a HashMap<String, FnSig>,
    fn_contracts: &'a HashMap<String, FnContract>,
    trait_methods: &'a HashMap<(String, String), (String, FnSig)>,
    traits_map: &'a HashMap<String, &'a TraitDecl>,
    type_param_bounds: &'a [(String, Vec<String>)],
    seen_impls: &'a HashSet<(String, String)>,
    structs: &'a HashMap<String, &'a StructDecl>,
    enums: &'a HashMap<String, &'a EnumDecl>,
    opaque_types: &'a HashSet<String>,
    variadic_fns: &'a HashSet<String>,
    diags: &'a mut Vec<Diagnostic>,
    type_info: &'a mut TypeInfo,
    scopes: Vec<HashMap<String, VarInfo>>,
    intervals: Vec<HashMap<String, Interval>>,
    allowed_caps: HashSet<String>,
    ret_ty: Type,
    current_post: &'a [(String, Expr)],
    non_send_closures: HashSet<String>,
    thread_args: &'a mut Vec<ThreadArg>,
    scope_depth: usize,
    loop_depth: usize,
    ai_ratchet_latched: bool,
    mocked_ops: HashSet<String>,
    type_graph: &'a TypeGraph,
}

impl<'a> FnChecker<'a> {
    /// `push`, `pop`, `set` and `remove` write through their receiver. When the
    /// receiver can hold a recursive type, it must be a `let mut` variable or a
    /// field or element of one, as for `swap` and `insert`: a parameter or a
    /// loop or `match` binding holds no reference of its own, so writing through
    /// it could put a value inside itself.
    fn check_recursive_receiver(&mut self, receiver: &Expr, ty: &Type, method: &str) {
        // A plain variable is already held to `let mut` by the method itself.
        if matches!(receiver.kind, ExprKind::Ident(_)) {
            return;
        }
        let mut root = receiver;
        while let ExprKind::FieldAccess { object, .. } | ExprKind::Index { object, .. } = &root.kind {
            root = object;
        }
        let deep_root = match &root.kind {
            ExprKind::Ident(name) => self
                .lookup_var(name)
                .is_some_and(|v| self.type_graph.is_deep(&v.ty)),
            _ => false,
        };
        if deep_root || self.type_graph.is_deep(ty) {
            self.check_place(receiver, &format!("call {method}() on"));
        }
    }

    fn can_coerce_to_dyn(&self, expected: &Type, actual: &Type) -> bool {
        if let Type::DynTrait(tr_name) = expected {
            if *actual == *expected {
                return true;
            }
            return self.seen_impls.contains(&(tr_name.clone(), actual.c_mangled()));
        }
        false
    }

    fn can_assign(&self, expected: &Type, actual: &Type) -> bool {
        fn_types_assignable(expected, actual) || ffi_ptr_assignable(expected, actual) || self.can_coerce_to_dyn(expected, actual)
    }

    fn lookup_interval(&self, name: &str) -> Option<Interval> {
        for scope in self.intervals.iter().rev() {
            if let Some(iv) = scope.get(name) {
                return Some(*iv);
            }
        }
        None
    }

    fn set_interval(&mut self, name: String, iv: Option<Interval>) {
        if let Some(scope) = self.intervals.last_mut() {
            if let Some(v) = iv {
                scope.insert(name, v);
            } else {
                scope.remove(&name);
            }
        }
    }

    fn update_existing_interval(&mut self, name: &str, iv: Option<Interval>) {
        for scope in self.intervals.iter_mut().rev() {
            if scope.contains_key(name) {
                if let Some(v) = iv {
                    scope.insert(name.to_string(), v);
                } else {
                    scope.remove(name);
                }
                return;
            }
        }
    }

    fn eval_interval_with_env(&self, expr: &Expr, env: &HashMap<String, Interval>) -> Option<Interval> {
        match &expr.kind {
            ExprKind::Int(n) => Some(Interval::exact(*n as i128)),
            ExprKind::UInt(n) => Some(Interval::exact(*n as i128)),
            ExprKind::Ident(name) => env.get(name).copied(),
            ExprKind::Unary { op: UnaryOp::Neg, expr: inner } => {
                let iv = self.eval_interval_with_env(inner, env)?;
                Some(Interval { min: iv.max.checked_neg()?, max: iv.min.checked_neg()? })
            }
            ExprKind::Binary { op, left, right } => {
                let l = self.eval_interval_with_env(left, env)?;
                let r = self.eval_interval_with_env(right, env)?;
                match op {
                    BinOp::Add => Some(Interval { min: l.min.checked_add(r.min)?, max: l.max.checked_add(r.max)? }),
                    BinOp::Sub => Some(Interval { min: l.min.checked_sub(r.max)?, max: l.max.checked_sub(r.min)? }),
                    BinOp::Mul => {
                        let p1 = l.min.checked_mul(r.min)?;
                        let p2 = l.min.checked_mul(r.max)?;
                        let p3 = l.max.checked_mul(r.min)?;
                        let p4 = l.max.checked_mul(r.max)?;
                        Some(Interval {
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

    fn eval_bool_with_env(&self, expr: &Expr, env: &HashMap<String, Interval>) -> Option<bool> {
        match &expr.kind {
            ExprKind::Bool(b) => Some(*b),
            ExprKind::Unary { op: UnaryOp::Not, expr: inner } => {
                self.eval_bool_with_env(inner, env).map(|b| !b)
            }
            ExprKind::Binary { op: BinOp::And, left, right } => {
                let l = self.eval_bool_with_env(left, env);
                let r = self.eval_bool_with_env(right, env);
                match (l, r) {
                    (Some(false), _) | (_, Some(false)) => Some(false),
                    (Some(true), Some(true)) => Some(true),
                    _ => None,
                }
            }
            ExprKind::Binary { op: BinOp::Or, left, right } => {
                let l = self.eval_bool_with_env(left, env);
                let r = self.eval_bool_with_env(right, env);
                match (l, r) {
                    (Some(true), _) | (_, Some(true)) => Some(true),
                    (Some(false), Some(false)) => Some(false),
                    _ => None,
                }
            }
            ExprKind::Binary { op, left, right } => {
                let l = self.eval_interval_with_env(left, env)?;
                let r = self.eval_interval_with_env(right, env)?;
                match op {
                    BinOp::Eq => {
                        if l.min == l.max && r.min == r.max && l.min == r.min {
                            Some(true)
                        } else if l.max < r.min || r.max < l.min {
                            Some(false)
                        } else {
                            None
                        }
                    }
                    BinOp::Ne => {
                        if l.min == l.max && r.min == r.max && l.min == r.min {
                            Some(false)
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

    fn eval_interval(&self, expr: &Expr) -> Option<Interval> {
        match &expr.kind {
            ExprKind::Int(v) => Some(Interval::exact(*v as i128)),
            ExprKind::UInt(v) => Some(Interval::exact(*v as i128)),
            ExprKind::Ident(name) => self.lookup_interval(name),
            ExprKind::Unary { op: UnaryOp::Neg, expr: inner } => {
                let iv = self.eval_interval(inner)?;
                let min = iv.max.checked_neg()?;
                let max = iv.min.checked_neg()?;
                Some(Interval { min, max })
            }
            ExprKind::Binary { op, left, right } => {
                let l = self.eval_interval(left)?;
                let r = self.eval_interval(right)?;
                match op {
                    BinOp::Add => Some(Interval {
                        min: l.min.checked_add(r.min)?,
                        max: l.max.checked_add(r.max)?,
                    }),
                    BinOp::Sub => Some(Interval {
                        min: l.min.checked_sub(r.max)?,
                        max: l.max.checked_sub(r.min)?,
                    }),
                    BinOp::Mul => {
                        let p1 = l.min.checked_mul(r.min)?;
                        let p2 = l.min.checked_mul(r.max)?;
                        let p3 = l.max.checked_mul(r.min)?;
                        let p4 = l.max.checked_mul(r.max)?;
                        Some(Interval {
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

    fn narrow_cond(&self, cond: &Expr, negate: bool) -> Option<(String, Interval)> {
        let ExprKind::Binary { op, left, right } = &cond.kind else {
            return None;
        };
        let ExprKind::Ident(name) = &left.kind else {
            return None;
        };
        let c = self.eval_interval(right)?;
        if c.min != c.max {
            return None;
        }
        let k = c.min;
        let cur = self.lookup_interval(name).unwrap_or(Interval { min: i64::MIN as i128, max: u64::MAX as i128 });
        let eff_op = if negate {
            match op {
                BinOp::Eq => BinOp::Ne,
                BinOp::Ne => BinOp::Eq,
                BinOp::Lt => BinOp::Ge,
                BinOp::Le => BinOp::Gt,
                BinOp::Gt => BinOp::Le,
                BinOp::Ge => BinOp::Lt,
                _ => return None,
            }
        } else {
            *op
        };
        let narrowed = match eff_op {
            BinOp::Eq => cur.intersect(Interval::exact(k)),
            BinOp::Lt => cur.intersect(Interval { min: i128::MIN, max: k.saturating_sub(1) }),
            BinOp::Le => cur.intersect(Interval { min: i128::MIN, max: k }),
            BinOp::Gt => cur.intersect(Interval { min: k.saturating_add(1), max: i128::MAX }),
            BinOp::Ge => cur.intersect(Interval { min: k, max: i128::MAX }),
            BinOp::Ne => {
                if cur.min == k && cur.max > k {
                    Some(Interval { min: k.saturating_add(1), max: cur.max })
                } else if cur.max == k && cur.min < k {
                    Some(Interval { min: cur.min, max: k.saturating_sub(1) })
                } else {
                    Some(cur)
                }
            }
            _ => None,
        }?;
        Some((name.clone(), narrowed))
    }

    fn err(&mut self, span: Span, code: &'static str, msg: impl Into<String>) {
        self.diags
            .push(Diagnostic::new(code, self.file, span.line, span.col, msg));
    }

    fn err_patch(
        &mut self,
        span: Span,
        code: &'static str,
        msg: impl Into<String>,
        patch: impl Into<String>,
    ) {
        self.diags.push(
            Diagnostic::new(code, self.file, span.line, span.col, msg).with_patch(patch),
        );
    }

    fn insert_var(&mut self, name: String, ty: Type, mutable: bool) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name, VarInfo { ty, mutable, moved: false });
        }
    }

    fn is_linear_type(&self, ty: &Type) -> bool {
        if let Type::Named(n) = ty {
            self.structs.get(n).is_some_and(|s| s.is_linear)
        } else {
            false
        }
    }

    fn mark_moved(&mut self, name: &str) {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(info) = scope.get_mut(name) {
                info.moved = true;
                return;
            }
        }
    }

    fn lookup_var(&self, name: &str) -> Option<VarInfo> {
        for scope in self.scopes.iter().rev() {
            if let Some(v) = scope.get(name) {
                return Some(v.clone());
            }
        }
        None
    }

    fn check_stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Let {
                mutable,
                name,
                ty,
                value,
                span,
            } => {
                if let Some(t) = ty {
                    validate_type_ctx(self.file, t, *span, self.structs, self.enums, self.opaque_types, false, self.diags);
                }
                let inferred = self.check_expr(value, ty.as_ref());
                let final_ty = match (ty, inferred) {
                    (Some(annotated), Some(actual)) => {
                        if !self.can_assign(annotated, &actual) {
                            self.err(
                                *span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "let '{}' annotated as {}, got {}",
                                    name,
                                    annotated.display(),
                                    actual.display()
                                ),
                            );
                        }
                        annotated.clone()
                    }
                    (Some(annotated), None) => annotated.clone(),
                    (None, Some(actual)) => actual,
                    (None, None) => Type::I64,
                };
                let iv = self.eval_interval(value).or_else(|| Interval::top(&final_ty));
                self.type_info.let_types.insert(*span, final_ty.clone());
                if let ExprKind::Closure { params, body, .. } = &value.kind {
                    let mut bound: HashSet<String> = params.iter().map(|p| p.name.clone()).collect();
                    let mut fvs = Vec::new();
                    for st in body {
                        collect_free_vars_stmt(st, &mut bound, &mut fvs);
                    }
                    let has_non_send = fvs.iter().any(|fv| {
                        self.lookup_var(fv)
                            .map(|info| !self.spawns_by_name(&info.ty))
                            .unwrap_or(false)
                    });
                    if has_non_send {
                        self.non_send_closures.insert(name.clone());
                    }
                }
                self.insert_var(name.clone(), final_ty, *mutable);
                self.set_interval(name.clone(), iv);
            }
            Stmt::Assign { name, value, span, .. } => {
                let Some(info) = self.lookup_var(name) else {
                    self.err(
                        *span,
                        "E201_UNKNOWN_SYMBOL",
                        format!("unknown variable '{}'", name),
                    );
                    let _ = self.check_expr(value, None);
                    return;
                };
                if !info.mutable {
                    self.err_patch(
                        *span,
                        "E203_IMMUTABLE_ASSIGN",
                        format!("cannot assign to immutable variable '{}'", name),
                        format!("declare with 'let mut {} = ...'", name),
                    );
                }
                let new_iv = self.eval_interval(value).or_else(|| Interval::top(&info.ty));
                if let Some(actual) = self.check_expr(value, Some(&info.ty)) {
                    if actual != info.ty {
                        self.err(
                            *span,
                            "E202_TYPE_MISMATCH",
                            format!(
                                "cannot assign {} to '{}' of type {}",
                                actual.display(),
                                name,
                                info.ty.display()
                            ),
                        );
                    }
                }
                self.update_existing_interval(name, new_iv);
            }
            Stmt::FieldAssign {
                object,
                fields,
                value,
                span,
                ..
            } => {
                let field_path = fields.join(".");
                let Some(info) = self.lookup_var(object) else {
                    self.err(
                        *span,
                        "E201_UNKNOWN_SYMBOL",
                        format!("unknown variable '{}'", object),
                    );
                    let _ = self.check_expr(value, None);
                    return;
                };
                if !info.mutable {
                    self.err_patch(
                        *span,
                        "E203_IMMUTABLE_ASSIGN",
                        format!(
                            "cannot assign to field '{}' of immutable variable '{}'",
                            field_path, object
                        ),
                        format!("declare with 'let mut {} = ...'", object),
                    );
                }
                let mut cur_ty = info.ty.clone();
                for field in fields {
                    let Type::Named(sname) = &cur_ty else {
                        self.err(
                            *span,
                            "E202_TYPE_MISMATCH",
                            format!(
                                "cannot assign field '{}' on non-struct type {}",
                                field,
                                cur_ty.display()
                            ),
                        );
                        let _ = self.check_expr(value, None);
                        return;
                    };
                    let Some(sdecl) = self.structs.get(sname).copied() else {
                        self.err(
                            *span,
                            "E202_TYPE_MISMATCH",
                            format!("type '{}' is not a struct", sname),
                        );
                        let _ = self.check_expr(value, None);
                        return;
                    };
                    self.type_info.field_assign_owners.insert(*span, sname.clone());
                    let Some(fdecl) = sdecl.fields.iter().find(|f| f.name == *field) else {
                        self.err(
                            *span,
                            "E201_UNKNOWN_SYMBOL",
                            format!("struct '{}' has no field '{}'", sname, field),
                        );
                        let _ = self.check_expr(value, None);
                        return;
                    };
                    cur_ty = fdecl.ty.clone();
                }
                let expected_ty = cur_ty;
                if let Some(actual) = self.check_expr(value, Some(&expected_ty)) {
                    if actual != expected_ty {
                        self.err(
                            *span,
                            "E202_TYPE_MISMATCH",
                            format!(
                                "cannot assign {} to '{}.{}' of type {}",
                                actual.display(),
                                object,
                                field_path,
                                expected_ty.display()
                            ),
                        );
                    }
                }
            }
            Stmt::IndexAssign { target, value, span, .. } => {
                let expected = self.check_place(target, "assign to an element of");
                let Some(expected) = expected else {
                    let _ = self.check_expr(value, None);
                    return;
                };
                if let Some(actual) = self.check_expr(value, Some(&expected)) {
                    if actual != expected && !self.can_assign(&expected, &actual) {
                        self.err(
                            *span,
                            "E202_TYPE_MISMATCH",
                            format!(
                                "cannot assign {} to '{}' of type {}",
                                actual.display(),
                                crate::parser::expr_to_string(target),
                                expected.display()
                            ),
                        );
                    }
                }
            }
            Stmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                self.check_if_condition(cond);
                let base_intervals = self.intervals.clone();

                self.scopes.push(HashMap::new());
                self.intervals.push(HashMap::new());
                if let Some((vname, iv)) = self.narrow_cond(cond, false) {
                    self.set_interval(vname, Some(iv));
                }
                for s in then_body {
                    self.check_stmt(s);
                }
                self.intervals.pop();
                let then_intervals = self.intervals.clone();
                self.scopes.pop();

                self.intervals = base_intervals.clone();
                self.scopes.push(HashMap::new());
                self.intervals.push(HashMap::new());
                if let Some((vname, iv)) = self.narrow_cond(cond, true) {
                    self.set_interval(vname, Some(iv));
                }
                for s in else_body {
                    self.check_stmt(s);
                }
                self.intervals.pop();
                let else_intervals = self.intervals.clone();
                self.scopes.pop();

                let mut joined = base_intervals;
                for (depth, scope) in joined.iter_mut().enumerate() {
                    let keys: Vec<String> = scope.keys().cloned().collect();
                    for k in keys {
                        match (
                            then_intervals.get(depth).and_then(|s| s.get(&k)).copied(),
                            else_intervals.get(depth).and_then(|s| s.get(&k)).copied(),
                        ) {
                            (Some(a), Some(b)) => { scope.insert(k, a.join(b)); }
                            _ => { scope.remove(&k); }
                        }
                    }
                }
                self.intervals = joined;
            }
            Stmt::While {
                cond,
                invariants,
                body,
                ..
            } => {
                if let Some(t) = self.check_expr(cond, Some(&Type::Bool)) {
                    if matches!(t, Type::Secret(_)) {
                        self.err_patch(
                            cond.span,
                            "E217_SECRET_IN_CONTROL_FLOW",
                            format!("secret value of type {} cannot be used in a while condition (timing side-channel)", t.display()),
                            "avoid branching on secret values or call declassify(...) explicitly at a safe boundary",
                        );
                    } else if t != Type::Bool {
                        self.err(
                            cond.span,
                            "E202_TYPE_MISMATCH",
                            format!("while condition must be bool, got {}", t.display()),
                        );
                    }
                }
                for inv in invariants {
                    if let Some(t) = self.check_expr(inv, Some(&Type::Bool)) {
                        if matches!(t, Type::Secret(_)) {
                            self.err_patch(
                                inv.span,
                                "E217_SECRET_IN_CONTROL_FLOW",
                                format!("secret value of type {} cannot be used in a while loop invariant", t.display()),
                                "avoid referencing secret values in loop invariants or call declassify(...) explicitly at a safe boundary",
                            );
                        } else if t != Type::Bool {
                            self.err(
                                inv.span,
                                "E202_TYPE_MISMATCH",
                                format!("while loop invariant must be bool, got {}", t.display()),
                            );
                        }
                    }
                }
                for scope in self.intervals.iter_mut() {
                    scope.clear();
                }
                self.scopes.push(HashMap::new());
                self.intervals.push(HashMap::new());
                self.loop_depth += 1;
                for s in body {
                    self.check_stmt(s);
                }
                self.loop_depth -= 1;
                self.intervals.pop();
                self.scopes.pop();
            }
            Stmt::For {
                var,
                val_var,
                iter,
                invariants,
                body,
                span,
            } => {
                let (elem_ty, val_ty) = if let ExprKind::Range { start, end, .. } = &iter.kind {
                    if val_var.is_some() {
                        self.err(
                            *span,
                            "E202_TYPE_MISMATCH",
                            "tuple binding '(k, v)' in 'for .. in' is only supported for map[K, V]",
                        );
                    }
                    for (label, bound_expr) in [("start", start.as_ref()), ("end", end.as_ref())] {
                        if let Some(t) = self.check_expr(bound_expr, Some(&Type::I64)) {
                            if matches!(t, Type::Secret(_)) {
                                self.err_patch(
                                    bound_expr.span,
                                    "E217_SECRET_IN_CONTROL_FLOW",
                                    format!(
                                        "secret value of type {} cannot be used as a range {label} bound (timing side-channel)",
                                        t.display()
                                    ),
                                    "avoid looping over secret bounds or call declassify(...) explicitly at a safe boundary",
                                );
                            } else if t != Type::I64 {
                                self.err(
                                    bound_expr.span,
                                    "E202_TYPE_MISMATCH",
                                    format!("range {label} bound must be i64, got {}", t.display()),
                                );
                            }
                        }
                    }
                    (Type::I64, None)
                } else {
                    let iter_ty = self.check_expr(iter, None);
                    match iter_ty {
                        Some(Type::Vec(elem)) => {
                            if val_var.is_some() {
                                self.err(
                                    *span,
                                    "E202_TYPE_MISMATCH",
                                    "tuple binding '(k, v)' in 'for .. in' is only supported for map[K, V]",
                                );
                            }
                            (*elem, None)
                        }
                        Some(Type::Bytes(_)) => {
                            if val_var.is_some() {
                                self.err(
                                    *span,
                                    "E202_TYPE_MISMATCH",
                                    "tuple binding '(k, v)' in 'for .. in' is only supported for map[K, V]",
                                );
                            }
                            (Type::U8, None)
                        }
                        Some(Type::Map(k, v)) => {
                            if val_var.is_some() {
                                (*k, Some(*v))
                            } else {
                                (*k, None)
                            }
                        }
                        Some(other) => {
                            self.err(
                                iter.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "for-in requires a..b, vec[T], map[K, V], or bytes[N], got {}",
                                    other.display()
                                ),
                            );
                            (Type::I64, None)
                        }
                        None => (Type::I64, None),
                    }
                };
                self.type_info.for_elem_types.insert(*span, elem_ty.clone());
                if let Some(ref vt) = val_ty {
                    self.type_info.for_val_types.insert(*span, vt.clone());
                }
                self.scopes.push(HashMap::new());
                self.insert_var(var.clone(), elem_ty, false);
                if let (Some(vv), Some(vt)) = (val_var, val_ty) {
                    self.insert_var(vv.clone(), vt, false);
                }
                for inv in invariants {
                    if let Some(t) = self.check_expr(inv, Some(&Type::Bool)) {
                        if matches!(t, Type::Secret(_)) {
                            self.err_patch(
                                inv.span,
                                "E217_SECRET_IN_CONTROL_FLOW",
                                format!("secret value of type {} cannot be used in a for loop invariant", t.display()),
                                "avoid referencing secret values in loop invariants or call declassify(...) explicitly at a safe boundary",
                            );
                        } else if t != Type::Bool {
                            self.err(
                                inv.span,
                                "E202_TYPE_MISMATCH",
                                format!("for loop invariant must be bool, got {}", t.display()),
                            );
                        }
                    }
                }
                self.loop_depth += 1;
                for s in body {
                    self.check_stmt(s);
                }
                self.loop_depth -= 1;
                self.scopes.pop();
            }
            Stmt::Match {
                scrutinee,
                arms,
                span,
            } => {
                let Some(scrut_ty) = self.check_expr(scrutinee, None) else {
                    return;
                };
                if matches!(scrut_ty, Type::Secret(_)) {
                    self.err_patch(
                        scrutinee.span,
                        "E217_SECRET_IN_CONTROL_FLOW",
                        format!("secret value of type {} cannot be used as a match scrutinee", scrut_ty.display()),
                        "use ct_eq(...) or explicitly call declassify(...) at a safe boundary",
                    );
                }
                let mut covered: HashSet<String> = HashSet::new();
                let mut has_wildcard = false;

                for arm in arms {
                    self.scopes.push(HashMap::new());
                    if arm.guard.is_some() {
                        let mut dummy_covered = HashSet::new();
                        let mut dummy_wildcard = false;
                        self.bind_pattern(
                            &arm.pattern,
                            &scrut_ty,
                            arm.span,
                            &mut dummy_covered,
                            &mut dummy_wildcard,
                        );
                    } else {
                        self.bind_pattern(
                            &arm.pattern,
                            &scrut_ty,
                            arm.span,
                            &mut covered,
                            &mut has_wildcard,
                        );
                    }
                    if let Some(guard) = &arm.guard {
                        if let Some(gty) = self.check_expr(guard, Some(&Type::Bool)) {
                            if gty != Type::Bool {
                                self.err(
                                    guard.span,
                                    "E202_TYPE_MISMATCH",
                                    format!(
                                        "match guard must be bool, got {}",
                                        gty.display()
                                    ),
                                );
                            }
                        }
                    }
                    for s in &arm.body {
                        self.check_stmt(s);
                    }
                    self.scopes.pop();
                }

                self.check_exhaustiveness(&scrut_ty, *span, &covered, has_wildcard);
            }
            Stmt::Scope { body, .. } => {
                self.scope_depth += 1;
                for scope in self.intervals.iter_mut() {
                    scope.clear();
                }
                self.scopes.push(HashMap::new());
                self.intervals.push(HashMap::new());
                for s in body {
                    self.check_stmt(s);
                }
                self.intervals.pop();
                self.scopes.pop();
                self.scope_depth -= 1;
            }
            Stmt::Mock {
                capability,
                handlers,
                body,
                span,
            } => {
                if let Some(cap) = capability {
                    let (base, _) = split_cap(cap);
                    if !VALID_CAPS.contains(&base) {
                        self.err_patch(
                            *span,
                            "E206_UNKNOWN_CAPABILITY",
                            format!("unknown capability '{}' in mock block", cap),
                            format!("use one of: {}", VALID_CAPS.join(", ")),
                        );
                    }
                }
                let prev_mocked = self.mocked_ops.clone();
                let prev_allowed = self.allowed_caps.clone();
                for h in handlers {
                    let sig = match h.op_name.as_str() {
                        "fs_read" => Some((
                            "FS.Read",
                            vec![Type::Str],
                            Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
                        )),
                        "env_get" => Some(("Env", vec![Type::Str], Type::Opt(Box::new(Type::Str)))),
                        "clock_now_ms" => Some(("Clock", vec![], Type::I64)),
                        "http_get" => Some((
                            "Net.Http",
                            vec![Type::Str],
                            Type::Res(Box::new(Type::Str), Box::new(Type::Str)),
                        )),
                        "csprng_u64" => Some(("Crypto.Rng", vec![], Type::U64)),
                        _ => None,
                    };
                    let Some((req_cap, exp_params, exp_ret)) = sig else {
                        self.err(
                            h.span,
                            "E201_UNKNOWN_SYMBOL",
                            format!(
                                "unknown mockable operation '{}'; expected one of: fs_read, env_get, clock_now_ms, http_get, csprng_u64",
                                h.op_name
                            ),
                        );
                        let _ = self.check_expr(&h.handler, None);
                        continue;
                    };
                    if let Some(cap) = capability {
                        let (cap_base, _) = split_cap(cap);
                        if VALID_CAPS.contains(&cap_base)
                            && cap_base != req_cap
                            && !(h.op_name == "http_get" && cap_base == "Net.Https")
                        {
                            self.err(
                                h.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "mock operation '{}' belongs to capability '{}', not '{}'",
                                    h.op_name, req_cap, cap
                                ),
                            );
                        }
                    }
                    let hint_fn_ty = Type::Fn(exp_params.clone(), Box::new(exp_ret.clone()), Vec::new());
                    let expected_fn_ty = Type::Fn(
                        exp_params,
                        Box::new(exp_ret),
                        self.allowed_caps.iter().cloned().collect(),
                    );
                    if let Some(actual_ty) = self.check_expr(&h.handler, Some(&hint_fn_ty)) {
                        if !fn_types_assignable(&expected_fn_ty, &actual_ty) {
                            self.err(
                                h.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "mock handler for '{}': expected {}, got {}",
                                    h.op_name,
                                    hint_fn_ty.display(),
                                    actual_ty.display()
                                ),
                            );
                        }
                    }
                    if let Some(caps) = self.type_info.closure_captures.get(&h.handler.span).cloned() {
                        for cap in caps {
                            if crate::pqc::contains_secret(&cap.ty) {
                                self.err_patch(
                                    h.span,
                                    "E216_SECRET_LEAK",
                                    format!(
                                        "mock handler for '{}' cannot capture secret variable '{}' of type {}",
                                        h.op_name,
                                        cap.name,
                                        cap.ty.display()
                                    ),
                                    "explicitly call declassify(...) only if revealing this secret is intended",
                                );
                            }
                        }
                    }
                    self.mocked_ops.insert(h.op_name.clone());
                    self.allowed_caps.insert(req_cap.to_string());
                }
                self.scopes.push(HashMap::new());
                self.intervals.push(HashMap::new());
                for s in body {
                    self.check_stmt(s);
                }
                self.intervals.pop();
                self.scopes.pop();
                self.allowed_caps = prev_allowed;
                self.mocked_ops = prev_mocked;
            }
            Stmt::Spawn { callee, args, span } => {
                if self.scope_depth == 0 {
                    self.err_patch(
                        *span,
                        "E209_SPAWN_OUTSIDE_SCOPE",
                        format!("cannot 'spawn {}' outside a structured 'scope {{ ... }}' block", callee),
                        "wrap 'spawn' inside a 'scope { ... }' block",
                    );
                }
                if self.non_send_closures.contains(callee) {
                    self.err_patch(
                        *span,
                        "E238_CLOSURE_NON_SEND_CAPTURE",
                        format!(
                            "cannot spawn closure '{}' by name because it captures a value such as a vec or map",
                            callee
                        ),
                        "pass the closure to a function and spawn that, as in 'spawn run(f)'",
                    );
                    for a in args {
                        let _ = self.check_expr(a, None);
                    }
                    return;
                }
                let Some(sig) = self.fns.get(callee).cloned() else {
                    self.err(
                        *span,
                        "E201_UNKNOWN_SYMBOL",
                        format!("unknown function '{}'", callee),
                    );
                    for a in args {
                        let _ = self.check_expr(a, None);
                    }
                    return;
                };
                if args.len() != sig.params.len() {
                    self.err(
                        *span,
                        "E205_ARITY_MISMATCH",
                        format!(
                            "spawned function '{}' expects {} arg(s), got {}",
                            callee,
                            sig.params.len(),
                            args.len()
                        ),
                    );
                } else {
                    for (i, (arg, exp)) in args.iter().zip(sig.params.iter()).enumerate() {
                        if let Some(actual) = self.check_expr(arg, Some(exp)) {
                            if actual != *exp {
                                self.err(
                                    arg.span,
                                    "E202_TYPE_MISMATCH",
                                    format!(
                                        "arg {} of spawned '{}': expected {}, got {}",
                                        i + 1,
                                        callee,
                                        exp.display(),
                                        actual.display()
                                    ),
                                );
                            } else {
                                self.check_spawn_arg(callee, i, arg.span, &actual);
                            }
                        }
                    }
                }
                for req in &sig.uses {
                    if !self.allowed_caps.iter().any(|a| cap_satisfies(a, req)) {
                        let (req_base, _) = split_cap(req);
                        if self.allowed_caps.iter().any(|a| split_cap(a).0 == req_base) {
                            self.err_patch(
                                *span,
                                "E221_CAPABILITY_SCOPE_EXCEEDED",
                                format!("spawn of '{}' requires '{}' which exceeds caller's '{}' scope", callee, req, req_base),
                                format!("widen caller uses [...] to include '{}'", req),
                            );
                        } else {
                            self.err_patch(
                                *span,
                                "E204_MISSING_CAPABILITY",
                                format!("spawn of '{}' requires capability '{}'", callee, req),
                                format!("add '{}' to caller signature: uses [{}]", req, req),
                            );
                        }
                    }
                }
            }
            Stmt::Continue { span } => {
                if self.loop_depth == 0 {
                    self.err_patch(
                        *span,
                        "E252_CONTINUE_OUTSIDE_LOOP",
                        "'continue' can only be used inside a 'while' or 'for' loop",
                        "move 'continue' inside a loop body or remove it",
                    );
                }
            }
            Stmt::Break { span } => {
                if self.loop_depth == 0 {
                    self.err_patch(
                        *span,
                        "E253_BREAK_OUTSIDE_LOOP",
                        "'break' can only be used inside a 'while' or 'for' loop",
                        "move 'break' inside a loop body or remove it",
                    );
                }
            }
            Stmt::Return { value, span } => match value {
                Some(expr) => {
                    let expected = self.ret_ty.clone();
                    let expected_opt = if expected.is_infer() {
                        None
                    } else {
                        Some(&expected)
                    };
                    if let Some(actual) = self.check_expr(expr, expected_opt) {
                        // --- Wave 13 Track 3: Higher-Order & Closures ---
                        if self.ret_ty.is_infer() {
                            self.ret_ty = actual.clone();
                        }
                        if !self.current_post.is_empty() {
                            if let Some(ret_iv) = self.eval_interval(expr) {
                                let mut post_env: HashMap<String, Interval> = self
                                    .intervals
                                    .iter()
                                    .flat_map(|m| m.iter().map(|(k, v)| (k.clone(), *v)))
                                    .collect();
                                for (rname, pexpr) in self.current_post {
                                    post_env.insert(rname.clone(), ret_iv);
                                    if self.eval_bool_with_env(pexpr, &post_env) == Some(false) {
                                        self.err_patch(
                                            *span,
                                            "E235_POSTCONDITION_VIOLATED",
                                            format!(
                                                "return value in [{}, {}] statically violates post-contract",
                                                ret_iv.min, ret_iv.max
                                            ),
                                            "return a value that satisfies the function's post-contract",
                                        );
                                    }
                                    post_env.remove(rname);
                                }
                            }
                        }
                        if let Type::Secret(inner) = &actual {
                            if inner.as_ref() == &self.ret_ty {
                                self.err_patch(
                                    *span,
                                    "E220_MISSING_DECLASSIFY",
                                    format!(
                                        "cannot return {} where {} is expected without explicit declassify(...)",
                                        actual.display(),
                                        self.ret_ty.display()
                                    ),
                                    "wrap the return expression in declassify(...) or change the return type to secret[...]",
                                );
                            } else if actual != self.ret_ty {
                                self.err(
                                    *span,
                                    "E202_TYPE_MISMATCH",
                                    format!(
                                        "return type mismatch: expected {}, got {}",
                                        self.ret_ty.display(),
                                        actual.display()
                                    ),
                                );
                            }
                        } else if !self.can_assign(&self.ret_ty, &actual) {
                            self.err(
                                *span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "return type mismatch: expected {}, got {}",
                                    self.ret_ty.display(),
                                    actual.display()
                                ),
                            );
                        }
                    }
                }
                None => {
                    if self.ret_ty != Type::Unit {
                        self.err(
                            *span,
                            "E202_TYPE_MISMATCH",
                            format!("missing return value of type {}", self.ret_ty.display()),
                        );
                    }
                }
            },
            Stmt::Expr { expr, .. } => {
                let _ = self.check_expr(expr, None);
            }
        }
    }

    /// Checks that `place` can be mutated in place and returns its type.
    /// The root must be a `let mut` variable, and only `vec[T]` elements are assignable.
    fn check_place(&mut self, place: &Expr, action: &str) -> Option<Type> {
        if let ExprKind::Index { object, .. } = &place.kind {
            if let Some(Type::Map(k, v)) = self.check_expr(object, None) {
                self.err_patch(
                    place.span,
                    "E202_TYPE_MISMATCH",
                    format!("cannot assign by index on map[{}, {}]", k.display(), v.display()),
                    "use m.set(key, value)",
                );
                return None;
            }
        }
        let ty = self.check_expr(place, None)?;
        let mut cur = place;
        loop {
            match &cur.kind {
                ExprKind::Ident(name) => {
                    if self.lookup_var(name).is_some_and(|info| !info.mutable) {
                        self.err_patch(
                            place.span,
                            "E203_IMMUTABLE_ASSIGN",
                            format!("cannot {} immutable variable '{}'", action, name),
                            format!("declare with 'let mut {} = ...'", name),
                        );
                    }
                    return Some(ty);
                }
                ExprKind::FieldAccess { object, .. } => cur = object,
                ExprKind::Index { object, .. } => {
                    let obj_ty = self.type_info.expr_types.get(&object.span).cloned();
                    match obj_ty {
                        Some(Type::Vec(_)) | None => {}
                        Some(other) => {
                            self.err_patch(
                                cur.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "cannot assign through an index on {}; only vec[T] supports it",
                                    other.display()
                                ),
                                "use .set(...) instead",
                            );
                            return None;
                        }
                    }
                    cur = object;
                }
                _ => {
                    self.err(
                        place.span,
                        "E203_IMMUTABLE_ASSIGN",
                        format!("cannot {} a temporary value; store it in a 'let mut' variable first", action),
                    );
                    return None;
                }
            }
        }
    }

    /// Checks an element position: an `i64` that is not secret.
    fn check_position(&mut self, index: &Expr) {
        match self.check_expr(index, Some(&Type::I64)) {
            Some(Type::I64) | None => {}
            Some(t @ Type::Secret(_)) => self.err_patch(
                index.span,
                "E217_SECRET_IN_CONTROL_FLOW",
                format!("secret value of type {} cannot be used as an index (cache timing side-channel)", t.display()),
                "avoid secret-dependent indexing or explicitly call declassify(...)",
            ),
            Some(t) => self.err(
                index.span,
                "E202_TYPE_MISMATCH",
                format!("vec index must be i64, got {}", t.display()),
            ),
        }
    }

    /// Checks the `fn(T, T) -> bool` given to `vec.sort_by`. It is called here,
    /// so the caller needs whatever capabilities it uses.
    fn check_comparator(&mut self, elem: &Type, before: &Expr) {
        let hint = Type::Fn(
            vec![elem.clone(), elem.clone()],
            Box::new(Type::Bool),
            Vec::new(),
        );
        let Some(found) = self.check_expr(before, Some(&hint)) else {
            return;
        };
        match &found {
            Type::Fn(params, ret, uses)
                if params.len() == 2
                    && params.iter().all(|p| p == elem)
                    && **ret == Type::Bool =>
            {
                for req in uses {
                    if !self.allowed_caps.iter().any(|a| cap_satisfies(a, req)) {
                        self.err_patch(
                            before.span,
                            "E204_MISSING_CAPABILITY",
                            format!("vec.sort_by() calls a comparator that requires capability '{req}'"),
                            format!("add '{req}' to caller signature: uses [{req}]"),
                        );
                    }
                }
            }
            _ => self.err(
                before.span,
                "E202_TYPE_MISMATCH",
                format!(
                    "vec.sort_by() expects fn({0}, {0}) -> bool, got {1}",
                    elem.display(),
                    found.display()
                ),
            ),
        }
    }

    /// Whether an `impl` block gives `ty` its own method called `method`.
    fn has_user_method(&self, ty: &Type, method: &str) -> bool {
        self.trait_methods
            .contains_key(&(ty.c_mangled(), method.to_string()))
    }

    fn bind_pattern(
        &mut self,
        pat: &Pattern,
        scrut_ty: &Type,
        span: Span,
        covered: &mut HashSet<String>,
        has_wildcard: &mut bool,
    ) {
        match pat {
            Pattern::Wildcard => {
                *has_wildcard = true;
            }
            Pattern::Bind(name) => {
                *has_wildcard = true;
                self.insert_var(name.clone(), scrut_ty.clone(), false);
            }
            Pattern::Str(s) => {
                if *scrut_ty != Type::Str {
                    self.err(
                        span,
                        "E202_TYPE_MISMATCH",
                        format!(
                            "string pattern {:?} does not match type {}",
                            s,
                            scrut_ty.display()
                        ),
                    );
                } else {
                    covered.insert(format!("str:{s}"));
                }
            }
            Pattern::Or(pats) => {
                let mut first_bindings = Vec::new();
                for (idx, p) in pats.iter().enumerate() {
                    if idx == 0 {
                        self.bind_pattern(p, scrut_ty, span, covered, has_wildcard);
                        p.collect_bindings(&mut first_bindings);
                    } else {
                        self.scopes.push(HashMap::new());
                        self.bind_pattern(p, scrut_ty, span, covered, has_wildcard);
                        self.scopes.pop();
                        let mut alt_bindings = Vec::new();
                        p.collect_bindings(&mut alt_bindings);
                        if alt_bindings != first_bindings {
                            self.err(
                                span,
                                "E202_TYPE_MISMATCH",
                                "or-pattern alternatives must bind the same variables".to_string(),
                            );
                        }
                    }
                }
            }
            Pattern::OptSomeNested(inner) => match scrut_ty {
                Type::Opt(ty) => {
                    let mut inner_cov = HashSet::new();
                    let mut inner_wc = false;
                    self.bind_pattern(inner, ty, span, &mut inner_cov, &mut inner_wc);
                    if inner_wc {
                        covered.insert("Some".to_string());
                    }
                }
                _ => self.err(
                    span,
                    "E202_TYPE_MISMATCH",
                    format!("pattern Some(...) does not match type {}", scrut_ty.display()),
                ),
            },
            Pattern::ResOkNested(inner) => match scrut_ty {
                Type::Res(ok_ty, _) => {
                    let mut inner_cov = HashSet::new();
                    let mut inner_wc = false;
                    self.bind_pattern(inner, ok_ty, span, &mut inner_cov, &mut inner_wc);
                    if inner_wc {
                        covered.insert("Ok".to_string());
                    }
                }
                _ => self.err(
                    span,
                    "E202_TYPE_MISMATCH",
                    format!("pattern Ok(...) does not match type {}", scrut_ty.display()),
                ),
            },
            Pattern::ResErrNested(inner) => match scrut_ty {
                Type::Res(_, err_ty) => {
                    let mut inner_cov = HashSet::new();
                    let mut inner_wc = false;
                    self.bind_pattern(inner, err_ty, span, &mut inner_cov, &mut inner_wc);
                    if inner_wc {
                        covered.insert("Err".to_string());
                    }
                }
                _ => self.err(
                    span,
                    "E202_TYPE_MISMATCH",
                    format!("pattern Err(...) does not match type {}", scrut_ty.display()),
                ),
            },
            Pattern::EnumVariantNested {
                enum_name,
                variant,
                inner,
                ..
            } => {
                let Type::Named(expected_enum) = scrut_ty else {
                    self.err(
                        span,
                        "E202_TYPE_MISMATCH",
                        format!(
                            "enum pattern {}.{} does not match type {}",
                            enum_name,
                            variant,
                            scrut_ty.display()
                        ),
                    );
                    return;
                };
                if expected_enum != enum_name {
                    self.err(
                        span,
                        "E202_TYPE_MISMATCH",
                        format!(
                            "pattern uses enum '{}', but scrutinee has type '{}'",
                            enum_name, expected_enum
                        ),
                    );
                    return;
                }
                let Some(edecl) = self.enums.get(enum_name).copied() else {
                    self.err(
                        span,
                        "E201_UNKNOWN_SYMBOL",
                        format!("unknown enum '{}'", enum_name),
                    );
                    return;
                };
                let Some(vdecl) = edecl.variants.iter().find(|v| v.name == *variant) else {
                    self.err(
                        span,
                        "E201_UNKNOWN_SYMBOL",
                        format!("unknown variant '{}.{}'", enum_name, variant),
                    );
                    return;
                };
                let Some(pty) = vdecl.payload.as_ref() else {
                    self.err(
                        span,
                        "E202_TYPE_MISMATCH",
                        format!("variant '{}.{}' has no payload to destructure", enum_name, variant),
                    );
                    return;
                };
                let pty_cloned = pty.clone();
                let mut inner_cov = HashSet::new();
                let mut inner_wc = false;
                self.bind_pattern(inner, &pty_cloned, span, &mut inner_cov, &mut inner_wc);
                if inner_wc {
                    covered.insert(variant.clone());
                }
            }
            Pattern::Struct { name, fields } => {
                let Type::Named(expected_struct) = scrut_ty else {
                    self.err(
                        span,
                        "E202_TYPE_MISMATCH",
                        format!(
                            "struct pattern {} {{ .. }} does not match type {}",
                            name,
                            scrut_ty.display()
                        ),
                    );
                    return;
                };
                if expected_struct != name {
                    self.err(
                        span,
                        "E202_TYPE_MISMATCH",
                        format!(
                            "pattern uses struct '{}', but scrutinee has type '{}'",
                            name, expected_struct
                        ),
                    );
                    return;
                }
                let Some(sdecl) = self.structs.get(name).copied() else {
                    self.err(
                        span,
                        "E201_UNKNOWN_SYMBOL",
                        format!("unknown struct '{}'", name),
                    );
                    return;
                };
                let mut all_wc = true;
                for (fname, fpat) in fields {
                    let Some(fdecl) = sdecl.fields.iter().find(|f| f.name == *fname) else {
                        self.err(
                            span,
                            "E201_UNKNOWN_SYMBOL",
                            format!("unknown field '{}.{}'", name, fname),
                        );
                        all_wc = false;
                        continue;
                    };
                    let fty = fdecl.ty.clone();
                    let mut fcov = HashSet::new();
                    let mut fwc = false;
                    self.bind_pattern(fpat, &fty, span, &mut fcov, &mut fwc);
                    if !fwc {
                        all_wc = false;
                    }
                }
                if all_wc {
                    *has_wildcard = true;
                }
            }
            Pattern::Int(n) => match scrut_ty {
                Type::I64 => {
                    covered.insert(n.to_string());
                }
                Type::U8 => {
                    if *n < 0 || *n > u8::MAX as i64 {
                        self.err(
                            span,
                            "E202_TYPE_MISMATCH",
                            format!("integer pattern {} is out of range for type u8", n),
                        );
                    } else {
                        covered.insert(n.to_string());
                    }
                }
                Type::U32 => {
                    if *n < 0 || *n > u32::MAX as i64 {
                        self.err(
                            span,
                            "E202_TYPE_MISMATCH",
                            format!("integer pattern {} is out of range for type u32", n),
                        );
                    } else {
                        covered.insert(n.to_string());
                    }
                }
                Type::U64 => {
                    if *n < 0 {
                        self.err(
                            span,
                            "E202_TYPE_MISMATCH",
                            format!(
                                "negative integer pattern {} does not match unsigned type u64",
                                n
                            ),
                        );
                    } else {
                        covered.insert(n.to_string());
                    }
                }
                _ => self.err(
                    span,
                    "E202_TYPE_MISMATCH",
                    format!(
                        "integer pattern {} does not match type {}",
                        n,
                        scrut_ty.display()
                    ),
                ),
            },
            Pattern::OptSome(binding) => match scrut_ty {
                Type::Opt(inner) => {
                    covered.insert("Some".to_string());
                    if let Some(name) = binding {
                        self.insert_var(name.clone(), *inner.clone(), false);
                    }
                }
                _ => self.err(
                    span,
                    "E202_TYPE_MISMATCH",
                    format!("pattern Some(...) does not match type {}", scrut_ty.display()),
                ),
            },
            Pattern::OptNone => match scrut_ty {
                Type::Opt(_) => {
                    covered.insert("None".to_string());
                }
                _ => self.err(
                    span,
                    "E202_TYPE_MISMATCH",
                    format!("pattern None does not match type {}", scrut_ty.display()),
                ),
            },
            Pattern::ResOk(binding) => match scrut_ty {
                Type::Res(ok_ty, _) => {
                    covered.insert("Ok".to_string());
                    if let Some(name) = binding {
                        self.insert_var(name.clone(), *ok_ty.clone(), false);
                    }
                }
                _ => self.err(
                    span,
                    "E202_TYPE_MISMATCH",
                    format!("pattern Ok(...) does not match type {}", scrut_ty.display()),
                ),
            },
            Pattern::ResErr(binding) => match scrut_ty {
                Type::Res(_, err_ty) => {
                    covered.insert("Err".to_string());
                    if let Some(name) = binding {
                        self.insert_var(name.clone(), *err_ty.clone(), false);
                    }
                }
                _ => self.err(
                    span,
                    "E202_TYPE_MISMATCH",
                    format!("pattern Err(...) does not match type {}", scrut_ty.display()),
                ),
            },
            Pattern::EnumVariant {
                enum_name,
                variant,
                binding,
                ..
            } => {
                let Type::Named(expected_enum) = scrut_ty else {
                    self.err(
                        span,
                        "E202_TYPE_MISMATCH",
                        format!(
                            "enum pattern {}.{} does not match type {}",
                            enum_name,
                            variant,
                            scrut_ty.display()
                        ),
                    );
                    return;
                };
                if expected_enum != enum_name {
                    self.err(
                        span,
                        "E202_TYPE_MISMATCH",
                        format!(
                            "pattern uses enum '{}', but scrutinee has type '{}'",
                            enum_name, expected_enum
                        ),
                    );
                    return;
                }
                let Some(edecl) = self.enums.get(enum_name).copied() else {
                    self.err(
                        span,
                        "E201_UNKNOWN_SYMBOL",
                        format!("unknown enum '{}'", enum_name),
                    );
                    return;
                };
                let Some(vdecl) = edecl.variants.iter().find(|v| v.name == *variant) else {
                    self.err(
                        span,
                        "E201_UNKNOWN_SYMBOL",
                        format!("unknown variant '{}.{}'", enum_name, variant),
                    );
                    return;
                };
                covered.insert(variant.clone());
                match (&vdecl.payload, binding) {
                    (Some(pty), Some(bname)) => {
                        self.insert_var(bname.clone(), pty.clone(), false);
                    }
                    (None, Some(_)) => {
                        self.err(
                            span,
                            "E202_TYPE_MISMATCH",
                            format!("variant '{}.{}' has no payload to bind", enum_name, variant),
                        );
                    }
                    _ => {}
                }
            }
        }
    }

    fn check_exhaustiveness(
        &mut self,
        scrut_ty: &Type,
        span: Span,
        covered: &HashSet<String>,
        has_wildcard: bool,
    ) {
        if has_wildcard {
            return;
        }
        let missing: Vec<String> = match scrut_ty {
            Type::Named(enum_name) => {
                if let Some(edecl) = self.enums.get(enum_name) {
                    edecl
                        .variants
                        .iter()
                        .filter(|v| !covered.contains(&v.name))
                        .map(|v| format!("{}.{}", enum_name, v.name))
                        .collect()
                } else {
                    Vec::new()
                }
            }
            Type::Opt(_) => {
                let mut m = Vec::new();
                if !covered.contains("Some") {
                    m.push("Some(_)".to_string());
                }
                if !covered.contains("None") {
                    m.push("None".to_string());
                }
                m
            }
            Type::Res(_, _) => {
                let mut m = Vec::new();
                if !covered.contains("Ok") {
                    m.push("Ok(_)".to_string());
                }
                if !covered.contains("Err") {
                    m.push("Err(_)".to_string());
                }
                m
            }
            Type::I64 | Type::U8 | Type::U32 | Type::U64 | Type::Str => vec!["_".to_string()],
            _ => Vec::new(),
        };

        if !missing.is_empty() {
            let list = missing.join(", ");
            self.err_patch(
                span,
                "E207_NON_EXHAUSTIVE_MATCH",
                format!(
                    "non-exhaustive match on '{}'; missing: {}",
                    scrut_ty.display(),
                    list
                ),
                format!("add match arm(s) for: {}", list),
            );
        }
    }

    fn check_expr(&mut self, expr: &Expr, expected: Option<&Type>) -> Option<Type> {
        // A literal that stands for a typed constant keeps the declared type.
        let expected = self.const_pins.get(&expr.span).or(expected);
        let ty = self.check_expr_inner(expr, expected);
        if let Some(t) = &ty {
            self.type_info.expr_types.insert(expr.span, t.clone());
        }
        ty
    }

    /// Requires `name` to be a struct with exactly these fields, because the C
    /// glue of `httpd_serve` reads and writes them.
    fn has_shape(&self, name: &str, fields: &[(&str, Type)]) -> bool {
        self.structs.get(name).is_some_and(|sd| {
            !sd.is_linear
                && sd.fields.len() == fields.len()
                && sd.fields.iter().zip(fields).all(|(f, (n, t))| f.name == *n && f.ty == *t)
        })
    }

    fn require_cap(&mut self, span: Span, req: &str, what: &str) {
        if self.allowed_caps.iter().any(|a| cap_satisfies(a, req)) {
            return;
        }
        let (base, _) = split_cap(req);
        if self.allowed_caps.iter().any(|a| split_cap(a).0 == base) {
            self.err_patch(
                span,
                "E221_CAPABILITY_SCOPE_EXCEEDED",
                format!("{what} requires '{req}' which exceeds caller's '{base}' scope"),
                format!("widen caller uses [...] to include '{req}'"),
            );
        } else {
            self.err_patch(
                span,
                "E204_MISSING_CAPABILITY",
                format!("{what} requires capability '{req}'"),
                format!("add '{req}' to caller signature: uses [{req}]"),
            );
        }
    }

    /// `httpd_serve(server, config, handler)`. The handler runs on several
    /// threads at once, so it must be a function or a closure written here,
    /// whose captures can be checked, and the caller must hold its capabilities.
    fn check_httpd_serve(&mut self, span: Span, args: &[Expr]) -> Type {
        let result = Type::Res(Box::new(Type::I64), Box::new(Type::Str));
        self.require_cap(span, "Net.Listen", "call to 'httpd_serve'");
        if args.len() != 3 {
            self.err(span, "E205_ARITY_MISMATCH", "httpd_serve(server, config, handler) expects 3 arguments");
            for a in args {
                let _ = self.check_expr(a, None);
            }
            return result;
        }
        let untrusted = Type::Untrusted(Box::new(Type::Str));
        let named = |n: &str| Type::Named(n.to_string());
        let vec_of = |n: &str| Type::Vec(Box::new(Type::Named(n.to_string())));
        let int_fields = [
            "workers",
            "max_connections",
            "max_header_bytes",
            "max_body_bytes",
            "header_timeout_ms",
            "request_timeout_ms",
            "idle_timeout_ms",
            "write_timeout_ms",
            "drain_timeout_ms",
            "max_requests_per_connection",
        ]
        .map(|n| (n, Type::I64));
        let shapes_ok = self.has_shape("ServerConfig", &int_fields)
            && self.has_shape("RequestHeader", &[("name", untrusted.clone()), ("value", untrusted.clone())])
            && self.has_shape(
                "Request",
                &[
                    ("method", untrusted.clone()),
                    ("path", untrusted.clone()),
                    ("query", untrusted.clone()),
                    ("headers", vec_of("RequestHeader")),
                    ("body", untrusted.clone()),
                ],
            )
            && self.has_shape("Header", &[("name", Type::Str), ("value", Type::Str)])
            && self.has_shape("Response", &[("status", Type::I64), ("headers", vec_of("Header")), ("body", Type::Str)]);
        if !shapes_ok {
            self.err_patch(
                span,
                "E201_UNKNOWN_SYMBOL",
                "httpd_serve needs the Request, Response and ServerConfig types of module http_server",
                "add 'import http_server'",
            );
            for a in args {
                let _ = self.check_expr(a, None);
            }
            return result;
        }
        for (arg, want) in args.iter().zip([Type::I64, named("ServerConfig")]) {
            if let Some(got) = self.check_expr(arg, Some(&want)) {
                if got != want {
                    self.err(arg.span, "E202_TYPE_MISMATCH", format!("expected {}, got {}", want.display(), got.display()));
                }
            }
        }
        let handler = &args[2];
        let direct = match &handler.kind {
            ExprKind::Closure { .. } => true,
            ExprKind::Ident(name) => self.lookup_var(name).is_none() && self.fns.contains_key(name),
            _ => false,
        };
        let hint = Type::Fn(vec![named("Request")], Box::new(named("Response")), Vec::new());
        let got = self.check_expr(handler, Some(&hint));
        if !direct {
            self.err_patch(
                handler.span,
                "E215_NON_SEND_SPAWN_ARG",
                "httpd_serve needs a named function or a closure written in the call, so its captured values can be checked",
                "pass the function by name, or write '|req: Request| -> Response { ... }' here",
            );
        }
        match got {
            Some(Type::Fn(params, ret, uses)) if params == [named("Request")] && *ret == named("Response") => {
                for req in &uses {
                    self.require_cap(handler.span, req, "the handler passed to 'httpd_serve'");
                }
            }
            Some(other) => self.err(
                handler.span,
                "E202_TYPE_MISMATCH",
                format!("handler must be fn(Request) -> Response, got {}", other.display()),
            ),
            None => {}
        }
        let captures = self.type_info.closure_captures.get(&handler.span).cloned().unwrap_or_default();
        for cap in captures {
            // The workers share a captured value, like an element of a shared vec.
            // A function value may itself hold anything, so it cannot be vetted.
            let mut scan = SendScan::new(self.structs, self.enums);
            let why = match scan.visit(&cap.ty, true, &[]) {
                Err(why) => Some(why),
                Ok(()) if self.holds_fn(&cap.ty, &mut HashSet::new()) => Some("a function value"),
                Ok(()) => matches!(&cap.ty, Type::Named(n) if self.structs.get(n).is_some_and(|sd| sd.is_linear))
                    .then_some("a linear value"),
            };
            if let Some(why) = why {
                self.err_patch(
                    handler.span,
                    "E215_NON_SEND_SPAWN_ARG",
                    format!(
                        "handler captures '{}' of type '{}', which cannot be shared between worker threads: it holds {}",
                        cap.name,
                        cap.ty.display(),
                        why
                    ),
                    "capture numbers, str, vec, map, chan[T] or structs of them, or build the value inside the handler",
                );
            }
        }
        result
    }

    fn holds_fn(&self, ty: &Type, seen: &mut HashSet<String>) -> bool {
        match ty {
            Type::Fn(..) | Type::DynTrait(_) => true,
            Type::Tensor(i, _) | Type::Vec(i) | Type::Iter(i) | Type::Chan(i) | Type::Task(i) | Type::Opt(i)
            | Type::Secret(i) | Type::Untrusted(i) | Type::Canary(i) | Type::Uncertain(i) => self.holds_fn(i, seen),
            Type::Res(a, b) | Type::Map(a, b) => self.holds_fn(a, seen) || self.holds_fn(b, seen),
            Type::GenericInst(_, args) => args.iter().any(|a| self.holds_fn(a, seen)),
            Type::Named(name) => {
                if !seen.insert(name.clone()) {
                    false
                } else if let Some(sd) = self.structs.get(name) {
                    sd.fields.iter().any(|f| self.holds_fn(&f.ty, seen))
                } else if let Some(ed) = self.enums.get(name) {
                    ed.variants.iter().any(|v| v.payload.as_ref().is_some_and(|t| self.holds_fn(t, seen)))
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    /// E215: a spawn argument must be safe to use from two threads.
    fn check_spawn_arg(&mut self, callee: &str, i: usize, span: Span, ty: &Type) {
        let mut scan = SendScan::new(self.structs, self.enums);
        match scan.visit(ty, false, &[]) {
            Ok(()) if scan.fns.is_empty() => {}
            Ok(()) => self.thread_args.push(ThreadArg {
                span,
                callee: callee.to_string(),
                index: i,
                ty: ty.clone(),
                fns: scan.fns,
            }),
            Err(why) => self.err_patch(
                span,
                "E215_NON_SEND_SPAWN_ARG",
                format!(
                    "arg {} of spawned '{}' has non-Send type '{}': it holds {}",
                    i + 1,
                    callee,
                    ty.display(),
                    why
                ),
                "pass numbers, bool, str, vec, map, or structs and enums of them into 'spawn'",
            ),
        }
    }

    /// Whether a closure that captured `ty` can be spawned by its name.
    fn spawns_by_name(&self, ty: &Type) -> bool {
        SendScan::new(self.structs, self.enums).visit(ty, false, &[]).is_ok()
            && !holds_buffer(ty, self.structs, self.enums, &mut HashSet::new())
    }

    fn check_expr_inner(&mut self, expr: &Expr, expected: Option<&Type>) -> Option<Type> {
        match &expr.kind {
            ExprKind::Int(n) if *n < 0 => {
                if let Some(exp) = expected {
                    if matches!(exp, Type::CInt | Type::CLong | Type::CShort | Type::CChar | Type::CSSize) {
                        return Some(exp.clone());
                    }
                }
                Some(Type::I64)
            }
            ExprKind::Int(_) | ExprKind::UInt(_) => {
                let (magnitude, default) = match expr.kind {
                    ExprKind::Int(n) => (n as u64, Type::I64),
                    ExprKind::UInt(n) => (n, Type::U64),
                    _ => unreachable!(),
                };
                let ty = expected.filter(|ty| is_integer_type(ty)).unwrap_or(&default);
                let max = match ty {
                    Type::I64 | Type::CLong | Type::CSSize => i64::MAX as u64,
                    Type::U8 | Type::CUChar => u8::MAX as u64,
                    Type::CChar => i8::MAX as u64,
                    Type::CShort => i16::MAX as u64,
                    Type::CUShort => u16::MAX as u64,
                    Type::CInt => i32::MAX as u64,
                    Type::U32 | Type::CUInt => u32::MAX as u64,
                    Type::U64 | Type::CULong | Type::CSize => u64::MAX,
                    _ => u64::MAX,
                };
                if magnitude > max {
                    self.err(
                        expr.span,
                        "E202_TYPE_MISMATCH",
                        format!("integer literal {magnitude} out of range for {}", ty.display()),
                    );
                }
                Some(ty.clone())
            }
            ExprKind::Float(_) => Some(match expected {
                Some(Type::F32) => Type::F32,
                Some(Type::CFloat) => Type::CFloat,
                Some(Type::CDouble) => Type::CDouble,
                _ => Type::F64,
            }),
            ExprKind::Cast { expr: inner, target_ty } => {
                let src_ty = self.check_expr(inner, None)?;
                let num_or_bool = |t: &Type| {
                    matches!(t, Type::I64 | Type::U8 | Type::U32 | Type::U64 | Type::F32 | Type::F64 | Type::Bool)
                        || t.is_c_numeric()
                };
                let ptr_like = |t: &Type| {
                    t.is_ffi_ptr() || matches!(t, Type::U64 | Type::I64 | Type::CSize | Type::CULong)
                };
                if num_or_bool(&src_ty) && num_or_bool(target_ty) {
                    Some(target_ty.clone())
                } else if ptr_like(&src_ty) && ptr_like(target_ty) {
                    Some(target_ty.clone())
                } else {
                    self.err(
                        expr.span,
                        "E267_INVALID_FFI_CAST",
                        format!("cannot cast {} to {}", src_ty.display(), target_ty.display()),
                    );
                    Some(target_ty.clone())
                }
            }
            ExprKind::Bool(_) => Some(Type::Bool),
            ExprKind::Str(_) => Some(Type::Str),
            ExprKind::FStr(parts) => {
                for part in parts {
                    if let FStrPart::Expr(e) = part {
                        if let Some(ty) = self.check_expr(e, None) {
                            match &ty {
                                Type::Secret(_) => {
                                    self.err_patch(
                                        e.span,
                                        "E216_SECRET_LEAK",
                                        format!(
                                            "cannot interpolate secret value of type {} in f-string (potential secret leak)",
                                            ty.display()
                                        ),
                                        "explicitly call declassify(...) only if revealing this secret is intended",
                                    );
                                }
                                Type::Str
                                | Type::I64
                                | Type::U8
                                | Type::U32
                                | Type::U64
                                | Type::F32
                                | Type::F64
                                | Type::Bool => {}
                                _ => {
                                    self.err(
                                        e.span,
                                        "E202_TYPE_MISMATCH",
                                        format!(
                                            "cannot interpolate value of type {} in f-string; expected str, i64, u8, u32, u64, f32, f64, or bool",
                                            ty.display()
                                        ),
                                    );
                                }
                            }
                        }
                    }
                }
                Some(Type::Str)
            }
            ExprKind::Ident(name) => {
                if let Some(info) = self.lookup_var(name) {
                    if self.is_linear_type(&info.ty) {
                        if info.moved {
                            self.err(
                                expr.span,
                                "E219_USE_AFTER_MOVE",
                                format!("linear value '{}' was already consumed (use-once violation)", name),
                            );
                        } else {
                            self.mark_moved(name);
                        }
                    }
                    Some(info.ty)
                } else if let Some(sig) = self.fns.get(name) {
                    if crate::pg::BUILTINS.contains(&name.as_str()) && !self.type_info.pg_shadowed.contains(name) {
                        self.err_patch(
                            expr.span,
                            "E202_TYPE_MISMATCH",
                            format!("built-in '{name}' cannot be used as a value"),
                            "call it directly, or wrap it in your own function",
                        );
                    }
                    let mut uses = sig.uses.clone();
                    uses.sort();
                    uses.dedup();
                    Some(Type::Fn(sig.params.clone(), Box::new(sig.ret.clone()), uses))
                } else {
                    self.err(
                        expr.span,
                        "E201_UNKNOWN_SYMBOL",
                        format!("unknown variable '{}'", name),
                    );
                    None
                }
            }
            ExprKind::Unary { op, expr: inner } => {
                let operand_type = expected.filter(|ty| {
                    (*op == UnaryOp::BitNot && is_integer_type(ty))
                        || (*op == UnaryOp::Neg && matches!(ty, Type::F32 | Type::F64))
                });
                let t = self.check_expr(inner, operand_type)?;
                match op {
                    UnaryOp::Neg => {
                        if t == Type::F64 {
                            Some(Type::F64)
                        } else if t == Type::F32 {
                            Some(Type::F32)
                        } else if t == Type::I64 {
                            Some(Type::I64)
                        } else {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!("unary '-' requires i64, f32, or f64, got {}", t.display()),
                            );
                            Some(Type::I64)
                        }
                    }
                    UnaryOp::Not => {
                        if t != Type::Bool {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!("unary '!' requires bool, got {}", t.display()),
                            );
                        }
                        Some(Type::Bool)
                    }
                    UnaryOp::BitNot => {
                        if is_integer_type(&t) {
                            Some(t)
                        } else {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!("unary '~' requires an integer type, got {}", t.display()),
                            );
                            Some(Type::I64)
                        }
                    }
                }
            }
            ExprKind::Binary { op, left, right } => {
                let propagated = expected.cloned().filter(|ty| {
                    is_integer_type(ty) || matches!(ty, Type::F32 | Type::F64)
                });
                let lt = self.check_expr(left, propagated.as_ref())?;
                let rt = match op {
                    BinOp::Shl | BinOp::Shr => self.check_expr(right, None)?,
                    _ => self.check_expr(right, Some(&lt))?,
                };
                match op {
                    BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
                        if matches!(lt, Type::F32 | Type::F64)
                            && lt == rt
                            && !matches!(op, BinOp::Mod)
                        {
                            Some(lt)
                        } else if is_integer_type(&lt) && lt == rt {
                            if matches!(op, BinOp::Div | BinOp::Mod)
                                && self.eval_interval(right).is_some_and(|iv| iv.is_zero())
                            {
                                self.err_patch(
                                    expr.span,
                                    "E232_DIV_BY_ZERO",
                                    format!("division/modulo by proven zero divisor on '{}'", op.symbol()),
                                    "ensure the divisor is non-zero or guard with 'if d != 0'",
                                );
                            }
                            Some(lt)
                        } else {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "operator '{}' requires matching numeric types (i64, u8, u32, u64, f32, or f64), got ({}, {})",
                                    op.symbol(),
                                    lt.display(),
                                    rt.display()
                                ),
                            );
                            Some(lt)
                        }
                    }
                    BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                        if matches!(lt, Type::Secret(_)) || matches!(rt, Type::Secret(_)) {
                            self.err_patch(
                                expr.span,
                                "E217_SECRET_IN_CONTROL_FLOW",
                                format!("ordering comparison '{}' is forbidden on secret values ({}, {})", op.symbol(), lt.display(), rt.display()),
                                "use ct_eq(...) for equality or explicitly call declassify(...)",
                            );
                        } else if !((is_integer_type(&lt) && lt == rt)
                            || (matches!(lt, Type::F32 | Type::F64) && lt == rt))
                        {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "operator '{}' requires matching numeric types (i64, u8, u32, u64, f32, or f64), got ({}, {})",
                                    op.symbol(),
                                    lt.display(),
                                    rt.display()
                                ),
                            );
                        }
                        Some(Type::Bool)
                    }
                    BinOp::Eq | BinOp::Ne => {
                        let mixed_secret = matches!(lt, Type::Secret(_)) ^ matches!(rt, Type::Secret(_));
                        if mixed_secret {
                            self.err_patch(
                                expr.span,
                                "E220_MISSING_DECLASSIFY",
                                format!(
                                    "cannot mix secret and non-secret values with '{}': ({}, {})",
                                    op.symbol(),
                                    lt.display(),
                                    rt.display()
                                ),
                                "wrap both operands in secret(...) or explicitly call declassify(...)",
                            );
                        } else if lt != rt {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "operator '{}' requires matching types, got ({}, {})",
                                    op.symbol(),
                                    lt.display(),
                                    rt.display()
                                ),
                            );
                        }
                        Some(Type::Bool)
                    }
                    BinOp::And | BinOp::Or => {
                        if lt != Type::Bool || rt != Type::Bool {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "operator '{}' requires (bool, bool), got ({}, {})",
                                    op.symbol(),
                                    lt.display(),
                                    rt.display()
                                ),
                            );
                        }
                        Some(Type::Bool)
                    }
                    BinOp::BitAnd | BinOp::BitOr | BinOp::BitXor => {
                        if !(is_integer_type(&lt) && lt == rt) {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "operator '{}' requires matching integer types, got ({}, {})",
                                    op.symbol(),
                                    lt.display(),
                                    rt.display()
                                ),
                            );
                        }
                        Some(lt)
                    }
                    BinOp::Shl | BinOp::Shr => {
                        if !is_integer_type(&lt) {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "operator '{}' requires an integer left operand, got {}",
                                    op.symbol(),
                                    lt.display()
                                ),
                            );
                        } else if !is_integer_type(&rt) {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "operator '{}' requires an integer shift amount, got {}",
                                    op.symbol(),
                                    rt.display()
                                ),
                            );
                        } else {
                            let width = int_bit_width(&lt).unwrap();
                            if literal_count_out_of_range(right, width) {
                                self.err(
                                    expr.span,
                                    "E202_TYPE_MISMATCH",
                                    format!(
                                        "constant shift amount out of range for {} (must be 0..{})",
                                        lt.display(),
                                        width - 1
                                    ),
                                );
                            } else if let Some(iv) = self.eval_interval(right) {
                                if iv.max < 0 || iv.min >= width as i128 {
                                    self.err_patch(
                                        expr.span,
                                        "E233_SHIFT_OUT_OF_RANGE",
                                        format!(
                                            "shift amount [{}, {}] is out of range for {} (must be 0..{})",
                                            iv.min,
                                            iv.max,
                                            lt.display(),
                                            width - 1
                                        ),
                                        format!("constrain shift amount to 0..{}", width - 1),
                                    );
                                }
                            }
                        }
                        Some(lt)
                    }
                }
            }
            ExprKind::Call { callee, args } => {
                if let Some(info) = self.lookup_var(callee) {
                    if let Type::Fn(param_tys, ret_ty, req_caps) = info.ty {
                        if args.len() != param_tys.len() {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                format!("function value '{}' expects {} argument(s), got {}", callee, param_tys.len(), args.len()),
                            );
                        }
                        for (arg, exp_ty) in args.iter().zip(param_tys.iter()) {
                            if let Some(act_ty) = self.check_expr(arg, Some(exp_ty)) {
                                if !fn_types_assignable(exp_ty, &act_ty) {
                                    self.err(
                                        arg.span,
                                        "E202_TYPE_MISMATCH",
                                        format!("expected {}, got {}", exp_ty.display(), act_ty.display()),
                                    );
                                }
                            }
                        }
                        for req in &req_caps {
                            if !self.allowed_caps.iter().any(|a| cap_satisfies(a, req)) {
                                let (req_base, _) = split_cap(req);
                                if self.allowed_caps.iter().any(|a| split_cap(a).0 == req_base) {
                                    self.err_patch(
                                        expr.span,
                                        "E221_CAPABILITY_SCOPE_EXCEEDED",
                                        format!("indirect call via '{}' requires '{}' which exceeds caller's '{}' scope", callee, req, req_base),
                                        format!("widen caller uses [...] to include '{}'", req),
                                    );
                                } else {
                                    self.err_patch(
                                        expr.span,
                                        "E204_MISSING_CAPABILITY",
                                        format!("indirect call via '{}' requires capability '{}'", callee, req),
                                        format!("add '{}' to caller signature: uses [{}]", req, req),
                                    );
                                }
                            }
                        }
                        return Some(*ret_ty);
                    }
                }
                if callee == "httpd_serve" && !self.fns.contains_key(callee) {
                    return Some(self.check_httpd_serve(expr.span, args));
                }
                if callee == "chan_new" && !self.fns.contains_key(callee) {
                    if args.len() != 1 {
                        self.err(expr.span, "E205_ARITY_MISMATCH", "chan_new(cap) expects 1 argument");
                        for a in args {
                            let _ = self.check_expr(a, None);
                        }
                    } else if let Some(actual) = self.check_expr(&args[0], Some(&Type::I64)) {
                        if actual != Type::I64 {
                            self.err(
                                args[0].span,
                                "E202_TYPE_MISMATCH",
                                format!("chan_new() capacity expects i64, got {}", actual.display()),
                            );
                        }
                    }
                    if let Some(Type::Chan(elem)) = expected {
                        return Some(Type::Chan(elem.clone()));
                    }
                    self.err_patch(
                        expr.span,
                        "E202_TYPE_MISMATCH",
                        "chan_new() requires a chan[T] type context",
                        "annotate with e.g. 'let ch: chan[i64] = chan_new(4)'",
                    );
                    return Some(Type::Chan(Box::new(Type::I64)));
                }
                if matches!(
                    callee.as_str(),
                    "chan_send" | "chan_try_send" | "chan_send_timeout" | "chan_send_cancel"
                ) && !self.fns.contains_key(callee)
                {
                    let needs_extra = callee.ends_with("_timeout") || callee.ends_with("_cancel");
                    let want = if needs_extra { 3 } else { 2 };
                    if args.len() != want {
                        self.err(
                            expr.span,
                            "E205_ARITY_MISMATCH",
                            if needs_extra {
                                format!("{}(c, v, i64) expects 3 arguments", callee)
                            } else {
                                format!("{}(c, v) expects 2 arguments", callee)
                            },
                        );
                        for a in args {
                            let _ = self.check_expr(a, None);
                        }
                        return Some(Type::Bool);
                    }
                    let ch_ty = self.check_expr(&args[0], None);
                    if let Some(Type::Chan(elem)) = ch_ty {
                        if let Some(val_ty) = self.check_expr(&args[1], Some(&elem)) {
                            if val_ty != *elem {
                                self.err(
                                    args[1].span,
                                    "E202_TYPE_MISMATCH",
                                    format!("{}() value expects {}, got {}", callee, elem.display(), val_ty.display()),
                                );
                            }
                        }
                    } else {
                        if let Some(actual) = ch_ty {
                            self.err(
                                args[0].span,
                                "E202_TYPE_MISMATCH",
                                format!("{}() expects chan[T], got {}", callee, actual.display()),
                            );
                        }
                        let _ = self.check_expr(&args[1], None);
                    }
                    if needs_extra {
                        if let Some(t) = self.check_expr(&args[2], Some(&Type::I64)) {
                            if t != Type::I64 {
                                self.err(
                                    args[2].span,
                                    "E202_TYPE_MISMATCH",
                                    format!("{}() third argument expects i64, got {}", callee, t.display()),
                                );
                            }
                        }
                    }
                    return Some(Type::Bool);
                }
                if matches!(
                    callee.as_str(),
                    "chan_recv" | "chan_try_recv" | "chan_recv_timeout" | "chan_recv_cancel"
                ) && !self.fns.contains_key(callee)
                {
                    let needs_extra = callee.ends_with("_timeout") || callee.ends_with("_cancel");
                    let want = if needs_extra { 2 } else { 1 };
                    if args.len() != want {
                        self.err(
                            expr.span,
                            "E205_ARITY_MISMATCH",
                            if needs_extra {
                                format!("{}(c, i64) expects 2 arguments", callee)
                            } else {
                                format!("{}(c) expects 1 argument", callee)
                            },
                        );
                        for a in args {
                            let _ = self.check_expr(a, None);
                        }
                        return Some(Type::Opt(Box::new(Type::I64)));
                    }
                    let exp_ch = match expected {
                        Some(Type::Opt(inner)) => Some(Type::Chan(inner.clone())),
                        _ => None,
                    };
                    let ch_ty = self.check_expr(&args[0], exp_ch.as_ref());
                    let elem_ty = if let Some(Type::Chan(elem)) = ch_ty {
                        Some(*elem)
                    } else {
                        if let Some(actual) = ch_ty {
                            self.err(
                                args[0].span,
                                "E202_TYPE_MISMATCH",
                                format!("{}() expects chan[T], got {}", callee, actual.display()),
                            );
                        }
                        None
                    };
                    if needs_extra {
                        if let Some(t) = self.check_expr(&args[1], Some(&Type::I64)) {
                            if t != Type::I64 {
                                self.err(
                                    args[1].span,
                                    "E202_TYPE_MISMATCH",
                                    format!("{}() second argument expects i64, got {}", callee, t.display()),
                                );
                            }
                        }
                    }
                    return Some(Type::Opt(Box::new(elem_ty.unwrap_or(Type::I64))));
                }
                if matches!(callee.as_str(), "chan_close" | "chan_len") && !self.fns.contains_key(callee) {
                    let ret = if callee == "chan_close" { Type::Unit } else { Type::I64 };
                    if args.len() != 1 {
                        self.err(expr.span, "E205_ARITY_MISMATCH", format!("{}(c) expects 1 argument", callee));
                        for a in args {
                            let _ = self.check_expr(a, None);
                        }
                        return Some(ret);
                    }
                    if let Some(actual) = self.check_expr(&args[0], None) {
                        if !matches!(actual, Type::Chan(_)) {
                            self.err(
                                args[0].span,
                                "E202_TYPE_MISMATCH",
                                format!("{}() expects chan[T], got {}", callee, actual.display()),
                            );
                        }
                    }
                    return Some(ret);
                }
                if callee == "csprng_bytes" && !self.fns.contains_key(callee) {
                    if !args.is_empty() {
                        self.err(
                            expr.span,
                            "E205_ARITY_MISMATCH",
                            "csprng_bytes() takes 0 arguments",
                        );
                        for a in args {
                            let _ = self.check_expr(a, None);
                        }
                    }
                    if !self.allowed_caps.contains("Crypto.Rng") {
                        self.err_patch(
                            expr.span,
                            "E204_MISSING_CAPABILITY",
                            "call to 'csprng_bytes' requires capability 'Crypto.Rng'",
                            "add 'Crypto.Rng' to caller signature: uses [Crypto.Rng]",
                        );
                    }
                    if let Some(Type::Bytes(n)) = expected {
                        return Some(Type::Bytes(*n));
                    }
                    self.err(
                        expr.span,
                        "E202_TYPE_MISMATCH",
                        "csprng_bytes() requires a bytes[N] type context",
                    );
                    return Some(Type::Bytes(1));
                }
                if callee == "bytes_zero" && !self.fns.contains_key(callee) {
                    if !args.is_empty() {
                        self.err(
                            expr.span,
                            "E205_ARITY_MISMATCH",
                            "bytes_zero() takes 0 arguments",
                        );
                        for a in args {
                            let _ = self.check_expr(a, None);
                        }
                    }
                    if let Some(Type::Bytes(n)) = expected {
                        return Some(Type::Bytes(*n));
                    }
                    self.err(
                        expr.span,
                        "E202_TYPE_MISMATCH",
                        "bytes_zero() requires a bytes[N] type context",
                    );
                    return Some(Type::Bytes(1));
                }
                if matches!(callee.as_str(), "tensor_zeros" | "tensor_fill" | "tensor_from_vec")
                    && !self.fns.contains_key(callee)
                {
                    let Some(Type::Tensor(elem, dims)) = expected.cloned() else {
                        self.err_patch(
                            expr.span,
                            "E202_TYPE_MISMATCH",
                            format!("{}() requires a tensor[E, ...] type context", callee),
                            "annotate with e.g. 'let t: tensor[f32, 2, 2] = tensor_zeros()'",
                        );
                        for a in args {
                            let _ = self.check_expr(a, None);
                        }
                        return Some(Type::Tensor(Box::new(Type::F32), vec![1]));
                    };
                    let expected_ty = Type::Tensor(elem.clone(), dims.clone());
                    match callee.as_str() {
                        "tensor_zeros" => {
                            if !args.is_empty() {
                                self.err(expr.span, "E205_ARITY_MISMATCH", "tensor_zeros() takes 0 arguments");
                            }
                        }
                        "tensor_fill" => {
                            if args.len() != 1 {
                                self.err(expr.span, "E205_ARITY_MISMATCH", "tensor_fill(value) expects 1 argument");
                                for a in args {
                                    let _ = self.check_expr(a, None);
                                }
                            } else if let Some(actual) = self.check_expr(&args[0], Some(&elem)) {
                                if actual != *elem {
                                    self.err(
                                        args[0].span,
                                        "E202_TYPE_MISMATCH",
                                        format!(
                                            "tensor_fill() expects {}, got {}",
                                            elem.display(),
                                            actual.display()
                                        ),
                                    );
                                }
                            }
                        }
                        "tensor_from_vec" => {
                            if args.len() != 1 {
                                self.err(expr.span, "E205_ARITY_MISMATCH", "tensor_from_vec(v) expects 1 argument");
                                for a in args {
                                    let _ = self.check_expr(a, None);
                                }
                            } else if let Some(actual) = self.check_expr(&args[0], Some(&Type::Vec(elem.clone()))) {
                                if actual != Type::Vec(elem.clone()) {
                                    self.err(
                                        args[0].span,
                                        "E202_TYPE_MISMATCH",
                                        format!(
                                            "tensor_from_vec() expects vec[{}], got {}",
                                            elem.display(),
                                            actual.display()
                                        ),
                                    );
                                } else if let ExprKind::VecLit { elems, .. } = &args[0].kind {
                                    let total: usize = dims.iter().product();
                                    if elems.len() != total {
                                        self.err(
                                            args[0].span,
                                            "E202_TYPE_MISMATCH",
                                            format!(
                                                "tensor_from_vec() for {} expects {} element(s), literal has {}",
                                                expected_ty.display(),
                                                total,
                                                elems.len()
                                            ),
                                        );
                                    }
                                }
                            }
                        }
                        _ => unreachable!(),
                    }
                    return Some(expected_ty);
                }
                if callee == "secret" && !self.fns.contains_key(callee) {
                    if args.len() != 1 {
                        self.err(expr.span, "E205_ARITY_MISMATCH", "secret() expects 1 argument");
                        return Some(Type::Secret(Box::new(Type::I64)));
                    }
                    if let ExprKind::Call { callee: inner_callee, .. } = &args[0].kind {
                        if inner_callee == "env_get" {
                            self.err_patch(
                                args[0].span,
                                "E222_RAW_ENV_SECRET",
                                "raw env_get(...) value cannot flow directly into secret(...)",
                                "load secrets via Crypto.KeyStore or validate/decode before wrapping",
                            );
                        }
                    }
                    let exp_inner = expected.and_then(|t| if let Type::Secret(i) = t { Some(i.as_ref()) } else { None });
                    let inner = self.check_expr(&args[0], exp_inner).unwrap_or(Type::I64);
                    if let Type::Secret(_) = inner {
                        return Some(inner);
                    }
                    return Some(Type::Secret(Box::new(inner)));
                }
                if callee == "canary" && !self.fns.contains_key(callee) {
                    if args.len() != 1 {
                        self.err(expr.span, "E205_ARITY_MISMATCH", "canary() expects 1 argument");
                        return Some(Type::Canary(Box::new(Type::Str)));
                    }
                    let exp_inner = expected.and_then(|t| if let Type::Canary(i) = t { Some(i.as_ref()) } else { None });
                    let inner = self.check_expr(&args[0], exp_inner).unwrap_or(Type::Str);
                    if matches!(inner, Type::Secret(_)) {
                        self.err(
                            args[0].span,
                            "E224_CANARY_SECRET_MIX",
                            "cannot wrap real secret[T] inside canary[T]",
                        );
                    }
                    return Some(Type::Canary(Box::new(inner)));
                }
                if callee == "secret" && !self.fns.contains_key(callee) && args.len() == 1 {
                    if let Some(Type::Canary(_)) = self.check_expr(&args[0], None) {
                        self.err(
                            args[0].span,
                            "E224_CANARY_SECRET_MIX",
                            "cannot wrap canary[T] inside secret[T]",
                        );
                        return Some(Type::Secret(Box::new(Type::Str)));
                    }
                }
                if callee == "uncertain" && !self.fns.contains_key(callee) {
                    if args.len() != 2 {
                        self.err(expr.span, "E205_ARITY_MISMATCH", "uncertain() expects 2 arguments (value, confidence: f64)");
                        return Some(Type::Uncertain(Box::new(Type::Str)));
                    }
                    let exp_inner = expected.and_then(|t| if let Type::Uncertain(i) = t { Some(i.as_ref()) } else { None });
                    let inner = self.check_expr(&args[0], exp_inner).unwrap_or(Type::Str);
                    if let Some(conf_ty) = self.check_expr(&args[1], Some(&Type::F64)) {
                        if conf_ty != Type::F64 {
                            self.err(
                                args[1].span,
                                "E202_TYPE_MISMATCH",
                                format!("uncertain() confidence must be f64, got {}", conf_ty.display()),
                            );
                        }
                    }
                    if let Type::Uncertain(_) = inner {
                        return Some(inner);
                    }
                    return Some(Type::Uncertain(Box::new(inner)));
                }
                if callee == "confidence_of" && !self.fns.contains_key(callee) {
                    if args.len() != 1 {
                        self.err(expr.span, "E205_ARITY_MISMATCH", "confidence_of() expects 1 argument");
                        return Some(Type::F64);
                    }
                    let arg_ty = self.check_expr(&args[0], None)?;
                    if !matches!(arg_ty, Type::Uncertain(_)) {
                        self.err(
                            args[0].span,
                            "E202_TYPE_MISMATCH",
                            format!("confidence_of() expects uncertain[T], got {}", arg_ty.display()),
                        );
                    }
                    return Some(Type::F64);
                }
                if callee == "settle" && !self.fns.contains_key(callee) {
                    if args.len() != 2 {
                        self.err(expr.span, "E205_ARITY_MISMATCH", "settle() expects 2 arguments (value: uncertain[T], min_confidence: f64)");
                        return Some(Type::Opt(Box::new(Type::Str)));
                    }
                    let arg_ty = self.check_expr(&args[0], None)?;
                    if let Some(min_ty) = self.check_expr(&args[1], Some(&Type::F64)) {
                        if min_ty != Type::F64 {
                            self.err(
                                args[1].span,
                                "E202_TYPE_MISMATCH",
                                format!("settle() min_confidence must be f64, got {}", min_ty.display()),
                            );
                        }
                    }
                    return match arg_ty {
                        Type::Uncertain(inner) => Some(Type::Opt(inner)),
                        other => {
                            self.err(
                                args[0].span,
                                "E202_TYPE_MISMATCH",
                                format!("settle() expects uncertain[T], got {}", other.display()),
                            );
                            Some(Type::Opt(Box::new(other)))
                        }
                    };
                }
                if callee == "untrusted" && !self.fns.contains_key(callee) {
                    if args.len() != 1 {
                        self.err(expr.span, "E205_ARITY_MISMATCH", "untrusted() expects 1 argument");
                        return Some(Type::Untrusted(Box::new(Type::Str)));
                    }
                    let exp_inner = expected.and_then(|t| if let Type::Untrusted(i) = t { Some(i.as_ref()) } else { None });
                    let inner = self.check_expr(&args[0], exp_inner).unwrap_or(Type::Str);
                    if let Type::Untrusted(_) = inner {
                        return Some(inner);
                    }
                    return Some(Type::Untrusted(Box::new(inner)));
                }
                if callee == "trust" && !self.fns.contains_key(callee) {
                    if args.len() != 1 {
                        self.err(expr.span, "E205_ARITY_MISMATCH", "trust() expects 1 argument");
                        return Some(Type::Str);
                    }
                    let arg_ty = self.check_expr(&args[0], None)?;
                    return match arg_ty {
                        Type::Untrusted(inner) => Some(*inner),
                        other => {
                            self.err(
                                args[0].span,
                                "E202_TYPE_MISMATCH",
                                format!("trust() expects untrusted[T], got {}", other.display()),
                            );
                            Some(other)
                        }
                    };
                }
                if callee == "declassify" && !self.fns.contains_key(callee) {
                    if args.len() != 1 {
                        self.err(expr.span, "E205_ARITY_MISMATCH", "declassify() expects 1 argument");
                        return Some(Type::I64);
                    }
                    let arg_ty = self.check_expr(&args[0], None)?;
                    return match arg_ty {
                        Type::Secret(inner) => Some(*inner),
                        other => {
                            self.err(
                                args[0].span,
                                "E202_TYPE_MISMATCH",
                                format!("declassify() expects secret[T], got {}", other.display()),
                            );
                            Some(other)
                        }
                    };
                }
                if callee == "ct_eq" && !self.fns.contains_key(callee) {
                    if args.len() != 2 {
                        self.err(expr.span, "E205_ARITY_MISMATCH", "ct_eq() expects 2 arguments");
                        return Some(Type::Bool);
                    }
                    let lt = self.check_expr(&args[0], None)?;
                    let rt = self.check_expr(&args[1], Some(&lt))?;
                    if lt != rt {
                        self.err(
                            expr.span,
                            "E202_TYPE_MISMATCH",
                            format!("ct_eq() requires matching types, got ({}, {})", lt.display(), rt.display()),
                        );
                    }
                    return Some(Type::Bool);
                }
                if matches!(callee.as_str(), "rotl" | "rotr") && !self.fns.contains_key(callee) {
                    if args.len() != 2 {
                        self.err(
                            expr.span,
                            "E205_ARITY_MISMATCH",
                            format!("{}() expects 2 arguments", callee),
                        );
                        for a in args {
                            let _ = self.check_expr(a, None);
                        }
                        return Some(Type::U64);
                    }
                    let lt = self.check_expr(&args[0], expected.filter(|ty| is_integer_type(ty)))?;
                    if !is_integer_type(&lt) {
                        self.err(
                            args[0].span,
                            "E202_TYPE_MISMATCH",
                            format!("{}() requires an integer value, got {}", callee, lt.display()),
                        );
                        return Some(lt);
                    }
                    let rt = self.check_expr(&args[1], None)?;
                    if !is_integer_type(&rt) {
                        self.err(
                            args[1].span,
                            "E202_TYPE_MISMATCH",
                            format!("{}() requires an integer rotation amount, got {}", callee, rt.display()),
                        );
                    } else {
                        let width = int_bit_width(&lt).unwrap();
                        if literal_count_out_of_range(&args[1], width) {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "constant rotation amount out of range for {} (must be 0..{})",
                                    lt.display(),
                                    width - 1
                                ),
                            );
                        }
                    }
                    return Some(lt);
                }
                match callee.as_str() {
                    "ptr_null" => {
                        if !args.is_empty() {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "ptr_null() takes 0 arguments".to_string());
                        }
                        return Some(match expected {
                            Some(t) if t.is_ffi_ptr() => t.clone(),
                            _ => Type::Ptr,
                        });
                    }
                    "mut_ptr_null" => {
                        if !args.is_empty() {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "mut_ptr_null() takes 0 arguments".to_string());
                        }
                        return Some(match expected {
                            Some(t @ (Type::MutPtrT(_) | Type::Ptr)) => t.clone(),
                            _ => Type::Ptr,
                        });
                    }
                    "ptr_is_null" => {
                        if args.len() != 1 {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "ptr_is_null(p) takes 1 argument".to_string());
                        } else if let Some(t) = self.check_expr(&args[0], None) {
                            if !t.is_ffi_ptr() {
                                self.err(args[0].span, "E202_TYPE_MISMATCH", format!("ptr_is_null expects pointer type, got {}", t.display()));
                            }
                        }
                        return Some(Type::Bool);
                    }
                    "ptr_addr" => {
                        if args.len() != 1 {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "ptr_addr(p) takes 1 argument".to_string());
                        } else if let Some(t) = self.check_expr(&args[0], None) {
                            if !t.is_ffi_ptr() {
                                self.err(args[0].span, "E202_TYPE_MISMATCH", format!("ptr_addr expects pointer type, got {}", t.display()));
                            }
                        }
                        return Some(Type::U64);
                    }
                    "cstr_from_str" => {
                        if args.len() != 1 {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "cstr_from_str(s) takes 1 argument".to_string());
                        } else if let Some(t) = self.check_expr(&args[0], Some(&Type::Str)) {
                            if t != Type::Str {
                                self.err(args[0].span, "E202_TYPE_MISMATCH", format!("cstr_from_str expects str, got {}", t.display()));
                            }
                        }
                        return Some(Type::CStr);
                    }
                    "str_from_cstr" => {
                        if args.len() != 1 {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "str_from_cstr(p) takes 1 argument".to_string());
                        } else if let Some(t) = self.check_expr(&args[0], Some(&Type::CStr)) {
                            if !t.is_ffi_ptr() {
                                self.err(args[0].span, "E202_TYPE_MISMATCH", format!("str_from_cstr expects c_str or pointer, got {}", t.display()));
                            }
                        }
                        return Some(Type::Str);
                    }
                    "cstr_len" => {
                        if args.len() != 1 {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "cstr_len(p) takes 1 argument".to_string());
                        } else if let Some(t) = self.check_expr(&args[0], Some(&Type::CStr)) {
                            if !t.is_ffi_ptr() {
                                self.err(args[0].span, "E202_TYPE_MISMATCH", format!("cstr_len expects c_str or pointer, got {}", t.display()));
                            }
                        }
                        return Some(Type::U64);
                    }
                    "ffi_errno" => {
                        if !args.is_empty() {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "ffi_errno() takes 0 arguments".to_string());
                        }
                        return Some(Type::I64);
                    }
                    "ffi_sizeof" | "ffi_alignof" => {
                        if args.len() != 1 {
                            self.err(expr.span, "E205_ARITY_MISMATCH", format!("{}(x) takes 1 argument", callee));
                        } else {
                            let _ = self.check_expr(&args[0], None);
                        }
                        return Some(Type::U64);
                    }
                    "addr_of" => {
                        if args.len() != 1 {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "addr_of(x) takes 1 argument".to_string());
                            return Some(Type::Ptr);
                        }
                        let inner = self.check_expr(&args[0], None).unwrap_or(Type::CVoid);
                        return Some(Type::PtrT(Box::new(inner)));
                    }
                    "mut_addr_of" => {
                        if args.len() != 1 {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "mut_addr_of(x) takes 1 argument".to_string());
                            return Some(Type::Ptr);
                        }
                        let inner = self.check_expr(&args[0], None).unwrap_or(Type::CVoid);
                        return Some(Type::MutPtrT(Box::new(inner)));
                    }
                    _ => {}
                }

                let Some(sig) = self.fns.get(callee).cloned() else {
                    self.err(
                        expr.span,
                        "E201_UNKNOWN_SYMBOL",
                        format!("unknown function '{}'", callee),
                    );
                    for a in args {
                        let _ = self.check_expr(a, None);
                    }
                    return None;
                };

                let pg_builtin = crate::pg::BUILTINS.contains(&callee.as_str())
                    && !self.type_info.pg_shadowed.contains(callee);
                if pg_builtin {
                    match self.type_info.pg_taken_type {
                        Some(name) => self.err(
                            expr.span,
                            "E202_TYPE_MISMATCH",
                            format!("'{name}' is a built-in type used by '{callee}'; rename the program's type"),
                        ),
                        None => self.type_info.uses_pg = true,
                    }
                }

                let is_var = self.variadic_fns.contains(callee);
                let arity_bad = if is_var { args.len() < sig.params.len() } else { args.len() != sig.params.len() };
                if arity_bad {
                    self.err(
                        expr.span,
                        "E205_ARITY_MISMATCH",
                        format!(
                            "function '{}' expects {} arg(s), got {}",
                            callee,
                            sig.params.len(),
                            args.len()
                        ),
                    );
                } else {
                    if is_var && args.len() > sig.params.len() {
                        for extra_arg in &args[sig.params.len()..] {
                            let _ = self.check_expr(extra_arg, None);
                        }
                    }
                    for (i, (arg, exp)) in args.iter().zip(sig.params.iter()).enumerate() {
                        if let Some(actual) = self.check_expr(arg, Some(exp)) {
                            // A query parameter may be trusted or untrusted text.
                            if pg_builtin && callee == "pg_text" && actual == Type::Str {
                                continue;
                            }
                            if matches!(actual, Type::Secret(_)) && !matches!(exp, Type::Secret(_)) {
                                let is_leak_sink = matches!(
                                    callee.as_str(),
                                    "print"
                                        | "print_i64"
                                        | "print_u8"
                                        | "print_u32"
                                        | "print_u64"
                                        | "print_f64"
                                        | "print_bool"
                                        | "str_concat"
                                        | "fs_read"
                                        | "fs_write"
                                        | "fs_append"
                                        | "fs_write_atomic"
                                        | "http_get"
                                        | "http_post"
                                        | "pg_query"
                                        | "pg_pool"
                                        | "pg_exec"
                                        | "pg_text"
                                        | "redis_cmd"
                                        | "http_live_request"
                                        | "http_live_post_json"
                                        | "http_server_respond"
                                        | "proc_run"
                                        | "proc_status"
                                        | "env_get"
                                        | "i64_to_str"
                                        | "f64_to_str"
                                );
                                if is_leak_sink {
                                    self.err_patch(
                                        arg.span,
                                        "E216_SECRET_LEAK",
                                        format!(
                                            "cannot pass secret value of type {} to '{}' (potential secret leak)",
                                            actual.display(),
                                            callee
                                        ),
                                        "explicitly call declassify(...) only if revealing this secret is intended",
                                    );
                                } else {
                                    self.err_patch(
                                        arg.span,
                                        "E220_MISSING_DECLASSIFY",
                                        format!(
                                            "arg {} of '{}': cannot pass {} where {} is expected without explicit declassify(...)",
                                            i + 1,
                                            callee,
                                            actual.display(),
                                            exp.display()
                                        ),
                                        "wrap the argument in declassify(...) or change the parameter type to secret[...]",
                                    );
                                }
                            } else if matches!(actual, Type::Untrusted(_)) && !matches!(exp, Type::Untrusted(_)) {
                                let is_priv_sink = matches!(
                                    callee.as_str(),
                                    "proc_run"
                                        | "proc_status"
                                        | "fs_read"
                                        | "fs_write"
                                        | "fs_remove"
                                        | "fs_mkdir"
                                        | "fs_append"
                                        | "fs_rename"
                                        | "fs_sync"
                                        | "fs_write_atomic"
                                        | "fs_list_dir"
                                        | "http_get"
                                        | "http_post"
                                        | "pg_query"
                                        | "pg_pool"
                                        | "pg_exec"
                                        | "redis_cmd"
                                        | "http_live_request"
                                        | "http_live_post_json"
                                );
                                if is_priv_sink {
                                    self.err_patch(
                                        arg.span,
                                        "E223_UNTRUSTED_SINK",
                                        format!(
                                            "cannot pass untrusted value of type {} to privileged sink '{}' without validation",
                                            actual.display(),
                                            callee
                                        ),
                                        "validate the input with a contracted helper and unwrap via trust(...)",
                                    );
                                } else {
                                    self.err_patch(
                                        arg.span,
                                        "E223_UNTRUSTED_SINK",
                                        format!(
                                            "arg {} of '{}': cannot pass {} where {} is expected without validation",
                                            i + 1,
                                            callee,
                                            actual.display(),
                                            exp.display()
                                        ),
                                        "validate the value and unwrap via trust(...)",
                                    );
                                }
                            } else if matches!(actual, Type::Uncertain(_)) && !matches!(exp, Type::Uncertain(_)) {
                                self.err_patch(
                                    arg.span,
                                    "E248_UNCERTAIN_UNHANDLED",
                                    format!(
                                        "arg {} of '{}': cannot pass probabilistic {} where deterministic {} is expected",
                                        i + 1,
                                        callee,
                                        actual.display(),
                                        exp.display()
                                    ),
                                    "unwrap via settle(val, min_confidence) and match on Some(...)/None",
                                );
                            } else if !self.can_assign(exp, &actual) {
                                self.err(
                                    arg.span,
                                    "E202_TYPE_MISMATCH",
                                    format!(
                                        "arg {} of '{}': expected {}, got {}",
                                        i + 1,
                                        callee,
                                        exp.display(),
                                        actual.display()
                                    ),
                                );
                            }
                        }
                    }
                }

                if !self.mocked_ops.contains(callee.as_str()) {
                for req in &sig.uses {
                    let is_scoped_builtin = matches!(
                        callee.as_str(),
                        "http_get"
                            | "http_post"
                            | "fs_read"
                            | "fs_write"
                            | "fs_exists"
                            | "fs_remove"
                            | "fs_mkdir"
                            | "fs_append"
                            | "fs_rename"
                            | "fs_sync"
                            | "fs_write_atomic"
                            | "fs_list_dir"
                            | "proc_run"
                            | "proc_status"
                            | "env_get"
                            | "ai_infer"
                            | "ai_infer_retry"
                            | "ai_embed"
                    );
                    let raw_lit = args.first().and_then(|a| match &a.kind {
                        ExprKind::Str(s) => Some(s.as_str()),
                        ExprKind::Call { callee: c, args: ca } if c == "trust" => {
                            ca.first().and_then(|inner| match &inner.kind {
                                ExprKind::Str(s) => Some(s.as_str()),
                                _ => None,
                            })
                        }
                        _ => None,
                    });
                    let (req_base, _) = split_cap(req);
                    let is_https_call = matches!(callee.as_str(), "http_get" | "http_post")
                        && raw_lit.map(|s| s.starts_with("https://")).unwrap_or(false);
                    let matches_base = |c: &str| {
                        let (b, _) = split_cap(c);
                        b == req_base || (is_https_call && req_base == "Net.Http" && b == "Net.Https")
                    };

                    if is_scoped_builtin {
                        let has_unscoped = self
                            .allowed_caps
                            .iter()
                            .any(|c| matches_base(c) && split_cap(c).1.is_none());
                        if !has_unscoped {
                            let scoped_patterns: Vec<&str> = self
                                .allowed_caps
                                .iter()
                                .filter(|c| matches_base(c))
                                .filter_map(|c| split_cap(c).1)
                                .collect();
                            if scoped_patterns.is_empty() {
                                self.err_patch(
                                    expr.span,
                                    "E204_MISSING_CAPABILITY",
                                    format!("call to '{}' requires capability '{}'", callee, req),
                                    format!("add '{}' to caller signature: uses [{}]", req, req),
                                );
                            } else {
                                let target_val = raw_lit.map(|s| {
                                    if matches!(callee.as_str(), "http_get" | "http_post") {
                                        extract_url_host(s)
                                    } else {
                                        s
                                    }
                                });
                                let ok = target_val
                                    .map(|t| scoped_patterns.iter().any(|p| scope_matches(p, t)))
                                    .unwrap_or(false);
                                if !ok {
                                    let detail = match target_val {
                                        Some(t) => format!(
                                            "call to '{}' target '{}' exceeds declared '{}' scope ({})",
                                            callee,
                                            t,
                                            req_base,
                                            scoped_patterns.join(", ")
                                        ),
                                        None => format!(
                                            "call to '{}' with dynamic target cannot be statically verified against '{}' scope ({})",
                                            callee,
                                            req_base,
                                            scoped_patterns.join(", ")
                                        ),
                                    };
                                    self.err_patch(
                                        expr.span,
                                        "E221_CAPABILITY_SCOPE_EXCEEDED",
                                        detail,
                                        format!("widen '{}' scope in uses [...] or use a matching literal target", req_base),
                                    );
                                }
                            }
                        }
                    } else if !self.allowed_caps.iter().any(|a| cap_satisfies(a, req)) {
                        let same_base = self
                            .allowed_caps
                            .iter()
                            .any(|a| split_cap(a).0 == req_base);
                        if same_base {
                            self.err_patch(
                                expr.span,
                                "E221_CAPABILITY_SCOPE_EXCEEDED",
                                format!(
                                    "call to '{}' requires '{}' which exceeds caller's '{}' scope",
                                    callee, req, req_base
                                ),
                                format!("widen caller uses [...] to include '{}'", req),
                            );
                        } else {
                            self.err_patch(
                                expr.span,
                                "E204_MISSING_CAPABILITY",
                                format!("call to '{}' requires capability '{}'", callee, req),
                                format!("add '{}' to caller signature: uses [{}]", req, req),
                            );
                        }
                    }
                }
                }

                if callee == "hwkey_export" {
                    self.err_patch(
                        expr.span,
                        "E244_HWKEY_EXPORT_FORBIDDEN",
                        "exporting private key material from a Crypto.HardwareKey handle is forbidden",
                        "use hwkey_sign(handle, msg) or hwkey_pubkey(handle) instead",
                    );
                }
                if callee == "hwkey_open" && args.len() == 1 {
                    if let ExprKind::Call { callee: inner_callee, .. } = &args[0].kind {
                        if inner_callee == "env_get" {
                            self.err_patch(
                                args[0].span,
                                "E246_HWKEY_RAW_ENV_ORIGIN",
                                "raw env_get(...) value cannot be used directly as a hardware key origin",
                                "pass a constant key identifier or validated keystore label",
                            );
                        }
                    }
                }
                if let Some(contract) = self.fn_contracts.get(callee) {
                    if !contract.pre.is_empty() && args.len() == contract.param_names.len() {
                        let mut arg_env: HashMap<String, Interval> = HashMap::new();
                        for (pname, arg) in contract.param_names.iter().zip(args.iter()) {
                            if let Some(iv) = self.eval_interval(arg) {
                                arg_env.insert(pname.clone(), iv);
                            }
                        }
                        for pre_expr in &contract.pre {
                            if self.eval_bool_with_env(pre_expr, &arg_env) == Some(false) {
                                self.err_patch(
                                    expr.span,
                                    "E234_PRECONDITION_VIOLATED",
                                    format!("call to '{}' statically violates pre-contract", callee),
                                    "pass arguments that satisfy the callee's pre-contract",
                                );
                                break;
                            }
                        }
                    }
                }

                // Capability Ratchet: after invoking AI.Infer in a function, high-impact
                // mutation sinks (proc_run, proc_status, fs_write, fs_remove) require
                // explicit Human.Approve in the function's capability set.
                if matches!(callee.as_str(), "ai_infer" | "ai_infer_retry") {
                    self.ai_ratchet_latched = true;
                } else if self.ai_ratchet_latched
                    && matches!(callee.as_str(), "proc_run" | "proc_status" | "fs_write" | "fs_remove" | "fs_mkdir" | "fs_append" | "fs_rename" | "fs_sync" | "fs_write_atomic")
                    && !self.allowed_caps.iter().any(|c| split_cap(c).0 == "Human.Approve")
                {
                    self.err_patch(
                        expr.span,
                        "E247_CAPABILITY_RATCHET",
                        format!(
                            "capability ratchet: '{}' cannot be invoked after AI.Infer in the same function without 'Human.Approve'",
                            callee
                        ),
                        "add 'Human.Approve' to uses [...] and gate the mutation with human_approve(...), or isolate the side effect in a pure/approved boundary",
                    );
                }

                Some(sig.ret)
            }
            ExprKind::StructLit { name, fields, .. } => {
                if self.opaque_types.contains(name) {
                    self.err(
                        expr.span,
                        "E264_OPAQUE_BY_VALUE",
                        format!("cannot construct opaque type '{}' directly; obtain via Ptr[{}] or MutPtr[{}]", name, name, name),
                    );
                    return None;
                }
                let Some(sdecl) = self.structs.get(name).copied() else {
                    self.err(
                        expr.span,
                        "E201_UNKNOWN_SYMBOL",
                        format!("unknown struct '{}'", name),
                    );
                    return None;
                };
                let mut seen = HashSet::new();
                for (fname, fexpr) in fields {
                    seen.insert(fname.as_str());
                    if let Some(fdecl) = sdecl.fields.iter().find(|f| f.name == *fname) {
                        if let Some(actual) = self.check_expr(fexpr, Some(&fdecl.ty)) {
                            if !self.can_assign(&fdecl.ty, &actual) {
                                self.err(
                                    fexpr.span,
                                    "E202_TYPE_MISMATCH",
                                    format!(
                                        "field '{}.{}' expects {}, got {}",
                                        name,
                                        fname,
                                        fdecl.ty.display(),
                                        actual.display()
                                    ),
                                );
                            }
                        }
                    } else {
                        self.err(
                            fexpr.span,
                            "E201_UNKNOWN_SYMBOL",
                            format!("struct '{}' has no field '{}'", name, fname),
                        );
                    }
                }
                for fdecl in &sdecl.fields {
                    if !seen.contains(fdecl.name.as_str()) {
                        self.err(
                            expr.span,
                            "E202_TYPE_MISMATCH",
                            format!("missing field '{}' in struct '{}'", fdecl.name, name),
                        );
                    }
                }
                Some(Type::Named(name.clone()))
            }
            ExprKind::EnumLit {
                enum_name,
                variant,
                payload,
                ..
            } => {
                let Some(edecl) = self.enums.get(enum_name).copied() else {
                    self.err(
                        expr.span,
                        "E201_UNKNOWN_SYMBOL",
                        format!("unknown enum '{}'", enum_name),
                    );
                    return None;
                };
                let Some(vdecl) = edecl.variants.iter().find(|v| v.name == *variant) else {
                    self.err(
                        expr.span,
                        "E201_UNKNOWN_SYMBOL",
                        format!("enum '{}' has no variant '{}'", enum_name, variant),
                    );
                    return None;
                };
                match (&vdecl.payload, payload) {
                    (Some(exp), Some(pexpr)) => {
                        if let Some(actual) = self.check_expr(pexpr, Some(exp)) {
                            if actual != *exp {
                                self.err(
                                    pexpr.span,
                                    "E202_TYPE_MISMATCH",
                                    format!(
                                        "variant '{}.{}' expects {}, got {}",
                                        enum_name,
                                        variant,
                                        exp.display(),
                                        actual.display()
                                    ),
                                );
                            }
                        }
                    }
                    (Some(exp), None) => {
                        self.err(
                            expr.span,
                            "E205_ARITY_MISMATCH",
                            format!(
                                "variant '{}.{}' requires payload of type {}",
                                enum_name,
                                variant,
                                exp.display()
                            ),
                        );
                    }
                    (None, Some(_)) => {
                        self.err(
                            expr.span,
                            "E205_ARITY_MISMATCH",
                            format!("variant '{}.{}' takes no payload", enum_name, variant),
                        );
                    }
                    (None, None) => {}
                }
                Some(Type::Named(enum_name.clone()))
            }
            ExprKind::FieldAccess { object, field } => {
                // Allow non-consuming reads of Copy/primitive fields on live linear bindings
                // (e.g., `conn.handle` where `handle: i64`), while still rejecting reads after
                // the binding has been moved and still consuming the binding on non-Copy fields.
                if let ExprKind::Ident(name) = &object.kind {
                    if let Some(info) = self.lookup_var(name) {
                        if self.is_linear_type(&info.ty) {
                            if let Type::Named(sname) = &info.ty {
                                let copy_field_ty = self
                                    .structs
                                    .get(sname)
                                    .copied()
                                    .and_then(|sdecl| sdecl.fields.iter().find(|f| f.name == *field))
                                    .filter(|fdecl| is_copy_type(&fdecl.ty))
                                    .map(|fdecl| fdecl.ty.clone());
                                if let Some(field_ty) = copy_field_ty {
                                    self.type_info
                                        .expr_types
                                        .insert(object.span, info.ty.clone());
                                    if info.moved {
                                        self.err(
                                            object.span,
                                            "E219_USE_AFTER_MOVE",
                                            format!(
                                                "linear value '{}' was already consumed (use-once violation)",
                                                name
                                            ),
                                        );
                                    }
                                    return Some(field_ty);
                                }
                            }
                        }
                    }
                }
                let obj_ty = self.check_expr(object, None)?;
                let Type::Named(sname) = obj_ty else {
                    self.err(
                        expr.span,
                        "E202_TYPE_MISMATCH",
                        format!(
                            "cannot access field '{}' on non-struct type {}",
                            field,
                            obj_ty.display()
                        ),
                    );
                    return None;
                };
                let Some(sdecl) = self.structs.get(&sname).copied() else {
                    self.err(
                        expr.span,
                        "E202_TYPE_MISMATCH",
                        format!("type '{}' is not a struct", sname),
                    );
                    return None;
                };
                if let Some(fdecl) = sdecl.fields.iter().find(|f| f.name == *field) {
                    Some(fdecl.ty.clone())
                } else {
                    self.err(
                        expr.span,
                        "E201_UNKNOWN_SYMBOL",
                        format!("struct '{}' has no field '{}'", sname, field),
                    );
                    None
                }
            }
            ExprKind::MethodCall {
                receiver,
                method,
                args,
            } => {
                let recv_ty = self.check_expr(receiver, None)?;
                match (&recv_ty, method.as_str()) {
                    (Type::Bytes(_), "len") => {
                        if !args.is_empty() {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "bytes.len() takes 0 arguments",
                            );
                        }
                        Some(Type::I64)
                    }
                    (Type::Bytes(_), "get") => {
                        if args.len() != 1 {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "bytes.get(index) expects 1 argument",
                            );
                        } else if let Some(it) = self.check_expr(&args[0], Some(&Type::I64)) {
                            if it != Type::I64 {
                                self.err(
                                    args[0].span,
                                    "E202_TYPE_MISMATCH",
                                    format!("bytes.get() index must be i64, got {}", it.display()),
                                );
                            }
                        }
                        Some(Type::U8)
                    }
                    (Type::Bytes(_), "set") => {
                        if let ExprKind::Ident(bname) = &receiver.kind {
                            if let Some(info) = self.lookup_var(bname) {
                                if !info.mutable {
                                    self.err_patch(
                                        expr.span,
                                        "E203_IMMUTABLE_ASSIGN",
                                        format!("cannot call set() on immutable bytes '{}'", bname),
                                        format!("declare with 'let mut {} = ...'", bname),
                                    );
                                }
                            }
                        } else {
                            self.err(
                                receiver.span,
                                "E203_IMMUTABLE_ASSIGN",
                                "bytes.set() requires a mutable variable",
                            );
                        }
                        if args.len() != 2 {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "bytes.set(index, value) expects 2 arguments",
                            );
                        } else {
                            if let Some(it) = self.check_expr(&args[0], Some(&Type::I64)) {
                                if it != Type::I64 {
                                    self.err(
                                        args[0].span,
                                        "E202_TYPE_MISMATCH",
                                        format!("bytes.set() index must be i64, got {}", it.display()),
                                    );
                                }
                            }
                            if let Some(vt) = self.check_expr(&args[1], Some(&Type::U8)) {
                                if vt != Type::U8 {
                                    self.err(
                                        args[1].span,
                                        "E202_TYPE_MISMATCH",
                                        format!("bytes.set() value must be u8, got {}", vt.display()),
                                    );
                                }
                            }
                        }
                        Some(Type::Unit)
                    }
                    (Type::Str, "len") => {
                        if !args.is_empty() {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "str.len() takes 0 arguments",
                            );
                        }
                        Some(Type::I64)
                    }
                    (Type::Vec(_), "len") => {
                        if !args.is_empty() {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "vec.len() takes 0 arguments",
                            );
                        }
                        Some(Type::I64)
                    }
                    (Type::Vec(elem), "push") => {
                        self.check_recursive_receiver(receiver, &recv_ty, "push");
                        if let ExprKind::Ident(vname) = &receiver.kind {
                            if let Some(info) = self.lookup_var(vname) {
                                if !info.mutable {
                                    self.err_patch(
                                        expr.span,
                                        "E203_IMMUTABLE_ASSIGN",
                                        format!("cannot call push() on immutable vec '{}'", vname),
                                        format!("declare with 'let mut {} = ...'", vname),
                                    );
                                }
                            }
                        }
                        if args.len() != 1 {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "vec.push(x) expects 1 argument",
                            );
                        } else if let Some(at) = self.check_expr(&args[0], Some(elem)) {
                            if !self.can_assign(elem, &at) {
                                self.err(
                                    args[0].span,
                                    "E202_TYPE_MISMATCH",
                                    format!(
                                        "vec.push() expects {}, got {}",
                                        elem.display(),
                                        at.display()
                                    ),
                                );
                            }
                        }
                        Some(Type::Unit)
                    }
                    (Type::Vec(elem), "pop") => {
                        self.check_recursive_receiver(receiver, &recv_ty, "pop");
                        if let ExprKind::Ident(vname) = &receiver.kind {
                            if let Some(info) = self.lookup_var(vname) {
                                if !info.mutable {
                                    self.err_patch(
                                        expr.span,
                                        "E203_IMMUTABLE_ASSIGN",
                                        format!("cannot call pop() on immutable vec '{}'", vname),
                                        format!("declare with 'let mut {} = ...'", vname),
                                    );
                                }
                            }
                        }
                        if !args.is_empty() {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "vec.pop() takes 0 arguments",
                            );
                        }
                        Some(Type::Opt(elem.clone()))
                    }
                    (Type::Vec(_), "swap") if !self.has_user_method(&recv_ty, "swap") => {
                        self.check_place(receiver, "call swap() on");
                        if args.len() != 2 {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "vec.swap(i, j) expects 2 arguments",
                            );
                        }
                        for a in args {
                            match self.check_expr(a, Some(&Type::I64)) {
                                Some(Type::I64) | None => {}
                                Some(t @ Type::Secret(_)) => self.err_patch(
                                    a.span,
                                    "E217_SECRET_IN_CONTROL_FLOW",
                                    format!("secret value of type {} cannot be used as an index (cache timing side-channel)", t.display()),
                                    "avoid secret-dependent indexing or explicitly call declassify(...)",
                                ),
                                Some(t) => self.err(
                                    a.span,
                                    "E202_TYPE_MISMATCH",
                                    format!("vec.swap() index must be i64, got {}", t.display()),
                                ),
                            }
                        }
                        Some(Type::Unit)
                    }
                    (Type::Vec(elem), "sort") if !self.has_user_method(&recv_ty, "sort") => {
                        self.check_place(receiver, "call sort() on");
                        if !args.is_empty() {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "vec.sort() takes 0 arguments",
                            );
                        }
                        if matches!(**elem, Type::Secret(_)) {
                            self.err(
                                expr.span,
                                "E217_SECRET_IN_CONTROL_FLOW",
                                format!("cannot sort {}: comparisons would leak secret values through timing", recv_ty.display()),
                            );
                        } else if !elem.is_sortable() {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "vec.sort() needs elements of type i64, u8, u32, u64, f32, f64 or str, got {}",
                                    elem.display()
                                ),
                            );
                        }
                        Some(Type::Unit)
                    }
                    (Type::Vec(elem), "sort_by") if !self.has_user_method(&recv_ty, "sort_by") => {
                        self.check_place(receiver, "call sort_by() on");
                        if args.len() != 1 {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "vec.sort_by(before) expects 1 argument",
                            );
                            for a in args {
                                let _ = self.check_expr(a, None);
                            }
                            return Some(Type::Unit);
                        }
                        if self.is_linear_type(elem) {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "vec.sort_by() passes elements to the comparator by copy, which linear {} does not allow",
                                    elem.display()
                                ),
                            );
                        }
                        self.check_comparator(elem, &args[0]);
                        Some(Type::Unit)
                    }
                    (Type::Vec(elem), "insert") if !self.has_user_method(&recv_ty, "insert") => {
                        self.check_place(receiver, "call insert() on");
                        if args.len() != 2 {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "vec.insert(i, x) expects 2 arguments",
                            );
                            for a in args {
                                let _ = self.check_expr(a, None);
                            }
                            return Some(Type::Unit);
                        }
                        self.check_position(&args[0]);
                        if let Some(at) = self.check_expr(&args[1], Some(elem)) {
                            let boxes_into_dyn =
                                matches!(**elem, Type::DynTrait(_)) && at != **elem;
                            if boxes_into_dyn || !self.can_assign(elem, &at) {
                                self.err(
                                    args[1].span,
                                    "E202_TYPE_MISMATCH",
                                    format!(
                                        "vec.insert() expects {}, got {}",
                                        elem.display(),
                                        at.display()
                                    ),
                                );
                            }
                        }
                        Some(Type::Unit)
                    }
                    (Type::Vec(elem), "remove") if !self.has_user_method(&recv_ty, "remove") => {
                        self.check_place(receiver, "call remove() on");
                        if args.len() != 1 {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "vec.remove(i) expects 1 argument",
                            );
                        }
                        for a in args {
                            self.check_position(a);
                        }
                        Some((**elem).clone())
                    }
                    (Type::Vec(elem), SLICE_METHOD) => {
                        for a in args {
                            self.check_position(a);
                        }
                        if self.is_linear_type(elem) {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "a slice copies its elements, which linear {} does not allow",
                                    elem.display()
                                ),
                            );
                        }
                        Some(recv_ty.clone())
                    }
                    (_, SLICE_METHOD) => {
                        for a in args {
                            self.check_position(a);
                        }
                        self.err(
                            expr.span,
                            "E202_TYPE_MISMATCH",
                            format!("only a vec can be sliced, got {}", recv_ty.display()),
                        );
                        None
                    }
                    (Type::Map(_, _), "len") => {
                        if !args.is_empty() {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "map.len() takes 0 arguments");
                        }
                        Some(Type::I64)
                    }
                    (Type::Map(kt, vt), "set") => {
                        self.check_recursive_receiver(receiver, &recv_ty, "set");
                        if let ExprKind::Ident(mname) = &receiver.kind {
                            if let Some(info) = self.lookup_var(mname) {
                                if !info.mutable {
                                    self.err_patch(
                                        expr.span,
                                        "E203_IMMUTABLE_ASSIGN",
                                        format!("cannot call set() on immutable map '{}'", mname),
                                        format!("declare with 'let mut {} = ...'", mname),
                                    );
                                }
                            }
                        }
                        if args.len() != 2 {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "map.set(k, v) expects 2 arguments");
                        } else {
                            if let Some(ak) = self.check_expr(&args[0], Some(kt)) {
                                if ak != **kt {
                                    self.err(args[0].span, "E202_TYPE_MISMATCH", format!("map.set() key expects {}, got {}", kt.display(), ak.display()));
                                }
                            }
                            if let Some(av) = self.check_expr(&args[1], Some(vt)) {
                                if av != **vt {
                                    self.err(args[1].span, "E202_TYPE_MISMATCH", format!("map.set() value expects {}, got {}", vt.display(), av.display()));
                                }
                            }
                        }
                        Some(Type::Unit)
                    }
                    (Type::Map(kt, vt), "get") => {
                        if args.len() != 1 {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "map.get(k) expects 1 argument");
                        } else if let Some(ak) = self.check_expr(&args[0], Some(kt)) {
                            if ak != **kt {
                                self.err(args[0].span, "E202_TYPE_MISMATCH", format!("map.get() key expects {}, got {}", kt.display(), ak.display()));
                            }
                        }
                        Some(Type::Opt(vt.clone()))
                    }
                    (Type::Map(kt, _), "has") => {
                        if args.len() != 1 {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "map.has(k) expects 1 argument");
                        } else if let Some(ak) = self.check_expr(&args[0], Some(kt)) {
                            if ak != **kt {
                                self.err(args[0].span, "E202_TYPE_MISMATCH", format!("map.has() key expects {}, got {}", kt.display(), ak.display()));
                            }
                        }
                        Some(Type::Bool)
                    }
                    (Type::Map(kt, vt), "remove") => {
                        self.check_recursive_receiver(receiver, &recv_ty, "remove");
                        if let ExprKind::Ident(mname) = &receiver.kind {
                            if let Some(info) = self.lookup_var(mname) {
                                if !info.mutable {
                                    self.err_patch(
                                        expr.span,
                                        "E203_IMMUTABLE_ASSIGN",
                                        format!("cannot call remove() on immutable map '{}'", mname),
                                        format!("declare with 'let mut {} = ...'", mname),
                                    );
                                }
                            }
                        }
                        if args.len() != 1 {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "map.remove(k) expects 1 argument");
                        } else if let Some(ak) = self.check_expr(&args[0], Some(kt)) {
                            if ak != **kt {
                                self.err(args[0].span, "E202_TYPE_MISMATCH", format!("map.remove() key expects {}, got {}", kt.display(), ak.display()));
                            }
                        }
                        Some(Type::Opt(vt.clone()))
                    }
                    (Type::Vec(elem), "get") => {
                        if args.len() != 1 {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "vec.get(index) expects 1 argument",
                            );
                        } else if let Some(it) = self.check_expr(&args[0], Some(&Type::I64)) {
                            if it != Type::I64 {
                                self.err(
                                    args[0].span,
                                    "E202_TYPE_MISMATCH",
                                    format!("vec.get() index must be i64, got {}", it.display()),
                                );
                            }
                        }
                        Some(Type::Opt(elem.clone()))
                    }
                    (Type::Opt(_), "is_some") => {
                        if !args.is_empty() {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "opt.is_some() takes 0 arguments",
                            );
                        }
                        Some(Type::Bool)
                    }
                    (Type::Opt(_), "is_none") => {
                        if !args.is_empty() {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "opt.is_none() takes 0 arguments",
                            );
                        }
                        Some(Type::Bool)
                    }
                    (Type::Opt(elem), "unwrap_or") => {
                        if args.len() != 1 {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "opt.unwrap_or(default) expects 1 argument",
                            );
                        } else if let Some(at) = self.check_expr(&args[0], Some(elem)) {
                            if at != **elem {
                                self.err(
                                    args[0].span,
                                    "E202_TYPE_MISMATCH",
                                    format!(
                                        "opt.unwrap_or() default must be {}, got {}",
                                        elem.display(),
                                        at.display()
                                    ),
                                );
                            }
                        }
                        Some((**elem).clone())
                    }
                    (Type::Opt(elem), "map") => {
                        if args.len() != 1 {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "opt.map(f) expects 1 argument",
                            );
                            return None;
                        }
                        let hint = Type::Fn(vec![(**elem).clone()], Box::new(Type::infer()), Vec::new());
                        let fn_ty = self.check_expr(&args[0], Some(&hint))?;
                        match fn_ty {
                            Type::Fn(params, ret, _) => {
                                if params.len() != 1 {
                                    self.err(
                                        args[0].span,
                                        "E205_ARITY_MISMATCH",
                                        format!("opt.map(f) expects a 1-arg function, got {}", params.len()),
                                    );
                                    return None;
                                }
                                if params[0] != **elem {
                                    self.err(
                                        args[0].span,
                                        "E202_TYPE_MISMATCH",
                                        format!(
                                            "opt.map(f) callback parameter must be {}, got {}",
                                            elem.display(),
                                            params[0].display()
                                        ),
                                    );
                                    return None;
                                }
                                Some(Type::Opt(ret))
                            }
                            other => {
                                self.err(
                                    args[0].span,
                                    "E202_TYPE_MISMATCH",
                                    format!("opt.map(f) expects a function, got {}", other.display()),
                                );
                                None
                            }
                        }
                    }
                    (Type::Opt(elem), "and_then") => {
                        if args.len() != 1 {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "opt.and_then(f) expects 1 argument",
                            );
                            return None;
                        }
                        let hint = Type::Fn(vec![(**elem).clone()], Box::new(Type::infer()), Vec::new());
                        let fn_ty = self.check_expr(&args[0], Some(&hint))?;
                        match fn_ty {
                            Type::Fn(params, ret, _) => {
                                if params.len() != 1 {
                                    self.err(
                                        args[0].span,
                                        "E205_ARITY_MISMATCH",
                                        format!("opt.and_then(f) expects a 1-arg function, got {}", params.len()),
                                    );
                                    return None;
                                }
                                if params[0] != **elem {
                                    self.err(
                                        args[0].span,
                                        "E202_TYPE_MISMATCH",
                                        format!(
                                            "opt.and_then(f) callback parameter must be {}, got {}",
                                            elem.display(),
                                            params[0].display()
                                        ),
                                    );
                                    return None;
                                }
                                match *ret {
                                    Type::Opt(u) => Some(Type::Opt(u)),
                                    other => {
                                        self.err(
                                            args[0].span,
                                            "E202_TYPE_MISMATCH",
                                            format!(
                                                "opt.and_then(f) callback must return opt[_], got {}",
                                                other.display()
                                            ),
                                        );
                                        None
                                    }
                                }
                            }
                            other => {
                                self.err(
                                    args[0].span,
                                    "E202_TYPE_MISMATCH",
                                    format!("opt.and_then(f) expects a function, got {}", other.display()),
                                );
                                None
                            }
                        }
                    }
                    (Type::Opt(elem), "ok_or") => {
                        if args.len() != 1 {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "opt.ok_or(err) expects 1 argument",
                            );
                            return None;
                        }
                        let err_ty = self.check_expr(&args[0], None)?;
                        Some(Type::Res(elem.clone(), Box::new(err_ty)))
                    }
                    (Type::Vec(_), "is_empty") => {
                        if !args.is_empty() {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "vec.is_empty() takes 0 arguments");
                        }
                        Some(Type::Bool)
                    }
                    (Type::Vec(elem), "first") | (Type::Vec(elem), "last") => {
                        if !args.is_empty() {
                            self.err(expr.span, "E205_ARITY_MISMATCH", format!("vec.{}() takes 0 arguments", method));
                        }
                        Some(Type::Opt(elem.clone()))
                    }
                    // --- Wave 13 Track 3: Higher-Order & Closures ---
                    (Type::Vec(elem), "map")
                    | (Type::Vec(elem), "filter")
                    | (Type::Vec(elem), "fold")
                    | (Type::Vec(elem), "any")
                    | (Type::Vec(elem), "all")
                    | (Type::Vec(elem), "find")
                    | (Type::Vec(elem), "count")
                    | (Type::Vec(elem), "flat_map") => {
                        self.check_vec_hof_method(expr.span, elem, method, args)
                    }
                    // --- Wave 15 Track 3: Zero-Allocation Lazy Iterator Fusion ---
                    (Type::Vec(elem), "iter") => {
                        if !args.is_empty() {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "vec.iter() takes 0 arguments");
                        }
                        Some(Type::Iter(elem.clone()))
                    }
                    (Type::Iter(elem), "filter")
                    | (Type::Iter(elem), "map")
                    | (Type::Iter(elem), "take")
                    | (Type::Iter(elem), "skip")
                    | (Type::Iter(elem), "collect")
                    | (Type::Iter(elem), "fold")
                    | (Type::Iter(elem), "sum")
                    | (Type::Iter(elem), "count")
                    | (Type::Iter(elem), "any")
                    | (Type::Iter(elem), "all")
                    | (Type::Iter(elem), "find") => {
                        self.check_iter_method(expr.span, elem, method, args)
                    }
                    (Type::Map(_, _), "is_empty") => {
                        if !args.is_empty() {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "map.is_empty() takes 0 arguments");
                        }
                        Some(Type::Bool)
                    }
                    (Type::Str, "is_empty") => {
                        if !args.is_empty() {
                            self.err(expr.span, "E205_ARITY_MISMATCH", "str.is_empty() takes 0 arguments");
                        }
                        Some(Type::Bool)
                    }
                    (Type::Str, "starts_with") | (Type::Str, "ends_with") | (Type::Str, "contains") => {
                        if args.len() != 1 {
                            self.err(expr.span, "E205_ARITY_MISMATCH", format!("str.{}(s) expects 1 argument", method));
                        } else if let Some(at) = self.check_expr(&args[0], Some(&Type::Str)) {
                            if at != Type::Str {
                                self.err(args[0].span, "E202_TYPE_MISMATCH", format!("str.{}() expects str, got {}", method, at.display()));
                            }
                        }
                        Some(Type::Bool)
                    }
                    (Type::Res(_, _), "is_ok") => {
                        if !args.is_empty() {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "res.is_ok() takes 0 arguments",
                            );
                        }
                        Some(Type::Bool)
                    }
                    (Type::Res(_, _), "is_err") => {
                        if !args.is_empty() {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "res.is_err() takes 0 arguments",
                            );
                        }
                        Some(Type::Bool)
                    }
                    (Type::Res(ok_ty, _), "unwrap_or") => {
                        if args.len() != 1 {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "res.unwrap_or(default) expects 1 argument",
                            );
                        } else if let Some(at) = self.check_expr(&args[0], Some(ok_ty)) {
                            if at != **ok_ty {
                                self.err(
                                    args[0].span,
                                    "E202_TYPE_MISMATCH",
                                    format!(
                                        "res.unwrap_or() default must be {}, got {}",
                                        ok_ty.display(),
                                        at.display()
                                    ),
                                );
                            }
                        }
                        Some((**ok_ty).clone())
                    }
                    (Type::Res(ok_ty, err_ty), "map") => {
                        if args.len() != 1 {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "res.map(f) expects 1 argument",
                            );
                            return None;
                        }
                        let hint = Type::Fn(vec![(**ok_ty).clone()], Box::new(Type::infer()), Vec::new());
                        let fn_ty = self.check_expr(&args[0], Some(&hint))?;
                        match fn_ty {
                            Type::Fn(params, ret, _) => {
                                if params.len() != 1 {
                                    self.err(
                                        args[0].span,
                                        "E205_ARITY_MISMATCH",
                                        format!("res.map(f) expects a 1-arg function, got {}", params.len()),
                                    );
                                    return None;
                                }
                                if params[0] != **ok_ty {
                                    self.err(
                                        args[0].span,
                                        "E202_TYPE_MISMATCH",
                                        format!(
                                            "res.map(f) callback parameter must be {}, got {}",
                                            ok_ty.display(),
                                            params[0].display()
                                        ),
                                    );
                                    return None;
                                }
                                Some(Type::Res(ret, err_ty.clone()))
                            }
                            other => {
                                self.err(
                                    args[0].span,
                                    "E202_TYPE_MISMATCH",
                                    format!("res.map(f) expects a function, got {}", other.display()),
                                );
                                None
                            }
                        }
                    }
                    (Type::Res(ok_ty, err_ty), "map_err") => {
                        if args.len() != 1 {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "res.map_err(f) expects 1 argument",
                            );
                            return None;
                        }
                        let hint = Type::Fn(vec![(**err_ty).clone()], Box::new(Type::infer()), Vec::new());
                        let fn_ty = self.check_expr(&args[0], Some(&hint))?;
                        match fn_ty {
                            Type::Fn(params, ret, _) => {
                                if params.len() != 1 {
                                    self.err(
                                        args[0].span,
                                        "E205_ARITY_MISMATCH",
                                        format!("res.map_err(f) expects a 1-arg function, got {}", params.len()),
                                    );
                                    return None;
                                }
                                if params[0] != **err_ty {
                                    self.err(
                                        args[0].span,
                                        "E202_TYPE_MISMATCH",
                                        format!(
                                            "res.map_err(f) callback parameter must be {}, got {}",
                                            err_ty.display(),
                                            params[0].display()
                                        ),
                                    );
                                    return None;
                                }
                                Some(Type::Res(ok_ty.clone(), ret))
                            }
                            other => {
                                self.err(
                                    args[0].span,
                                    "E202_TYPE_MISMATCH",
                                    format!("res.map_err(f) expects a function, got {}", other.display()),
                                );
                                None
                            }
                        }
                    }
                    (Type::Res(ok_ty, err_ty), "and_then") => {
                        if args.len() != 1 {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "res.and_then(f) expects 1 argument",
                            );
                            return None;
                        }
                        let hint = Type::Fn(vec![(**ok_ty).clone()], Box::new(Type::infer()), Vec::new());
                        let fn_ty = self.check_expr(&args[0], Some(&hint))?;
                        match fn_ty {
                            Type::Fn(params, ret, _) => {
                                if params.len() != 1 {
                                    self.err(
                                        args[0].span,
                                        "E205_ARITY_MISMATCH",
                                        format!("res.and_then(f) expects a 1-arg function, got {}", params.len()),
                                    );
                                    return None;
                                }
                                if params[0] != **ok_ty {
                                    self.err(
                                        args[0].span,
                                        "E202_TYPE_MISMATCH",
                                        format!(
                                            "res.and_then(f) callback parameter must be {}, got {}",
                                            ok_ty.display(),
                                            params[0].display()
                                        ),
                                    );
                                    return None;
                                }
                                match *ret {
                                    Type::Res(u, f_err) => {
                                        if f_err != *err_ty {
                                            self.err(
                                                args[0].span,
                                                "E202_TYPE_MISMATCH",
                                                format!(
                                                    "res.and_then(f) error type mismatch: expected {}, got {}",
                                                    err_ty.display(),
                                                    f_err.display()
                                                ),
                                            );
                                            return None;
                                        }
                                        Some(Type::Res(u, err_ty.clone()))
                                    }
                                    other => {
                                        self.err(
                                            args[0].span,
                                            "E202_TYPE_MISMATCH",
                                            format!(
                                                "res.and_then(f) callback must return res[_, {}], got {}",
                                                err_ty.display(),
                                                other.display()
                                            ),
                                        );
                                        None
                                    }
                                }
                            }
                            other => {
                                self.err(
                                    args[0].span,
                                    "E202_TYPE_MISMATCH",
                                    format!("res.and_then(f) expects a function, got {}", other.display()),
                                );
                                None
                            }
                        }
                    }
                    (Type::Res(ok_ty, err_ty), "context") => {
                        if args.len() != 1 {
                            self.err(
                                expr.span,
                                "E205_ARITY_MISMATCH",
                                "res.context(msg) expects 1 argument",
                            );
                            return None;
                        }
                        if **err_ty != Type::Str {
                            self.err(
                                expr.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "res.context(msg) requires error type str, got {}",
                                    err_ty.display()
                                ),
                            );
                            return None;
                        }
                        if let Some(at) = self.check_expr(&args[0], Some(&Type::Str)) {
                            if at != Type::Str {
                                self.err(
                                    args[0].span,
                                    "E202_TYPE_MISMATCH",
                                    format!("res.context(msg) expects str, got {}", at.display()),
                                );
                            }
                        }
                        Some(Type::Res(ok_ty.clone(), Box::new(Type::Str)))
                    }
                    (Type::Tensor(elem, dims), method) => {
                        let recv_ty_full = recv_ty.clone();
                        let check_i64_arg = |this: &mut Self, arg: &Expr, label: &str| {
                            if let Some(it) = this.check_expr(arg, Some(&Type::I64)) {
                                if it != Type::I64 {
                                    this.err(
                                        arg.span,
                                        "E202_TYPE_MISMATCH",
                                        format!("{label} index must be i64, got {}", it.display()),
                                    );
                                }
                            }
                        };
                        match method {
                            "rank" => {
                                if !args.is_empty() {
                                    self.err(expr.span, "E205_ARITY_MISMATCH", "tensor.rank() takes 0 arguments");
                                }
                                Some(Type::I64)
                            }
                            "len" => {
                                if !args.is_empty() {
                                    self.err(expr.span, "E205_ARITY_MISMATCH", "tensor.len() takes 0 arguments");
                                }
                                Some(Type::I64)
                            }
                            "dim" => {
                                if args.len() != 1 {
                                    self.err(expr.span, "E205_ARITY_MISMATCH", "tensor.dim(axis) expects 1 argument");
                                } else {
                                    if let Some(it) = self.check_expr(&args[0], Some(&Type::I64)) {
                                        if it != Type::I64 {
                                            self.err(
                                                args[0].span,
                                                "E202_TYPE_MISMATCH",
                                                format!("tensor.dim() axis must be i64, got {}", it.display()),
                                            );
                                        }
                                    }
                                }
                                Some(Type::I64)
                            }
                            "get" => {
                                if args.len() != dims.len() {
                                    self.err(
                                        expr.span,
                                        "E205_ARITY_MISMATCH",
                                        format!(
                                            "tensor.get() on rank-{} tensor expects {} index argument(s), got {}",
                                            dims.len(),
                                            dims.len(),
                                            args.len()
                                        ),
                                    );
                                }
                                for a in args {
                                    check_i64_arg(self, a, "tensor.get()");
                                }
                                Some((**elem).clone())
                            }
                            "set" => {
                                if let ExprKind::Ident(tname) = &receiver.kind {
                                    if let Some(info) = self.lookup_var(tname) {
                                        if !info.mutable {
                                            self.err_patch(
                                                expr.span,
                                                "E203_IMMUTABLE_ASSIGN",
                                                format!("cannot call set() on immutable tensor '{}'", tname),
                                                format!("declare with 'let mut {} = ...'", tname),
                                            );
                                        }
                                    }
                                } else {
                                    self.err(
                                        receiver.span,
                                        "E203_IMMUTABLE_ASSIGN",
                                        "tensor.set() requires a mutable variable receiver",
                                    );
                                }
                                if args.len() != dims.len() + 1 {
                                    self.err(
                                        expr.span,
                                        "E205_ARITY_MISMATCH",
                                        format!(
                                            "tensor.set() on rank-{} tensor expects {} index + value argument(s), got {}",
                                            dims.len(),
                                            dims.len() + 1,
                                            args.len()
                                        ),
                                    );
                                    for a in args {
                                        let _ = self.check_expr(a, None);
                                    }
                                } else {
                                    for a in &args[..dims.len()] {
                                        check_i64_arg(self, a, "tensor.set()");
                                    }
                                    if let Some(vt) = self.check_expr(&args[dims.len()], Some(elem)) {
                                        if vt != **elem {
                                            self.err(
                                                args[dims.len()].span,
                                                "E202_TYPE_MISMATCH",
                                                format!(
                                                    "tensor.set() value expects {}, got {}",
                                                    elem.display(),
                                                    vt.display()
                                                ),
                                            );
                                        }
                                    }
                                }
                                Some(Type::Unit)
                            }
                            "add" | "sub" => {
                                if args.len() != 1 {
                                    self.err(
                                        expr.span,
                                        "E205_ARITY_MISMATCH",
                                        format!("tensor.{}() expects 1 argument", method),
                                    );
                                    for a in args {
                                        let _ = self.check_expr(a, None);
                                    }
                                } else if let Some(at) = self.check_expr(&args[0], Some(&recv_ty_full)) {
                                    if at != recv_ty_full {
                                        self.err(
                                            args[0].span,
                                            "E202_TYPE_MISMATCH",
                                            format!(
                                                "tensor.{}() expects {}, got {}",
                                                method,
                                                recv_ty_full.display(),
                                                at.display()
                                            ),
                                        );
                                    }
                                }
                                Some(recv_ty_full)
                            }
                            "scale" => {
                                if args.len() != 1 {
                                    self.err(expr.span, "E205_ARITY_MISMATCH", "tensor.scale() expects 1 argument");
                                    for a in args {
                                        let _ = self.check_expr(a, None);
                                    }
                                } else if let Some(at) = self.check_expr(&args[0], Some(elem)) {
                                    if at != **elem {
                                        self.err(
                                            args[0].span,
                                            "E202_TYPE_MISMATCH",
                                            format!(
                                                "tensor.scale() expects {}, got {}",
                                                elem.display(),
                                                at.display()
                                            ),
                                        );
                                    }
                                }
                                Some(recv_ty_full)
                            }
                            "relu" => {
                                if !args.is_empty() {
                                    self.err(expr.span, "E205_ARITY_MISMATCH", "tensor.relu() takes 0 arguments");
                                }
                                Some(recv_ty_full)
                            }
                            "sum" => {
                                if !args.is_empty() {
                                    self.err(expr.span, "E205_ARITY_MISMATCH", "tensor.sum() takes 0 arguments");
                                }
                                Some((**elem).clone())
                            }
                            "to_vec" => {
                                if !args.is_empty() {
                                    self.err(expr.span, "E205_ARITY_MISMATCH", "tensor.to_vec() takes 0 arguments");
                                }
                                Some(Type::Vec(elem.clone()))
                            }
                            "matmul" => {
                                if args.len() != 1 {
                                    self.err(expr.span, "E205_ARITY_MISMATCH", "tensor.matmul() expects 1 argument");
                                    for a in args {
                                        let _ = self.check_expr(a, None);
                                    }
                                    Some(recv_ty_full)
                                } else {
                                    let arg_ty = self.check_expr(&args[0], None);
                                    match arg_ty {
                                        Some(Type::Tensor(a_elem, a_dims))
                                            if a_elem == *elem
                                                && dims.len() == 2
                                                && a_dims.len() == 2
                                                && dims[1] == a_dims[0] =>
                                        {
                                            Some(Type::Tensor(elem.clone(), vec![dims[0], a_dims[1]]))
                                        }
                                        Some(other) => {
                                            self.err(
                                                expr.span,
                                                "E202_TYPE_MISMATCH",
                                                format!(
                                                    "tensor.matmul() requires rank-2 tensors with matching inner dimension, got {} and {}",
                                                    recv_ty_full.display(),
                                                    other.display()
                                                ),
                                            );
                                            Some(recv_ty_full)
                                        }
                                        None => Some(recv_ty_full),
                                    }
                                }
                            }
                            "matvec" => {
                                if args.len() != 1 {
                                    self.err(expr.span, "E205_ARITY_MISMATCH", "tensor.matvec() expects 1 argument");
                                    for a in args {
                                        let _ = self.check_expr(a, None);
                                    }
                                    Some(recv_ty_full)
                                } else {
                                    let arg_ty = self.check_expr(&args[0], None);
                                    match arg_ty {
                                        Some(Type::Tensor(a_elem, a_dims))
                                            if a_elem == *elem
                                                && dims.len() == 2
                                                && a_dims.len() == 1
                                                && dims[1] == a_dims[0] =>
                                        {
                                            Some(Type::Tensor(elem.clone(), vec![dims[0]]))
                                        }
                                        Some(other) => {
                                            self.err(
                                                expr.span,
                                                "E202_TYPE_MISMATCH",
                                                format!(
                                                    "tensor.matvec() requires rank-2 tensor and matching rank-1 vector, got {} and {}",
                                                    recv_ty_full.display(),
                                                    other.display()
                                                ),
                                            );
                                            Some(recv_ty_full)
                                        }
                                        None => Some(recv_ty_full),
                                    }
                                }
                            }
                            _ => {
                                self.err(
                                    expr.span,
                                    "E201_UNKNOWN_SYMBOL",
                                    format!("no method '{}' on type {}", method, recv_ty_full.display()),
                                );
                                None
                            }
                        }
                    }
                    _ => {
                        if let Type::DynTrait(tr_name) = &recv_ty {
                            if let Some(tr) = self.traits_map.get(tr_name) {
                                if let Some(m) = tr.methods.iter().find(|m| m.name == *method) {
                                    let expected_extra = m.params.len().saturating_sub(1);
                                    if args.len() != expected_extra {
                                        self.err(
                                            expr.span,
                                            "E205_ARITY_MISMATCH",
                                            format!("method '{}' expects {} argument(s), got {}", method, expected_extra, args.len()),
                                        );
                                    }
                                    for (arg, param) in args.iter().zip(m.params.iter().skip(1)) {
                                        if let Some(aty) = self.check_expr(arg, Some(&param.ty)) {
                                            if !self.can_assign(&param.ty, &aty) {
                                                self.err(
                                                    arg.span,
                                                    "E202_TYPE_MISMATCH",
                                                    format!("expected {}, got {}", param.ty.display(), aty.display()),
                                                );
                                            }
                                        }
                                    }
                                    for req in &m.uses {
                                        if !self.allowed_caps.iter().any(|a| cap_satisfies(a, req)) {
                                            self.err_patch(
                                                expr.span,
                                                "E204_MISSING_CAPABILITY",
                                                format!("call to dyn trait method '{}' requires capability '{}'", method, req),
                                                format!("add '{}' to caller signature: uses [{}]", req, req),
                                            );
                                        }
                                    }
                                    let dyn_tag = format!("__dyn_{}_{}", tr_name, method);
                                    self.type_info.resolved_methods.insert((self.current_fn.clone(), expr.span), dyn_tag);
                                    return Some(m.ret_ty.clone());
                                }
                                self.err(
                                    expr.span,
                                    "E201_UNKNOWN_SYMBOL",
                                    format!("trait '{}' has no method '{}'", tr_name, method),
                                );
                                return None;
                            }
                            self.err(
                                expr.span,
                                "E201_UNKNOWN_SYMBOL",
                                format!("unknown trait '{}'", tr_name),
                            );
                            return None;
                        }
                        let key = (recv_ty.c_mangled(), method.clone());
                        if let Some((mangled, sig)) = self.trait_methods.get(&key) {
                            let expected_extra = sig.params.len().saturating_sub(1);
                            if args.len() != expected_extra {
                                self.err(
                                    expr.span,
                                    "E205_ARITY_MISMATCH",
                                    format!("method '{}' expects {} argument(s), got {}", method, expected_extra, args.len()),
                                );
                            }
                            for (arg, pty) in args.iter().zip(sig.params.iter().skip(1)) {
                                if let Some(aty) = self.check_expr(arg, Some(pty)) {
                                    if aty != *pty {
                                        self.err(
                                            arg.span,
                                            "E202_TYPE_MISMATCH",
                                            format!("expected {}, got {}", pty.display(), aty.display()),
                                        );
                                    }
                                }
                            }
                            for req in &sig.uses {
                                if !self.allowed_caps.iter().any(|a| cap_satisfies(a, req)) {
                                    self.err_patch(
                                        expr.span,
                                        "E204_MISSING_CAPABILITY",
                                        format!("call to trait method '{}' requires capability '{}'", method, req),
                                        format!("add '{}' to caller signature: uses [{}]", req, req),
                                    );
                                }
                            }
                            self.type_info.resolved_methods.insert((self.current_fn.clone(), expr.span), mangled.clone());
                            Some(sig.ret.clone())
                        } else if let Type::Named(tp_name) = &recv_ty {
                            let mut found_bound: Option<(String, FnSig)> = None;
                            for (b_tp, b_traits) in self.type_param_bounds {
                                if b_tp == tp_name {
                                    for tr_name in b_traits {
                                        if let Some(tr) = self.traits_map.get(tr_name) {
                                            if let Some(m) = tr.methods.iter().find(|m| m.name == *method) {
                                                let params: Vec<Type> = m
                                                    .params
                                                    .iter()
                                                    .map(|p| subst_self_ty(&p.ty, &recv_ty))
                                                    .collect();
                                                let ret = subst_self_ty(&m.ret_ty, &recv_ty);
                                                found_bound = Some((
                                                    format!("isurus_trait_{}_{}_{}", tr_name, recv_ty.c_mangled(), m.name),
                                                    FnSig {
                                                        params,
                                                        ret,
                                                        uses: m.uses.clone(),
                                                    },
                                                ));
                                                break;
                                            }
                                        }
                                    }
                                }
                                if found_bound.is_some() {
                                    break;
                                }
                            }
                            if let Some((mangled, sig)) = found_bound {
                                let expected_extra = sig.params.len().saturating_sub(1);
                                if args.len() != expected_extra {
                                    self.err(
                                        expr.span,
                                        "E205_ARITY_MISMATCH",
                                        format!("method '{}' expects {} argument(s), got {}", method, expected_extra, args.len()),
                                    );
                                }
                                for (arg, pty) in args.iter().zip(sig.params.iter().skip(1)) {
                                    if let Some(aty) = self.check_expr(arg, Some(pty)) {
                                        if aty != *pty {
                                            self.err(
                                                arg.span,
                                                "E202_TYPE_MISMATCH",
                                                format!("expected {}, got {}", pty.display(), aty.display()),
                                            );
                                        }
                                    }
                                }
                                for req in &sig.uses {
                                    if !self.allowed_caps.iter().any(|a| cap_satisfies(a, req)) {
                                        self.err_patch(
                                            expr.span,
                                            "E204_MISSING_CAPABILITY",
                                            format!("call to trait method '{}' requires capability '{}'", method, req),
                                            format!("add '{}' to caller signature: uses [{}]", req, req),
                                        );
                                    }
                                }
                                self.type_info.resolved_methods.insert((self.current_fn.clone(), expr.span), mangled);
                                Some(sig.ret)
                            } else {
                                self.err(
                                    expr.span,
                                    "E201_UNKNOWN_SYMBOL",
                                    format!("no method '{}' on type {}", method, recv_ty.display()),
                                );
                                None
                            }
                        } else if let (Type::Vec(elem), "at") = (&recv_ty, method.as_str()) {
                            self.err_patch(
                                expr.span,
                                "E201_UNKNOWN_SYMBOL",
                                format!("no method 'at' on type {}", recv_ty.display()),
                                "use indexing v[i] or v.get(i) (returns opt[T])",
                            );
                            Some((**elem).clone())
                        } else {
                            self.err(
                                expr.span,
                                "E201_UNKNOWN_SYMBOL",
                                format!(
                                    "no method '{}' on type {}",
                                    method,
                                    recv_ty.display()
                                ),
                            );
                            None
                        }
                    }
                }
            }
            ExprKind::Index { object, index } => {
                let obj_ty = self.check_expr(object, None)?;
                if let Some(it) = self.check_expr(index, Some(&Type::I64)) {
                    if matches!(it, Type::Secret(_)) {
                        self.err_patch(
                            index.span,
                            "E217_SECRET_IN_CONTROL_FLOW",
                            format!("secret value of type {} cannot be used as an index (cache timing side-channel)", it.display()),
                            "avoid secret-dependent indexing or explicitly call declassify(...)",
                        );
                    } else if it != Type::I64 {
                        self.err(
                            index.span,
                            "E202_TYPE_MISMATCH",
                            format!("index must be i64, got {}", it.display()),
                        );
                    }
                }
                match obj_ty {
                    Type::Vec(elem) => Some(*elem),
                    Type::Bytes(_) => Some(Type::U8),
                    Type::Tensor(elem, dims) if dims.len() == 1 => Some(*elem),
                    Type::Tensor(_, dims) => {
                        self.err_patch(
                            expr.span,
                            "E202_TYPE_MISMATCH",
                            format!(
                                "cannot use single index on rank-{} tensor",
                                dims.len()
                            ),
                            "use tensor.get(i, j, ...) with one index per dimension",
                        );
                        None
                    }
                    other => {
                        self.err(
                            expr.span,
                            "E202_TYPE_MISMATCH",
                            format!("cannot index into type {}", other.display()),
                        );
                        None
                    }
                }
            }
            ExprKind::VecLit { elem_ty, elems } => {
                if let Some(et) = elem_ty {
                    validate_type_ctx(self.file, et, expr.span, self.structs, self.enums, self.opaque_types, false, self.diags);
                    return Some(Type::Vec(Box::new(et.clone())));
                }
                if elems.is_empty() {
                    if let Some(Type::Vec(et)) = expected {
                        return Some(Type::Vec(et.clone()));
                    }
                    self.err_patch(
                        expr.span,
                        "E202_TYPE_MISMATCH",
                        "cannot infer element type of empty vec literal '[]'",
                        "use explicit type annotation or 'vec[T]()'",
                    );
                    return None;
                }
                let exp_elem = match expected {
                    Some(Type::Vec(et)) => Some(et.as_ref()),
                    _ => None,
                };
                let first_ty = self.check_expr(&elems[0], exp_elem)?;
                for e in &elems[1..] {
                    if let Some(et) = self.check_expr(e, Some(&first_ty)) {
                        if et != first_ty {
                            self.err(
                                e.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "vec element type mismatch: expected {}, got {}",
                                    first_ty.display(),
                                    et.display()
                                ),
                            );
                        }
                    }
                }
                Some(Type::Vec(Box::new(first_ty)))
            }
            ExprKind::MapLit { key_ty, val_ty } => {
                let mty = Type::Map(Box::new(key_ty.clone()), Box::new(val_ty.clone()));
                validate_type_ctx(self.file, &mty, expr.span, self.structs, self.enums, self.opaque_types, false, self.diags);
                Some(mty)
            }
            ExprKind::Range { start, end, .. } => {
                self.check_expr(start, Some(&Type::I64));
                self.check_expr(end, Some(&Type::I64));
                self.err(
                    expr.span,
                    "E202_TYPE_MISMATCH",
                    "range expressions are only supported in 'for .. in' loops",
                );
                None
            }
            ExprKind::OptSome(inner) => {
                let exp_inner = match expected {
                    Some(Type::Opt(t)) => Some(t.as_ref()),
                    _ => None,
                };
                let inner_ty = self.check_expr(inner, exp_inner)?;
                Some(Type::Opt(Box::new(inner_ty)))
            }
            ExprKind::OptNone => {
                if let Some(Type::Opt(t)) = expected {
                    Some(Type::Opt(t.clone()))
                } else {
                    self.err_patch(
                        expr.span,
                        "E202_TYPE_MISMATCH",
                        "cannot infer type of 'None' without type context",
                        "add type annotation, e.g. 'let x: opt[i64] = None'",
                    );
                    None
                }
            }
            ExprKind::ResOk(inner) => {
                let (exp_ok, exp_err) = match expected {
                    Some(Type::Res(ok, err)) => (Some(ok.as_ref()), Some(err.as_ref().clone())),
                    _ => (None, None),
                };
                let ok_ty = self.check_expr(inner, exp_ok)?;
                if let Some(err_ty) = exp_err {
                    Some(Type::Res(Box::new(ok_ty), Box::new(err_ty)))
                } else if let Type::Res(_, err_ty) = &self.ret_ty {
                    Some(Type::Res(Box::new(ok_ty), err_ty.clone()))
                } else {
                    self.err_patch(
                        expr.span,
                        "E202_TYPE_MISMATCH",
                        "cannot infer error type E of 'Ok(...)' without type context",
                        "annotate with 'res[T, E]'",
                    );
                    None
                }
            }
            ExprKind::ResErr(inner) => {
                let (exp_ok, exp_err) = match expected {
                    Some(Type::Res(ok, err)) => (Some(ok.as_ref().clone()), Some(err.as_ref())),
                    _ => (None, None),
                };
                let err_ty = self.check_expr(inner, exp_err)?;
                if let Some(ok_ty) = exp_ok {
                    Some(Type::Res(Box::new(ok_ty), Box::new(err_ty)))
                } else if let Type::Res(ok_ty, _) = &self.ret_ty {
                    Some(Type::Res(ok_ty.clone(), Box::new(err_ty)))
                } else {
                    self.err_patch(
                        expr.span,
                        "E202_TYPE_MISMATCH",
                        "cannot infer ok type T of 'Err(...)' without type context",
                        "annotate with 'res[T, E]'",
                    );
                    None
                }
            }
            ExprKind::Spawn(inner) => {
                let inner_ty = self.check_expr(inner, None)?;
                // Arguments of a call cross to the worker; any other expression
                // is evaluated here first and only its result crosses.
                if let ExprKind::Call { callee, args } = &inner.kind {
                    for (i, arg) in args.iter().enumerate() {
                        if let Some(actual) = self.type_info.expr_types.get(&arg.span).cloned() {
                            self.check_spawn_arg(callee, i, arg.span, &actual);
                        }
                    }
                }
                Some(Type::Task(Box::new(inner_ty)))
            }
            ExprKind::Await(inner) => {
                let inner_ty = self.check_expr(inner, None)?;
                match inner_ty {
                    Type::Task(t) => Some(*t),
                    other if matches!(inner.kind, ExprKind::Call { .. }) => Some(other),
                    other => {
                        self.err_patch(
                            expr.span,
                            "E202_TYPE_MISMATCH",
                            format!(
                                "'await' expects a Task[T] handle or async function call, got {}",
                                other.display()
                            ),
                            "spawn the call first with 'spawn f(...)' or call an 'async fn' directly",
                        );
                        None
                    }
                }
            }
            ExprKind::Try(inner) => {
                let inner_ty = self.check_expr(inner, None)?;
                match inner_ty {
                    Type::Opt(t) => {
                        if !matches!(self.ret_ty, Type::Opt(_)) {
                            self.err_patch(
                                expr.span,
                                "E208_INVALID_TRY_OP",
                                format!(
                                    "'?' on opt[{}] requires enclosing function to return opt[_], got {}",
                                    t.display(),
                                    self.ret_ty.display()
                                ),
                                format!("change return type to '-> opt[...]' or handle with 'match'"),
                            );
                        }
                        Some(*t)
                    }
                    Type::Res(ok_ty, err_ty) => match &self.ret_ty {
                        Type::Res(_, ret_err) => {
                            if *ret_err != err_ty {
                                self.err(
                                    expr.span,
                                    "E202_TYPE_MISMATCH",
                                    format!(
                                        "'?' error type mismatch: expression has error {}, function returns error {}",
                                        err_ty.display(),
                                        ret_err.display()
                                    ),
                                );
                            }
                            Some(*ok_ty)
                        }
                        other => {
                            self.err_patch(
                                expr.span,
                                "E208_INVALID_TRY_OP",
                                format!(
                                    "'?' on res[{}, {}] requires enclosing function to return res[_, {}], got {}",
                                    ok_ty.display(),
                                    err_ty.display(),
                                    err_ty.display(),
                                    other.display()
                                ),
                                format!(
                                    "change return type to '-> res[_, {}]' or handle with 'match'",
                                    err_ty.display()
                                ),
                            );
                            Some(*ok_ty)
                        }
                    },
                    other => {
                        self.err_patch(
                            expr.span,
                            "E208_INVALID_TRY_OP",
                            format!("'?' operator requires opt[T] or res[T, E], got {}", other.display()),
                            "remove '?' or return opt[T] / res[T, E]",
                        );
                        None
                    }
                }
            }
            ExprKind::Closure {
                params,
                ret_ty,
                uses,
                body,
            } => {
                for req in uses {
                    if !self.allowed_caps.iter().any(|a| cap_satisfies(a, req)) {
                        self.err_patch(
                            expr.span,
                            "E239_CLOSURE_CAP_ESCAPE",
                            format!(
                                "closure declares capability '{}' which exceeds enclosing function scope",
                                req
                            ),
                            format!("add '{}' to enclosing function uses [...] or remove it from the closure", req),
                        );
                    }
                }
                let mut bound: HashSet<String> = params.iter().map(|p| p.name.clone()).collect();
                let mut free_vars: Vec<String> = Vec::new();
                for st in body {
                    collect_free_vars_stmt(st, &mut bound, &mut free_vars);
                }
                let mut captures: Vec<CaptureInfo> = Vec::new();
                for fv in &free_vars {
                    if let Some(info) = self.lookup_var(fv) {
                        if info.mutable {
                            self.err_patch(
                                expr.span,
                                "E256_CLOSURE_MUT_CAPTURE",
                                format!("closure cannot capture mutable variable '{}'", fv),
                                format!("bind an immutable copy before the closure (e.g. 'let {}_snap = {}')", fv, fv),
                            );
                        }
                        if let Type::Named(sname) = &info.ty {
                            if self.structs.get(sname).is_some_and(|sd| sd.is_linear) {
                                if info.moved {
                                    self.err_patch(
                                        expr.span,
                                        "E237_CLOSURE_CAPTURE_MOVE",
                                        format!("closure captures already-moved linear variable '{}'", fv),
                                        "avoid capturing a moved linear value in a closure",
                                    );
                                } else {
                                    self.mark_moved(fv);
                                }
                            }
                        }
                        captures.push(CaptureInfo {
                            name: fv.clone(),
                            ty: info.ty.clone(),
                        });
                    }
                }
                if !captures.is_empty() {
                    self.type_info.closure_captures.insert(expr.span, captures);
                }
                let saved_caps = self.allowed_caps.clone();
                let saved_ret = self.ret_ty.clone();
                let saved_loop_depth = self.loop_depth;
                // --- Wave 13 Track 3: Higher-Order & Closures ---
                let (exp_params, exp_ret) = match expected {
                    Some(Type::Fn(ep, er, _)) => (Some(ep.as_slice()), Some(er.as_ref())),
                    _ => (None, None),
                };
                if let Some(ep) = exp_params {
                    if ep.len() != params.len() && params.iter().any(|p| p.ty.is_infer()) {
                        self.err(
                            expr.span,
                            "E205_ARITY_MISMATCH",
                            format!(
                                "closure expects {} parameter(s), got {}",
                                ep.len(),
                                params.len()
                            ),
                        );
                    }
                }
                let mut resolved_params: Vec<Type> = Vec::with_capacity(params.len());
                for (i, pr) in params.iter().enumerate() {
                    if pr.ty.is_infer() {
                        if let Some(ep) = exp_params.and_then(|ps| ps.get(i)) {
                            resolved_params.push(ep.clone());
                        } else {
                            self.err(
                                pr.span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "cannot infer type for lambda parameter '{}'; add a type annotation",
                                    pr.name
                                ),
                            );
                            resolved_params.push(Type::I64);
                        }
                    } else {
                        resolved_params.push(pr.ty.clone());
                    }
                }
                let initial_ret = if ret_ty.is_infer() {
                    if let Some(er) = exp_ret {
                        if !er.is_infer() {
                            er.clone()
                        } else {
                            Type::infer()
                        }
                    } else {
                        Type::infer()
                    }
                } else {
                    ret_ty.clone()
                };
                self.allowed_caps = uses.iter().cloned().collect();
                self.ret_ty = initial_ret;
                self.loop_depth = 0;
                self.scopes.push(HashMap::new());
                for (pr, rty) in params.iter().zip(resolved_params.iter()) {
                    self.insert_var(pr.name.clone(), rty.clone(), false);
                }
                for st in body {
                    self.check_stmt(st);
                }
                let resolved_ret = if self.ret_ty.is_infer() {
                    Type::Unit
                } else {
                    self.ret_ty.clone()
                };
                self.scopes.pop();
                self.allowed_caps = saved_caps;
                self.ret_ty = saved_ret;
                self.loop_depth = saved_loop_depth;
                Some(Type::Fn(resolved_params, Box::new(resolved_ret), uses.clone()))
            }
            ExprKind::If {
                cond,
                then_expr,
                else_expr,
            } => self.check_if_expr(expr.span, cond, then_expr, else_expr, expected),
            ExprKind::MatchExpr { scrutinee, arms } => {
                let scrut_ty = self.check_expr(scrutinee, None)?;
                if matches!(scrut_ty, Type::Secret(_)) {
                    self.err_patch(
                        scrutinee.span,
                        "E217_SECRET_IN_CONTROL_FLOW",
                        format!("secret value of type {} cannot be used as a match scrutinee", scrut_ty.display()),
                        "use ct_eq(...) or explicitly call declassify(...) at a safe boundary",
                    );
                }
                let mut covered = HashSet::new();
                let mut has_wildcard = false;
                let mut result_ty: Option<Type> = expected.cloned();

                for arm in arms {
                    self.scopes.push(HashMap::new());
                    if arm.guard.is_some() {
                        let mut dummy_covered = HashSet::new();
                        let mut dummy_wildcard = false;
                        self.bind_pattern(
                            &arm.pattern,
                            &scrut_ty,
                            arm.span,
                            &mut dummy_covered,
                            &mut dummy_wildcard,
                        );
                    } else {
                        self.bind_pattern(
                            &arm.pattern,
                            &scrut_ty,
                            arm.span,
                            &mut covered,
                            &mut has_wildcard,
                        );
                    }
                    if let Some(guard) = &arm.guard {
                        if let Some(gty) = self.check_expr(guard, Some(&Type::Bool)) {
                            if gty != Type::Bool {
                                self.err(
                                    guard.span,
                                    "E202_TYPE_MISMATCH",
                                    format!(
                                        "match guard must be bool, got {}",
                                        gty.display()
                                    ),
                                );
                            }
                        }
                    }
                    if let Some(arm_ty) = self.check_expr(&arm.expr, result_ty.as_ref()) {
                        match &result_ty {
                            Some(exp) if *exp != arm_ty => {
                                self.err(
                                    arm.span,
                                    "E202_TYPE_MISMATCH",
                                    format!(
                                        "match arm type mismatch: expected {}, got {}",
                                        exp.display(),
                                        arm_ty.display()
                                    ),
                                );
                            }
                            None => result_ty = Some(arm_ty),
                            _ => {}
                        }
                    }
                    self.scopes.pop();
                }

                self.check_exhaustiveness(&scrut_ty, expr.span, &covered, has_wildcard);
                result_ty
            }
        }
    }

    /// Checks `if` in value position with the same rules as the statement form:
    /// no secret condition, and both branches are checked for moves and capabilities.
    fn check_if_expr(
        &mut self,
        span: Span,
        cond: &Expr,
        then_expr: &Expr,
        else_expr: &Expr,
        expected: Option<&Type>,
    ) -> Option<Type> {
        self.check_if_condition(cond);
        let base = self.intervals.clone();
        let then_ty = self.check_branch(cond, false, then_expr, expected);
        self.intervals = base.clone();
        let else_ty = self.check_branch(cond, true, else_expr, then_ty.as_ref().or(expected));
        self.intervals = base;
        let (then_ty, else_ty) = (then_ty?, else_ty?);
        if then_ty != else_ty {
            self.err(
                span,
                "E202_TYPE_MISMATCH",
                format!(
                    "if branch type mismatch: expected {}, got {}",
                    then_ty.display(),
                    else_ty.display()
                ),
            );
        } else if then_ty == Type::Unit {
            self.err_patch(
                span,
                "E202_TYPE_MISMATCH",
                "an if expression needs branches that produce a value",
                "use an 'if' statement",
            );
        }
        Some(then_ty)
    }

    fn check_branch(
        &mut self,
        cond: &Expr,
        negated: bool,
        branch: &Expr,
        expected: Option<&Type>,
    ) -> Option<Type> {
        self.scopes.push(HashMap::new());
        self.intervals.push(HashMap::new());
        if let Some((name, iv)) = self.narrow_cond(cond, negated) {
            self.set_interval(name, Some(iv));
        }
        let ty = self.check_expr(branch, expected);
        self.intervals.pop();
        self.scopes.pop();
        ty
    }

    fn check_if_condition(&mut self, cond: &Expr) {
        if let Some(t) = self.check_expr(cond, Some(&Type::Bool)) {
            if matches!(t, Type::Secret(_)) {
                self.err_patch(
                    cond.span,
                    "E217_SECRET_IN_CONTROL_FLOW",
                    format!("secret value of type {} cannot be used in an if condition (timing side-channel)", t.display()),
                    "use ct_eq(...) or explicitly call declassify(...) only after constant-time checks",
                );
            } else if t != Type::Bool {
                self.err(
                    cond.span,
                    "E202_TYPE_MISMATCH",
                    format!("if condition must be bool, got {}", t.display()),
                );
            }
        }
    }

    // --- Wave 13 Track 3: Higher-Order & Closures ---
    fn check_vec_hof_method(
        &mut self,
        span: Span,
        elem: &Type,
        method: &str,
        args: &[Expr],
    ) -> Option<Type> {
        match method {
            "map" => {
                if args.len() != 1 {
                    self.err(
                        span,
                        "E205_ARITY_MISMATCH",
                        "vec.map(f) expects 1 argument",
                    );
                    return None;
                }
                let hint = Type::Fn(vec![elem.clone()], Box::new(Type::infer()), Vec::new());
                let fn_ty = self.check_expr(&args[0], Some(&hint))?;
                match fn_ty {
                    Type::Fn(params, ret, _) => {
                        if params.len() != 1 {
                            self.err(
                                args[0].span,
                                "E205_ARITY_MISMATCH",
                                format!("vec.map(f) expects a 1-arg function, got {}", params.len()),
                            );
                            return None;
                        }
                        if params[0] != *elem {
                            self.err(
                                args[0].span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "vec.map(f) callback parameter must be {}, got {}",
                                    elem.display(),
                                    params[0].display()
                                ),
                            );
                            return None;
                        }
                        Some(Type::Vec(ret))
                    }
                    other => {
                        self.err(
                            args[0].span,
                            "E202_TYPE_MISMATCH",
                            format!("vec.map(f) expects a function, got {}", other.display()),
                        );
                        None
                    }
                }
            }
            "filter" | "any" | "all" | "find" | "count" => {
                if args.len() != 1 {
                    self.err(
                        span,
                        "E205_ARITY_MISMATCH",
                        format!("vec.{}(pred) expects 1 argument", method),
                    );
                    return None;
                }
                let hint = Type::Fn(vec![elem.clone()], Box::new(Type::Bool), Vec::new());
                let fn_ty = self.check_expr(&args[0], Some(&hint))?;
                match fn_ty {
                    Type::Fn(params, ret, _) => {
                        if params.len() != 1 {
                            self.err(
                                args[0].span,
                                "E205_ARITY_MISMATCH",
                                format!(
                                    "vec.{}(pred) expects a 1-arg function, got {}",
                                    method,
                                    params.len()
                                ),
                            );
                            return None;
                        }
                        if params[0] != *elem {
                            self.err(
                                args[0].span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "vec.{}(pred) callback parameter must be {}, got {}",
                                    method,
                                    elem.display(),
                                    params[0].display()
                                ),
                            );
                            return None;
                        }
                        if *ret != Type::Bool {
                            self.err(
                                args[0].span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "vec.{}(pred) callback must return bool, got {}",
                                    method,
                                    ret.display()
                                ),
                            );
                            return None;
                        }
                        match method {
                            "filter" => Some(Type::Vec(Box::new(elem.clone()))),
                            "find" => Some(Type::Opt(Box::new(elem.clone()))),
                            "count" => Some(Type::I64),
                            _ => Some(Type::Bool),
                        }
                    }
                    other => {
                        self.err(
                            args[0].span,
                            "E202_TYPE_MISMATCH",
                            format!(
                                "vec.{}(pred) expects a function, got {}",
                                method,
                                other.display()
                            ),
                        );
                        None
                    }
                }
            }
            "fold" => {
                if args.len() != 2 {
                    self.err(
                        span,
                        "E205_ARITY_MISMATCH",
                        "vec.fold(init, f) expects 2 arguments",
                    );
                    return None;
                }
                let acc_ty = self.check_expr(&args[0], None)?;
                let hint = Type::Fn(
                    vec![acc_ty.clone(), elem.clone()],
                    Box::new(acc_ty.clone()),
                    Vec::new(),
                );
                let fn_ty = self.check_expr(&args[1], Some(&hint))?;
                match fn_ty {
                    Type::Fn(params, ret, _) => {
                        if params.len() != 2 {
                            self.err(
                                args[1].span,
                                "E205_ARITY_MISMATCH",
                                format!(
                                    "vec.fold(init, f) expects a 2-arg function, got {}",
                                    params.len()
                                ),
                            );
                            return None;
                        }
                        if params[0] != acc_ty {
                            self.err(
                                args[1].span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "vec.fold(init, f) accumulator parameter must be {}, got {}",
                                    acc_ty.display(),
                                    params[0].display()
                                ),
                            );
                            return None;
                        }
                        if params[1] != *elem {
                            self.err(
                                args[1].span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "vec.fold(init, f) element parameter must be {}, got {}",
                                    elem.display(),
                                    params[1].display()
                                ),
                            );
                            return None;
                        }
                        if *ret != acc_ty {
                            self.err(
                                args[1].span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "vec.fold(init, f) callback must return {}, got {}",
                                    acc_ty.display(),
                                    ret.display()
                                ),
                            );
                            return None;
                        }
                        Some(acc_ty)
                    }
                    other => {
                        self.err(
                            args[1].span,
                            "E202_TYPE_MISMATCH",
                            format!(
                                "vec.fold(init, f) expects a function, got {}",
                                other.display()
                            ),
                        );
                        None
                    }
                }
            }
            "flat_map" => {
                if args.len() != 1 {
                    self.err(
                        span,
                        "E205_ARITY_MISMATCH",
                        "vec.flat_map(f) expects 1 argument",
                    );
                    return None;
                }
                let hint = Type::Fn(vec![elem.clone()], Box::new(Type::infer()), Vec::new());
                let fn_ty = self.check_expr(&args[0], Some(&hint))?;
                match fn_ty {
                    Type::Fn(params, ret, _) => {
                        if params.len() != 1 {
                            self.err(
                                args[0].span,
                                "E205_ARITY_MISMATCH",
                                format!(
                                    "vec.flat_map(f) expects a 1-arg function, got {}",
                                    params.len()
                                ),
                            );
                            return None;
                        }
                        if params[0] != *elem {
                            self.err(
                                args[0].span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "vec.flat_map(f) callback parameter must be {}, got {}",
                                    elem.display(),
                                    params[0].display()
                                ),
                            );
                            return None;
                        }
                        match *ret {
                            Type::Vec(inner) => Some(Type::Vec(inner)),
                            other => {
                                self.err(
                                    args[0].span,
                                    "E202_TYPE_MISMATCH",
                                    format!(
                                        "vec.flat_map(f) callback must return Vec[U], got {}",
                                        other.display()
                                    ),
                                );
                                None
                            }
                        }
                    }
                    other => {
                        self.err(
                            args[0].span,
                            "E202_TYPE_MISMATCH",
                            format!(
                                "vec.flat_map(f) expects a function, got {}",
                                other.display()
                            ),
                        );
                        None
                    }
                }
            }
            _ => None,
        }
    }

    fn check_iter_method(
        &mut self,
        span: Span,
        elem: &Type,
        method: &str,
        args: &[Expr],
    ) -> Option<Type> {
        match method {
            "map" => {
                if args.len() != 1 {
                    self.err(span, "E205_ARITY_MISMATCH", "iter.map(f) expects 1 argument");
                    return None;
                }
                let hint = Type::Fn(vec![elem.clone()], Box::new(Type::infer()), Vec::new());
                let fn_ty = self.check_expr(&args[0], Some(&hint))?;
                match fn_ty {
                    Type::Fn(params, ret, _) => {
                        if params.len() != 1 {
                            self.err(
                                args[0].span,
                                "E205_ARITY_MISMATCH",
                                format!("iter.map(f) expects a 1-arg function, got {}", params.len()),
                            );
                            return None;
                        }
                        if params[0] != *elem {
                            self.err(
                                args[0].span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "iter.map(f) callback parameter must be {}, got {}",
                                    elem.display(),
                                    params[0].display()
                                ),
                            );
                            return None;
                        }
                        Some(Type::Iter(ret))
                    }
                    other => {
                        self.err(
                            args[0].span,
                            "E202_TYPE_MISMATCH",
                            format!("iter.map(f) expects a function, got {}", other.display()),
                        );
                        None
                    }
                }
            }
            "filter" | "any" | "all" | "find" => {
                if args.len() != 1 {
                    self.err(
                        span,
                        "E205_ARITY_MISMATCH",
                        format!("iter.{}(pred) expects 1 argument", method),
                    );
                    return None;
                }
                let hint = Type::Fn(vec![elem.clone()], Box::new(Type::Bool), Vec::new());
                let fn_ty = self.check_expr(&args[0], Some(&hint))?;
                match fn_ty {
                    Type::Fn(params, ret, _) => {
                        if params.len() != 1 {
                            self.err(
                                args[0].span,
                                "E205_ARITY_MISMATCH",
                                format!(
                                    "iter.{}(pred) expects a 1-arg function, got {}",
                                    method,
                                    params.len()
                                ),
                            );
                            return None;
                        }
                        if params[0] != *elem {
                            self.err(
                                args[0].span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "iter.{}(pred) callback parameter must be {}, got {}",
                                    method,
                                    elem.display(),
                                    params[0].display()
                                ),
                            );
                            return None;
                        }
                        if *ret != Type::Bool {
                            self.err(
                                args[0].span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "iter.{}(pred) callback must return bool, got {}",
                                    method,
                                    ret.display()
                                ),
                            );
                            return None;
                        }
                        match method {
                            "filter" => Some(Type::Iter(Box::new(elem.clone()))),
                            "find" => Some(Type::Opt(Box::new(elem.clone()))),
                            _ => Some(Type::Bool),
                        }
                    }
                    other => {
                        self.err(
                            args[0].span,
                            "E202_TYPE_MISMATCH",
                            format!(
                                "iter.{}(pred) expects a function, got {}",
                                method,
                                other.display()
                            ),
                        );
                        None
                    }
                }
            }
            "take" | "skip" => {
                if args.len() != 1 {
                    self.err(
                        span,
                        "E205_ARITY_MISMATCH",
                        format!("iter.{}(n) expects 1 argument", method),
                    );
                    return None;
                }
                let n_ty = self.check_expr(&args[0], Some(&Type::I64))?;
                if n_ty != Type::I64 {
                    self.err(
                        args[0].span,
                        "E202_TYPE_MISMATCH",
                        format!(
                            "iter.{}(n) expects i64, got {}",
                            method,
                            n_ty.display()
                        ),
                    );
                    return None;
                }
                Some(Type::Iter(Box::new(elem.clone())))
            }
            "collect" => {
                if !args.is_empty() {
                    self.err(span, "E205_ARITY_MISMATCH", "iter.collect() takes 0 arguments");
                }
                Some(Type::Vec(Box::new(elem.clone())))
            }
            "count" => {
                if !args.is_empty() {
                    self.err(span, "E205_ARITY_MISMATCH", "iter.count() takes 0 arguments");
                }
                Some(Type::I64)
            }
            "sum" => {
                if !args.is_empty() {
                    self.err(span, "E205_ARITY_MISMATCH", "iter.sum() takes 0 arguments");
                }
                match elem {
                    Type::I64 | Type::U8 | Type::U32 | Type::U64 | Type::F32 | Type::F64 => {
                        Some(elem.clone())
                    }
                    other => {
                        self.err(
                            span,
                            "E202_TYPE_MISMATCH",
                            format!(
                                "iter.sum() requires numeric element type, got {}",
                                other.display()
                            ),
                        );
                        None
                    }
                }
            }
            "fold" => {
                if args.len() != 2 {
                    self.err(span, "E205_ARITY_MISMATCH", "iter.fold(init, f) expects 2 arguments");
                    return None;
                }
                let acc_ty = self.check_expr(&args[0], None)?;
                let hint = Type::Fn(
                    vec![acc_ty.clone(), elem.clone()],
                    Box::new(acc_ty.clone()),
                    Vec::new(),
                );
                let fn_ty = self.check_expr(&args[1], Some(&hint))?;
                match fn_ty {
                    Type::Fn(params, ret, _) => {
                        if params.len() != 2 {
                            self.err(
                                args[1].span,
                                "E205_ARITY_MISMATCH",
                                format!(
                                    "iter.fold(init, f) expects a 2-arg function, got {}",
                                    params.len()
                                ),
                            );
                            return None;
                        }
                        if params[0] != acc_ty {
                            self.err(
                                args[1].span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "iter.fold(init, f) accumulator parameter must be {}, got {}",
                                    acc_ty.display(),
                                    params[0].display()
                                ),
                            );
                            return None;
                        }
                        if params[1] != *elem {
                            self.err(
                                args[1].span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "iter.fold(init, f) element parameter must be {}, got {}",
                                    elem.display(),
                                    params[1].display()
                                ),
                            );
                            return None;
                        }
                        if *ret != acc_ty {
                            self.err(
                                args[1].span,
                                "E202_TYPE_MISMATCH",
                                format!(
                                    "iter.fold(init, f) callback must return {}, got {}",
                                    acc_ty.display(),
                                    ret.display()
                                ),
                            );
                            return None;
                        }
                        Some(acc_ty)
                    }
                    other => {
                        self.err(
                            args[1].span,
                            "E202_TYPE_MISMATCH",
                            format!(
                                "iter.fold(init, f) expects a function, got {}",
                                other.display()
                            ),
                        );
                        None
                    }
                }
            }
            _ => None,
        }
    }
}


/// E228: a type may refer to itself only through `vec` elements or `map` values.
fn check_type_cycles(
    file: &str,
    module: &Module,
    diags: &mut Vec<Diagnostic>,
) {
    for c in crate::typegraph::bad_cycles(module) {
        let (name, next) = (&c.name, &c.next);
        let why = match c.handle {
            Some(h) => format!(
                "passes through {h}; a type may refer to itself only through vec[...] or map[K, ...] values"
            ),
            None => "has no finite size, because every value would need another one inside it".to_string(),
        };
        diags.push(
            Diagnostic::new(
                "E228_CYCLIC_TYPE",
                file,
                c.span.line,
                c.span.col,
                format!("cyclic type reference involving '{name}' and '{next}' {why}"),
            )
            .with_patch(format!(
                "put the reference in a vec, or make it optional, for example `opt[{next}]`"
            )),
        );
    }
}

fn collect_free_vars_expr(expr: &Expr, bound: &HashSet<String>, out: &mut Vec<String>) {
    match &expr.kind {
        ExprKind::Ident(name) => {
            if !bound.contains(name) && !out.contains(name) {
                out.push(name.clone());
            }
        }
        ExprKind::FStr(parts) => {
            for p in parts {
                if let FStrPart::Expr(e) = p {
                    collect_free_vars_expr(e, bound, out);
                }
            }
        }
        ExprKind::Unary { expr: inner, .. }
        | ExprKind::OptSome(inner)
        | ExprKind::ResOk(inner)
        | ExprKind::ResErr(inner)
        | ExprKind::Try(inner)
        | ExprKind::Spawn(inner)
        | ExprKind::Await(inner) => collect_free_vars_expr(inner, bound, out),
        ExprKind::Binary { left, right, .. } => {
            collect_free_vars_expr(left, bound, out);
            collect_free_vars_expr(right, bound, out);
        }
        ExprKind::Call { callee, args } => {
            if !bound.contains(callee) && !out.contains(callee) {
                out.push(callee.clone());
            }
            for a in args {
                collect_free_vars_expr(a, bound, out);
            }
        }
        ExprKind::MethodCall { receiver, args, .. } => {
            collect_free_vars_expr(receiver, bound, out);
            for a in args {
                collect_free_vars_expr(a, bound, out);
            }
        }
        ExprKind::FieldAccess { object, .. } => collect_free_vars_expr(object, bound, out),
        ExprKind::Index { object, index } => {
            collect_free_vars_expr(object, bound, out);
            collect_free_vars_expr(index, bound, out);
        }
        ExprKind::Range { start, end, .. } => {
            collect_free_vars_expr(start, bound, out);
            collect_free_vars_expr(end, bound, out);
        }
        ExprKind::StructLit { fields, .. } => {
            for (_, e) in fields {
                collect_free_vars_expr(e, bound, out);
            }
        }
        ExprKind::VecLit { elems, .. } => {
            for e in elems {
                collect_free_vars_expr(e, bound, out);
            }
        }
        ExprKind::EnumLit { payload: Some(inner), .. } => {
            collect_free_vars_expr(inner, bound, out);
        }
        ExprKind::If {
            cond,
            then_expr,
            else_expr,
        } => {
            collect_free_vars_expr(cond, bound, out);
            collect_free_vars_expr(then_expr, bound, out);
            collect_free_vars_expr(else_expr, bound, out);
        }
        ExprKind::MatchExpr { scrutinee, arms } => {
            collect_free_vars_expr(scrutinee, bound, out);
            for arm in arms {
                let mut b = bound.clone();
                let mut pbinds = Vec::new();
                arm.pattern.collect_bindings(&mut pbinds);
                for n in pbinds {
                    b.insert(n);
                }
                if let Some(guard) = &arm.guard {
                    collect_free_vars_expr(guard, &b, out);
                }
                collect_free_vars_expr(&arm.expr, &b, out);
            }
        }
        ExprKind::Closure { params, body, .. } => {
            let mut inner_bound = bound.clone();
            for p in params {
                inner_bound.insert(p.name.clone());
            }
            for st in body {
                collect_free_vars_stmt(st, &mut inner_bound, out);
            }
        }
        _ => {}
    }
}

fn collect_free_vars_stmt(stmt: &Stmt, bound: &mut HashSet<String>, out: &mut Vec<String>) {
    match stmt {
        Stmt::Let { name, value, .. } => {
            collect_free_vars_expr(value, bound, out);
            bound.insert(name.clone());
        }
        Stmt::Assign { name, value, .. } => {
            if !bound.contains(name) && !out.contains(name) {
                out.push(name.clone());
            }
            collect_free_vars_expr(value, bound, out);
        }
        Stmt::FieldAssign { object, value, .. } => {
            if !bound.contains(object) && !out.contains(object) {
                out.push(object.clone());
            }
            collect_free_vars_expr(value, bound, out);
        }
        Stmt::IndexAssign { target, value, .. } => {
            collect_free_vars_expr(target, bound, out);
            collect_free_vars_expr(value, bound, out);
        }
        Stmt::If { cond, then_body, else_body, .. } => {
            collect_free_vars_expr(cond, bound, out);
            let mut b1 = bound.clone();
            for s in then_body {
                collect_free_vars_stmt(s, &mut b1, out);
            }
            let mut b2 = bound.clone();
            for s in else_body {
                collect_free_vars_stmt(s, &mut b2, out);
            }
        }
        Stmt::While {
            cond,
            invariants,
            body,
            ..
        } => {
            collect_free_vars_expr(cond, bound, out);
            for inv in invariants {
                collect_free_vars_expr(inv, bound, out);
            }
            let mut b = bound.clone();
            for s in body {
                collect_free_vars_stmt(s, &mut b, out);
            }
        }
        Stmt::For {
            var,
            val_var,
            iter,
            invariants,
            body,
            ..
        } => {
            collect_free_vars_expr(iter, bound, out);
            let mut b = bound.clone();
            b.insert(var.clone());
            if let Some(vv) = val_var {
                b.insert(vv.clone());
            }
            for inv in invariants {
                collect_free_vars_expr(inv, &b, out);
            }
            for s in body {
                collect_free_vars_stmt(s, &mut b, out);
            }
        }
        Stmt::Match { scrutinee, arms, .. } => {
            collect_free_vars_expr(scrutinee, bound, out);
            for arm in arms {
                let mut b = bound.clone();
                let mut pbinds = Vec::new();
                arm.pattern.collect_bindings(&mut pbinds);
                for n in pbinds {
                    b.insert(n);
                }
                if let Some(guard) = &arm.guard {
                    collect_free_vars_expr(guard, &b, out);
                }
                for s in &arm.body {
                    collect_free_vars_stmt(s, &mut b, out);
                }
            }
        }
        Stmt::Return { value, .. } => {
            if let Some(e) = value {
                collect_free_vars_expr(e, bound, out);
            }
        }
        Stmt::Expr { expr, .. } => collect_free_vars_expr(expr, bound, out),
        Stmt::Continue { .. } | Stmt::Break { .. } => {}
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{lexer, parser};

    fn check_src(src: &str) -> Vec<Diagnostic> {
        let tokens = lexer::tokenize("test.isr", src).expect("lex");
        let module = parser::parse_module("test.isr", &tokens).expect("parse");
        check_module("test.isr", &module).diags
    }

    #[test]
    fn split_and_satisfies_scoped_ffi() {
        assert_eq!(split_cap("FFI(\"sqlite3\")"), ("FFI", Some("sqlite3")));
        assert_eq!(split_cap("FFI"), ("FFI", None));

        assert!(cap_satisfies("FFI(\"sqlite3\")", "FFI(\"sqlite3\")"));
        assert!(!cap_satisfies("FFI(\"sqlite3\")", "FFI(\"tls\")"));
        assert!(!cap_satisfies("FFI(\"sqlite3\")", "FFI"));
        assert!(cap_satisfies("FFI", "FFI(\"sqlite3\")"));
        assert!(cap_satisfies("FFI", "FFI"));
    }

    #[test]
    fn scoped_ffi_extern_fn_and_caller_enforcement() {
        let ok_scoped = check_src(
            r#"
mod ok_scoped
extern fn sqlite3_open() -> i64 uses [FFI("sqlite3")]
fn main() -> unit uses [FFI("sqlite3")] {
    let _ = sqlite3_open()
}
"#,
        );
        assert!(ok_scoped.is_empty(), "unexpected diags: {:?}", ok_scoped);

        let ok_unscoped_caller = check_src(
            r#"
mod ok_unscoped
extern fn sqlite3_open() -> i64 uses [FFI("sqlite3")]
fn main() -> unit uses [FFI] {
    let _ = sqlite3_open()
}
"#,
        );
        assert!(ok_unscoped_caller.is_empty(), "unexpected diags: {:?}", ok_unscoped_caller);

        let bad_scope = check_src(
            r#"
mod bad_scope
extern fn tls_connect() -> i64 uses [FFI("tls")]
fn main() -> unit uses [FFI("sqlite3")] {
    let _ = tls_connect()
}
"#,
        );
        assert!(
            bad_scope.iter().any(|d| d.code == "E221_CAPABILITY_SCOPE_EXCEEDED"),
            "expected E221_CAPABILITY_SCOPE_EXCEEDED, got: {:?}",
            bad_scope
        );

        let lure_scoped = check_src(
            r#"
mod lure_scoped
fn decoy() -> unit uses [Deception.Alert, FFI("sqlite3")] {}
"#,
        );
        assert!(
            lure_scoped.iter().any(|d| d.code == "E226_FORBIDDEN_LURE_CAPABILITY"),
            "expected E226_FORBIDDEN_LURE_CAPABILITY, got: {:?}",
            lure_scoped
        );
    }

    #[test]
    fn test_loop_invariant_valid_bool() {
        let diags = check_src(
            r#"
mod inv_ok
fn f(xs: vec[i64]) -> i64 {
    let mut i = 0
    while i < 10 invariant i >= 0 {
        i = i + 1
    }
    for x in xs invariant x >= 0 {
        i = i + x
    }
    i
}
"#,
        );
        assert!(diags.is_empty(), "unexpected diags: {:?}", diags);
    }

    #[test]
    fn test_loop_invariant_rejects_non_bool() {
        let while_bad = check_src(
            r#"
mod inv_while_bad
fn f() -> i64 {
    let mut i = 0
    while i < 10 invariant i + 1 {
        i = i + 1
    }
    i
}
"#,
        );
        assert!(
            while_bad.iter().any(|d| d.code == "E202_TYPE_MISMATCH" && d.message.contains("while loop invariant must be bool")),
            "expected while invariant type error, got: {:?}",
            while_bad
        );

        let for_bad = check_src(
            r#"
mod inv_for_bad
fn f(xs: vec[i64]) -> i64 {
    let mut i = 0
    for x in xs invariant x {
        i = i + x
    }
    i
}
"#,
        );
        assert!(
            for_bad.iter().any(|d| d.code == "E202_TYPE_MISMATCH" && d.message.contains("for loop invariant must be bool")),
            "expected for invariant type error, got: {:?}",
            for_bad
        );
    }

    #[test]
    fn test_multiple_loop_invariants_typechecked() {
        let diags = check_src(
            r#"
mod inv_multi_ok
fn f(n: i64) -> i64 {
    let mut acc = 0
    for x in 0..n
        invariant acc >= 0
        invariant x >= 0, x <= n
    {
        acc = acc + x
    }
    let mut i = 0
    while i < n invariant i >= 0 invariant i <= n {
        i = i + 1
    }
    acc + i
}
"#,
        );
        assert!(diags.is_empty(), "unexpected diags: {:?}", diags);

        let bad_second = check_src(
            r#"
mod inv_multi_bad
fn f(n: i64) -> i64 {
    let mut i = 0
    while i < n invariant i >= 0 invariant i {
        i = i + 1
    }
    i
}
"#,
        );
        assert!(
            bad_second
                .iter()
                .any(|d| d.code == "E202_TYPE_MISMATCH"
                    && d.message.contains("while loop invariant must be bool")),
            "expected second invariant type error, got: {:?}",
            bad_second
        );
    }

    #[test]
    fn test_loop_invariant_rejects_secret() {
        let while_secret = check_src(
            r#"
mod inv_while_secret
fn f(s: secret[i64]) -> i64 {
    let mut i = 0
    while i < 10 invariant s > 0 {
        i = i + 1
    }
    i
}
"#,
        );
        assert!(
            while_secret
                .iter()
                .any(|d| d.code == "E217_SECRET_IN_CONTROL_FLOW"),
            "expected secret-in-invariant error, got: {:?}",
            while_secret
        );

        let for_secret = check_src(
            r#"
mod inv_for_secret
fn f(s: secret[i64]) -> i64 {
    let mut i = 0
    for x in 0..3 invariant s > 0 {
        i = i + x
    }
    i
}
"#,
        );
        assert!(
            for_secret
                .iter()
                .any(|d| d.code == "E217_SECRET_IN_CONTROL_FLOW"),
            "expected secret-in-invariant error, got: {:?}",
            for_secret
        );
    }

    #[test]
    fn test_derive_json_valid_and_registers_fns() {
        let diags = check_src(
            r#"
mod derive_ok
#[derive(Json)]
struct Outer {
    id: i64,
    score: f64,
    active: bool,
    name: str,
    inner: Inner,
}

@derive(Json)
struct Inner {
    tag: str,
}

fn roundtrip(v: Outer) -> res[Outer, str] {
    let raw: str = Outer_to_json(v)
    Outer_from_json(raw)
}
"#,
        );
        assert!(diags.is_empty(), "unexpected diags: {:?}", diags);
    }

    #[test]
    fn test_derive_json_rejects_invalid_targets_and_fields() {
        let unknown = check_src(
            r#"
mod derive_unknown
#[derive(Bogus)]
struct A { x: i64 }
"#,
        );
        assert!(
            unknown.iter().any(|d| d.code == "E201_UNKNOWN_SYMBOL" && d.message.contains("unknown derive 'Bogus'")),
            "expected unknown derive error, got: {:?}",
            unknown
        );

        let linear = check_src(
            r#"
mod derive_linear
#[derive(Json)]
linear struct L { x: i64 }
"#,
        );
        assert!(
            linear.iter().any(|d| d.code == "E202_TYPE_MISMATCH" && d.message.contains("linear struct 'L'")),
            "expected linear struct derive error, got: {:?}",
            linear
        );

        let generic = check_src(
            r#"
mod derive_generic
#[derive(Json)]
struct Box[T] { val: T }
"#,
        );
        assert!(
            generic.iter().any(|d| d.code == "E202_TYPE_MISMATCH" && d.message.contains("generic struct 'Box'")),
            "expected generic struct derive error, got: {:?}",
            generic
        );

        let bad_fields = check_src(
            r#"
mod derive_bad_fields
struct Plain { x: i64 }
#[derive(Json)]
struct Bad {
    s: secret[i64],
    m: map[i64, i64],
    oo: opt[opt[i64]],
    p: Plain,
}
"#,
        );
        assert_eq!(
            bad_fields.iter().filter(|d| d.code == "E202_TYPE_MISMATCH").count(),
            4,
            "expected 4 unsupported field errors, got: {:?}",
            bad_fields
        );
        assert!(bad_fields.iter().any(|d| d.message.contains("secret[T]")));
    }

    #[test]
    fn trait_default_methods_and_unsatisfied_bounds_checked() {
        fn check_with_mono(src: &str) -> Vec<Diagnostic> {
            let tokens = lexer::tokenize("test.isr", src).expect("lex");
            let mut module = parser::parse_module("test.isr", &tokens).expect("parse");
            crate::mono::monomorphize_module(&mut module);
            check_module("test.isr", &module).diags
        }

        // 1. Default method inheritance + override passes
        let ok = check_with_mono(
            r#"
mod default_ok
struct A { label: str }
struct B { label: str }
trait Describable {
    fn name(self: Self) -> str
    fn describe(self: Self) -> str {
        return self.name()
    }
}
impl Describable for A {
    fn name(self: A) -> str { return self.label }
}
impl Describable for B {
    fn name(self: B) -> str { return self.label }
    fn describe(self: B) -> str { return str_concat("custom:", self.label) }
}
pub fn main() -> str {
    let a: A = A { label: "alpha" }
    let b: B = B { label: "beta" }
    return str_concat(a.describe(), str_concat(",", b.describe()))
}
"#,
        );
        assert!(ok.is_empty(), "expected no diagnostics, got: {:?}", ok);

        // 2. Missing bodyless required method still produces E229_MISSING_TRAIT_IMPL
        let miss_req = check_with_mono(
            r#"
mod default_miss_req
struct C { label: str }
trait Describable {
    fn name(self: Self) -> str
    fn describe(self: Self) -> str {
        return self.name()
    }
}
impl Describable for C {}
pub fn main() -> i64 { return 0 }
"#,
        );
        assert!(
            miss_req.iter().any(|d| d.code == "E229_MISSING_TRAIT_IMPL"),
            "expected E229_MISSING_TRAIT_IMPL, got: {:?}",
            miss_req
        );

        // 3. Unsatisfied generic trait bound fails with E260_TRAIT_BOUND_NOT_SATISFIED
        let bad_bound = check_with_mono(
            r#"
mod bad_bound
struct Unbound { x: i64 }
trait Describable {
    fn name(self: Self) -> str
    fn describe(self: Self) -> str {
        return self.name()
    }
}
fn show[T: Describable](x: T) -> str {
    return x.describe()
}
pub fn main() -> str {
    let u: Unbound = Unbound { x: 7 }
    return show(u)
}
"#,
        );
        assert!(
            bad_bound
                .iter()
                .any(|d| d.code == "E260_TRAIT_BOUND_NOT_SATISFIED"),
            "expected E260_TRAIT_BOUND_NOT_SATISFIED, got: {:?}",
            bad_bound
        );

        // 4. Generic function checked directly without mono allows bounded trait method call
        let direct = check_src(
            r#"
mod direct_bound
trait Describable {
    fn describe(self: Self) -> str
}
fn show[T: Describable](x: T) -> str {
    return x.describe()
}
"#,
        );
        assert!(direct.is_empty(), "expected no diagnostics, got: {:?}", direct);
    }
}
