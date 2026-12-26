//! PostgreSQL built-ins (`pg_pool`, `pg_exec`, ...) and their types.

use crate::ast::{FieldDecl, Module, Span, StructDecl, Type};

pub(crate) const PARAM: &str = "PgParam";
pub(crate) const ROW: &str = "PgRow";
pub(crate) const ROWS: &str = "PgRows";
pub(crate) const TYPES: [&str; 3] = [PARAM, ROW, ROWS];
/// `#[derive(Row)]` generates `<Struct>_from_row`.
pub(crate) const DERIVE: &str = "Row";

pub(crate) struct Builtin {
    pub params: Vec<Type>,
    pub ret: Type,
    /// Talks to the server, so it needs `uses [Net]`.
    pub net: bool,
}

pub(crate) const BUILTINS: [&str; 13] = [
    "pg_pool",
    "pg_pool_close",
    "pg_acquire",
    "pg_release",
    "pg_exec",
    "pg_begin",
    "pg_commit",
    "pg_rollback",
    "pg_text",
    "pg_int",
    "pg_float",
    "pg_bool",
    "pg_null",
];

fn named(name: &str) -> Type {
    Type::Named(name.into())
}

fn result(ok: Type) -> Type {
    Type::Res(Box::new(ok), Box::new(Type::Str))
}

pub(crate) fn builtin(name: &str) -> Option<Builtin> {
    let secret = Type::Secret(Box::new(Type::Str));
    let untrusted = Type::Untrusted(Box::new(Type::Str));
    let (params, ret, net) = match name {
        "pg_pool" => (
            vec![Type::Str, Type::I64, Type::Str, Type::Str, secret, Type::Str],
            result(Type::I64),
            true,
        ),
        "pg_pool_close" | "pg_release" => (vec![Type::I64], Type::Bool, true),
        "pg_acquire" => (vec![Type::I64], result(Type::I64), true),
        "pg_exec" => (
            vec![Type::I64, Type::Str, Type::Vec(Box::new(named(PARAM)))],
            result(named(ROWS)),
            true,
        ),
        "pg_begin" | "pg_commit" | "pg_rollback" => (vec![Type::I64], result(Type::Bool), true),
        // Also accepts a plain str; see the checker.
        "pg_text" => (vec![untrusted], named(PARAM), false),
        "pg_int" => (vec![Type::I64], named(PARAM), false),
        "pg_float" => (vec![Type::F64], named(PARAM), false),
        "pg_bool" => (vec![Type::Bool], named(PARAM), false),
        "pg_null" => (vec![], named(PARAM), false),
        _ => return None,
    };
    Some(Builtin { params, ret, net })
}

pub(crate) fn structs() -> Vec<StructDecl> {
    let span = Span::default();
    let make = |name: &str, fields: Vec<(&str, Type)>| StructDecl {
        is_pub: true,
        is_linear: false,
        is_repr_c: false,
        name: name.into(),
        type_params: Vec::new(),
        type_param_bounds: Vec::new(),
        derives: Vec::new(),
        fields: fields
            .into_iter()
            .map(|(name, ty)| FieldDecl { name: name.into(), ty, span })
            .collect(),
        span,
    };
    let strings = Type::Vec(Box::new(Type::Str));
    vec![
        make(
            PARAM,
            vec![("value", Type::Untrusted(Box::new(Type::Str))), ("is_null", Type::Bool)],
        ),
        make(
            ROW,
            vec![
                ("columns", strings.clone()),
                ("values", Type::Vec(Box::new(Type::Opt(Box::new(Type::Str))))),
            ],
        ),
        make(
            ROWS,
            vec![
                ("columns", strings),
                ("rows", Type::Vec(Box::new(named(ROW)))),
                ("affected", Type::I64),
            ],
        ),
    ]
}

/// A program's own type of the same name wins over the built-in one.
pub(crate) fn is_taken(module: &Module, name: &str) -> bool {
    module.structs.iter().any(|s| s.name == name)
        || module.enums.iter().any(|e| e.name == name)
        || module.opaque_types.iter().any(|o| o.name == name)
}

/// Adds the built-in types to the module that C is generated from.
pub(crate) fn with_types(module: &Module) -> Module {
    let mut out = module.clone();
    out.structs.splice(0..0, structs().into_iter().filter(|s| !is_taken(module, &s.name)));
    out
}

pub(crate) fn mentions_type(ty: &Type) -> bool {
    match ty {
        Type::Named(n) => TYPES.contains(&n.as_str()),
        Type::Vec(i) | Type::Opt(i) | Type::Chan(i) | Type::Iter(i) => mentions_type(i),
        Type::Res(a, b) | Type::Map(a, b) => mentions_type(a) || mentions_type(b),
        Type::Fn(ps, r, _) => ps.iter().any(mentions_type) || mentions_type(r),
        _ => false,
    }
}
