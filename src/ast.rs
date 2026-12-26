#![allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Span {
    pub file_id: u32,
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Type {
    I64,
    U8,
    U32,
    U64,
    F32,
    F64,
    Bool,
    Str,
    Unit,
    Ptr,
    PtrT(Box<Type>),
    MutPtrT(Box<Type>),
    CStr,
    CInt,
    CUInt,
    CLong,
    CULong,
    CShort,
    CUShort,
    CChar,
    CUChar,
    CSize,
    CSSize,
    CFloat,
    CDouble,
    CVoid,
    Bytes(usize),
    Tensor(Box<Type>, Vec<usize>),
    Secret(Box<Type>),
    Untrusted(Box<Type>),
    Canary(Box<Type>),
    Uncertain(Box<Type>),
    Named(String),
    GenericInst(String, Vec<Type>),
    Opt(Box<Type>),
    Res(Box<Type>, Box<Type>),
    Vec(Box<Type>),
    Iter(Box<Type>),
    Chan(Box<Type>),
    Task(Box<Type>),
    Map(Box<Type>, Box<Type>),
    Fn(Vec<Type>, Box<Type>, Vec<String>),
    DynTrait(String),
}

impl Type {
    pub fn display(&self) -> String {
        match self {
            Type::I64 => "i64".to_string(),
            Type::U8 => "u8".to_string(),
            Type::U32 => "u32".to_string(),
            Type::U64 => "u64".to_string(),
            Type::F32 => "f32".to_string(),
            Type::F64 => "f64".to_string(),
            Type::Bool => "bool".to_string(),
            Type::Str => "str".to_string(),
            Type::Unit => "unit".to_string(),
            Type::Ptr => "ptr".to_string(),
            Type::PtrT(inner) => format!("Ptr[{}]", inner.display()),
            Type::MutPtrT(inner) => format!("MutPtr[{}]", inner.display()),
            Type::CStr => "c_str".to_string(),
            Type::CInt => "c_int".to_string(),
            Type::CUInt => "c_uint".to_string(),
            Type::CLong => "c_long".to_string(),
            Type::CULong => "c_ulong".to_string(),
            Type::CShort => "c_short".to_string(),
            Type::CUShort => "c_ushort".to_string(),
            Type::CChar => "c_char".to_string(),
            Type::CUChar => "c_uchar".to_string(),
            Type::CSize => "c_size".to_string(),
            Type::CSSize => "c_ssize".to_string(),
            Type::CFloat => "c_float".to_string(),
            Type::CDouble => "c_double".to_string(),
            Type::CVoid => "c_void".to_string(),
            Type::Bytes(n) => format!("bytes[{}]", n),
            Type::Tensor(elem, dims) => {
                let ds: Vec<String> = dims.iter().map(|d| d.to_string()).collect();
                format!("tensor[{}, {}]", elem.display(), ds.join(", "))
            }
            Type::Secret(inner) => format!("secret[{}]", inner.display()),
            Type::Untrusted(inner) => format!("untrusted[{}]", inner.display()),
            Type::Canary(inner) => format!("canary[{}]", inner.display()),
            Type::Uncertain(inner) => format!("uncertain[{}]", inner.display()),
            Type::Named(n) => n.clone(),
            Type::GenericInst(n, args) => {
                let ds: Vec<String> = args.iter().map(|a| a.display()).collect();
                format!("{}[{}]", n, ds.join(", "))
            }
            Type::Opt(inner) => format!("opt[{}]", inner.display()),
            Type::Res(ok, err) => format!("res[{}, {}]", ok.display(), err.display()),
            Type::Vec(inner) => format!("vec[{}]", inner.display()),
            Type::Iter(inner) => format!("Iter[{}]", inner.display()),
            Type::Chan(inner) => format!("chan[{}]", inner.display()),
            Type::Task(inner) => format!("Task[{}]", inner.display()),
            Type::Map(k, v) => format!("map[{}, {}]", k.display(), v.display()),
            Type::Fn(params, ret, uses) => {
                let ps: Vec<String> = params.iter().map(|p| p.display()).collect();
                if uses.is_empty() {
                    format!("fn({}) -> {}", ps.join(", "), ret.display())
                } else {
                    format!("fn({}) -> {} uses [{}]", ps.join(", "), ret.display(), uses.join(", "))
                }
            }
            Type::DynTrait(name) => format!("dyn {}", name),
        }
    }

    pub fn c_mangled(&self) -> String {
        match self {
            Type::I64 => "i64".to_string(),
            Type::U8 => "u8".to_string(),
            Type::U32 => "u32".to_string(),
            Type::U64 => "u64".to_string(),
            Type::F32 => "f32".to_string(),
            Type::F64 => "f64".to_string(),
            Type::Bool => "bool".to_string(),
            Type::Str => "str".to_string(),
            Type::Unit => "unit".to_string(),
            Type::Ptr => "ptr".to_string(),
            Type::PtrT(inner) => format!("ptrt_{}", inner.c_mangled()),
            Type::MutPtrT(inner) => format!("mutptrt_{}", inner.c_mangled()),
            Type::CStr => "c_str".to_string(),
            Type::CInt => "c_int".to_string(),
            Type::CUInt => "c_uint".to_string(),
            Type::CLong => "c_long".to_string(),
            Type::CULong => "c_ulong".to_string(),
            Type::CShort => "c_short".to_string(),
            Type::CUShort => "c_ushort".to_string(),
            Type::CChar => "c_char".to_string(),
            Type::CUChar => "c_uchar".to_string(),
            Type::CSize => "c_size".to_string(),
            Type::CSSize => "c_ssize".to_string(),
            Type::CFloat => "c_float".to_string(),
            Type::CDouble => "c_double".to_string(),
            Type::CVoid => "c_void".to_string(),
            Type::Bytes(n) => format!("bytes_{}", n),
            Type::Tensor(elem, dims) => {
                let ds: Vec<String> = dims.iter().map(|d| d.to_string()).collect();
                if ds.is_empty() {
                    format!("tensor_{}", elem.c_mangled())
                } else {
                    format!("tensor_{}_{}", elem.c_mangled(), ds.join("_"))
                }
            }
            Type::Secret(inner) => format!("secret_{}", inner.c_mangled()),
            Type::Untrusted(inner) => format!("untrusted_{}", inner.c_mangled()),
            Type::Canary(inner) => format!("canary_{}", inner.c_mangled()),
            Type::Uncertain(inner) => format!("uncertain_{}", inner.c_mangled()),
            Type::Named(n) => n.clone(),
            Type::GenericInst(n, args) => {
                let ds: Vec<String> = args.iter().map(|a| a.c_mangled()).collect();
                format!("{}__{}", n, ds.join("__"))
            }
            Type::Opt(inner) => format!("opt_{}", inner.c_mangled()),
            Type::Res(ok, err) => format!("res_{}_{}", ok.c_mangled(), err.c_mangled()),
            Type::Vec(inner) => format!("vec_{}", inner.c_mangled()),
            Type::Iter(inner) => format!("iter_{}", inner.c_mangled()),
            Type::Chan(inner) => format!("chan_{}", inner.c_mangled()),
            Type::Task(inner) => format!("task_{}", inner.c_mangled()),
            Type::Map(k, v) => format!("map_{}_{}", k.c_mangled(), v.c_mangled()),
            Type::Fn(params, ret, _uses) => {
                let ps: Vec<String> = params.iter().map(|p| p.c_mangled()).collect();
                if ps.is_empty() {
                    format!("fn_void_to_{}", ret.c_mangled())
                } else {
                    format!("fn_{}_to_{}", ps.join("_"), ret.c_mangled())
                }
            }
            Type::DynTrait(name) => format!("dyn_{}", name),
        }
    }

    /// Element types with a built-in total order, accepted by `vec.sort()`.
    pub fn is_sortable(&self) -> bool {
        matches!(
            self,
            Type::I64 | Type::U8 | Type::U32 | Type::U64 | Type::F32 | Type::F64 | Type::Str
        )
    }

    pub fn is_rc(&self) -> bool {
        matches!(
            self,
            Type::Vec(_) | Type::Chan(_) | Type::Map(_, _) | Type::Fn(_, _, _) | Type::DynTrait(_)
        )
    }

    // --- Wave 13 Track 3: Higher-Order & Closures ---
    /// Sentinel type used for unannotated inline lambda parameters or return types
    /// prior to type inference in the checker. Reusing `Type::Named("_")` avoids
    /// changing exhaustive `match` arms across unrelated compiler passes.
    pub fn infer() -> Type {
        Type::Named("_".to_string())
    }

    pub fn is_infer(&self) -> bool {
        matches!(self, Type::Named(n) if n == "_")
    }

    /// Total number of scalar elements for a static tensor shape, if valid.
    pub fn tensor_elems(&self) -> Option<usize> {
        match self {
            Type::Tensor(_, dims) if !dims.is_empty() => {
                dims.iter().try_fold(1usize, |acc, d| acc.checked_mul(*d))
            }
            _ => None,
        }
    }

    pub fn is_c_int(&self) -> bool {
        matches!(
            self,
            Type::CInt | Type::CUInt | Type::CLong | Type::CULong
                | Type::CShort | Type::CUShort | Type::CChar | Type::CUChar
                | Type::CSize | Type::CSSize
        )
    }

    pub fn is_c_float(&self) -> bool {
        matches!(self, Type::CFloat | Type::CDouble)
    }

    pub fn is_c_numeric(&self) -> bool {
        self.is_c_int() || self.is_c_float()
    }

    pub fn is_ffi_ptr(&self) -> bool {
        matches!(self, Type::Ptr | Type::PtrT(_) | Type::MutPtrT(_) | Type::CStr)
    }
}

#[derive(Debug, Clone)]
pub struct ImportDecl {
    pub name: String,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct TraitDecl {
    pub is_pub: bool,
    pub name: String,
    pub methods: Vec<FnDecl>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ImplDecl {
    pub trait_name: String,
    pub target_ty: Type,
    pub methods: Vec<FnDecl>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinkSpec {
    pub lib: Option<String>,
    pub header: Option<String>,
    pub framework: Option<String>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpaqueTypeDecl {
    pub is_pub: bool,
    pub name: String,
    pub span: Span,
}

/// `[pub] const NAME: T = expr`.
#[derive(Debug, Clone)]
pub struct ConstDecl {
    pub is_pub: bool,
    pub name: String,
    pub ty: Type,
    pub value: Expr,
    pub span: Span,
}

/// The evaluated value of a constant.
#[derive(Debug, Clone, PartialEq)]
pub struct ConstValue {
    pub ty: Type,
    pub data: ConstData,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ConstData {
    Int(i128),
    Float(f64),
    Bool(bool),
    Str(String),
}

#[derive(Debug, Clone)]
pub struct Module {
    pub name: String,
    pub consts: Vec<ConstDecl>,
    /// Constants an importer of this module can see, filled in by `lower`.
    pub const_exports: std::collections::BTreeMap<String, ConstValue>,
    /// Types of the literals that replaced constant names, so that a typed
    /// constant does not adapt to its context the way a literal does.
    pub const_pins: std::collections::HashMap<Span, Type>,
    pub imports: Vec<ImportDecl>,
    pub opaque_types: Vec<OpaqueTypeDecl>,
    pub links: Vec<LinkSpec>,
    pub structs: Vec<StructDecl>,
    pub enums: Vec<EnumDecl>,
    pub traits: Vec<TraitDecl>,
    pub impls: Vec<ImplDecl>,
    pub functions: Vec<FnDecl>,
}

#[derive(Debug, Clone)]
pub struct FieldDecl {
    pub name: String,
    pub ty: Type,
    pub span: Span,
}

#[derive(Debug, Clone, Default)]
pub struct ItemAttrs {
    pub is_no_heap: bool,
    pub is_repr_c: bool,
    pub derives: Vec<String>,
    pub link: Option<LinkSpec>,
    pub link_name: Option<String>,
    pub export_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct StructDecl {
    pub is_pub: bool,
    pub is_linear: bool,
    pub is_repr_c: bool,
    pub name: String,
    pub type_params: Vec<String>,
    pub type_param_bounds: Vec<(String, Vec<String>)>,
    pub derives: Vec<String>,
    pub fields: Vec<FieldDecl>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct VariantDecl {
    pub name: String,
    pub payload: Option<Type>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct EnumDecl {
    pub is_pub: bool,
    pub is_repr_c: bool,
    pub name: String,
    pub type_params: Vec<String>,
    pub type_param_bounds: Vec<(String, Vec<String>)>,
    pub derives: Vec<String>,
    pub variants: Vec<VariantDecl>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Param {
    pub name: String,
    pub ty: Type,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct PostContract {
    pub result_name: String,
    pub expr: Expr,
    pub raw: String,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct PreContract {
    pub expr: Expr,
    pub raw: String,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct FnDecl {
    pub is_pub: bool,
    pub is_extern: bool,
    pub is_c_abi: bool,
    pub is_variadic: bool,
    pub is_no_heap: bool,
    pub is_async: bool,
    pub link: Option<LinkSpec>,
    pub link_name: Option<String>,
    pub export_name: Option<String>,
    pub name: String,
    pub type_params: Vec<String>,
    pub type_param_bounds: Vec<(String, Vec<String>)>,
    pub required_trait_impls: Vec<(Type, String, Span)>,
    pub params: Vec<Param>,
    pub ret_ty: Type,
    pub uses: Vec<String>,
    pub pre: Vec<PreContract>,
    pub post: Vec<PostContract>,
    pub body: Vec<Stmt>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum Pattern {
    EnumVariant {
        enum_name: String,
        type_args: Vec<Type>,
        variant: String,
        binding: Option<String>,
    },
    EnumVariantNested {
        enum_name: String,
        type_args: Vec<Type>,
        variant: String,
        inner: Box<Pattern>,
    },
    OptSome(Option<String>),
    OptSomeNested(Box<Pattern>),
    OptNone,
    ResOk(Option<String>),
    ResOkNested(Box<Pattern>),
    ResErr(Option<String>),
    ResErrNested(Box<Pattern>),
    Int(i64),
    Str(String),
    Bind(String),
    Struct {
        name: String,
        fields: Vec<(String, Pattern)>,
    },
    Or(Vec<Pattern>),
    Wildcard,
}

impl Pattern {
    /// Collect all variable names bound by this pattern (recursively).
    pub fn collect_bindings(&self, out: &mut Vec<String>) {
        match self {
            Pattern::EnumVariant {
                binding: Some(b), ..
            }
            | Pattern::OptSome(Some(b))
            | Pattern::ResOk(Some(b))
            | Pattern::ResErr(Some(b))
            | Pattern::Bind(b) => out.push(b.clone()),
            Pattern::EnumVariantNested { inner, .. }
            | Pattern::OptSomeNested(inner)
            | Pattern::ResOkNested(inner)
            | Pattern::ResErrNested(inner) => inner.collect_bindings(out),
            Pattern::Struct { fields, .. } => {
                for (_, fp) in fields {
                    fp.collect_bindings(out);
                }
            }
            Pattern::Or(pats) => {
                if let Some(first) = pats.first() {
                    first.collect_bindings(out);
                }
            }
            Pattern::EnumVariant { binding: None, .. }
            | Pattern::OptSome(None)
            | Pattern::ResOk(None)
            | Pattern::ResErr(None)
            | Pattern::OptNone
            | Pattern::Int(_)
            | Pattern::Str(_)
            | Pattern::Wildcard => {}
        }
    }
}

#[derive(Debug, Clone)]
pub struct MatchArm {
    pub pattern: Pattern,
    pub guard: Option<Expr>,
    pub body: Vec<Stmt>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct MatchExprArm {
    pub pattern: Pattern,
    pub guard: Option<Expr>,
    pub expr: Expr,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct MockHandler {
    pub op_name: String,
    pub handler: Expr,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Let {
        mutable: bool,
        name: String,
        ty: Option<Type>,
        value: Expr,
        span: Span,
    },
    Assign {
        name: String,
        value: Expr,
        /// `Some` for `x += e`; `value` is then `x + e`.
        op: Option<BinOp>,
        span: Span,
    },
    FieldAssign {
        object: String,
        fields: Vec<String>,
        value: Expr,
        /// `Some` for `s.f += e`; `value` is then `s.f + e`.
        op: Option<BinOp>,
        span: Span,
    },
    /// `v[i] = x`, `grid[r][c] = x`, `s.items[i] = x`, `v[i].field = x`.
    /// `target` is a chain of `Index` / `FieldAccess` nodes with at least one `Index`.
    IndexAssign {
        target: Expr,
        value: Expr,
        /// `Some` for `v[i] += e`; `value` is then `v[i] + e`. `lower` has
        /// already bound any index with side effects to a temporary.
        op: Option<BinOp>,
        span: Span,
    },
    If {
        cond: Expr,
        then_body: Vec<Stmt>,
        else_body: Vec<Stmt>,
        span: Span,
    },
    While {
        cond: Expr,
        invariants: Vec<Expr>,
        body: Vec<Stmt>,
        span: Span,
    },
    For {
        var: String,
        val_var: Option<String>,
        iter: Expr,
        invariants: Vec<Expr>,
        body: Vec<Stmt>,
        span: Span,
    },
    Match {
        scrutinee: Expr,
        arms: Vec<MatchArm>,
        span: Span,
    },
    Scope {
        body: Vec<Stmt>,
        span: Span,
    },
    Mock {
        capability: Option<String>,
        handlers: Vec<MockHandler>,
        body: Vec<Stmt>,
        span: Span,
    },
    Spawn {
        callee: String,
        args: Vec<Expr>,
        span: Span,
    },
    Return {
        value: Option<Expr>,
        span: Span,
    },
    Continue {
        span: Span,
    },
    Break {
        span: Span,
    },
    Expr {
        expr: Expr,
        span: Span,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
}

impl BinOp {
    pub fn symbol(&self) -> &'static str {
        match self {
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
        }
    }

    /// Higher binds tighter. Mirrors the `parse_or` .. `parse_mul` chain.
    pub fn precedence(self) -> u8 {
        match self {
            BinOp::Or => 1,
            BinOp::And => 2,
            BinOp::BitOr => 3,
            BinOp::BitXor => 4,
            BinOp::BitAnd => 5,
            BinOp::Eq | BinOp::Ne => 6,
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => 7,
            BinOp::Shl | BinOp::Shr => 8,
            BinOp::Add | BinOp::Sub => 9,
            BinOp::Mul | BinOp::Div | BinOp::Mod => 10,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    Not,
    BitNot,
}

/// The method name the parser gives `v[a..b]`. No source method can have it.
pub const SLICE_METHOD: &str = "[..]";

#[derive(Debug, Clone)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum FStrPart {
    Literal(String),
    Expr(Expr),
}

#[derive(Debug, Clone)]
pub enum ExprKind {
    Int(i64),
    UInt(u64),
    Float(String),
    Bool(bool),
    Str(String),
    FStr(Vec<FStrPart>),
    Ident(String),
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Cast {
        expr: Box<Expr>,
        target_ty: Type,
    },
    Binary {
        op: BinOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Call {
        callee: String,
        args: Vec<Expr>,
    },
    StructLit {
        name: String,
        type_args: Vec<Type>,
        fields: Vec<(String, Expr)>,
    },
    EnumLit {
        enum_name: String,
        type_args: Vec<Type>,
        variant: String,
        payload: Option<Box<Expr>>,
    },
    FieldAccess {
        object: Box<Expr>,
        field: String,
    },
    MethodCall {
        receiver: Box<Expr>,
        method: String,
        args: Vec<Expr>,
    },
    Index {
        object: Box<Expr>,
        index: Box<Expr>,
    },
    VecLit {
        elem_ty: Option<Type>,
        elems: Vec<Expr>,
    },
    MapLit {
        key_ty: Type,
        val_ty: Type,
    },
    Range {
        start: Box<Expr>,
        end: Box<Expr>,
        inclusive: bool,
    },
    OptSome(Box<Expr>),
    OptNone,
    ResOk(Box<Expr>),
    ResErr(Box<Expr>),
    Try(Box<Expr>),
    /// `if a { x } else { y }` as a value. `else if` nests in `else_expr`.
    If {
        cond: Box<Expr>,
        then_expr: Box<Expr>,
        else_expr: Box<Expr>,
    },
    MatchExpr {
        scrutinee: Box<Expr>,
        arms: Vec<MatchExprArm>,
    },
    Closure {
        params: Vec<Param>,
        ret_ty: Type,
        uses: Vec<String>,
        body: Vec<Stmt>,
    },
    Spawn(Box<Expr>),
    Await(Box<Expr>),
}
