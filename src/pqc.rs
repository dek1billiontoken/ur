use crate::ast::{FieldDecl, Span, StructDecl, Type};

pub(crate) const KEYGEN: &str = "crypto_mlkem768_keygen";
pub(crate) const ENCAPS: &str = "crypto_mlkem768_encapsulate";
pub(crate) const DECAPS: &str = "crypto_mlkem768_decapsulate";
pub(crate) const KEY_PAIR: &str = "MlKem768KeyPair";
pub(crate) const ENCAPSULATION: &str = "MlKem768Encapsulation";
pub(crate) const PUBLIC_KEY: Type = Type::Bytes(1184);
pub(crate) const CIPHERTEXT: Type = Type::Bytes(1088);
pub(crate) const XWING_KEYGEN: &str = "crypto_xwing_keygen";
pub(crate) const XWING_ENCAPS: &str = "crypto_xwing_encapsulate";
pub(crate) const XWING_DECAPS: &str = "crypto_xwing_decapsulate";
pub(crate) const XWING_KEY_PAIR: &str = "XWingKeyPair";
pub(crate) const XWING_ENCAPSULATION: &str = "XWingEncapsulation";
pub(crate) const XWING_PUBLIC_KEY: Type = Type::Bytes(1216);
pub(crate) const XWING_CIPHERTEXT: Type = Type::Bytes(1120);
pub(crate) const MLDSA_KEYGEN: &str = "crypto_mldsa65_keygen";
pub(crate) const MLDSA_SIGN: &str = "crypto_mldsa65_sign";
pub(crate) const MLDSA_VERIFY: &str = "crypto_mldsa65_verify";
pub(crate) const MLDSA_KEY_PAIR: &str = "MlDsa65KeyPair";
pub(crate) const MLDSA_PUBLIC_KEY: Type = Type::Bytes(1952);
pub(crate) const MLDSA_SIGNATURE: Type = Type::Bytes(3309);
pub(crate) const HYBRID_SIG_KEYGEN: &str = "crypto_hybrid_sig_keygen";
pub(crate) const HYBRID_SIG_SIGN: &str = "crypto_hybrid_sig_sign";
pub(crate) const HYBRID_SIG_VERIFY: &str = "crypto_hybrid_sig_verify";
pub(crate) const HYBRID_SIG_KEY_PAIR: &str = "HybridSigKeyPair";
pub(crate) const HYBRID_SIG_PUBLIC_KEY: Type = Type::Bytes(1984);
pub(crate) const HYBRID_SIG_SIGNATURE: Type = Type::Bytes(3381);

pub(crate) struct Builtin {
    pub params: Vec<Type>,
    pub ret: Type,
    pub rng: bool,
    pub xwing: bool,
    pub mldsa: bool,
    pub hybrid_sig: bool,
}

pub(crate) const BUILTINS: [&str; 12] = [
    KEYGEN,
    ENCAPS,
    DECAPS,
    XWING_KEYGEN,
    XWING_ENCAPS,
    XWING_DECAPS,
    MLDSA_KEYGEN,
    MLDSA_SIGN,
    MLDSA_VERIFY,
    HYBRID_SIG_KEYGEN,
    HYBRID_SIG_SIGN,
    HYBRID_SIG_VERIFY,
];

pub(crate) fn builtin(name: &str) -> Option<Builtin> {
    let result = |ty| Type::Res(Box::new(ty), Box::new(Type::Str));
    let named = |name: &str| Type::Named(name.into());
    let (params, ret, rng, xwing, mldsa, hybrid_sig) = match name {
        KEYGEN => (vec![], named(KEY_PAIR), true, false, false, false),
        ENCAPS => (vec![PUBLIC_KEY], result(named(ENCAPSULATION)), true, false, false, false),
        DECAPS => (
            vec![private_key(), CIPHERTEXT],
            result(shared_secret()),
            false,
            false,
            false,
            false,
        ),
        XWING_KEYGEN => (vec![], named(XWING_KEY_PAIR), true, true, false, false),
        XWING_ENCAPS => (
            vec![XWING_PUBLIC_KEY],
            result(named(XWING_ENCAPSULATION)),
            true,
            true,
            false,
            false,
        ),
        XWING_DECAPS => (
            vec![shared_secret(), XWING_CIPHERTEXT],
            shared_secret(),
            false,
            true,
            false,
            false,
        ),
        MLDSA_KEYGEN => (vec![], named(MLDSA_KEY_PAIR), true, false, true, false),
        MLDSA_SIGN => (
            vec![mldsa_private_key(), Type::Str],
            result(MLDSA_SIGNATURE),
            true,
            false,
            true,
            false,
        ),
        MLDSA_VERIFY => (
            vec![MLDSA_PUBLIC_KEY, Type::Str, MLDSA_SIGNATURE],
            Type::Bool,
            false,
            false,
            true,
            false,
        ),
        HYBRID_SIG_KEYGEN => (vec![], named(HYBRID_SIG_KEY_PAIR), true, false, false, true),
        HYBRID_SIG_SIGN => (
            vec![hybrid_sig_private_key(), Type::Str],
            result(HYBRID_SIG_SIGNATURE),
            true,
            false,
            false,
            true,
        ),
        HYBRID_SIG_VERIFY => (
            vec![HYBRID_SIG_PUBLIC_KEY, Type::Str, HYBRID_SIG_SIGNATURE],
            Type::Bool,
            false,
            false,
            false,
            true,
        ),
        _ => return None,
    };
    Some(Builtin {
        params,
        ret,
        rng,
        xwing,
        mldsa,
        hybrid_sig,
    })
}

pub(crate) fn private_key() -> Type {
    Type::Secret(Box::new(Type::Bytes(2400)))
}

pub(crate) fn mldsa_private_key() -> Type {
    Type::Secret(Box::new(Type::Bytes(4032)))
}

pub(crate) fn hybrid_sig_private_key() -> Type {
    Type::Secret(Box::new(Type::Bytes(4064)))
}

pub(crate) fn shared_secret() -> Type {
    Type::Secret(Box::new(Type::Bytes(32)))
}

pub(crate) fn structs() -> [StructDecl; 6] {
    let span = Span { file_id: 0, line: 0, col: 0 };
    let make_struct = |name: &str, fields: [(&str, Type); 2]| StructDecl {
        is_pub: true,
        is_linear: false,
        is_repr_c: false,
        name: name.into(),
        type_params: Vec::new(),
        type_param_bounds: Vec::new(),
        derives: Vec::new(),
        fields: fields
            .into_iter()
            .map(|(name, ty)| FieldDecl {
                name: name.into(),
                ty,
                span,
            })
            .collect(),
        span,
    };
    [
        make_struct(
            KEY_PAIR,
            [("public_key", PUBLIC_KEY), ("private_key", private_key())],
        ),
        make_struct(
            ENCAPSULATION,
            [
                ("ciphertext", CIPHERTEXT),
                ("shared_secret", shared_secret()),
            ],
        ),
        make_struct(
            XWING_KEY_PAIR,
            [
                ("public_key", XWING_PUBLIC_KEY),
                ("private_key", shared_secret()),
            ],
        ),
        make_struct(
            XWING_ENCAPSULATION,
            [
                ("ciphertext", XWING_CIPHERTEXT),
                ("shared_secret", shared_secret()),
            ],
        ),
        make_struct(
            MLDSA_KEY_PAIR,
            [
                ("public_key", MLDSA_PUBLIC_KEY),
                ("private_key", mldsa_private_key()),
            ],
        ),
        make_struct(
            HYBRID_SIG_KEY_PAIR,
            [
                ("public_key", HYBRID_SIG_PUBLIC_KEY),
                ("private_key", hybrid_sig_private_key()),
            ],
        ),
    ]
}

pub(crate) fn contains_secret(ty: &Type) -> bool {
    match ty {
        Type::Secret(_) => true,
        Type::Named(name) => matches!(
            name.as_str(),
            KEY_PAIR
                | ENCAPSULATION
                | XWING_KEY_PAIR
                | XWING_ENCAPSULATION
                | MLDSA_KEY_PAIR
                | HYBRID_SIG_KEY_PAIR
        ),
        Type::Res(ok, err) => contains_secret(ok) || contains_secret(err),
        Type::Opt(inner) => contains_secret(inner),
        _ => false,
    }
}
