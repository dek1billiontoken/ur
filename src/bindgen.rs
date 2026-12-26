//! Zero-dependency C header to Isurus (`.isr`) FFI binding generator.
//!
//! Usage:
//!   `isurus bindgen <header.h> --cap <cap_name> [--out <file.isr>] [--mod <name>]`
//!
//! Parses common C header declarations (`#define` numeric constants, `typedef`,
//! simple `struct`, `enum`, and `extern`/plain C function prototypes) and emits
//! a clean `.isr` FFI wrapper module where every generated `extern fn` declares
//! `uses [FFI("<cap_name>")]` and maps C types safely to Isurus types
//! (`i64`, `f64`, `bool`, `str`, `ptr`, `unit`).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// CLI configuration for `isurus bindgen`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindgenOptions {
    pub header_path: PathBuf,
    pub cap_name: String,
    pub lib_name: Option<String>,
    pub out_path: Option<PathBuf>,
    pub module_name: Option<String>,
    pub legacy: bool,
}

/// Simplified C type representation parsed from headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CType {
    /// Base type name after stripping qualifiers (`int`, `unsigned long`, `char`, `sqlite3`, etc.).
    pub base: String,
    /// Pointer indirection depth (`0` = value, `1` = `*`, `2` = `**`, ...).
    pub ptr_depth: usize,
    /// Whether `const` appeared on the type.
    pub is_const: bool,
    /// Whether `unsigned` appeared on an integer type.
    pub is_unsigned: bool,
    /// Whether the type came from `struct T`.
    pub is_struct_tag: bool,
    /// Whether the type came from `enum T`.
    pub is_enum_tag: bool,
}

impl CType {
    /// Maps a C type to the target Isurus FFI type string.
    ///
    /// Mapping rules:
    /// - `char*` (depth 1) -> `str`
    /// - `void*` or any other pointer (depth >= 1, including `char**`, `sqlite3*`, `sqlite3**`) -> `ptr`
    /// - `void` (depth 0) -> `unit`
    /// - `bool` / `_Bool` -> `bool`
    /// - `float` / `double` / `long double` -> `f64`
    /// - integer types (`char`, `short`, `int`, `long`, `int*_t`, `uint*_t`, `size_t`, `ssize_t`, `ptrdiff_t`, etc.) -> `i64`
    /// - known typedefs resolved through `typedefs`; known structs/enums kept by name or mapped to `i64`/`ptr`.
    pub fn to_isurus(
        &self,
        typedefs: &BTreeMap<String, CType>,
        known_structs: &HashSet<String>,
        known_enums: &HashSet<String>,
    ) -> IsurusType {
        let mut seen = HashSet::new();
        self.to_isurus_inner(typedefs, known_structs, known_enums, &mut seen)
    }

    fn to_isurus_inner(
        &self,
        typedefs: &BTreeMap<String, CType>,
        known_structs: &HashSet<String>,
        known_enums: &HashSet<String>,
        seen: &mut HashSet<String>,
    ) -> IsurusType {
        if self.ptr_depth == 1 && self.base == "char" && !self.is_unsigned {
            return IsurusType::Str;
        }
        if self.ptr_depth >= 1 {
            // Check if base is a typedef for char (rare), otherwise all pointers map to `ptr`.
            if self.ptr_depth == 1 && !seen.contains(&self.base) {
                if let Some(target) = typedefs.get(&self.base) {
                    if target.ptr_depth == 0 && target.base == "char" && !target.is_unsigned {
                        return IsurusType::Str;
                    }
                }
            }
            return IsurusType::Ptr;
        }

        match self.base.as_str() {
            "void" => return IsurusType::Unit,
            "bool" | "_Bool" => return IsurusType::Bool,
            "float" | "double" | "long double" => return IsurusType::F64,
            "char" | "signed char" | "unsigned char" | "short" | "short int"
            | "signed short" | "signed short int" | "unsigned short" | "unsigned short int"
            | "int" | "signed" | "signed int" | "unsigned" | "unsigned int" | "long"
            | "long int" | "signed long" | "signed long int" | "unsigned long"
            | "unsigned long int" | "long long" | "long long int" | "signed long long"
            | "signed long long int" | "unsigned long long" | "unsigned long long int"
            | "int8_t" | "int16_t" | "int32_t" | "int64_t" | "uint8_t" | "uint16_t"
            | "uint32_t" | "uint64_t" | "intptr_t" | "uintptr_t" | "size_t" | "ssize_t"
            | "ptrdiff_t" | "off_t" | "time_t" | "pid_t" | "wchar_t" => {
                return IsurusType::I64;
            }
            _ => {}
        }

        if known_enums.contains(&self.base) || self.is_enum_tag {
            return IsurusType::Named(sanitize_ident(&self.base));
        }

        if let Some(target) = typedefs.get(&self.base) {
            if seen.insert(self.base.clone()) {
                return target.to_isurus_inner(typedefs, known_structs, known_enums, seen);
            }
        }

        if known_structs.contains(&self.base) || self.is_struct_tag {
            return IsurusType::Named(sanitize_ident(&self.base));
        }

        // Unknown C scalar/typedef alias: default safely to opaque `i64` for value types.
        IsurusType::I64
    }
}

/// Target Isurus type for generated FFI bindings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsurusType {
    I64,
    F64,
    Bool,
    Str,
    Ptr,
    Unit,
    Named(String),
}

impl IsurusType {
    pub fn as_str(&self) -> String {
        match self {
            IsurusType::I64 => "i64".to_string(),
            IsurusType::F64 => "f64".to_string(),
            IsurusType::Bool => "bool".to_string(),
            IsurusType::Str => "str".to_string(),
            IsurusType::Ptr => "ptr".to_string(),
            IsurusType::Unit => "unit".to_string(),
            IsurusType::Named(n) => n.clone(),
        }
    }
}

/// Numeric `#define` constant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CDefine {
    pub name: String,
    pub value: String,
    pub is_float: bool,
}

/// Simple C `typedef` declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CTypedef {
    pub alias: String,
    pub target: CType,
}

/// C struct field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CField {
    pub name: String,
    pub ty: CType,
}

/// C struct declaration (opaque when `is_opaque` is true).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CStruct {
    pub name: String,
    pub fields: Vec<CField>,
    pub is_opaque: bool,
}

/// C enum variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CEnumVariant {
    pub name: String,
    pub value: Option<String>,
}

/// C enum declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CEnum {
    pub name: String,
    pub variants: Vec<CEnumVariant>,
}

/// C function parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CParam {
    pub name: String,
    pub ty: CType,
}

/// C function prototype declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CFunction {
    pub name: String,
    pub params: Vec<CParam>,
    pub ret_ty: CType,
    pub variadic: bool,
}

/// Parsed representation of a C header file.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ParsedHeader {
    pub defines: Vec<CDefine>,
    pub typedefs: Vec<CTypedef>,
    pub structs: Vec<CStruct>,
    pub enums: Vec<CEnum>,
    pub functions: Vec<CFunction>,
}

/// Parses CLI arguments for `isurus bindgen`.
pub fn parse_cli_args(args: &[String]) -> Result<BindgenOptions, String> {
    let mut header_path: Option<PathBuf> = None;
    let mut cap_name: Option<String> = None;
    let mut lib_name: Option<String> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut module_name: Option<String> = None;
    let mut legacy = false;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--cap" => {
                i += 1;
                if i >= args.len() {
                    return Err("isurus bindgen: --cap requires a capability scope name".to_string());
                }
                cap_name = Some(args[i].clone());
            }
            s if s.starts_with("--cap=") => {
                cap_name = Some(s["--cap=".len()..].to_string());
            }
            "--out" | "-o" => {
                i += 1;
                if i >= args.len() {
                    return Err("isurus bindgen: --out requires a file path".to_string());
                }
                out_path = Some(PathBuf::from(&args[i]));
            }
            s if s.starts_with("--out=") => {
                out_path = Some(PathBuf::from(&s["--out=".len()..]));
            }
            "--lib" => {
                i += 1;
                if i >= args.len() {
                    return Err("isurus bindgen: --lib requires a library name".to_string());
                }
                lib_name = Some(args[i].clone());
            }
            s if s.starts_with("--lib=") => {
                lib_name = Some(s["--lib=".len()..].to_string());
            }
            "--legacy" => {
                legacy = true;
            }
            "--mod" => {
                i += 1;
                if i >= args.len() {
                    return Err("isurus bindgen: --mod requires a module name".to_string());
                }
                module_name = Some(args[i].clone());
            }
            s if s.starts_with("--mod=") => {
                module_name = Some(s["--mod=".len()..].to_string());
            }
            other if other.starts_with('-') => {
                return Err(format!("isurus bindgen: unknown flag '{}'", other));
            }
            other => {
                if header_path.is_some() {
                    return Err(format!(
                        "isurus bindgen: unexpected extra positional argument '{}'",
                        other
                    ));
                }
                header_path = Some(PathBuf::from(other));
            }
        }
        i += 1;
    }

    let header_path = header_path.ok_or_else(|| {
        "usage: isurus bindgen <header.h> --cap <cap_name> [--out <file.isr>] [--mod <name>]"
            .to_string()
    })?;
    let cap_name = cap_name.ok_or_else(|| {
        "isurus bindgen: missing required flag --cap <cap_name>".to_string()
    })?;
    if cap_name.trim().is_empty() {
        return Err("isurus bindgen: --cap value cannot be empty".to_string());
    }

    Ok(BindgenOptions {
        header_path,
        cap_name,
        lib_name,
        out_path,
        module_name,
        legacy,
    })
}

/// Runs `isurus bindgen` from raw CLI arguments (after `"bindgen"`).
pub fn run_cli(args: &[String]) -> Result<i32, String> {
    let opts = parse_cli_args(args)?;
    let generated = generate_from_file(&opts)?;
    if let Some(ref out_path) = opts.out_path {
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "isurus bindgen: failed to create output directory '{}': {}",
                        parent.display(),
                        e
                    )
                })?;
            }
        }
        fs::write(out_path, generated.as_bytes()).map_err(|e| {
            format!(
                "isurus bindgen: failed to write '{}': {}",
                out_path.display(),
                e
            )
        })?;
        eprintln!("isurus bindgen: wrote {}", out_path.display());
    } else {
        print!("{}", generated);
    }
    Ok(0)
}

/// Reads a C header file and emits the generated Isurus `.isr` module source.
pub fn generate_from_file(opts: &BindgenOptions) -> Result<String, String> {
    let src = fs::read_to_string(&opts.header_path).map_err(|e| {
        format!(
            "isurus bindgen: failed to read '{}': {}",
            opts.header_path.display(),
            e
        )
    })?;
    let parsed = parse_header(&src)?;
    let mod_name = opts
        .module_name
        .clone()
        .unwrap_or_else(|| default_module_name(&opts.header_path));
    if opts.legacy {
        Ok(emit_isurus(&parsed, &mod_name, &opts.cap_name))
    } else {
        let lib = opts.lib_name.clone().unwrap_or_else(|| {
            let stem = opts
                .header_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(&opts.cap_name);
            if stem == "zlib" {
                "z".to_string()
            } else {
                stem.strip_prefix("lib").unwrap_or(stem).to_string()
            }
        });
        let hdr_name = opts
            .header_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("header.h");
        Ok(emit_isurus_v2(&parsed, &mod_name, &opts.cap_name, &lib, hdr_name))
    }
}

/// Derives a valid Isurus module name from a header file path.
pub fn default_module_name(header_path: &Path) -> String {
    let stem = header_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("ffi_bindings");
    let mut out = String::new();
    for ch in stem.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("ffi_{}", out)
    } else {
        out
    }
}

/// Parses C header source code into structured declarations.
pub fn parse_header(src: &str) -> Result<ParsedHeader, String> {
    let cleaned = strip_comments(src);
    let mut header = ParsedHeader::default();
    let mut body_lines = Vec::new();

    // Pass 1: Extract numeric `#define` directives and strip preprocessor lines.
    let raw_lines: Vec<&str> = cleaned.lines().collect();
    let mut idx = 0;
    while idx < raw_lines.len() {
        let line = raw_lines[idx];
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            // Join backslash-continued preprocessor lines.
            let mut joined = trimmed.to_string();
            while joined.trim_end().ends_with('\\') && idx + 1 < raw_lines.len() {
                let end = joined.trim_end().len() - 1;
                joined.truncate(end);
                joined.push(' ');
                idx += 1;
                joined.push_str(raw_lines[idx].trim());
            }
            if let Some(def) = parse_define_line(&joined) {
                header.defines.push(def);
            }
        } else {
            body_lines.push(line);
        }
        idx += 1;
    }

    // Pass 2: Split non-preprocessor source into top-level declarations.
    let body = body_lines.join("\n");
    let body = strip_extern_c_wrappers(&body);
    let body = strip_attributes(&body);
    let decls = split_top_level_decls(&body);

    let mut seen_structs = HashSet::new();
    let mut seen_enums = HashSet::new();
    let mut seen_fns = HashSet::new();

    for raw_decl in decls {
        let decl = normalize_ws(&raw_decl);
        if decl.is_empty() {
            continue;
        }
        // Skip forward declarations like `struct foo;` or `union bar;`
        if is_bare_forward_decl(&decl) {
            continue;
        }
        if decl.starts_with("typedef ") {
            parse_typedef_decl(&decl, &mut header, &mut seen_structs, &mut seen_enums);
            continue;
        }
        if decl.starts_with("struct ") && decl.contains('{') {
            if let Some(st) = parse_struct_decl(&decl, None) {
                insert_or_upgrade_struct(&mut header.structs, &mut seen_structs, st);
            }
            continue;
        }
        if decl.starts_with("enum ") && decl.contains('{') {
            if let Some(en) = parse_enum_decl(&decl, None) {
                if seen_enums.insert(en.name.clone()) {
                    header.enums.push(en);
                }
            }
            continue;
        }
        if decl.contains('(') && decl.contains(')') {
            if let Some(func) = parse_function_proto(&decl) {
                if seen_fns.insert(func.name.clone()) {
                    header.functions.push(func);
                }
            }
        }
    }

    Ok(header)
}

/// Emits a clean, self-contained Isurus (`.isr`) FFI wrapper module.
pub fn emit_isurus(header: &ParsedHeader, module_name: &str, cap_name: &str) -> String {
    let mut out = String::new();
    let escaped_cap = escape_isr_string(cap_name);
    let mod_ident = sanitize_ident(module_name);

    let mut typedef_map: BTreeMap<String, CType> = BTreeMap::new();
    for td in &header.typedefs {
        typedef_map.insert(td.alias.clone(), td.target.clone());
    }
    let known_structs: HashSet<String> = header.structs.iter().map(|s| s.name.clone()).collect();
    let known_enums: HashSet<String> = header.enums.iter().map(|e| e.name.clone()).collect();

    out.push_str(&format!(
        "// Generated by `isurus bindgen` — capability scope: FFI(\"{}\")\n",
        escaped_cap
    ));
    out.push_str(&format!("mod {}\n", mod_ident));

    if !header.defines.is_empty() {
        out.push_str("\n// Numeric constants from #define\n");
        for def in &header.defines {
            let fname = sanitize_ident(&def.name);
            let ret_ty = if def.is_float { "f64" } else { "i64" };
            out.push_str(&format!(
                "pub fn {}() -> {} {{ return {} }}\n",
                fname, ret_ty, def.value
            ));
        }
    }

    if !header.typedefs.is_empty() {
        out.push_str("\n// C typedef mappings\n");
        for td in &header.typedefs {
            let mapped = td
                .target
                .to_isurus(&typedef_map, &known_structs, &known_enums)
                .as_str();
            out.push_str(&format!(
                "// typedef {} -> {} (Isurus: {})\n",
                td.alias,
                format_c_type(&td.target),
                mapped
            ));
        }
    }

    if !header.enums.is_empty() {
        out.push_str("\n// Enums\n");
        for en in &header.enums {
            let ename = sanitize_ident(&en.name);
            out.push_str(&format!("pub enum {} {{\n", ename));
            for v in &en.variants {
                let vname = sanitize_ident(&v.name);
                if let Some(ref val) = v.value {
                    out.push_str(&format!("  {}, // = {}\n", vname, val));
                } else {
                    out.push_str(&format!("  {},\n", vname));
                }
            }
            out.push_str("}\n\n");
        }
    }

    if !header.structs.is_empty() {
        out.push_str("\n// Structs\n");
        for st in &header.structs {
            let sname = sanitize_ident(&st.name);
            if st.is_opaque || st.fields.is_empty() {
                out.push_str(&format!("// opaque C struct `{}`\n", st.name));
                out.push_str(&format!("pub struct {} {{ handle: ptr }}\n\n", sname));
            } else {
                out.push_str(&format!("pub struct {} {{\n", sname));
                for f in &st.fields {
                    let fname = sanitize_ident(&f.name);
                    let fty = f
                        .ty
                        .to_isurus(&typedef_map, &known_structs, &known_enums)
                        .as_str();
                    out.push_str(&format!("  {}: {},\n", fname, fty));
                }
                out.push_str("}\n\n");
            }
        }
    }

    if !header.functions.is_empty() {
        out.push_str("// Foreign function declarations\n");
        for func in &header.functions {
            let fname = sanitize_ident(&func.name);
            let mut params = Vec::with_capacity(func.params.len());
            for p in &func.params {
                let pname = sanitize_ident(&p.name);
                let pty = p
                    .ty
                    .to_isurus(&typedef_map, &known_structs, &known_enums)
                    .as_str();
                params.push(format!("{}: {}", pname, pty));
            }
            let rty = func
                .ret_ty
                .to_isurus(&typedef_map, &known_structs, &known_enums)
                .as_str();
            if func.variadic {
                out.push_str(&format!("// Note: C function `{}` is variadic (...)\n", func.name));
            }
            out.push_str(&format!(
                "pub extern fn {}({}) -> {} uses [FFI(\"{}\")]\n",
                fname,
                params.join(", "),
                rty,
                escaped_cap
            ));
        }
    }

    out
}

impl CType {
    /// Maps a C type to Wave 16 typed FFI syntax (`Ptr[T]`, `MutPtr[T]`, `c_str`, `c_int`, etc.).
    pub fn to_isurus_v2(
        &self,
        typedefs: &BTreeMap<String, CType>,
        known_structs: &HashSet<String>,
        known_enums: &HashSet<String>,
    ) -> String {
        let mut cur = self.clone();
        let mut depth = 0usize;
        while depth < 8 {
            if let Some(target) = typedefs.get(&cur.base) {
                let mut next = target.clone();
                next.ptr_depth += cur.ptr_depth;
                next.is_const = next.is_const || cur.is_const;
                cur = next;
                depth += 1;
            } else {
                break;
            }
        }
        let base_trimmed = cur.base.trim();
        if cur.ptr_depth == 1 && base_trimmed == "char" && cur.is_const {
            return "c_str".to_string();
        }
        if cur.ptr_depth >= 1 {
            if base_trimmed == "void" {
                return if cur.ptr_depth == 1 {
                    if cur.is_const { "Ptr[c_void]".to_string() } else { "MutPtr[c_void]".to_string() }
                } else {
                    "MutPtr[MutPtr[c_void]]".to_string()
                };
            }
            let mut inner = cur.clone();
            inner.ptr_depth -= 1;
            let inner_ty = inner.to_isurus_v2(typedefs, known_structs, known_enums);
            return if cur.is_const && cur.ptr_depth == 1 {
                format!("Ptr[{}]", inner_ty)
            } else {
                format!("MutPtr[{}]", inner_ty)
            };
        }
        match base_trimmed {
            "void" => "c_void".to_string(),
            "bool" | "_Bool" => "bool".to_string(),
            "char" | "signed char" => "c_char".to_string(),
            "unsigned char" | "uint8_t" | "u_char" | "Byte" | "Bytef" => "u8".to_string(),
            "int8_t" => "i8".to_string(),
            "short" | "short int" | "signed short" | "int16_t" => "i16".to_string(),
            "unsigned short" | "unsigned short int" | "uint16_t" => "u16".to_string(),
            "int" | "signed" | "signed int" => "c_int".to_string(),
            "unsigned" | "unsigned int" | "uInt" => "c_uint".to_string(),
            "int32_t" => "i32".to_string(),
            "uint32_t" => "u32".to_string(),
            "long" | "long int" | "signed long" => "c_long".to_string(),
            "unsigned long" | "unsigned long int" | "uLong" | "uLongf" => "c_ulong".to_string(),
            "long long" | "long long int" | "int64_t" | "ssize_t" | "intptr_t" | "off_t" => "i64".to_string(),
            "unsigned long long" | "uint64_t" | "uintptr_t" => "u64".to_string(),
            "size_t" => "c_size".to_string(),
            "float" => "f32".to_string(),
            "double" | "long double" => "f64".to_string(),
            other => {
                if known_structs.contains(other) || known_enums.contains(other) {
                    sanitize_ident(other)
                } else {
                    "i64".to_string()
                }
            }
        }
    }
}

/// Emits a Wave 16 Isurus (`.isr`) module using `extern "C" { ... }`, `#[link(...)]`,
/// `pub opaque type`, `#[repr(C)]`, and typed pointers (`Ptr[T]`, `MutPtr[T]`, `c_str`).
pub fn emit_isurus_v2(
    header: &ParsedHeader,
    module_name: &str,
    cap_name: &str,
    lib_name: &str,
    header_name: &str,
) -> String {
    let mut out = String::new();
    let escaped_cap = escape_isr_string(cap_name);
    let escaped_lib = escape_isr_string(lib_name);
    let escaped_hdr = escape_isr_string(header_name);
    let mod_ident = sanitize_ident(module_name);

    let mut typedef_map: BTreeMap<String, CType> = BTreeMap::new();
    for td in &header.typedefs {
        typedef_map.insert(td.alias.clone(), td.target.clone());
    }
    let known_structs: HashSet<String> = header.structs.iter().map(|s| s.name.clone()).collect();
    let known_enums: HashSet<String> = header.enums.iter().map(|e| e.name.clone()).collect();

    out.push_str(&format!(
        "// Generated by `isurus bindgen` (v2) — capability scope: FFI(\"{}\")\n",
        escaped_cap
    ));
    out.push_str(&format!("mod {}\n", mod_ident));

    if !header.defines.is_empty() {
        out.push_str("\n// Numeric constants from #define\n");
        for def in &header.defines {
            let fname = sanitize_ident(&def.name);
            let ret_ty = if def.is_float { "f64" } else { "i64" };
            out.push_str(&format!(
                "pub fn {}() -> {} {{ return {} }}\n",
                fname, ret_ty, def.value
            ));
        }
    }

    if !header.enums.is_empty() {
        out.push_str("\n// Enums\n");
        for en in &header.enums {
            let ename = sanitize_ident(&en.name);
            out.push_str("#[repr(C)]\n");
            out.push_str(&format!("pub enum {} {{\n", ename));
            for v in &en.variants {
                let vname = sanitize_ident(&v.name);
                if let Some(ref val) = v.value {
                    out.push_str(&format!("  {}, // = {}\n", vname, val));
                } else {
                    out.push_str(&format!("  {},\n", vname));
                }
            }
            out.push_str("}\n\n");
        }
    }

    if !header.structs.is_empty() {
        out.push_str("\n// Structs & Opaque Types\n");
        for st in &header.structs {
            let sname = sanitize_ident(&st.name);
            if st.is_opaque || st.fields.is_empty() {
                out.push_str(&format!("pub opaque type {};\n", sname));
            } else {
                out.push_str("#[repr(C)]\n");
                out.push_str(&format!("pub struct {} {{\n", sname));
                for f in &st.fields {
                    let fname = sanitize_ident(&f.name);
                    let fty = f.ty.to_isurus_v2(&typedef_map, &known_structs, &known_enums);
                    out.push_str(&format!("  {}: {},\n", fname, fty));
                }
                out.push_str("}\n\n");
            }
        }
    }

    if !header.functions.is_empty() {
        out.push_str(&format!(
            "\n#[link(lib = \"{}\", header = \"{}\")]\nextern \"C\" {{\n",
            escaped_lib, escaped_hdr
        ));
        for func in &header.functions {
            let fname = sanitize_ident(&func.name);
            let mut params: Vec<String> = func
                .params
                .iter()
                .map(|p| {
                    format!(
                        "{}: {}",
                        sanitize_ident(&p.name),
                        p.ty.to_isurus_v2(&typedef_map, &known_structs, &known_enums)
                    )
                })
                .collect();
            if func.variadic {
                params.push("...".to_string());
            }
            let rty = func
                .ret_ty
                .to_isurus_v2(&typedef_map, &known_structs, &known_enums);
            let ret_part = if rty == "c_void" {
                String::new()
            } else {
                format!(" -> {}", rty)
            };
            out.push_str(&format!(
                "  pub fn {}({}){} uses [FFI(\"{}\")];\n",
                fname,
                params.join(", "),
                ret_part,
                escaped_cap
            ));
        }
        out.push_str("}\n");
    }

    out
}

fn format_c_type(ty: &CType) -> String {
    let mut s = String::new();
    if ty.is_const {
        s.push_str("const ");
    }
    if ty.is_struct_tag {
        s.push_str("struct ");
    } else if ty.is_enum_tag {
        s.push_str("enum ");
    }
    s.push_str(&ty.base);
    for _ in 0..ty.ptr_depth {
        s.push('*');
    }
    s
}

fn escape_isr_string(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn sanitize_ident(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        return "arg".to_string();
    }
    if out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    if is_isurus_keyword(&out) {
        out.push('_');
    }
    out
}

fn is_isurus_keyword(s: &str) -> bool {
    matches!(
        s,
        "mod"
            | "import"
            | "pub"
            | "fn"
            | "struct"
            | "enum"
            | "let"
            | "mut"
            | "if"
            | "else"
            | "while"
            | "for"
            | "in"
            | "match"
            | "return"
            | "break"
            | "continue"
            | "true"
            | "false"
            | "uses"
            | "pre"
            | "post"
            | "scope"
            | "spawn"
            | "extern"
            | "trait"
            | "impl"
            | "linear"
            | "Ok"
            | "Err"
            | "Some"
            | "None"
    )
}

/// Strips `//` and `/* ... */` comments while preserving string/char literals and newlines.
fn strip_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            out.push(quote as char);
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                out.push(c as char);
                i += 1;
                if c == b'\\' && i < bytes.len() {
                    out.push(bytes[i] as char);
                    i += 1;
                } else if c == quote {
                    break;
                }
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            } else {
                i = bytes.len();
            }
            out.push(' ');
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// Parses `#define NAME <numeric-expr>` and ignores include guards, strings, and function-like macros.
fn parse_define_line(line: &str) -> Option<CDefine> {
    let rest = line.strip_prefix('#')?.trim_start();
    let rest = rest.strip_prefix("define")?;
    // Ensure whitespace follows `define`
    let first = rest.chars().next()?;
    if !first.is_ascii_whitespace() {
        return None;
    }
    let rest = rest.trim_start();
    let name_end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    if name_end == 0 {
        return None;
    }
    let name = &rest[..name_end];
    let after_name = &rest[name_end..];
    // Skip function-like macro `#define FOO(x) ...` (no space between name and `(`).
    if after_name.starts_with('(') {
        return None;
    }
    let raw_val = after_name.trim();
    if raw_val.is_empty() {
        return None;
    }
    let (value, is_float) = parse_numeric_define_value(raw_val)?;
    Some(CDefine {
        name: name.to_string(),
        value,
        is_float,
    })
}

fn parse_numeric_define_value(raw: &str) -> Option<(String, bool)> {
    let mut s = raw.trim();
    // Strip matching outer parentheses: `(-1)` or `(1 << 4)`
    while s.starts_with('(') && s.ends_with(')') && parens_match_outer(s) {
        s = s[1..s.len() - 1].trim();
    }
    if s.is_empty() || s.starts_with('"') || s.starts_with('\'') {
        return None;
    }

    // Simple integer literal with optional sign & C integer suffixes (U/L/UL/ULL/LL).
    if let Some((cleaned, is_float)) = parse_c_number_literal(s) {
        return Some((cleaned, is_float));
    }

    // Simple shift / bitwise-or numeric expression like `1 << 4` or `0x01 | 0x02`.
    let allowed = s.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, ' ' | '\t' | '<' | '>' | '|' | '&' | '^' | '+' | '-' | '*' | '(' | ')' | '~')
    });
    if allowed && s.chars().any(|c| c.is_ascii_digit()) {
        // Only accept if every identifier-like token is actually a number literal (no macro aliases).
        let tokens: Vec<&str> = s
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .filter(|t| !t.is_empty())
            .collect();
        if !tokens.is_empty() && tokens.iter().all(|t| parse_c_number_literal(t).is_some()) {
            let cleaned = strip_int_suffixes_in_expr(s);
            return Some((cleaned, false));
        }
    }

    None
}

fn parens_match_outer(s: &str) -> bool {
    let mut depth = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 && i + 1 < s.len() {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn parse_c_number_literal(raw: &str) -> Option<(String, bool)> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (sign, rest) = if let Some(r) = s.strip_prefix('-') {
        ("-", r.trim_start())
    } else if let Some(r) = s.strip_prefix('+') {
        ("", r.trim_start())
    } else {
        ("", s)
    };
    if rest.is_empty() {
        return None;
    }

    // Hex integer literal
    if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        let stripped = trim_c_int_suffix(hex);
        if !stripped.is_empty() && stripped.chars().all(|c| c.is_ascii_hexdigit()) {
            return Some((format!("{}0x{}", sign, stripped), false));
        }
        return None;
    }

    // Float literal (contains `.` or exponent `e`/`E`, optional trailing `f`/`F`/`l`/`L`)
    let float_body = rest.trim_end_matches(|c| matches!(c, 'f' | 'F' | 'l' | 'L'));
    if (float_body.contains('.') || float_body.contains('e') || float_body.contains('E'))
        && float_body.parse::<f64>().is_ok()
    {
        return Some((format!("{}{}", sign, float_body), true));
    }

    // Decimal / octal integer literal
    let int_body = trim_c_int_suffix(rest);
    if !int_body.is_empty() && int_body.chars().all(|c| c.is_ascii_digit()) {
        return Some((format!("{}{}", sign, int_body), false));
    }

    None
}

fn trim_c_int_suffix(s: &str) -> &str {
    s.trim_end_matches(|c| matches!(c, 'u' | 'U' | 'l' | 'L'))
}

fn strip_int_suffixes_in_expr(expr: &str) -> String {
    let mut out = String::with_capacity(expr.len());
    let chars: Vec<char> = expr.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_alphanumeric() || chars[i] == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let tok: String = chars[start..i].iter().collect();
            if let Some((clean, _)) = parse_c_number_literal(&tok) {
                out.push_str(&clean);
            } else {
                out.push_str(&tok);
            }
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// Removes `extern "C" {` and its matching closing `}` so inner prototypes remain top-level.
fn strip_extern_c_wrappers(src: &str) -> String {
    let mut s = src.to_string();
    loop {
        let Some(pos) = find_extern_c_block(&s) else {
            break;
        };
        let after_marker = &s[pos..];
        let Some(brace_rel) = after_marker.find('{') else {
            break;
        };
        let open_idx = pos + brace_rel;
        let Some(close_idx) = find_matching_brace(&s, open_idx) else {
            break;
        };
        let mut rebuilt = String::with_capacity(s.len());
        rebuilt.push_str(&s[..pos]);
        rebuilt.push('\n');
        rebuilt.push_str(&s[open_idx + 1..close_idx]);
        rebuilt.push('\n');
        rebuilt.push_str(&s[close_idx + 1..]);
        s = rebuilt;
    }
    s
}

fn find_extern_c_block(s: &str) -> Option<usize> {
    let mut search_from = 0;
    while let Some(rel) = s[search_from..].find("extern") {
        let idx = search_from + rel;
        let prev_ok = idx == 0
            || !s.as_bytes()[idx - 1].is_ascii_alphanumeric() && s.as_bytes()[idx - 1] != b'_';
        let after = s[idx + "extern".len()..].trim_start();
        if prev_ok && after.starts_with("\"C\"") {
            let after_c = after["\"C\"".len()..].trim_start();
            if after_c.starts_with('{') {
                return Some(idx);
            }
        }
        search_from = idx + "extern".len();
    }
    None
}

fn find_matching_brace(s: &str, open_idx: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Removes GCC/Clang `__attribute__((...))` and `__declspec(...)` annotations.
fn strip_attributes(src: &str) -> String {
    let mut out = src.to_string();
    for marker in ["__attribute__", "__declspec", "__extension__"] {
        loop {
            let Some(pos) = out.find(marker) else {
                break;
            };
            let mut end = pos + marker.len();
            if marker != "__extension__" {
                let rest = &out[end..];
                let ws_len = rest.len() - rest.trim_start().len();
                let after_ws = &rest[ws_len..];
                if after_ws.starts_with('(') {
                    let mut depth = 0usize;
                    let mut rel_end = 0;
                    for (ci, ch) in after_ws.char_indices() {
                        match ch {
                            '(' => depth += 1,
                            ')' => {
                                depth -= 1;
                                if depth == 0 {
                                    rel_end = ci + 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    if rel_end > 0 {
                        end = end + ws_len + rel_end;
                    }
                }
            }
            out.replace_range(pos..end, " ");
        }
    }
    out
}

/// Splits top-level C declarations on `;` while ignoring semicolons inside `{ ... }` or `( ... )`.
fn split_top_level_decls(src: &str) -> Vec<String> {
    let mut decls = Vec::new();
    let mut buf = String::new();
    let mut brace_depth = 0usize;
    let mut paren_depth = 0usize;

    for ch in src.chars() {
        match ch {
            '{' => {
                brace_depth += 1;
                buf.push(ch);
            }
            '}' => {
                brace_depth = brace_depth.saturating_sub(1);
                buf.push(ch);
            }
            '(' => {
                paren_depth += 1;
                buf.push(ch);
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                buf.push(ch);
            }
            ';' if brace_depth == 0 && paren_depth == 0 => {
                let trimmed = buf.trim().to_string();
                if !trimmed.is_empty() {
                    decls.push(trimmed);
                }
                buf.clear();
            }
            _ => buf.push(ch),
        }
    }
    let tail = buf.trim().to_string();
    if !tail.is_empty() {
        decls.push(tail);
    }
    decls
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_bare_forward_decl(decl: &str) -> bool {
    if decl.contains('{') || decl.contains('(') {
        return false;
    }
    let parts: Vec<&str> = decl.split_whitespace().collect();
    parts.len() == 2 && matches!(parts[0], "struct" | "enum" | "union")
}

fn parse_typedef_decl(
    decl: &str,
    header: &mut ParsedHeader,
    seen_structs: &mut HashSet<String>,
    seen_enums: &mut HashSet<String>,
) {
    let body = decl["typedef ".len()..].trim();

    // Case 1: `typedef struct [Tag] { ... } Alias`
    if body.starts_with("struct ") && body.contains('{') {
        if let Some(close_idx) = body.rfind('}') {
            let alias = body[close_idx + 1..].trim();
            if is_ident(alias) {
                if let Some(st) = parse_struct_decl(&body[..=close_idx], Some(alias)) {
                    insert_or_upgrade_struct(&mut header.structs, seen_structs, st);
                    return;
                }
            }
        }
    }

    // Case 2: `typedef enum [Tag] { ... } Alias`
    if body.starts_with("enum ") && body.contains('{') {
        if let Some(close_idx) = body.rfind('}') {
            let alias = body[close_idx + 1..].trim();
            if is_ident(alias) {
                if let Some(en) = parse_enum_decl(&body[..=close_idx], Some(alias)) {
                    if seen_enums.insert(en.name.clone()) {
                        header.enums.push(en);
                    }
                    return;
                }
            }
        }
    }

    // Skip function-pointer typedefs like `typedef int (*cb_t)(void*, int);`
    if body.contains('(') {
        return;
    }

    // Case 3: Opaque struct typedef `typedef struct sqlite3 sqlite3`
    if let Some(rest) = body.strip_prefix("struct ") {
        let parts: Vec<&str> = rest.split_whitespace().collect();
        if parts.len() == 2 && is_ident(parts[0]) && is_ident(parts[1]) {
            let alias = parts[1].to_string();
            let target_tag = parts[0].to_string();
            header.typedefs.push(CTypedef {
                alias: alias.clone(),
                target: CType {
                    base: target_tag,
                    ptr_depth: 0,
                    is_const: false,
                    is_unsigned: false,
                    is_struct_tag: true,
                    is_enum_tag: false,
                },
            });
            insert_or_upgrade_struct(
                &mut header.structs,
                seen_structs,
                CStruct {
                    name: alias,
                    fields: Vec::new(),
                    is_opaque: true,
                },
            );
            return;
        }
    }

    // Case 4: Simple typedef alias `typedef <type> <alias>`
    if let Some((ty, Some(alias))) = parse_type_and_name(body) {
        header.typedefs.push(CTypedef { alias, target: ty });
    }
}

fn insert_or_upgrade_struct(
    structs: &mut Vec<CStruct>,
    seen: &mut HashSet<String>,
    st: CStruct,
) {
    if seen.insert(st.name.clone()) {
        structs.push(st);
    } else if !st.is_opaque {
        if let Some(existing) = structs.iter_mut().find(|s| s.name == st.name) {
            if existing.is_opaque {
                *existing = st;
            }
        }
    }
}

fn parse_struct_decl(decl: &str, alias: Option<&str>) -> Option<CStruct> {
    let open = decl.find('{')?;
    let close = decl.rfind('}')?;
    let head = decl[..open].trim();
    let tag = head.strip_prefix("struct")?.trim();
    let name = alias
        .map(|s| s.to_string())
        .or_else(|| {
            let first = tag.split_whitespace().next()?;
            is_ident(first).then(|| first.to_string())
        })?;
    let body = &decl[open + 1..close];
    let mut fields = Vec::new();
    for item in body.split(';') {
        let item = normalize_ws(item);
        if item.is_empty() {
            continue;
        }
        // Skip nested function pointer fields safely as `ptr` if possible.
        if item.contains('(') {
            if let Some(fname) = extract_fn_ptr_name(&item) {
                fields.push(CField {
                    name: fname,
                    ty: CType {
                        base: "void".to_string(),
                        ptr_depth: 1,
                        is_const: false,
                        is_unsigned: false,
                        is_struct_tag: false,
                        is_enum_tag: false,
                    },
                });
            }
            continue;
        }
        // Handle comma-separated declarators: `int x, y`
        if let Some((base_ty, names)) = parse_struct_field_decl(&item) {
            for (ptr_extra, fname) in names {
                let mut fty = base_ty.clone();
                fty.ptr_depth += ptr_extra;
                fields.push(CField { name: fname, ty: fty });
            }
        }
    }
    Some(CStruct {
        name,
        is_opaque: fields.is_empty(),
        fields,
    })
}

fn extract_fn_ptr_name(item: &str) -> Option<String> {
    let star_pos = item.find("(*")?;
    let rest = item[star_pos + 2..].trim_start();
    let end = rest
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(rest.len());
    let name = &rest[..end];
    is_ident(name).then(|| name.to_string())
}

fn parse_struct_field_decl(item: &str) -> Option<(CType, Vec<(usize, String)>)> {
    // Strip array dimensions like `buf[64]`
    let cleaned = item.split(':').next()?.trim();
    if let Some((first, rest)) = cleaned.split_once(',') {
        let (first_ty, first_name) = parse_type_and_name(first.trim())?;
        let first_name = first_name?;
        let mut names = vec![(0, first_name)];
        let base_ty = CType {
            ptr_depth: 0,
            ..first_ty
        };
        names[0].0 = cleaned[..cleaned.find(',').unwrap()]
            .chars()
            .filter(|&c| c == '*')
            .count();
        for part in rest.split(',') {
            let p = part.trim();
            let extra = p.chars().filter(|&c| c == '*').count();
            let name = strip_array_suffix(p.trim_start_matches('*').trim());
            if is_ident(name) {
                names.push((extra, name.to_string()));
            }
        }
        return Some((base_ty, names));
    }
    let (ty, name) = parse_type_and_name(cleaned)?;
    let name = name?;
    Some((ty, vec![(0, name)]))
}

fn parse_enum_decl(decl: &str, alias: Option<&str>) -> Option<CEnum> {
    let open = decl.find('{')?;
    let close = decl.rfind('}')?;
    let head = decl[..open].trim();
    let tag = head.strip_prefix("enum")?.trim();
    let name = alias
        .map(|s| s.to_string())
        .or_else(|| {
            let first = tag.split_whitespace().next()?;
            is_ident(first).then(|| first.to_string())
        })?;
    let body = &decl[open + 1..close];
    let mut variants = Vec::new();
    for item in body.split(',') {
        let item = normalize_ws(item);
        if item.is_empty() {
            continue;
        }
        if let Some((vname, val)) = item.split_once('=') {
            let vname = vname.trim();
            if is_ident(vname) {
                variants.push(CEnumVariant {
                    name: vname.to_string(),
                    value: Some(val.trim().to_string()),
                });
            }
        } else if is_ident(&item) {
            variants.push(CEnumVariant {
                name: item,
                value: None,
            });
        }
    }
    if variants.is_empty() {
        return None;
    }
    Some(CEnum { name, variants })
}

fn parse_function_proto(decl: &str) -> Option<CFunction> {
    let lparen = decl.find('(')?;
    let rparen = decl.rfind(')')?;
    if rparen < lparen {
        return None;
    }
    // Skip definitions with bodies or typedefs
    if decl[rparen + 1..].contains('{') {
        return None;
    }
    let head = decl[..lparen].trim();
    // Skip macro-like constructs where head has no return type and no function name.
    let (ret_ty, fn_name_opt) = parse_type_and_name(head)?;
    let name = fn_name_opt?;
    if !is_ident(&name) {
        return None;
    }

    let raw_params = decl[lparen + 1..rparen].trim();
    let mut params = Vec::new();
    let mut variadic = false;

    if !raw_params.is_empty() && raw_params != "void" {
        for (idx, part) in split_params(raw_params).into_iter().enumerate() {
            let p = normalize_ws(&part);
            if p.is_empty() {
                continue;
            }
            if p == "..." {
                variadic = true;
                continue;
            }
            // Parameter might be a bare function pointer like `void (*cb)(void*)`
            if p.contains("(*") {
                let pname = extract_fn_ptr_name(&p).unwrap_or_else(|| format!("arg{}", idx));
                params.push(CParam {
                    name: pname,
                    ty: CType {
                        base: "void".to_string(),
                        ptr_depth: 1,
                        is_const: false,
                        is_unsigned: false,
                        is_struct_tag: false,
                        is_enum_tag: false,
                    },
                });
                continue;
            }
            let (pty, pname_opt) = parse_type_and_name(&p)?;
            let pname = pname_opt.unwrap_or_else(|| format!("arg{}", idx));
            params.push(CParam { name: pname, ty: pty });
        }
    }

    Some(CFunction {
        name,
        params,
        ret_ty,
        variadic,
    })
}

fn split_params(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut depth = 0usize;
    for ch in raw.chars() {
        match ch {
            '(' => {
                depth += 1;
                buf.push(ch);
            }
            ')' => {
                depth = depth.saturating_sub(1);
                buf.push(ch);
            }
            ',' if depth == 0 => {
                out.push(buf.trim().to_string());
                buf.clear();
            }
            _ => buf.push(ch),
        }
    }
    if !buf.trim().is_empty() {
        out.push(buf.trim().to_string());
    }
    out
}

/// Parses a C declaration fragment like:
/// - `SQLITE_API int sqlite3_open` -> `(int, Some("sqlite3_open"))`
/// - `const char *filename` -> `(const char*, Some("filename"))`
/// - `const char *` -> `(const char*, None)`
/// - `sqlite3 **ppDb` -> `(sqlite3**, Some("ppDb"))`
/// - `unsigned long` -> `(unsigned long, None)`
fn parse_type_and_name(raw: &str) -> Option<(CType, Option<String>)> {
    // Strip array suffix on declarator (e.g., `buf[32]` -> `buf`, treated as pointer if param).
    let mut is_array = false;
    let cleaned = if let Some(bracket) = raw.find('[') {
        is_array = true;
        raw[..bracket].trim()
    } else {
        raw.trim()
    };
    if cleaned.is_empty() {
        return None;
    }

    // Tokenize identifiers and `*`.
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    for ch in cleaned.chars() {
        if ch == '*' {
            if !cur.is_empty() {
                tokens.push(cur.clone());
                cur.clear();
            }
            tokens.push("*".to_string());
        } else if ch.is_ascii_whitespace() {
            if !cur.is_empty() {
                tokens.push(cur.clone());
                cur.clear();
            }
        } else if ch.is_ascii_alphanumeric() || ch == '_' {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    if tokens.is_empty() {
        return None;
    }

    // Filter out linkage/export/calling-convention noise tokens common in C headers.
    let filtered: Vec<String> = tokens
        .into_iter()
        .filter(|t| !is_noise_qualifier(t))
        .collect();
    if filtered.is_empty() {
        return None;
    }

    // Determine if the trailing token is a declarator name (identifier that is not a type keyword).
    let mut name: Option<String> = None;
    let mut type_tokens = filtered.clone();
    if type_tokens.len() >= 2 {
        let last = type_tokens.last()?;
        let prev = &type_tokens[type_tokens.len() - 2];
        if last != "*" && is_ident(last) && (!is_c_type_keyword(last) || prev == "*") {
            name = type_tokens.pop();
        }
    }

    let mut ptr_depth = 0usize;
    let mut is_const = false;
    let mut is_unsigned = false;
    let mut is_struct_tag = false;
    let mut is_enum_tag = false;
    let mut base_parts: Vec<String> = Vec::new();

    for tok in type_tokens {
        match tok.as_str() {
            "*" => ptr_depth += 1,
            "const" => is_const = true,
            "volatile" | "restrict" | "__restrict" | "__restrict__" => {}
            "struct" => is_struct_tag = true,
            "enum" => is_enum_tag = true,
            "unsigned" => {
                is_unsigned = true;
                base_parts.push(tok);
            }
            _ => base_parts.push(tok),
        }
    }
    if is_array {
        ptr_depth += 1;
    }
    if base_parts.is_empty() {
        return None;
    }

    let base = base_parts.join(" ");
    Some((
        CType {
            base,
            ptr_depth,
            is_const,
            is_unsigned,
            is_struct_tag,
            is_enum_tag,
        },
        name,
    ))
}

fn is_noise_qualifier(tok: &str) -> bool {
    matches!(
        tok,
        "extern"
            | "static"
            | "inline"
            | "__inline"
            | "__inline__"
            | "register"
            | "SQLITE_API"
            | "SQLITE_STDCALL"
            | "SQLITE_CDECL"
            | "SQLITE_EXTERN"
            | "ZEXTERN"
            | "ZEXPORT"
            | "ZEXPORTVA"
            | "FAR"
            | "WINAPI"
            | "__cdecl"
            | "__stdcall"
    )
}

fn is_c_type_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "void"
            | "char"
            | "short"
            | "int"
            | "long"
            | "float"
            | "double"
            | "signed"
            | "unsigned"
            | "bool"
            | "_Bool"
            | "const"
            | "volatile"
            | "restrict"
            | "struct"
            | "enum"
            | "int8_t"
            | "int16_t"
            | "int32_t"
            | "int64_t"
            | "uint8_t"
            | "uint16_t"
            | "uint32_t"
            | "uint64_t"
            | "size_t"
            | "ssize_t"
            | "ptrdiff_t"
            | "intptr_t"
            | "uintptr_t"
    )
}

fn strip_array_suffix(s: &str) -> &str {
    s.split('[').next().unwrap_or(s).trim()
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    const SQLITE_HEADER: &str = r#"
#ifndef SQLITE3_H
#define SQLITE3_H

/* Result codes */
#define SQLITE_OK           0
#define SQLITE_ERROR        1
#define SQLITE_BUSY         5
#define SQLITE_OPEN_READONLY 0x00000001
#define SQLITE_OPEN_READWRITE 0x00000002
#define SQLITE_MAX_RATIO    0.95
#define SQLITE_VERSION_STR  "3.45.0"
#define SQLITE_BIT(n)       (1 << (n))

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;
typedef long long sqlite3_int64;
typedef unsigned long long sqlite3_uint64;

enum sqlite3_status_kind {
    STATUS_OK = 0,
    STATUS_FULL = 1,
    STATUS_CORRUPT = 2
};

typedef struct sqlite3_value_info {
    int kind;
    const char *name;
    double score;
    int flags, reserved;
} sqlite3_value_info;

SQLITE_API int sqlite3_open(const char *filename, sqlite3 **ppDb);
SQLITE_API int sqlite3_close(sqlite3 *db);
SQLITE_API const char *sqlite3_errmsg(sqlite3 *db);
SQLITE_API sqlite3_int64 sqlite3_last_insert_rowid(sqlite3 *db);
SQLITE_API int sqlite3_bind_double(sqlite3_stmt *stmt, int idx, double val);
SQLITE_API int sqlite3_bind_text(sqlite3_stmt *stmt, int idx, const char *val, int n, void (*destructor)(void*));
SQLITE_API void sqlite3_free(void *ptr);

#ifdef __cplusplus
}
#endif

#endif /* SQLITE3_H */
"#;

    const ZLIB_HEADER: &str = r#"
#ifndef ZLIB_H
#define ZLIB_H

#define Z_NO_FLUSH      0
#define Z_FINISH        4
#define Z_OK            0
#define Z_STREAM_END    1
#define Z_MEM_ERROR     (-4)
#define Z_DEFAULT_LEVEL (-1)
#define Z_FLAG_MASK     (0x01UL | 0x02UL)

typedef unsigned char Bytef;
typedef unsigned long uLong;
typedef unsigned long uLongf;
typedef unsigned int uInt;
typedef void *voidpf;

typedef struct z_stream_s {
    Bytef    *next_in;
    uInt     avail_in;
    uLong    total_in;
    Bytef    *next_out;
    uInt     avail_out;
    uLong    total_out;
    const char *msg;
    voidpf   opaque;
    int      data_type;
} z_stream;

ZEXTERN int ZEXPORT compress(Bytef *dest, uLongf *destLen, const Bytef *source, uLong sourceLen);
ZEXTERN int ZEXPORT uncompress(Bytef *dest, uLongf *destLen, const Bytef *source, uLong sourceLen);
ZEXTERN const char * ZEXPORT zlibVersion(void);
ZEXTERN uLong ZEXPORT crc32(uLong crc, const Bytef *buf, uInt len);
ZEXTERN _Bool ZEXPORT zlib_is_ready(void);

#endif
"#;

    #[test]
    fn parses_sqlite_header_and_emits_scoped_ffi() {
        let parsed = parse_header(SQLITE_HEADER).expect("should parse sqlite header");
        // Numeric #defines only (no include guard, no string macro, no function-like macro)
        let def_names: Vec<&str> = parsed.defines.iter().map(|d| d.name.as_str()).collect();
        assert!(def_names.contains(&"SQLITE_OK"));
        assert!(def_names.contains(&"SQLITE_OPEN_READONLY"));
        assert!(def_names.contains(&"SQLITE_MAX_RATIO"));
        assert!(!def_names.contains(&"SQLITE3_H"));
        assert!(!def_names.contains(&"SQLITE_VERSION_STR"));
        assert!(!def_names.contains(&"SQLITE_BIT"));

        let isr = emit_isurus(&parsed, "sqlite3_ffi", "sqlite3");
        assert!(isr.contains("mod sqlite3_ffi\n"));
        assert!(isr.contains("pub fn SQLITE_OK() -> i64 { return 0 }"));
        assert!(isr.contains("pub fn SQLITE_OPEN_READONLY() -> i64 { return 0x00000001 }"));
        assert!(isr.contains("pub fn SQLITE_MAX_RATIO() -> f64 { return 0.95 }"));
        assert!(isr.contains("pub struct sqlite3 { handle: ptr }"));
        assert!(isr.contains("pub enum sqlite3_status_kind {"));
        assert!(isr.contains("pub struct sqlite3_value_info {"));
        assert!(isr.contains("name: str,"));
        assert!(isr.contains("score: f64,"));
        assert!(isr.contains(
            "pub extern fn sqlite3_open(filename: str, ppDb: ptr) -> i64 uses [FFI(\"sqlite3\")]"
        ));
        assert!(isr.contains(
            "pub extern fn sqlite3_close(db: ptr) -> i64 uses [FFI(\"sqlite3\")]"
        ));
        assert!(isr.contains(
            "pub extern fn sqlite3_errmsg(db: ptr) -> str uses [FFI(\"sqlite3\")]"
        ));
        assert!(isr.contains(
            "pub extern fn sqlite3_last_insert_rowid(db: ptr) -> i64 uses [FFI(\"sqlite3\")]"
        ));
        assert!(isr.contains(
            "pub extern fn sqlite3_bind_double(stmt: ptr, idx: i64, val: f64) -> i64 uses [FFI(\"sqlite3\")]"
        ));
        assert!(isr.contains(
            "pub extern fn sqlite3_bind_text(stmt: ptr, idx: i64, val: str, n: i64, destructor: ptr) -> i64 uses [FFI(\"sqlite3\")]"
        ));
        assert!(isr.contains(
            "pub extern fn sqlite3_free(ptr: ptr) -> unit uses [FFI(\"sqlite3\")]"
        ));
    }

    #[test]
    fn parses_zlib_header_and_resolves_typedefs() {
        let parsed = parse_header(ZLIB_HEADER).expect("should parse zlib header");
        let isr = emit_isurus(&parsed, "zlib_ffi", "zlib");

        assert!(isr.contains("mod zlib_ffi\n"));
        assert!(isr.contains("pub fn Z_MEM_ERROR() -> i64 { return -4 }"));
        assert!(isr.contains("pub fn Z_FLAG_MASK() -> i64 { return 0x01 | 0x02 }"));
        assert!(isr.contains("pub struct z_stream {"));
        assert!(isr.contains("msg: str,"));
        assert!(isr.contains("opaque: ptr,"));
        assert!(isr.contains(
            "pub extern fn compress(dest: ptr, destLen: ptr, source: ptr, sourceLen: i64) -> i64 uses [FFI(\"zlib\")]"
        ));
        assert!(isr.contains(
            "pub extern fn zlibVersion() -> str uses [FFI(\"zlib\")]"
        ));
        assert!(isr.contains(
            "pub extern fn crc32(crc: i64, buf: ptr, len: i64) -> i64 uses [FFI(\"zlib\")]"
        ));
        assert!(isr.contains(
            "pub extern fn zlib_is_ready() -> bool uses [FFI(\"zlib\")]"
        ));
    }

    #[test]
    fn cli_arg_parsing_handles_required_and_optional_flags() {
        let args = vec![
            "include/sqlite3.h".to_string(),
            "--cap".to_string(),
            "sqlite3".to_string(),
            "--out".to_string(),
            "gen/sqlite3.isr".to_string(),
            "--mod=my_sqlite".to_string(),
        ];
        let opts = parse_cli_args(&args).expect("should parse valid args");
        assert_eq!(opts.header_path, PathBuf::from("include/sqlite3.h"));
        assert_eq!(opts.cap_name, "sqlite3");
        assert_eq!(opts.out_path, Some(PathBuf::from("gen/sqlite3.isr")));
        assert_eq!(opts.module_name, Some("my_sqlite".to_string()));

        assert!(parse_cli_args(&["foo.h".to_string()]).is_err());
        assert!(parse_cli_args(&["--cap".to_string(), "foo".to_string()]).is_err());
        assert!(parse_cli_args(&[
            "foo.h".to_string(),
            "--cap".to_string(),
            "".to_string()
        ])
        .is_err());
    }

    #[test]
    fn sanitizes_isurus_keywords_and_escapes_cap_scope() {
        let hdr = r#"
int match(const char *type, int in, int fn);
void plain_cb(int, double, void*);
"#;
        let parsed = parse_header(hdr).unwrap();
        let isr = emit_isurus(&parsed, "123-mod", "lib\"x");
        assert!(isr.contains("mod _123_mod\n"));
        assert!(isr.contains(
            "pub extern fn match_(type: str, in_: i64, fn_: i64) -> i64 uses [FFI(\"lib\\\"x\")]"
        ));
        assert!(isr.contains(
            "pub extern fn plain_cb(arg0: i64, arg1: f64, arg2: ptr) -> unit uses [FFI(\"lib\\\"x\")]"
        ));
    }

    #[test]
    fn every_emitted_function_carries_ffi_capability() {
        let parsed = parse_header(SQLITE_HEADER).unwrap();
        let isr = emit_isurus(&parsed, "sqlite3", "sqlite3");
        let extern_lines: Vec<&str> = isr
            .lines()
            .filter(|l| l.starts_with("pub extern fn "))
            .collect();
        assert_eq!(extern_lines.len(), 7);
        for line in extern_lines {
            assert!(
                line.ends_with("uses [FFI(\"sqlite3\")]"),
                "missing FFI capability on: {}",
                line
            );
        }
    }
}
