use crate::ast::{EnumDecl, Expr, ExprKind, FStrPart, FnDecl, MatchArm, MatchExprArm, Module, Pattern, Stmt, StructDecl, TraitDecl, Type};
use crate::diag::Diagnostic;
use crate::lexer;
use crate::lockfile::LockedDep;
use crate::manifest::{DependencySpec, Manifest};
use crate::parser;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Alias bindings available to modules inside one package directory.
#[derive(Debug, Clone)]
pub struct PackageBinding {
    #[allow(dead_code)]
    pub root: PathBuf,
    pub canonical_root: PathBuf,
    pub aliases: BTreeMap<String, PathBuf>,
}

/// Verified package/import context derived from `isurus.lock`.
#[derive(Debug, Clone, Default)]
pub struct LoadContext {
    pub bindings: Vec<PackageBinding>,
}

impl LoadContext {
    pub fn from_locked(base_dir: &Path, manifest: &Manifest, locked: &[LockedDep]) -> Self {
        let mut bindings: Vec<PackageBinding> = Vec::new();
        let mut root_aliases: BTreeMap<String, PathBuf> = BTreeMap::new();
        for (alias, spec) in &manifest.dependencies {
            let entry_path = match spec {
                DependencySpec::Path { path } => {
                    if Path::new(path).is_absolute() {
                        PathBuf::from(path)
                    } else {
                        base_dir.join(path)
                    }
                }
                DependencySpec::Git { .. } | DependencySpec::Registry { .. } => {
                    match locked.iter().find(|d| &d.name == alias) {
                        Some(d) => base_dir.join(&d.path),
                        None => continue,
                    }
                }
            };
            root_aliases.insert(alias.clone(), entry_path);
        }
        bindings.push(make_binding(base_dir.to_path_buf(), root_aliases));

        for d in locked.iter().filter(|d| d.registry.is_some()) {
            let Some(ver) = &d.version else { continue };
            let pkg_root = base_dir
                .join(".isr")
                .join("packages")
                .join(crate::pkg::sanitize_dep_name(&d.name))
                .join(crate::pkg::sanitize_dep_name(ver));
            let mut aliases: BTreeMap<String, PathBuf> = BTreeMap::new();
            for dep_name in d.dependencies.keys() {
                if let Some(dep) = locked.iter().find(|x| &x.name == dep_name) {
                    aliases.insert(dep_name.clone(), base_dir.join(&dep.path));
                }
            }
            bindings.push(make_binding(pkg_root, aliases));
        }
        // Longest root first so nested package directories take precedence.
        bindings.sort_by(|a, b| b.canonical_root.as_os_str().len().cmp(&a.canonical_root.as_os_str().len()));
        Self { bindings }
    }

    fn resolve_alias(&self, importer: &Path, alias: &str) -> Option<PathBuf> {
        let canon = fs::canonicalize(importer).unwrap_or_else(|_| importer.to_path_buf());
        for binding in &self.bindings {
            if canon.starts_with(&binding.canonical_root) {
                // The innermost package binding owns this file. Do not fall
                // through to an outer package's aliases (a nested dependency
                // checkout lives under the root project directory).
                return binding.aliases.get(alias).cloned();
            }
        }
        None
    }
}

fn make_binding(root: PathBuf, aliases: BTreeMap<String, PathBuf>) -> PackageBinding {
    let canonical_root = fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
    PackageBinding {
        root,
        canonical_root,
        aliases,
    }
}

/// Modules built into the compiler. A local file or a declared dependency with
/// the same name wins over the built-in copy.
const BUILTIN_MODULES: &[(&str, &str, &str)] = &[(
    "http_server",
    "<builtin>/http_server.isr",
    include_str!("../packages/http_server/lib.isr"),
)];

fn builtin_module_path(name: &str) -> Option<PathBuf> {
    BUILTIN_MODULES.iter().find(|m| m.0 == name).map(|m| PathBuf::from(m.1))
}

fn builtin_module_source(path: &Path) -> Option<&'static str> {
    BUILTIN_MODULES.iter().find(|m| Path::new(m.1) == path).map(|m| m.2)
}

/// Loads a root `.isr` file and all transitively imported modules in topological DAG order.
/// Enforces no circular imports (E211_CIRCULAR_IMPORT) and resolves `<name>.isr` relative
/// to the importing file's directory, then declared package aliases from `LoadContext`.
#[allow(dead_code)]
pub fn load_module_dag(root_path: &str) -> Result<Module, Vec<Diagnostic>> {
    load_module_dag_with_context(root_path, None)
}

/// Best-effort discovery of all `.isr` files in the module DAG starting at `root_path`.
/// Always includes `root_path` itself even if parsing fails.
pub fn collect_module_files(root_path: &str, ctx: Option<&LoadContext>) -> Vec<PathBuf> {
    let root = PathBuf::from(root_path);
    let mut visiting: Vec<PathBuf> = Vec::new();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut loaded: Vec<(PathBuf, Module)> = Vec::new();
    let mut diags: Vec<Diagnostic> = Vec::new();

    dfs_load(&root, ctx, &mut visiting, &mut visited, &mut loaded, &mut diags);
    visited.insert(canonical_or_raw(&root));
    let mut out: Vec<PathBuf> = visited
        .into_iter()
        .filter(|p| builtin_module_source(p).is_none())
        .collect();
    out.sort();
    out
}

pub fn load_module_dag_with_context(
    root_path: &str,
    ctx: Option<&LoadContext>,
) -> Result<Module, Vec<Diagnostic>> {
    let root = PathBuf::from(root_path);
    let mut visiting: Vec<PathBuf> = Vec::new();
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut loaded: Vec<(PathBuf, Module)> = Vec::new();
    let mut diags: Vec<Diagnostic> = Vec::new();

    dfs_load(&root, ctx, &mut visiting, &mut visited, &mut loaded, &mut diags);

    if !diags.is_empty() {
        return Err(diags);
    }

    // The last loaded module is the root module; earlier ones are its DAG dependencies.
    let Some((_, mut merged)) = loaded.pop() else {
        return Err(vec![Diagnostic::new(
            "E001_IO_ERROR",
            root_path,
            0,
            0,
            "failed to load root module",
        )]);
    };

    // Merge public declarations and deterministically mangled private helpers
    // from dependencies before root declarations so pub fns can call private helpers
    // without E201_UNKNOWN_SYMBOL or cross-module symbol collisions.
    let mut structs = Vec::new();
    let mut enums = Vec::new();
    let mut traits = Vec::new();
    let mut impls = Vec::new();
    let mut functions = Vec::new();
    let mut consts = Vec::new();
    let mut const_pins = HashMap::new();
    let mut opaque_types = Vec::new();
    let mut links = Vec::new();
    let mut seen_opaques: HashSet<String> = HashSet::new();
    let mut seen_structs: HashMap<String, (PathBuf, StructDecl)> = HashMap::new();
    let mut seen_enums: HashMap<String, (PathBuf, EnumDecl)> = HashMap::new();
    let mut seen_traits: HashMap<String, (PathBuf, TraitDecl)> = HashMap::new();
    let mut seen_impls: HashMap<(String, String), ()> = HashMap::new();
    let mut seen_fns: HashMap<String, (PathBuf, FnDecl)> = HashMap::new();

    for (dep_path, mut dep) in loaded {
        let dep_str = dep_path.to_string_lossy().to_string();
        mangle_and_rewrite_dep(&dep_path, &mut dep);
        const_pins.extend(dep.const_pins);
        consts.extend(dep.consts.into_iter().filter(|c| c.is_pub));
        for s in dep.structs {
            match seen_structs.get(&s.name) {
                None => {
                    seen_structs.insert(s.name.clone(), (dep_path.clone(), s.clone()));
                    structs.push(s);
                }
                Some((prev_path, prev)) if !structs_equiv(prev, &s) => {
                    diags.push(
                        Diagnostic::new(
                            "E263_SYMBOL_CONFLICT",
                            &dep_str,
                            s.span.line,
                            s.span.col,
                            format!(
                                "conflicting struct '{}' exported by '{}' and '{}'",
                                s.name,
                                prev_path.display(),
                                dep_path.display()
                            ),
                        )
                        .with_patch(format!(
                            "rename struct '{}' in one of the conflicting modules or keep identical definitions for diamond dependencies",
                            s.name
                        )),
                    );
                }
                Some(_) => {}
            }
        }
        for e in dep.enums {
            match seen_enums.get(&e.name) {
                None => {
                    seen_enums.insert(e.name.clone(), (dep_path.clone(), e.clone()));
                    enums.push(e);
                }
                Some((prev_path, prev)) if !enums_equiv(prev, &e) => {
                    diags.push(
                        Diagnostic::new(
                            "E263_SYMBOL_CONFLICT",
                            &dep_str,
                            e.span.line,
                            e.span.col,
                            format!(
                                "conflicting enum '{}' exported by '{}' and '{}'",
                                e.name,
                                prev_path.display(),
                                dep_path.display()
                            ),
                        )
                        .with_patch(format!(
                            "rename enum '{}' in one of the conflicting modules or keep identical definitions for diamond dependencies",
                            e.name
                        )),
                    );
                }
                Some(_) => {}
            }
        }
        for tr in dep.traits {
            match seen_traits.get(&tr.name) {
                None => {
                    seen_traits.insert(tr.name.clone(), (dep_path.clone(), tr.clone()));
                    traits.push(tr);
                }
                Some((prev_path, prev)) if !traits_equiv(prev, &tr) => {
                    diags.push(
                        Diagnostic::new(
                            "E263_SYMBOL_CONFLICT",
                            &dep_str,
                            tr.span.line,
                            tr.span.col,
                            format!(
                                "conflicting trait '{}' exported by '{}' and '{}'",
                                tr.name,
                                prev_path.display(),
                                dep_path.display()
                            ),
                        )
                        .with_patch(format!(
                            "rename trait '{}' in one of the conflicting modules or keep identical definitions for diamond dependencies",
                            tr.name
                        )),
                    );
                }
                Some(_) => {}
            }
        }
        for op in dep.opaque_types {
            if seen_opaques.insert(op.name.clone()) {
                opaque_types.push(op);
            }
        }
        for lk in dep.links {
            if !links.contains(&lk) {
                links.push(lk);
            }
        }
        for im in dep.impls {
            if seen_impls.insert((im.trait_name.clone(), im.target_ty.c_mangled()), ()).is_none() {
                impls.push(im);
            }
        }
        for f in dep.functions {
            if f.name == "main" {
                continue;
            }
            match seen_fns.get(&f.name) {
                None => {
                    seen_fns.insert(f.name.clone(), (dep_path.clone(), f.clone()));
                    functions.push(f);
                }
                Some((prev_path, prev)) if !fn_sig_equiv(prev, &f) => {
                    diags.push(
                        Diagnostic::new(
                            "E263_SYMBOL_CONFLICT",
                            &dep_str,
                            f.span.line,
                            f.span.col,
                            format!(
                                "conflicting function '{}' exported by '{}' and '{}'",
                                f.name,
                                prev_path.display(),
                                dep_path.display()
                            ),
                        )
                        .with_patch(format!(
                            "rename function '{}' in one of the conflicting modules or keep identical signatures for diamond dependencies",
                            f.name
                        )),
                    );
                }
                Some(_) => {}
            }
        }
    }

    if !diags.is_empty() {
        return Err(diags);
    }

    for op in merged.opaque_types {
        if seen_opaques.insert(op.name.clone()) {
            opaque_types.push(op);
        }
    }
    for lk in merged.links {
        if !links.contains(&lk) {
            links.push(lk);
        }
    }
    structs.extend(merged.structs);
    enums.extend(merged.enums);
    traits.extend(merged.traits);
    impls.extend(merged.impls);
    functions.extend(merged.functions);

    consts.extend(std::mem::take(&mut merged.consts));
    // A function or type from one dependency must not share a name with a constant
    // from another, or importers of both would silently get the constant.
    for name in merged.const_exports.keys() {
        if functions.iter().any(|f: &FnDecl| &f.name == name)
            || structs.iter().any(|s: &StructDecl| &s.name == name)
            || enums.iter().any(|e: &EnumDecl| &e.name == name)
        {
            return Err(vec![Diagnostic::new(
                "E263_SYMBOL_CONFLICT",
                root_path,
                0,
                0,
                format!("constant '{name}' conflicts with a function or type of the same name"),
            )]);
        }
    }
    merged.consts = consts;
    merged.const_pins.extend(const_pins);
    merged.structs = structs;
    merged.enums = enums;
    merged.traits = traits;
    merged.impls = impls;
    merged.functions = functions;
    merged.opaque_types = opaque_types;
    merged.links = links;

    Ok(merged)
}

fn structs_equiv(a: &StructDecl, b: &StructDecl) -> bool {
    a.is_pub == b.is_pub
        && a.is_linear == b.is_linear
        && a.type_params == b.type_params
        && a.type_param_bounds == b.type_param_bounds
        && a.fields.len() == b.fields.len()
        && a.fields
            .iter()
            .zip(&b.fields)
            .all(|(fa, fb)| fa.name == fb.name && fa.ty == fb.ty)
}

fn enums_equiv(a: &EnumDecl, b: &EnumDecl) -> bool {
    a.is_pub == b.is_pub
        && a.type_params == b.type_params
        && a.type_param_bounds == b.type_param_bounds
        && a.variants.len() == b.variants.len()
        && a.variants
            .iter()
            .zip(&b.variants)
            .all(|(va, vb)| va.name == vb.name && va.payload == vb.payload)
}

fn traits_equiv(a: &TraitDecl, b: &TraitDecl) -> bool {
    a.is_pub == b.is_pub
        && a.methods.len() == b.methods.len()
        && a.methods
            .iter()
            .zip(&b.methods)
            .all(|(ma, mb)| fn_sig_equiv(ma, mb))
}

fn fn_sig_equiv(a: &FnDecl, b: &FnDecl) -> bool {
    a.is_pub == b.is_pub
        && a.is_extern == b.is_extern
        && a.is_no_heap == b.is_no_heap
        && a.name == b.name
        && a.type_params == b.type_params
        && a.type_param_bounds == b.type_param_bounds
        && a.required_trait_impls.len() == b.required_trait_impls.len()
        && a.required_trait_impls
            .iter()
            .zip(&b.required_trait_impls)
            .all(|((ta, na, _), (tb, nb, _))| ta == tb && na == nb)
        && a.params.len() == b.params.len()
        && a.params
            .iter()
            .zip(&b.params)
            .all(|(pa, pb)| pa.name == pb.name && pa.ty == pb.ty)
        && a.ret_ty == b.ret_ty
        && a.uses == b.uses
        && a.pre.len() == b.pre.len()
        && a.pre.iter().zip(&b.pre).all(|(pa, pb)| pa.raw == pb.raw)
        && a.post.len() == b.post.len()
        && a.post
            .iter()
            .zip(&b.post)
            .all(|(pa, pb)| pa.result_name == pb.result_name && pa.raw == pb.raw)
}

fn canonical_or_raw(p: &Path) -> PathBuf {
    fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

fn find_unlocked_manifest_with_deps(base_dir: &Path) -> Option<PathBuf> {
    let manifest_path = base_dir.join("isurus.toml");
    let lock_path = base_dir.join("isurus.lock");
    if !manifest_path.exists() || lock_path.exists() {
        return None;
    }
    let content = fs::read_to_string(&manifest_path).ok()?;
    let manifest = Manifest::parse(&manifest_path.to_string_lossy(), &content).ok()?;
    if manifest.dependencies.is_empty() {
        return None;
    }
    Some(manifest_path)
}

fn dfs_load(
    path: &Path,
    ctx: Option<&LoadContext>,
    visiting: &mut Vec<PathBuf>,
    visited: &mut HashSet<PathBuf>,
    loaded: &mut Vec<(PathBuf, Module)>,
    diags: &mut Vec<Diagnostic>,
) {
    let key = canonical_or_raw(path);
    if visited.contains(&key) {
        return;
    }

    let path_str = path.to_string_lossy().to_string();
    let read = match builtin_module_source(path) {
        Some(src) => Ok(src.to_string()),
        None => fs::read_to_string(path),
    };
    let src = match read {
        Ok(s) => s,
        Err(e) => {
            diags.push(Diagnostic::new(
                "E001_IO_ERROR",
                &path_str,
                0,
                0,
                format!("failed to read file: {}", e),
            ));
            return;
        }
    };

    let tokens = match lexer::tokenize(&path_str, &src) {
        Ok(t) => t,
        Err(mut d) => {
            diags.append(&mut d);
            return;
        }
    };
    let module = match parser::parse_module(&path_str, &tokens) {
        Ok(m) => m,
        Err(mut d) => {
            diags.append(&mut d);
            return;
        }
    };

    visiting.push(key.clone());
    let mut dep_keys: Vec<PathBuf> = Vec::new();
    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));

    for imp in &module.imports {
        let sibling = base_dir.join(format!("{}.isr", imp.name));
        let alias_target = ctx.and_then(|c| c.resolve_alias(path, &imp.name));
        let dep_path = match (sibling.exists(), alias_target) {
            (true, Some(target)) => {
                let s_canon = canonical_or_raw(&sibling);
                let t_canon = canonical_or_raw(&target);
                if s_canon != t_canon {
                    diags.push(
                        Diagnostic::new(
                            "E250_PKG_IMPORT_AMBIGUOUS",
                            &path_str,
                            imp.span.line,
                            imp.span.col,
                            format!(
                                "import '{}' is ambiguous: local '{}' collides with package alias '{}'",
                                imp.name,
                                sibling.display(),
                                target.display()
                            ),
                        )
                        .with_patch("rename the local module or the dependency alias"),
                    );
                    continue;
                }
                sibling
            }
            (true, None) => sibling,
            (false, Some(target)) => target,
            (false, None) if builtin_module_path(&imp.name).is_some() => {
                PathBuf::from(format!("<builtin>/{}.isr", imp.name))
            }
            (false, None) => {
                let mut msg = format!(
                    "imported module '{}' not found (expected '{}' or a declared dependency alias)",
                    imp.name,
                    sibling.display()
                );
                let mut patch = format!(
                    "create '{}.isr', add a dependency named '{}', or fix import name",
                    imp.name, imp.name
                );
                if let Some(manifest_path) = find_unlocked_manifest_with_deps(base_dir) {
                    let hint = format!(
                        "run 'isurus lock --manifest {}' first",
                        manifest_path.display()
                    );
                    msg.push_str(&format!("; hint: {}", hint));
                    patch = format!("{}, or {}", hint, patch);
                }
                diags.push(
                    Diagnostic::new(
                        "E212_IMPORT_NOT_FOUND",
                        &path_str,
                        imp.span.line,
                        imp.span.col,
                        msg,
                    )
                    .with_patch(patch),
                );
                continue;
            }
        };
        let dep_key = canonical_or_raw(&dep_path);
        if let Some(pos) = visiting.iter().position(|p| p == &dep_key) {
            let mut cycle: Vec<String> = visiting[pos..]
                .iter()
                .map(|p| {
                    p.file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("?")
                        .to_string()
                })
                .collect();
            cycle.push(imp.name.clone());
            diags.push(
                Diagnostic::new(
                    "E211_CIRCULAR_IMPORT",
                    &path_str,
                    imp.span.line,
                    imp.span.col,
                    format!("circular import detected: {}", cycle.join(" -> ")),
                )
                .with_patch(format!(
                    "Isurus requires a DAG module graph; break cycle: {}",
                    cycle.join(" -> ")
                )),
            );
            continue;
        }
        dfs_load(&dep_path, ctx, visiting, visited, loaded, diags);
        dep_keys.push(dep_key);
    }

    // Constants are substituted per module, against what that module imports.
    let mut imported = BTreeMap::new();
    for (_, dep) in loaded.iter().filter(|(k, _)| dep_keys.contains(k)) {
        for (name, value) in &dep.const_exports {
            if imported.insert(name.clone(), value.clone()).is_some_and(|prev| prev != *value) {
                diags.push(Diagnostic::new(
                    "E263_SYMBOL_CONFLICT",
                    &path_str,
                    0,
                    0,
                    format!("conflicting constant '{name}' exported by two imported modules"),
                ));
            }
        }
    }
    let mut module = module;
    diags.extend(crate::lower::lower_module(&path_str, &mut module, &imported, true));

    visiting.pop();
    visited.insert(key.clone());
    loaded.push((key, module));
}


const MOD_TAG_PREFIX: &str = "__m_";

/// C symbol for an `extern fn`. Private declarations in imported modules are
/// mangled like any other private function so importers cannot call them, but
/// the symbol to link against is the one written in the source.
///
/// The parser rejects extern names containing the marker, so a declaration
/// always links to the name an auditor reads.
pub fn extern_link_name(name: &str) -> &str {
    name.rfind(&format!("__{MOD_TAG_PREFIX}"))
        .map_or(name, |i| &name[..i])
}

#[derive(Default)]
struct RenameMap {
    structs: HashMap<String, String>,
    enums: HashMap<String, String>,
    fns: HashMap<String, String>,
}

fn sanitize_mod_stem(stem: &str) -> String {
    let mut out = String::new();
    for ch in stem.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("mod");
    }
    out
}

fn mangle_and_rewrite_dep(path: &Path, dep: &mut Module) {
    let canon = canonical_or_raw(path);
    let stem = canon
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("mod");
    let hash = crate::sha256::sha256_hex(canon.to_string_lossy().as_bytes());
    let mod_tag = format!("{MOD_TAG_PREFIX}{}_{}", sanitize_mod_stem(stem), &hash[..12]);

    let mut map = RenameMap::default();
    for s in &mut dep.structs {
        if !s.is_pub {
            let new_name = format!("{}__{}", s.name, mod_tag);
            map.structs.insert(s.name.clone(), new_name.clone());
            s.name = new_name;
        }
    }
    for e in &mut dep.enums {
        if !e.is_pub {
            let new_name = format!("{}__{}", e.name, mod_tag);
            map.enums.insert(e.name.clone(), new_name.clone());
            e.name = new_name;
        }
    }
    for f in &mut dep.functions {
        if !f.is_pub && f.name != "main" {
            let new_name = format!("{}__{}", f.name, mod_tag);
            map.fns.insert(f.name.clone(), new_name.clone());
            f.name = new_name;
        }
    }

    if map.structs.is_empty() && map.enums.is_empty() && map.fns.is_empty() {
        return;
    }

    for s in &mut dep.structs {
        for field in &mut s.fields {
            rewrite_type(&mut field.ty, &map);
        }
    }
    for e in &mut dep.enums {
        for v in &mut e.variants {
            if let Some(ref mut ty) = v.payload {
                rewrite_type(ty, &map);
            }
        }
    }
    for f in &mut dep.functions {
        let mut scopes: Vec<HashSet<String>> = vec![HashSet::new()];
        for p in &mut f.params {
            rewrite_type(&mut p.ty, &map);
            scopes[0].insert(p.name.clone());
        }
        rewrite_type(&mut f.ret_ty, &map);
        for c in &mut f.pre {
            rewrite_expr(&mut c.expr, &map, &mut scopes);
        }
        for c in &mut f.post {
            scopes.push(HashSet::from([c.result_name.clone()]));
            rewrite_expr(&mut c.expr, &map, &mut scopes);
            scopes.pop();
        }
        rewrite_block(&mut f.body, &map, &mut scopes);
    }
}

fn is_shadowed(name: &str, scopes: &[HashSet<String>]) -> bool {
    scopes.iter().rev().any(|s| s.contains(name))
}

fn rewrite_type(ty: &mut Type, map: &RenameMap) {
    match ty {
        Type::Named(n) => {
            if let Some(new_n) = map.structs.get(n).or_else(|| map.enums.get(n)) {
                *n = new_n.clone();
            }
        }
        Type::GenericInst(n, args) => {
            if let Some(new_n) = map.structs.get(n).or_else(|| map.enums.get(n)) {
                *n = new_n.clone();
            }
            for a in args {
                rewrite_type(a, map);
            }
        }
        Type::Opt(inner)
        | Type::Vec(inner)
        | Type::Iter(inner)
        | Type::Chan(inner)
        | Type::Tensor(inner, _)
        | Type::Secret(inner)
        | Type::Untrusted(inner)
        | Type::Canary(inner)
        | Type::Uncertain(inner) => rewrite_type(inner, map),
        Type::Res(ok, err) | Type::Map(ok, err) => {
            rewrite_type(ok, map);
            rewrite_type(err, map);
        }
        Type::Fn(params, ret, _) => {
            for p in params {
                rewrite_type(p, map);
            }
            rewrite_type(ret, map);
        }
        _ => {}
    }
}

fn rewrite_pattern(pat: &mut Pattern, map: &RenameMap, scope: &mut HashSet<String>) {
    match pat {
        Pattern::EnumVariant {
            enum_name,
            type_args,
            binding,
            ..
        } => {
            if let Some(new_e) = map.enums.get(enum_name) {
                *enum_name = new_e.clone();
            }
            for a in type_args {
                rewrite_type(a, map);
            }
            if let Some(b) = binding {
                scope.insert(b.clone());
            }
        }
        Pattern::EnumVariantNested {
            enum_name,
            type_args,
            inner,
            ..
        } => {
            if let Some(new_e) = map.enums.get(enum_name) {
                *enum_name = new_e.clone();
            }
            for a in type_args {
                rewrite_type(a, map);
            }
            rewrite_pattern(inner, map, scope);
        }
        Pattern::OptSomeNested(inner)
        | Pattern::ResOkNested(inner)
        | Pattern::ResErrNested(inner) => {
            rewrite_pattern(inner, map, scope);
        }
        Pattern::Struct { name, fields } => {
            if let Some(new_s) = map.structs.get(name) {
                *name = new_s.clone();
            }
            for (_, fp) in fields {
                rewrite_pattern(fp, map, scope);
            }
        }
        Pattern::Or(pats) => {
            for p in pats {
                rewrite_pattern(p, map, scope);
            }
        }
        Pattern::Bind(b) => {
            scope.insert(b.clone());
        }
        Pattern::OptSome(Some(b)) | Pattern::ResOk(Some(b)) | Pattern::ResErr(Some(b)) => {
            scope.insert(b.clone());
        }
        _ => {}
    }
}

fn rewrite_block(stmts: &mut [Stmt], map: &RenameMap, scopes: &mut Vec<HashSet<String>>) {
    scopes.push(HashSet::new());
    for s in stmts {
        rewrite_stmt(s, map, scopes);
    }
    scopes.pop();
}

fn rewrite_stmt(stmt: &mut Stmt, map: &RenameMap, scopes: &mut Vec<HashSet<String>>) {
    match stmt {
        Stmt::Let {
            name, ty, value, ..
        } => {
            if let Some(t) = ty {
                rewrite_type(t, map);
            }
            rewrite_expr(value, map, scopes);
            if let Some(cur) = scopes.last_mut() {
                cur.insert(name.clone());
            }
        }
        Stmt::Assign { value, .. } | Stmt::FieldAssign { value, .. } => {
            rewrite_expr(value, map, scopes)
        }
        Stmt::IndexAssign { target, value, .. } => {
            rewrite_expr(target, map, scopes);
            rewrite_expr(value, map, scopes);
        }
        Stmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            rewrite_expr(cond, map, scopes);
            rewrite_block(then_body, map, scopes);
            rewrite_block(else_body, map, scopes);
        }
        Stmt::While { cond, body, .. } => {
            rewrite_expr(cond, map, scopes);
            rewrite_block(body, map, scopes);
        }
        Stmt::For {
            var, iter, body, ..
        } => {
            rewrite_expr(iter, map, scopes);
            let mut fscope = HashSet::new();
            fscope.insert(var.clone());
            scopes.push(fscope);
            for s in body {
                rewrite_stmt(s, map, scopes);
            }
            scopes.pop();
        }
        Stmt::Match {
            scrutinee, arms, ..
        } => {
            rewrite_expr(scrutinee, map, scopes);
            for arm in arms {
                rewrite_match_arm(arm, map, scopes);
            }
        }
        Stmt::Scope { body, .. } => rewrite_block(body, map, scopes),
        Stmt::Mock { handlers, body, .. } => {
            for h in handlers {
                rewrite_expr(&mut h.handler, map, scopes);
            }
            rewrite_block(body, map, scopes);
        }
        Stmt::Spawn { callee, args, .. } => {
            if !is_shadowed(callee, scopes) {
                if let Some(new_f) = map.fns.get(callee) {
                    *callee = new_f.clone();
                }
            }
            for a in args {
                rewrite_expr(a, map, scopes);
            }
        }
        Stmt::Return { value: Some(v), .. } => rewrite_expr(v, map, scopes),
        Stmt::Return { value: None, .. } => {}
        Stmt::Continue { .. } | Stmt::Break { .. } => {}
        Stmt::Expr { expr, .. } => rewrite_expr(expr, map, scopes),
    }
}

fn rewrite_match_arm(arm: &mut MatchArm, map: &RenameMap, scopes: &mut Vec<HashSet<String>>) {
    let mut ascope = HashSet::new();
    rewrite_pattern(&mut arm.pattern, map, &mut ascope);
    scopes.push(ascope);
    if let Some(guard) = &mut arm.guard {
        rewrite_expr(guard, map, scopes);
    }
    for s in &mut arm.body {
        rewrite_stmt(s, map, scopes);
    }
    scopes.pop();
}

fn rewrite_match_expr_arm(
    arm: &mut MatchExprArm,
    map: &RenameMap,
    scopes: &mut Vec<HashSet<String>>,
) {
    let mut ascope = HashSet::new();
    rewrite_pattern(&mut arm.pattern, map, &mut ascope);
    scopes.push(ascope);
    if let Some(guard) = &mut arm.guard {
        rewrite_expr(guard, map, scopes);
    }
    rewrite_expr(&mut arm.expr, map, scopes);
    scopes.pop();
}

fn rewrite_expr(expr: &mut Expr, map: &RenameMap, scopes: &mut Vec<HashSet<String>>) {
    match &mut expr.kind {
        ExprKind::Ident(n) => {
            if !is_shadowed(n, scopes) {
                if let Some(new_f) = map.fns.get(n) {
                    *n = new_f.clone();
                }
            }
        }
        ExprKind::Cast { expr: inner, target_ty } => {
            rewrite_expr(inner, map, scopes);
            rewrite_type(target_ty, map);
        }
        ExprKind::Unary { expr: inner, .. }
        | ExprKind::OptSome(inner)
        | ExprKind::ResOk(inner)
        | ExprKind::ResErr(inner)
        | ExprKind::Try(inner)
        | ExprKind::Spawn(inner)
        | ExprKind::Await(inner) => rewrite_expr(inner, map, scopes),
        ExprKind::Binary { left, right, .. } => {
            rewrite_expr(left, map, scopes);
            rewrite_expr(right, map, scopes);
        }
        ExprKind::Call { callee, args } => {
            if !is_shadowed(callee, scopes) {
                if let Some(new_f) = map.fns.get(callee) {
                    *callee = new_f.clone();
                }
            }
            for a in args {
                rewrite_expr(a, map, scopes);
            }
        }
        ExprKind::StructLit {
            name,
            type_args,
            fields,
        } => {
            if let Some(new_s) = map.structs.get(name) {
                *name = new_s.clone();
            }
            for a in type_args {
                rewrite_type(a, map);
            }
            for (_, val) in fields {
                rewrite_expr(val, map, scopes);
            }
        }
        ExprKind::EnumLit {
            enum_name,
            type_args,
            payload,
            ..
        } => {
            if let Some(new_e) = map.enums.get(enum_name) {
                *enum_name = new_e.clone();
            }
            for a in type_args {
                rewrite_type(a, map);
            }
            if let Some(p) = payload {
                rewrite_expr(p, map, scopes);
            }
        }
        ExprKind::FieldAccess { object, .. } => rewrite_expr(object, map, scopes),
        ExprKind::MethodCall { receiver, args, .. } => {
            rewrite_expr(receiver, map, scopes);
            for a in args {
                rewrite_expr(a, map, scopes);
            }
        }
        ExprKind::Index { object, index } => {
            rewrite_expr(object, map, scopes);
            rewrite_expr(index, map, scopes);
        }
        ExprKind::VecLit { elem_ty, elems } => {
            if let Some(t) = elem_ty {
                rewrite_type(t, map);
            }
            for e in elems {
                rewrite_expr(e, map, scopes);
            }
        }
        ExprKind::MapLit { key_ty, val_ty } => {
            rewrite_type(key_ty, map);
            rewrite_type(val_ty, map);
        }
        ExprKind::Range { start, end, .. } => {
            rewrite_expr(start, map, scopes);
            rewrite_expr(end, map, scopes);
        }
        ExprKind::If {
            cond,
            then_expr,
            else_expr,
        } => {
            rewrite_expr(cond, map, scopes);
            rewrite_expr(then_expr, map, scopes);
            rewrite_expr(else_expr, map, scopes);
        }
        ExprKind::MatchExpr { scrutinee, arms } => {
            rewrite_expr(scrutinee, map, scopes);
            for arm in arms {
                rewrite_match_expr_arm(arm, map, scopes);
            }
        }
        ExprKind::Closure {
            params,
            ret_ty,
            body,
            ..
        } => {
            let mut cscope = HashSet::new();
            for p in params {
                rewrite_type(&mut p.ty, map);
                cscope.insert(p.name.clone());
            }
            rewrite_type(ret_ty, map);
            scopes.push(cscope);
            for s in body {
                rewrite_stmt(s, map, scopes);
            }
            scopes.pop();
        }
        ExprKind::FStr(parts) => {
            for part in parts {
                if let FStrPart::Expr(e) = part {
                    rewrite_expr(e, map, scopes);
                }
            }
        }
        ExprKind::Int(_)
        | ExprKind::UInt(_)
        | ExprKind::Float(_)
        | ExprKind::Bool(_)
        | ExprKind::Str(_)
        | ExprKind::OptNone => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn make_temp_dir(label: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "isurus_loader_e263_{}_{}_{}",
            label,
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn write_mod(dir: &Path, file: &str, src: &str) -> PathBuf {
        let path = dir.join(file);
        fs::write(&path, src).expect("write test module");
        path
    }

    fn assert_e263(res: Result<Module, Vec<Diagnostic>>, expected_substr: &str) {
        let diags = res.expect_err("expected E263_SYMBOL_CONFLICT error");
        let e263 = diags
            .iter()
            .find(|d| d.code == "E263_SYMBOL_CONFLICT")
            .unwrap_or_else(|| panic!("expected E263_SYMBOL_CONFLICT, got: {:?}", diags));
        assert!(
            e263.message.contains(expected_substr),
            "expected message containing {:?}, got: {:?}",
            expected_substr,
            e263.message
        );
    }

    #[test]
    fn e263_conflicting_struct_fields() {
        let dir = make_temp_dir("struct_conflict");
        write_mod(
            &dir,
            "a.isr",
            "mod a\npub struct User { id: i64, name: str }\n",
        );
        write_mod(
            &dir,
            "b.isr",
            "mod b\npub struct User { id: i64, active: bool }\n",
        );
        let root = write_mod(
            &dir,
            "main.isr",
            "mod main\nimport a\nimport b\npub fn main() {}\n",
        );
        let res = load_module_dag(&root.to_string_lossy());
        let _ = fs::remove_dir_all(&dir);
        assert_e263(res, "conflicting struct 'User'");
    }

    #[test]
    fn e263_conflicting_enum_variants() {
        let dir = make_temp_dir("enum_conflict");
        write_mod(&dir, "a.isr", "mod a\npub enum Status { Ok, Err }\n");
        write_mod(&dir, "b.isr", "mod b\npub enum Status { Ok, Pending }\n");
        let root = write_mod(
            &dir,
            "main.isr",
            "mod main\nimport a\nimport b\npub fn main() {}\n",
        );
        let res = load_module_dag(&root.to_string_lossy());
        let _ = fs::remove_dir_all(&dir);
        assert_e263(res, "conflicting enum 'Status'");
    }

    #[test]
    fn e263_conflicting_fn_signatures() {
        let dir = make_temp_dir("fn_conflict");
        write_mod(
            &dir,
            "a.isr",
            "mod a\npub fn compute(x: i64) -> i64 { return x }\n",
        );
        write_mod(
            &dir,
            "b.isr",
            "mod b\npub fn compute(x: i64) -> str { return \"bad\" }\n",
        );
        let root = write_mod(
            &dir,
            "main.isr",
            "mod main\nimport a\nimport b\npub fn main() {}\n",
        );
        let res = load_module_dag(&root.to_string_lossy());
        let _ = fs::remove_dir_all(&dir);
        assert_e263(res, "conflicting function 'compute'");
    }

    #[test]
    fn e263_diamond_dedup_identical_struct_and_enum_passes() {
        let dir = make_temp_dir("diamond_dedup");
        let shared = "pub struct Point { x: i64, y: i64 }\npub enum Mode { Fast, Safe }\n";
        write_mod(&dir, "a.isr", &format!("mod a\n{}", shared));
        write_mod(&dir, "b.isr", &format!("mod b\n{}", shared));
        let root = write_mod(
            &dir,
            "main.isr",
            "mod main\nimport a\nimport b\npub fn main() {}\n",
        );
        let res = load_module_dag(&root.to_string_lossy());
        let _ = fs::remove_dir_all(&dir);
        let merged = res.expect("identical struct/enum definitions should deduplicate");
        assert_eq!(
            merged.structs.iter().filter(|s| s.name == "Point").count(),
            1
        );
        assert_eq!(
            merged.enums.iter().filter(|e| e.name == "Mode").count(),
            1
        );
    }

    #[test]
    fn e263_conflicting_trait_same_name() {
        let dir = make_temp_dir("trait_conflict");
        write_mod(
            &dir,
            "a.isr",
            "mod a\ntrait Render { fn render(x: i64) -> str }\n",
        );
        write_mod(
            &dir,
            "b.isr",
            "mod b\ntrait Render { fn render(x: i64) -> i64 }\n",
        );
        let root = write_mod(
            &dir,
            "main.isr",
            "mod main\nimport a\nimport b\npub fn main() {}\n",
        );
        let res = load_module_dag(&root.to_string_lossy());
        let _ = fs::remove_dir_all(&dir);
        assert_e263(res, "conflicting trait 'Render'");
    }

    #[test]
    fn e212_hints_isurus_lock_when_manifest_has_deps_and_lock_missing() {
        let dir = make_temp_dir("e212_lock_hint");
        let manifest_path = dir.join("isurus.toml");
        fs::write(
            &manifest_path,
            "[package]\nname = \"demo\"\nentry = \"main.isr\"\n\n[dependencies]\nhelper = \"../helper/lib.isr\"\n",
        )
        .expect("write manifest");
        let root = write_mod(&dir, "main.isr", "mod main\nimport helper\npub fn main() {}\n");

        let res = load_module_dag(&root.to_string_lossy());
        let _ = fs::remove_dir_all(&dir);
        let diags = res.expect_err("expected E212_IMPORT_NOT_FOUND");
        let e212 = diags
            .iter()
            .find(|d| d.code == "E212_IMPORT_NOT_FOUND")
            .unwrap_or_else(|| panic!("expected E212_IMPORT_NOT_FOUND, got: {:?}", diags));
        let expected = format!("run 'isurus lock --manifest {}' first", manifest_path.display());
        assert!(
            e212.message.contains(&expected),
            "expected message containing {:?}, got: {:?}",
            expected,
            e212.message
        );
        assert!(
            e212.suggested_patch
                .as_deref()
                .is_some_and(|p| p.contains(&expected)),
            "expected patch containing {:?}, got: {:?}",
            expected,
            e212.suggested_patch
        );
    }
}
