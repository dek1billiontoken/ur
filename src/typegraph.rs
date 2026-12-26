//! Which user types refer to themselves, and whether the way they do it is allowed.
//!
//! A struct or enum may refer to itself, directly or through other types, when
//! every such cycle passes through a `vec[...]` or a `map[K, ...]` value. Those
//! are copy-on-write values, so no value can contain itself. A cycle without
//! one has no finite size, and a cycle through a shared handle (`chan`, `task`,
//! `iter`, a function) is not covered by that argument.

use crate::ast::{Module, Span, Type};
use std::collections::{BTreeMap, HashSet};

/// How one declared type refers to another. Ordered: a later kind wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Edge {
    /// Stored inside the value itself.
    Inline,
    /// Behind a `vec` element or a `map` value.
    Container,
    /// Behind a handle that recursion may not pass through.
    Handle(&'static str),
}

/// A cycle that the language does not allow.
pub struct BadCycle {
    pub name: String,
    pub next: String,
    pub span: Span,
    /// The handle on the cycle, or `None` when the type has no finite size.
    pub handle: Option<&'static str>,
}

#[derive(Debug, Default)]
pub struct TypeGraph {
    /// Types that lie on a cycle.
    recursive: HashSet<String>,
    /// Types whose values can hold a recursive type, including the recursive ones.
    deep: HashSet<String>,
}

type Edges = BTreeMap<String, Vec<(String, Edge)>>;

fn collect(ty: &Type, kind: Edge, out: &mut Vec<(String, Edge)>) {
    match ty {
        Type::Named(n) => out.push((n.clone(), kind)),
        Type::GenericInst(n, args) => {
            out.push((n.clone(), kind));
            for a in args {
                collect(a, kind, out);
            }
        }
        Type::Vec(i) => collect(i, kind.max(Edge::Container), out),
        Type::Map(k, v) => {
            collect(k, kind.max(Edge::Handle("a map key")), out);
            collect(v, kind.max(Edge::Container), out);
        }
        Type::Opt(i)
        | Type::Secret(i)
        | Type::Untrusted(i)
        | Type::Canary(i)
        | Type::Uncertain(i)
        | Type::Tensor(i, _) => collect(i, kind, out),
        Type::Res(a, b) => {
            collect(a, kind, out);
            collect(b, kind, out);
        }
        Type::Chan(i) => collect(i, kind.max(Edge::Handle("chan")), out),
        Type::Task(i) => collect(i, kind.max(Edge::Handle("Task")), out),
        Type::Iter(i) => collect(i, kind.max(Edge::Handle("Iter")), out),
        Type::Fn(params, ret, _) => {
            let kind = kind.max(Edge::Handle("a function type"));
            for p in params {
                collect(p, kind, out);
            }
            collect(ret, kind, out);
        }
        // Raw pointers own nothing, and a `dyn` value hides its concrete type.
        _ => {}
    }
}

fn edges_of(module: &Module) -> (Edges, BTreeMap<String, Span>) {
    let mut edges = Edges::new();
    let mut spans = BTreeMap::new();
    for s in &module.structs {
        let mut out = Vec::new();
        for f in &s.fields {
            collect(&f.ty, Edge::Inline, &mut out);
        }
        edges.insert(s.name.clone(), out);
        spans.insert(s.name.clone(), s.span);
    }
    for e in &module.enums {
        let mut out = Vec::new();
        for ty in e.variants.iter().filter_map(|v| v.payload.as_ref()) {
            collect(ty, Edge::Inline, &mut out);
        }
        edges.insert(e.name.clone(), out);
        spans.insert(e.name.clone(), e.span);
    }
    (edges, spans)
}

/// Strongly connected components of the graph restricted to the edges `keep`
/// accepts. Iterative, so a long chain of declarations cannot overflow.
fn components<'a>(edges: &'a Edges, keep: impl Fn(Edge) -> bool) -> BTreeMap<&'a str, usize> {
    let succ: BTreeMap<&str, Vec<&str>> = edges
        .iter()
        .map(|(n, out)| {
            let next = out
                .iter()
                .filter(|(d, k)| keep(*k) && edges.contains_key(d))
                .map(|(d, _)| d.as_str())
                .collect();
            (n.as_str(), next)
        })
        .collect();
    // Kosaraju: finishing order on the graph, then search the reversed graph.
    let mut order = Vec::new();
    let mut seen = HashSet::new();
    for &root in succ.keys() {
        if !seen.insert(root) {
            continue;
        }
        let mut stack = vec![(root, 0usize)];
        while let Some((node, i)) = stack.pop() {
            if let Some(&next) = succ[node].get(i) {
                stack.push((node, i + 1));
                if seen.insert(next) {
                    stack.push((next, 0));
                }
            } else {
                order.push(node);
            }
        }
    }
    let mut pred: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (&node, next) in &succ {
        for &n in next {
            pred.entry(n).or_default().push(node);
        }
    }
    let mut comp = BTreeMap::new();
    for (id, &root) in order.iter().rev().enumerate() {
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            if comp.contains_key(node) {
                continue;
            }
            comp.insert(node, id);
            stack.extend(pred.get(node).into_iter().flatten());
        }
    }
    comp
}

/// The cycles to report: at most one per component, the infinite size first.
pub fn bad_cycles(module: &Module) -> Vec<BadCycle> {
    let (edges, spans) = edges_of(module);
    let inline = components(&edges, |k| k == Edge::Inline);
    let all = components(&edges, |_| true);
    let mut reported = HashSet::new();
    let mut out = Vec::new();
    for infinite in [true, false] {
        for (name, deps) in &edges {
            for (next, kind) in deps {
                if !edges.contains_key(next) {
                    continue;
                }
                let comp = if infinite { &inline } else { &all };
                let bad = match kind {
                    Edge::Inline => infinite,
                    Edge::Handle(_) => !infinite,
                    Edge::Container => false,
                };
                if bad && comp[name.as_str()] == comp[next.as_str()] && reported.insert(all[name.as_str()]) {
                    out.push(BadCycle {
                        name: name.clone(),
                        next: next.clone(),
                        span: spans[name],
                        handle: match kind {
                            Edge::Handle(h) => Some(h),
                            _ => None,
                        },
                    });
                }
            }
        }
    }
    out
}

impl TypeGraph {
    pub fn new(module: &Module) -> Self {
        let (edges, _) = edges_of(module);
        let comp = components(&edges, |_| true);
        let mut size: BTreeMap<usize, usize> = BTreeMap::new();
        for id in comp.values() {
            *size.entry(*id).or_default() += 1;
        }
        let recursive: HashSet<String> = edges
            .iter()
            .filter(|(n, out)| size[&comp[n.as_str()]] > 1 || out.iter().any(|(d, _)| d == *n))
            .map(|(n, _)| n.clone())
            .collect();

        // Everything that reaches a recursive type through owned storage.
        let mut users: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (n, out) in &edges {
            for (d, k) in out {
                if !matches!(k, Edge::Handle(_)) {
                    users.entry(d.as_str()).or_default().push(n.as_str());
                }
            }
        }
        let mut deep = recursive.clone();
        let mut todo: Vec<String> = recursive.iter().cloned().collect();
        while let Some(n) = todo.pop() {
            for &user in users.get(n.as_str()).into_iter().flatten() {
                if deep.insert(user.to_string()) {
                    todo.push(user.to_string());
                }
            }
        }
        TypeGraph { recursive, deep }
    }

    pub fn is_recursive(&self, name: &str) -> bool {
        self.recursive.contains(name)
    }

    /// The first recursive type in name order, for backends that reject them.
    pub fn first_recursive(&self) -> Option<&str> {
        self.recursive.iter().map(String::as_str).min()
    }

    /// True when releasing a value of `ty` can follow a recursive type, so its
    /// buffers are released from a work list instead of by recursion.
    pub fn is_deep(&self, ty: &Type) -> bool {
        match ty {
            Type::Named(n) => self.deep.contains(n),
            Type::Vec(i)
            | Type::Opt(i)
            | Type::Secret(i)
            | Type::Untrusted(i)
            | Type::Canary(i)
            | Type::Uncertain(i) => self.is_deep(i),
            Type::Map(_, v) => self.is_deep(v),
            Type::Res(a, b) => self.is_deep(a) || self.is_deep(b),
            _ => false,
        }
    }
}
