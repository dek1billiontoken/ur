mod main

#[derive(Eq, Debug, Json)]
struct Tree { v: i64, left: opt[Tree], right: opt[Tree] }

#[derive(Eq, Debug, Json)]
struct List { v: i64, next: opt[List] }

#[derive(Eq, Debug, Json)]
enum Expr { Num(i64), Neg(Expr), Add(Pair) }

#[derive(Eq, Debug, Json)]
struct Pair { a: Expr, b: Expr }

struct R { r: res[R, str], name: str }

fn insert(t: opt[Tree], v: i64) -> Tree {
    match t {
        None => { return Tree { v: v, left: None, right: None } }
        Some(n) => {
            let mut m = n
            if v < m.v {
                m.left = Some(insert(m.left, v))
            } else {
                m.right = Some(insert(m.right, v))
            }
            return m
        }
    }
}

fn walk(t: opt[Tree]) -> str {
    match t {
        None => { return "" }
        Some(n) => { return f"{walk(n.left)}{n.v} {walk(n.right)}" }
    }
}

fn has(t: Tree, v: i64) -> bool {
    if v == t.v { return true }
    let next = if v < t.v { t.left } else { t.right }
    match next {
        Some(n) => { return has(n, v) }
        None => { return false }
    }
}

fn len(l: List) -> i64 {
    let mut n = 1
    let mut cur = l
    while cur.next.is_some() {
        cur = cur.next.unwrap_or(cur)
        n += 1
    }
    return n
}

fn eval(e: Expr) -> i64 {
    match e {
        Expr.Num(n) => { return n }
        Expr.Neg(x) => { return 0 - eval(x) }
        Expr.Add(p) => { return eval(p.a) + eval(p.b) }
    }
}

fn second(l: List) -> opt[i64] {
    let n = l.next?
    return Some(n.v)
}

fn main() -> unit uses [IO] {
    let mut root: opt[Tree] = None
    for v in [50, 30, 70, 20, 40, 60, 80] {
        root = Some(insert(root, v))
    }
    print(walk(root))
    match root {
        Some(r) => {
            print_bool(has(r, 60))
            print_bool(has(r, 65))
            let copy = r
            let mut edit = r
            edit.left = None
            print(walk(Some(edit)))
            print(walk(Some(copy)))
            print_bool(Tree_eq(copy, r))
            print_bool(Tree_eq(edit, r))
            print(Tree_debug(edit))
            print(Tree_to_json(edit))
            match Tree_from_json(Tree_to_json(r)) {
                Ok(back) => { print_bool(Tree_eq(back, r)) }
                Err(e) => { print(e) }
            }
        }
        None => {}
    }
    let mut l = List { v: 0, next: None }
    for i in 1..5 {
        l = List { v: i, next: Some(l) }
    }
    print_i64(len(l))
    print_i64(second(l).unwrap_or(0))
    print(List_debug(l))
    match l.next {
        Some(n) => {
            l.next = None
            print_i64(len(n))
        }
        None => {}
    }
    print_i64(len(l))
    l.next = Some(l)
    l.next = Some(l)
    print_i64(len(l))

    let e = Expr.Add(Pair { a: Expr.Num(5), b: Expr.Neg(Expr.Add(Pair { a: Expr.Num(1), b: Expr.Num(2) })) })
    print_i64(eval(e))
    print(Expr_debug(e))
    print(Expr_to_json(e))
    match Expr_from_json(Expr_to_json(e)) {
        Ok(back) => { print_bool(Expr_eq(back, e)) }
        Err(x) => { print(x) }
    }
    match e {
        Expr.Neg(Expr.Num(n)) => { print_i64(n) }
        Expr.Add(Pair { a: Expr.Num(n), b: _ }) => { print_i64(n) }
        _ => { print("other") }
    }
    let mut r = R { r: Err("end"), name: str_concat("a", "b") }
    r.r = Ok(r)
    r.r = Ok(r)
    match r.r {
        Ok(inner) => { print(inner.name) }
        Err(s) => { print(s) }
    }
    let mut v = [r]
    v[0].r = Err("cut")
    v[0].r = Ok(v[0])
    print_i64(v.len())
}
