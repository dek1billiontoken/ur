mod main
struct M { v: i64, next: opt[M], names: vec[str], e: res[M, str] }
enum L { Nil, Cons(Cell) }
struct Cell { head: str, tags: vec[str], tail: L }
fn leaf(v: i64) -> M { return M { v: v, next: None, names: [str_concat("n", "m")], e: Err("x") } }
fn get(m: M) -> opt[M] { let n = m.next? return Some(n) }
fn len(l: L) -> i64 {
    match l {
        L.Nil => { return 0 }
        L.Cons(c) => { return 1 + c.tags.len() + len(c.tail) }
    }
}
fn main() -> unit uses [IO] {
    let mut t = M { v: 1, next: Some(leaf(2)), names: ["a"], e: Ok(leaf(3)) }
    let mut a = t.next.unwrap_or(t)
    a.names.push("u")
    let mut b = match t.next { Some(n) => n, None => t }
    b.names.push("m")
    let mut c = if t.v > 0 { t.next.unwrap_or(t) } else { t }
    c.names.push("i")
    let d0 = get(t)
    let mut d = d0.unwrap_or(t)
    d.names.push("q")
    match t.next { Some(n) => { print_i64(n.names.len()) } None => {} }
    print_i64(a.names.len() + b.names.len() * 10 + c.names.len() * 100 + d.names.len() * 1000)
    // reassign the matched variable while a binding is live
    match t.next {
        Some(n) => {
            t = leaf(9)
            print_i64(n.v + n.names.len())
        }
        None => {}
    }
    t.next = Some(t)
    match t.next {
        Some(n) => {
            t.next = None
            t.e = Ok(n)
            print(n.names.get(0).unwrap_or("?"))
        }
        None => {}
    }
    match t.e {
        Ok(n) => {
            t.e = Err("gone")
            print_i64(n.v)
        }
        Err(s) => { print(s) }
    }
    t = leaf(5)
    t.next = Some(t)
    t = t.next.unwrap_or(t)
    t.next = Some(leaf(6))
    t = match t.next { Some(n) => n, None => t }
    print_i64(t.v)
    t.next = Some(leaf(7))
    t.next = t.next
    print_i64(t.next.unwrap_or(t).v)
    let mut vs = [t, leaf(8)]
    vs[0].next = Some(vs[0])
    vs[1].next = vs[0].next
    vs[0].next = Some(vs[1])
    vs.sort_by(fn(x: M, y: M) -> bool { return x.v < y.v })
    let f = vs.first().unwrap_or(t)
    let p = vs.pop()
    let mut mm = map[str, M]()
    mm.set("k", vs[0])
    mm.set("j", f)
    let g = mm.get("k")
    vs = []
    print_i64(f.v + p.unwrap_or(t).v + g.unwrap_or(t).v)
    let owned = t.next.is_some()
    print_bool(owned)
    print_i64(leaf(1).next.unwrap_or(leaf(4)).v)
    let tmp = M { v: 0, next: Some(leaf(11)), names: [], e: Err("z") }.next
    print_i64(tmp.unwrap_or(t).v)

    let mut l = L.Nil
    for i in 0..5 {
        l = L.Cons(Cell { head: i64_to_str(i), tags: ["t"], tail: l })
    }
    match l {
        L.Cons(c) => {
            l = L.Nil
            let mut c2 = c
            c2.tags.push("z")
            print_i64(c2.tags.len() + len(c2.tail) + c.tags.len())
        }
        L.Nil => {}
    }
    print_i64(len(l))
}
