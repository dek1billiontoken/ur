mod main
struct L[T] { v: T, next: opt[L[T]] }
enum T2[A] { Leaf(A), Fork(P2[A]) }
struct P2[A] { l: T2[A], r: T2[A] }
struct A { b: opt[B] }
struct B { a: opt[A], kids: vec[A] }
struct W { r: res[W, str] }
enum E { End, Wrap(res[E, str]), O(opt[E]), V(vec[E]), M(map[str, E]) }
struct U { w: res[i64, U], k: opt[U] }
struct Big { d: Big2, o: opt[Big] }
struct Big2 { x: opt[Big], n: i64 }

fn count[T](l: L[T]) -> i64 {
    match l.next { Some(n) => { return 1 + count(n) } None => { return 1 } }
}
fn leaves(t: T2[i64]) -> i64 {
    match t {
        T2.Leaf(x) => { return x }
        T2.Fork(p) => { return leaves(p.l) + leaves(p.r) }
    }
}
fn mk(n: i64) -> res[W, str] {
    if n == 0 { return Err("bottom") }
    return Ok(W { r: mk(n - 1) })
}
fn depth(w: W) -> res[i64, str] {
    let inner = w.r?
    let d = depth(inner)?
    return Ok(d + 1)
}
fn evald(e: E) -> i64 {
    match e {
        E.End => { return 1 }
        E.Wrap(r) => { match r { Ok(x) => { return 10 + evald(x) } Err(_) => { return 2 } } }
        E.O(o) => { match o { Some(x) => { return 100 + evald(x) } None => { return 3 } } }
        E.V(v) => { return 1000 + v.len() }
        E.M(m) => { return 10000 + m.len() }
    }
}
fn check(t: A) -> i64
    pre t.b.is_some() || t.b.is_some() == false
    post (r) => r >= 0
{
    match t.b { Some(b) => { return 1 + b.kids.len() } None => { return 0 } }
}
fn main() -> unit uses [IO] {
    let mut l: L[str] = L { v: str_concat("a", "0"), next: None }
    l = L { v: "b", next: Some(l) }
    print_i64(count(l))
    let f = T2.Fork(P2 { l: T2.Leaf(3), r: T2.Fork(P2 { l: T2.Leaf(4), r: T2.Leaf(5) }) })
    print_i64(leaves(f))
    match mk(3) {
        Ok(w) => {
            match depth(w) { Ok(d) => { print_i64(d) } Err(s) => { print(s) } }
        }
        Err(s) => { print(s) }
    }
    let mut a = A { b: None }
    a.b = Some(B { a: Some(a), kids: [a] })
    a.b = Some(B { a: Some(a), kids: [a, a] })
    print_i64(check(a))
    let e = E.Wrap(Ok(E.O(Some(E.V([E.End, E.M(map[str, E]())])))))
    print_i64(evald(e))
    let mut u = U { w: Ok(1), k: None }
    u.w = Err(u)
    u.w = Err(u)
    u.k = Some(u)
    print_bool(u.k.is_some())
    let mut big = Big { d: Big2 { x: None, n: 1 }, o: None }
    big.d.x = Some(big)
    big.o = Some(big)
    big.d.x = big.o
    big.d.n = 2
    print_i64(big.d.n)
    let v = [l, l]
    let first = v.first()
    let last = v.last()
    let mut vv = v
    let p = vv.pop()
    let mut m = map[str, L[str]]()
    m.set("k", l)
    let got = m.get("k")
    match first { Some(x) => { print(x.v) } None => {} }
    match last { Some(x) => { print(x.v) } None => {} }
    match p { Some(x) => { print(x.v) } None => {} }
    match got { Some(x) => { let c = x.v
        print(f"got {x.v} {c}") } None => {} }
}
