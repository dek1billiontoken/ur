mod main

#[derive(Eq, Debug, Json)]
enum Json { Null, Num(f64), Text(str), Arr(vec[Json]), Obj(map[str, Json]) }

struct A { bs: vec[B] }
struct B { as_: map[str, A] }

struct Tree[T] { val: T, kids: vec[Tree[T]] }
enum Sexp[T] { Atom(T), List(vec[Sexp[T]]) }

struct Holder { o: opt[vec[Holder]], r: res[map[str, Holder], str], name: str }

struct Plain { a: str, b: vec[str] }
struct N {
    r1: res[vec[N], vec[N]],
    r2: res[i64, map[str, N]],
    r3: res[M, str],
    oo: opt[opt[vec[N]]],
    vv: vec[vec[N]],
    vo: vec[opt[vec[N]]],
    mv: map[i64, vec[N]],
    mb: map[bool, map[str, N]],
    p: Plain,
}
struct M { n: vec[N], p: opt[Plain] }
enum E { Leaf, List(vec[E]), Text(Plain), Node(N) }

struct P { a: i64 }
struct H { f: fn(P) -> i64, kids: opt[vec[H]], m: map[str, H] }

struct Item { name: str, kids: vec[Item] }

fn count(j: Json) -> i64 {
    match j {
        Json.Null => { return 1 }
        Json.Num(_) => { return 1 }
        Json.Text(_) => { return 1 }
        Json.Arr(v) => {
            let mut t = 1
            for k in v {
                t += count(k)
            }
            return t
        }
        Json.Obj(m) => {
            let mut t = 1
            for (key, val) in m {
                t += count(val) + str_len(key) - str_len(key)
            }
            return t
        }
    }
}

fn atoms(s: Sexp[str]) -> i64 {
    match s {
        Sexp.Atom(a) => { return str_len(a) }
        Sexp.List(v) => {
            let mut t = 0
            for x in v {
                t += atoms(x)
            }
            return t
        }
    }
}

fn pick(v: vec[Item]) -> res[Item, str] {
    match v.first() {
        Some(n) => { return Ok(n) }
        None => { return Err("empty") }
    }
}

fn picked_name(v: vec[Item]) -> res[str, str] {
    let n = pick(v)?
    return Ok(n.name)
}

fn main() -> unit uses [IO] {
    let mut o = map[str, Json]()
    o.set("a", Json.Num(1.5))
    o.set("self", Json.Obj(o))
    let j = Json.Arr([Json.Null, Json.Text("hi"), Json.Obj(o)])
    print_i64(count(j))
    print(Json_to_json(j))
    print(Json_debug(j))
    match Json_from_json(Json_to_json(j)) {
        Ok(back) => { print_bool(Json_eq(back, j)) }
        Err(e) => { print(e) }
    }

    let mut a = A { bs: [] }
    let mut b = B { as_: map[str, A]() }
    b.as_.set("x", a)
    a.bs.push(b)
    a.bs[0].as_.set("y", a)
    a.bs.push(B { as_: a.bs[0].as_ })
    print_i64(a.bs.len())

    let mut t: Tree[i64] = Tree { val: 1, kids: [] }
    t.kids.push(t)
    t.kids[0].kids.push(t)
    print_i64(t.kids[0].kids.len() + t.val)
    let mut s: Sexp[str] = Sexp.Atom("ab")
    s = Sexp.List([s, s, Sexp.Atom("c")])
    print_i64(atoms(s))

    let mut h = Holder { o: None, r: Err("no"), name: "root" }
    h.o = Some([h])
    let mut hm = map[str, Holder]()
    hm.set("h", h)
    h.r = Ok(hm)
    let h2 = h
    h = Holder { o: Some([h, h2]), r: Ok(hm), name: str_concat("to", "p") }
    print(h.name)
    print_bool(h2.o.is_some())

    let mut es: vec[E] = []
    es.push(E.List(es))
    es.push(E.Text(Plain { a: str_concat("a", "b"), b: [str_concat("c", "d")] }))
    let mut em = map[str, vec[E]]()
    em.set("x", es)
    es.push(E.List(es))
    em.set("y", es)
    print_i64(es.len())
    match em.get("x") { Some(v) => { print_i64(v.len()) } None => {} }
    print_bool(es.pop().is_some())

    let mut fh = H { f: fn(p: P) -> i64 { return p.a + 1 }, kids: None, m: map[str, H]() }
    fh.kids = Some([fh])
    fh.m.set("k", fh)
    let g = fh.f
    print_i64(g(P { a: 1 }))

    let mut root = Item { name: "r", kids: [] }
    let child = Item { name: "c", kids: [root] }
    root.kids.push(child)
    let grab = fn() -> i64 { return child.kids.len() }
    print_i64(grab())
    match picked_name(root.kids) { Ok(n) => { print(n) } Err(e) => { print(e) } }
    let names = root.kids.map(fn(n: Item) -> str { return n.name })
    print_i64(names.len())
    print_bool(root.kids.find(fn(n: Item) -> bool { return n.name == "c" }).is_some())
    let only = root.kids.filter(fn(n: Item) -> bool { return n.kids.len() > 0 })
    let flat = root.kids.flat_map(fn(n: Item) -> vec[Item] { return n.kids })
    let folded = root.kids.fold(root, fn(acc: Item, n: Item) -> Item { return n })
    print_i64(only.len() + flat.len() + folded.kids.len())
    let last = root.kids.last().unwrap_or(root)
    print(last.name)
    let part = root.kids[0..1]
    print_i64(part.len())
}
