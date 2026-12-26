mod everyday_vec_edit

struct P { n: str, k: vec[str] }

fn mk() -> vec[str] {
    return [str_concat("m", "0"), str_concat("m", "1"), str_concat("m", "2")]
}

fn tail(v: vec[str]) -> vec[str] {
    return v[1..v.len()]
}

fn first(mut_in: vec[str]) -> str {
    let mut v = mut_in
    return v.remove(0)
}

pub fn main()
    uses [IO]
{
    let base = mk()
    let mut v = base
    v.insert(0, str_concat("a", ""))
    v.insert(v.len(), "z")
    v.insert(2, v[0])
    print(f"{v.len()} {v[0]} {v[2]} {v[5]} {base.len()} {base[0]}")
    let r = v.remove(1)
    print(r)
    v.remove(0)
    let shared = v
    let r2 = v.remove(v.len() - 1)
    print(f"{r2} {v.len()} {shared.len()}")
    print(v.remove(0))
    print_i64(str_len(v.remove(0)))
    let s = base[1..3]
    print(f"{s.len()} {s[0]} {s[1]}")
    let mut s2 = base[0..base.len()]
    s2[0] = "changed"
    print(f"{s2[0]} {base[0]}")
    print_i64(base[1..1].len())
    print_i64(base[3..3].len())
    print_i64(mk()[1..2].len())
    print_i64(tail(tail(base)).len())
    print(first(base))
    for x in base[0..2] {
        print(x)
    }
    let p = P { n: base[0..1][0], k: base[2..3] }
    print(f"{p.n} {p.k[0]}")
    let o = Some(base[0..1])
    match o {
        Some(q) => print(q[0]),
        None => print("none"),
    }
    let vv = [base[0..1], base[1..2]]
    print(vv[1][0])
    let c = base.len() > 0
    let picked = if c { base[0..2] } else { base[1..1] }
    print_i64(picked.len())
    let m = match 1 { 1 => base[0..1], _ => mk() }
    print_i64(m.len())
    let mut grid = [mk(), mk()]
    let snap = grid
    grid[1].insert(0, grid[0][0])
    grid.insert(0, grid[1])
    let g = grid.remove(2)
    grid[0].remove(0)
    print(f"{grid.len()} {g.len()} {grid[0][0]} {snap[1].len()} {snap.len()}")
    let mut ps = [p]
    ps[0].k.insert(0, "k0")
    let took = ps.remove(0)
    print(f"{took.k.len()} {p.k.len()}")
    let mut ints = [1, 2, 3]
    ints.insert(1, ints.remove(2))
    print_i64(ints[0] * 100 + ints[1] * 10 + ints[2])
    print_i64(ints[1..3][0])
    let mut nums = [1, 2, 3, 4]
    while nums.len() > 0 && nums.remove(0) < 3 {
        print("small")
    }
    print_i64(nums.len())
    let mut n2 = [1, 2, 3]
    if n2.len() == 0 {
        print("no")
    } else if n2.remove(0) == 1 {
        print("one")
    }
    print_i64(n2.len())
    let mut n3 = [1, 2, 3, 9]
    while n3.remove(0) < 3 {
        print("loop")
    }
    print_i64(n3.len())
    let mut n5 = [1, 2]
    if n5.len() == 2 {
        print("kept")
    } else if n5.remove(0) == 1 {
        print("removed")
    }
    print_i64(n5.len())
    indexing()
    discarding()
    let mut n4 = [str_concat("q", ""), "w"]
    for x in n4 {
        n4.remove(0)
        print(x)
    }
    print_i64(n4.len())
}

fn mk2() -> vec[str] {
    return [str_concat("m", "0"), str_concat("m", "1")]
}

fn ret(v: vec[str]) -> str {
    return v[0..1][0]
}

fn ret_if(c: bool) -> str {
    return (if c { mk2() } else { mk2() })[1]
}

fn ret_wrap(v: vec[str]) -> opt[str] {
    return Some(v[0..1][0])
}

fn ret_struct(v: vec[str]) -> P {
    return P { n: v[0..1][0], k: [v[1..2][0]] }
}

fn ret_vec(v: vec[str]) -> vec[str] {
    return [v[0..1][0]]
}

fn ret_match(v: vec[str]) -> str {
    let s = match v.len() { 2 => v[0..1][0], _ => "" }
    return s
}

fn ret_ifx(v: vec[str]) -> str {
    return if v.len() > 0 { v[0..1][0] } else { "" }
}

fn len_of(s: str) -> i64 {
    return str_len(s)
}

fn indexing()
    uses [IO]
{
    let v = mk2()
    let x = v[0..1][0]
    let mut y = v[1..2][0]
    y = v[0..1][0]
    print(x)
    print(y)
    print(v[1..2][0])
    print(ret(v))
    print(ret_if(true))
    match ret_wrap(v) { Some(s) => print(s), None => print("") }
    let p = ret_struct(v)
    print(p.n)
    print(p.k[0])
    print(ret_vec(v)[0..1][0])
    print(ret_match(v))
    print(ret_ifx(v))
    print_i64(len_of(v[0..1][0]))
    let mut w = mk2()
    w[0] = v[1..2][0]
    w.push(v[0..1][0])
    w.insert(0, v[1..2][0])
    print(w[0])
    let mut p2 = ret_struct(v)
    p2.n = v[1..2][0]
    print(p2.n)
    let o = Some(v[0..1][0])
    match o { Some(s) => print(s), None => print("") }
    match v[0..1][0] { "m0" => print("lit"), _ => print("other") }
    let vv = [mk2(), mk2()]
    let inner = vv[0..1][0]
    print(inner[0])
    for s in vv[0..1][0] { print(s) }
    print(f"{v[0..1][0]}{v[1..2][0]}")
    let mut i = 0
    while str_len(v[0..1][0]) > i { i += 1 }
    if v[0..1][0] == "m0" { print("eq") }
    print_i64(i)
}

struct R {
    n: str,
}
enum E { A(str), B }

fn take(mut_in: vec[vec[str]]) -> i64 {
    let mut v = mut_in
    v.remove(0)
    return v.len()
}

fn discarding()
    uses [IO]
{
    let s = str_concat("x", "y")
    let mut vv = [[s], [s], [s], [s], [s]]
    vv.remove(0)
    print_i64(vv.remove(0).len())
    print(vv.remove(0)[0])
    print_i64(take(vv))
    for t in vv.remove(0) { print(t) }
    let mut ps = [R { n: s }, R { n: str_concat("a", "b") }, R { n: s }]
    ps.remove(0)
    print(ps.remove(0).n)
    let mut es = [E.A(str_concat("e", "f")), E.B, E.A(s)]
    es.remove(0)
    print_i64(es.len())
    let mut os = [Some(str_concat("o", "p")), None]
    os.remove(0)
    let mut fs = [|a: i64| a + str_len(s)]
    let f = fs.remove(0)
    print_i64(f(1))
    print((if str_len(s) > 0 { [s] } else { [s] })[0])
}
