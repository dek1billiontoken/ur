mod vec_mutation
struct P { name: str, tags: vec[str], n: i64 }
struct Box { items: vec[i64], names: vec[str] }
trait Speak { fn hi(self: Self) -> str }
struct Dog { n: str }
impl Speak for Dog { fn hi(self: Dog) -> str { return self.n } }
fn mk(i: i64) -> str { return f"dyn{i}" }
fn set_first(xs: vec[str], s: str) -> vec[str] {
    let mut ys = xs
    ys[0] = s
    return ys
}
fn fill[T](xs: vec[T], x: T) -> vec[T] {
    let mut ys = xs
    for i in 0..ys.len() {
        ys[i] = x
    }
    return ys
}
fn early(xs: vec[str]) -> str {
    for x in xs {
        for y in xs { if y == mk(1) { return x } }
    }
    return "none"
}
fn quicksort(xs: vec[i64]) -> vec[i64] {
    let mut v = xs
    let mut stack = [0, v.len() - 1]
    while stack.len() > 0 {
        let hi = stack.pop().unwrap_or(0)
        let lo = stack.pop().unwrap_or(0)
        if lo < hi {
            let p = v[hi]
            let mut i = lo
            for j in lo..hi {
                if v[j] < p {
                    v.swap(i, j)
                    i = i + 1
                }
            }
            v.swap(i, hi)
            stack.push(lo)
            stack.push(i - 1)
            stack.push(i + 1)
            stack.push(hi)
        }
    }
    return v
}
fn work() uses [IO] {
    let mut v = [mk(1), mk(2), mk(3)]
    let snap = v
    let keep = v[0]
    v[0] = mk(9)
    v[1] = v[2]
    v[2] = v[2]
    v[2] = "lit"
    print(f"{keep} {snap[0]} {snap[1]} {v[0]} {v[1]} {v[2]}")
    let w = set_first(v, mk(7))
    print(f"{v[0]} {w[0]}")
    for x in v {
        v[0] = mk(20)
        v[1] = mk(21)
        v[2] = mk(22)
        print(x)
    }
    for x in v {
        v = [mk(30)]
        print(x)
        if x == mk(21) { break }
    }
    match v[0] {
        x => {
            v[0] = mk(31)
            print(f"{x} {v[0]}")
        },
    }
    let mut g = [[1, 2], [3, 4]]
    let row = g[1]
    let g2 = g
    g[1][0] = 99
    g[0] = [7, 8, 9]
    g[0][g[0].len() - 1] = g[1][0]
    print(f"{row[0]} {g2[1][0]} {g[1][0]} {g[0][2]} {g2[0][0]}")
    let mut ps = [P { name: mk(40), tags: [mk(41)], n: 1 }]
    let p0 = ps[0]
    ps[0].name = mk(42)
    ps[0].tags[0] = mk(43)
    ps[0].n = ps[0].n + 5
    print(f"{p0.name} {p0.tags[0]} {p0.n} {ps[0].name} {ps[0].tags[0]} {ps[0].n}")
    ps[0] = P { name: "z", tags: vec[str](), n: 0 }
    ps[0] = p0
    let mut b = Box { items: [3, 1, 2], names: [mk(2), "b", mk(1), "", "a"] }
    let b2 = b
    b.items[0] = 5
    b.items.sort()
    b.names.sort()
    b.names.swap(0, 4)
    print(f"{b.items[0]}{b.items[1]}{b.items[2]} {b2.items[0]} {b.names[0]}|{b.names[4]}|{b2.names[0]}")
    g[0].sort()
    let mut fs = [2.5, 0.0 / 0.0, -1.0, 0.5]
    fs.sort()
    print(f"{fs[0]} {fs[1]} {fs[2]} {fs[3] == fs[3]}")
    let q = quicksort([5, 3, 9, 1, 5, 0, -4])
    print(f"{q[0]} {q[1]} {q[2]} {q[3]} {q[4]} {q[5]} {q[6]}")
    let ff = fill(["a", mk(1)], mk(50))
    print(f"{ff[0]} {ff[1]}")
    let mut x = 12345
    let mut big = vec[i64]()
    for i in 0..5000 {
        x = (x * 1103515245 + 12345) % 2147483648
        big.push(x % 1000)
    }
    let mut strs = vec[str]()
    for i in 0..100 { strs.push(mk(big[i])) }
    let orig = big
    big.sort()
    strs.sort()
    let mut good = true
    for i in 1..big.len() { if big[i - 1] > big[i] { good = false } }
    let qq = quicksort(orig)
    for i in 0..big.len() { if qq[i] != big[i] { good = false } }
    print(f"{good} {strs[0]} {strs[99]}")
    let mut m = map[str, str]()
    m.set("a", mk(60))
    m.set("b", mk(61))
    for (k, val) in m {
        m.set("a", mk(62))
        m.set("b", mk(63))
        print(f"{k} {val}")
    }
    let mut ds: vec[dyn Speak] = vec[dyn Speak]()
    ds.push(Dog { n: mk(70) })
    ds[0] = Dog { n: mk(71) }
    print(ds[0].hi())
    print(early([mk(0), mk(1)]))
    let mut os: vec[opt[str]] = [Some(mk(80)), None]
    os[1] = os[0]
    os[0] = None
    print(os[1].unwrap_or("none"))
    let mut e = vec[i64]()
    e.sort()
    let mut us: vec[u8] = [3, 1]
    us.sort()
    print(f"{us[0]}")
}
pub fn main() uses [IO] {
    work()
    print(f"live {rc_live()}")
}
